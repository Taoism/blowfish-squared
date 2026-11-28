using System;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Security;

namespace Fish2;

internal static class P256
{
    public static readonly X9ECParameters Curve = ECNamedCurveTable.GetByName("P-256");
    public static readonly ECDomainParameters Domain = new(Curve.Curve, Curve.G, Curve.N, Curve.H, Curve.GetSeed());
    public static readonly SecureRandom Random = new();

    public static AsymmetricCipherKeyPairGenerated Generate()
    {
        var gen = new ECKeyPairGenerator();
        gen.Init(new ECKeyGenerationParameters(Domain, Random));
        var pair = gen.GenerateKeyPair();
        return new AsymmetricCipherKeyPairGenerated((ECPrivateKeyParameters)pair.Private, (ECPublicKeyParameters)pair.Public);
    }

    /// <summary>The 65-byte uncompressed point 0x04 || X || Y.</summary>
    public static byte[] Encode(ECPoint q) => q.Normalize().GetEncoded(false);

    /// <summary>A valid point on P-256 from its 65-byte form, or null.</summary>
    public static ECPoint? Decode(byte[] raw)
    {
        if (raw.Length != 65 || raw[0] != 0x04)
            return null;
        try
        {
            var p = Curve.Curve.DecodePoint(raw);
            return p.IsValid() && !p.IsInfinity ? p : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>A non-negative integer as exactly 32 big-endian bytes.</summary>
    public static byte[] Fixed32(BigInteger v)
    {
        var b = v.ToByteArrayUnsigned();
        if (b.Length == 32)
            return b;
        var r = new byte[32];
        Buffer.BlockCopy(b, 0, r, 32 - b.Length, b.Length);
        return r;
    }
}

internal sealed record AsymmetricCipherKeyPairGenerated(ECPrivateKeyParameters Private, ECPublicKeyParameters Public);

/// <summary>A user's long-term Blowfish² identity: an ECDSA P-256 key pair.</summary>
public sealed class Identity
{
    private readonly ECPrivateKeyParameters _private;

    private Identity(ECPrivateKeyParameters priv)
    {
        _private = priv;
        PublicKey = P256.Encode(P256.Domain.G.Multiply(priv.D));
    }

    public static Identity Create() => new(P256.Generate().Private);

    /// <summary>From the 32-byte private scalar (see <see cref="ExportPrivate"/>).</summary>
    public static Identity Import(byte[] scalar) => new(new ECPrivateKeyParameters(new BigInteger(1, scalar), P256.Domain));

    public byte[] ExportPrivate() => P256.Fixed32(_private.D);

    /// <summary>Uncompressed public point (65 bytes).</summary>
    public byte[] PublicKey { get; }

    /// <summary>ECDSA-P256-SHA256, IEEE P1363 (r || s, 64 bytes), deterministic nonces (RFC 6979).</summary>
    public byte[] Sign(byte[] data)
    {
        var signer = new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest()));
        signer.Init(true, _private);
        var rs = signer.GenerateSignature(Fsq.Sha256(data));
        return Fsq.Concat(P256.Fixed32(rs[0]), P256.Fixed32(rs[1]));
    }

    public static bool Verify(byte[] publicKey, byte[] data, byte[] signature)
    {
        if (signature.Length != 64 || P256.Decode(publicKey) is not { } q)
            return false;
        var signer = new ECDsaSigner();
        signer.Init(false, new ECPublicKeyParameters(q, P256.Domain));
        return signer.VerifySignature(Fsq.Sha256(data), new BigInteger(1, Fsq.Slice(signature, 0, 32)), new BigInteger(1, Fsq.Slice(signature, 32, 32)));
    }

    public static string Fingerprint(byte[] publicKey) => Fsq.Digits(Fsq.Sha256(publicKey), 6);

    private static int CompareBytes(byte[] a, byte[] b)
    {
        for (int i = 0; i < Math.Min(a.Length, b.Length); i++)
        {
            if (a[i] != b[i])
                return a[i] - b[i];
        }
        return a.Length - b.Length;
    }

    /// <summary>12 groups of 5 digits, the same on both sides (the keys are sorted first).</summary>
    public static string SafetyNumber(byte[] a, byte[] b)
    {
        bool aFirst = CompareBytes(a, b) <= 0;
        var h1 = Fsq.Sha256(Fsq.Concat(Fsq.Label, aFirst ? a : b, aFirst ? b : a));
        var h2 = Fsq.Sha256(h1);
        return Fsq.Digits(Fsq.Concat(h1, h2), 12);
    }

    /// <summary>The 64 emoji Matrix/Element use for short authentication strings (spec order).</summary>
    public static readonly string[] EmojiNames =
    {
        "Dog", "Cat", "Lion", "Horse", "Unicorn", "Pig", "Elephant", "Rabbit", "Panda", "Rooster", "Penguin", "Turtle", "Fish",
        "Octopus", "Butterfly", "Flower", "Tree", "Cactus", "Mushroom", "Globe", "Moon", "Cloud", "Fire", "Banana", "Apple",
        "Strawberry", "Corn", "Pizza", "Cake", "Heart", "Smiley", "Robot", "Hat", "Glasses", "Spanner", "Santa", "Thumbs up",
        "Umbrella", "Hourglass", "Clock", "Gift", "Light bulb", "Book", "Pencil", "Paperclip", "Scissors", "Lock", "Key",
        "Hammer", "Telephone", "Flag", "Train", "Bicycle", "Aeroplane", "Rocket", "Trophy", "Ball", "Guitar", "Trumpet", "Bell",
        "Anchor", "Headphones", "Folder", "Pin",
    };

    /// <summary>
    /// Seven emoji names (42 bits) from a hash. Only safe as the result of the live comparison (Engine.CompareEmoji),
    /// where a commitment stops a man in the middle from searching for matching keys.
    /// </summary>
    public static string[] EmojiFromHash(byte[] h)
    {
        ulong bits = Fsq.ReadU64(h, 0);
        var r = new string[7];
        for (int i = 0; i < 7; i++)
            r[i] = EmojiNames[(int)((bits >> (58 - 6 * i)) & 63)];
        return r;
    }

    /// <summary>-1, 0 or 1 like a bytewise comparison (for sorting two identity keys).</summary>
    public static int Compare(byte[] a, byte[] b) => CompareBytes(a, b);
}

/// <summary>An ephemeral ECDH P-256 key for one handshake.</summary>
public sealed class Ephemeral
{
    private readonly ECPrivateKeyParameters _private;

    public Ephemeral()
    {
        var pair = P256.Generate();
        _private = pair.Private;
        PublicKey = P256.Encode(pair.Public.Q);
    }

    public byte[] PublicKey { get; }

    /// <summary>The raw shared secret (X coordinate, 32 bytes); null if the other key is not a valid P-256 point.</summary>
    public byte[]? Agree(byte[] otherPublic)
    {
        if (P256.Decode(otherPublic) is not { } q)
            return null;
        var agreement = new ECDHBasicAgreement();
        agreement.Init(_private);
        return P256.Fixed32(agreement.CalculateAgreement(new ECPublicKeyParameters(q, P256.Domain)));
    }
}

/// <summary>ML-KEM-768 (FIPS 203) from BouncyCastle, for the post-quantum hybrid handshake (works on any Windows).</summary>
public sealed class MlKem768
{
    private static readonly Org.BouncyCastle.Crypto.Parameters.MLKemParameters Params = Org.BouncyCastle.Crypto.Parameters.MLKemParameters.ml_kem_768;
    public const int EncapsulationKeySize = 1184;
    public const int CiphertextSize = 1088;

    private Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters? _private;

    private MlKem768(Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters priv, byte[] ek)
    {
        _private = priv;
        EncapsulationKey = ek;
    }

    public byte[] EncapsulationKey { get; }

    public static MlKem768 Generate()
    {
        var gen = new Org.BouncyCastle.Crypto.Generators.MLKemKeyPairGenerator();
        gen.Init(new Org.BouncyCastle.Crypto.Parameters.MLKemKeyGenerationParameters(P256.Random, Params));
        var pair = gen.GenerateKeyPair();
        var pub = (Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters)pair.Public;
        return new MlKem768((Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters)pair.Private, pub.GetEncoded());
    }

    /// <summary>Encapsulates to someone's key: the ciphertext for them and the shared secret; null for a broken key.</summary>
    public static (byte[] Ciphertext, byte[] Secret)? Encapsulate(byte[] encapsulationKey)
    {
        if (encapsulationKey.Length != EncapsulationKeySize)
            return null;
        try
        {
            var pub = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters.FromEncoding(Params, encapsulationKey);
            var enc = new Org.BouncyCastle.Crypto.Kems.MLKemEncapsulator(Params);
            enc.Init(new Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom(pub, P256.Random));
            var ct = new byte[enc.EncapsulationLength];
            var secret = new byte[enc.SecretLength];
            enc.Encapsulate(ct, 0, ct.Length, secret, 0, secret.Length);
            return (ct, secret);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Org.BouncyCastle.Crypto.CryptoException)
        {
            return null;
        }
    }

    /// <summary>The shared secret for a ciphertext made for our key; null when it has the wrong size.</summary>
    public byte[]? Decapsulate(byte[] ciphertext)
    {
        if (_private == null || ciphertext.Length != CiphertextSize)
            return null;
        var dec = new Org.BouncyCastle.Crypto.Kems.MLKemDecapsulator(Params);
        dec.Init(_private);
        var secret = new byte[dec.SecretLength];
        dec.Decapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
        return secret;
    }

    public void Wipe() => _private = null;
}
