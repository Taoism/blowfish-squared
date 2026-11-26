using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Fish2;

/// <summary>
/// Blowfish² building blocks (docs: cpIRC docs/FishSquared.md): HKDF-SHA256, AES-256-GCM, PBKDF2-SHA256, padding.
/// Written for .NET Standard 2.0 so it runs inside AdiIRC (.NET Framework); AES-GCM and PBKDF2-SHA256 come from
/// BouncyCastle because .NET Framework has neither.
/// </summary>
public static class Fsq
{
    public const string Prefix = "+FSQ ";
    public const byte Version = 1;
    public const int TagSize = 16;
    public const int NonceSize = 12;

    public static readonly byte[] Label = Encoding.UTF8.GetBytes("Fish² v1");
    private static readonly RandomNumberGenerator Rng = RandomNumberGenerator.Create();

    public static byte[] Random(int count)
    {
        var b = new byte[count];
        lock (Rng)
            Rng.GetBytes(b);
        return b;
    }

    public static byte[] Concat(params byte[][] parts)
    {
        int n = 0;
        foreach (var p in parts)
            n += p.Length;
        var r = new byte[n];
        int o = 0;
        foreach (var p in parts)
        {
            Buffer.BlockCopy(p, 0, r, o, p.Length);
            o += p.Length;
        }
        return r;
    }

    public static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    public static byte[] Slice(byte[] b, int start, int length)
    {
        var r = new byte[length];
        Buffer.BlockCopy(b, start, r, 0, length);
        return r;
    }

    public static bool Equal(byte[] a, byte[] b)
    {
        if (a.Length != b.Length)
            return false;
        int d = 0;
        for (int i = 0; i < a.Length; i++)
            d |= a[i] ^ b[i];
        return d == 0;
    }

    public static void Wipe(byte[]? b)
    {
        if (b != null)
            Array.Clear(b, 0, b.Length);
    }

    public static byte[] Sha256(byte[] data)
    {
        using var h = SHA256.Create();
        return h.ComputeHash(data);
    }

    private static byte[] Hmac(byte[] key, byte[] data)
    {
        using var h = new HMACSHA256(key);
        return h.ComputeHash(data);
    }

    // ---------------- HKDF (RFC 5869) ----------------

    public static byte[] Extract(byte[] salt, byte[] ikm) => Hmac(salt.Length == 0 ? new byte[32] : salt, ikm);

    public static byte[] Expand(byte[] prk, string info, int length) => Expand(prk, Utf8(info), length);

    public static byte[] Expand(byte[] prk, byte[] info, int length)
    {
        var okm = new byte[length];
        var t = Array.Empty<byte>();
        int done = 0;
        for (byte i = 1; done < length; i++)
        {
            t = Hmac(prk, Concat(t, info, new[] { i }));
            int n = Math.Min(t.Length, length - done);
            Buffer.BlockCopy(t, 0, okm, done, n);
            done += n;
        }
        return okm;
    }

    public static byte[] Pbkdf2Sha256(byte[] password, byte[] salt, int iterations, int length)
    {
        var gen = new Pkcs5S2ParametersGenerator(new Sha256Digest());
        gen.Init(password, salt, iterations);
        return ((KeyParameter)gen.GenerateDerivedMacParameters(length * 8)).GetKey();
    }

    // ---------------- AES-256-GCM ----------------

    /// <summary>Ciphertext followed by the 16-byte tag.</summary>
    public static byte[] GcmEncrypt(byte[] key, byte[] nonce, byte[] plain, byte[] aad)
    {
        var gcm = new GcmBlockCipher(new AesEngine());
        gcm.Init(true, new AeadParameters(new KeyParameter(key), TagSize * 8, nonce, aad));
        var output = new byte[gcm.GetOutputSize(plain.Length)];
        int n = gcm.ProcessBytes(plain, 0, plain.Length, output, 0);
        gcm.DoFinal(output, n);
        return output;
    }

    /// <summary>Plaintext, or null when the tag does not verify (wrong key, changed, or forged).</summary>
    public static byte[]? GcmDecrypt(byte[] key, byte[] nonce, byte[] cipherAndTag, byte[] aad)
    {
        var gcm = new GcmBlockCipher(new AesEngine());
        gcm.Init(false, new AeadParameters(new KeyParameter(key), TagSize * 8, nonce, aad));
        var output = new byte[gcm.GetOutputSize(cipherAndTag.Length)];
        try
        {
            int n = gcm.ProcessBytes(cipherAndTag, 0, cipherAndTag.Length, output, 0);
            gcm.DoFinal(output, n);
            return output;
        }
        catch (InvalidCipherTextException)
        {
            return null;
        }
    }

    // ---------------- padding: hides exact lengths ----------------

    public static int PaddedSize(int textLength)
    {
        int need = textLength + 3;
        return need <= 32 ? 32 : need <= 64 ? 64 : need <= 128 ? 128 : need <= 256 ? 256 : (need + 63) / 64 * 64;
    }

    /// <summary>[flags:1][length:2][utf-8 text][zero padding].</summary>
    public static byte[] Pad(byte[] text, byte flags)
    {
        var buf = new byte[PaddedSize(text.Length)];
        buf[0] = flags;
        buf[1] = (byte)(text.Length >> 8);
        buf[2] = (byte)text.Length;
        Buffer.BlockCopy(text, 0, buf, 3, text.Length);
        return buf;
    }

    public static bool TryUnpad(byte[] padded, out byte flags, out byte[] text)
    {
        flags = 0;
        text = Array.Empty<byte>();
        if (padded.Length < 3)
            return false;
        int len = (padded[1] << 8) | padded[2];
        if (len > padded.Length - 3)
            return false;
        flags = padded[0];
        text = Slice(padded, 3, len);
        return true;
    }

    public static int WireLength(int textLength, int headerBytes) =>
        Prefix.Length + (headerBytes + PaddedSize(textLength) + TagSize + 2) / 3 * 4;

    /// <summary>Largest UTF-8 payload whose encrypted line fits in <paramref name="maxBodyChars"/> chars.</summary>
    public static int MaxTextBytes(int maxBodyChars, int headerBytes)
    {
        int t = Math.Max(0, (maxBodyChars - Prefix.Length) * 3 / 4);
        while (t > 0 && WireLength(t, headerBytes) > maxBodyChars)
            t--;
        return t;
    }

    // ---------------- encodings ----------------

    public static string B64(byte[] data) => Convert.ToBase64String(data);

    public static byte[]? FromB64(string s)
    {
        try
        {
            return Convert.FromBase64String(s);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    public static uint ReadU32(byte[] b, int o) => ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];

    public static void WriteU32(byte[] b, int o, uint v)
    {
        b[o] = (byte)(v >> 24);
        b[o + 1] = (byte)(v >> 16);
        b[o + 2] = (byte)(v >> 8);
        b[o + 3] = (byte)v;
    }

    public static ulong ReadU64(byte[] b, int o) => ((ulong)ReadU32(b, o) << 32) | ReadU32(b, o + 4);

    public static void WriteU64(byte[] b, int o, ulong v)
    {
        WriteU32(b, o, (uint)(v >> 32));
        WriteU32(b, o + 4, (uint)v);
    }

    /// <summary>Groups of 5 digits from a hash, for numbers people read to each other.</summary>
    public static string Digits(byte[] hash, int groups)
    {
        var parts = new List<string>(groups);
        for (int i = 0; i < groups; i++)
        {
            ulong v = ReadU32(hash, i * 4 % (hash.Length - 3)) % 100000;
            parts.Add(v.ToString("D5", System.Globalization.CultureInfo.InvariantCulture));
        }
        return string.Join(" ", parts);
    }

    /// <summary>Text from decrypted bytes: UTF-8, or Latin-1 when it is not valid UTF-8 (as FiSH does).</summary>
    public static string DecodeText(byte[] bytes)
    {
        try
        {
            return new UTF8Encoding(false, true).GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            return Encoding.GetEncoding(28591).GetString(bytes);
        }
    }
}
