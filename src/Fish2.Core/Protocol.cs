using System;
using System.Collections.Generic;
using System.Linq;

namespace Fish2;

public enum FsqError { None, Malformed, UnknownSession, Replayed, TooFarAhead, Forged }

public readonly struct Plain
{
    public const byte FlagAction = 1;
    public const byte FlagControl = 2;
    /// <summary>The line was split: another part of the same message follows.</summary>
    public const byte FlagMore = 4;
    private const int PartShift = 3;

    public Plain(string text, byte flags, FsqError error = FsqError.None)
    {
        Text = text;
        Flags = flags;
        Error = error;
    }

    public string Text { get; }
    public byte Flags { get; }
    public FsqError Error { get; }
    public bool Ok => Error == FsqError.None;
    public bool IsAction => (Flags & FlagAction) != 0;
    public bool IsControl => (Flags & FlagControl) != 0;
    public bool More => (Flags & FlagMore) != 0;
    /// <summary>Which part of a split message this is, modulo 32 (0 for a line that was not split).</summary>
    public int Part => Flags >> PartShift;
    public static Plain Fail(FsqError e) => new("", 0, e);

    /// <summary>Flags for part <paramref name="index"/> (from 0) of a message split into <paramref name="count"/> lines.</summary>
    public static byte PartFlags(byte flags, int index, int count) =>
        count <= 1 ? flags : (byte)(flags | ((index & 31) << PartShift) | (index < count - 1 ? FlagMore : 0));
}

/// <summary>
/// One Blowfish² conversation after the handshake: a hash chain per direction, a fresh key per message (forward
/// secrecy), counters against replays, up to 500 skipped keys. Wire: "+FSQ " base64(header || ct || tag),
/// header = 0x01 'Q' sid[0..4] counter:4.
/// </summary>
public sealed class Session
{
    public const int HeaderSize = 10;
    private const byte TypeQuery = (byte)'Q';
    private const int MaxSkip = 500;

    private readonly byte[] _id;
    private byte[] _sendChain;
    private byte[] _recvChain;
    private readonly byte _sendDir;
    private uint _sendCounter;
    private uint _recvNext;
    private readonly Dictionary<uint, byte[]> _skipped = new();
    private readonly object _lock = new();

    internal Session(byte[] id, byte[] sendChain, byte[] recvChain, bool initiator, byte[] peerIdentity)
    {
        _id = id;
        _sendChain = sendChain;
        _recvChain = recvChain;
        _sendDir = initiator ? (byte)0 : (byte)1;
        PeerIdentity = peerIdentity;
        Created = DateTime.UtcNow;
    }

    public byte[] PeerIdentity { get; }
    public DateTime Created { get; }
    /// <summary>The keys also came from ML-KEM-768 (hybrid): safe against a later quantum computer.</summary>
    public bool PostQuantum { get; init; }
    public uint ShortId => Fsq.ReadU32(_id, 0);
    /// <summary>Messages from the other side that were skipped over and have not arrived (yet).</summary>
    public Gaps Gaps { get; } = new();
    /// <summary>The other side sent FSQ_RESET: nothing more is sent with this session, but it still reads until a new one is up.</summary>
    public bool Retired { get; set; }
    public bool WantsRenewal => _sendCounter >= 1000 || DateTime.UtcNow - Created > TimeSpan.FromHours(24);

    public static bool TryReadShortId(byte[] raw, out uint id)
    {
        id = 0;
        if (raw.Length < HeaderSize || raw[0] != Fsq.Version || raw[1] != TypeQuery)
            return false;
        id = Fsq.ReadU32(raw, 2);
        return true;
    }

    private static byte[] MessageKey(byte[] chain) => Fsq.Expand(chain, "message", 44);

    private static byte[] Advance(byte[] chain)
    {
        var next = Fsq.Expand(chain, "chain", 32);
        Fsq.Wipe(chain);
        return next;
    }

    private byte[] Aad(byte[] header, byte dir) => Fsq.Concat(Fsq.Label, header, _id, new[] { dir });

    public string Encrypt(string text, byte flags)
    {
        lock (_lock)
        {
            var header = new byte[HeaderSize];
            header[0] = Fsq.Version;
            header[1] = TypeQuery;
            Buffer.BlockCopy(_id, 0, header, 2, 4);
            Fsq.WriteU32(header, 6, _sendCounter);
            var mk = MessageKey(_sendChain);
            _sendChain = Advance(_sendChain);
            _sendCounter++;
            var plain = Fsq.Pad(Fsq.Utf8(text), flags);
            var ct = Fsq.GcmEncrypt(Fsq.Slice(mk, 0, 32), Fsq.Slice(mk, 32, 12), plain, Aad(header, _sendDir));
            Fsq.Wipe(mk);
            Fsq.Wipe(plain);
            return Fsq.Prefix + Fsq.B64(Fsq.Concat(header, ct));
        }
    }

    public Plain Decrypt(byte[] raw)
    {
        if (raw.Length < HeaderSize + Fsq.TagSize + 3 || !TryReadShortId(raw, out var sid) || sid != ShortId)
            return Plain.Fail(FsqError.Malformed);
        uint counter = Fsq.ReadU32(raw, 6);
        var header = Fsq.Slice(raw, 0, HeaderSize);
        var body = Fsq.Slice(raw, HeaderSize, raw.Length - HeaderSize);
        byte dir = (byte)(1 - _sendDir);
        lock (_lock)
        {
            byte[] keyNonce;
            byte[]? nextChain = null;
            uint newNext = _recvNext;
            var newSkips = new List<KeyValuePair<uint, byte[]>>();
            if (counter < _recvNext)
            {
                if (!_skipped.TryGetValue(counter, out keyNonce!))
                    return Plain.Fail(FsqError.Replayed);
            }
            else
            {
                if (counter - _recvNext > MaxSkip)
                    return Plain.Fail(FsqError.TooFarAhead);
                var chain = (byte[])_recvChain.Clone();
                for (uint c = _recvNext; c < counter; c++)
                {
                    newSkips.Add(new KeyValuePair<uint, byte[]>(c, MessageKey(chain)));
                    chain = Advance(chain);
                }
                keyNonce = MessageKey(chain);
                nextChain = Advance(chain);
                newNext = counter + 1;
            }
            var plain = Fsq.GcmDecrypt(Fsq.Slice(keyNonce, 0, 32), Fsq.Slice(keyNonce, 32, 12), body, Aad(header, dir));
            if (plain == null)
                return Plain.Fail(FsqError.Forged);
            if (nextChain != null)
            {
                Fsq.Wipe(_recvChain);
                _recvChain = nextChain;
                Gaps.Open(_recvNext, counter, DateTime.UtcNow);
                _recvNext = newNext;
                foreach (var kv in newSkips)
                    _skipped[kv.Key] = kv.Value;
                while (_skipped.Count > MaxSkip)
                {
                    var oldest = _skipped.Keys.Min();
                    Fsq.Wipe(_skipped[oldest]);
                    _skipped.Remove(oldest);
                }
            }
            else
            {
                Fsq.Wipe(_skipped[counter]);
                _skipped.Remove(counter);
                Gaps.Close(counter);
            }
            if (!Fsq.TryUnpad(plain, out var flags, out var text))
                return Plain.Fail(FsqError.Malformed);
            Fsq.Wipe(plain);
            return new Plain(Fsq.DecodeText(text), flags);
        }
    }

    public void Wipe()
    {
        lock (_lock)
        {
            Fsq.Wipe(_sendChain);
            Fsq.Wipe(_recvChain);
            foreach (var v in _skipped.Values)
                Fsq.Wipe(v);
            _skipped.Clear();
        }
    }
}

/// <summary>
/// The Blowfish² handshake (signed ephemeral ECDH), optionally hybrid with ML-KEM-768 as in cpIRC:
/// <code>
/// A → B  FSQ_PQ 1 sid i/n piece …  FSQ_INIT 1 sid ephA idA [pq=n]
/// B → A  FSQ_PQ 1 sid i/m piece …  FSQ_RESP 1 sid ephB idB sigB [pq=m]
/// A → B  FSQ_FIN 1 sid sigA
/// TH = SHA-256(L | "handshake" | sid | ephA | idA | ephB | idB [| "pq" | SHA-256(ek) | SHA-256(ct)])
/// keys = HKDF(ECDH [| ML-KEM secret], salt = TH)
/// </code>
/// </summary>
public sealed class Handshake
{
    /// <summary>Base64 characters per FSQ_PQ piece (cpIRC uses the same).</summary>
    public const int PieceChars = 380;

    private readonly Identity _me;
    private readonly Ephemeral _eph = new();
    private MlKem768? _kem;               // initiator: our ML-KEM key pair
    private byte[]? _ek, _ct, _pqSecret;
    private byte[]? _th;
    private byte[]? _shared;

    private Handshake(Identity me, byte[] sid, bool initiator)
    {
        _me = me;
        SessionId = sid;
        Initiator = initiator;
    }

    public byte[] SessionId { get; }
    public bool Initiator { get; }
    public byte[]? PeerIdentity { get; private set; }
    public DateTime Started { get; } = DateTime.UtcNow;
    /// <summary>We offered ML-KEM (initiator).</summary>
    public bool OfferedPostQuantum => _kem != null;
    /// <summary>The handshake includes ML-KEM.</summary>
    public bool PostQuantum => _pqSecret != null;

    public static Handshake Start(Identity me, out string init) => Start(me, false, out init, out _);

    /// <summary>A: starts; with <paramref name="offerPostQuantum"/>, <paramref name="pqLines"/> must be sent before the INIT.</summary>
    public static Handshake Start(Identity me, bool offerPostQuantum, out string init, out List<string> pqLines)
    {
        var hs = new Handshake(me, Fsq.Random(16), true);
        var sid = Fsq.B64(hs.SessionId);
        init = $"FSQ_INIT {Fsq.Version} {sid} {Fsq.B64(hs._eph.PublicKey)} {Fsq.B64(me.PublicKey)}";
        pqLines = new List<string>();
        if (offerPostQuantum)
        {
            hs._kem = MlKem768.Generate();
            hs._ek = hs._kem.EncapsulationKey;
            pqLines = Pieces(sid, hs._ek);
            init += $" pq={pqLines.Count}";
        }
        return hs;
    }

    /// <summary>"FSQ_PQ 1 &lt;sid&gt; &lt;i&gt;/&lt;n&gt; &lt;base64 piece&gt;" lines carrying <paramref name="data"/>.</summary>
    public static List<string> Pieces(string sid, byte[] data)
    {
        var b64 = Fsq.B64(data);
        int n = (b64.Length + PieceChars - 1) / PieceChars;
        var lines = new List<string>(n);
        for (int i = 0; i < n; i++)
            lines.Add($"FSQ_PQ {Fsq.Version} {sid} {i + 1}/{n} {b64.Substring(i * PieceChars, Math.Min(PieceChars, b64.Length - i * PieceChars))}");
        return lines;
    }

    /// <summary>The number of FSQ_PQ pieces announced by "pq=n" at <paramref name="index"/> (0 = none).</summary>
    public static int AnnouncedPieces(string[] parts, int index) =>
        parts.Length > index && parts[index].StartsWith("pq=", StringComparison.Ordinal)
        && int.TryParse(parts[index].Substring(3), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n)
        && n > 0 && n < 20 ? n : 0;

    public static Handshake? Respond(Identity me, string[] parts, out string? resp) => Respond(me, parts, null, out resp, out _);

    /// <summary>B: answers an FSQ_INIT; hybrid when <paramref name="peerEk"/> (A's ML-KEM key from its pieces) is given.</summary>
    public static Handshake? Respond(Identity me, string[] parts, byte[]? peerEk, out string? resp, out List<string> pqLines)
    {
        resp = null;
        pqLines = new List<string>();
        if (parts.Length < 5 || parts[1] != "1")
            return null;
        var sid = Fsq.FromB64(parts[2]);
        var ephA = Fsq.FromB64(parts[3]);
        var idA = Fsq.FromB64(parts[4]);
        if (sid is not { Length: 16 } || ephA is not { Length: 65 } || idA is not { Length: 65 })
            return null;
        var hs = new Handshake(me, sid, false) { PeerIdentity = idA };
        hs._shared = hs._eph.Agree(ephA);
        if (hs._shared == null)
            return null;
        if (peerEk != null)
        {
            if (MlKem768.Encapsulate(peerEk) is not { } enc)
                return null; // a broken ML-KEM key: the whole INIT is broken
            hs._ek = peerEk;
            hs._ct = enc.Ciphertext;
            hs._pqSecret = enc.Secret;
            pqLines = Pieces(parts[2], enc.Ciphertext);
        }
        hs._th = hs.Transcript(sid, ephA, idA, hs._eph.PublicKey, me.PublicKey);
        var sig = me.Sign(Fsq.Concat(hs._th, Fsq.Utf8("resp")));
        resp = $"FSQ_RESP {Fsq.Version} {parts[2]} {Fsq.B64(hs._eph.PublicKey)} {Fsq.B64(me.PublicKey)} {Fsq.B64(sig)}";
        if (hs.PostQuantum)
            resp += $" pq={pqLines.Count}";
        return hs;
    }

    public Session? Complete(string[] parts, out string? fin) => Complete(parts, null, out fin);

    /// <summary>A: checks FSQ_RESP; <paramref name="peerCt"/> is the ML-KEM ciphertext from its pieces, if any.</summary>
    public Session? Complete(string[] parts, byte[]? peerCt, out string? fin)
    {
        fin = null;
        if (!Initiator || parts.Length < 6 || parts[1] != "1" || Fsq.FromB64(parts[2]) is not { } sid || !Fsq.Equal(sid, SessionId))
            return null;
        var ephB = Fsq.FromB64(parts[3]);
        var idB = Fsq.FromB64(parts[4]);
        var sigB = Fsq.FromB64(parts[5]);
        if (ephB is not { Length: 65 } || idB is not { Length: 65 } || sigB is not { Length: 64 })
            return null;
        if (AnnouncedPieces(parts, 6) > 0)
        {
            // a hybrid answer: we must have offered ML-KEM and have their ciphertext
            if (_kem == null || peerCt == null || _kem.Decapsulate(peerCt) is not { } secret)
                return null;
            _pqSecret = secret;
            _ct = peerCt;
        }
        else
        {
            _ek = null; // classic answer: no ML-KEM in the transcript
        }
        _th = Transcript(SessionId, _eph.PublicKey, _me.PublicKey, ephB, idB);
        if (!Identity.Verify(idB, Fsq.Concat(_th, Fsq.Utf8("resp")), sigB))
            return null;
        _shared = _eph.Agree(ephB);
        if (_shared == null)
            return null;
        PeerIdentity = idB;
        var sigA = _me.Sign(Fsq.Concat(_th, Fsq.Utf8("fin")));
        fin = $"FSQ_FIN {Fsq.Version} {Fsq.B64(SessionId)} {Fsq.B64(sigA)}";
        return MakeSession();
    }

    public Session? Finish(string[] parts)
    {
        if (Initiator || _th == null || parts.Length < 4 || parts[1] != "1" || Fsq.FromB64(parts[2]) is not { } sid || !Fsq.Equal(sid, SessionId))
            return null;
        var sigA = Fsq.FromB64(parts[3]);
        if (sigA is not { Length: 64 } || !Identity.Verify(PeerIdentity!, Fsq.Concat(_th, Fsq.Utf8("fin")), sigA))
            return null;
        return MakeSession();
    }

    private byte[] Transcript(byte[] sid, byte[] ephA, byte[] idA, byte[] ephB, byte[] idB)
    {
        var classic = Fsq.Concat(Fsq.Label, Fsq.Utf8("handshake"), sid, ephA, idA, ephB, idB);
        return _pqSecret == null
            ? Fsq.Sha256(classic)
            : Fsq.Sha256(Fsq.Concat(classic, Fsq.Utf8("pq"), Fsq.Sha256(_ek!), Fsq.Sha256(_ct!)));
    }

    private Session MakeSession()
    {
        var ikm = _pqSecret == null ? _shared! : Fsq.Concat(_shared!, _pqSecret);
        var prk = Fsq.Extract(_th!, ikm);
        var ab = Fsq.Expand(prk, "a->b", 32);
        var ba = Fsq.Expand(prk, "b->a", 32);
        bool pq = _pqSecret != null;
        Fsq.Wipe(prk);
        Fsq.Wipe(ikm);
        Fsq.Wipe(_shared);
        Fsq.Wipe(_pqSecret);
        _kem?.Wipe();
        return Initiator
            ? new Session(SessionId, ab, ba, true, PeerIdentity!) { PostQuantum = pq }
            : new Session(SessionId, ba, ab, false, PeerIdentity!) { PostQuantum = pq };
    }
}

/// <summary>
/// Blowfish² channels with a shared "fsq:" key: AES-256-GCM over the channel name, the sender's nick and a per-sender
/// counter. Wire: "+FSQ " base64(0x01 'C' counter:8 nonce:12 || ct || tag).
/// </summary>
public static class Channel
{
    public const int HeaderSize = 22;
    private const byte TypeChannel = (byte)'C';
    public const int PassphraseIterations = 600000;
    private static readonly Dictionary<string, byte[]> Cache = new(StringComparer.Ordinal);

    public static string NewKeyText() => Convert.ToBase64String(Fsq.Random(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[]? RawKey(string keyText)
    {
        if (keyText.Length != 43)
            return null;
        var b = Fsq.FromB64(keyText.Replace('-', '+').Replace('_', '/') + "=");
        return b is { Length: 32 } ? b : null;
    }

    /// <summary>The AES key for a channel from the key text after "fsq:" (a random key, or a passphrase via PBKDF2).</summary>
    public static byte[] DeriveKey(string keyText, string channel)
    {
        var chan = channel.ToLowerInvariant();
        var keyBytes = Fsq.Utf8(keyText);
        var cacheId = Fsq.B64(Fsq.Sha256(Fsq.Concat(keyBytes, new byte[] { 0 }, Fsq.Utf8(chan))));
        lock (Cache)
        {
            if (Cache.TryGetValue(cacheId, out var cached))
                return cached;
        }
        var ikm = RawKey(keyText) ?? Fsq.Pbkdf2Sha256(keyBytes, Fsq.Concat(Fsq.Label, Fsq.Utf8("channel passphrase|"), Fsq.Utf8(chan)), PassphraseIterations, 32);
        var prk = Fsq.Extract(Fsq.Label, ikm);
        var key = Fsq.Expand(prk, "channel|" + chan, 32);
        Fsq.Wipe(ikm);
        Fsq.Wipe(prk);
        lock (Cache)
        {
            if (Cache.Count > 64)
                Cache.Clear();
            Cache[cacheId] = key;
        }
        return key;
    }

    private static byte[] Aad(byte[] header, string channel, string sender) =>
        Fsq.Concat(Fsq.Label, header, Fsq.Utf8(channel.ToLowerInvariant()), new byte[] { 0 }, Fsq.Utf8(sender.ToLowerInvariant()));

    public static string Encrypt(byte[] key, string channel, string sender, ulong counter, string text, byte flags)
    {
        var header = new byte[HeaderSize];
        header[0] = Fsq.Version;
        header[1] = TypeChannel;
        Fsq.WriteU64(header, 2, counter);
        Buffer.BlockCopy(Fsq.Random(Fsq.NonceSize), 0, header, 10, Fsq.NonceSize);
        var plain = Fsq.Pad(Fsq.Utf8(text), flags);
        var ct = Fsq.GcmEncrypt(key, Fsq.Slice(header, 10, Fsq.NonceSize), plain, Aad(header, channel, sender));
        Fsq.Wipe(plain);
        return Fsq.Prefix + Fsq.B64(Fsq.Concat(header, ct));
    }

    public static bool IsChannelMessage(byte[] raw) => raw.Length >= 2 && raw[0] == Fsq.Version && raw[1] == TypeChannel;

    public static Plain Decrypt(byte[] key, string channel, string sender, byte[] raw, out ulong counter)
    {
        counter = 0;
        if (raw.Length < HeaderSize + Fsq.TagSize + 3 || !IsChannelMessage(raw))
            return Plain.Fail(FsqError.Malformed);
        counter = Fsq.ReadU64(raw, 2);
        var header = Fsq.Slice(raw, 0, HeaderSize);
        var plain = Fsq.GcmDecrypt(key, Fsq.Slice(raw, 10, Fsq.NonceSize), Fsq.Slice(raw, HeaderSize, raw.Length - HeaderSize), Aad(header, channel, sender));
        if (plain == null)
            return Plain.Fail(FsqError.Forged);
        if (!Fsq.TryUnpad(plain, out var flags, out var text))
            return Plain.Fail(FsqError.Malformed);
        return new Plain(Fsq.DecodeText(text), flags);
    }
}
