using System;
using System.Collections.Generic;
using System.Linq;

namespace Fish2;

/// <summary>
/// Blowfish² group channels (key text "fsq:group"), as in cpIRC (docs/FishSquared.md): every member has an outbound
/// session per channel (a hash-chain ratchet plus a signing key) and hands it to each other member over their
/// Blowfish² query session. Lines are encrypted with the next key of the sender's chain and signed with the sender's
/// session key, so members cannot write as each other.
/// Wire: "+FSQ " base64(header || ciphertext || tag || signature), header = 0x01 'G' sid:8 index:4.
/// </summary>
public static class Group
{
    public const string KeyText = "group";
    public const byte TypeGroup = (byte)'G';
    public const int HeaderSize = 14;
    public const int SignatureSize = 64;
    /// <summary>Header plus signature: what a line carries besides the padded text and the tag.</summary>
    public const int Overhead = HeaderSize + SignatureSize;
    public const int MaxSkip = 2000;
    public const int MaxSkippedKeys = 200;

    public static bool IsGroupMessage(byte[] raw) => raw.Length >= 2 && raw[0] == Fsq.Version && raw[1] == TypeGroup;

    public static bool TryReadSessionId(byte[] raw, out string sid)
    {
        sid = "";
        if (raw.Length < HeaderSize + Fsq.TagSize + SignatureSize || !IsGroupMessage(raw))
            return false;
        sid = Fsq.B64(Fsq.Slice(raw, 2, 8));
        return true;
    }

    internal static byte[] MessageKey(byte[] chain) => Fsq.Expand(chain, "group message", 44);

    internal static byte[] NextChain(byte[] chain) => Fsq.Expand(chain, "group chain", 32);

    internal static byte[] Aad(byte[] header, string channel, string sender) =>
        Fsq.Concat(Fsq.Label, header, Fsq.Utf8(channel.ToLowerInvariant()), new byte[] { 0 }, Fsq.Utf8(sender.ToLowerInvariant()));

    internal static byte[] SignedPart(byte[] headerCtTag) => Fsq.Concat(Fsq.Label, Fsq.Utf8("group"), headerCtTag);
}

/// <summary>Our sending side for one channel.</summary>
public sealed class OutboundGroup
{
    private readonly Identity _sign = Identity.Create();
    private byte[] _chain = Fsq.Random(32);
    private (uint Index, byte[] Chain)? _owedFrom;
    private readonly HashSet<string> _owed = new(StringComparer.Ordinal);

    public byte[] SessionId { get; } = Fsq.Random(8);
    public string Sid => Fsq.B64(SessionId);
    public uint Index { get; private set; }
    public DateTime Created { get; } = DateTime.UtcNow;
    public byte[] SigningPublicKey => _sign.PublicKey;
    /// <summary>Case-folded nicks this session was handed to.</summary>
    public HashSet<string> SharedWith { get; } = new(StringComparer.Ordinal);
    /// <summary>Someone who had the key left: a new session before the next line.</summary>
    public bool Stale { get; set; }

    public bool WantsRotation => Stale || Index >= 500 || DateTime.UtcNow - Created > TimeSpan.FromDays(7);

    /// <summary>The next line goes out while these members cannot get the key yet: keep the chain from here for them.</summary>
    public void Owe(IEnumerable<string> members)
    {
        foreach (var m in members)
        {
            if (_owedFrom == null)
                _owedFrom = (Index, (byte[])_chain.Clone());
            _owed.Add(m);
        }
    }

    public void ForgetOwed(string member)
    {
        if (_owed.Remove(member) && _owed.Count == 0)
            WipeOwed();
    }

    private void WipeOwed()
    {
        if (_owedFrom is { } o)
            Fsq.Wipe(o.Chain);
        _owedFrom = null;
        _owed.Clear();
    }

    /// <summary>"gkey &lt;channel&gt; &lt;sid&gt; &lt;index&gt; &lt;chain&gt; &lt;signing key&gt;" for <paramref name="member"/>.</summary>
    public string ShareText(string channel, string member)
    {
        var (index, chain) = _owed.Contains(member) && _owedFrom is { } o ? o : (Index, _chain);
        var text = $"gkey {channel} {Sid} {index.ToString(System.Globalization.CultureInfo.InvariantCulture)} {Fsq.B64(chain)} {Fsq.B64(SigningPublicKey)}";
        ForgetOwed(member);
        return text;
    }

    public string Encrypt(string channel, string sender, string text, byte flags)
    {
        var header = new byte[Group.HeaderSize];
        header[0] = Fsq.Version;
        header[1] = Group.TypeGroup;
        Buffer.BlockCopy(SessionId, 0, header, 2, 8);
        Fsq.WriteU32(header, 10, Index);

        var mk = Group.MessageKey(_chain);
        var next = Group.NextChain(_chain);
        Fsq.Wipe(_chain);
        _chain = next;
        Index++;

        var plain = Fsq.Pad(Fsq.Utf8(text), flags);
        var ct = Fsq.GcmEncrypt(Fsq.Slice(mk, 0, 32), Fsq.Slice(mk, 32, 12), plain, Group.Aad(header, channel, sender));
        Fsq.Wipe(mk);
        Fsq.Wipe(plain);
        var body = Fsq.Concat(header, ct);
        var sig = _sign.Sign(Group.SignedPart(body));
        return Fsq.Prefix + Fsq.B64(Fsq.Concat(body, sig));
    }

    public void Wipe()
    {
        Fsq.Wipe(_chain);
        WipeOwed();
    }
}

/// <summary>Another member's sending session as we received it: the chain at the next unread index.</summary>
public sealed class InboundGroup
{
    private byte[] _chain;
    private readonly Dictionary<uint, byte[]> _skipped = new();

    public string Sender { get; }
    public string Channel { get; }
    public string Sid { get; }
    public uint Index { get; private set; }
    public byte[] SigningKey { get; }
    /// <summary>The earliest index this session could read when we got it.</summary>
    public uint FirstIndex { get; }
    public Gaps Gaps { get; } = new();

    private InboundGroup(string sender, string channel, string sid, uint index, byte[] chain, byte[] signingKey)
    {
        Sender = sender;
        Channel = channel;
        Sid = sid;
        Index = index;
        FirstIndex = index;
        _chain = chain;
        SigningKey = signingKey;
    }

    public static InboundGroup? FromShare(string sender, string text)
    {
        var p = text.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        if (p.Length != 6 || p[0] != "gkey"
            || !uint.TryParse(p[3], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var index))
            return null;
        var sid = Fsq.FromB64(p[2]);
        var chain = Fsq.FromB64(p[4]);
        var sign = Fsq.FromB64(p[5]);
        if (sid is not { Length: 8 } || chain is not { Length: 32 } || sign is not { Length: 65 } || sign[0] != 4)
            return null;
        return new InboundGroup(sender, p[1], p[2], index, chain, sign);
    }

    /// <summary>Checks the sender's signature, then decrypts (moving the chain on, keeping keys for skipped lines).</summary>
    public Plain Decrypt(string channel, string sender, byte[] raw)
    {
        if (raw.Length < Group.HeaderSize + Fsq.TagSize + Group.SignatureSize)
            return Plain.Fail(FsqError.Malformed);
        var signed = Fsq.Slice(raw, 0, raw.Length - Group.SignatureSize);
        var sig = Fsq.Slice(raw, raw.Length - Group.SignatureSize, Group.SignatureSize);
        if (!Identity.Verify(SigningKey, Group.SignedPart(signed), sig))
            return Plain.Fail(FsqError.Forged);
        uint index = Fsq.ReadU32(raw, 10);
        if (_skipped.TryGetValue(index, out var kept))
        {
            var r = DecryptWith(kept, signed, channel, sender);
            if (r.Ok)
            {
                _skipped.Remove(index);
                Fsq.Wipe(kept);
                Gaps.Close(index);
            }
            return r;
        }
        if (index < Index)
            return Plain.Fail(index < FirstIndex ? FsqError.UnknownSession : FsqError.Replayed);
        if (index - Index > Group.MaxSkip)
            return Plain.Fail(FsqError.TooFarAhead);
        // work on a copy: nothing changes unless the line decrypts
        var chain = (byte[])_chain.Clone();
        var skipped = new List<KeyValuePair<uint, byte[]>>();
        for (uint i = Index; i < index; i++)
        {
            skipped.Add(new KeyValuePair<uint, byte[]>(i, Group.MessageKey(chain)));
            var nx = Group.NextChain(chain);
            Fsq.Wipe(chain);
            chain = nx;
        }
        var mk = Group.MessageKey(chain);
        var result = DecryptWith(mk, signed, channel, sender);
        Fsq.Wipe(mk);
        if (!result.Ok)
        {
            Fsq.Wipe(chain);
            foreach (var kv in skipped)
                Fsq.Wipe(kv.Value);
            return result;
        }
        var next = Group.NextChain(chain);
        Fsq.Wipe(chain);
        Fsq.Wipe(_chain);
        _chain = next;
        Gaps.Open(Index, index, DateTime.UtcNow);
        Index = index + 1;
        foreach (var kv in skipped.Skip(Math.Max(0, skipped.Count - Group.MaxSkippedKeys)))
            _skipped[kv.Key] = kv.Value;
        while (_skipped.Count > Group.MaxSkippedKeys)
        {
            var oldest = _skipped.Keys.Min();
            Fsq.Wipe(_skipped[oldest]);
            _skipped.Remove(oldest);
        }
        return result;
    }

    private static Plain DecryptWith(byte[] mk, byte[] signed, string channel, string sender)
    {
        var header = Fsq.Slice(signed, 0, Group.HeaderSize);
        var body = Fsq.Slice(signed, Group.HeaderSize, signed.Length - Group.HeaderSize);
        var plain = Fsq.GcmDecrypt(Fsq.Slice(mk, 0, 32), Fsq.Slice(mk, 32, 12), body, Group.Aad(header, channel, sender));
        if (plain == null)
            return Plain.Fail(FsqError.Forged);
        if (!Fsq.TryUnpad(plain, out var flags, out var text))
            return Plain.Fail(FsqError.Malformed);
        Fsq.Wipe(plain);
        return new Plain(Fsq.DecodeText(text), flags);
    }

    public void Wipe()
    {
        Fsq.Wipe(_chain);
        foreach (var k in _skipped.Values)
            Fsq.Wipe(k);
        _skipped.Clear();
    }
}
