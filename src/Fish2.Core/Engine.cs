using System;
using System.Collections.Generic;
using System.Linq;

namespace Fish2;

/// <summary>What the engine needs from the IRC client (one instance per server connection).</summary>
public interface IEngineHost
{
    /// <summary>Network name for pins (as FiSH 10 uses it: the network's name, or the server).</summary>
    string Network { get; }
    string MyNick { get; }
    bool IsChannel(string target);
    /// <summary>Sends a raw line to the server (it comes back through <see cref="Engine.Outgoing"/>).</summary>
    void SendRaw(string line);
    /// <summary>A status line for the user in the window of <paramref name="target"/> (a nick or channel).</summary>
    void Info(string target, string text);
    /// <summary>
    /// True when FiSH 10 (hooked below the client) would encrypt this line, so a Blowfish² line must carry FiSH's
    /// plain prefix to go out unchanged.
    /// </summary>
    bool FishWouldEncrypt(string command, string target);
    /// <summary>FiSH 10's plain prefix ("+p " by default).</summary>
    string PlainPrefix { get; }
    /// <summary>Shows a raw incoming line as if the server had sent it (a group line that waited for its key).</summary>
    void ShowIncoming(string rawLine);
    /// <summary>Where received DCC files go.</summary>
    string DownloadFolder { get; }
    /// <summary>The address to give others for DCC we listen on; null = none (passive offers only).</summary>
    System.Net.IPAddress? DccAddress { get; }
    /// <summary>The port to listen on for DCC (0 = any free port).</summary>
    int DccPort { get; }
}

/// <summary>Where identities, pins, verifications and channel keys are kept.</summary>
public interface IEngineStore
{
    string? Get(string key);
    void Set(string key, string? value);
}

/// <summary>
/// Blowfish² at the level of raw IRC lines: decrypts incoming "+FSQ" lines and answers handshakes; encrypts outgoing
/// messages to nicks with a session and to channels with an "fsq:" key or in "fsq:group" mode. Same rules as cpIRC
/// (docs/FishSquared.md), including ML-KEM-768 hybrid handshakes and group channels.
/// </summary>
public sealed partial class Engine
{
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan HelloInterval = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan ChannelWindow = TimeSpan.FromHours(1);

    /// <summary>Put after decrypted text, so Blowfish² lines are recognisable (green superscript two); after, not before, so scripts still see the first word. Empty = no mark.</summary>
    public string Mark { get; set; } = " \u000303²\u000f";

    private readonly IEngineHost _h;
    private readonly IEngineStore _store;
    private Identity? _identity;
    private readonly Dictionary<string, List<Session>> _sessions = new();
    private readonly Dictionary<string, Handshake> _handshakes = new();
    private readonly Dictionary<string, DateTime> _helloSent = new();
    private readonly Dictionary<string, DateTime> _resetSent = new();
    private readonly Dictionary<string, byte[]> _pendingIdentity = new();
    private readonly Dictionary<string, ulong> _channelLast = new();
    /// <summary>Our own encrypted lines, to show the plain text when the server echoes them (echo-message, bouncers).</summary>
    private readonly Dictionary<string, string> _sentPlain = new();
    private readonly Queue<string> _sentOrder = new();
    private ulong _channelCounter;

    public Engine(IEngineHost host, IEngineStore store)
    {
        _h = host;
        _store = store;
        Dcc = new DccTransfers(host, SendControl);
    }

    /// <summary>Blowfish²-encrypted DCC file transfers with this connection's contacts.</summary>
    public DccTransfers Dcc { get; }

    // ---------------- names and storage ----------------

    /// <summary>RFC 1459 case folding (what most networks use).</summary>
    public static string Fold(string s)
    {
        var c = s.ToLowerInvariant().ToCharArray();
        for (int i = 0; i < c.Length; i++)
        {
            c[i] = c[i] switch { '[' => '{', ']' => '}', '\\' => '|', '~' => '^', _ => c[i] };
        }
        return new string(c);
    }

    private string Key(string kind, string nick) => kind + "|" + _h.Network.ToLowerInvariant() + "|" + Fold(nick);

    public Identity Identity
    {
        get
        {
            if (_identity != null)
                return _identity;
            if (_store.Get("identity") is { } stored && Fsq.FromB64(stored) is { Length: 32 } scalar)
                return _identity = Identity.Import(scalar);
            _identity = Identity.Create();
            _store.Set("identity", Fsq.B64(_identity.ExportPrivate()));
            return _identity;
        }
    }

    private byte[]? Pin(string nick) => _store.Get(Key("pin", nick)) is { } v ? Fsq.FromB64(v) : null;

    public string? SafetyNumber(string nick) => Pin(nick) is { } pin ? Identity.SafetyNumber(Identity.PublicKey, pin) : null;

    public bool IsVerified(string nick) => SafetyNumber(nick) is { } sn && _store.Get(Key("verified", nick)) == sn;

    public void SetVerified(string nick, bool verified) => _store.Set(Key("verified", nick), verified ? SafetyNumber(nick) : null);

    public string? ChannelKey(string channel) => _store.Get(Key("chankey", channel));

    /// <summary>Sets the key for a channel ("fsq:..." or just the key text); null removes it.</summary>
    public void SetChannelKey(string channel, string? keyText)
    {
        if (keyText != null && keyText.StartsWith("fsq:", StringComparison.OrdinalIgnoreCase))
            keyText = keyText.Substring(4);
        _store.Set(Key("chankey", channel), string.IsNullOrEmpty(keyText) ? null : keyText);
    }

    public bool HasPendingIdentity(string nick) => _pendingIdentity.ContainsKey(Fold(nick));

    public bool TrustNewIdentity(string nick)
    {
        if (!_pendingIdentity.TryGetValue(Fold(nick), out var id))
            return false;
        _pendingIdentity.Remove(Fold(nick));
        _store.Set(Key("pin", nick), Fsq.B64(id));
        _store.Set(Key("verified", nick), null);
        _h.Info(nick, $"New Blowfish² identity for {nick} trusted. Safety number: {SafetyNumber(nick)} (not verified).");
        Start(nick);
        return true;
    }

    // ---------------- sessions ----------------

    /// <summary>The session to send with (none while the latest one is retired by an FSQ_RESET).</summary>
    public Session? ActiveSession(string nick) =>
        _sessions.TryGetValue(Fold(nick), out var list) && list.Count > 0 && !list[0].Retired ? list[0] : null;

    /// <summary>Gets a session going: starts the handshake if we are the side that starts, else asks them to.</summary>
    public void EnsureSession(string nick)
    {
        if (ActiveSession(nick) != null || HandshakeInProgress(nick) || HasPendingIdentity(nick))
            return;
        if (Initiates(nick))
            Start(nick);
        else
            Offer(nick, force: true);
    }

    private bool HandshakeInProgress(string nick) =>
        _handshakes.TryGetValue(Fold(nick), out var hs) && DateTime.UtcNow - hs.Started < HandshakeTimeout;

    private bool Initiates(string nick) => string.CompareOrdinal(Fold(_h.MyNick), Fold(nick)) < 0;

    /// <summary>Announces Blowfish² support (a CTCP reply, so clients without Blowfish² do not answer it).</summary>
    public void Offer(string nick, bool force = false)
    {
        if (_h.IsChannel(nick))
            return;
        var now = DateTime.UtcNow;
        if (!force && _helloSent.TryGetValue(Fold(nick), out var last) && now - last < HelloInterval)
            return;
        _helloSent[Fold(nick)] = now;
        _h.SendRaw($"NOTICE {nick} :\u0001FSQ HELLO {Fsq.Version}\u0001");
    }

    /// <summary>Starts a handshake (/fsq start).</summary>
    public void Start(string nick)
    {
        if (HasPendingIdentity(nick))
        {
            _h.Info(nick, $"{nick}'s Blowfish² identity changed and is not trusted yet: /fsq trust {nick} (after checking with them).");
            return;
        }
        if (HandshakeInProgress(nick))
            return;
        _handshakes[Fold(nick)] = Handshake.Start(Identity, OfferPostQuantum, out var init, out var pq);
        foreach (var piece in pq)
            _h.SendRaw($"NOTICE {nick} :{piece}");
        _h.SendRaw($"NOTICE {nick} :{init}");
    }

    // ---------------- post-quantum (ML-KEM-768 hybrid) ----------------

    private readonly Dictionary<string, string?[]> _pqPieces = new();

    /// <summary>ML-KEM is offered and accepted unless turned off (/fsq pq off).</summary>
    public bool OfferPostQuantum => _store.Get("pq") != "off";

    public void SetPostQuantum(bool on) => _store.Set("pq", on ? null : "off");

    /// <summary>We had an ML-KEM session with this nick before: a classic handshake from them may be a downgrade.</summary>
    public bool ExpectsPostQuantum(string nick) => _store.Get(Key("pq", nick)) == "1";

    /// <summary>/fsq classic: accept classic handshakes from a nick again (they moved to a client without ML-KEM).</summary>
    public void AllowClassic(string nick)
    {
        _store.Set(Key("pq", nick), null);
        _handshakes.Remove(Fold(nick));
        _h.Info(nick, $"Classic (non-ML-KEM) Blowfish² handshakes with {nick} are allowed again.");
    }

    private void CollectPiece(string nick, string[] parts)
    {
        if (parts.Length < 5 || parts[1] != "1")
            return;
        var slash = parts[3].IndexOf('/');
        if (slash < 1 || !int.TryParse(parts[3].Substring(0, slash), out var i) || !int.TryParse(parts[3].Substring(slash + 1), out var n)
            || n < 1 || n > 19 || i < 1 || i > n)
            return;
        var key = Fold(nick) + " " + parts[2];
        if (!_pqPieces.TryGetValue(key, out var pieces) || pieces.Length != n)
        {
            if (_pqPieces.Count > 50)
                _pqPieces.Clear();
            _pqPieces[key] = pieces = new string?[n];
        }
        pieces[i - 1] = parts[4];
    }

    private byte[]? Assemble(string nick, string sid, int count)
    {
        var key = Fold(nick) + " " + sid;
        if (count == 0 || !_pqPieces.TryGetValue(key, out var pieces))
            return null;
        _pqPieces.Remove(key);
        if (pieces.Length != count || pieces.Any(p => p == null))
            return null;
        return Fsq.FromB64(string.Concat(pieces));
    }

    private void DowngradeWarning(string nick) =>
        _h.Info(nick, $"{nick} answered without ML-KEM (post-quantum), although earlier Blowfish² sessions with {nick} used it. Someone may have stripped it, so no session was made. " +
            $"If {nick} moved to a client without ML-KEM, allow it with /fsq classic {nick}.");

    private void HandleHello(string nick)
    {
        _store.Set(Key("capable", nick), "1");
        if (!_helloSent.ContainsKey(Fold(nick)))
            Offer(nick);
        if (ActiveSession(nick) == null && !HandshakeInProgress(nick) && Initiates(nick))
            Start(nick);
    }

    private void HandleNotice(string nick, string text)
    {
        var parts = text.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        var f = Fold(nick);
        switch (parts[0])
        {
            case "FSQ_INIT":
                {
                    if (HandshakeInProgress(nick) && Initiates(nick))
                        return; // both started: the designated initiator keeps its own
                    if (parts.Length >= 5 && Fsq.FromB64(parts[4]) is { Length: 65 } idA && !CheckPin(nick, idA))
                        return;
                    var ek = OfferPostQuantum && parts.Length >= 3 ? Assemble(nick, parts[2], Handshake.AnnouncedPieces(parts, 5)) : null;
                    if (ek == null && OfferPostQuantum && ExpectsPostQuantum(nick))
                    {
                        DowngradeWarning(nick);
                        return;
                    }
                    var hs = Handshake.Respond(Identity, parts, ek, out var resp, out var pq);
                    if (hs == null)
                    {
                        _h.Info(nick, $"Received a broken Blowfish² handshake from {nick}; ignored.");
                        return;
                    }
                    _handshakes[f] = hs;
                    _store.Set(Key("capable", nick), "1");
                    foreach (var piece in pq)
                        _h.SendRaw($"NOTICE {nick} :{piece}");
                    _h.SendRaw($"NOTICE {nick} :{resp}");
                    return;
                }
            case "FSQ_RESP":
                {
                    if (!_handshakes.TryGetValue(f, out var hs) || !hs.Initiator)
                        return;
                    _handshakes.Remove(f);
                    if (parts.Length >= 5 && Fsq.FromB64(parts[4]) is { Length: 65 } idB && !CheckPin(nick, idB))
                        return;
                    var ct = parts.Length >= 3 ? Assemble(nick, parts[2], Handshake.AnnouncedPieces(parts, 6)) : null;
                    if (hs.OfferedPostQuantum && Handshake.AnnouncedPieces(parts, 6) == 0 && ExpectsPostQuantum(nick))
                    {
                        DowngradeWarning(nick);
                        return;
                    }
                    var session = hs.Complete(parts, ct, out var fin);
                    if (session == null)
                    {
                        _h.Info(nick, $"The Blowfish² answer from {nick} did not verify; no session. Someone may be interfering.");
                        return;
                    }
                    // the session is in place before FSQ_FIN goes out: the other side may answer at once
                    Activate(nick, session, sendFirst: $"NOTICE {nick} :{fin}");
                    return;
                }
            case "FSQ_FIN":
                {
                    if (!_handshakes.TryGetValue(f, out var hs) || hs.Initiator)
                        return;
                    _handshakes.Remove(f);
                    var session = hs.Finish(parts);
                    if (session == null)
                    {
                        _h.Info(nick, $"The Blowfish² handshake with {nick} did not verify; no session.");
                        return;
                    }
                    Activate(nick, session);
                    return;
                }
            case "FSQ_RESET":
                // not authenticated: only retire the session (it still reads; nothing more is sent with it) and
                // run a new signed handshake, so a forged reset never leads to FiSH or plain text
                if (_sessions.TryGetValue(f, out var current) && current.Count > 0)
                    current[0].Retired = true;
                EnsureSession(nick);
                return;
            case "FSQ_PQ":
                CollectPiece(nick, parts);
                return;
        }
    }

    private bool CheckPin(string nick, byte[] identity)
    {
        var pin = Pin(nick);
        if (pin == null || Fsq.Equal(pin, identity))
            return true;
        if (HasPendingIdentity(nick))
            return false;
        _pendingIdentity[Fold(nick)] = identity;
        _h.Info(nick, $"{nick}'s Blowfish² IDENTITY CHANGED. That happens when they reinstall or use another computer, or when someone else uses their nick. " +
            $"Blowfish² with {nick} is paused. Check the new safety number {Identity.SafetyNumber(Identity.PublicKey, identity)} with them another way, then /fsq trust {nick}.");
        return false;
    }

    private void Activate(string nick, Session session, string? sendFirst = null)
    {
        var f = Fold(nick);
        bool renewal = ActiveSession(nick) != null;
        bool firstEver = Pin(nick) == null;
        if (firstEver)
            _store.Set(Key("pin", nick), Fsq.B64(session.PeerIdentity));
        if (session.PostQuantum)
            _store.Set(Key("pq", nick), "1"); // from now on a classic handshake with them is suspicious
        if (!_sessions.TryGetValue(f, out var list))
            _sessions[f] = list = new List<Session>();
        list.Insert(0, session);
        while (list.Count > 2)
        {
            list[list.Count - 1].Wipe();
            list.RemoveAt(list.Count - 1);
        }
        if (sendFirst != null)
            _h.SendRaw(sendFirst); // FSQ_FIN before anything sent with the new session
        SendHeld(nick);
        ShareGroupKeysWith(nick, fresh: !renewal);
        if (renewal)
            return;
        var sn = SafetyNumber(nick);
        _h.Info(nick, firstEver
            ? $"Blowfish² session with {nick} established (authenticated, forward secret{(session.PostQuantum ? ", post-quantum ML-KEM" : "")}). New contact; safety number: {sn}. Compare it with {nick} another way, then /fsq verify {nick}."
            : $"Blowfish² session with {nick} established{(session.PostQuantum ? " (post-quantum)" : "")}{(IsVerified(nick) ? " (safety number verified)" : $". Safety number: {sn} (not verified)")}.");
    }

    private void Drop(string nick)
    {
        var f = Fold(nick);
        if (_sessions.TryGetValue(f, out var list))
        {
            foreach (var s in list)
                s.Wipe();
            _sessions.Remove(f);
        }
        _handshakes.Remove(f);
    }

    private void RequestReset(string nick)
    {
        var now = DateTime.UtcNow;
        if (_resetSent.TryGetValue(Fold(nick), out var last) && now - last < HelloInterval)
            return;
        _resetSent[Fold(nick)] = now;
        _h.SendRaw($"NOTICE {nick} :FSQ_RESET {Fsq.Version}");
        if (Initiates(nick) && !HandshakeInProgress(nick))
            Start(nick);
    }

    /// <summary>Connection (re)started: sessions do not survive it.</summary>
    public void Reset()
    {
        foreach (var list in _sessions.Values)
            foreach (var s in list)
                s.Wipe();
        _sessions.Clear();
        _handshakes.Clear();
        _helloSent.Clear();
        _resetSent.Clear();
        _channelLast.Clear();
        _parts.Clear();
        _fallback.Clear();
        _sas.Clear();
        _pqPieces.Clear();
        ResetGroups();
    }

    // ---------------- incoming lines ----------------

    /// <summary>A line from the server: returned changed (decrypted), unchanged, or null to hide it.</summary>
    public string? Incoming(string raw)
    {
        var line = IrcLine.Parse(raw);
        switch (line.Command)
        {
            case "001":
                Reset();
                return raw;
            case "QUIT":
                TrackMembers(line);
                Drop(line.Nick);
                _helloSent.Remove(Fold(line.Nick));
                return raw;
            case "NICK":
                Move(line.Nick, line.Param(0));
                RenameMember(line.Nick, line.Param(0));
                return raw;
            case "353":
            case "JOIN":
            case "PART":
            case "KICK":
                TrackMembers(line);
                return raw;
            case "PRIVMSG":
            case "NOTICE":
                break;
            default:
                return raw;
        }
        var from = line.Nick;
        var target = line.Param(0);
        var text = line.Trailing;
        if (line.Params.Count < 2 || from.Length == 0)
            return raw;
        bool notice = line.Command == "NOTICE";
        if (notice && text == $"\u0001FSQ HELLO {Fsq.Version}\u0001")
        {
            HandleHello(from);
            return null;
        }
        if (notice && text.StartsWith("FSQ_", StringComparison.Ordinal))
        {
            if (!Fold(from).Equals(Fold(_h.MyNick)))
                HandleNotice(from, text);
            return null;
        }
        if (notice && (text.StartsWith("DH1080_INIT", StringComparison.Ordinal) || text.StartsWith("DH1080_FINISH", StringComparison.Ordinal)))
            Offer(from); // FiSH key exchange with someone: tell them we can do Blowfish² as well
        if (!text.StartsWith(Fsq.Prefix, StringComparison.Ordinal))
            return raw;

        var body = text.Substring(Fsq.Prefix.Length).Trim();
        // our own line coming back (echo-message, a bouncer): show what we sent
        if (Fold(from) == Fold(_h.MyNick) && _sentPlain.TryGetValue(body, out var mine))
        {
            line.Params[line.Params.Count - 1] = mine;
            return line.ToString();
        }
        var (shown, action, control) = Decrypt(line, from, _h.IsChannel(target) ? target : null, body);
        if (control)
            return null;
        line.Params[line.Params.Count - 1] = action ? "\u0001ACTION " + shown + "\u0001" : shown;
        return line.ToString();
    }

    private (string Text, bool Action, bool Control) Decrypt(IrcLine line, string from, string? channel, string body)
    {
        var raw = Fsq.FromB64(body);
        if (raw == null)
            return (Failed(body, "not valid Blowfish²"), false, false);
        if (channel != null)
        {
            if (Group.IsGroupMessage(raw))
                return DecryptGroup(line, channel, body, raw);
            if (ChannelKey(channel) is not { } keyText || keyText == Group.KeyText)
                return (Failed(body, "no fsq: key for this channel (/fsq key " + channel + " fsq:...)"), false, false);
            var cp = Channel.Decrypt(Channel.DeriveKey(keyText, channel), channel, from, raw, out var counter);
            if (!cp.Ok)
                return (Failed(body, cp.Error == FsqError.Forged ? "does not verify: wrong key, altered, or not really from " + from : "damaged message"), false, false);
            var id = Fold(channel) + " " + Fold(from);
            if (_channelLast.TryGetValue(id, out var last))
            {
                if (counter <= last)
                    return (Failed(body, "an old message sent again (replay), ignored"), false, false);
            }
            else
            {
                var sent = DateTimeOffset.FromUnixTimeMilliseconds((long)(counter / 1000));
                if ((DateTimeOffset.UtcNow - sent).Duration() > ChannelWindow)
                    return (Failed(body, "too old (or the sender's clock is far off): possible replay"), false, false);
            }
            _channelLast[id] = counter;
            // channel counters are clock times, so only the part numbers of split lines can show a loss
            TrackParts(channel, from, cp, checkMiddle: true);
            return (cp.Text + Mark, cp.IsAction, false);
        }
        if (!Session.TryReadShortId(raw, out var sid))
            return (Failed(body, "not a Blowfish² query message"), false, false);
        var f = Fold(from);
        var session = _sessions.TryGetValue(f, out var list) ? list.FirstOrDefault(s => s.ShortId == sid) : null;
        if (session == null)
        {
            RequestReset(from);
            return (Failed(body, HasPendingIdentity(from)
                ? $"{from}'s identity changed; /fsq trust {from} after checking"
                : "no session (one side restarted); setting up a new one, ask them to repeat"), false, false);
        }
        var p = session.Decrypt(raw);
        if (!p.Ok)
        {
            return (Failed(body, p.Error switch
            {
                FsqError.Replayed => "an old message sent again (replay), ignored",
                FsqError.Forged => "the message was altered or forged",
                FsqError.TooFarAhead => "too many messages lost",
                _ => "damaged message",
            }), false, false);
        }
        if (list!.Count > 1 && ReferenceEquals(session, list[0]))
        {
            foreach (var old in list.Skip(1))
                old.Wipe();
            list.RemoveRange(1, list.Count - 1);
        }
        if (p.IsControl)
        {
            HandleControl(from, p.Text);
            return (p.Text, false, true);
        }
        TrackParts(from, from, p, checkMiddle: false);
        return (p.Text + Mark, p.IsAction, false);
    }

    private void HandleControl(string from, string text)
    {
        var parts = text.Split(new[] { ' ' }, 3);
        if (parts.Length == 3 && parts[0] == "rekey" && _h.IsChannel(parts[1]))
        {
            _h.Info(parts[1], $"{from} sent a new key for {parts[1]} through Blowfish². To use it: /fsq key {parts[1]} {parts[2]}");
        }
        else if (parts.Length >= 2 && parts[0] is "gkey" or "gkeyreq")
        {
            HandleGroupControl(from, text);
        }
        else if (parts.Length == 3 && parts[0] is "sas1" or "sas2" or "sas3")
        {
            HandleEmojiControl(from, parts[0], parts[1], parts[2]);
        }
        else if (parts.Length == 3 && parts[0] == "dcc")
        {
            Dcc.Handle(from, parts[1], parts[2]);
        }
    }

    private static string Failed(string body, string why) =>
        $"{(body.Length > 40 ? body.Substring(0, 40) + "…" : body)} \u000304[Blowfish²: {why}]\u000f";

    private void Move(string oldNick, string newNick)
    {
        string a = Fold(oldNick), b = Fold(newNick);
        if (a == b)
            return;
        if (_sessions.TryGetValue(a, out var s))
        {
            _sessions.Remove(a);
            _sessions[b] = s;
        }
        if (_handshakes.TryGetValue(a, out var h))
        {
            _handshakes.Remove(a);
            _handshakes[b] = h;
        }
        if (_held.TryGetValue(a, out var held))
        {
            _held.Remove(a);
            _held[b] = held;
        }
        if (_sas.TryGetValue(a, out var sas))
        {
            _sas.Remove(a);
            _sas[b] = sas;
        }
        if (Pin(oldNick) is { } pin && Pin(newNick) == null)
        {
            _store.Set(Key("pin", newNick), Fsq.B64(pin));
            if (_store.Get(Key("verified", oldNick)) is { } v)
                _store.Set(Key("verified", newNick), v);
        }
    }

    // ---------------- outgoing lines ----------------

    /// <summary>A line on its way to the server: returned encrypted (possibly several lines, CRLF-separated) or unchanged.</summary>
    public string Outgoing(string raw)
    {
        var line = IrcLine.Parse(raw);
        if (line.Command is not ("PRIVMSG" or "NOTICE") || line.Params.Count < 2)
            return raw;
        var target = line.Param(0);
        var text = line.Trailing;
        // our own Blowfish² lines (handshake, encrypted text) must pass FiSH 10 unchanged
        if (text.StartsWith(Fsq.Prefix, StringComparison.Ordinal) || text.StartsWith("FSQ_", StringComparison.Ordinal))
            return WithPlainPrefix(line);
        if (text.StartsWith(_h.PlainPrefix, StringComparison.Ordinal) && _h.PlainPrefix.Length > 0)
        {
            if (_h.FishWouldEncrypt(line.Command, target))
                return raw; // FiSH 10 strips it and sends the text plain
            line.Params[line.Params.Count - 1] = text.Substring(_h.PlainPrefix.Length);
            return line.ToString(); // "+p text" means plain, also for Blowfish²
        }
        bool action = text.StartsWith("\u0001ACTION ", StringComparison.Ordinal) && text.EndsWith("\u0001", StringComparison.Ordinal);
        if (text.StartsWith("\u0001", StringComparison.Ordinal) && !action)
            return raw; // other CTCP stays plain
        var plain = action ? text.Substring(8, text.Length - 9) : text;
        byte flags = action ? Plain.FlagAction : (byte)0;

        Func<string, byte, string>? encryptWith = null;
        int header = _h.IsChannel(target) ? Channel.HeaderSize : Session.HeaderSize;
        if (_h.IsChannel(target))
        {
            if (IsGroupChannel(target))
            {
                encryptWith = (t, fl) => EncryptGroup(target, t, fl);
                header = Group.Overhead;
            }
            else if (ChannelKey(target) is { } keyText)
            {
                var key = Channel.DeriveKey(keyText, target);
                encryptWith = (t, fl) =>
                {
                    ulong now = (ulong)(DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() * 1000);
                    _channelCounter = Math.Max(_channelCounter + 1, now);
                    return Channel.Encrypt(key, target, _h.MyNick, _channelCounter, t, fl);
                };
            }
        }
        else if (ActiveSession(target) is { } session)
        {
            encryptWith = (t, fl) => session.Encrypt(t, fl);
        }
        else if (MustWaitForSession(target))
        {
            // a contact whose identity we know never drops to FiSH 10 or plain text by itself
            if (HasPendingIdentity(target))
            {
                _h.Info(target, $"Not sent: {target}'s Blowfish² identity changed. Check it with them, then /fsq trust {target}; or /fsq fallback {target} to send without Blowfish².");
                return "";
            }
            Hold(target, raw);
            return ""; // not sent now (the plugin drops the line)
        }
        if (encryptWith == null)
            return raw;

        // keep every encrypted line under 512 bytes including how others see our prefix
        int budget = 510 - (line.Command.Length + target.Length + 4) - (_h.MyNick.Length + 64) - PrefixFor(line.Command, target).Length;
        var pieces = SplitUtf8(plain, Math.Max(16, Fsq.MaxTextBytes(budget, header)));
        var lines = new List<string>();
        for (int i = 0; i < pieces.Count; i++)
        {
            var piece = pieces[i];
            // mark split lines (part number, "more follows") so the receiver notices a lost part
            byte partFlags = Plain.PartFlags(flags, i, pieces.Count);
            var wire = encryptWith(piece, partFlags);
            Remember(wire.Substring(Fsq.Prefix.Length), action ? "\u0001ACTION " + piece + "\u0001" : piece);
            var copy = IrcLine.Parse(raw);
            copy.Params[copy.Params.Count - 1] = PrefixFor(line.Command, target) + wire;
            lines.Add(copy.ToString());
        }
        if (!_h.IsChannel(target) && ActiveSession(target) is { WantsRenewal: true } && !HandshakeInProgress(target))
        {
            if (Initiates(target))
                Start(target);
            else
                Offer(target, force: true);
        }
        return string.Join("\r\n", lines);
    }

    private string PrefixFor(string command, string target) => _h.FishWouldEncrypt(command, target) ? _h.PlainPrefix : "";

    private string WithPlainPrefix(IrcLine line)
    {
        var prefix = PrefixFor(line.Command, line.Param(0));
        if (prefix.Length > 0)
            line.Params[line.Params.Count - 1] = prefix + line.Trailing;
        return line.ToString();
    }

    private void Remember(string body, string plain)
    {
        _sentPlain[body] = plain;
        _sentOrder.Enqueue(body);
        while (_sentOrder.Count > 100)
            _sentPlain.Remove(_sentOrder.Dequeue());
    }

    private static List<string> SplitUtf8(string text, int maxBytes)
    {
        var result = new List<string>();
        var sb = new System.Text.StringBuilder();
        int bytes = 0;
        for (int i = 0; i < text.Length; i++)
        {
            int len = char.IsHighSurrogate(text[i]) && i + 1 < text.Length ? 2 : 1;
            var ch = text.Substring(i, len);
            int b = System.Text.Encoding.UTF8.GetByteCount(ch);
            if (bytes + b > maxBytes && sb.Length > 0)
            {
                // break at the last space when there is one in the second half, so words stay whole
                var s = sb.ToString();
                int space = s.LastIndexOf(' ');
                if (space > s.Length / 2)
                {
                    result.Add(s.Substring(0, space));
                    var rest = s.Substring(space + 1);
                    sb.Clear().Append(rest);
                    bytes = System.Text.Encoding.UTF8.GetByteCount(rest);
                }
                else
                {
                    result.Add(s);
                    sb.Clear();
                    bytes = 0;
                }
            }
            sb.Append(ch);
            bytes += b;
            i += len - 1;
        }
        if (sb.Length > 0 || result.Count == 0)
            result.Add(sb.ToString());
        return result;
    }
}
