using System;
using System.Collections.Generic;
using System.Linq;

namespace Fish2;

/// <summary>
/// Blowfish² group channels (key "fsq:group"), as in cpIRC: our sending key per channel, the keys other members sent
/// us, and lines that wait for a key. Keys travel only over authenticated Blowfish² query sessions. Members are
/// followed from the raw lines (NAMES, JOIN, PART, KICK, QUIT, NICK). Everything lives in memory: after a restart,
/// members hand out their keys again on request.
/// </summary>
public sealed partial class Engine
{
    private const int MaxWaitingPerSession = 30;
    private static readonly TimeSpan KeyRequestInterval = TimeSpan.FromMinutes(1);

    private readonly Dictionary<string, HashSet<string>> _members = new();          // folded channel → folded nicks
    private readonly Dictionary<string, string> _nickCase = new();                  // folded nick → as seen
    private readonly Dictionary<string, OutboundGroup> _outbound = new();
    private readonly Dictionary<string, InboundGroup> _inbound = new();             // folded sender + " " + sid
    private readonly Dictionary<string, List<IrcLine>> _waitingLines = new();
    private readonly Dictionary<string, DateTime> _keyRequested = new();

    public bool IsGroupChannel(string channel) => ChannelKey(channel) == Group.KeyText;

    /// <summary>Other members of a channel as far as we know them (their nicks as last seen).</summary>
    public IReadOnlyList<string> Members(string channel)
    {
        if (!_members.TryGetValue(Fold(channel), out var set))
            return Array.Empty<string>();
        var me = Fold(_h.MyNick);
        return set.Where(n => n != me).Select(n => _nickCase.TryGetValue(n, out var shown) ? shown : n).ToList();
    }

    // ---------------- members, from the raw lines ----------------

    private void SeeNick(string nick) => _nickCase[Fold(nick)] = nick;

    private void TrackMembers(IrcLine line)
    {
        switch (line.Command)
        {
            case "353": // RPL_NAMREPLY me = #chan :@a +b c (or nick!user@host with userhost-in-names)
                {
                    if (line.Params.Count < 4)
                        return;
                    var set = MemberSet(line.Param(2));
                    foreach (var entry in line.Trailing.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        var nick = entry.TrimStart('~', '&', '@', '%', '+', '!', '.', '*', '-', '=');
                        int bang = nick.IndexOf('!');
                        if (bang > 0)
                            nick = nick.Substring(0, bang);
                        if (nick.Length == 0)
                            continue;
                        set.Add(Fold(nick));
                        SeeNick(nick);
                    }
                    return;
                }
            case "JOIN":
                {
                    var channel = line.Param(0);
                    if (Fold(line.Nick) == Fold(_h.MyNick))
                        _members[Fold(channel)] = new HashSet<string>(); // NAMES follows
                    MemberSet(channel).Add(Fold(line.Nick));
                    SeeNick(line.Nick);
                    return;
                }
            case "PART":
                Left(line.Param(0), line.Nick);
                return;
            case "KICK":
                Left(line.Param(0), line.Param(1));
                return;
            case "QUIT":
                foreach (var chan in _members.Where(kv => kv.Value.Contains(Fold(line.Nick))).Select(kv => kv.Key).ToList())
                    Left(chan, line.Nick);
                return;
        }
    }

    private HashSet<string> MemberSet(string channel)
    {
        var key = Fold(channel);
        _nickCase[key] = channel;
        if (!_members.TryGetValue(key, out var set))
            _members[key] = set = new HashSet<string>();
        return set;
    }

    private void Left(string channel, string nick)
    {
        var chan = Fold(channel);
        if (Fold(nick) == Fold(_h.MyNick))
        {
            _members.Remove(chan);
            if (_outbound.TryGetValue(chan, out var mine))
            {
                mine.Wipe();
                _outbound.Remove(chan); // a new key when we come back
            }
            return;
        }
        if (_members.TryGetValue(chan, out var set))
            set.Remove(Fold(nick));
        // our key there must not reach them any more: renew it before the next line
        if (_outbound.TryGetValue(chan, out var o))
        {
            o.ForgetOwed(Fold(nick));
            if (o.SharedWith.Contains(Fold(nick)))
                o.Stale = true;
        }
    }

    private void RenameMember(string oldNick, string newNick)
    {
        string a = Fold(oldNick), b = Fold(newNick);
        foreach (var set in _members.Values)
        {
            if (set.Remove(a))
                set.Add(b);
        }
        foreach (var o in _outbound.Values)
        {
            if (o.SharedWith.Remove(a))
                o.SharedWith.Add(b);
        }
        SeeNick(newNick);
    }

    // ---------------- sending ----------------

    /// <summary>Encrypts a channel line with our group key, handing the key to members that do not have it yet.</summary>
    private string EncryptGroup(string channel, string text, byte flags)
    {
        var key = Fold(channel);
        if (!_outbound.TryGetValue(key, out var o) || o.WantsRotation)
        {
            if (o != null)
            {
                o.Wipe();
                _h.Info(channel, "Blowfish² group: new sending key for this channel (renewed after members left, or after 500 lines / a week).");
            }
            o = new OutboundGroup();
            _outbound[key] = o;
        }
        ShareWithMembers(channel, o, announce: o.Index == 0);
        return o.Encrypt(channel, _h.MyNick, text, flags);
    }

    private void ShareWithMembers(string channel, OutboundGroup o, bool announce)
    {
        var members = Members(channel);
        var waiting = new List<string>();
        foreach (var m in members)
        {
            var f = Fold(m);
            if (o.SharedWith.Contains(f))
                continue;
            if (SendControl(m, o.ShareText(channel, f)))
            {
                o.SharedWith.Add(f);
                continue;
            }
            waiting.Add(m);
            EnsureSession(m); // the key follows when the session is up
        }
        // the line about to go out must stay readable for them once the key reaches them
        o.Owe(waiting.Select(Fold));
        if (announce && members.Count > 0)
        {
            int got = members.Count - waiting.Count;
            _h.Info(channel, waiting.Count == 0
                ? $"Blowfish² group: your key went to all {got} other member(s) over their Blowfish² sessions."
                : $"Blowfish² group: your key went to {got} of {members.Count} member(s). Setting up Blowfish² with {string.Join(", ", waiting)}; they can read you once that is done (members without Blowfish² never can).");
        }
    }

    /// <summary>A new Blowfish² session with <paramref name="nick"/> (not a renewal): they may have restarted, so hand out our keys again and ask for theirs.</summary>
    private void ShareGroupKeysWith(string nick, bool fresh)
    {
        var f = Fold(nick);
        foreach (var kv in _outbound)
        {
            if (fresh)
                kv.Value.SharedWith.Remove(f);
            if (kv.Value.SharedWith.Contains(f) || !_members.TryGetValue(kv.Key, out var set) || !set.Contains(f))
                continue;
            var channel = ChannelName(kv.Key);
            if (SendControl(nick, kv.Value.ShareText(channel, f)))
                kv.Value.SharedWith.Add(f);
        }
        foreach (var kv in _waitingLines)
        {
            if (kv.Value.Count > 0 && Fold(kv.Value[0].Nick) == f)
                SendControl(nick, $"gkeyreq {kv.Value[0].Param(0)} {kv.Key.Substring(kv.Key.IndexOf(' ') + 1)}");
        }
    }

    /// <summary>A channel name as we saw it (members are kept by folded name).</summary>
    private string ChannelName(string folded) => _nickCase.TryGetValue(folded, out var shown) ? shown : folded;

    // ---------------- receiving ----------------

    private void HandleGroupControl(string from, string text)
    {
        var p = text.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        if (p[0] == "gkeyreq")
        {
            // they miss our key (restart, joined later): hand out the current one if they are in the channel
            if (p.Length >= 3 && _outbound.TryGetValue(Fold(p[1]), out var o)
                && _members.TryGetValue(Fold(p[1]), out var set) && set.Contains(Fold(from)))
            {
                if (SendControl(from, o.ShareText(p[1], Fold(from))))
                    o.SharedWith.Add(Fold(from));
            }
            return;
        }
        var g = InboundGroup.FromShare(from, text);
        if (g == null || !_h.IsChannel(g.Channel))
        {
            _h.Info(from, $"Received a broken Blowfish² group key from {from}; ignored.");
            return;
        }
        var id = Fold(from) + " " + g.Sid;
        if (_inbound.TryGetValue(id, out var existing) && existing.Index <= g.Index)
        {
            g.Wipe(); // ours reads at least as far back
        }
        else
        {
            existing?.Wipe();
            _inbound[id] = g;
        }
        FlushWaiting(id);
    }

    private void FlushWaiting(string id)
    {
        if (!_waitingLines.TryGetValue(id, out var lines) || !_inbound.TryGetValue(id, out var g))
            return;
        _waitingLines.Remove(id);
        foreach (var line in lines)
        {
            var raw = Fsq.FromB64(line.Trailing.Substring(Fsq.Prefix.Length).Trim());
            var p = raw == null ? Plain.Fail(FsqError.Malformed) : g.Decrypt(line.Param(0), line.Nick, raw);
            if (p.Ok && p.IsControl)
                continue;
            line.Params[line.Params.Count - 1] = p.Ok
                ? (p.IsAction ? "\u0001ACTION " + p.Text + Mark + "\u0001" : p.Text + Mark)
                : "\u000304[Blowfish² group: a line that waited for the key still does not decrypt]\u000f";
            _h.ShowIncoming(line.ToString());
        }
    }

    /// <summary>A "+FSQ" group line in a channel: the text, or null to show nothing yet (it waits for the key).</summary>
    private (string Text, bool Action, bool Hide) DecryptGroup(IrcLine line, string channel, string body, byte[] raw)
    {
        var sender = line.Nick;
        if (!Group.TryReadSessionId(raw, out var sid))
            return (Failed(body, "damaged group message"), false, false);
        var id = Fold(sender) + " " + sid;
        if (!_inbound.TryGetValue(id, out var g))
        {
            if (!_waitingLines.TryGetValue(id, out var list))
                _waitingLines[id] = list = new List<IrcLine>();
            if (list.Count < MaxWaitingPerSession)
                list.Add(line);
            var now = DateTime.UtcNow;
            if (!_keyRequested.TryGetValue(id, out var asked) || now - asked > KeyRequestInterval)
            {
                _keyRequested[id] = now;
                if (!SendControl(sender, $"gkeyreq {channel} {sid}"))
                    EnsureSession(sender);
                _h.Info(channel, $"A Blowfish² group line from {sender} waits for their key (asked for it); it appears here once the key arrives.");
            }
            return ("", false, true);
        }
        if (Fold(g.Channel) != Fold(channel))
            return (Failed(body, $"{sender}'s key is for {g.Channel}, not this channel"), false, false);
        var p = g.Decrypt(channel, sender, raw);
        if (!p.Ok)
        {
            return (Failed(body, p.Error switch
            {
                FsqError.Forged => $"not signed by {sender}'s group key, or altered",
                FsqError.Replayed => "an old message sent again (replay), ignored",
                FsqError.UnknownSession => "older than the key you got (written before you joined or before your last restart)",
                FsqError.TooFarAhead => "too many lines lost in between",
                _ => "damaged group message",
            }), false, false);
        }
        if (p.IsControl)
            return ("", false, true);
        TrackParts(channel, sender, p, checkMiddle: false);
        return (p.Text + Mark, p.IsAction, false);
    }

    /// <summary>Lost group lines (skipped indexes that never came), reported by <see cref="Tick(DateTime)"/>.</summary>
    private void TickGroups(DateTime now)
    {
        foreach (var g in _inbound.Values)
        {
            int lost = g.Gaps.TakeOverdue(now, MissingAfter);
            if (lost > 0)
                _h.Info(g.Channel, $"{lost} Blowfish² group line{(lost == 1 ? "" : "s")} from {g.Sender} did not arrive (lost or held back on the way).");
        }
    }

    private void ResetGroups()
    {
        foreach (var o in _outbound.Values)
            o.Wipe();
        foreach (var g in _inbound.Values)
            g.Wipe();
        _outbound.Clear();
        _inbound.Clear();
        _waitingLines.Clear();
        _keyRequested.Clear();
        _members.Clear();
    }

    /// <summary>For /fsq status in a group channel.</summary>
    public string GroupStatus(string channel)
    {
        var members = Members(channel);
        var o = _outbound.TryGetValue(Fold(channel), out var mine) ? mine : null;
        int have = members.Count(m => _inbound.Values.Any(g => Fold(g.Sender) == Fold(m) && Fold(g.Channel) == Fold(channel)));
        return o == null
            ? $"Blowfish² group: no sending key yet (made with your first line); keys from {have} of {members.Count} member(s)."
            : $"Blowfish² group: your key reached {o.SharedWith.Count} of {members.Count} member(s) ({o.Index} lines sent with it); keys from {have} of {members.Count}.";
    }
}
