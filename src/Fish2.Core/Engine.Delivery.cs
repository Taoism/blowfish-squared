using System;
using System.Collections.Generic;
using System.Linq;

namespace Fish2;

/// <summary>
/// Same guarantees as cpIRC (docs/FishSquared.md):
/// <list type="bullet">
/// <item>No silent downgrade: lines to a contact whose identity is pinned wait for the Blowfish² session instead of
/// going out through FiSH 10 or in plain text; only /fsq fallback lets them out without it.</item>
/// <item>Live emoji comparison with a commitment (sas1/sas2/sas3 control messages).</item>
/// <item>Missing lines: skipped counters and split messages whose next part never comes are reported.</item>
/// </list>
/// Time-based steps run in <see cref="Tick"/>, which the plugin calls every few seconds.
/// </summary>
public sealed partial class Engine
{
    public static TimeSpan MissingAfter { get; set; } = TimeSpan.FromSeconds(30);
    /// <summary>The handshake timeout (60 s) plus a little; a literal, as static fields in other partial files may not be set yet.</summary>
    private static readonly TimeSpan HoldTimeout = TimeSpan.FromSeconds(65);
    private static readonly TimeSpan EmojiTimeout = TimeSpan.FromSeconds(90);
    private const int MaxHeld = 50;

    private sealed class HeldLines
    {
        public List<string> Lines { get; } = new();
        public DateTime Since { get; set; } = DateTime.UtcNow;
        public bool Warned { get; set; }
    }

    private sealed class EmojiCompare
    {
        public byte[] Id = Array.Empty<byte>();
        public bool Initiator;
        public byte[] Mine = Array.Empty<byte>();
        public byte[]? Commit;
        public DateTime Started = DateTime.UtcNow;
    }

    private readonly Dictionary<string, HeldLines> _held = new();
    private readonly HashSet<string> _fallback = new();
    private readonly Dictionary<string, (int NextPart, DateTime Since, string Window, string Sender)> _parts = new();
    private readonly Dictionary<string, EmojiCompare> _sas = new();

    // ---------------- held lines ----------------

    /// <summary>A line to this nick must not go out without Blowfish²: their identity is pinned and no fallback was allowed.</summary>
    public bool MustWaitForSession(string nick) => !_h.IsChannel(nick) && !_fallback.Contains(Fold(nick)) && Pin(nick) != null;

    public int HeldCount(string nick) => _held.TryGetValue(Fold(nick), out var h) ? h.Lines.Count : 0;

    private void Hold(string nick, string raw)
    {
        var f = Fold(nick);
        if (!_held.TryGetValue(f, out var held))
            _held[f] = held = new HeldLines();
        if (held.Lines.Count >= MaxHeld)
        {
            _h.Info(nick, $"Not sent: too many lines already wait for the Blowfish² session with {nick}.");
            return;
        }
        held.Lines.Add(raw);
        if (held.Lines.Count == 1 || held.Warned)
        {
            held.Since = DateTime.UtcNow;
            held.Warned = false;
            _h.Info(nick, $"Waiting for the Blowfish² session with {nick} to come back; your message goes out as soon as it is up.");
        }
        EnsureSession(nick);
    }

    private void SendHeld(string nick)
    {
        var f = Fold(nick);
        _fallback.Remove(f); // Blowfish² is back: no more fallback without asking again
        if (!_held.TryGetValue(f, out var held))
            return;
        _held.Remove(f);
        foreach (var raw in held.Lines)
            _h.SendRaw(raw); // comes back through Outgoing, now with the session
    }

    /// <summary>/fsq fallback: send the waiting lines without Blowfish² (FiSH 10 or plain), allowed until a session is up again.</summary>
    public int AllowFallback(string nick)
    {
        var f = Fold(nick);
        _fallback.Add(f);
        if (!_held.TryGetValue(f, out var held))
            return 0;
        _held.Remove(f);
        foreach (var raw in held.Lines)
            _h.SendRaw(raw);
        return held.Lines.Count;
    }

    /// <summary>/fsq discard: drop the waiting lines.</summary>
    public int DiscardHeld(string nick)
    {
        var f = Fold(nick);
        if (!_held.TryGetValue(f, out var held))
            return 0;
        _held.Remove(f);
        return held.Lines.Count;
    }

    // ---------------- missing lines ----------------

    private void TrackParts(string window, string sender, Plain p, bool checkMiddle)
    {
        var key = Fold(window) + "\0" + Fold(sender);
        if (_parts.TryGetValue(key, out var expected))
        {
            _parts.Remove(key);
            if (checkMiddle && p.Part != expected.NextPart)
                _h.Info(window, $"Part of a long message from {sender} did not arrive (lost or held back on the way).");
        }
        if (p.More)
            _parts[key] = ((p.Part + 1) & 31, DateTime.UtcNow, window, sender);
    }

    /// <summary>Time-based work: held lines that waited too long, emoji comparisons without an answer, missing lines.</summary>
    public void Tick() => Tick(DateTime.UtcNow);

    public void Tick(DateTime now)
    {
        foreach (var kv in _held)
        {
            if (kv.Value.Warned || now - kv.Value.Since < HoldTimeout || kv.Value.Lines.Count == 0)
                continue;
            kv.Value.Warned = true;
            var nick = IrcLine.Parse(kv.Value.Lines[0]).Param(0);
            int n = kv.Value.Lines.Count;
            var why = HasPendingIdentity(nick) ? $"{nick}'s identity changed (/fsq trust {nick} after checking it)"
                : $"{nick} did not answer (offline, or their client no longer has Blowfish²)";
            _h.Info(nick, $"No Blowfish² session with {nick}: {why}. {n} line{(n == 1 ? " was" : "s were")} not sent. " +
                $"/fsq fallback {nick} sends {(n == 1 ? "it" : "them")} through FiSH or in plain text (and allows that until Blowfish² is back); /fsq discard {nick} drops {(n == 1 ? "it" : "them")}.");
        }
        foreach (var kv in _sas.Where(kv => now - kv.Value.Started > EmojiTimeout).ToList())
        {
            _sas.Remove(kv.Key);
            if (kv.Value.Initiator)
                _h.Info(kv.Key, "The emoji comparison got no answer (their client may not support it). Compare the safety number instead (/fsq safety).");
        }
        foreach (var kv in _sessions)
        {
            int lost = kv.Value.Sum(s => s.Gaps.TakeOverdue(now, MissingAfter));
            if (lost > 0)
                _h.Info(kv.Key, $"{lost} Blowfish² message{(lost == 1 ? "" : "s")} from {kv.Key} did not arrive (lost or held back on the way).");
        }
        TickGroups(now);
        foreach (var kv in _parts.Where(kv => now - kv.Value.Since >= MissingAfter).ToList())
        {
            _parts.Remove(kv.Key);
            _h.Info(kv.Value.Window, $"The end of a long message from {kv.Value.Sender} did not arrive (lost or held back on the way).");
        }
    }

    // ---------------- live emoji comparison ----------------

    private static byte[] Commitment(byte[] id, byte[] nonce) => Fsq.Sha256(Fsq.Concat(Fsq.Label, Fsq.Utf8("sas commit"), id, nonce));

    public static string[] CompareEmoji(byte[] mine, byte[] theirs, byte[] id, byte[] nA, byte[] nB)
    {
        bool mineFirst = Identity.Compare(mine, theirs) <= 0;
        return Identity.EmojiFromHash(Fsq.Sha256(Fsq.Concat(Fsq.Label, Fsq.Utf8("sas"), mineFirst ? mine : theirs, mineFirst ? theirs : mine, id, nA, nB)));
    }

    /// <summary>/fsq emoji: starts a live comparison; the emoji appear in the query once the other side took part.</summary>
    public bool StartEmojiCompare(string nick)
    {
        if (ActiveSession(nick) == null)
            return false;
        var state = new EmojiCompare { Id = Fsq.Random(8), Initiator = true, Mine = Fsq.Random(32) };
        _sas[Fold(nick)] = state;
        SendControl(nick, $"sas1 {Fsq.B64(state.Id)} {Fsq.B64(Commitment(state.Id, state.Mine))}");
        _h.Info(nick, $"Emoji comparison with {nick} started; waiting for their client…");
        return true;
    }

    /// <summary>Sends a control message inside the Blowfish² session; false when there is none.</summary>
    private bool SendControl(string nick, string text)
    {
        if (ActiveSession(nick) is not { } session)
            return false;
        _h.SendRaw($"PRIVMSG {nick} :{PrefixFor("PRIVMSG", nick)}{session.Encrypt(text, Plain.FlagControl)}");
        return true;
    }

    /// <summary>The id of a running comparison (tests).</summary>
    public string? EmojiCompareId(string nick) => _sas.TryGetValue(Fold(nick), out var s) ? Fsq.B64(s.Id) : null;

    public void HandleEmojiControl(string from, string step, string idText, string valueText)
    {
        var id = Fsq.FromB64(idText);
        var value = Fsq.FromB64(valueText);
        if (id is not { Length: 8 } || value is not { Length: 32 } || ActiveSession(from) is not { } session)
            return;
        var f = Fold(from);
        _sas.TryGetValue(f, out var state);
        switch (step)
        {
            case "sas1":
                {
                    if (state is { Initiator: true } && Initiates(from))
                        return; // both started: the side that starts handshakes keeps its own
                    var mine = new EmojiCompare { Id = id, Initiator = false, Mine = Fsq.Random(32), Commit = value };
                    _sas[f] = mine;
                    SendControl(from, $"sas2 {idText} {Fsq.B64(mine.Mine)}");
                    _h.Info(from, $"{from} started an emoji comparison; the emoji appear here in a moment.");
                    return;
                }
            case "sas2":
                {
                    if (state is not { Initiator: true } || !Fsq.Equal(state.Id, id))
                        return;
                    _sas.Remove(f);
                    SendControl(from, $"sas3 {idText} {Fsq.B64(state.Mine)}");
                    ShowEmoji(from, CompareEmoji(Identity.PublicKey, session.PeerIdentity, id, state.Mine, value));
                    return;
                }
            case "sas3":
                {
                    if (state is not { Initiator: false } || !Fsq.Equal(state.Id, id))
                        return;
                    _sas.Remove(f);
                    if (!Fsq.Equal(Commitment(id, value), state.Commit!))
                    {
                        _h.Info(from, $"The emoji comparison with {from} FAILED: their answer does not match what they committed to. Someone may be interfering; do not mark {from} as verified.");
                        return;
                    }
                    ShowEmoji(from, CompareEmoji(Identity.PublicKey, session.PeerIdentity, id, value, state.Mine));
                    return;
                }
        }
    }

    private void ShowEmoji(string nick, string[] emoji)
    {
        _h.Info(nick, $"Emoji for {nick}: {string.Join(", ", emoji)}");
        _h.Info(nick, $"Compare them with {nick} by voice or video (not in this chat). If they are the same, /fsq verify {nick}. If not, someone is in the middle.");
    }
}
