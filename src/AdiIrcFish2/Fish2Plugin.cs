using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using AdiIRCAPIv2.Arguments.Aliasing;
using AdiIRCAPIv2.Interfaces;
using Fish2;

namespace AdiIrcFish2;

/// <summary>
/// Blowfish² for AdiIRC: talks Blowfish² (cpIRC's authenticated, forward-secret successor to FiSH) with cpIRC users and
/// other Blowfish² clients. Works next to FiSH 10: its own lines carry FiSH's plain prefix where FiSH 10 would
/// otherwise encrypt them again.
/// </summary>
public class Fish2Plugin : IPlugin
{
    public string PluginName => "Blowfish²";
    public string PluginDescription => "Blowfish² end-to-end encryption (authenticated, forward secret) next to FiSH 10";
    public string PluginAuthor => "Taoism";
    public string PluginVersion => "0.1.0";
    public string PluginEmail => "";

    private IPluginHost _host = null!;
    private ProtectedStore _store = null!;
    private BlowIniView _blowIni = null!;
    private readonly Dictionary<IServer, Engine> _engines = new();
    private readonly object _lock = new();
    private bool _debug;
    private System.Threading.Timer? _tick;

    /// <summary>
    /// Sends and window output run here, in order, after the data event has returned. Calling AdiIRC back from
    /// inside its data events deadlocks: it moves the send to its UI thread and waits, while that thread waits for
    /// the event to finish.
    /// </summary>
    private readonly System.Collections.Concurrent.BlockingCollection<Action> _outbox = new();

    internal void Later(Action action)
    {
        if (!_outbox.IsAddingCompleted)
            _outbox.Add(action);
    }

    private void Work()
    {
        foreach (var action in _outbox.GetConsumingEnumerable())
        {
            try
            {
                action();
            }
            catch (Exception ex)
            {
                Log("error (outbox): " + ex.Message);
            }
        }
    }

    public void Initialize(IPluginHost pluginHost)
    {
        _host = pluginHost;
        _store = new ProtectedStore(Path.Combine(_host.ConfigFolder, "fish2.dat"));
        _blowIni = new BlowIniView(BlowIniView.Find(_host.ConfigFolder, _host.ProgramFolder));
        _debug = File.Exists(Path.Combine(_host.ConfigFolder, "fish2-debug"));
        new System.Threading.Thread(Work) { IsBackground = true, Name = "Blowfish² outbox" }.Start();
        _host.OnStringDataReceived += OnReceived;
        _host.OnStringDataSent += OnSent;
        _host.HookCommand("fsq", OnCommand);
        // held lines that wait too long, emoji comparisons without an answer, lines that went missing
        _tick = new System.Threading.Timer(_ => Tick(), null, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        Log($"loaded {PluginVersion}; blow.ini: {_blowIni.Path ?? "not found"}");
    }

    /// <summary>fish2.log in AdiIRC's settings folder: start-up and errors; with a "fish2-debug" file also Blowfish² lines.</summary>
    internal void Log(string text)
    {
        try
        {
            File.AppendAllText(Path.Combine(_host.ConfigFolder, "fish2.log"), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {text}{Environment.NewLine}");
        }
        catch (IOException)
        {
            // logging must never break chatting
        }
    }

    private void Tick()
    {
        try
        {
            lock (_lock)
            {
                foreach (var e in _engines.Values)
                    e.Tick();
            }
        }
        catch (Exception ex)
        {
            Log("error (tick): " + ex.Message);
        }
    }

    public void Dispose()
    {
        _tick?.Dispose();
        _host.OnStringDataReceived -= OnReceived;
        _host.OnStringDataSent -= OnSent;
        _host.UnHookCommand("fsq");
        _outbox.CompleteAdding();
    }

    private Engine EngineFor(IServer server)
    {
        lock (_lock)
        {
            if (!_engines.TryGetValue(server, out var e))
            {
                _engines[server] = e = new Engine(new Host(this, server), _store);
                if (_store.Get("mark") == "off")
                    e.Mark = "";
            }
            return e;
        }
    }

    private static (string Line, string Ending) SplitEnding(string data)
    {
        int end = data.Length;
        while (end > 0 && (data[end - 1] == '\r' || data[end - 1] == '\n'))
            end--;
        return (data.Substring(0, end), data.Substring(end));
    }

    private void OnReceived(AdiIRCAPIv2.Arguments.Connection.StringDataReceivedArgs e)
    {
        try
        {
            var (line, ending) = SplitEnding(e.Data);
            string? result;
            lock (_lock)
                result = EngineFor(e.Server).Incoming(line);
            if (_debug && (line.Contains("FSQ") || result != line))
                Log($"in  {Cut(line)} -> {(result == null ? "(hidden)" : Cut(result))}");
            // only touch Data when the line changes: AdiIRC treats an assigned line differently
            if (result == null)
                e.Data = ""; // a hidden line (handshake notice)
            else if (!ReferenceEquals(result, line) && result != line)
                e.Data = result + ending;
        }
        catch (Exception ex)
        {
            Report("incoming", ex);
        }
    }

    private void OnSent(AdiIRCAPIv2.Arguments.Connection.StringDataSentArgs e)
    {
        try
        {
            var (line, ending) = SplitEnding(e.Data);
            string result;
            lock (_lock)
                result = EngineFor(e.Server).Outgoing(line);
            if (_debug && (line.Contains("FSQ") || result != line))
                Log($"out {Cut(line)} -> {Cut(result)}");
            if (result.Length == 0 && line.Length > 0)
                e.Data = ""; // held until the Blowfish² session is up (or not sent at all)
            else if (!ReferenceEquals(result, line) && result != line)
                e.Data = result + ending;
        }
        catch (Exception ex)
        {
            Report("outgoing", ex);
        }
    }

    private static string Cut(string s) => s.Length > 120 ? s.Substring(0, 120) + "…" : s;

    private void Report(string where, Exception ex)
    {
        Log($"error ({where}): {ex}");
        try
        {
            _host.ActiveIWindow?.OutputText($"\u000304Blowfish² plugin error ({where}): {ex.Message}");
        }
        catch (Exception)
        {
            // nothing more to do
        }
    }

    /// <summary>The window for a nick or channel on a server, else that server's window, else the active one.</summary>
    internal IWindow? WindowFor(IServer server, string target)
    {
        IWindow? serverWindow = null;
        foreach (var o in _host.GetWindows)
        {
            if (o is not IWindow w || w.Server != server)
                continue;
            if (string.Equals(w.Name, target, StringComparison.OrdinalIgnoreCase))
                return w;
            if (serverWindow == null && w.Name != null && !w.Name.StartsWith("#", StringComparison.Ordinal) && w.Name.Equals(server.Network, StringComparison.OrdinalIgnoreCase))
                serverWindow = w;
        }
        return serverWindow ?? _host.ActiveIWindow;
    }

    private void OnCommand(RegisteredCommandArgs args)
    {
        var window = args.Window;
        var server = window?.Server;
        void Say(string text) => window?.OutputText("\u000303Blowfish²\u000f " + text);
        if (server == null)
        {
            Say("use /fsq in a server, channel or query window.");
            return;
        }
        var parts = (args.Command ?? "").Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Skip(1).ToArray();
        string sub = parts.Length > 0 ? parts[0].ToLowerInvariant() : "help";
        string? arg = parts.Length > 1 ? parts[1] : window?.Name;
        Engine engine;
        lock (_lock)
            engine = EngineFor(server);
        lock (_lock)
        {
            switch (sub)
            {
                case "start":
                    if (arg == null || arg.StartsWith("#", StringComparison.Ordinal))
                    {
                        Say("/fsq start <nick>");
                        return;
                    }
                    engine.Offer(arg, force: true);
                    engine.Start(arg);
                    Say($"setting up a Blowfish² session with {arg}…");
                    return;
                case "trust":
                    Say(arg != null && engine.TrustNewIdentity(arg) ? $"{arg}'s new identity is trusted." : $"no changed identity waiting for {arg}.");
                    return;
                case "safety":
                    if (arg != null && engine.SafetyNumber(arg) is { } sn)
                        Say($"safety number with {arg}: {sn}{(engine.IsVerified(arg) ? "  (verified)" : "")}  —  or compare emoji live: /fsq emoji {arg}");
                    else
                        Say($"no Blowfish² identity known for {arg} yet.");
                    return;
                case "emoji":
                    if (arg == null || arg.StartsWith("#", StringComparison.Ordinal) || !engine.StartEmojiCompare(arg))
                        Say($"no Blowfish² session with {arg} right now (/fsq start <nick>).");
                    return;
                case "fallback":
                    if (arg == null || arg.StartsWith("#", StringComparison.Ordinal))
                    {
                        Say("/fsq fallback <nick>");
                        return;
                    }
                    {
                        int n = engine.AllowFallback(arg);
                        Say($"lines to {arg} may go out without Blowfish² (through FiSH or in plain text) until a Blowfish² session is up again{(n > 0 ? $"; {n} waiting line(s) sent" : "")}.");
                    }
                    return;
                case "discard":
                    if (arg == null)
                    {
                        Say("/fsq discard <nick>");
                        return;
                    }
                    {
                        int n = engine.DiscardHeld(arg);
                        Say(n == 0 ? $"no lines wait for {arg}." : $"{n} waiting line(s) to {arg} dropped.");
                    }
                    return;
                case "verify":
                case "unverify":
                    if (arg == null || engine.SafetyNumber(arg) == null)
                    {
                        Say($"no Blowfish² identity known for {arg} yet.");
                        return;
                    }
                    engine.SetVerified(arg, sub == "verify");
                    Say(sub == "verify" ? $"{arg} is marked verified (you compared the safety number)." : $"{arg} is no longer marked verified.");
                    return;
                case "key":
                    {
                        var chan = parts.Length > 1 ? parts[1] : window?.Name;
                        if (chan == null || !chan.StartsWith("#", StringComparison.Ordinal))
                        {
                            Say("/fsq key <#channel> [fsq:key | -del]");
                            return;
                        }
                        if (parts.Length > 2)
                        {
                            engine.SetChannelKey(chan, parts[2] == "-del" ? null : string.Join(" ", parts.Skip(2)));
                            Say(parts[2] == "-del" ? $"Blowfish² key for {chan} removed." : $"Blowfish² key for {chan} set; messages there are now encrypted with it.");
                        }
                        else
                        {
                            Say(engine.ChannelKey(chan) is { } k ? $"key for {chan}: fsq:{k}" : $"no Blowfish² key for {chan}.");
                        }
                        return;
                    }
                case "newkey":
                    {
                        var chan = parts.Length > 1 ? parts[1] : window?.Name;
                        if (chan == null || !chan.StartsWith("#", StringComparison.Ordinal))
                        {
                            Say("/fsq newkey <#channel>");
                            return;
                        }
                        var key = Channel.NewKeyText();
                        engine.SetChannelKey(chan, key);
                        Say($"new random key for {chan}: fsq:{key}  — give it to the others over a Blowfish² query.");
                        return;
                    }
                case "mark":
                    {
                        bool off = parts.Length > 1 && parts[1].Equals("off", StringComparison.OrdinalIgnoreCase);
                        _store.Set("mark", off ? "off" : null);
                        foreach (var en in _engines.Values)
                            en.Mark = off ? "" : " \u000303²\u000f";
                        Say(off ? "decrypted lines are no longer marked." : "decrypted lines end with a green ².");
                        return;
                    }
                case "status":
                    Say($"your fingerprint: {Identity.Fingerprint(engine.Identity.PublicKey)}; FiSH blow.ini: {_blowIni.Path ?? "not found"}.");
                    if (arg != null && !arg.StartsWith("#", StringComparison.Ordinal))
                        Say(engine.ActiveSession(arg) != null ? $"session with {arg}: active{(engine.IsVerified(arg) ? ", verified" : "")}."
                            : engine.HeldCount(arg) > 0 ? $"no session with {arg}; {engine.HeldCount(arg)} line(s) wait for it (/fsq fallback or /fsq discard)."
                            : $"no session with {arg}.");
                    return;
                default:
                    Say("/fsq start <nick> · /fsq safety <nick> · /fsq emoji <nick> · /fsq verify <nick> · /fsq trust <nick> · /fsq fallback <nick> · /fsq discard <nick> · /fsq key <#chan> [fsq:key|-del] · /fsq newkey <#chan> · /fsq mark on|off · /fsq status [nick]");
                    return;
            }
        }
    }

    /// <summary>The engine's view of one server connection.</summary>
    private sealed class Host(Fish2Plugin plugin, IServer server) : IEngineHost
    {
        public string Network => string.IsNullOrEmpty(server.Network) ? server.Host : server.Network;
        public string MyNick => server.Nick;
        public bool IsChannel(string target) => target.Length > 0 && (server.ChannelPrefix ?? "#&").IndexOf(target[0]) >= 0;
        // never from inside AdiIRC's data events: see the outbox
        public void SendRaw(string line) => plugin.Later(() => server.SendRaw(line));
        public void Info(string target, string text) => plugin.Later(() => plugin.WindowFor(server, target)?.OutputText("\u000303Blowfish²\u000f " + text));
        public bool FishWouldEncrypt(string command, string target) => plugin._blowIni.WouldEncrypt(Network, command, target);
        public string PlainPrefix => plugin._blowIni.PlainPrefix;
    }
}
