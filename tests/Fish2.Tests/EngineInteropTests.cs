using cpIRC.Core.Config;
using cpIRC.Core.Fish;
using cpIRC.Core.Irc;
using Fish2;

namespace Fish2.Tests;

/// <summary>
/// The plugin engine and a real cpIRC session talking through an in-process "server": what one side sends
/// arrives at the other with the sender's prefix, through the same hooks AdiIRC uses (outgoing, then incoming).
/// </summary>
public sealed class EngineInteropTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("fish2-engine").FullName;

    public void Dispose()
    {
        Directory.Delete(_dir, true);
        GC.SuppressFinalize(this);
    }

    private sealed class MemoryStore : IEngineStore
    {
        public Dictionary<string, string> Values { get; } = [];
        public string? Get(string key) => Values.GetValueOrDefault(key);
        public void Set(string key, string? value)
        {
            if (value == null)
                Values.Remove(key);
            else
                Values[key] = value;
        }
    }

    /// <summary>The AdiIRC side: the engine plus what the user would see.</summary>
    private sealed class AdiSide(string nick) : IEngineHost
    {
        public Engine Engine { get; set; } = null!;
        public Action<string> ToServer { get; set; } = _ => { };
        public List<string> Shown { get; } = [];
        public List<string> InfoLines { get; } = [];
        public HashSet<string> FishKeys { get; } = new(StringComparer.OrdinalIgnoreCase);
        public string Network => "TestNet";
        public string MyNick => nick;
        public bool IsChannel(string target) => target.StartsWith('#');
        public void SendRaw(string line) => Send(line);
        public void Info(string target, string text) => InfoLines.Add($"{target}: {text}");
        public bool FishWouldEncrypt(string command, string target) => command == "PRIVMSG" && FishKeys.Contains(target);
        public string PlainPrefix => "+p ";

        /// <summary>What AdiIRC does with a line it sends: plugin hook, then the socket.</summary>
        public void Send(string line)
        {
            foreach (var l in Engine.Outgoing(line).Split("\r\n"))
                ToServer(l);
        }

        public void Receive(string line)
        {
            if (Engine.Incoming(line) is { } shown)
                Shown.Add(shown);
        }
    }

    private (IrcSession Cp, AdiSide Adi, List<(string? Target, ChatLine Line)> CpLines, List<string> Wire) Pair(string cpNick, string adiNick)
    {
        var cp = new IrcSession(new NetworkConfig { Name = "TestNet", Nick = cpNick }, new AppConfig(), new BlowIni(Path.Combine(_dir, cpNick + ".ini")), a => a());
        var adi = new AdiSide(adiNick);
        adi.Engine = new Engine(adi, new MemoryStore());
        var cpLines = new List<(string?, ChatLine)>();
        var wire = new List<string>();
        cp.LineAdded += (t, l) => cpLines.Add((t, l));
        // cpIRC → server → AdiIRC
        cp.TestSink = line =>
        {
            wire.Add("cp> " + line);
            adi.Receive($":{cpNick}!u@host.cp {line}");
        };
        // AdiIRC → server → cpIRC (and back to AdiIRC for channel lines, as servers do not echo by default)
        adi.ToServer = line =>
        {
            wire.Add("adi> " + line);
            cp.HandleLine(null, $":{adiNick}!u@host.adi {line}");
        };
        cp.HandleLine(null, $":irc 001 {cpNick} :Welcome");
        adi.Receive($":irc 001 {adiNick} :Welcome");
        return (cp, adi, cpLines, wire);
    }

    [Theory]
    [InlineData("cpuser", "adiuser")] // the plugin side starts the handshake (lower nick)
    [InlineData("alice", "zed")]      // cpIRC starts it
    public void HandshakeAndQueryBothWays(string cpNick, string adiNick)
    {
        var (cp, adi, cpLines, wire) = Pair(cpNick, adiNick);
        cp.Squared.Offer(adiNick, force: true);
        Assert.NotNull(cp.Squared.ActiveSession(adiNick));
        Assert.NotNull(adi.Engine.ActiveSession(cpNick));
        Assert.Equal(cp.Squared.SafetyNumber(adiNick), adi.Engine.SafetyNumber(cpNick));
        Assert.DoesNotContain(adi.Shown, s => s.Contains("FSQ_")); // handshake notices are hidden

        // AdiIRC → cpIRC: a plain line typed by the user goes out encrypted
        adi.Send($"PRIVMSG {cpNick} :hello from AdiIRC ✓");
        Assert.Contains(wire, w => w.StartsWith($"adi> PRIVMSG {cpNick} :+FSQ ", StringComparison.Ordinal));
        Assert.Contains(cpLines, x => x.Line.Text == "hello from AdiIRC ✓" && x.Line.Crypt == CryptState.Squared);
        adi.Send($"PRIVMSG {cpNick} :\u0001ACTION waves\u0001");
        Assert.Contains(cpLines, x => x.Line.Text == "waves" && x.Line.Kind == LineKind.Action);

        // cpIRC → AdiIRC
        cp.SendMessage(adiNick, "hello from cpIRC");
        Assert.Contains(adi.Shown, s => s.Contains(":hello from cpIRC \u000303²", StringComparison.Ordinal));
        cp.SendAction(adiNick, "nods");
        Assert.Contains(adi.Shown, s => s.Contains("\u0001ACTION ") && s.Contains("nods"));

        // a long line is split so every piece fits, and all arrive
        var longText = string.Concat(Enumerable.Repeat("long text ", 120)).Trim();
        adi.Send($"PRIVMSG {cpNick} :{longText}");
        Assert.All(wire.Where(w => w.StartsWith("adi> ", StringComparison.Ordinal)), w => Assert.True(w.Length < 450, $"line of {w.Length}"));
        Assert.Equal(longText, string.Join(" ", cpLines.Where(x => x.Line.Text.StartsWith("long", StringComparison.Ordinal)).Select(x => x.Line.Text)));
    }

    [Fact]
    public void FishKeyMeansPlainPrefixForFishLines()
    {
        var (cp, adi, _, wire) = Pair("cpuser", "adiuser");
        adi.FishKeys.Add("cpuser"); // a FiSH key in blow.ini: FiSH 10 would encrypt these lines
        cp.Squared.Offer("adiuser", force: true);
        Assert.NotNull(adi.Engine.ActiveSession("cpuser"));
        wire.Clear();
        adi.Send("PRIVMSG cpuser :secret");
        Assert.StartsWith("adi> PRIVMSG cpuser :+p +FSQ ", wire.Single(), StringComparison.Ordinal);
    }

    [Fact]
    public void ChannelWithSharedKey()
    {
        var (cp, adi, cpLines, _) = Pair("cpuser", "adiuser");
        var key = Channel.NewKeyText();
        cp.Fish.SetKey("#room", FishKey.Parse("fsq:" + key));
        adi.Engine.SetChannelKey("#room", "fsq:" + key);
        cp.HandleLine(null, ":cpuser!u@h JOIN #room");
        adi.Send("PRIVMSG #room :hi room");
        Assert.Contains(cpLines, x => x.Target == "#room" && x.Line.Text == "hi room" && x.Line.Crypt == CryptState.Squared);
        cp.SendMessage("#room", "hello back");
        Assert.Contains(adi.Shown, s => s.StartsWith(":cpuser!u@host.cp PRIVMSG #room :hello back", StringComparison.Ordinal));
    }

    [Fact]
    public void RestartRecoversWithReset()
    {
        var (cp, adi, cpLines, _) = Pair("cpuser", "adiuser");
        cp.Squared.Offer("adiuser", force: true);
        Assert.NotNull(adi.Engine.ActiveSession("cpuser"));
        // AdiIRC restarts: its sessions are gone, a message from cpIRC cannot be read and a new session follows
        adi.Engine.Reset();
        cp.SendMessage("adiuser", "lost");
        Assert.Contains(adi.Shown, s => s.Contains("no session"));
        Assert.NotNull(adi.Engine.ActiveSession("cpuser"));
        cp.SendMessage("adiuser", "after the restart");
        Assert.Contains(adi.Shown, s => s.Contains(":after the restart", StringComparison.Ordinal));
    }
}
