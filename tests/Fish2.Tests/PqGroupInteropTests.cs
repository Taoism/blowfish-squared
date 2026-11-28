using cpIRC.Core.Fish;
using cpIRC.Core.Fish.Squared;
using cpIRC.Core.Irc;
using Fish2;

namespace Fish2.Tests;

/// <summary>ML-KEM hybrid handshakes and group channels between the plugin and a real cpIRC session.</summary>
public sealed partial class EngineInteropTests
{
    [Theory]
    [InlineData("cpuser", "adiuser")] // the plugin starts
    [InlineData("alice", "zed")]      // cpIRC starts
    public void PostQuantumHandshakeBothWays(string cpNick, string adiNick)
    {
        Assert.True(FsqHandshake.PostQuantumSupported, "this test needs ML-KEM in the OS crypto library (Windows 11 / OpenSSL 3.5)");
        var (cp, adi, cpLines, wire) = Pair(cpNick, adiNick);
        cp.Squared.Offer(adiNick, force: true);
        Assert.True(cp.Squared.ActiveSession(adiNick)!.PostQuantum);
        Assert.True(adi.Engine.ActiveSession(cpNick)!.PostQuantum);
        Assert.Contains(wire, w => w.Contains("FSQ_PQ 1 ", StringComparison.Ordinal));
        Assert.All(wire, w => Assert.True(w.Length < 512, $"line of {w.Length}"));
        adi.Send($"PRIVMSG {cpNick} :post-quantum hello");
        Assert.Contains(cpLines, x => x.Line.Text == "post-quantum hello" && x.Line.Crypt == CryptState.Squared);
        cp.SendMessage(adiNick, "and back");
        Assert.Contains(adi.Shown, s => s.Contains(":and back", StringComparison.Ordinal));
    }

    [Fact]
    public void PluginWithPostQuantumOffMakesClassicSessions()
    {
        var (cp, adi, _, wire) = Pair("cpuser", "adiuser");
        adi.Engine.SetPostQuantum(false);
        cp.Squared.Offer("adiuser", force: true);
        Assert.False(adi.Engine.ActiveSession("cpuser")!.PostQuantum);
        Assert.False(cp.Squared.ActiveSession("adiuser")!.PostQuantum);
        Assert.DoesNotContain(wire, w => w.StartsWith("adi> ", StringComparison.Ordinal) && w.Contains("FSQ_PQ", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("cpuser", "adiuser")] // stripped from the plugin's offer: cpIRC (responder) refuses
    [InlineData("alice", "zed")]      // stripped from cpIRC's offer: the plugin (responder) refuses
    public void StrippedMlKemAfterAPostQuantumSessionIsRefused(string cpNick, string adiNick)
    {
        var (cp, adi, _, _) = Pair(cpNick, adiNick);
        cp.Squared.Offer(adiNick, force: true);
        Assert.True(adi.Engine.ActiveSession(cpNick)!.PostQuantum);

        // both restart (sessions gone, pins and the "had ML-KEM" mark stay); the server strips the ML-KEM parts
        adi.Receive($":{cpNick}!u@host.cp QUIT :restart");
        cp.HandleLine(null, $":{adiNick}!u@host.adi QUIT :restart");
        _dropFromAdi = l => l.Contains("FSQ_PQ", StringComparison.Ordinal);
        _dropFromCp = l => l.Contains("FSQ_PQ", StringComparison.Ordinal);
        static string Strip(string l) => string.Join(' ', l.Split(' ').Where(w => !w.StartsWith("pq=", StringComparison.Ordinal)));
        var adiSend = adi.ToServer;
        adi.ToServer = l => adiSend(Strip(l));
        var cpSend = cp.TestSink!;
        cp.TestSink = l => cpSend(Strip(l));
        adi.InfoLines.Clear();
        cp.Squared.Offer(adiNick, force: true);
        Assert.Null(adi.Engine.ActiveSession(cpNick));
        Assert.Null(cp.Squared.ActiveSession(adiNick));
        bool pluginResponds = string.CompareOrdinal(cpNick, adiNick) < 0;
        if (pluginResponds)
            Assert.Contains(adi.InfoLines, l => l.Contains("answered without ML-KEM", StringComparison.Ordinal));

        // /fsq classic lets it through (the other side's unanswered attempt is cleared by a
        // reconnect here; in real use it times out after a minute)
        adi.Receive($":{cpNick}!u@host.cp QUIT :again");
        cp.HandleLine(null, $":{adiNick}!u@host.adi QUIT :again");
        // both remember the earlier ML-KEM session, so both sides refuse until each allows classic
        adi.Engine.AllowClassic(cpNick);
        cp.Squared.AllowClassic(adiNick);
        cp.Squared.Offer(adiNick, force: true);
        Assert.NotNull(adi.Engine.ActiveSession(cpNick));
        Assert.False(adi.Engine.ActiveSession(cpNick)!.PostQuantum);
    }

    // ---------------- group channels ----------------

    /// <summary>Both in #g as a group channel, with (or without yet) a Blowfish² session between them.</summary>
    private (IrcSession Cp, AdiSide Adi, List<(string? Target, ChatLine Line)> CpLines, List<string> Wire) GroupPair(bool session = true)
    {
        var (cp, adi, cpLines, wire) = Pair("cpuser", "adiuser");
        cp.Fish.SetKey("#g", FishKey.Parse("fsq:group"));
        adi.Engine.SetChannelKey("#g", "fsq:group");
        cp.HandleLine(null, ":cpuser!u@h JOIN #g");
        cp.HandleLine(null, ":irc 353 cpuser = #g :cpuser adiuser");
        cp.HandleLine(null, ":irc 366 cpuser #g :End of /NAMES list.");
        adi.Receive(":adiuser!u@h JOIN #g");
        adi.Receive(":irc 353 adiuser = #g :@adiuser +cpuser");
        if (session)
            cp.Squared.Offer("adiuser", force: true);
        return (cp, adi, cpLines, wire);
    }

    [Fact]
    public void GroupChannelBothWays()
    {
        var (cp, adi, cpLines, wire) = GroupPair();
        Assert.Equal(["cpuser"], adi.Engine.Members("#g"));

        adi.Send("PRIVMSG #g :hi group from AdiIRC");
        Assert.Contains(wire, w => w.StartsWith("adi> PRIVMSG #g :+FSQ ", StringComparison.Ordinal));
        Assert.Contains(cpLines, x => x.Target == "#g" && x.Line.Text == "hi group from AdiIRC" && x.Line.Crypt == CryptState.Squared);
        adi.Send("PRIVMSG #g :\u0001ACTION waves at the group\u0001");
        Assert.Contains(cpLines, x => x.Target == "#g" && x.Line.Text == "waves at the group" && x.Line.Kind == LineKind.Action);

        cp.SendMessage("#g", "hello group from cpIRC");
        Assert.Contains(adi.Shown, s => s.StartsWith(":cpuser!u@host.cp PRIVMSG #g :hello group from cpIRC \u000303²", StringComparison.Ordinal));

        var longText = string.Concat(Enumerable.Repeat("group words ", 100)).Trim();
        adi.Send($"PRIVMSG #g :{longText}");
        Assert.All(wire.Where(w => w.StartsWith("adi> PRIVMSG #g", StringComparison.Ordinal)), w => Assert.True(w.Length < 450, $"line of {w.Length}"));
        Assert.Equal(longText, string.Join(" ", cpLines.Where(x => x.Target == "#g" && x.Line.Text.StartsWith("group", StringComparison.Ordinal)).Select(x => x.Line.Text)));
        Assert.Contains("your key reached 1 of 1", adi.Engine.GroupStatus("#g"), StringComparison.Ordinal);
    }

    [Fact]
    public void GroupLineBeforeTheKeyWaitsAndAppears()
    {
        var (cp, adi, _, _) = GroupPair(session: false);
        // cpIRC writes while AdiIRC's handshake answer is still on its way: AdiIRC cannot read the line yet,
        // keeps it, asks for the key, and shows the line once the key arrives
        _adiPaused = [];
        cp.SendMessage("#g", "early line");
        Assert.DoesNotContain(adi.Shown, s => s.Contains("early line", StringComparison.Ordinal));
        Assert.Contains(adi.InfoLines, l => l.Contains("waits for their key", StringComparison.Ordinal));
        var pending = _adiPaused;
        _adiPaused = null;
        foreach (var l in pending)
            cp.HandleLine(null, $":adiuser!u@host.adi {l}");
        Assert.True(adi.Shown.Count(s => s.StartsWith(":cpuser!u@host.cp PRIVMSG #g :early line", StringComparison.Ordinal)) == 1,
            string.Join("\n", adi.Shown.Concat(adi.InfoLines)));
    }

    [Fact]
    public void GroupKeyIsRenewedWhenAMemberLeaves()
    {
        var (_, adi, cpLines, wire) = GroupPair();
        adi.Send("PRIVMSG #g :before");
        var first = wire.Last(w => w.StartsWith("adi> PRIVMSG #g :+FSQ ", StringComparison.Ordinal));
        adi.Receive(":cpuser!u@host.cp PART #g :bye");
        Assert.Empty(adi.Engine.Members("#g"));
        adi.Receive(":cpuser!u@host.cp JOIN #g");
        adi.Send("PRIVMSG #g :after");
        Assert.Contains(adi.InfoLines, l => l.Contains("new sending key", StringComparison.Ordinal));
        var second = wire.Last(w => w.StartsWith("adi> PRIVMSG #g :+FSQ ", StringComparison.Ordinal));
        static string Sid(string w) => Convert.ToBase64String(Convert.FromBase64String(w[(w.IndexOf("+FSQ ", StringComparison.Ordinal) + 5)..]).AsSpan(2, 8));
        Assert.NotEqual(Sid(first), Sid(second));
        Assert.Contains(cpLines, x => x.Target == "#g" && x.Line.Text == "after");
    }

    [Fact]
    public void GroupLineCannotBePassedOffAsAnotherMember()
    {
        var (cp, adi, cpLines, wire) = GroupPair();
        adi.Send("PRIVMSG #g :mine");
        var line = wire.Last(w => w.StartsWith("adi> PRIVMSG #g :+FSQ ", StringComparison.Ordinal))[5..];
        // the server relays AdiIRC's line as if a third member had written it
        cp.HandleLine(null, ":mallory!u@h JOIN #g");
        cp.HandleLine(null, $":mallory!u@h {line}");
        Assert.DoesNotContain(cpLines, x => x.Line.Nick == "mallory" && x.Line.Text == "mine");
        _ = adi;
    }
}
