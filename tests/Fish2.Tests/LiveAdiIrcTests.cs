using System.Collections.Concurrent;
using cpIRC.Core.Config;
using cpIRC.Core.Fish;
using cpIRC.Core.Irc;

namespace Fish2.Tests;

/// <summary>
/// cpIRC against a real AdiIRC with the plugin (FISH2_TEST_ADIIRC = its nick, FISH2_TEST_SERVER = host:port).
/// The test AdiIRC runs a script that answers "!echo text" in a query with "adi-echo-query text".
/// </summary>
public sealed class LiveAdiIrcTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("fish2-live").FullName;

    public void Dispose()
    {
        Directory.Delete(_dir, true);
        GC.SuppressFinalize(this);
    }

    private static async Task WaitAsync(Func<bool> cond, ConcurrentQueue<(string? T, ChatLine L)> lines, int ms = 20000)
    {
        var end = DateTime.UtcNow.AddMilliseconds(ms);
        while (!cond())
        {
            if (DateTime.UtcNow > end)
                throw new TimeoutException("not seen; lines:\n" + string.Join('\n', lines.Select(x => $"{x.T}: {x.L.Kind} {x.L.Crypt} <{x.L.Nick}> {x.L.Text}")));
            await Task.Delay(100);
        }
    }

    [Fact]
    public async Task QueryWithAdiIrc()
    {
        if (Environment.GetEnvironmentVariable("FISH2_TEST_ADIIRC") is not { Length: > 0 } adi
            || Environment.GetEnvironmentVariable("FISH2_TEST_SERVER") is not { Length: > 0 } server)
            return;
        var hp = server.Split(':');
        // "adipeer" sorts first, so the plugin starts the handshake; FISH2_TEST_NICK picks a nick with a FiSH key in AdiIRC's blow.ini
        var nick = Environment.GetEnvironmentVariable("FISH2_TEST_NICK") is { Length: > 0 } n ? n : "cpf" + Random.Shared.Next(1000, 9999);
        var s = new IrcSession(new NetworkConfig { Name = "Live", Nick = nick, Servers = [new ServerEntry { Host = hp[0], Port = int.Parse(hp[1]), Tls = false }] },
            new AppConfig(), new BlowIni(Path.Combine(_dir, "b.ini")));
        var lines = new ConcurrentQueue<(string? T, ChatLine L)>();
        s.LineAdded += (t, l) => lines.Enqueue((t, l));
        if (Environment.GetEnvironmentVariable("FISH2_TEST_RAW") == "1")
            s.RawLine += l => lines.Enqueue((null, new ChatLine(DateTimeOffset.Now, LineKind.Server, "", "RAW " + l)));
        try
        {
            s.Connect();
            await WaitAsync(() => s.IsConnected, lines);
            s.Squared.Offer(adi, force: true);
            await WaitAsync(() => s.Squared.ActiveSession(adi) != null, lines);
            s.SendMessage(adi, "!echo through Blowfish² ✓");
            await WaitAsync(() => lines.Any(x => x.L.Nick == adi && x.L.Text.StartsWith("adi-echo-query through Blowfish² ✓", StringComparison.Ordinal)), lines);
            var answer = lines.First(x => x.L.Nick == adi && x.L.Text.StartsWith("adi-echo-query", StringComparison.Ordinal)).L;
            Assert.Equal(CryptState.Squared, answer.Crypt);
        }
        finally
        {
            await s.DisconnectAsync("test done");
        }
    }

    /// <summary>
    /// Post-quantum session, a group channel both ways, a group line that has to wait for its key after AdiIRC
    /// reconnects (shown through SendFakeRaw, which fires AdiIRC's script events), and an encrypted DCC from AdiIRC.
    /// Needs Scripts\fish2live.ini in the test AdiIRC.
    /// </summary>
    [Fact]
    public async Task GroupChannelAndDccWithAdiIrc()
    {
        if (Environment.GetEnvironmentVariable("FISH2_TEST_ADIIRC") is not { Length: > 0 } adi
            || Environment.GetEnvironmentVariable("FISH2_TEST_SERVER") is not { Length: > 0 } server)
            return;
        var hp = server.Split(':');
        var nick = "cpg" + Random.Shared.Next(1000, 9999);
        var chan = "#fsq" + Random.Shared.Next(1000, 9999);
        var app = new AppConfig();
        app.Dcc.DownloadFolder = Path.Combine(_dir, "dl");
        var s = new IrcSession(new NetworkConfig { Name = "Live", Nick = nick, Servers = [new ServerEntry { Host = hp[0], Port = int.Parse(hp[1]), Tls = false }] },
            app, new BlowIni(Path.Combine(_dir, "g.ini")));
        var lines = new ConcurrentQueue<(string? T, ChatLine L)>();
        s.LineAdded += (t, l) => lines.Enqueue((t, l));
        if (Environment.GetEnvironmentVariable("FISH2_TEST_RAW") == "1")
            s.RawLine += l => lines.Enqueue((null, new ChatLine(DateTimeOffset.Now, LineKind.Server, "", "RAW " + l)));
        cpIRC.Core.Dcc.DccTransfer? offer = null;
        s.Dcc.OfferReceived += t => offer = t;
        bool Saw(string text, string? target = null) => lines.Any(x => x.L.Nick.Equals(adi, StringComparison.OrdinalIgnoreCase)
            && x.L.Text.StartsWith(text, StringComparison.Ordinal) && x.L.Crypt == CryptState.Squared && (target == null || x.T == target));
        bool AdiIn() => s.Channels.TryGetValue(chan, out var c) && c.Users.Keys.Any(u => u.Equals(adi, StringComparison.OrdinalIgnoreCase));
        try
        {
            s.Connect();
            await WaitAsync(() => s.IsConnected, lines);
            s.Squared.Offer(adi, force: true);
            await WaitAsync(() => s.Squared.ActiveSession(adi) != null, lines);
            Assert.True(s.Squared.ActiveSession(adi)!.PostQuantum, "the plugin should have made an ML-KEM hybrid session");

            // group channel: both switch it on, both join
            s.Fish.SetKey(chan, FishKey.Parse("fsq:group"));
            s.SendRaw("JOIN " + chan);
            s.SendMessage(adi, "!fsqgroup " + chan);
            await WaitAsync(AdiIn, lines);
            await Task.Delay(500);
            s.SendMessage(chan, "!echo group one");
            await WaitAsync(() => Saw("adi-echo-group group one", chan), lines);

            // AdiIRC reconnects: its keys and session are gone; our next group line goes out before its new key does,
            // so the plugin keeps it, gets the key, and shows it (the echo proves AdiIRC saw it as a normal line)
            s.SendMessage(adi, "!reconnect");
            await WaitAsync(() => !AdiIn(), lines);
            await WaitAsync(AdiIn, lines);
            await Task.Delay(500);
            s.SendMessage(chan, "!echo after the reconnect");
            await WaitAsync(() => Saw("adi-echo-group after the reconnect", chan), lines, 40000);

            // an encrypted file from AdiIRC
            s.SendMessage(adi, "!fsqsend");
            await WaitAsync(() => offer != null, lines);
            Assert.True(offer!.Encrypted);
            var save = Path.Combine(_dir, "got.zip");
            s.Dcc.Accept(offer, save, resume: false);
            await WaitAsync(() => offer.State is cpIRC.Core.Dcc.DccState.Done or cpIRC.Core.Dcc.DccState.Failed, lines);
            Assert.True(offer.State == cpIRC.Core.Dcc.DccState.Done, offer.Error);
            if (Environment.GetEnvironmentVariable("FISH2_TEST_PAYLOAD") is { Length: > 0 } payload)
                Assert.Equal(File.ReadAllBytes(payload), File.ReadAllBytes(save));
        }
        finally
        {
            await s.DisconnectAsync("test done");
        }
    }
}
