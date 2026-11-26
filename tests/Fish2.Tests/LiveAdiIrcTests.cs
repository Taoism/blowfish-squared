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
}
