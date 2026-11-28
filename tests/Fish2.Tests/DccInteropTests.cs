using System.Security.Cryptography;
using cpIRC.Core.Dcc;
using Fish2;

namespace Fish2.Tests;

/// <summary>Blowfish²-encrypted DCC file transfers between the plugin and cpIRC's real DCC code, over loopback sockets.</summary>
public sealed partial class EngineInteropTests
{
    private string MakeFile(string name, int size)
    {
        var path = Path.Combine(_dir, name);
        File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(size));
        return path;
    }

    private static void WaitFor(Func<bool> done, string what)
    {
        var until = DateTime.UtcNow + TimeSpan.FromSeconds(20);
        while (!done())
        {
            if (DateTime.UtcNow > until)
                throw new TimeoutException("timed out waiting for " + what);
            Thread.Sleep(20);
        }
    }

    private (cpIRC.Core.Irc.IrcSession Cp, AdiSide Adi, List<string> Wire) DccPair(bool cpPassive)
    {
        var (cp, adi, _, wire) = Pair("cpuser", "adiuser");
        cp.App.Dcc.Address = "127.0.0.1";
        cp.App.Dcc.AlwaysPassive = cpPassive;
        cp.App.Dcc.DownloadFolder = Path.Combine(_dir, "cp-downloads");
        adi.DownloadFolder = Path.Combine(_dir, "adi-downloads");
        cp.Squared.Offer("adiuser", force: true);
        Assert.NotNull(adi.Engine.ActiveSession("cpuser"));
        return (cp, adi, wire);
    }

    [Theory]
    [InlineData(false)] // cpIRC listens, the plugin connects
    [InlineData(true)]  // passive: the plugin listens, cpIRC connects
    public void CpIrcSendsAFileToThePlugin(bool cpPassive)
    {
        var (cp, adi, wire) = DccPair(cpPassive);
        var path = MakeFile("from cp.bin", 300_000);
        var sent = cp.Dcc.SendFile("adiuser", path);
        Assert.NotNull(sent);
        Assert.True(sent!.Encrypted);
        // the offer went inside Blowfish²: no plain CTCP DCC on the wire
        Assert.DoesNotContain(wire, w => w.Contains("\u0001DCC", StringComparison.Ordinal));
        var offer = Assert.Single(adi.Engine.Dcc.All);
        Assert.Equal("from cp.bin", offer.FileName);
        Assert.Equal(300_000, offer.Size);
        Assert.True(adi.Engine.Dcc.Accept(offer.Number));
        WaitFor(() => offer.State is DccState.Done or DccState.Failed, "the transfer");
        Assert.True(offer.State == DccState.Done, offer.Error);
        Assert.Equal(File.ReadAllBytes(path), File.ReadAllBytes(offer.LocalPath!));
        WaitFor(() => sent.State is cpIRC.Core.Dcc.DccState.Done or cpIRC.Core.Dcc.DccState.Failed, "cpIRC's side");
        Assert.Equal(cpIRC.Core.Dcc.DccState.Done, sent.State);
    }

    [Theory]
    [InlineData(true)]  // passive (the default): cpIRC listens, the plugin connects
    [InlineData(false)] // -a: the plugin listens, cpIRC connects
    public void PluginSendsAFileToCpIrc(bool passive)
    {
        var (cp, adi, wire) = DccPair(cpPassive: false);
        cpIRC.Core.Dcc.DccTransfer? offered = null;
        cp.Dcc.OfferReceived += t => offered = t;
        var path = MakeFile("from adi.bin", 250_000);
        var sent = adi.Engine.Dcc.Send("cpuser", path, passive);
        Assert.NotNull(sent);
        Assert.DoesNotContain(wire, w => w.Contains("\u0001DCC", StringComparison.Ordinal));
        Assert.NotNull(offered);
        Assert.True(offered!.Encrypted);
        Assert.Equal(250_000, offered.Size);
        var save = Path.Combine(_dir, "cp-got.bin");
        cp.Dcc.Accept(offered, save, resume: false);
        WaitFor(() => offered.State is cpIRC.Core.Dcc.DccState.Done or cpIRC.Core.Dcc.DccState.Failed, "cpIRC receiving");
        Assert.True(offered.State == cpIRC.Core.Dcc.DccState.Done, offered.Error);
        Assert.Equal(File.ReadAllBytes(path), File.ReadAllBytes(save));
        WaitFor(() => sent!.State is DccState.Done or DccState.Failed, "the plugin's side");
        Assert.Equal(DccState.Done, sent!.State);
    }

    [Fact]
    public void PluginSendResumesWhereCpIrcStopped()
    {
        var (cp, adi, _) = DccPair(cpPassive: false);
        cpIRC.Core.Dcc.DccTransfer? offered = null;
        cp.Dcc.OfferReceived += t => offered = t;
        var path = MakeFile("resume.bin", 200_000);
        var save = Path.Combine(_dir, "resume-got.bin");
        File.WriteAllBytes(save, File.ReadAllBytes(path).AsSpan(0, 70_000).ToArray()); // a partial earlier download
        var sent = adi.Engine.Dcc.Send("cpuser", path);
        cp.Dcc.Accept(offered!, save, resume: true);
        WaitFor(() => offered!.State is cpIRC.Core.Dcc.DccState.Done or cpIRC.Core.Dcc.DccState.Failed, "the resumed transfer");
        Assert.True(offered!.State == cpIRC.Core.Dcc.DccState.Done, offered.Error);
        Assert.Equal(File.ReadAllBytes(path), File.ReadAllBytes(save));
        Assert.Equal(70_000, sent!.StartPosition);
    }

    [Fact]
    public void DccStreamMatchesCpIrcAndRefusesAWrongKey()
    {
        var key = DccStream.NewKey();
        // plugin writes as the offerer, cpIRC reads as the accepter
        var wire = new MemoryStream();
        using (var w = new DccStream(new NonClosing(wire), key, offerer: true, "file"))
            w.Write(new byte[] { 1, 2, 3, 4, 5 }, 0, 5);
        wire.Position = 0;
        using (var r = new FsqDccStream(new NonClosing(wire), key, offerer: false, "file"))
        {
            var got = new byte[5];
            Assert.Equal(5, r.Read(got, 0, 5));
            Assert.Equal(new byte[] { 1, 2, 3, 4, 5 }, got);
        }
        wire.Position = 0;
        using var bad = new DccStream(new NonClosing(wire), DccStream.NewKey(), offerer: false, "file");
        Assert.Throws<IOException>(() => bad.Read(new byte[5], 0, 5));
    }

    [Fact]
    public void ParsesDccRequests()
    {
        var r = DccRequest.Parse("SEND \"my file.zip\" 2130706433 5000 1024 77")!;
        Assert.Equal("my file.zip", r.Argument);
        Assert.Equal(System.Net.IPAddress.Loopback, DccRequest.ParseAddress(r.Host));
        Assert.Equal(5000, r.Port);
        Assert.Equal(1024, r.Size);
        Assert.Equal("77", r.Token);
        var u = DccRequest.Parse("SEND old name.txt 2130706433 0 10 5")!;
        Assert.Equal("old name.txt", u.Argument);
        Assert.Equal("5", u.Token);
        Assert.Equal("_CON.txt", DccRequest.SafeFileName("..\\..\\CON.txt"));
        Assert.Equal("passwd", DccRequest.SafeFileName("/etc/passwd"));
    }

    private sealed class NonClosing(Stream inner) : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => inner.Length;
        public override long Position { get => inner.Position; set => inner.Position = value; }
        public override void Flush() => inner.Flush();
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => inner.Seek(offset, origin);
        public override void SetLength(long value) => inner.SetLength(value);
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
    }
}
