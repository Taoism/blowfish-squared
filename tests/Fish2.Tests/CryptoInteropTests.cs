using cpIRC.Core.Fish.Squared;
using Fish2;

namespace Fish2.Tests;

/// <summary>The plugin's Blowfish² against cpIRC's own implementation, in both directions.</summary>
public class CryptoInteropTests
{
    private static string[] P(string line) => line.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    [Fact]
    public void PluginStartsCpircAnswers()
    {
        var mine = Identity.Create();
        using var theirs = FsqIdentity.Create();
        var hs = Handshake.Start(mine, out var init);
        using var remote = FsqHandshake.Respond(theirs, P(init), out var resp)!;
        Assert.NotNull(remote);
        var session = hs.Complete(P(resp!), out var fin)!;
        Assert.NotNull(session);
        using var remoteSession = remote.Finish(P(fin!))!;
        Assert.NotNull(remoteSession);
        Assert.Equal(theirs.PublicKey, session.PeerIdentity);
        Assert.Equal(mine.PublicKey, remoteSession.PeerIdentity);

        // both directions, several messages, an action, one out of order
        for (int i = 0; i < 3; i++)
        {
            var wire = session.Encrypt($"hello cpIRC {i} ✓", i == 1 ? Plain.FlagAction : (byte)0);
            var p = remoteSession.Decrypt(Convert.FromBase64String(wire[5..]));
            Assert.True(p.Ok);
            Assert.Equal($"hello cpIRC {i} ✓", p.Text);
            Assert.Equal(i == 1, p.IsAction);
        }
        var w1 = remoteSession.Encrypt("one", 0);
        var w2 = remoteSession.Encrypt("two", FsqPlain.FlagControl);
        var r2 = session.Decrypt(Convert.FromBase64String(w2[5..]));
        var r1 = session.Decrypt(Convert.FromBase64String(w1[5..]));
        Assert.Equal(("two", true), (r2.Text, r2.IsControl));
        Assert.Equal("one", r1.Text);
        Assert.Equal(Fish2.FsqError.Replayed, session.Decrypt(Convert.FromBase64String(w1[5..])).Error);
    }

    [Fact]
    public void CpircStartsPluginAnswers()
    {
        using var theirs = FsqIdentity.Create();
        var mine = Identity.Create();
        using var remote = FsqHandshake.Start(theirs, out var init);
        var hs = Handshake.Respond(mine, P(init), out var resp)!;
        using var remoteSession = remote.Complete(P(resp!), out var fin)!;
        Assert.NotNull(remoteSession);
        var session = hs.Finish(P(fin!))!;
        Assert.NotNull(session);
        var wire = remoteSession.Encrypt("from cpIRC", 0);
        Assert.Equal("from cpIRC", session.Decrypt(Convert.FromBase64String(wire[5..])).Text);
        var back = session.Encrypt("from AdiIRC", Plain.FlagAction);
        var p = remoteSession.Decrypt(Convert.FromBase64String(back[5..]));
        Assert.Equal(("from AdiIRC", true), (p.Text, p.IsAction));
        // a tampered message is refused
        var bytes = Convert.FromBase64String(session.Encrypt("x", 0)[5..]);
        bytes[^1] ^= 1;
        Assert.Equal(cpIRC.Core.Fish.Squared.FsqError.Forged, remoteSession.Decrypt(bytes).Error);
    }

    [Fact]
    public void SafetyNumbersAndEmojiMatch()
    {
        var a = Identity.Create();
        using var b = FsqIdentity.Create();
        Assert.Equal(FsqIdentity.SafetyNumber(a.PublicKey, b.PublicKey), Identity.SafetyNumber(a.PublicKey, b.PublicKey));
        Assert.Equal(FsqIdentity.SafetyNumber(b.PublicKey, a.PublicKey), Identity.SafetyNumber(b.PublicKey, a.PublicKey));
        byte[] id = Fsq.Random(8), nA = Fsq.Random(32), nB = Fsq.Random(32);
        Assert.Equal(cpIRC.Core.Irc.FishSquaredEngine.CompareEmoji(a.PublicKey, b.PublicKey, id, nA, nB).Select(e => e.Name), Engine.CompareEmoji(b.PublicKey, a.PublicKey, id, nA, nB));
        Assert.Equal(FsqIdentity.Fingerprint(b.PublicKey), Identity.Fingerprint(b.PublicKey));
        // an identity survives export/import
        var again = Identity.Import(a.ExportPrivate());
        Assert.Equal(a.PublicKey, again.PublicKey);
        Assert.True(Identity.Verify(a.PublicKey, [1, 2, 3], again.Sign([1, 2, 3])));
    }

    [Theory]
    [InlineData("passphrase with spaces")]
    [InlineData("")] // replaced by a random key below
    public void ChannelMessagesBothWays(string keyText)
    {
        if (keyText.Length == 0)
            keyText = Channel.NewKeyText();
        var mine = Channel.DeriveKey(keyText, "#Chan");
        var theirs = FsqChannel.DeriveKey(System.Text.Encoding.UTF8.GetBytes(keyText), "#chan");
        Assert.Equal(theirs, mine);
        var wire = Channel.Encrypt(mine, "#Chan", "AdiUser", 42, "to the channel", Plain.FlagAction);
        var p = FsqChannel.Decrypt(theirs, "#chan", "adiuser", Convert.FromBase64String(wire[5..]), out var counter);
        Assert.Equal(("to the channel", true, 42UL), (p.Text, p.IsAction, counter));
        var back = FsqChannel.Encrypt(theirs, "#chan", "cpuser", 43, "answer", 0);
        var q = Channel.Decrypt(mine, "#chan", "CPuser", Convert.FromBase64String(back[5..]), out _);
        Assert.Equal("answer", q.Text);
        Assert.Equal(Fish2.FsqError.Forged, Channel.Decrypt(mine, "#chan", "someoneelse", Convert.FromBase64String(back[5..]), out _).Error);
    }
}
