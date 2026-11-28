using System;
using System.IO;

namespace Fish2;

/// <summary>
/// A DCC connection encrypted with a transfer key that was handed over inside Blowfish² (cpIRC's FsqDccStream):
/// each direction has its own key, HKDF-SHA256(transfer key, salt = context, info = "cpIRC fsq-dcc offerer" /
/// "cpIRC fsq-dcc accepter"); data goes in frames of [4-byte length][AES-256-GCM ciphertext][16-byte tag], the nonce
/// is 4 zero bytes and a 64-bit frame counter, and the length is authenticated. Frames cannot be changed, reordered,
/// replayed or moved to the other direction.
/// </summary>
public sealed class DccStream : Stream
{
    public const int KeySize = 32;
    private const int MaxFrame = 1 << 16;

    private readonly Stream _inner;
    private readonly byte[] _send;
    private readonly byte[] _recv;
    private ulong _sendCounter;
    private ulong _recvCounter;
    private byte[] _plain = Array.Empty<byte>();
    private int _plainPos;
    private bool _eof;

    /// <param name="offerer">True on the side that made the offer.</param>
    /// <param name="context">"file" for transfers, "chat" for chats (as cpIRC).</param>
    public DccStream(Stream inner, byte[] transferKey, bool offerer, string context)
    {
        if (transferKey.Length != KeySize)
            throw new ArgumentException("A DCC transfer key has 32 bytes.", nameof(transferKey));
        _inner = inner;
        var prk = Fsq.Extract(Fsq.Utf8(context), transferKey);
        var a = Fsq.Expand(prk, "cpIRC fsq-dcc offerer", KeySize);
        var b = Fsq.Expand(prk, "cpIRC fsq-dcc accepter", KeySize);
        Fsq.Wipe(prk);
        _send = offerer ? a : b;
        _recv = offerer ? b : a;
    }

    public static byte[] NewKey() => Fsq.Random(KeySize);

    private static byte[] Nonce(ulong counter)
    {
        var n = new byte[Fsq.NonceSize];
        Fsq.WriteU64(n, 4, counter);
        return n;
    }

    public override void Write(byte[] buffer, int offset, int count)
    {
        while (count > 0)
        {
            int n = Math.Min(count, MaxFrame);
            var head = new byte[4];
            Fsq.WriteU32(head, 0, (uint)n);
            var ct = Fsq.GcmEncrypt(_send, Nonce(_sendCounter++), Fsq.Slice(buffer, offset, n), head);
            var frame = Fsq.Concat(head, ct);
            _inner.Write(frame, 0, frame.Length);
            offset += n;
            count -= n;
        }
    }

    public override int Read(byte[] buffer, int offset, int count)
    {
        if (count == 0)
            return 0;
        if (_plainPos >= _plain.Length && (_eof || !ReadFrame()))
            return 0;
        int n = Math.Min(count, _plain.Length - _plainPos);
        Buffer.BlockCopy(_plain, _plainPos, buffer, offset, n);
        _plainPos += n;
        return n;
    }

    private bool ReadFrame()
    {
        var head = new byte[4];
        if (ReadFull(head, allowEof: true) == 0)
        {
            _eof = true;
            return false;
        }
        uint len = Fsq.ReadU32(head, 0);
        if (len == 0 || len > MaxFrame)
            throw new IOException("the encrypted DCC connection sent a frame that cannot be right (wrong key, or not Blowfish² DCC)");
        var body = new byte[len + Fsq.TagSize];
        ReadFull(body, allowEof: false);
        _plain = Fsq.GcmDecrypt(_recv, Nonce(_recvCounter++), body, head)
            ?? throw new IOException("the encrypted DCC data does not check out (changed on the way, or a wrong key)");
        _plainPos = 0;
        return true;
    }

    private int ReadFull(byte[] into, bool allowEof)
    {
        int got = 0;
        while (got < into.Length)
        {
            int n = _inner.Read(into, got, into.Length - got);
            if (n == 0)
            {
                if (got == 0 && allowEof)
                    return 0;
                throw new IOException("the encrypted DCC connection closed in the middle of a frame");
            }
            got += n;
        }
        return got;
    }

    public override void Flush() => _inner.Flush();
    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Fsq.Wipe(_send);
            Fsq.Wipe(_recv);
            _inner.Dispose();
        }
        base.Dispose(disposing);
    }
}
