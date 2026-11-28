using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Fish2;

/// <summary>One DCC request as carried inside Blowfish²: SEND, CHAT, RESUME or ACCEPT (the mIRC dialect, with passive DCC).</summary>
public sealed class DccRequest
{
    public string Command { get; private set; } = "";
    public string Argument { get; private set; } = "";
    public string Host { get; private set; } = "";
    public int Port { get; private set; }
    public long Size { get; private set; } = -1;
    public string? Token { get; private set; }
    public long Position { get; private set; }

    /// <summary>Parses e.g. <c>SEND "my file.zip" 3232235777 5000 1024 [token]</c>.</summary>
    public static DccRequest? Parse(string text)
    {
        var rest = text.Trim();
        int sp = rest.IndexOf(' ');
        if (sp < 0)
            return null;
        var r = new DccRequest { Command = rest.Substring(0, sp).ToUpperInvariant() };
        rest = rest.Substring(sp + 1).TrimStart();
        string[] f;
        if (rest.StartsWith("\"", StringComparison.Ordinal))
        {
            int end = rest.IndexOf('"', 1);
            if (end < 0)
                return null;
            r.Argument = rest.Substring(1, end - 1);
            f = rest.Substring(end + 1).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
        }
        else
        {
            // unquoted names may contain spaces (old clients): the numbers (and maybe a token) are the last fields
            var all = rest.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            if (all.Length < 3)
                return null;
            int numbers = TrailingFields(all, r.Command == "SEND" ? 4 : 3);
            r.Argument = string.Join(" ", all.Take(all.Length - numbers));
            f = all.Skip(all.Length - numbers).ToArray();
        }
        switch (r.Command)
        {
            case "SEND":
            case "CHAT":
                if (f.Length < 2 || !int.TryParse(f[1], NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port > 65535)
                    return null;
                r.Host = f[0];
                r.Port = port;
                if (r.Command == "SEND")
                {
                    if (f.Length > 2 && long.TryParse(f[2], NumberStyles.None, CultureInfo.InvariantCulture, out var size))
                        r.Size = size;
                    if (f.Length > 3)
                        r.Token = f[3];
                }
                else if (f.Length > 2)
                {
                    r.Token = f[2];
                }
                return r;
            case "RESUME":
            case "ACCEPT":
                if (f.Length < 2 || !int.TryParse(f[0], NumberStyles.None, CultureInfo.InvariantCulture, out var p)
                    || !long.TryParse(f[1], NumberStyles.None, CultureInfo.InvariantCulture, out var pos))
                    return null;
                r.Port = p;
                r.Position = pos;
                r.Token = f.Length > 2 ? f[2] : null;
                return r;
        }
        return null;
    }

    private static bool IsNumber(string s) => long.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out _);

    /// <summary>How many of the last fields are address/numbers/token (at least 2, at most <paramref name="max"/>).</summary>
    private static int TrailingFields(string[] all, int max)
    {
        int n = 0;
        for (int i = all.Length - 1; i >= 0 && n < max; i--)
        {
            bool numeric = IsNumber(all[i]) || all[i].Contains(":");
            if (!numeric && n >= 2)
                break;
            n++;
        }
        return Math.Max(2, Math.Min(n, all.Length - 1));
    }

    public static string FormatAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            var b = address.GetAddressBytes();
            uint v = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
            return v.ToString(CultureInfo.InvariantCulture);
        }
        return address.ToString();
    }

    public static IPAddress? ParseAddress(string text)
    {
        if (uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var v))
            return new IPAddress(new[] { (byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v });
        return IPAddress.TryParse(text, out var a) ? a : null;
    }

    public static string QuoteName(string name)
    {
        var n = name.Replace("\"", "");
        return n.IndexOf(' ') >= 0 ? "\"" + n + "\"" : n;
    }

    private static readonly HashSet<string> Reserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    /// <summary>A name that is safe to save: no folders, no reserved or control characters, no device names, no leading dots.</summary>
    public static string SafeFileName(string name)
    {
        var last = name.Replace('\\', '/').Split('/').LastOrDefault(p => p.Length > 0) ?? "";
        var sb = new StringBuilder(last.Length);
        foreach (var c in last)
            sb.Append(char.IsControl(c) || c is '<' or '>' or ':' or '"' or '|' or '?' or '*' ? '_' : c);
        var s = sb.ToString().Trim().TrimStart('.').TrimEnd('.', ' ');
        if (s.Length == 0)
            s = "file";
        if (Reserved.Contains(s.Split('.')[0]))
            s = "_" + s;
        if (Encoding.UTF8.GetByteCount(s) > 200)
            s = s.Substring(0, Math.Min(s.Length, 150)) + Path.GetExtension(s);
        return s;
    }

    public static string UniquePath(string folder, string name)
    {
        var path = Path.Combine(folder, name);
        var stem = Path.GetFileNameWithoutExtension(name);
        var ext = Path.GetExtension(name);
        for (int i = 2; File.Exists(path); i++)
            path = Path.Combine(folder, $"{stem} ({i}){ext}");
        return path;
    }

    public static string FormatSize(long bytes) => bytes switch
    {
        < 0 => "unknown size",
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):0.#} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):0.##} GB",
    };
}

public enum DccState { Offered, Waiting, Connecting, Transferring, Done, Failed, Cancelled }

/// <summary>One encrypted file transfer.</summary>
public sealed class DccTransfer
{
    private static int _next;

    internal DccTransfer(string nick, string fileName, long size, bool sending, byte[] key)
    {
        Number = Interlocked.Increment(ref _next);
        Nick = nick;
        FileName = fileName;
        Size = size;
        Sending = sending;
        Key = key;
    }

    /// <summary>The number used in /fsq accept, /fsq reject, /fsq cancel.</summary>
    public int Number { get; }
    public string Nick { get; }
    public string FileName { get; }
    public long Size { get; }
    public bool Sending { get; }
    public string? LocalPath { get; internal set; }
    public DccState State { get; internal set; } = DccState.Offered;
    public string? Error { get; internal set; }
    public bool Passive { get; internal set; }
    public long StartPosition { get; internal set; }
    internal long _position;
    public long Position => Interlocked.Read(ref _position);
    public DateTime Created { get; } = DateTime.UtcNow;
    internal byte[] Key { get; }
    internal IPAddress? RemoteAddress;
    internal int RemotePort;
    internal string? Token;
    internal TcpListener? Listener;
    internal readonly CancellationTokenSource Cts = new();
    public bool IsActive => State is DccState.Offered or DccState.Waiting or DccState.Connecting or DccState.Transferring;

    public void Cancel()
    {
        if (!IsActive)
            return;
        State = DccState.Cancelled;
        Cts.Cancel();
        try
        {
            Listener?.Stop();
        }
        catch (SocketException)
        {
            // already closed
        }
    }

    public override string ToString() =>
        $"#{Number} {(Sending ? "to" : "from")} {Nick}: {FileName} ({DccRequest.FormatSize(Size)}) — {State switch
        {
            DccState.Offered => Sending ? "offered" : "offered to you (/fsq accept " + Number + ")",
            DccState.Waiting => "waiting for the other side",
            DccState.Connecting => "connecting",
            DccState.Transferring => $"{(Size > 0 ? Position * 100 / Size : 0)}%",
            DccState.Done => "done" + (LocalPath != null && !Sending ? " → " + LocalPath : ""),
            DccState.Failed => "failed: " + Error,
            _ => "cancelled",
        }}";
}

/// <summary>
/// Blowfish²-encrypted DCC file transfers, compatible with cpIRC: the offer ("dcc &lt;key&gt; SEND …") and every answer
/// travel inside the Blowfish² query session, so only the two of you know the file, the address and the transfer key;
/// the data is a <see cref="DccStream"/>. Plain DCC stays with AdiIRC itself.
/// </summary>
public sealed class DccTransfers
{
    private readonly IEngineHost _h;
    private readonly Func<string, string, bool> _sendControl;
    private readonly List<DccTransfer> _transfers = new();

    /// <summary>Seconds to wait for the other side to connect or answer.</summary>
    public static int TimeoutSeconds { get; set; } = 120;

    internal DccTransfers(IEngineHost host, Func<string, string, bool> sendControl)
    {
        _h = host;
        _sendControl = sendControl;
    }

    public IReadOnlyList<DccTransfer> All
    {
        get
        {
            lock (_transfers)
                return _transfers.ToList();
        }
    }

    public DccTransfer? Find(int number)
    {
        lock (_transfers)
            return _transfers.FirstOrDefault(t => t.Number == number);
    }

    private void Add(DccTransfer t)
    {
        lock (_transfers)
        {
            _transfers.Add(t);
            // keep the list short: drop old finished ones
            _transfers.RemoveAll(x => !x.IsActive && DateTime.UtcNow - x.Created > TimeSpan.FromHours(6));
        }
    }

    private bool Control(string nick, string body, byte[]? key) =>
        _sendControl(nick, $"dcc {(key != null ? Fsq.B64(key) : "-")} {body}");

    private static string NewToken() => (BitConverter.ToUInt32(Fsq.Random(4), 0) % int.MaxValue + 1).ToString(CultureInfo.InvariantCulture);

    // ---------------- sending ----------------

    /// <summary>Offers a file inside Blowfish². Passive by default (they listen, we connect), which works behind a router.</summary>
    public DccTransfer? Send(string nick, string path, bool passive = true)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
        {
            _h.Info(nick, $"DCC: {path} does not exist.");
            return null;
        }
        var t = new DccTransfer(nick, info.Name, info.Length, sending: true, DccStream.NewKey()) { LocalPath = info.FullName, Passive = passive };
        if (passive)
        {
            t.Token = NewToken();
            t.State = DccState.Waiting;
            if (!Control(nick, $"SEND {DccRequest.QuoteName(t.FileName)} {Advertised()} 0 {t.Size} {t.Token}", t.Key))
            {
                _h.Info(nick, $"DCC: no Blowfish² session with {nick}; /fsq start {nick} first (or use AdiIRC's own /dcc send, which is not encrypted).");
                return null;
            }
            Add(t);
            _h.Info(nick, $"DCC #{t.Number}: offering {t.FileName} ({DccRequest.FormatSize(t.Size)}) to {nick}, end-to-end encrypted (Blowfish²)…");
            StartTimeout(t);
            return t;
        }
        if (_h.DccAddress is not { } address || !TryListen(address, out var listener))
        {
            _h.Info(nick, "DCC: no address to listen on; use the default passive offer (/fsq send nick file).");
            return null;
        }
        t.Listener = listener;
        t.State = DccState.Waiting;
        if (!Control(nick, $"SEND {DccRequest.QuoteName(t.FileName)} {DccRequest.FormatAddress(address)} {((IPEndPoint)listener.LocalEndpoint).Port} {t.Size}", t.Key))
        {
            listener.Stop();
            _h.Info(nick, $"DCC: no Blowfish² session with {nick}; /fsq start {nick} first.");
            return null;
        }
        Add(t);
        _h.Info(nick, $"DCC #{t.Number}: offering {t.FileName} ({DccRequest.FormatSize(t.Size)}) to {nick}, end-to-end encrypted (Blowfish²)…");
        _ = Task.Run(() => AcceptAndRun(t, listener));
        return t;
    }

    private string Advertised() => _h.DccAddress is { } a ? DccRequest.FormatAddress(a) : "0";

    // ---------------- receiving ----------------

    /// <summary>A "dcc &lt;key&gt; &lt;request&gt;" control message from <paramref name="from"/>.</summary>
    internal void Handle(string from, string keyText, string request)
    {
        byte[]? key = null;
        if (keyText != "-")
        {
            key = Fsq.FromB64(keyText);
            if (key is not { Length: DccStream.KeySize })
                return;
        }
        var r = DccRequest.Parse(request);
        if (r == null)
        {
            _h.Info(from, $"DCC: unreadable request from {from}.");
            return;
        }
        switch (r.Command)
        {
            case "SEND":
                if (r.Token != null && r.Port > 0 && FindActive(from, true, t => t.Passive && t.Token == r.Token && t.State == DccState.Waiting) is { } mine)
                {
                    // the answer to our passive offer: connect to them and send
                    if (DccRequest.ParseAddress(r.Host) is not { } addr)
                    {
                        Fail(mine, "they answered with an address that cannot be read: " + r.Host);
                        return;
                    }
                    mine.State = DccState.Connecting;
                    _ = Task.Run(() => ConnectAndRun(mine, addr, r.Port));
                    return;
                }
                if (key == null)
                {
                    _h.Info(from, $"DCC: {from} sent an offer without a transfer key; ignored.");
                    return;
                }
                Offered(from, r, key);
                return;
            case "CHAT":
                _h.Info(from, $"{from} offered an encrypted DCC chat (Blowfish²). This plugin does encrypted file transfers, not chats yet; " +
                    "chat in the query instead (it is end-to-end encrypted as well), or ask them to turn off Blowfish² for DCC (cpIRC: Settings › DCC).");
                return;
            case "RESUME":
                {
                    // they have part of a file we offered: continue at their size
                    var t = FindActive(from, true, x => x.State == DccState.Waiting && (r.Token != null ? x.Token == r.Token : x.Listener != null
                        && ((IPEndPoint)x.Listener.LocalEndpoint).Port == r.Port));
                    if (t == null || r.Position <= 0 || r.Position >= t.Size)
                        return;
                    t.StartPosition = r.Position;
                    Interlocked.Exchange(ref t._position, r.Position);
                    Control(from, r.Token != null
                        ? $"ACCEPT {DccRequest.QuoteName(t.FileName)} 0 {r.Position} {r.Token}"
                        : $"ACCEPT {DccRequest.QuoteName(t.FileName)} {r.Port} {r.Position}", null);
                    _h.Info(from, $"DCC #{t.Number}: {from} resumes {t.FileName} at {DccRequest.FormatSize(r.Position)}.");
                    return;
                }
            case "ACCEPT":
                return; // this plugin does not ask to resume
        }
    }

    private DccTransfer? FindActive(string nick, bool sending, Func<DccTransfer, bool> match)
    {
        lock (_transfers)
            return _transfers.LastOrDefault(t => t.Sending == sending && t.IsActive && Engine.Fold(t.Nick) == Engine.Fold(nick) && match(t));
    }

    private void Offered(string from, DccRequest r, byte[] key)
    {
        if (r.Port == 0 && r.Token == null)
            return;
        var t = new DccTransfer(from, DccRequest.SafeFileName(r.Argument), r.Size, sending: false, key)
        {
            Passive = r.Port == 0,
            RemoteAddress = DccRequest.ParseAddress(r.Host),
            RemotePort = r.Port,
            Token = r.Token,
        };
        if (!t.Passive && t.RemoteAddress == null)
        {
            _h.Info(from, $"DCC: {from} offered {r.Argument} with an unreadable address; ignored.");
            return;
        }
        Add(t);
        _h.Info(from, $"DCC #{t.Number}: {from} offers {t.FileName} ({DccRequest.FormatSize(t.Size)}), end-to-end encrypted (Blowfish²). " +
            $"/fsq accept {t.Number} saves it in {_h.DownloadFolder}; /fsq reject {t.Number} refuses it.");
        StartTimeout(t);
    }

    /// <summary>/fsq accept: saves the offered file under a new name in the download folder.</summary>
    public bool Accept(int number)
    {
        if (Find(number) is not { Sending: false, State: DccState.Offered } t)
            return false;
        Directory.CreateDirectory(_h.DownloadFolder);
        t.LocalPath = DccRequest.UniquePath(_h.DownloadFolder, t.FileName);
        if (!t.Passive)
        {
            t.State = DccState.Connecting;
            _ = Task.Run(() => ConnectAndRun(t, t.RemoteAddress!, t.RemotePort));
            return true;
        }
        // a passive offer: we listen and tell them where (inside Blowfish²)
        if (_h.DccAddress is not { } address || !TryListen(address, out var listener))
        {
            Fail(t, "this is a passive offer and there is no address to listen on (AdiIRC's DCC address, or connect directly)");
            return true;
        }
        t.Listener = listener;
        t.State = DccState.Waiting;
        Control(t.Nick, $"SEND {DccRequest.QuoteName(t.FileName)} {DccRequest.FormatAddress(address)} {((IPEndPoint)listener.LocalEndpoint).Port} {t.Size} {t.Token}", null);
        _ = Task.Run(() => AcceptAndRun(t, listener));
        return true;
    }

    public bool Reject(int number)
    {
        if (Find(number) is not { Sending: false, State: DccState.Offered } t)
            return false;
        t.State = DccState.Cancelled;
        t.Error = "rejected";
        return true;
    }

    // ---------------- connections ----------------

    private bool TryListen(IPAddress address, out TcpListener listener)
    {
        listener = new TcpListener(address.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, _h.DccPort);
        try
        {
            listener.Start(1);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    private void ConnectAndRun(DccTransfer t, IPAddress address, int port)
    {
        try
        {
            using var tcp = new TcpClient(address.AddressFamily);
            var connect = tcp.ConnectAsync(address, port);
            if (!connect.Wait(TimeSpan.FromSeconds(Math.Max(10, TimeoutSeconds))) || t.Cts.IsCancellationRequested)
                throw new IOException($"could not connect to {t.Nick} within {TimeoutSeconds} seconds");
            Run(t, tcp);
        }
        catch (Exception ex) when (ex is IOException or SocketException or AggregateException or ObjectDisposedException or UnauthorizedAccessException)
        {
            Fail(t, Message(ex));
        }
    }

    private void AcceptAndRun(DccTransfer t, TcpListener listener)
    {
        try
        {
            var accept = listener.AcceptTcpClientAsync();
            if (!accept.Wait(TimeSpan.FromSeconds(Math.Max(10, TimeoutSeconds))) || t.Cts.IsCancellationRequested)
                throw new IOException($"{t.Nick} did not connect within {TimeoutSeconds} seconds");
            using var tcp = accept.Result;
            listener.Stop(); // one connection only
            Run(t, tcp);
        }
        catch (Exception ex) when (ex is IOException or SocketException or AggregateException or ObjectDisposedException or InvalidOperationException or UnauthorizedAccessException)
        {
            Fail(t, Message(ex));
        }
        finally
        {
            listener.Stop();
        }
    }

    private static string Message(Exception ex) => ex is AggregateException { InnerException: { } inner } ? inner.Message : ex.Message;

    private void Run(DccTransfer t, TcpClient tcp)
    {
        tcp.NoDelay = true;
        using var stream = new DccStream(tcp.GetStream(), t.Key, offerer: t.Sending, "file");
        t.State = DccState.Transferring;
        var started = DateTime.UtcNow;
        if (t.Sending)
            SendData(t, stream);
        else
            ReceiveData(t, stream);
        if (t.State != DccState.Transferring)
            return;
        t.State = DccState.Done;
        double secs = Math.Max(0.001, (DateTime.UtcNow - started).TotalSeconds);
        long moved = t.Position - t.StartPosition;
        _h.Info(t.Nick, $"DCC #{t.Number}: {(t.Sending ? "sent" : "received")} {t.FileName} ({DccRequest.FormatSize(moved)}, {DccRequest.FormatSize((long)(moved / secs))}/s, encrypted)"
            + (t.Sending ? " to " + t.Nick : " → " + t.LocalPath));
    }

    private static void SendData(DccTransfer t, Stream net)
    {
        using var file = new FileStream(t.LocalPath!, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16);
        file.Position = t.StartPosition;
        // the receiver acknowledges with the 32-bit byte count; read them so its window never fills
        var acks = Task.Run(() => DrainAcks(net, t.Size));
        var buf = new byte[1 << 16];
        int n;
        while ((n = file.Read(buf, 0, buf.Length)) > 0)
        {
            if (t.Cts.IsCancellationRequested)
                throw new IOException("cancelled");
            net.Write(buf, 0, n);
            Interlocked.Add(ref t._position, n);
        }
        net.Flush();
        acks.Wait(TimeSpan.FromSeconds(30));
    }

    private static void DrainAcks(Stream net, long size)
    {
        var ack = new byte[4];
        uint want = (uint)(size & 0xFFFFFFFF);
        try
        {
            while (true)
            {
                int got = 0;
                while (got < 4)
                {
                    int n = net.Read(ack, got, 4 - got);
                    if (n == 0)
                        return;
                    got += n;
                }
                if (Fsq.ReadU32(ack, 0) == want)
                    return;
            }
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException)
        {
            // the send loop reports problems
        }
    }

    private static void ReceiveData(DccTransfer t, Stream net)
    {
        using (var file = new FileStream(t.LocalPath!, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 1 << 16))
        {
            var buf = new byte[1 << 16];
            var ack = new byte[4];
            while (t.Size < 0 || t.Position < t.Size)
            {
                if (t.Cts.IsCancellationRequested)
                    throw new IOException("cancelled");
                int n = net.Read(buf, 0, buf.Length);
                if (n == 0)
                    break;
                if (t.Size > 0 && t.Position + n > t.Size)
                    n = (int)(t.Size - t.Position); // never write more than was offered
                file.Write(buf, 0, n);
                long total = Interlocked.Add(ref t._position, n);
                Fsq.WriteU32(ack, 0, (uint)(total & 0xFFFFFFFF));
                net.Write(ack, 0, 4);
            }
        }
        if (t.Size > 0 && t.Position < t.Size)
            throw new IOException($"the connection closed after {DccRequest.FormatSize(t.Position)} of {DccRequest.FormatSize(t.Size)}");
    }

    private void Fail(DccTransfer t, string why)
    {
        if (t.State == DccState.Cancelled)
            return;
        if (!t.IsActive)
            return;
        t.State = DccState.Failed;
        t.Error = why;
        try
        {
            t.Listener?.Stop();
        }
        catch (SocketException)
        {
            // closed
        }
        _h.Info(t.Nick, $"DCC #{t.Number} ({t.FileName}) {(t.Sending ? "to" : "from")} {t.Nick} failed: {why}");
    }

    private void StartTimeout(DccTransfer t) =>
        _ = Task.Delay(TimeSpan.FromSeconds(Math.Max(10, TimeoutSeconds)), t.Cts.Token).ContinueWith(task =>
        {
            if (!task.IsCanceled && t.State is DccState.Waiting or DccState.Offered)
                Fail(t, t.State == DccState.Offered ? "not accepted in time" : $"no answer from {t.Nick} within {TimeoutSeconds} seconds");
        }, TaskScheduler.Default);
}
