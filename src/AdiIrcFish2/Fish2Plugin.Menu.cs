using System;
using System.Linq;
using System.Windows.Forms;
using AdiIRCAPIv2.Arguments.WindowInteraction;
using AdiIRCAPIv2.Enumerators;
using AdiIRCAPIv2.Interfaces;
using Fish2;

namespace AdiIrcFish2;

/// <summary>
/// The "Blowfish²" submenu in AdiIRC's query, nick list, channel and server menus, next to FiSH 10's "FiSH" one.
/// Every item runs an /fsq command in that window, so what it does shows there as if typed.
/// </summary>
public partial class Fish2Plugin
{
    private const string NickPrefixes = "~&@%+!.";

    /// <summary>The submenu's name, written like FiSH 10's "FiSH".</summary>
    private const string MenuName = "BLOWFiSH²";

    private void OnMenu(MenuEventArgs e)
    {
        try
        {
            var w = e.Window;
            // a query's menu comes with a window that has no name (and may have no server): use the query window itself
            if (e.MenuType == MenuType.Private && (w?.Server == null || string.IsNullOrEmpty(w.Name)))
                w = QueryWindow(e.Text) ?? w;
            if (_debug)
                Log($"menu {e.MenuType} window '{w?.Name}' text '{e.Text}' server {(w?.Server == null ? "none" : "yes")} items {(e.MenuItems == null ? "none" : e.MenuItems.Count.ToString())}");
            if (w?.Server is not { } server || e.MenuItems == null)
                return;
            ToolStripMenuItem? root = e.MenuType switch
            {
                // a query's menu has the nick in Text (the window's Name is empty there)
                MenuType.Private when (IsNick(e.Text) ? e.Text : IsNick(w.Name) ? w.Name : null) is { } nick => NickMenu(w, server, nick),
                MenuType.Nicklist when SelectedNick(e, w) is { } nick => NickMenu(w, server, nick),
                MenuType.Channel when IsChannelName(server, w.Name) => ChannelMenu(w, server, w.Name),
                MenuType.Server => ServerMenu(w),
                _ => null,
            };
            if (root == null)
                return;
            e.MenuItems.Add(new ToolStripSeparator());
            e.MenuItems.Add(root);
        }
        catch (Exception ex)
        {
            Log("error (menu): " + ex);
        }
    }

    /// <summary>The open query window for this nick, if there is one.</summary>
    private IWindow? QueryWindow(string? nick)
    {
        if (!IsNick(nick))
            return null;
        var active = _host.ActiveIWindow;
        if (active?.Server != null && string.Equals(active.Name, nick, StringComparison.OrdinalIgnoreCase))
            return active;
        return _host.GetWindows?.Cast<object>().OfType<IWindow>()
            .FirstOrDefault(x => x.Server != null && string.Equals(x.Name, nick, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsNick(string? name) => !string.IsNullOrEmpty(name) && "#&!+(@".IndexOf(name![0]) < 0 && !name.Contains(" ");

    private static bool IsChannelName(IServer server, string? name) =>
        !string.IsNullOrEmpty(name) && (server.ChannelPrefix ?? "#&").IndexOf(name![0]) >= 0;

    /// <summary>The one nick the nick list menu is for (none when several are selected).</summary>
    private static string? SelectedNick(MenuEventArgs e, IWindow w)
    {
        var nicks = (e.Text ?? "").Split(new[] { ' ', ',' }, StringSplitOptions.RemoveEmptyEntries).ToList();
        if (nicks.Count == 0 && w.Nicklist?.SelectedNicks is System.Collections.IEnumerable selected)
            nicks = selected.Cast<object>().Select(o => o?.ToString() ?? "").Where(s => s.Length > 0).ToList();
        return nicks.Count == 1 ? nicks[0].TrimStart(NickPrefixes.ToCharArray()) : null;
    }

    private static void Run(IWindow w, string command)
    {
        try
        {
            w.ExecuteCommand(command);
        }
        catch (Exception ex)
        {
            w.OutputText("\u000304Blowfish²\u000f " + ex.Message);
        }
    }

    /// <summary>AdiIRC's own input dialog (it follows AdiIRC's theme); "" when cancelled.</summary>
    private static string Ask(IWindow w, string prompt, string current = "")
    {
        static string Clean(string s) => s.Replace(",", " ").Replace("(", "[").Replace(")", "]").Replace("$", "");
        var result = w.Evaluate($"$input({Clean(prompt)},e,Blowfish²,{Clean(current)})", "");
        return (result ?? "").Trim();
    }

    private static ToolStripMenuItem Item(string text, Action onClick, bool enabled = true, bool check = false)
    {
        var item = new ToolStripMenuItem(text) { Enabled = enabled, Checked = check };
        item.Click += (_, _) => onClick();
        return item;
    }

    private static ToolStripMenuItem Label(string text) => new(text) { Enabled = false };

    private ToolStripMenuItem NickMenu(IWindow w, IServer server, string nick)
    {
        Engine engine;
        bool session, pq, verified, known, pending;
        int held;
        lock (_lock)
        {
            engine = EngineFor(server);
            var s = engine.ActiveSession(nick);
            session = s != null;
            pq = s?.PostQuantum == true;
            known = engine.SafetyNumber(nick) != null;
            verified = engine.IsVerified(nick);
            pending = engine.HasPendingIdentity(nick);
            held = engine.HeldCount(nick);
        }
        var root = new ToolStripMenuItem(MenuName);
        var state = pending ? "identity CHANGED: check it before trusting"
            : session ? "session active" + (pq ? ", post-quantum" : "") + (verified ? ", verified" : ", not verified")
            : known ? "no session right now" : "no Blowfish² seen yet";
        root.DropDownItems.Add(Label($"{nick}: {state}"));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(Item(session ? "Renew session" : "Start session", () => Run(w, "/fsq start " + nick), server.IsConnected));
        root.DropDownItems.Add(Item("Status", () => Run(w, "/fsq status " + nick)));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(Item("Show safety number", () => Run(w, "/fsq safety " + nick), known));
        root.DropDownItems.Add(Item("Compare emoji", () => Run(w, "/fsq emoji " + nick), session));
        root.DropDownItems.Add(Item("Verified", () => Run(w, (verified ? "/fsq unverify " : "/fsq verify ") + nick), known, verified));
        root.DropDownItems.Add(Item("Trust new identity", () => Run(w, "/fsq trust " + nick), pending));
        root.DropDownItems.Add(Item("Allow a handshake without post-quantum", () => Run(w, "/fsq classic " + nick), server.IsConnected));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(Item("Send file encrypted…", () =>
        {
            var file = (w.Evaluate("$sfile($mircdir,Send a file encrypted with Blowfish²,Send)", "") ?? "").Trim();
            if (file.Length > 0)
                Run(w, $"/fsq send {nick} \"{file}\"");
        }, session));
        var waiting = new ToolStripMenuItem(held > 0 ? $"Waiting lines ({held})" : "Waiting lines") { Enabled = held > 0 };
        waiting.DropDownItems.Add(Item("Send without Blowfish²", () => Run(w, "/fsq fallback " + nick)));
        waiting.DropDownItems.Add(Item("Drop them", () => Run(w, "/fsq discard " + nick)));
        root.DropDownItems.Add(waiting);
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(SettingsMenu(w, engine));
        return root;
    }

    private ToolStripMenuItem ChannelMenu(IWindow w, IServer server, string chan)
    {
        Engine engine;
        string? key;
        bool group;
        lock (_lock)
        {
            engine = EngineFor(server);
            key = engine.ChannelKey(chan);
            group = engine.IsGroupChannel(chan);
        }
        bool shared = key != null && !group;
        var root = new ToolStripMenuItem(MenuName);
        root.DropDownItems.Add(Label(chan + ": " + (group ? "group channel" : shared ? "shared key" : "not encrypted with Blowfish²")));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(Item("Group channel (a key per member)", () => Run(w, $"/fsq group {chan}{(group ? " off" : "")}"), check: group));
        root.DropDownItems.Add(Item("Group status", () => Run(w, "/fsq status " + chan), group));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(Item(shared ? "Change shared key…" : "Set shared key…", () =>
        {
            var k = Ask(w, $"Blowfish² key for {chan} - everyone in the channel needs the same one", shared ? "fsq:" + key : "fsq:");
            if (k.Length > 0 && k != "fsq:")
                Run(w, $"/fsq key {chan} {(k.StartsWith("fsq:", StringComparison.OrdinalIgnoreCase) ? k : "fsq:" + k)}");
        }));
        root.DropDownItems.Add(Item("New random key", () => Run(w, "/fsq newkey " + chan)));
        root.DropDownItems.Add(Item("Show key", () => Run(w, "/fsq key " + chan), shared));
        root.DropDownItems.Add(Item("Copy key", () => Clipboard.SetText("fsq:" + key), shared));
        root.DropDownItems.Add(Item("Remove key", () => Run(w, $"/fsq key {chan} -del"), key != null));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(SettingsMenu(w, engine));
        return root;
    }

    private ToolStripMenuItem ServerMenu(IWindow w)
    {
        var root = new ToolStripMenuItem(MenuName);
        Engine engine;
        lock (_lock)
            engine = EngineFor(w.Server);
        root.DropDownItems.Add(Item("My fingerprint", () => Run(w, "/fsq status")));
        root.DropDownItems.Add(Item("Encrypted file transfers", () => Run(w, "/fsq dcc")));
        root.DropDownItems.Add(new ToolStripSeparator());
        foreach (ToolStripItem i in SettingsMenu(w, engine).DropDownItems.Cast<ToolStripItem>().ToList())
            root.DropDownItems.Add(i);
        return root;
    }

    private ToolStripMenuItem SettingsMenu(IWindow w, Engine engine)
    {
        bool pq, mark;
        lock (_lock)
            pq = engine.OfferPostQuantum;
        mark = _store.Get("mark") != "off";
        var root = new ToolStripMenuItem("Settings");
        root.DropDownItems.Add(Item("Post-quantum handshakes (ML-KEM)", () => Run(w, "/fsq pq " + (pq ? "off" : "on")), check: pq));
        root.DropDownItems.Add(Item("Mark decrypted lines with ²", () => Run(w, "/fsq mark " + (mark ? "off" : "on")), check: mark));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(Item("Folder for received files…", () =>
        {
            var dir = (w.Evaluate($"$sdir({DccFolder},Folder for files received with Blowfish²)", "") ?? "").Trim();
            if (dir.Length > 0)
                Run(w, $"/fsq dccfolder \"{dir.TrimEnd('\\')}\"");
        }));
        root.DropDownItems.Add(Item("Port for file transfers…", () =>
        {
            var port = Ask(w, "Port for Blowfish² file transfers - 0 for any free port", _store.Get("dccport") ?? "0");
            if (port.Length > 0)
                Run(w, "/fsq dccport " + port);
        }));
        root.DropDownItems.Add(new ToolStripSeparator());
        root.DropDownItems.Add(Item("Commands (/fsq help)", () => Run(w, "/fsq help")));
        return root;
    }
}
