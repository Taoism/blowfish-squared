using System;
using System.Collections.Generic;
using System.IO;

namespace AdiIrcFish2;

/// <summary>
/// Read-only view of FiSH 10's blow.ini: its [FiSH] settings and which contacts have a key. The keys themselves
/// are never read. Used to tell whether FiSH 10 (which hooks below AdiIRC) would encrypt a line.
/// </summary>
internal sealed class BlowIniView
{
    private readonly string? _path;
    private DateTime _stamp;
    private Dictionary<string, Dictionary<string, string>> _sections = new(StringComparer.OrdinalIgnoreCase);

    public BlowIniView(string? path) => _path = path;

    public string? Path => _path;

    /// <summary>blow.ini next to AdiIRC or its settings (Scripts\ first, as the FiSH 10 installer puts it).</summary>
    public static string? Find(string configFolder, string programFolder)
    {
        foreach (var dir in new[] { configFolder, programFolder })
        {
            if (string.IsNullOrEmpty(dir))
                continue;
            foreach (var candidate in new[] { System.IO.Path.Combine(dir, "Scripts", "blow.ini"), System.IO.Path.Combine(dir, "blow.ini") })
            {
                if (File.Exists(candidate))
                    return candidate;
            }
        }
        return null;
    }

    private void Refresh()
    {
        if (_path == null || !File.Exists(_path))
        {
            _sections.Clear();
            return;
        }
        var stamp = File.GetLastWriteTimeUtc(_path);
        if (stamp == _stamp)
            return;
        _stamp = stamp;
        var sections = new Dictionary<string, Dictionary<string, string>>(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, string>? current = null;
        foreach (var raw in File.ReadAllLines(_path))
        {
            var line = raw.Trim();
            if (line.StartsWith("[", StringComparison.Ordinal) && line.EndsWith("]", StringComparison.Ordinal))
            {
                var name = line.Substring(1, line.Length - 2);
                if (!sections.TryGetValue(name, out current))
                    sections[name] = current = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                continue;
            }
            int eq = line.IndexOf('=');
            if (current != null && eq > 0)
            {
                var key = line.Substring(0, eq).Trim();
                // only whether a key exists matters; its value stays unread
                current[key] = key.Equals("key", StringComparison.OrdinalIgnoreCase) ? (line.Length > eq + 1 ? "1" : "") : Unquote(line.Substring(eq + 1).Trim());
            }
        }
        _sections = sections;
    }

    /// <summary>Windows' INI reader (which FiSH 10 uses) drops one pair of surrounding quotes: plain_prefix="+p ".</summary>
    private static string Unquote(string v) =>
        v.Length >= 2 && ((v[0] == '"' && v[v.Length - 1] == '"') || (v[0] == '\'' && v[v.Length - 1] == '\'')) ? v.Substring(1, v.Length - 2) : v;

    private string? Setting(string name)
    {
        Refresh();
        return _sections.TryGetValue("FiSH", out var s) && s.TryGetValue(name, out var v) ? v : null;
    }

    private bool Bool(string name, bool fallback)
    {
        var v = Setting(name);
        if (v == null)
            return fallback;
        return v == "1" || v.Equals("true", StringComparison.OrdinalIgnoreCase) || v.Equals("on", StringComparison.OrdinalIgnoreCase);
    }

    public string PlainPrefix => Setting("plain_prefix") ?? "+p ";

    /// <summary>FiSH 10 contact names: '[' and ']' become '~'.</summary>
    private static string Contact(string name) => name.Replace('[', '~').Replace(']', '~');

    private bool HasKey(string section) =>
        _sections.TryGetValue(Contact(section), out var s) && s.TryGetValue("key", out var k) && k.Length > 0;

    /// <summary>The same decision FiSH 10 makes before encrypting an outgoing line.</summary>
    public bool WouldEncrypt(string network, string command, string target)
    {
        Refresh();
        if (_path == null || !Bool("process_outgoing", true))
            return false;
        if (command == "NOTICE" && !Bool("encrypt_notice", false))
            return false;
        if (command is not ("PRIVMSG" or "NOTICE"))
            return false;
        return HasKey(network + ":" + target) || HasKey(target);
    }
}
