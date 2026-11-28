using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace SetupHelper;

/// <summary>
/// The installer's helper (Inno Setup cannot safely edit AdiIRC's UTF-8 config.ini):
/// <code>
/// Blowfish2Setup list                 AdiIRC settings folders on this computer, best first: "folder|running|last used"
/// Blowfish2Setup running &lt;folder&gt;     exit 1 while an AdiIRC that uses this folder runs
/// Blowfish2Setup register &lt;folder&gt;    adds Plugins\Fish2.dll to [Plugins] in config.ini (kept byte-for-byte otherwise)
/// Blowfish2Setup unregister &lt;folder&gt;  removes it again
/// </code>
/// </summary>
internal static class Program
{
    public const string PluginEntry = @"Plugins\Fish2.dll";

    private static int Main(string[] args)
    {
        try
        {
            switch (args.Length > 0 ? args[0] : "")
            {
                case "list":
                    foreach (var f in AdiFolders.Find())
                        Console.WriteLine($"{f.Folder}|{(f.Running ? "running" : "")}|{f.LastUsed:yyyy-MM-dd}");
                    return 0;
                case "running" when args.Length > 1:
                    return AdiFolders.RunningFolders().Any(r => Same(r, args[1])) ? 1 : 0;
                case "register" when args.Length > 1:
                    return ConfigIni.Change(Path.Combine(args[1], "config.ini"), register: true) ? 0 : 2;
                case "unregister" when args.Length > 1:
                    return ConfigIni.Change(Path.Combine(args[1], "config.ini"), register: false) ? 0 : 2;
            }
            Console.Error.WriteLine("Blowfish2Setup list | running <folder> | register <folder> | unregister <folder>");
            return 3;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(ex.Message);
            return 4;
        }
    }

    public static bool Same(string a, string b) =>
        string.Equals(Path.GetFullPath(a).TrimEnd('\\'), Path.GetFullPath(b).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
}

/// <summary>Where AdiIRC keeps its settings: next to AdiIRC.exe when a config.ini is there (portable), else %LOCALAPPDATA%\AdiIRC.</summary>
internal static class AdiFolders
{
    public sealed class Candidate(string folder, bool running, DateTime lastUsed)
    {
        public string Folder { get; } = folder;
        public bool Running { get; } = running;
        public DateTime LastUsed { get; } = lastUsed;
    }

    private static string LocalFolder => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AdiIRC");

    public static string SettingsFolderFor(string exeFolder) =>
        File.Exists(Path.Combine(exeFolder, "config.ini")) ? exeFolder : LocalFolder;

    /// <summary>The settings folders of the AdiIRC copies that run now.</summary>
    public static List<string> RunningFolders()
    {
        var result = new List<string>();
        using var searcher = new System.Management.ManagementObjectSearcher("SELECT ExecutablePath FROM Win32_Process WHERE Name = 'AdiIRC.exe'");
        foreach (var o in searcher.Get())
        {
            if (o["ExecutablePath"] is string exe && Path.GetDirectoryName(exe) is { } dir)
                result.Add(SettingsFolderFor(dir));
        }
        return result;
    }

    public static List<Candidate> Find()
    {
        var running = RunningFolders();
        var folders = new List<string>(running);
        // installed copies (AdiIRC's own setup registers itself)
        foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
        {
            foreach (var path in new[] { @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AdiIRC", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\AdiIRC" })
            {
                using var key = root.OpenSubKey(path);
                var icon = (key?.GetValue("DisplayIcon") as string)?.Split(',')[0].Trim('"');
                if (!string.IsNullOrEmpty(icon) && Path.GetDirectoryName(icon) is { } dir && Directory.Exists(dir))
                    folders.Add(SettingsFolderFor(dir));
            }
        }
        folders.Add(LocalFolder);
        folders.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AdiIRC"));
        return folders
            .Where(f => File.Exists(Path.Combine(f, "config.ini")))
            .GroupBy(f => Path.GetFullPath(f).TrimEnd('\\'), StringComparer.OrdinalIgnoreCase)
            .Select(g => new Candidate(g.Key, running.Any(r => Program.Same(r, g.Key)), File.GetLastWriteTime(Path.Combine(g.Key, "config.ini"))))
            .OrderByDescending(c => c.Running)
            .ThenByDescending(c => c.LastUsed)
            .ToList();
    }
}

/// <summary>
/// Edits AdiIRC's config.ini without changing anything else: the same encoding (UTF-8 with or without BOM, or the
/// ANSI code page), the same line endings, every other line as it was. A copy is kept as config.ini.before-blowfish2.
/// </summary>
internal static class ConfigIni
{
    private static readonly Regex Entry = new(@"^n(\d+)=(.*)$", RegexOptions.IgnoreCase);

    public static bool Change(string path, bool register)
    {
        if (!File.Exists(path))
        {
            Console.Error.WriteLine("No config.ini in that folder: " + path);
            return false;
        }
        var bytes = File.ReadAllBytes(path);
        bool bom = bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF;
        Encoding encoding;
        string text;
        try
        {
            encoding = new UTF8Encoding(bom, throwOnInvalidBytes: true);
            text = encoding.GetString(bytes, bom ? 3 : 0, bytes.Length - (bom ? 3 : 0));
        }
        catch (DecoderFallbackException)
        {
            encoding = Encoding.Default; // an old ANSI file
            text = encoding.GetString(bytes);
        }
        string eol = text.Contains("\r\n") ? "\r\n" : "\n";
        bool finalEol = text.EndsWith("\n", StringComparison.Ordinal);
        var lines = text.Split(new[] { eol }, StringSplitOptions.None).ToList();
        if (finalEol)
            lines.RemoveAt(lines.Count - 1);

        int start = lines.FindIndex(l => l.Trim().Equals("[Plugins]", StringComparison.OrdinalIgnoreCase));
        int end = start < 0 ? -1 : lines.FindIndex(start + 1, l => l.TrimStart().StartsWith("[", StringComparison.Ordinal));
        if (end < 0)
            end = lines.Count;
        var entries = new List<string>();
        if (start >= 0)
        {
            for (int i = start + 1; i < end; i++)
            {
                var m = Entry.Match(lines[i].Trim());
                if (m.Success)
                    entries.Add(m.Groups[2].Value);
            }
        }
        bool present = entries.Any(IsOurs);
        if (register == present)
            return true; // nothing to do
        if (register)
            entries.Add(Program.PluginEntry);
        else
            entries.RemoveAll(IsOurs);

        // the new [Plugins] section: entries numbered from n0 (AdiIRC reads them in order), other lines kept
        var section = new List<string>();
        if (start >= 0)
        {
            for (int i = start + 1; i < end; i++)
            {
                if (!Entry.IsMatch(lines[i].Trim()) && lines[i].Trim().Length > 0)
                    section.Add(lines[i]);
            }
        }
        for (int i = 0; i < entries.Count; i++)
            section.Insert(i, $"n{i}={entries[i]}");
        if (start >= 0)
        {
            // keep the blank line(s) that separated the section from the next one
            int blanks = 0;
            for (int i = end - 1; i > start && lines[i].Trim().Length == 0; i--)
                blanks++;
            lines.RemoveRange(start + 1, end - start - 1);
            lines.InsertRange(start + 1, section.Concat(Enumerable.Repeat("", blanks)));
        }
        else
        {
            if (lines.Count > 0 && lines[lines.Count - 1].Trim().Length > 0)
                lines.Add("");
            lines.Add("[Plugins]");
            lines.AddRange(section);
        }

        var backup = path + ".before-blowfish2";
        if (!File.Exists(backup))
            File.Copy(path, backup);
        var output = string.Join(eol, lines) + (finalEol || start < 0 ? eol : "");
        var outBytes = encoding.GetBytes(output);
        var tmp = path + ".tmp";
        using (var fs = File.Create(tmp))
        {
            if (bom)
                fs.Write(new byte[] { 0xEF, 0xBB, 0xBF }, 0, 3);
            fs.Write(outBytes, 0, outBytes.Length);
        }
        File.Copy(tmp, path, true);
        File.Delete(tmp);
        Console.WriteLine(register ? "registered" : "unregistered");
        return true;
    }

    private static bool IsOurs(string value) => value.Trim().EndsWith("Fish2.dll", StringComparison.OrdinalIgnoreCase)
        && !value.Trim().EndsWith("Fish2.Core.dll", StringComparison.OrdinalIgnoreCase);
}
