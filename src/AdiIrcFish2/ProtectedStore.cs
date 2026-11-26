using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Fish2;

namespace AdiIrcFish2;

/// <summary>
/// The plugin's data (identity, pins, verifications, channel keys) in one file, protected with DPAPI for the
/// current Windows user: copied to another account or computer it cannot be read.
/// </summary>
internal sealed class ProtectedStore : IEngineStore
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("AdiIRC Blowfish² store v1");
    private readonly string _path;
    private readonly Dictionary<string, string> _values = new(StringComparer.Ordinal);
    private readonly object _lock = new();

    public ProtectedStore(string path)
    {
        _path = path;
        if (!File.Exists(path))
            return;
        var plain = ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy, DataProtectionScope.CurrentUser);
        foreach (var line in Encoding.UTF8.GetString(plain).Split('\n'))
        {
            int tab = line.IndexOf('\t');
            if (tab > 0)
                _values[line.Substring(0, tab)] = line.Substring(tab + 1);
        }
        Array.Clear(plain, 0, plain.Length);
    }

    public string? Get(string key)
    {
        lock (_lock)
            return _values.TryGetValue(key, out var v) ? v : null;
    }

    public void Set(string key, string? value)
    {
        lock (_lock)
        {
            if (value == null)
            {
                if (!_values.Remove(key))
                    return;
            }
            else
            {
                if (_values.TryGetValue(key, out var old) && old == value)
                    return;
                _values[key] = value;
            }
            var sb = new StringBuilder();
            foreach (var kv in _values)
                sb.Append(kv.Key).Append('\t').Append(kv.Value).Append('\n');
            var plain = Encoding.UTF8.GetBytes(sb.ToString());
            var tmp = _path + ".tmp";
            File.WriteAllBytes(tmp, ProtectedData.Protect(plain, Entropy, DataProtectionScope.CurrentUser));
            Array.Clear(plain, 0, plain.Length);
            if (File.Exists(_path))
                File.Replace(tmp, _path, null);
            else
                File.Move(tmp, _path);
        }
    }
}
