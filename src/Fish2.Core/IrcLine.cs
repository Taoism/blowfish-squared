using System;
using System.Collections.Generic;
using System.Text;

namespace Fish2;

/// <summary>A raw IRC line: optional @tags, optional :prefix, command, parameters (the last may be trailing).</summary>
public sealed class IrcLine
{
    public string Tags { get; set; } = "";
    public string Prefix { get; set; } = "";
    public string Command { get; set; } = "";
    public List<string> Params { get; } = new();

    public string Nick => Prefix.IndexOf('!') is var i and > 0 ? Prefix.Substring(0, i) : Prefix;
    public string Param(int i) => i < Params.Count ? Params[i] : "";
    public string Trailing => Params.Count > 0 ? Params[Params.Count - 1] : "";

    public static IrcLine Parse(string line)
    {
        var l = new IrcLine();
        int p = 0;
        line = line.TrimEnd('\r', '\n');
        if (line.StartsWith("@", StringComparison.Ordinal))
        {
            int sp = line.IndexOf(' ');
            l.Tags = sp < 0 ? line.Substring(1) : line.Substring(1, sp - 1);
            p = sp < 0 ? line.Length : sp + 1;
        }
        while (p < line.Length && line[p] == ' ')
            p++;
        if (p < line.Length && line[p] == ':')
        {
            int sp = line.IndexOf(' ', p);
            l.Prefix = sp < 0 ? line.Substring(p + 1) : line.Substring(p + 1, sp - p - 1);
            p = sp < 0 ? line.Length : sp + 1;
        }
        int cs = line.IndexOf(' ', p);
        l.Command = (cs < 0 ? line.Substring(p) : line.Substring(p, cs - p)).ToUpperInvariant();
        p = cs < 0 ? line.Length : cs + 1;
        while (p < line.Length)
        {
            if (line[p] == ':')
            {
                l.Params.Add(line.Substring(p + 1));
                break;
            }
            int sp = line.IndexOf(' ', p);
            if (sp < 0)
            {
                l.Params.Add(line.Substring(p));
                break;
            }
            if (sp > p)
                l.Params.Add(line.Substring(p, sp - p));
            p = sp + 1;
        }
        return l;
    }

    /// <summary>The line again, with the last parameter as trailing.</summary>
    public override string ToString()
    {
        var sb = new StringBuilder();
        if (Tags.Length > 0)
            sb.Append('@').Append(Tags).Append(' ');
        if (Prefix.Length > 0)
            sb.Append(':').Append(Prefix).Append(' ');
        sb.Append(Command);
        for (int i = 0; i < Params.Count; i++)
        {
            sb.Append(' ');
            if (i == Params.Count - 1)
                sb.Append(':');
            sb.Append(Params[i]);
        }
        return sb.ToString();
    }
}
