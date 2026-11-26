using System;
using System.Collections.Generic;
using System.Linq;

namespace Fish2;

/// <summary>
/// Counters a receiver skipped over (a later message arrived first). IRC keeps the order of one sender's lines,
/// so a counter still open after a short while means the message was lost or held back on the way.
/// </summary>
public sealed class Gaps
{
    private const int MaxOpen = 500;
    private readonly Dictionary<uint, DateTime> _open = new();

    public bool Any => _open.Count > 0;

    /// <summary>Counters <paramref name="from"/> up to (not including) <paramref name="to"/> were skipped.</summary>
    public void Open(uint from, uint to, DateTime now)
    {
        for (uint c = from; c < to && _open.Count < MaxOpen; c++)
            _open[c] = now;
    }

    public void Close(uint counter) => _open.Remove(counter);

    /// <summary>How many skipped counters have been open for at least <paramref name="after"/>; each is reported once.</summary>
    public int TakeOverdue(DateTime now, TimeSpan after)
    {
        var due = _open.Where(kv => now - kv.Value >= after).Select(kv => kv.Key).ToList();
        foreach (var c in due)
            _open.Remove(c);
        return due.Count;
    }
}
