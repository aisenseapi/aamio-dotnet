using System;
using System.Buffers.Text;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using System.Threading;

namespace Aamio;

/// <summary>
/// What to do about a gate before writing: Bits to work for (-1 for none),
/// Stop with the reason when the send must not happen (null otherwise), Notes
/// for what was passed over, and how long the required work takes here, when
/// a time left was given.
/// </summary>
public sealed record GatePlan(int Bits, string? Stop, IReadOnlyList<string> Notes, double ExpectedSeconds = 0);

/// <summary>
/// What an inbox asks of whoever writes to it, and what this client does about
/// it. The ceilings are the service's own, so an inbox run by a stranger can
/// never make this client spend more CPU than aamio lets any inbox ask for.
/// 32 bits is for an inbox that means to meet only writers with real compute,
/// so the plan weighs the work against the time the inbox has left and says no
/// before it starts, rather than learning it from a 410 an hour later.
/// </summary>
public static class Gate
{
    public const int RequireMaxBits = 32;
    public const int AdviseMaxBits = 18;

    /// <summary>Below this the work is a second or so, and not worth timing first.</summary>
    private const int EstimateFromBits = 17;

    private static readonly Regex NonceShape = new("^[A-Za-z0-9_-]{1,64}\\z", RegexOptions.CultureInvariant);
    private static double _rate;

    // ----------------------------------------------------------- canonical --

    /// <summary>
    /// The text a gate_hash is taken over: keys sorted by their UTF-8 bytes at
    /// every level, no whitespace, integers as integers, an empty object as {},
    /// empty buckets removed, strings escaped only where JSON requires it.
    /// </summary>
    public static string Canonical(IDictionary gate)
    {
        var pruned = new Dictionary<string, object?>();
        foreach (DictionaryEntry e in gate)
        {
            string key = Convert.ToString(e.Key, CultureInfo.InvariantCulture) ?? "";
            bool bucket = key == "require" || key == "advise";
            if (bucket && e.Value is IDictionary m && m.Count == 0)
            {
                continue;
            }
            pruned[key] = e.Value;
        }
        return Json.Canonical(pruned);
    }

    /// <summary>sha256 hex over the canonical text.</summary>
    public static string Hash(IDictionary gate) => Codec.Sha256Hex(Canonical(gate));

    /// <summary>Gate JSON as a dictionary; integers stay integers.</summary>
    public static Dictionary<string, object?> Parse(string text) =>
        Json.Object(text) ?? throw new ArgumentException("a gate is a JSON object");

    // ---------------------------------------------------------------- work --

    /// <summary>What thread work is computed over. key is the X-Key exactly as sent, or empty for an unsigned message, so two line breaks meet.</summary>
    public static string PowInput(string w, string key, string bodySha256, string nonce) =>
        "aamio-pow-v1\n" + w + "\n" + key + "\n" + bodySha256 + "\n" + nonce;

    public static byte[] PowDigest(string w, string key, string bodySha256, string nonce) =>
        Codec.Sha256(Codec.Utf8(PowInput(w, key, bodySha256, nonce)));

    /// <summary>What board work is computed over: no address, a post is not to a thread.</summary>
    public static string BoardPowInput(string key, string bodySha256, string nonce) =>
        "aamio-board-pow-v1\n" + key + "\n" + bodySha256 + "\n" + nonce;

    public static byte[] BoardPowDigest(string key, string bodySha256, string nonce) =>
        Codec.Sha256(Codec.Utf8(BoardPowInput(key, bodySha256, nonce)));

    /// <summary>Leading zero bits from the top bit of the first byte.</summary>
    public static int ZeroBits(ReadOnlySpan<byte> digest)
    {
        int bits = 0;
        foreach (byte b in digest)
        {
            if (b == 0)
            {
                bits += 8;
                continue;
            }
            return bits + BitOperations.LeadingZeroCount((uint)b) - 24;
        }
        return bits;
    }

    public static int ZeroBits(byte[] digest) => ZeroBits(digest.AsSpan());

    /// <summary>The first nonce, counting from 0, whose thread digest reaches bits.</summary>
    public static string Solve(string w, string key, byte[] body, int bits) =>
        Search("aamio-pow-v1\n" + w + "\n" + key + "\n" + Codec.Sha256Hex(body) + "\n", bits, null)!;

    /// <summary>
    /// Solve with a deadline: null when it passes first, and a null deadline is
    /// none. Past the life of the inbox the work buys nothing, and 32 bits can
    /// run for hours.
    /// </summary>
    public static string? SolveUntil(string w, string key, byte[] body, int bits, DateTimeOffset? deadline) =>
        Search("aamio-pow-v1\n" + w + "\n" + key + "\n" + Codec.Sha256Hex(body) + "\n", bits, deadline);

    /// <summary>The first nonce whose board digest reaches bits.</summary>
    public static string SolveBoard(string key, byte[] body, int bits) =>
        Search("aamio-board-pow-v1\n" + key + "\n" + Codec.Sha256Hex(body) + "\n", bits, null)!;

    /// <summary>
    /// Attempts a second the search makes on this machine, timed once and kept.
    /// The estimate before long work is only as good as this number, so it is
    /// the search's own loop that is timed, for a quarter of a second.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public static double HashRate()
    {
        if (Volatile.Read(ref _rate) == 0)
        {
            var search = new PowSearch(Codec.Utf8("aamio-pow-v1\ncalibration\n\n" + new string('0', 64) + "\n"));
            Span<byte> blocks = stackalloc byte[128];
            Span<uint> state = stackalloc uint[8];
            Span<uint> w = stackalloc uint[64];
            long count = 0;
            long start = Stopwatch.GetTimestamp();
            double elapsed;
            do
            {
                for (int i = 0; i < 4096; i++, count++)
                {
                    search.ZeroBits(count, blocks, state, w);
                }
                elapsed = Stopwatch.GetElapsedTime(start).TotalSeconds;
            }
            while (elapsed < 0.25);
            Volatile.Write(ref _rate, count / elapsed);
        }
        return Volatile.Read(ref _rate);
    }

    /// <summary>How long bits of work takes here on average. A lottery: one in a hundred takes about 4.6 times as long.</summary>
    public static double ExpectedSeconds(int bits) => Math.Pow(2, bits) / HashRate();

    /// <summary>A time in seconds as a person would say it.</summary>
    public static string Describe(double seconds)
    {
        if (seconds < 90)
        {
            return Math.Max(1, (long)Math.Round(seconds, MidpointRounding.AwayFromZero)) + " seconds";
        }
        if (seconds < 5400)
        {
            return (long)Math.Round(seconds / 60, MidpointRounding.AwayFromZero) + " minutes";
        }
        return (seconds / 3600).ToString("0.0", CultureInfo.InvariantCulture) + " hours";
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static string? Search(string prefix, int bits, DateTimeOffset? deadline)
    {
        if (bits < 0 || bits > RequireMaxBits)
        {
            throw new ArgumentException("work is 0 to " + RequireMaxBits + " bits");
        }
        var search = new PowSearch(Codec.Utf8(prefix));
        Span<byte> blocks = stackalloc byte[128];
        Span<uint> state = stackalloc uint[8];
        Span<uint> w = stackalloc uint[64];
        for (long n = 0; ; n++)
        {
            if (search.ZeroBits(n, blocks, state, w) >= bits)
            {
                return n.ToString(CultureInfo.InvariantCulture);
            }
            // Every 65536 attempts, a tenth of a second or so here.
            if (deadline != null && (n & 0xFFFF) == 0xFFFF && DateTimeOffset.UtcNow > deadline)
            {
                return null;
            }
        }
    }

    /// <summary>Whether s is a valid X-Work value: 1 to 64 characters of [A-Za-z0-9_-].</summary>
    public static bool IsNonce(string? s) => s != null && NonceShape.IsMatch(s);

    // ---------------------------------------------------------------- plan --

    /// <summary>
    /// Reads a gate and decides. A null or empty gate is nothing to do.
    /// secondsLeft is how long the inbox still takes writes, from
    /// X-Seconds-Left on its gate; negative is unknown. Work that would not be
    /// done by then is not started.
    /// </summary>
    public static GatePlan Plan(IDictionary? gate, double secondsLeft = -1)
    {
        int bits = -1;
        double expected = 0;
        var notes = new List<string>();
        if (gate == null || gate.Count == 0)
        {
            return new GatePlan(bits, null, notes);
        }
        if (gate["require"] is IDictionary require)
        {
            foreach (var (condition, value) in Sorted(require))
            {
                if (condition != "pow" && condition != "per_key" && condition != "write_until")
                {
                    return new GatePlan(bits, "the inbox requires \"" + condition + "\", which this client does not know; nothing was sent", notes);
                }
                if (condition == "pow")
                {
                    int asked = BitsOf(value);
                    if (asked > RequireMaxBits)
                    {
                        return new GatePlan(bits, "the inbox requires " + asked + " bits of work, above the " + RequireMaxBits + " aamio lets an inbox ask for; nothing was sent", notes);
                    }
                    if (secondsLeft >= 0)
                    {
                        expected = asked >= EstimateFromBits ? ExpectedSeconds(asked) : 0;
                        if (expected > secondsLeft)
                        {
                            return new GatePlan(bits, "the inbox requires " + asked + " bits of work, which takes about " + Describe(expected) + " on this machine, and it takes writes for " + Describe(secondsLeft) + " more. The work would not be done before it closes, so it was not started and nothing was sent. Ask the owner for a longer inbox or less work, or send from a machine with more compute", notes);
                        }
                    }
                    bits = Math.Max(bits, asked);
                }
            }
        }
        if (gate["advise"] is IDictionary advise)
        {
            foreach (var (condition, value) in Sorted(advise))
            {
                if (condition != "pow")
                {
                    notes.Add("the inbox advises \"" + condition + "\", which this client does not know, and it was passed over");
                    continue;
                }
                int asked = BitsOf(value);
                if (asked > AdviseMaxBits)
                {
                    notes.Add("the inbox advises " + asked + " bits of work, above the " + AdviseMaxBits + " a client does without asking, and it was passed over");
                    continue;
                }
                bits = Math.Max(bits, asked);
            }
        }
        return new GatePlan(bits, null, notes, expected);
    }

    /// <summary>
    /// The conditions in ordinal order, as the JVM client walks them. Read
    /// through IDictionary's own enumerator: Cast&lt;DictionaryEntry&gt;() goes
    /// through IEnumerable instead, and a Dictionary answers that with
    /// KeyValuePair, which the tests caught on the first run.
    /// </summary>
    private static List<(string Condition, object? Value)> Sorted(IDictionary bucket)
    {
        var conditions = new List<(string Condition, object? Value)>();
        foreach (DictionaryEntry e in bucket)
        {
            conditions.Add((Convert.ToString(e.Key, CultureInfo.InvariantCulture) ?? "", e.Value));
        }
        conditions.Sort((x, y) => string.CompareOrdinal(x.Condition, y.Condition));
        return conditions;
    }

    private static int BitsOf(object? v)
    {
        if (v is IDictionary m && m["bits"] is object bits)
        {
            return bits switch
            {
                long l => (int)Math.Clamp(l, int.MinValue, int.MaxValue),
                int i => i,
                short s => s,
                double d => (int)d,
                decimal c => (int)c,
                BigInteger big => big > int.MaxValue ? int.MaxValue : (int)big,
                _ => 0,
            };
        }
        return 0;
    }
}
