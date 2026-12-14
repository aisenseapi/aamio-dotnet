using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading;

namespace Aamio.Tests;

internal static class LocalStatusVectors
{
    private const int ReaderCases = 168;

    private static byte[]? Input(JsonElement test)
    {
        if (test.TryGetProperty("missing", out var missing) && missing.GetBoolean()) return null;
        byte[] bytes = test.TryGetProperty("input_hex", out var hex)
            ? Convert.FromHexString(hex.GetString()!)
            : Encoding.UTF8.GetBytes(test.GetProperty("input_utf8").GetString()!);
        if (test.TryGetProperty("pad_to_bytes", out var length))
        {
            int start = bytes.Length;
            Array.Resize(ref bytes, length.GetInt32());
            bytes.AsSpan(start).Fill((byte)' ');
        }
        return bytes;
    }

    // A vector's clock may be a fraction of a second. The reader takes whole seconds, rounded down.
    private static long Seconds(JsonElement value) =>
        value.TryGetInt64(out long whole) ? whole : (long)Math.Floor(value.GetDouble());

    // The same reading: the same members in any order, and every number spelled the same.
    // JsonElement.DeepEquals takes 4 and 4.0 for equal, and 0 and -0 (a review of 14 December 2026).
    private static bool Same(JsonElement a, JsonElement b)
    {
        if (a.ValueKind != b.ValueKind) return false;
        switch (a.ValueKind)
        {
            case JsonValueKind.Object:
                var names = new HashSet<string>(StringComparer.Ordinal);
                foreach (var member in a.EnumerateObject())
                {
                    if (!names.Add(member.Name) || !b.TryGetProperty(member.Name, out var other) || !Same(member.Value, other)) return false;
                }
                return b.EnumerateObject().All(member => names.Remove(member.Name)) && names.Count == 0;
            case JsonValueKind.Array:
                return a.GetArrayLength() == b.GetArrayLength() && a.EnumerateArray().Zip(b.EnumerateArray(), Same).All(same => same);
            case JsonValueKind.Number:
                return a.GetRawText() == b.GetRawText();
            case JsonValueKind.String:
                return a.GetString() == b.GetString();
            default:
                return true;
        }
    }

    private static JsonElement Reading(JsonElement test) =>
        LocalStatus.Evaluate(Input(test), Seconds(test.GetProperty("wall_s")), Seconds(test.GetProperty("steady_s")));

    private static string Said(JsonElement reading) =>
        reading.GetProperty("state").GetString() + (reading.TryGetProperty("reason", out var why) ? "/" + why.GetString() : "");

    private static void Disk(JsonElement cases)
    {
        Check.Section("Local status, filesystem boundaries");
        const string absent = """{"state":"unknown","reason":"no_snapshot"}""";
        const string unreadable = """{"state":"unknown","reason":"unreadable"}""";
        DirectoryInfo temp = Directory.CreateTempSubdirectory("aamio-status-");
        string home = Path.Combine(temp.FullName, "home");
        string path = Path.Combine(home, "local-status.json");
        static bool Matches(string directory, string expected)
        {
            using var wanted = JsonDocument.Parse(expected);
            return Same(LocalStatus.Read(directory), wanted.RootElement);
        }
        try
        {
            Check.Ok(Matches(home, absent) && !Directory.Exists(home), "missing home stays absent");
            Directory.CreateDirectory(home);
            Check.Ok(Matches(home, absent) && Directory.GetFileSystemEntries(home).Length == 0, "no lock or snapshot created");
            Check.Ok(Matches("", unreadable) && Matches("https://example.invalid", unreadable), "reject empty home and URLs");
            Directory.CreateDirectory(path);
            Check.Ok(Matches(home, unreadable), "a directory in place of the snapshot");
            Directory.Delete(path);
            var stopped = cases.EnumerateArray().Single(c => c.GetProperty("id").GetString() == "v2_stop_before_clock");
            string goodbye = stopped.GetProperty("expected_utf8").GetString()!;
            byte[] data = Input(stopped)!;
            int raw = data.Length;
            Array.Resize(ref data, 4097);
            data.AsSpan(raw).Fill((byte)' ');
            File.WriteAllBytes(path, data);
            Check.Ok(Matches(home, unreadable), "extra byte after a valid stopped observation");
            File.WriteAllBytes(path, data[..4096]);
            Check.Ok(Matches(home, goodbye), "4096 bytes, stopped header only");
            Check.Ok(File.ReadAllBytes(path).AsSpan().SequenceEqual(data.AsSpan(0, 4096))
                && Directory.GetFileSystemEntries(home).Length == 1, "snapshot and home unchanged");
            if (OperatingSystem.IsWindows())
            {
                using var locked = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None);
                Check.Ok(Matches(home, unreadable), "bounded retries on Windows sharing violation");
                // The wait for the file let an interrupt out of Read (a review of 14 December 2026).
                string said = "";
                bool handedBack = false;
                var reader = new Thread(() =>
                {
                    try { said = LocalStatus.Read(home).GetRawText(); }
                    catch (Exception e) { said = e.GetType().Name; }
                    try { Thread.Sleep(1); }
                    catch (ThreadInterruptedException) { handedBack = true; }
                });
                reader.Start();
                Thread.Sleep(60);
                reader.Interrupt();
                reader.Join();
                Check.Ok(said == unreadable && handedBack, "an interrupt during the wait is unreadable, and stays the caller's");
            }

            // What is missing and what is unreadable (the decisions of 14 December 2026).
            string file = Path.Combine(temp.FullName, "a-file");
            File.WriteAllText(file, "x");
            Check.Ok(Matches(file, absent) && Matches(Path.Combine(file, "deeper"), absent), "a home that is a file is no snapshot");
            Check.Ok(LocalStatus.FileOnTheWay(Path.Combine(file, "deeper")) && !LocalStatus.FileOnTheWay(home)
                && !LocalStatus.FileOnTheWay(Path.Combine(home, "missing")), "a file on the way is told from a missing directory");
            string linked = Path.Combine(temp.FullName, "linked");
            Directory.CreateDirectory(linked);
            try
            {
                File.CreateSymbolicLink(Path.Combine(linked, "local-status.json"), path);
                Check.Ok(Matches(linked, unreadable), "a link in place of the snapshot is not followed");
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Console.WriteLine("  (no symbolic link can be made here; the rule itself is the next check)");
            }
            Check.Ok(!LocalStatus.Ordinary(FileAttributes.Archive | FileAttributes.ReparsePoint, "target", 300), "a link is refused");
            Check.Ok(LocalStatus.Ordinary(FileAttributes.Archive | FileAttributes.ReparsePoint, null, 300),
                "a file kept by a sync client is an ordinary file");
            Check.Ok(!LocalStatus.Ordinary(FileAttributes.Directory, null, 300) && !LocalStatus.Ordinary(FileAttributes.Device, null, 300)
                && !LocalStatus.Ordinary(FileAttributes.Normal, null, 0), "a directory, a device and a pipe are refused");

            // A legal local path is read, and the network is refused before anything is opened.
            Check.Ok(LocalStatus.Url("https://example.invalid") && LocalStatus.Url("file:///C:/home") && !LocalStatus.Url("C://home")
                && !LocalStatus.Url("/srv/a://b") && !LocalStatus.Url(home), "a URL is told from a path");
            static DriveType Fixed(string letter) => DriveType.Fixed;
            Check.Ok(!LocalStatus.Remote(@"C:\home\local-status.json", Fixed) && !LocalStatus.Remote(@"\\?\C:\home\local-status.json", Fixed)
                && !LocalStatus.Remote(@"\\.\C:\home\local-status.json", Fixed)
                && !LocalStatus.Remote(@"\\?\Volume{26a21bda-a627-11d7-9931-806e6f6e6963}\home\local-status.json", Fixed),
                "a local path is local, with or without a device prefix");
            Check.Ok(LocalStatus.Remote(@"\\server\share\home\local-status.json", Fixed)
                && LocalStatus.Remote(@"\\?\UNC\server\share\home\local-status.json", Fixed)
                && LocalStatus.Remote(@"\\.\pipe\home\local-status.json", Fixed)
                && LocalStatus.Remote(@"Z:\home\local-status.json", letter => DriveType.Network)
                && LocalStatus.Remote(@"\\?\Z:\home\local-status.json", letter => DriveType.Network),
                "a share, a pipe and a mapped network drive are not");
            if (OperatingSystem.IsWindows())
            {
                Check.Ok(Matches(@"\\?\" + home, goodbye) && Matches(home.Replace('\\', '/'), goodbye), @"a \\?\ path to a local home is read");
                var took = Stopwatch.StartNew();
                Check.Ok(Matches(@"\\aamio.invalid\share\home", unreadable) && Matches("//aamio.invalid/share/home", unreadable)
                    && took.ElapsedMilliseconds < 1000, "a home on a share is refused without going there");
            }
            else
            {
                Check.Ok(Matches("/" + home, goodbye), "a home written with two leading slashes is read");
            }

            // The clocks Read takes for itself. Nothing above asks the disk reader for "current" (a review of 14 December 2026).
            if (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
            {
                static string Running(long wall, long steady) =>
                    "{\"version\":1,\"generation\":\"f00d10c0de451234\",\"sequence\":4,\"observed_at\":" + wall + ",\"steady_s\":" + steady +
                    ",\"valid_for_s\":30,\"owner\":\"running\",\"listeners\":{\"board\":\"off\",\"lan\":\"off\"},\"presence\":\"off\"," +
                    "\"pokes\":null,\"outbox\":null,\"transports\":null,\"carry\":null,\"wake\":null}";
                string Now(long wallAge, long steadyAge)
                {
                    long steady = Stopwatch.GetTimestamp() / Stopwatch.Frequency;
                    File.WriteAllText(path, Running(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - wallAge, steady - steadyAge));
                    return Said(LocalStatus.Read(home));
                }
                Check.Ok(Now(0, 0) == "current", "the reader's own clocks: written now is current");
                Check.Ok(Now(0, -100) == "unknown/clock_changed", "the reader's own clocks: a steady time ahead of this machine's is clock_changed");
                if (Stopwatch.GetTimestamp() / Stopwatch.Frequency > 60)
                {
                    Check.Ok(Now(40, 40) == "unknown/stale", "the reader's own clocks: 40 s old is stale");
                    Check.Ok(Now(5, 40) == "unknown/clock_changed", "the reader's own clocks: 5 s by one clock and 40 s by the other is clock_changed");
                }
            }
        }
        finally
        {
            temp.Delete(recursive: true);
        }
    }

    internal static int Run(string path)
    {
        Check.Section("Local status, complete readings against shared vectors");
        using var vectors = JsonDocument.Parse(File.ReadAllBytes(path));
        var root = vectors.RootElement;
        var cases = root.GetProperty("reader");
        if (root.GetProperty("format").GetString() != "aamio-local-status-vectors/1" || cases.GetArrayLength() != ReaderCases)
            throw new InvalidDataException("Unknown or incomplete local status vectors");
        foreach (var test in cases.EnumerateArray())
        {
            using var expected = JsonDocument.Parse(test.GetProperty("expected_utf8").GetString()!);
            Check.Ok(Same(Reading(test), expected.RootElement), test.GetProperty("id").GetString()!);
        }

        Check.Section("Local status, the reading as text");
        var most = cases.EnumerateArray().Single(c => c.GetProperty("id").GetString() == "v2_max_bytes");
        string text = LocalStatus.Text(Reading(most));
        // Aamio.Json.Write does not take a JsonElement: the text does, and the SDK's own parser keeps the 64 bits.
        object? count = null;
        if (Json.Parse(text) is Dictionary<string, object?> whole && whole.TryGetValue("sends", out object? sends)
            && sends is Dictionary<string, object?> media && media.TryGetValue("serial", out object? serial)
            && serial is Dictionary<string, object?> counters) counters.TryGetValue("bytes", out count);
        Check.Ok(text.Contains("\"bytes\":9223372036854775807") && count is long bytes && bytes == long.MaxValue,
            "the text of a reading keeps a 64-bit count");

        Disk(cases);
        return Check.Done();
    }
}
