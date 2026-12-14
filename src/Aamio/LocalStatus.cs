using System;
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Threading;

namespace Aamio;

/// <summary>Unsigned, read-only local observations. Never use them to authorise or retry an operation.</summary>
public static class LocalStatus
{
    private const int MaxBytes = 4096;
    private const int Lifetime = 30;
    private const long MaxCount = (1L << 53) - 1;

    /// <summary>Read only local-status.json in an explicit, trusted local home on the owner's host.</summary>
    public static JsonElement Read(string home)
    {
        if (string.IsNullOrWhiteSpace(home) || Url(home)) return Unknown("unreadable");
        try
        {
            string path = Path.GetFullPath(Path.Combine(home, "local-status.json"));
            // A home on the network is refused here, before anything is opened.
            if (OperatingSystem.IsWindows() && Remote(path)) return Unknown("unreadable");
            byte[] data = Snapshot(path);
            // Stopwatch uses QPC on Windows and CLOCK_MONOTONIC on Linux.
            // Never substitute process uptime when the shared origin is unknown.
            long steady = Stopwatch.IsHighResolution && (OperatingSystem.IsWindows() || OperatingSystem.IsLinux())
                ? Stopwatch.GetTimestamp() / Stopwatch.Frequency : -1;
            return Evaluate(data, DateTimeOffset.UtcNow.ToUnixTimeSeconds(), steady);
        }
        catch (Exception e) when (e is FileNotFoundException or DirectoryNotFoundException)
        {
            // The name, or a directory on the way to it, is not there. A home that is a file is the same answer.
            return Unknown("no_snapshot");
        }
        catch (ThreadInterruptedException)
        {
            // The interrupt came while this waited for the file. It is the caller's: hand it back.
            Thread.CurrentThread.Interrupt();
            return Unknown("unreadable");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException
            or NotSupportedException or System.Security.SecurityException)
        {
            // Where Windows says "path not found", POSIX says "not a directory" for a file on the way.
            return Unknown(e is IOException && !OperatingSystem.IsWindows() && FileOnTheWay(home) ? "no_snapshot" : "unreadable");
        }
    }

    /// <summary>
    /// A reading as JSON text, with every integer as it was written: a 64-bit count is not rounded.
    /// Aamio.Json.Write does not take a JsonElement; send or log this text, or give it to Aamio.Json.Parse.
    /// </summary>
    public static string Text(JsonElement reading) => reading.GetRawText();

    // file://, https://, smb://: a URL is not a path. One letter before the colon is a Windows drive.
    internal static bool Url(string home)
    {
        int at = home.IndexOf("://", StringComparison.Ordinal);
        if (at < 2 || !char.IsAsciiLetter(home[0])) return false;
        for (int i = 1; i < at; i++)
        {
            if (!char.IsAsciiLetterOrDigit(home[i]) && home[i] is not ('+' or '.' or '-')) return false;
        }
        return true;
    }

    // For a full Windows path. \\server\share and \\?\UNC\ are the network, and so is a drive letter mapped to it.
    // \\?\C:\ and \\.\C:\ are the same local file as C:\, and a volume named by its GUID is local.
    // Anything else under \\?\ or \\.\ (a pipe, a mailslot) is not a home.
    internal static bool Remote(string path, Func<string, DriveType>? driveType = null)
    {
        string rest = path;
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
        {
            if (path.Length < 4 || path[2] is not ('?' or '.') || path[3] != '\\') return true;
            rest = path[4..];
            if (rest.StartsWith("Volume{", StringComparison.OrdinalIgnoreCase)) return false;
            if (!Lettered(rest)) return true;
        }
        // The type of a drive letter is kept by this machine: asking for it opens nothing.
        return Lettered(rest) && (driveType ?? (letter => new DriveInfo(letter).DriveType))(rest[..1]) == DriveType.Network;
    }

    private static bool Lettered(string path) =>
        path.Length >= 3 && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\';

    // POSIX answers "not a directory" when something on the way to the name is a file.
    internal static bool FileOnTheWay(string home)
    {
        try
        {
            for (string? way = Path.GetFullPath(home); !string.IsNullOrEmpty(way); way = Path.GetDirectoryName(way))
            {
                if (Directory.Exists(way)) return false;
                if (File.Exists(way)) return true;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            // Not a reason to answer anything but unreadable.
        }
        return false;
    }

    // A file kept by OneDrive or Dropbox is an ordinary file that carries a reparse point, and PowerShell is shown
    // that attribute: it alone must not make a snapshot unreadable (a review of 14 December 2026). A link has a
    // target. A pipe, a socket and a device have no length, and neither has a snapshot.
    internal static bool Ordinary(FileAttributes attributes, string? linkTarget, long length) =>
        (attributes & (FileAttributes.Directory | FileAttributes.Device)) == 0 && linkTarget == null && length != 0;

    private static byte[] Snapshot(string path)
    {
        byte[] data = new byte[MaxBytes + 1];
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                // In a trusted local home the owner replaces ordinary files atomically.
                // Never follow a link at the name, and never open a directory, a device or a pipe.
                FileAttributes kind = File.GetAttributes(path);
                if ((kind & (FileAttributes.Directory | FileAttributes.Device)) != 0) return [];
                var info = new FileInfo(path);
                if (!Ordinary(kind, info.LinkTarget, info.Length)) return [];
                using var file = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete, bufferSize: 1);
                int size = file.ReadAtLeast(data, data.Length, throwOnEndOfStream: false);
                return data[..size];
            }
            catch (Exception e) when (OperatingSystem.IsWindows() && attempt < 9 &&
                (e is UnauthorizedAccessException || e is IOException && (e.HResult & 0xffff) is 32 or 33))
            {
                Thread.Sleep(20); // Brief Windows sharing conflict during atomic replacement.
            }
        }
    }

    /// <summary>Evaluate exact UTF-8 bytes (null for absent) at whole Unix and shared monotonic seconds.</summary>
    public static JsonElement Evaluate(byte[]? snapshot, long wallSeconds, long steadySeconds)
    {
        if (snapshot is null) return Unknown("no_snapshot");
        if (snapshot.Length > MaxBytes) return Unknown("unreadable");
        try
        {
            // JsonDocument borrows its input. Keep the bytes stable through validation and emission.
            using var document = JsonDocument.Parse(snapshot.AsSpan().ToArray(), new JsonDocumentOptions { MaxDepth = 4 });
            var row = Fields(document.RootElement);
            Validate(row);
            if (row["owner"].GetString() == "stopped") return Reading("stopped", null, row);
            long observed = row["observed_at"].GetInt64(), steady = row["steady_s"].GetInt64();
            if (wallSeconds < observed || steadySeconds < steady ||
                Math.Abs((wallSeconds - observed) - (steadySeconds - steady)) > 2)
                return Reading("unknown", "clock_changed", row);
            if (wallSeconds - observed >= Lifetime || steadySeconds - steady >= Lifetime)
                return Reading("unknown", "stale", row);
            return Reading("current", null, row);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException)
        {
            return Unknown("unreadable");
        }
    }

    private static Dictionary<string, JsonElement> Fields(JsonElement value)
    {
        var fields = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        foreach (var pair in value.EnumerateObject())
            Require(fields.TryAdd(pair.Name, pair.Value)); // Decoded keys, including escaped duplicates.
        return fields;
    }

    private static void Require(bool valid)
    {
        if (!valid) throw new JsonException();
    }

    private static long Count(JsonElement value, long max = MaxCount)
    {
        // A number is written without a minus sign: -0 is refused as much as -1.
        if (!value.TryGetInt64(out long n) || n < 0 || n > max || value.GetRawText()[0] == '-') throw new JsonException();
        return n;
    }

    private static void Pair(JsonElement group, string a, string b)
    {
        if (group.ValueKind == JsonValueKind.Null ||
            group.ValueKind == JsonValueKind.String && group.GetString() == "error") return;
        var fields = Fields(group);
        Require(fields.Count == 2);
        Count(fields[a]);
        Count(fields[b]);
    }

    // A closed object has exactly the given number of distinct keys, all required by lookup below.
    private static void Validate(Dictionary<string, JsonElement> row)
    {
        long version = Count(row["version"]);
        Require(version is 1 or 2 && row.Count == (version == 1 ? 14 : 15));
        string generation = row["generation"].GetString() ?? "";
        Require(generation.Length == 16);
        foreach (char c in generation) Require(c is >= '0' and <= '9' or >= 'a' and <= 'f');
        Count(row["sequence"]);
        Count(row["observed_at"]);
        Count(row["steady_s"]);
        Require(Count(row["valid_for_s"]) == Lifetime);
        Require(row["owner"].GetString() is "running" or "stopped");
        Require(row["presence"].GetString() is "off" or "published" or "failed" or "unknown");
        var listeners = Fields(row["listeners"]);
        Require(listeners.Count == 2);
        Require(listeners["board"].GetString() is "off" or "listening" or "retrying");
        Require(listeners["lan"].GetString() is "off" or "requested");
        Pair(row["pokes"], "live", "unanswered");
        Pair(row["outbox"], "pending", "unknown");
        Pair(row["transports"], "up", "down");
        Pair(row["carry"], "awaiting_receipt", "unknown");
        Pair(row["wake"], "active", "uncertain");
        if (version == 1) return;

        var sends = Fields(row["sends"]);
        Require(sends.Count > 0);
        foreach (var (medium, group) in sends)
        {
            Require(medium is "lan" or "tcp" or "serial" or "bt" or "ble" or "sim-radio" or "earshot" or "qrcast" or "other");
            var counts = Fields(group);
            Require(counts.Count == 6);
            foreach (string name in new[] { "confirmed", "queued", "handed_over", "unknown", "bytes", "confirmed_ms" })
                Count(counts[name], long.MaxValue);
        }
    }

    private static JsonElement Unknown(string reason) => Reading("unknown", reason, null);

    private static JsonElement Reading(string state, string? reason, Dictionary<string, JsonElement>? row)
    {
        var output = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(output))
        {
            writer.WriteStartObject();
            writer.WriteString("state", state);
            if (reason != null) writer.WriteString("reason", reason);
            if (row != null)
            {
                foreach (var (name, value) in row)
                {
                    if (state != "current" && name is not ("generation" or "sequence" or "observed_at")) continue;
                    writer.WritePropertyName(name);
                    value.WriteTo(writer);
                }
            }
            writer.WriteEndObject();
        }
        using var result = JsonDocument.Parse(output.WrittenMemory);
        return result.RootElement.Clone();
    }
}
