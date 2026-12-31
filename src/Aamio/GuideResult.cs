using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;

namespace Aamio;

/// <summary>How many of the keys signed the guide, and which. Keys is how many there are.</summary>
public sealed record GuideSignatures(string Algorithm, int Valid, int Keys, IReadOnlyList<string> By);

/// <summary>
/// What the domains say in DNS about the keys, by domain: <c>match</c> names them, <c>differs</c> has another record,
/// <c>none</c> has no record and <c>unanswered</c> gave no answer. Needed is how many have to match.
/// </summary>
public sealed record GuideDns(int Matching, int Needed, IReadOnlyDictionary<string, string> Domains);

/// <summary>Verifyum's proof of when the signatures existed. Proof is its page, and Seconds how long after the guide was signed.</summary>
public sealed record GuideProof(string Status, string Proof, DateTimeOffset BlockTime, long Seconds);

/// <summary>
/// The memory of guides verified before. First is true when Folder held none, and Saved says that this one is remembered
/// there. Without that an older guide cannot be told from this one next time, and Error says why.
/// </summary>
public sealed record GuideHistory(bool First, bool Saved, string Folder, string? Error);

/// <summary>
/// One file: <c>verified</c>, <c>invalid</c> when it is another than the guide names, or <c>unavailable</c>. Sha256 is what
/// the file has to have, so a copy fetched on its own can be compared with it.
/// </summary>
public sealed record GuideFile(string Status, string Sha256);

/// <summary>
/// What <see cref="Guide.VerifyAsync"/> found. Status is that of all that was asked for, and what the check did not come
/// to is null.
/// </summary>
public sealed class GuideResult
{
    internal const string Verified = "verified";
    internal const string Invalid = "invalid";
    internal const string Expired = "expired";
    internal const string Unavailable = "unavailable";

    internal GuideResult()
    {
    }

    /// <summary><c>verified</c>, <c>invalid</c>, <c>expired</c> or <c>unavailable</c>.</summary>
    public string Status { get; internal set; } = Verified;

    /// <summary>What was wrong, without a full stop. Null when verified.</summary>
    public string? Error { get; internal set; }

    /// <summary>The same as a word for a program, such as <c>guide_signature</c>. Null when verified.</summary>
    public string? ErrorCode { get; internal set; }

    /// <summary>What to do about it. Null when verified.</summary>
    public string? Fix { get; internal set; }

    /// <summary>The revision that was signed. A higher one is newer.</summary>
    public long? Revision { get; internal set; }

    /// <summary>When the guide was signed.</summary>
    public DateTimeOffset? IssuedAt { get; internal set; }

    /// <summary>The first second the guide is no longer valid.</summary>
    public DateTimeOffset? ValidUntil { get; internal set; }

    public GuideSignatures? Signatures { get; internal set; }

    public GuideDns? Dns { get; internal set; }

    public GuideProof? Verifyum { get; internal set; }

    /// <summary>The guide, its signatures and its link to the proof as one SHA-256.</summary>
    public string? PackageId { get; internal set; }

    public GuideHistory? History { get; internal set; }

    /// <summary>
    /// How each file stands, by its path. It is here when the guide itself is verified, also when Status is not: then it is
    /// one of the three files the guide names that failed.
    /// </summary>
    public IReadOnlyDictionary<string, GuideFile>? Files { get; internal set; }

    /// <summary>The exit code <c>aamio guide verify</c> has for this: 0 verified, 1 invalid, 3 expired and 4 unavailable.</summary>
    public int ExitCode => Status switch { Verified => 0, Invalid => 1, Expired => 3, _ => 4 };

    /// <summary>The answer <c>aamio guide verify --json</c> gives, in one line.</summary>
    public string ToJson()
    {
        return Json.Write(Object(
            ("status", Status),
            ("error", Error),
            ("error_code", ErrorCode),
            ("fix", Fix),
            ("revision", Revision),
            ("issued_at", IssuedAt is { } issued ? Moment(issued) : null),
            ("valid_until", ValidUntil is { } until ? Moment(until) : null),
            ("signatures", Signatures is { } made ? Object(("algorithm", made.Algorithm), ("valid", made.Valid), ("keys", made.Keys), ("by", made.By)) : null),
            ("dns", Dns is { } dns ? Object(("matching", dns.Matching), ("needed", dns.Needed), ("domains", dns.Domains)) : null),
            ("verifyum", Verifyum is { } proof ? Object(("status", proof.Status), ("proof", proof.Proof), ("block_time", Moment(proof.BlockTime)), ("seconds", proof.Seconds)) : null),
            ("package_id", PackageId),
            ("history", History is { } history ? Object(("first", history.First), ("saved", history.Saved), ("folder", history.Folder), ("error", history.Error)) : null),
            ("files", Files?.ToDictionary(file => file.Key, file => Object(("status", file.Value.Status), ("sha256", file.Value.Sha256))))));
    }

    /// <summary>The answer for a person, in the lines <c>aamio guide verify</c> gives. The mark in front is for a terminal, which can show it.</summary>
    public string ToText(bool terminal = false)
    {
        bool good = Status == Verified;
        string head = Files != null && !good ? "Not every file verified" : Status switch
        {
            Verified => "Guide verified",
            Invalid => "Guide not verified",
            Expired => "Guide expired",
            _ => "Guide could not be checked",
        };
        var lines = new List<string> { (terminal ? good ? "\u2713 " : "\u2717 " : "") + head, "" };
        if (Files != null)
        {
            void Row(string name, string value) => lines.Add("  " + name.PadRight(13) + " " + value);
            Row("Revision", Revision!.Value.ToString(CultureInfo.InvariantCulture));
            Row("Signatures", $"{Signatures!.Algorithm} ({Signatures.Valid}/{Signatures.Keys})");
            Row("DNS", $"{Dns!.Matching}/{Dns.Domains.Count} domains");
            Row("Verifyum", $"Finalized (+{Verifyum!.Seconds}s)");
            Row("Valid until", Moment(ValidUntil!.Value)[..10]);
            if (Files.Count > 3)
            {
                Row("Files", $"{Files.Values.Count(file => file.Status == Verified)}/{Files.Count} verified");
            }
            if (!History!.Saved)
            {
                lines.Add("");
                lines.Add($"  {History.Folder} could not be written ({History.Error}), so the next check cannot tell an older guide from this one.");
            }
        }
        if (!good)
        {
            if (Files != null)
            {
                lines.Add("");
            }
            lines.Add("  " + char.ToUpperInvariant(Error![0]) + Error[1..] + ".");
            lines.Add("  " + Fix);
        }
        return string.Join('\n', lines);
    }

    public override string ToString() => ToText();

    /// <summary>These fields in this order, without the ones there is nothing to say about.</summary>
    private static Dictionary<string, object?> Object(params (string Name, object? Value)[] fields) =>
        fields.Where(field => field.Value != null).ToDictionary(field => field.Name, field => field.Value);

    internal static string Moment(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);
}
