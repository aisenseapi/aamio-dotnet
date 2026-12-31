using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Aamio;

/// <summary>
/// Whether the guide at https://aamio.at/llms.txt is the one AI SENSE AS signed, as <c>aamio guide verify</c> says it in
/// aamio-python and aamio for Node. It needs no client, account, inbox, key or home of yours.
/// </summary>
/// <remarks>
/// The guide is signed with two of three keys, and the three public keys are in this package, so what a page says about
/// its own keys counts for nothing here. The rules are those of https://aamio.at/llms-verify.md for a client that knows
/// the keys beforehand:
/// <list type="number">
/// <item>The guide, its signatures and the link to its time proof come whole from aamio.at, over HTTPS, with no redirect.</item>
/// <item>Two different keys of the three signed it, and the text is the one they signed, for that address.</item>
/// <item>It runs for exactly 400 days, and this machine's clock is within them.</item>
/// <item>aamio.at and at least two of the four other domains name the same three keys in DNS.</item>
/// <item>Verifyum has a finalized proof, signed by its service, that the signatures existed within 300 seconds.</item>
/// <item>It is no older than a guide verified from this home before, nor than the one this package was released with.</item>
/// </list>
/// A verified guide gives nobody permission to act. It says where the words come from, and that they are whole.
/// </remarks>
public static class Guide
{
    private const string Origin = "https://aamio.at";
    private const string Document = "/llms.txt";
    private const string Signed = "/llms.txt.jws";
    private const string Link = "/llms.txt.jws.verifyum.json";
    private static readonly string[] Files = { "/llms-verify.md", "/api.md", "/llms-full.txt" };

    // The host of the guide first. The other four stand by, and have a say in DNS alone.
    private static readonly string[] Domains = { "aamio.at", "aamio.no", "aamio.pl", "aamio.org", "aamio.la" };
    private const int DomainsNeeded = 3;
    private const int Days = 400;
    private const int ProofSeconds = 300;
    private const int FileMost = 2 * 1024 * 1024;
    private const int SmallMost = 4096;
    private const int ProofMost = 256 * 1024;

    private const string Policy = "v=aamio1; alg=Ed448; threshold=2; keys=3";
    private static readonly string[] HostLines = { "Aamio-Guide-Mirrors: " + string.Join(' ', Domains), "Aamio-Guide-Mode: single-production-v1" };
    private static readonly string[] ProofFields = { "schema", "protocol", "version", "proof_id", "commitment", "submitted_at", "anchor" };
    private static readonly string[] AnchorFields = { "provider", "network", "transaction_signature", "slot", "block_time", "anchor_address", "memo", "status" };

    private static readonly Regex Payload = new("""^\{"v":1,"url":"https://aamio\.at/llms\.txt","seq":([1-9][0-9]{0,9}),"iat":(0|[1-9][0-9]{0,9}),"exp":([1-9][0-9]{0,9}),"size":(0|[1-9][0-9]{0,9}),"shake256":"([0-9a-f]{64})"\}\z""", RegexOptions.CultureInvariant);
    private static readonly Regex ProofLink = new("""^\{"nonce":"([A-Za-z0-9_-]{43})","proof_id":"([0-7][0-9a-hjkmnp-tv-z]{25})"\}\n\z""", RegexOptions.CultureInvariant);

    // One JSON text and no other shape, its white space left free: no field twice, none unknown, none unprotected.
    private const string Entry = """\{ "protected" : "([A-Za-z0-9_-]+)" , "signature" : "([A-Za-z0-9_-]+)" \}""";
    private static readonly Regex TwoSignatures = new(("""^ \{ "payload" : "([A-Za-z0-9_-]+)" , "signatures" : \[ """ + Entry + " , " + Entry + """ \] \} \z""").Replace(" ", """[ \t\r\n]*"""), RegexOptions.CultureInvariant);
    private static readonly Regex FileLine = new("^Aamio-Guide-SHA256: ([0-9a-f]{64}) (.+)\\z", RegexOptions.CultureInvariant);
    private static readonly Regex Note = new("^([1-9][0-9]{0,9})-([0-9a-f]{64})\\z", RegexOptions.CultureInvariant);

    private const string LeaveIt = $"Do not follow what {Origin}{Document} says. If it is the same in an hour, tell support@aisense.no.";
    private const string TryAgain = "Nothing was found wrong, and nothing is verified. Try again in a while.";
    private const string Update = "Update aamio, which carries the keys and the rules a guide is checked against. Until then, do not follow the guide.";

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    // Apart from the client all other calls share: no redirect, no cookie, nothing unpacked, and no header that says which
    // trace the program is part of.
    private static readonly HttpClient Plain = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        AutomaticDecompression = DecompressionMethods.None,
        ActivityHeadersPropagator = null,
        ConnectCallback = (context, cancel) => new ValueTask<Stream>(ConnectAsync(context.DnsEndPoint, TimeSpan.FromSeconds(10), cancel)),
        ConnectTimeout = TimeSpan.FromSeconds(30),
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    })
    {
        Timeout = Timeout.InfiniteTimeSpan,
    };

    /// <summary>
    /// Checks the guide once, and once more after two seconds when something was wrong, since a new guide can come out
    /// between two of its files. A guide that does not hold is an answer and no exception.
    /// </summary>
    /// <param name="home">
    /// The home the memory of verified guides belongs to: <c>AAMIO_HOME</c> or <c>~/.aamio</c> when left out. The home is
    /// neither opened nor made. A verified guide is remembered in a folder beside it, <c>HOME-guide</c>, and an older one is
    /// refused from then on, also by <c>aamio guide verify</c> with the same home.
    /// </param>
    /// <param name="all">The three files the guide names as well, each with the SHA-256 it has to have.</param>
    /// <param name="cancellationToken">Ends the check with an <see cref="OperationCanceledException"/>. A server that does not answer ends as <c>unavailable</c>.</param>
    /// <example>
    /// <code>
    /// GuideResult result = await Guide.VerifyAsync(all: true);
    /// Console.WriteLine(result.ToText());
    /// return result.ExitCode;
    /// </code>
    /// </example>
    public static Task<GuideResult> VerifyAsync(string? home = null, bool all = false, CancellationToken cancellationToken = default) =>
        CheckAsync(home, all, new World(), cancellationToken);

    internal static async Task<GuideResult> CheckAsync(string? home, bool all, World world, CancellationToken cancel)
    {
        string folder = FolderOf(home);
        bool first = false;
        for (bool again = true; ; again = false)
        {
            cancel.ThrowIfCancellationRequested();
            var answer = new GuideResult();
            try
            {
                Dictionary<long, HashSet<string>> seen = Known(folder);
                // A second look finds what the first one wrote, and that is no older check.
                first = again ? seen.Count == 0 : first;
                await OnceAsync(answer, seen, first, folder, all, world, cancel).ConfigureAwait(false);
            }
            catch (Stopped stop)
            {
                (answer.Status, answer.Error, answer.ErrorCode, answer.Fix) = (stop.Status, stop.Message, stop.Code, stop.Fix);
            }
            // A new guide can come out between two of the files, and then they do not fit each other. Twice is no accident.
            if (answer.Status != GuideResult.Invalid || !again)
            {
                return answer;
            }
            await Task.Delay(world.Again, cancel).ConfigureAwait(false);
        }
    }

    /// <summary>Beside the home and not in it: a client can still make the home, and nothing here makes it look made.</summary>
    internal static string FolderOf(string? home)
    {
        if (string.IsNullOrEmpty(home))
        {
            home = Environment.GetEnvironmentVariable("AAMIO_HOME");
        }
        if (string.IsNullOrEmpty(home))
        {
            // The other clients go by this variable on Windows, where .NET asks the system.
            string? user = OperatingSystem.IsWindows() ? Environment.GetEnvironmentVariable("USERPROFILE") : null;
            home = Path.Combine(string.IsNullOrEmpty(user) ? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile) : user, ".aamio");
        }
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(home)) + "-guide";
    }

    private static async Task OnceAsync(GuideResult answer, Dictionary<long, HashSet<string>> seen, bool first, string folder, bool all, World world, CancellationToken cancel)
    {
        byte[] text = await FileAsync(world, Document, FileMost, cancel).ConfigureAwait(false);
        byte[] signed = await FileAsync(world, Signed, SmallMost, cancel).ConfigureAwait(false);
        byte[] link = await FileAsync(world, Link, SmallMost, cancel).ConfigureAwait(false);
        Statement about = SignedAbout(text, signed, world);
        if (!Lines(text, "aamio-guide-mirrors", "aamio-guide-host", "aamio-guide-mode").SequenceEqual(HostLines))
        {
            throw Bad("guide_policy", "the guide's own lines about its hosts are not the ones this aamio knows", Update);
        }
        Match linked = ProofLink.Match(Codec.Utf8(link));
        if (!linked.Success)
        {
            throw Bad("guide_malformed", $"what is at {Origin}{Link} is not a link to one proof");
        }
        string nonce = linked.Groups[1].Value, proofId = linked.Groups[2].Value;
        answer.Revision = about.Revision;
        answer.IssuedAt = DateTimeOffset.FromUnixTimeSeconds(about.Issued);
        answer.ValidUntil = DateTimeOffset.FromUnixTimeSeconds(about.Expires);
        answer.Signatures = new GuideSignatures("Ed448", about.By.Count, world.Keys.Count, about.By);
        long newest = seen.Keys.Append(world.Newest.Revision).Max();
        if (about.Revision < newest)
        {
            throw Bad("guide_older", $"{Domains[0]} serves revision {about.Revision}, and revision {newest} is known here already");
        }
        long now = world.Clock();
        if (now >= about.Expires)
        {
            throw new Stopped(GuideResult.Expired, "guide_expired", $"the guide ran out at {Moment(about.Expires)}, and this machine's clock says {Moment(now)}",
                "Do not follow it until a new one is out. If the clock is wrong, set it and try again.");
        }
        Task<long> proof = ProvenAtAsync(world, signed, nonce, proofId, about.Issued, cancel);
        Task<string[]> asked = Task.WhenAll(Domains.Select(domain => DomainAsync(world, domain, cancel)));
        // What the domains say is judged first, so a proof that failed waits for its turn.
        await Task.WhenAll(proof, asked).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        cancel.ThrowIfCancellationRequested();
        string[] said = await asked.ConfigureAwait(false);
        Dictionary<string, string> states = Domains.Zip(said).ToDictionary(pair => pair.First, pair => pair.Second);
        answer.Dns = new GuideDns(said.Count(state => state == "match"), DomainsNeeded, states);
        Agreed(states);
        long at = await proof.ConfigureAwait(false);
        if (now < Math.Max(about.Issued, at))
        {
            throw new Stopped(GuideResult.Unavailable, "clock_behind", $"the guide was signed at {Moment(about.Issued)}, and this machine's clock says {Moment(now)}", "Set the clock and try again.");
        }
        answer.Verifyum = new GuideProof("finalized", $"https://{proofId}.verifyum.com/", DateTimeOffset.FromUnixTimeSeconds(at), at - about.Issued);
        byte[][] parts = { Codec.Sha256(text), Codec.Sha256(signed), Codec.Sha256(link) };
        string package = Codec.Sha256Hex(parts.SelectMany(part => part).ToArray());
        answer.PackageId = package;
        string? unsaved = Remember(folder, about.Revision, package, about.Digest, world.Clock());
        var signedAs = new HashSet<string>(seen.GetValueOrDefault(about.Revision) ?? new HashSet<string>()) { package };
        if (about.Revision == world.Newest.Revision)
        {
            signedAs.Add(world.Newest.Package);
        }
        if (signedAs.Count > 1)
        {
            throw Bad("guide_conflict", $"two different guides are signed as revision {about.Revision}", "Do not follow either. Wait for a higher revision, and tell support@aisense.no.");
        }
        answer.History = new GuideHistory(first, unsaved == null, folder, unsaved);
        var files = new Dictionary<string, GuideFile>();
        foreach (var (path, digest) in new[] { Document, Signed, Link }.Zip(parts))
        {
            files[path] = new GuideFile(GuideResult.Verified, Codec.Hex(digest));
        }
        answer.Files = files;
        if (all)
        {
            await OthersAsync(world, files, Named(text), cancel).ConfigureAwait(false);
        }
    }

    private static async Task<byte[]> FileAsync(World world, string path, int most, CancellationToken cancel)
    {
        try
        {
            return await world.Fetch(Origin + path, most, cancel).ConfigureAwait(false);
        }
        catch (Unfetched e)
        {
            throw new Stopped(GuideResult.Unavailable, "guide_unavailable", $"could not fetch {Origin}{path}: {e.Message}", TryAgain);
        }
    }

    /// <summary>What two of the three keys have signed about this text.</summary>
    private static Statement SignedAbout(byte[] text, byte[] signed, World world)
    {
        Match found = TwoSignatures.Match(Codec.Utf8(signed));
        if (!found.Success)
        {
            throw Bad("guide_malformed", $"what is at {Origin}{Signed} is not one text with two signatures");
        }
        string payload = found.Groups[1].Value;
        var by = new List<string>();
        foreach (int entry in new[] { 2, 4 })
        {
            string header = found.Groups[entry].Value;
            string? name = world.Keys.Keys.FirstOrDefault(key => header == Codec.B64Url(Codec.Utf8($$"""{"alg":"Ed448","kid":"{{key}}","typ":"aamio-doc+jws"}""")));
            byte[]? signature = Raw(found.Groups[entry + 1].Value, Ed448.SignatureBytes);
            if (name == null || signature == null || by.Contains(name))
            {
                throw Bad("guide_malformed", $"what is at {Origin}{Signed} does not hold signatures by two different keys");
            }
            if (!Ed448.Verify(Codec.UnB64Url(world.Keys[name]), Codec.Utf8(header + "." + payload), signature))
            {
                throw Bad("guide_signature", $"the signature by {name} does not fit");
            }
            by.Add(name);
        }
        Match fields = Payload.Match(Codec.Utf8(Raw(payload) ?? Array.Empty<byte>()));
        if (!fields.Success)
        {
            throw Bad("guide_malformed", $"what is signed is not a revision of {Origin}{Document}", Update);
        }
        long Number(int group) => long.Parse(fields.Groups[group].Value, NumberStyles.None, CultureInfo.InvariantCulture);
        long revision = Number(1), issued = Number(2), expires = Number(3), size = Number(4);
        string digest = fields.Groups[5].Value;
        if (revision >= 1L << 31 || expires >= 1L << 32)
        {
            throw Bad("guide_malformed", "what is signed has a number past what a revision or a time can be");
        }
        if (size != text.Length || digest != Ed448.Shake256Hex(text))
        {
            throw Bad("guide_changed", $"the text at {Origin}{Document} is not the one that was signed");
        }
        if (expires - issued != Days * 86400L)
        {
            throw Bad("guide_policy", $"the guide is signed for another time than {Days} days", Update);
        }
        return new Statement(revision, issued, expires, digest, by);
    }

    /// <summary>
    /// The lines that begin with one of these names, in any case and a few spaces in. A line that could be taken for one of
    /// the guide's own has to be one, letter for letter, and that is for the caller to see.
    /// </summary>
    private static List<string> Lines(byte[] text, params string[] names)
    {
        static bool Begins(ReadOnlySpan<char> line, string name) =>
            line.Length >= name.Length && Ascii.EqualsIgnoreCase(line[..name.Length], name)
            && (line.Length == name.Length || !(char.IsAsciiLetterOrDigit(line[name.Length]) || line[name.Length] == '_'));
        return Codec.Utf8(text).Split('\n').Where(line => names.Any(name => Begins(line.AsSpan().TrimStart(" \t\r\f\v"), name))).ToList();
    }

    /// <summary>The three files the signed guide names, each with its SHA-256, in one line each.</summary>
    private static List<(string Path, string Sha256)> Named(byte[] text)
    {
        List<(string Path, string Sha256)> found = Lines(text, "aamio-guide-sha256").Select(line => FileLine.Match(line)).Select(line => (line.Groups[2].Value, line.Groups[1].Value)).ToList();
        return found.Select(file => file.Path).SequenceEqual(Files) ? found
            : throw Bad("files_unclear", "the guide does not name its three files in the way this aamio knows", "The guide itself is verified. " + Update);
    }

    private static async Task OthersAsync(World world, Dictionary<string, GuideFile> files, List<(string Path, string Sha256)> named, CancellationToken cancel)
    {
        var changed = new List<string>();
        var missing = new List<string>();
        foreach (var (path, wanted) in named)
        {
            string status = GuideResult.Verified;
            try
            {
                if (Codec.Sha256Hex(await world.Fetch(Origin + path, FileMost, cancel).ConfigureAwait(false)) != wanted)
                {
                    status = GuideResult.Invalid;
                    changed.Add(Origin + path);
                }
            }
            catch (Unfetched e)
            {
                status = GuideResult.Unavailable;
                missing.Add($"{Origin}{path} ({e.Message})");
            }
            files[path] = new GuideFile(status, wanted);
        }
        string lacking = "could not be fetched: " + string.Join(", ", missing);
        if (changed.Count > 0)
        {
            throw Bad("file_changed", "not the file the guide names: " + string.Join(", ", changed) + (missing.Count > 0 ? ", and " + lacking : ""), "The guide itself is verified. Do not follow a file that is not.");
        }
        if (missing.Count > 0)
        {
            throw new Stopped(GuideResult.Unavailable, "file_unavailable", lacking, "The guide itself is verified. Try again in a while for the rest.");
        }
    }

    /// <summary>match when a domain names the three keys in DNS, each in one record of its own, and differs, none or unanswered if not.</summary>
    private static async Task<string> DomainAsync(World world, string domain, CancellationToken cancel)
    {
        var wanted = world.Keys.Select(key => (Name: $"{key.Key}._aamio-sign.{domain}", Value: $"v=aamio1; pk={key.Value}")).Prepend((Name: $"_aamio-sign.{domain}", Value: Policy));
        foreach (var (name, value) in wanted)
        {
            List<string> found;
            try
            {
                found = await world.Txt(name, cancel).ConfigureAwait(false);
            }
            catch (Unanswered)
            {
                return "unanswered";
            }
            if (found.Count != 1 || found[0] != value)
            {
                return found.Count > 0 ? "differs" : "none";
            }
        }
        return "match";
    }

    /// <summary>
    /// Nothing when the domains that name the keys are enough and the guide's own is one of them. A domain with no record
    /// says no more about the keys than one that gives no answer. Another record speaks against them.
    /// </summary>
    private static void Agreed(Dictionary<string, string> states)
    {
        List<string> agree = Domains.Where(domain => states[domain] == "match").ToList();
        List<string> quiet = Domains.Where(domain => states[domain] is "none" or "unanswered").ToList();
        if (agree.Count >= DomainsNeeded && agree.Contains(Domains[0]))
        {
            return;
        }
        string said = $"{agree.Count} of the {Domains.Length} domains name the three keys in DNS, and it takes {DomainsNeeded} with {Domains[0]} among them";
        if (agree.Count + quiet.Count >= DomainsNeeded && (agree.Contains(Domains[0]) || quiet.Contains(Domains[0])))
        {
            throw new Stopped(GuideResult.Unavailable, "dns_unavailable", $"{said}. No record came from {string.Join(", ", quiet)}", "Nothing is verified. Try again in a while, or from another network.");
        }
        throw Bad("dns_mismatch", said, "Do not follow the guide. Try from another network, and update aamio, in case the keys are new.");
    }

    /// <summary>The time Verifyum has for the signatures, from a finalized proof its service signed, in seconds since 1970.</summary>
    private static async Task<long> ProvenAtAsync(World world, byte[] signed, string nonce, string proofId, long issued, CancellationToken cancel)
    {
        string manifest = $$"""{"file":{"hash":{"algorithm":"sha256","value":"{{Codec.Sha256Hex(signed)}}"},"size":"{{signed.Length}}"},"nonce":"{{nonce}}","protocol":"verifyum","version":2}""";
        string commitment = Codec.Sha256Hex("verifyum:commitment:v2\n" + manifest);
        Dictionary<string, object?> proof = await VerifyumAsync(world, $"https://{proofId}.verifyum.com/.well-known/verifyum.json", cancel).ConfigureAwait(false);
        proof.Remove("service_signature", out object? made);
        if (!(proof.GetValueOrDefault("anchor") is Dictionary<string, object?> anchor && Holds(proof, ProofFields) && Holds(anchor, AnchorFields)
            && proof["schema"] is "https://verifyum.com/schema/proof-v2.json" && proof["protocol"] is "verifyum" && proof["version"] is 2L or 2.0
            && proof["proof_id"] as string == proofId && proof["commitment"] as string == "sha256:" + commitment
            && anchor["provider"] is "solana" && anchor["network"] is "mainnet-beta" && anchor["status"] is "finalized"
            && anchor["memo"] as string == $"verifyum:v2:id={proofId};alg=sha256;commitment={commitment}"
            && anchor["block_time"] is string time && Regex.IsMatch(time, "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\\z", RegexOptions.CultureInvariant)))
        {
            throw Bad("proof_invalid", "the proof at Verifyum is not a finalized one for these signatures");
        }
        Dictionary<string, object?> service = await VerifyumAsync(world, "https://verifyum.com/.well-known/verifyum-service-keys.json", cancel).ConfigureAwait(false);
        var by = made as Dictionary<string, object?>;
        Dictionary<string, object?>? key = (service.GetValueOrDefault("keys") as List<object?>)?.OfType<Dictionary<string, object?>>().FirstOrDefault(each =>
            by != null && Equals(Number(each.GetValueOrDefault("key_id")), Number(by.GetValueOrDefault("key_id"))) && each.GetValueOrDefault("network") is "mainnet-beta"
            && each.GetValueOrDefault("algorithm") is "ed25519" && by.GetValueOrDefault("algorithm") is "ed25519" && each.GetValueOrDefault("status") is "active" or "retired");
        string? listed = key?.GetValueOrDefault("public_key") as string, signature = by?.GetValueOrDefault("value") as string;
        string whole = Json.Canonical(proof);
        // A text with half a character in it has no bytes of its own, so nobody has signed it.
        if (Raw(listed, 32) == null || Raw(signature, 64) == null || Codec.Utf8(Codec.Utf8(whole)) != whole || !Aamio.Keys.Verify(listed, signature, whole)
            || !DateTimeOffset.TryParseExact(time, "yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset block))
        {
            throw Bad("proof_invalid", "the proof is not signed by a key Verifyum names");
        }
        long at = block.ToUnixTimeSeconds();
        if (at < issued || at - issued > ProofSeconds)
        {
            throw Bad("proof_invalid", $"the signatures were there at {Moment(at)}, and not within {ProofSeconds} seconds after {Moment(issued)}");
        }
        return at;
    }

    /// <summary>A whole number as the integer it is, however it was written: 2.0 is 2, as it is in JavaScript and to Python here.</summary>
    private static object? Number(object? value) => value is double number && Math.Abs(number) < 1L << 53 && number == Math.Floor(number) ? (long)number : value;

    /// <summary>Whether the fields are these and no other, each a text or a whole number that every JSON reader has, but for the anchor.</summary>
    private static bool Holds(Dictionary<string, object?> value, string[] fields) =>
        value.Count == fields.Length && fields.All(value.ContainsKey)
        && value.All(field => field.Key == "anchor" || field.Value is string or > -(1L << 53) and < 1L << 53 || field.Value is double number && Math.Abs(number) < 1L << 53 && number == Math.Floor(number));

    private static async Task<Dictionary<string, object?>> VerifyumAsync(World world, string url, CancellationToken cancel)
    {
        string why;
        try
        {
            byte[] said = await world.Fetch(url, ProofMost, cancel).ConfigureAwait(false);
            // Json reads some numbers that are no JSON, 01 for one, so the other reader has its say first.
            JsonDocument.Parse(said, new JsonDocumentOptions { MaxDepth = 128 }).Dispose();
            if (Json.Object(StrictUtf8.GetString(said)) is { } found)
            {
                return found;
            }
            why = "an answer that is not a JSON object";
        }
        catch (Unfetched e)
        {
            why = e.Message;
        }
        catch (Exception e) when (e is JsonException or DecoderFallbackException)
        {
            why = "an answer that is not a JSON object";
        }
        throw new Stopped(GuideResult.Unavailable, "proof_unavailable", "Verifyum gave no proof to check: " + why, TryAgain);
    }

    /// <summary>The guides verified from this home before, as revision to packages. A folder that is not there holds none.</summary>
    private static Dictionary<long, HashSet<string>> Known(string folder)
    {
        var seen = new Dictionary<long, HashSet<string>>();
        try
        {
            foreach (string path in Directory.EnumerateFileSystemEntries(folder))
            {
                Match note = Note.Match(Path.GetFileName(path));
                if (note.Success)
                {
                    long revision = long.Parse(note.Groups[1].Value, NumberStyles.None, CultureInfo.InvariantCulture);
                    seen[revision] = seen.GetValueOrDefault(revision) ?? new HashSet<string>();
                    seen[revision].Add(note.Groups[2].Value);
                }
            }
        }
        catch (DirectoryNotFoundException) when (!File.Exists(folder))
        {
            // The first check from this home.
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new Stopped(GuideResult.Unavailable, "history_unreadable", $"the guides verified before are remembered in {folder}, which could not be read ({e.GetType().Name})",
                "See to the folder, so that an older guide can be told from the newest seen. Moved away, the next check counts as the first.");
        }
        return seen;
    }

    /// <summary>One file for one guide, and its name says it all, so two checks at once need no lock. The error, when it is not there.</summary>
    private static string? Remember(string folder, long revision, string package, string digest, long now)
    {
        string note = Path.Combine(folder, $"{revision}-{package}");
        try
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(folder);
            }
            else
            {
                Directory.CreateDirectory(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            using var file = new FileStream(note, FileMode.CreateNew, FileAccess.Write);
            file.Write(Codec.Utf8($$"""{"revision":{{revision}},"package_id":"{{package}}","shake256":"{{digest}}","verified_at":"{{Moment(now)}}"}""" + "\n"));
            file.Flush(true);
            return null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return File.Exists(note) ? null : e.GetType().Name;
        }
    }

    /// <summary>
    /// One file whole, from a direct 200, as bytes. Nothing goes along but the request itself: no cookie, no key.
    /// Whatever is short of that is told as <see cref="Unfetched"/> in a few words, and never as a file: a part of a guide is
    /// not a guide.
    /// </summary>
    internal static async Task<byte[]> FetchAsync(string url, int most, TimeSpan limit, CancellationToken cancel)
    {
        using var time = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        time.CancelAfter(limit);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            request.Headers.TryAddWithoutValidation("Accept-Encoding", "identity");
            request.Headers.TryAddWithoutValidation("Cache-Control", "no-cache");
            request.Headers.TryAddWithoutValidation("User-Agent", Http.UserAgent);
            using HttpResponseMessage response = await Plain.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, time.Token).ConfigureAwait(false);
            string? length = Header(response.Content.Headers, "Content-Length");
            if (response.StatusCode != HttpStatusCode.OK || Header(response.Content.Headers, "Content-Range") != null)
            {
                throw new Unfetched("HTTP " + (int)response.StatusCode);
            }
            if (!Is(Header(response.Content.Headers, "Content-Encoding") ?? "identity", "identity") || length == null && !Is(Header(response.Headers, "Transfer-Encoding"), "chunked"))
            {
                throw new Unfetched("an answer that cannot be read as the file it is");
            }
            await using Stream body = await response.Content.ReadAsStreamAsync(time.Token).ConfigureAwait(false);
            byte[] data = new byte[most + 1];
            int size = await body.ReadAtLeastAsync(data, data.Length, throwOnEndOfStream: false, time.Token).ConfigureAwait(false);
            if (size > most)
            {
                throw new Unfetched($"more than {most} bytes");
            }
            if (size == 0 || length != null && length != size.ToString(CultureInfo.InvariantCulture))
            {
                throw new Unfetched("a part of the file");
            }
            return data[..size];
        }
        catch (Exception e) when (e is HttpRequestException or IOException or OperationCanceledException)
        {
            cancel.ThrowIfCancellationRequested();
            throw new Unfetched(time.IsCancellationRequested ? $"no whole file in {limit.TotalSeconds} seconds" : Word(e));
        }
    }

    /// <summary>The way to a server. An address with nobody there has so long and no longer, so that there is time for the next one.</summary>
    internal static async Task<Stream> ConnectAsync(DnsEndPoint server, TimeSpan each, CancellationToken cancel)
    {
        var last = new SocketException((int)SocketError.HostNotFound);
        foreach (IPAddress address in await Dns.GetHostAddressesAsync(server.Host, cancel).ConfigureAwait(false))
        {
            using var one = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            one.CancelAfter(each);
            Socket? socket = null;
            try
            {
                socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(address, server.Port, one.Token).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (Exception e) when (e is SocketException or OperationCanceledException)
            {
                socket?.Dispose();
                cancel.ThrowIfCancellationRequested();
                last = e as SocketException ?? new SocketException((int)SocketError.TimedOut);
            }
        }
        throw last;
    }

    /// <summary>One header as it was sent, or null.</summary>
    private static string? Header(HttpHeaders headers, string name) => headers.NonValidated.TryGetValues(name, out HeaderStringValues values) ? values.ToString() : null;

    private static bool Is(string? value, string wanted) => wanted.Equals(value, StringComparison.OrdinalIgnoreCase);

    private static string Word(Exception error) => error switch
    {
        HttpIOException { HttpRequestError: HttpRequestError.ResponseEnded } => "a part of the file",
        { InnerException: SocketException socket } => socket.SocketErrorCode.ToString(),
        HttpIOException said => said.HttpRequestError.ToString(),
        HttpRequestException { HttpRequestError: not HttpRequestError.Unknown } said => said.HttpRequestError.ToString(),
        _ => (error.InnerException ?? error).GetType().Name,
    };

    /// <summary>What unpadded base64url stands for, in its one spelling, or null.</summary>
    private static byte[]? Raw(string? text, int? size = null)
    {
        try
        {
            return text != null && Codec.UnB64Url(text) is var data && Codec.B64Url(data) == text && (size == null || data.Length == size) ? data : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static string Moment(long seconds) => GuideResult.Moment(DateTimeOffset.FromUnixTimeSeconds(seconds));

    private static Stopped Bad(string code, string said, string fix = LeaveIt) => new(GuideResult.Invalid, code, said, fix);

    /// <summary>Why there is no whole file, in a few words.</summary>
    internal sealed class Unfetched : Exception
    {
        internal Unfetched(string said) : base(said)
        {
        }
    }

    /// <summary>What a check stands on and reaches for. The tests put their own in its place, and nothing a caller gives does.</summary>
    internal sealed class World
    {
        /// <summary>The public keys of the three cards, as AI SENSE AS gave them out on 27 December 2026. A new set comes with a new aamio.</summary>
        internal IReadOnlyDictionary<string, string> Keys { get; init; } = new Dictionary<string, string>
        {
            ["k1"] = "cApYt8TZwMtJcK_6sbFjIAE5vu9aF1cihhnOtAO79M5qH_oLVYvxqoG6rSjxYKx-j9d2A8DhV9YA",
            ["k2"] = "LwYG8kNI0wPevkJH1PnCGd3rupSR_IB0bYgKq_OafkQ82UdBjPphzdNSwpXmhVaptvr5N8Rck28A",
            ["k3"] = "A6JuroptN7IT436WFlPdf5thSzCCceH0hjNrq21iWvMlYrbGnIAemMOQyQlk9CqT86wOqmJGQ6kA",
        };

        /// <summary>The newest guide when this package was released. A first check has this to compare with.</summary>
        internal (long Revision, string Package) Newest { get; init; } = (2026123003, "17bc2a2496a6ce785eb86f183e44ea976fc99bbeabbf47ed45d307deb6e9f671");

        internal Func<long> Clock { get; init; } = () => DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        /// <summary>One file by its address, of at most so many bytes, in 30 seconds.</summary>
        internal Func<string, int, CancellationToken, Task<byte[]>> Fetch { get; init; } = (url, most, cancel) => FetchAsync(url, most, TimeSpan.FromSeconds(30), cancel);

        internal Func<string, CancellationToken, Task<List<string>>> Txt { get; init; } = DnsTxt.LookUpAsync;

        /// <summary>Before a guide that did not fit is fetched once more.</summary>
        internal TimeSpan Again { get; init; } = TimeSpan.FromSeconds(2);
    }

    /// <summary>What was signed: the revision, from when to when, the text's SHAKE256, and the keys that signed.</summary>
    private sealed record Statement(long Revision, long Issued, long Expires, string Digest, IReadOnlyList<string> By);

    /// <summary>What keeps a guide from being verified: the status that gives it, a code, and what to do.</summary>
    private sealed class Stopped : Exception
    {
        internal Stopped(string status, string code, string said, string fix) : base(said)
        {
            (Status, Code, Fix) = (status, code, fix);
        }

        internal string Status { get; }

        internal string Code { get; }

        internal string Fix { get; }
    }
}
