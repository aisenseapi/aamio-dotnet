using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Aamio.Tests;

/// <summary>
/// The signed guide, against testdata/guide_vectors.json and against servers of the test's own.
///
/// aamio-python makes the file, with signatures by OpenSSL, and every client is held to it, so a guide one client
/// verifies or refuses is verified or refused alike by the others. The rest is what a file of cases cannot show: how a
/// file is fetched, how a name is looked up, what is written beside the home, and what a caller gets.
///
/// Nothing here asks aamio.at, another domain or Verifyum. The servers listen on this machine alone, and every home is in
/// a folder of the test's own.
/// </summary>
internal static class GuideVectors
{
    private const string Origin = "https://aamio.at";
    private const string Name = "k1._aamio-sign.aamio.at";
    private static readonly string[] Three = { "/llms.txt", "/llms.txt.jws", "/llms.txt.jws.verifyum.json" };
    private static readonly string[] Others = { "/llms-verify.md", "/api.md", "/llms-full.txt" };
    private static readonly TimeSpan Long = TimeSpan.FromSeconds(30);

    private const string First = """
        Guide verified

          Revision      7
          Signatures    Ed448 (2/3)
          DNS           5/5 domains
          Verifyum      Finalized (+137s)
          Valid until   2028-02-19
        """;

    // The servers here are on this machine, whatever proxy it goes through to others.
    private static readonly WebProxy Proxy = new();

    private static Dictionary<string, object?> Vectors = new();

    private static Dictionary<string, object?> Map(object? value) => (Dictionary<string, object?>)value!;

    private static List<string> Texts(object? value) => ((List<object?>)value!).ConvertAll(each => (string)each!);

    private static void Read(string file) => Vectors = Json.Object(Encoding.UTF8.GetString(File.ReadAllBytes(file)))!;

    private static IEnumerable<Dictionary<string, object?>> Rows(string name) => ((List<object?>)Vectors[name]!).Select(Map);

    private static Case Of(string name) => new(Rows("cases").Single(each => (string)each["name"]! == name));

    /// <summary>What a check reaches for, from one case: the files, the TXT records and the clock. Asked is every address in turn.</summary>
    private sealed class Case
    {
        private readonly Dictionary<string, object?> _given;

        internal Case(Dictionary<string, object?> given)
        {
            _given = given;
            Files = With("files");
            Dictionary<string, object?> records = With("dns");
            var newest = (List<object?>)(given.GetValueOrDefault("newest") ?? Vectors["newest"])!;
            long clock = (long)(given.GetValueOrDefault("clock") ?? Vectors["clock"])!;
            World = new Guide.World
            {
                Keys = Map(Vectors["keys"]).ToDictionary(key => key.Key, key => (string)key.Value!),
                Newest = ((long)newest[0]!, (string)newest[1]!),
                Clock = () => clock,
                Again = TimeSpan.Zero,
                Fetch = (url, most, _) =>
                {
                    Asked.Enqueue(url);
                    byte[] data = Files[url] as byte[] ?? Encoding.UTF8.GetBytes(Files[url] as string ?? throw new Guide.Unfetched("HTTP 404"));
                    Fetched(url);
                    return Task.FromResult(data.Length <= most ? data : throw new InvalidDataException("the test's file is too long"));
                },
                Txt = (name, _) => Task.FromResult(records[name] == null ? throw new Unanswered(name + ": no answer in time") : Texts(records[name])),
            };
        }

        private Dictionary<string, object?> With(string part)
        {
            var whole = new Dictionary<string, object?>(Map(Vectors[part]));
            foreach (var (name, value) in _given.GetValueOrDefault(part) as Dictionary<string, object?> ?? new())
            {
                whole[name] = value;
            }
            return whole;
        }

        internal string Name => (string)_given["name"]!;

        internal string Status => (string)_given["status"]!;

        internal string? ErrorCode => _given.GetValueOrDefault("error_code") as string;

        internal long? Matching => _given.GetValueOrDefault("matching") as long?;

        internal Dictionary<string, object?>? ExpectFiles => _given.GetValueOrDefault("expect_files") as Dictionary<string, object?>;

        internal bool All => _given.GetValueOrDefault("all") is true;

        internal List<string> Known => _given.TryGetValue("known", out object? known) ? Texts(known) : new();

        internal Dictionary<string, object?> Files { get; set; }

        internal Action<string> Fetched { get; set; } = _ => { };

        internal ConcurrentQueue<string> Asked { get; } = new();

        internal Guide.World World { get; }

        internal Task<GuideResult> VerifyAsync(string home, bool? all = null) => Guide.CheckAsync(home, all ?? All, World, default);
    }

    private static void Remembered(string home, IEnumerable<string> names)
    {
        foreach (string name in names)
        {
            Directory.CreateDirectory(home + "-guide");
            File.WriteAllBytes(Path.Combine(home + "-guide", name), Array.Empty<byte>());
        }
    }

    private static string[] Kept(string home) =>
        Directory.Exists(home + "-guide") ? Directory.GetFileSystemEntries(home + "-guide").Select(path => Path.GetFileName(path)).Order(StringComparer.Ordinal).ToArray() : Array.Empty<string>();

    private static int Looks(Case given) => given.Asked.Count(url => url == Origin + Three[0]);

    /// <summary>What was wrong is said after the name of a check that failed.</summary>
    private static void Ok(bool condition, string label, Func<string> said) => Check.Ok(condition, condition ? label : label + ": " + said());

    private static async Task Cases(string root)
    {
        Check.Section("The signed guide, every shared case");
        int number = 0;
        foreach (Case given in Rows("cases").Select(row => new Case(row)))
        {
            string home = Path.Combine(root, "home-" + number++);
            Remembered(home, given.Known);
            GuideResult answer = await given.VerifyAsync(home);
            bool good = given.Status == "verified";
            bool files = good || given.ErrorCode is "file_changed" or "file_unavailable" or "files_unclear";
            var kept = new HashSet<string>(given.Known);
            if (files || given.ErrorCode == "guide_conflict")
            {
                kept.Add(answer.Revision + "-" + answer.PackageId);
            }
            Ok(answer.Status == given.Status && answer.ErrorCode == given.ErrorCode
                && answer.ExitCode == given.Status switch { "verified" => 0, "invalid" => 1, "expired" => 3, _ => 4 }
                && (good ? answer.Error == null && answer.Fix == null : answer.Error!.Length > 0 && !answer.Error.EndsWith('.') && answer.Fix!.EndsWith('.'))
                && (given.Matching == null || answer.Dns!.Matching == given.Matching)
                && (given.ExpectFiles == null || answer.Files!.ToDictionary(file => file.Key, file => (object?)file.Value.Status).SequenceEqual(given.ExpectFiles))
                && files == (answer.Files != null)
                // Only what was wrong is looked at twice: what could not be had is not, and neither is a guide that has run out.
                && Looks(given) == (given.Status == "invalid" ? 2 : 1)
                && (given.All || !given.Asked.Any(url => Others.Contains(url[Origin.Length..])))
                && !Path.Exists(home) && kept.SetEquals(Kept(home)), given.Name, answer.ToJson);
        }
        Check.Ok(number == 156, "156 of them");
    }

    private static async Task Answer(string root)
    {
        Check.Section("The signed guide, the answer and the words for it");
        string home = Path.Combine(root, "a home with \u00e6 in it");
        Case given = Of("with the three files it names");
        GuideResult answer = await given.VerifyAsync(home);
        string Digest(string path) => Codec.Sha256Hex((string)given.Files[Origin + path]!);
        string package = Codec.Sha256Hex(Three.SelectMany(path => Codec.Sha256(Codec.Utf8((string)given.Files[Origin + path]!))).ToArray());
        string whole = """
            {"status":"verified","revision":7,"issued_at":"2027-01-15T08:00:00Z","valid_until":"2028-02-19T08:00:00Z",
            "signatures":{"algorithm":"Ed448","valid":2,"keys":3,"by":["k1","k2"]},
            "dns":{"matching":5,"needed":3,"domains":{"aamio.at":"match","aamio.no":"match","aamio.pl":"match","aamio.org":"match","aamio.la":"match"}},
            "verifyum":{"status":"finalized","proof":"https://70123456789abcdefghjkmnpqr.verifyum.com/","block_time":"2027-01-15T08:02:17Z","seconds":137},
            "package_id":"PACKAGE","history":{"first":true,"saved":true,"folder":FOLDER},"files":{
            """.Replace("\r", "").Replace("\n", "").Replace("PACKAGE", package).Replace("FOLDER", Json.Write(home + "-guide"))
            + string.Join(',', Three.Concat(Others).Select(path => $$"""{{Json.Write(path)}}:{"status":"verified","sha256":"{{Digest(path)}}"}""")) + "}}";
        Ok(answer.ToJson() == whole, "the JSON, letter for letter", answer.ToJson);
        string first = First.Replace("\r", "");
        Ok(answer.ToText() == first + "\n  Files         6/6 verified", "the text for a person", () => answer.ToText());
        Check.Ok(answer.ToText(terminal: true) == "\u2713 " + answer.ToText() && answer.ToString() == answer.ToText(), "a terminal gets a mark in front");
        Check.Ok(answer is { Status: "verified", ExitCode: 0, Revision: 7, IssuedAt.Year: 2027, ValidUntil.Year: 2028, Signatures.By: ["k1", "k2"], Dns.Needed: 3, Verifyum.Seconds: 137, History.First: true }
            && answer.Verifyum.BlockTime == new DateTimeOffset(2027, 1, 15, 8, 2, 17, TimeSpan.Zero) && answer.Files!["/api.md"] == new GuideFile("verified", Digest("/api.md")), "the same as fields");
        GuideResult next = await given.VerifyAsync(home, all: false);
        Check.Ok(next.History!.First == false && next.Files!.Count == 3 && next.ToText() == first, "the next check is not the first, and says no more than it was asked for");

        foreach (var (name, head) in new[] { ("the text a byte longer", "Guide not verified"), ("long after", "Guide expired"), ("not there: /llms.txt", "Guide could not be checked") })
        {
            GuideResult failed = await Of(name).VerifyAsync(home);
            string error = char.ToUpperInvariant(failed.Error![0]) + failed.Error[1..];
            Ok(failed.ToText(terminal: true) == $"\u2717 {head}\n\n  {error}.\n  {failed.Fix}" && Json.Object(failed.ToJson())!.Keys.Take(4).SequenceEqual(new[] { "status", "error", "error_code", "fix" }), "a guide that fails: " + head, () => failed.ToText());
        }
        GuideResult changed = await Of("a file it names, changed").VerifyAsync(home);
        Ok(changed.ToText() == first.Replace("Guide verified", "Not every file verified") + "\n  Files         5/6 verified\n\n  Not the file the guide names: https://aamio.at/api.md.\n  The guide itself is verified. Do not follow a file that is not.",
            "a file that fails is told under what was verified", () => changed.ToText());
        GuideResult both = await Of("one changed and one not there").VerifyAsync(home);
        Ok(both.Error == "not the file the guide names: https://aamio.at/llms-full.txt, and could not be fetched: https://aamio.at/api.md (HTTP 404)", "both kinds of trouble with the files are told", both.ToJson);
        GuideResult quiet = await Of("two domains, two with none and one with other keys").VerifyAsync(home);
        Ok(quiet.Dns!.Domains.Values.SequenceEqual(new[] { "match", "none", "differs", "match", "none" }) && quiet.Error!.EndsWith("No record came from aamio.no, aamio.la") && !quiet.Fix!.Contains("Do not follow"), "which domains were quiet is said", quiet.ToJson);
    }

    private static async Task Verifyum(string root)
    {
        Check.Section("The signed guide, what Verifyum answers");
        const string proof = "https://70123456789abcdefghjkmnpqr.verifyum.com/.well-known/verifyum.json", keys = "https://verifyum.com/.well-known/verifyum-service-keys.json";
        const string slot = "\"slot\":400000000", active = "\"status\":\"active\"", mainnet = "{\"algorithm\":\"ed25519\",\"key_id\":\"test-1\",\"network\":\"mainnet-beta\"";
        const string bad = "proof_invalid", none = "proof_unavailable";
        async Task Says(string name, string? code, string url, string old, string written, Func<string, object>? then = null)
        {
            Case given = Of("the guide, its signatures and its proof");
            string whole = (string)given.Files[url]!, changed = whole.Replace(old, written);
            given.Files[url] = then == null ? changed : then(changed);
            GuideResult answer = await given.VerifyAsync(Path.Combine(root, "verifyum"));
            Ok(whole.Split(old).Length == 2 && answer.ErrorCode == code && answer.Status == code switch { null => "verified", bad => "invalid", _ => "unavailable" }, name, answer.ToJson);
        }

        await Says("a field named twice is the last one", null, proof, slot, "\"slot\":1," + slot);
        await Says("and is refused when that is the wrong one", bad, proof, slot, slot + ",\"slot\":1");
        await Says("also when it is spelled in another way", null, proof, slot, "\"sl\\u006ft\":1," + slot);
        await Says("an anchor named twice is the last one", null, proof, "\"anchor\":{", "\"anchor\":{},\"anchor\":{");
        await Says("a key named active and then revoked is revoked", bad, keys, active, active + ",\"status\":\"revoked\"");
        await Says("and one named revoked and then active is active", null, keys, active, "\"status\":\"revoked\"," + active);
        await Says("a key of the same name for another network is passed over", null, keys, mainnet, mainnet.Replace("mainnet-beta", "devnet") + ",\"public_key\":\"x\"}," + mainnet);

        await Says("a whole number may be written as a decimal", null, proof, "\"version\":2,", "\"version\":2.0,");
        await Says("or with an exponent", null, proof, slot, "\"slot\":4000000000e-1");
        await Says("a number and a bit is none", bad, proof, slot, slot + ".5");
        foreach (string number in new[] { "0", "-0", "-0.0", "0e9" })
        {
            await Says("nothing may be written as " + number, null, proof, slot, "\"slot\":0", changed => Resigned(changed).Replace("\"slot\":0", "\"slot\":" + number));
        }
        foreach (string number in new[] { "01", "-01", "+1", "1.", ".5", "1e", "1e+", "-", "0x1", "1_0", "NaN", "Infinity", "-Infinity", "\uff11" })
        {
            await Says("no JSON has the number " + number, none, proof, slot, "\"slot\":" + number);
            await Says("nor beside the keys", none, keys, "{\"schema\"", "{\"n\":" + number + ",\"schema\"");
        }
        await Says("a number with 200000 digits is past what a number here can be", bad, proof, slot, "\"slot\":" + new string('9', 200_000));
        await Says("and beside the keys it is nobody's concern", null, keys, "{\"schema\"", "{\"n\":" + new string('9', 200_000) + ",\"schema\"");

        // The name of Verifyum's key stands in two places, and no shared case has it as a number. One number is the same however
        // it is written, as it is to aamio-python and to aamio for Node, and a text is no number.
        async Task Called(string inProof, string inList, string? code)
        {
            Case given = Of("the guide, its signatures and its proof");
            const string name = "\"key_id\":\"test-1\"";
            string wasProof = (string)given.Files[proof]!, wasKeys = (string)given.Files[keys]!;
            given.Files[proof] = wasProof.Replace(name, "\"key_id\":" + inProof);
            given.Files[keys] = wasKeys.Replace(name, "\"key_id\":" + inList);
            GuideResult answer = await given.VerifyAsync(Path.Combine(root, "verifyum"));
            Ok(wasProof.Split(name).Length == 2 && wasKeys.Split(name).Length == 2 && answer.ErrorCode == code && answer.Status == (code == null ? "verified" : "invalid"),
                $"a key called {inProof} in the proof and {inList} in the list", answer.ToJson);
        }
        foreach (var (inProof, inList) in new[] { ("7", "7"), ("7", "7.0"), ("7.0", "7"), ("1e0", "1"), ("70e-1", "7"), ("-0.0", "0"), ("7.5", "7.5") })
        {
            await Called(inProof, inList, null);
        }
        foreach (var (inProof, inList) in new[] { ("7", "8"), ("7", "7.5"), ("\"7\"", "7"), ("7", "\"7\"") })
        {
            await Called(inProof, inList, bad);
        }

        await Says("a text may be written with escapes", null, proof, "\"solana\"", "\"\\u0073ol\\u0061na\"");
        await Says("half a character is in no text that was signed", bad, proof, "\"submitted_at\":\"", "\"submitted_at\":\"\\ud800");
        await Says("neither does it stand for the character that takes its place", bad, proof, "\"submitted_at\":\"", "\"submitted_at\":\"\ufffd", changed => Resigned(changed).Replace("\ufffd", "\\ud800"));
        foreach (var (name, bytes) in new[] { ("no byte of a text", "\u00ff"), ("a character spelled too long", "\u00c0\u0080"), ("half a character as bytes", "\u00ed\u00a0\u0080"), ("a character cut short", "\u00e2\u0082") })
        {
            await Says("bytes that are no UTF-8: " + name, none, proof, "\"submitted_at\":\"", "\"submitted_at\":\"" + bytes, Encoding.Latin1.GetBytes);
        }
        foreach (string name in new[] { "the guide's own domain with other keys", "no answer from any" })
        {
            Case both = Of(name);
            both.Files[proof] = null;
            Ok((await both.VerifyAsync(Path.Combine(root, "verifyum"))).ErrorCode == both.ErrorCode, "what DNS says goes before a proof that is not there: " + name, () => "");
        }
        await Says("a byte order mark in front", none, proof, "{\"schema\"", "\ufeff{\"schema\"");
        await Says("something after it", none, keys, "{\"schema\"", "{\"schema\"", whole => whole + "{}");
        await Says("a remark in it", none, proof, slot, "/* */" + slot);
        await Says("a comma too many", none, proof, "\"anchor\":{", "\"anchor\":{,");
        await Says("a list with no end to its depth", none, keys, "{\"schema\"", "{\"n\":" + new string('[', 100_000) + new string(']', 100_000) + ",\"schema\"");
    }

    /// <summary>The seeds of the cards and the service in these cases, each made of a line of text by the script that makes them.</summary>
    private static byte[] Seed(string name, int size)
    {
        byte[] words = Codec.Utf8("aamio guide vectors, " + name), seed = new byte[size];
        var made = new ShakeDigest(256);
        made.BlockUpdate(words, 0, words.Length);
        made.OutputFinal(seed, 0, size);
        return seed;
    }

    /// <summary>The proof signed anew, after it was changed, by the service of these cases.</summary>
    private static string Resigned(string proof)
    {
        Dictionary<string, object?> record = Json.Object(proof)!;
        record.Remove("service_signature", out object? made);
        Map(made)["value"] = Keys.FromSeed(Seed("verifyum", 32)).Sign(Json.Canonical(record));
        record["service_signature"] = made;
        return Json.Write(record);
    }

    private static async Task Words(string root)
    {
        Check.Section("The signed guide, its own words");
        // Signed by the cards of these cases. The proof is for other signatures, so a guide whose words hold goes on to that and ends there.
        async Task<GuideResult> Signed(Func<string, string> text, Func<string, string>? payload = null)
        {
            Case given = Of("the guide, its signatures and its proof");
            string words = text((string)given.Files[Origin + Three[0]]!);
            string said = $$"""{"v":1,"url":"https://aamio.at/llms.txt","seq":7,"iat":1800000000,"exp":1834560000,"size":{{Codec.Utf8(words).Length}},"shake256":"{{Ed448.Shake256Hex(Codec.Utf8(words))}}"}""";
            string body = Codec.B64Url(Codec.Utf8(payload == null ? said : payload(said)));
            string Entry(string card)
            {
                string head = Codec.B64Url(Codec.Utf8($$"""{"alg":"Ed448","kid":"{{card}}","typ":"aamio-doc+jws"}"""));
                byte[] input = Codec.Utf8(head + "." + body);
                var signer = new Ed448Signer(Array.Empty<byte>());
                signer.Init(true, new Ed448PrivateKeyParameters(Seed(card, 57)));
                signer.BlockUpdate(input, 0, input.Length);
                return $$"""{"protected":"{{head}}","signature":"{{Codec.B64Url(signer.GenerateSignature())}}"}""";
            }
            given.Files[Origin + Three[0]] = words;
            given.Files[Origin + Three[1]] = $$"""{"payload":"{{body}}","signatures":[{{Entry("k1")}},{{Entry("k2")}}]}""";
            return await given.VerifyAsync(Path.Combine(root, "words"));
        }

        const string holds = "proof_invalid", policy = "guide_policy", malformed = "guide_malformed";
        foreach (var (name, line, code) in new[]
        {
            ("in small letters, with nothing after it", "aamio-guide-host", policy),
            ("after a tab and a form feed", "\t\f Aamio-Guide-Host: x", policy),
            ("after a vertical tab", "\vAamio-Guide-Host: x", policy),
            ("after a return", "\rAamio-Guide-Host: x", policy),
            ("with a hyphen after it", "Aamio-Guide-Mode-x: x", policy),
            ("with a letter after it that is not of ASCII", "Aamio-Guide-Mode\u00e9: x", policy),
            ("with a number after it", "Aamio-Guide-Mirrors2: x", holds),
            ("with a line under it", "Aamio-Guide-Mode_x: x", holds),
            ("after a word", "The Aamio-Guide-Host: x", holds),
            ("after a space that is not of ASCII", "\u00a0Aamio-Guide-Host: x", holds),
            ("after a return in the line", "x\rAamio-Guide-Host: x", holds),
            ("with another letter that is an s in capitals", "Aamio-Guide-Ho\u017ft: x", holds),
        })
        {
            GuideResult answer = await Signed(text => text + line + "\n");
            Ok(answer.ErrorCode == code, (code == holds ? "is not the guide's own line: " : "could be taken for the guide's own: ") + name, answer.ToJson);
        }
        foreach (var (name, change, code) in new (string, Func<string, string>, string)[]
        {
            ("the highest revision there is", said => said.Replace("\"seq\":7", "\"seq\":2147483647"), holds),
            ("and one more", said => said.Replace("\"seq\":7", "\"seq\":2147483648"), malformed),
            ("a number with more digits than those have", said => said.Replace("\"seq\":7", "\"seq\":" + new string('9', 40)), malformed),
            ("a day less than 400", said => said.Replace("1834560000", "1834473600"), policy),
            ("a time past what fits in 32 bits", said => said.Replace("1834560000", "4294967296"), malformed),
            ("an end before the beginning", said => said.Replace("1834560000", "1799999999"), policy),
            ("another length", said => said.Replace("\"size\":", "\"size\":1"), "guide_changed"),
        })
        {
            GuideResult answer = await Signed(text => text, change);
            Ok(answer.ErrorCode == code, "what is signed: " + name, answer.ToJson);
        }
    }

    private static async Task Memory(string root)
    {
        Check.Section("The signed guide, two editions and the memory of them");
        const string plain = "the guide, its signatures and its proof";
        string At(string name) => Path.Combine(root, name);

        Case swapped = Of("the text a byte longer");
        swapped.Fetched = url => swapped.Files = url == Origin + Three[2] ? Of(plain).Files : swapped.Files;
        Check.Ok((await swapped.VerifyAsync(At("swapped"))).Status == "verified" && Looks(swapped) == 2, "a guide put out between two of its files is fetched again");

        Case twice = Of("a file it names, changed");
        GuideResult second = await twice.VerifyAsync(At("twice"));
        Check.Ok(Looks(twice) == 2 && second is { ErrorCode: "file_changed", History: { First: true, Saved: true } } && !(await twice.VerifyAsync(At("twice"))).History!.First,
            "a second look does not take the first one's note for an older check");

        Case once = Of(plain);
        Check.Ok((await once.VerifyAsync(At("newer"))).Status == "verified", "a first check");
        Remembered(At("newer"), new[] { "8-" + new string('c', 64) });
        GuideResult older = await once.VerifyAsync(At("newer"));
        Check.Ok(older is { ErrorCode: "guide_older", Error: "aamio.at serves revision 7, and revision 8 is known here already" }, "a newer guide refuses the older one from then on");
        Check.Ok((await once.VerifyAsync(At("other"))).Status == "verified", "another home has a memory of its own");

        Remembered(At("torn"), new[] { "7-" + new string('a', 64) });
        Check.Ok((await once.VerifyAsync(At("torn"))).ErrorCode == "guide_conflict" && (await once.VerifyAsync(At("torn"))).ErrorCode == "guide_conflict" && Kept(At("torn")).Length == 2,
            "a conflict is remembered after one of the two is gone");

        GuideResult[] answers = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Task.Run(() => once.VerifyAsync(At("many")))));
        string[] kept = Kept(At("many"));
        string note = kept.Length == 1 ? File.ReadAllText(Path.Combine(At("many-guide"), kept[0])) : "";
        Ok(answers.All(answer => answer is { Status: "verified", History.Saved: true }) && note == $$"""{"revision":7,"package_id":"{{answers[0].PackageId}}","shake256":"{{Ed448.Shake256Hex(Codec.Utf8((string)once.Files[Origin + Three[0]]!))}}","verified_at":"2027-01-15T09:00:00Z"}""" + "\n",
            "twelve checks at once leave one note", () => kept.Length + " " + note);

        Directory.CreateDirectory(At("used"));
        using (new FileStream(Path.Combine(At("used"), "owner.lock"), FileMode.Create, FileAccess.ReadWrite, FileShare.None))
        {
            Check.Ok((await once.VerifyAsync(At("used"))).Status == "verified" && Directory.GetFileSystemEntries(At("used")).Length == 1, "a home another program has open is left alone");
        }

        string any = new('a', 64);
        Remembered(At("odd"), new[] { "8-" + new string('A', 64), "08-" + any, "0-" + any, "8-" + any[1..], "8-" + any + ".txt", "99999999999-" + any, "\u0668-" + any, "x8-" + any });
        Ok((await once.VerifyAsync(At("odd"))) is { Status: "verified", History.First: true }, "a file with another kind of name is no note", () => string.Join(' ', Kept(At("odd"))));

        string mark = "7-" + answers[0].PackageId;
        Remembered(At("before"), new[] { mark });
        Check.Ok((await once.VerifyAsync(At("before"))) is { Status: "verified", History: { First: false, Saved: true } } && new FileInfo(Path.Combine(At("before-guide"), mark)).Length == 0, "a note that is there is left as it was");

        Case unread = Of(plain);
        File.WriteAllText(At("file-guide"), "a file where the folder goes");
        GuideResult closed = await unread.VerifyAsync(At("file"));
        Ok(closed is { Status: "unavailable", ErrorCode: "history_unreadable" } && closed.Error!.Contains(At("file-guide")) && unread.Asked.IsEmpty, "a memory that cannot be read verifies nothing, and nothing is asked of the network for it", closed.ToJson);

        // No system lets anyone make a folder in a file. Some say of it that it is not there, and others that it cannot be read.
        string within = Path.Combine(At("file-guide"), "in", "it");
        GuideResult unwritten = await once.VerifyAsync(within);
        Ok(unwritten.ErrorCode == "history_unreadable" || unwritten is { Status: "verified", History: { First: true, Saved: false, Error.Length: > 0 } }
            && unwritten.ToText() == First.Replace("\r", "") + $"\n\n  {within}-guide could not be written ({unwritten.History.Error}), so the next check cannot tell an older guide from this one.", "one that cannot be written is said", () => unwritten.ToText());

        LinkToNowhere(At("link-guide"), At("gone"));
        GuideResult linked = await once.VerifyAsync(At("link"));
        Ok(linked is { Status: "verified", History.First: true } && linked.History.Saved == Directory.Exists(At("gone")) && linked.History.Saved == (linked.History.Error == null), "a link to nowhere where the folder goes", linked.ToJson);
        if (OperatingSystem.IsWindows())
        {
            // It is not taken along there when the folder it stands in goes.
            Directory.Delete(At("link-guide"));
        }

        Check.Ok(Guide.FolderOf(At("home") + Path.DirectorySeparatorChar) == At("home-guide") && Guide.FolderOf(Path.Combine(root, "a", "..", "home")) == At("home-guide")
            && Guide.FolderOf("home") == Path.Combine(Environment.CurrentDirectory, "home-guide"), "the folder is beside the home, however the home is written");
        var before = new[] { "AAMIO_HOME", "USERPROFILE", "HOME" }.Select(name => (name, Environment.GetEnvironmentVariable(name))).ToArray();
        try
        {
            Environment.SetEnvironmentVariable("AAMIO_HOME", At("said"));
            Check.Ok(Guide.FolderOf(null) == At("said-guide") && Guide.FolderOf("") == At("said-guide") && Guide.FolderOf(At("home")) == At("home-guide"), "AAMIO_HOME is the home when none is given");
            Environment.SetEnvironmentVariable("AAMIO_HOME", null);
            Environment.SetEnvironmentVariable("USERPROFILE", At("user"));
            Environment.SetEnvironmentVariable("HOME", At("user"));
            Check.Ok(Guide.FolderOf(null) == Path.Combine(At("user"), ".aamio-guide"), "and else .aamio in the user's own folder");
        }
        finally
        {
            foreach (var (name, value) in before)
            {
                Environment.SetEnvironmentVariable(name, value);
            }
        }
    }

    /// <summary>A junction is the link anyone can make on Windows.</summary>
    private static void LinkToNowhere(string path, string target)
    {
        if (!OperatingSystem.IsWindows())
        {
            Directory.CreateSymbolicLink(path, target);
            return;
        }
        using Process made = Process.Start(new ProcessStartInfo("cmd.exe") { ArgumentList = { "/d", "/c", "mklink", "/J", path, target }, RedirectStandardOutput = true })!;
        made.WaitForExit();
    }

    /// <summary>A server on this machine that gives every connection the same bytes, and keeps what it was asked.</summary>
    private sealed class Server : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _over = new();

        internal Server(int pause, params string[] parts)
        {
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (!_over.IsCancellationRequested)
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_over.Token);
                    _ = Task.Run(() => Serve(client, pause, parts));
                }
            });
        }

        internal string Url => $"http://127.0.0.1:{((IPEndPoint)_listener.LocalEndpoint).Port}/llms.txt";

        internal ConcurrentQueue<string> Asked { get; } = new();

        private async Task Serve(TcpClient client, int pause, string[] parts)
        {
            using (client)
            {
                NetworkStream stream = client.GetStream();
                byte[] space = new byte[65536];
                Asked.Enqueue(Encoding.Latin1.GetString(space, 0, await stream.ReadAsync(space, _over.Token)));
                foreach (string part in parts)
                {
                    await stream.WriteAsync(Encoding.Latin1.GetBytes(part), _over.Token);
                    await Task.Delay(pause, _over.Token);
                }
                client.Client.Shutdown(SocketShutdown.Send);
                await stream.CopyToAsync(Stream.Null, _over.Token);
            }
        }

        public void Dispose()
        {
            _over.Cancel();
            _listener.Stop();
        }
    }

    private static async Task<string> Fetched(string url, int most, TimeSpan? limit = null)
    {
        try
        {
            return Encoding.Latin1.GetString(await Guide.FetchAsync(url, most, limit ?? Long, default));
        }
        catch (Guide.Unfetched e)
        {
            return "no file: " + e.Message;
        }
    }

    private static async Task Transport()
    {
        Check.Section("The signed guide, how a file is fetched");
        using (var server = new Server(0, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nSet-Cookie: a=b\r\n\r\nhe\r\nj"))
        {
            // A program that is traced sends a mark of it along with its calls, and with this one it does not.
            using Activity trace = new Activity("a program that is traced").Start();
            Check.Ok(await Fetched(server.Url, 5) == "he\r\nj" && await Fetched(server.Url, 5) == "he\r\nj", "a file comes whole, byte for byte");
            Ok(server.Asked.Count == 2 && server.Asked.Select(asked => asked.ToLowerInvariant()).All(head => head.StartsWith("get /llms.txt http/1.1\r\n") && head.Contains("\r\naccept-encoding: identity\r\n")
                && head.Contains("\r\nuser-agent: aamio-dotnet/" + Codec.Version + "\r\n") && !head.Contains("cookie:") && !head.Contains("authorization:") && !head.Contains("traceparent:") && !head.Contains("request-id:")),
                "and is asked for plainly", () => string.Join('\n', server.Asked));
        }
        using (var server = new Server(20, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhe\r\n", "3\r\nj\r\n\r\n", "0\r\n\r\n"))
        {
            Check.Ok(await Fetched(server.Url, 10) == "hej\r\n", "a file in chunks is a whole file");
        }
        // The other place is on this machine too, so that a client that did go there would find a file, and reach nobody else.
        using (var other = new Server(0, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhej"))
        {
            foreach (string moved in new[] { "301 Moved Permanently", "302 Found", "307 Temporary Redirect", "308 Permanent Redirect" })
            {
                using var server = new Server(0, $"HTTP/1.1 {moved}\r\nLocation: {other.Url}\r\nContent-Length: 0\r\n\r\n");
                string found = await Fetched(server.Url, 10);
                Ok(found == "no file: HTTP " + moved[..3] && other.Asked.IsEmpty, "no file: " + moved, () => found);
            }
        }
        const string unclear = "an answer that cannot be read as the file it is";
        foreach (var (name, text, said) in new[]
        {
            ("not there", "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\nno", "HTTP 404"),
            ("a range", "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-1/5\r\nContent-Length: 2\r\n\r\nhe", "HTTP 206"),
            ("a range called whole", "HTTP/1.1 200 OK\r\nContent-Range: bytes 0-1/5\r\nContent-Length: 2\r\n\r\nhe", "HTTP 200"),
            ("another success", "HTTP/1.1 203 Non-Authoritative\r\nContent-Length: 2\r\n\r\nhe", "HTTP 203"),
            ("cut short", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe", "a part of the file"),
            ("cut short in chunks", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhe", "a part of the file"),
            ("no length at all", "HTTP/1.1 200 OK\r\n\r\nhej", unclear),
            ("packed", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nhej", unclear),
            ("packed in chunks", "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n3\r\nhej\r\n0\r\n\r\n", unclear),
            ("nothing in it", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "a part of the file"),
            ("too long", "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n" + new string('x', 11), "more than 10 bytes"),
            ("a length that is none", "HTTP/1.1 200 OK\r\nContent-Length: +3\r\n\r\nhej", "a part of the file"),
            ("a chunk that is none", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nx\r\nhej\r\n0\r\n\r\n", "InvalidResponse"),
            ("no HTTP", "SSH-2.0-x\r\n", "InvalidResponse"),
            ("nothing", "", "ResponseEnded"),
        })
        {
            using var server = new Server(0, text);
            string found = await Fetched(server.Url, 10);
            Ok(found == "no file: " + said, "no file: " + name, () => found);
        }
        var taken = new TcpListener(IPAddress.Loopback, 0);
        taken.Start();
        int port = ((IPEndPoint)taken.LocalEndpoint).Port;
        taken.Stop();
        string nobody = await Fetched($"http://127.0.0.1:{port}/llms.txt", 10);
        Ok(nobody == "no file: ConnectionRefused", "no file: nobody there", () => nobody);
        using (var server = new Server(0, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhej"))
        {
            // This machine's own name has an address of each kind, and the server is at the second one alone.
            var local = new DnsEndPoint("localhost", new Uri(server.Url).Port);
            using Stream found = await Guide.ConnectAsync(local, TimeSpan.FromSeconds(1), default);
            Check.Ok(found.CanRead && await Fetched(server.Url.Replace("127.0.0.1", "localhost"), 10) == "hej", "an address with nobody there leaves time for the next");
        }
        var left = Stopwatch.StartNew();
        string why = "";
        try
        {
            // Windows asks for two seconds before it says that nobody is there.
            (await Guide.ConnectAsync(new DnsEndPoint("localhost", port), TimeSpan.FromMilliseconds(50), default)).Dispose();
        }
        catch (SocketException e)
        {
            why = e.SocketErrorCode.ToString();
        }
        Ok(why is "TimedOut" or "ConnectionRefused" && left.ElapsedMilliseconds < 1500, "and is left when its time is out", () => why + " " + left.ElapsedMilliseconds);

        using (var server = new Server(0, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhej"))
        {
            Proxy.Address = new Uri(server.Url);
            Check.Ok(await Fetched("http://127.0.0.1:1/llms.txt", 10) == "hej" && server.Asked.Single().StartsWith("GET http://127.0.0.1:1/llms.txt HTTP/1.1\r\n"), "the proxy of this machine is used when it has one");
            Proxy.Address = null;
        }

        var took = Stopwatch.StartNew();
        await Task.WhenAll(new[]
        {
            ("in the file", "HTTP/1.1 200 OK\r\nContent-Length: 9000\r\n\r\n", "x"),
            ("in its head", "HTTP/1.1 200 OK\r\nX-Slow: ", "x"),
            ("between two pieces", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;x=", "x"),
            ("after the last piece", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX: ", "x"),
            ("in answers before the answer", "", "HTTP/1.1 102 Processing\r\n\r\n"),
            ("and has not begun", "", ""),
        }.Select(async slow =>
        {
            using var server = new Server(50, Enumerable.Repeat(slow.Item3, 400).Prepend(slow.Item2).ToArray());
            string found = await Fetched(server.Url, 10_000, TimeSpan.FromSeconds(1));
            Ok(found == "no file: no whole file in 1 seconds", "a server that never ends is left: " + slow.Item1, () => found);
        }));
        Check.Ok(took.ElapsedMilliseconds < 10_000, "in time");
    }

    private static byte[] Two(int number) => new[] { (byte)(number >> 8), (byte)number };

    private static byte[] Joined(params byte[][] parts) => parts.SelectMany(part => part).ToArray();

    private static byte[] Written(string name) => name.Split('.').SelectMany(label => Encoding.ASCII.GetBytes(label).Prepend((byte)label.Length)).Append((byte)0).ToArray();

    private static byte[] Strings(params string[] parts) => parts.SelectMany(part => Encoding.ASCII.GetBytes(part).Prepend((byte)part.Length)).ToArray();

    /// <summary>One record. Its name is a pointer to the one asked for, when no other is given.</summary>
    private static byte[] Record(byte[] data, byte[]? name = null, int kind = 16) => Joined(name ?? new byte[] { 0xC0, 12 }, Two(kind), Two(1), new byte[] { 0, 0, 1, 44 }, Two(data.Length), data);

    private static byte[] Answered(byte[] query, int flags = 0x8180, int? count = null, params byte[][] records) =>
        Joined(query[..2], Two(flags), Two(1), Two(count ?? records.Length), Two(0), Two(0), query[12..], Joined(records));

    /// <summary>A name server on this machine, over UDP and TCP at one port. reply makes the answers to one question.</summary>
    private sealed class NameServer : IDisposable
    {
        private readonly Socket _udp;
        private readonly TcpListener _tcp;

        internal NameServer(Func<byte[], byte[][]> reply, Func<byte[], byte[][]>? overTcp = null)
        {
            while (true)
            {
                _tcp = new TcpListener(IPAddress.Loopback, 0);
                _tcp.Start();
                _udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                try
                {
                    _udp.Bind(_tcp.LocalEndpoint);
                    break;
                }
                catch (SocketException)
                {
                    // Something else has this number for UDP.
                    Dispose();
                }
            }
            Address = (IPEndPoint)_tcp.LocalEndpoint;
            _ = Task.Run(async () =>
            {
                byte[] space = new byte[4096];
                while (true)
                {
                    SocketReceiveFromResult got = await _udp.ReceiveFromAsync(space, new IPEndPoint(IPAddress.Any, 0));
                    byte[] query = space[..got.ReceivedBytes];
                    Asked.Enqueue(("udp", query));
                    foreach (byte[] answer in reply(query))
                    {
                        await _udp.SendToAsync(answer, got.RemoteEndPoint);
                    }
                }
            });
            _ = Task.Run(async () =>
            {
                byte[] space = new byte[4096];
                while (true)
                {
                    using TcpClient client = await _tcp.AcceptTcpClientAsync();
                    byte[] query = space[2..await client.GetStream().ReadAsync(space)];
                    Asked.Enqueue(("tcp", query));
                    foreach (byte[] part in overTcp!(query))
                    {
                        await client.GetStream().WriteAsync(part);
                        await Task.Delay(20);
                    }
                }
            });
        }

        internal IPEndPoint Address { get; }

        internal ConcurrentQueue<(string How, byte[] Query)> Asked { get; } = new();

        public void Dispose()
        {
            _udp.Dispose();
            _tcp.Stop();
        }
    }

    private static async Task<string> Looked(TimeSpan each, TimeSpan all, params NameServer[] servers)
    {
        try
        {
            return "[" + string.Join('|', await DnsTxt.AskAsync(Name, servers.Select(server => server.Address).ToArray(), each, all, default)) + "]";
        }
        catch (Unanswered)
        {
            return "unanswered";
        }
    }

    private static Task<string> Looked(params NameServer[] servers) => Looked(TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(9), servers);

    private static async Task Names(string root)
    {
        Check.Section("The signed guide, how a name is looked up");
        byte[] one = Record(Strings("one"));
        byte[] alias = Record(Written("k1.aamio.example"), kind: 5);
        using (var server = new NameServer(query => new[] { Answered(query, records: Record(Strings("v=aamio1; ", "pk=abc"))) }))
        {
            Check.Ok(await Looked(server) == "[v=aamio1; pk=abc]" && server.Asked.Count == 1 && server.Asked.First() is ("udp", var query) && query[12..].SequenceEqual(Joined(Written(Name), Two(16), Two(1))),
                "a name is asked for once, and its strings are joined");
            for (int i = 0; i < 8; i++)
            {
                await Looked(server);
            }
            Check.Ok(server.Asked.Select(asked => asked.Query[0] << 8 | asked.Query[1]).Distinct().Count() > 5, "every question has a number of its own");
        }
        foreach (var (name, records, found) in new (string, byte[][], string)[]
        {
            ("two records", new[] { one, Record(Strings("two")) }, "[one|two]"),
            ("no record", Array.Empty<byte[]>(), "[]"),
            ("the name written out", new[] { Record(Strings("one"), Written(Name)) }, "[one]"),
            ("the name in capitals", new[] { Record(Strings("one"), Written(Name.ToUpperInvariant())) }, "[one]"),
            ("a record of another kind beside it", new[] { one, Record(new byte[] { 127, 0, 0, 1 }, kind: 1) }, "[one]"),
            ("somebody else's record beside it", new[] { one, Record(Strings("two"), Written("k1.aamio.example")) }, "[one]"),
            ("an alias, and what it leads to", new[] { alias, Record(Strings("one"), Written("k1.aamio.example")) }, "[]"),
            ("an alias beside the record", new[] { alias, one }, "[]"),
        })
        {
            using var server = new NameServer(query => new[] { Answered(query, records: records) });
            string said = await Looked(server);
            Ok(said == found, "what stands at the name itself counts: " + name, () => said);
        }
        using (var empty = new NameServer(query => new[] { Answered(query, records: Record(Strings(""))) }))
        {
            Check.Ok((await DnsTxt.AskAsync(Name, new[] { empty.Address }, Long, Long, default)).SequenceEqual(new[] { "" }), "a record with nothing in it is a record");
        }
        using (var missing = new NameServer(query => new[] { Answered(query, 0x8183) }))
        {
            Check.Ok(await Looked(missing) == "[]", "a name that is not there has none");
        }
        using (var server = new NameServer(query => new[] { Answered(query, 0x8380) }, query =>
        {
            byte[] whole = Answered(query, records: Record(Strings(Enumerable.Repeat(new string('x', 200), 4).ToArray())));
            return new[] { Joined(Two(whole.Length), whole[..7]), whole[7..] };
        }))
        {
            Check.Ok(await Looked(server) == "[" + new string('x', 800) + "]" && server.Asked.Select(asked => asked.How).SequenceEqual(new[] { "udp", "tcp" }), "an answer too long for UDP is asked for over TCP");
        }
        using (var server = new NameServer(query => new[] { Answered(query, 0x8380) }, _ => new[] { new byte[] { 0, 9, 1 } }))
        {
            Check.Ok(await Looked(server) == "unanswered", "one that is cut short there as well is none");
        }
        using (var server = new NameServer(query => new[] { Array.Empty<byte>(), new byte[] { 120 }, Answered(Joined(new[] { (byte)(query[0] ^ 1) }, query[1..]), records: Record(Strings("forged"))), Answered(query, records: one) }))
        {
            Check.Ok(await Looked(server) == "[one]", "answers to other questions are passed over");
        }

        using var good = new NameServer(query => new[] { Answered(query, records: one) });
        foreach (var (name, reply) in new (string, Func<byte[], byte[]>)[]
        {
            ("a server that is not well", query => Answered(query, 0x8182)),
            ("a server that will not", query => Answered(query, 0x8185)),
            ("the question sent back", query => query),
            ("an answer to another name", query => Joined(query[..2], Two(0x8180), Two(1), Two(0), Two(0), Two(0), Written("k2._aamio-sign.aamio.at"), query[^4..])),
            ("fewer records than it says", query => Answered(query, count: 2, records: one)),
            ("a record that ends in the middle", query => Answered(query, records: one)[..^2]),
            ("a string longer than its record", query => Answered(query, records: Record(new byte[] { 9, 97, 98 }))),
            ("a name that goes in a ring", query => Answered(query, records: Record(Strings("one"), Two(0xC000 | query.Length)))),
            ("a name that goes on past the end", query => Answered(query, records: Record(Strings("one"), Two(0xFFFF)))),
            ("a name with a label of no known kind", query => Answered(query, records: Record(Strings("one"), new byte[] { 0x80, 0 }))),
            ("a name with more labels than a name can have", query => Answered(query, records: Record(Strings("one"), Enumerable.Repeat(new byte[] { 1, 97 }, 128).SelectMany(label => label).Append((byte)0).ToArray()))),
            ("nothing after the head", query => Joined(query[..2], Two(0x8180), Two(1), Two(1), Two(0), Two(0))),
        })
        {
            using var server = new NameServer(query => new[] { reply(query) });
            string alone = await Looked(server), second = await Looked(server, good);
            Ok(alone == "unanswered" && second == "[one]", "no answer is not no record, and the next server is asked: " + name, () => alone + " " + second);
        }
        using (var silent = new NameServer(_ => Array.Empty<byte[]>()))
        {
            var took = Stopwatch.StartNew();
            Check.Ok(await Looked(TimeSpan.FromSeconds(0.2), Long, silent) == "unanswered" && await Looked(Long, TimeSpan.FromSeconds(0.2), silent) == "unanswered" && took.ElapsedMilliseconds < 5000, "silence ends, by the time for one server and by the time for them all");
            Check.Ok(await Looked(TimeSpan.FromSeconds(0.2), TimeSpan.FromSeconds(5), silent, good) == "[one]", "and the next server is asked");
        }

        string conf = Path.Combine(root, "resolv.conf");
        File.WriteAllText(conf, "# nameserver 192.0.2.9\n; nameserver 192.0.2.8\noptions timeout:1\nnameserver 192.0.2.1\n nameserver\t2001:db8::1 # one\nnameserver\nnameservers 192.0.2.7\nnameserver 192.0.2.2\nnameserver 192.0.2.3\n");
        static string Named(string path) => string.Join(' ', DnsTxt.Servers(path));
        Ok(Named(conf) == "192.0.2.1:53 [2001:db8::1]:53 192.0.2.2:53" && Named(Path.Combine(root, "none")) == "127.0.0.1:53", "the name servers are those of the machine", () => Named(conf));

        Check.Ok(Listed((Name, 16, 1, new[] { "v=aamio1; ", "pk=abc" }), (Name.ToUpperInvariant() + ".", 16, 1, new[] { "two" })).SequenceEqual(new[] { "v=aamio1; pk=abc", "two" }), "Windows' list of records is read as it lies");
        Check.Ok(Listed((Name, 16, 2, new[] { "of another part" }), ("k2.aamio.at", 16, 1, new[] { "another's" }), (Name, 1, 1, Array.Empty<string>())).Count == 0
            && Listed((Name, 5, 1, Array.Empty<string>()), (Name, 16, 1, new[] { "one" })).Count == 0 && Listed().Count == 0, "and what is not the name's own is not taken");
    }

    /// <summary>A list as Windows gives it, laid out by hand.</summary>
    private static List<string> Listed(params (string Name, ushort Kind, uint Part, string[] Strings)[] rows)
    {
        var made = new List<IntPtr>();
        IntPtr Text(string text)
        {
            made.Add(Marshal.StringToHGlobalUni(text));
            return made[^1];
        }
        int head = Marshal.SizeOf<DnsTxt.WindowsRecord>();
        IntPtr next = IntPtr.Zero;
        foreach (var (name, kind, part, strings) in rows.Reverse())
        {
            IntPtr at = Marshal.AllocHGlobal(head + IntPtr.Size * (strings.Length + 1));
            made.Add(at);
            Marshal.StructureToPtr(new DnsTxt.WindowsRecord { Next = next, Name = Text(name), Kind = kind, Flags = part }, at, false);
            Marshal.WriteInt32(at, head, strings.Length);
            for (int i = 0; i < strings.Length; i++)
            {
                Marshal.WriteIntPtr(at, head + (i + 1) * IntPtr.Size, Text(strings[i]));
            }
            next = at;
        }
        try
        {
            return DnsTxt.Listed(next, Name);
        }
        finally
        {
            made.ForEach(Marshal.FreeHGlobal);
        }
    }

    private static async Task Cancelled(string root)
    {
        Check.Section("The signed guide, a caller that will not wait");
        async Task Stops(string label, Func<CancellationToken, Task> run, int after = 200)
        {
            using var caller = new CancellationTokenSource(after);
            var took = Stopwatch.StartNew();
            string said = "it went on to its end";
            try
            {
                await run(caller.Token);
            }
            catch (Exception e)
            {
                said = e is OperationCanceledException stopped && stopped.CancellationToken == caller.Token ? "" : e.ToString();
            }
            Ok(said == "" && took.ElapsedMilliseconds < 5000, label, () => said);
        }
        Case given = Of("the text a byte longer");
        Guide.World With(Func<string, int, CancellationToken, Task<byte[]>>? fetch = null, Func<string, CancellationToken, Task<List<string>>>? txt = null, TimeSpan? again = null) =>
            new() { Keys = given.World.Keys, Newest = given.World.Newest, Clock = given.World.Clock, Fetch = fetch ?? given.World.Fetch, Txt = txt ?? given.World.Txt, Again = again ?? TimeSpan.Zero };
        string home = Path.Combine(root, "cancelled");

        await Stops("before anything is asked", cancel => Guide.CheckAsync(home, false, given.World, cancel), 0);
        Check.Ok(given.Asked.IsEmpty, "and nothing is");
        using (var silent = new Server(30_000, ""))
        {
            await Stops("while a file is on its way", cancel => Guide.CheckAsync(home, false, With((_, most, stop) => Guide.FetchAsync(silent.Url, most, Long, stop)), cancel));
        }
        using (var half = new Server(30_000, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhe"))
        {
            await Stops("in the middle of a file", cancel => Guide.FetchAsync(half.Url, 10, Long, cancel));
        }
        await Stops("in the wait before the second look", cancel => Guide.CheckAsync(home, false, With(again: Long), cancel));
        given = Of("the guide, its signatures and its proof");
        using (var silent = new NameServer(_ => Array.Empty<byte[]>()))
        {
            await Stops("while a name is looked up", cancel => Guide.CheckAsync(home, false, With(txt: (name, stop) => DnsTxt.AskAsync(name, new[] { silent.Address }, Long, Long, stop)), cancel));
        }
        given = Of("no answer from any");
        await Stops("while the proof is on its way, after every domain was given up", cancel => Guide.CheckAsync(home, false, With(async (url, most, stop) =>
        {
            await Task.Delay(url.Contains("verifyum.com") ? Timeout.Infinite : 0, stop);
            return await given.World.Fetch(url, most, stop);
        }), cancel));
        Check.Ok(!Path.Exists(home) && !Path.Exists(home + "-guide"), "and nothing is written");
    }

    internal static async Task<int> Run(string file)
    {
        Read(file);
        HttpClient.DefaultProxy = Proxy;

        Check.Section("The signed guide, what this client was released with");
        string there = Path.Combine("..", "aamio-python", "testdata", "guide_vectors.json");
        if (File.Exists(there))
        {
            Check.Ok(File.ReadAllBytes(there).SequenceEqual(File.ReadAllBytes(file)), "the vectors are the ones aamio-python keeps");
        }
        var world = new Guide.World();
        Check.Ok(Json.Write(world.Keys) == Json.Write(Map(Vectors["released"])["keys"]) && Json.Write(new object[] { world.Newest.Revision, world.Newest.Package }) == Json.Write(Map(Vectors["released"])["newest"]),
            "the three keys and the newest guide are those every client has");

        Check.Section("The signed guide, Ed448");
        foreach (var row in Rows("signatures"))
        {
            byte[] Bytes(string name) => Convert.FromHexString((string)row[name]!);
            Check.Ok(Ed448.Verify(Bytes("key"), Bytes("message"), Bytes("signature")) == (bool)row["valid"]!, (row["valid"] is true ? "fits: " : "does not: ") + row["name"]);
        }
        Check.Ok(Rows("signatures").Count() == 33, "33 of them");

        DirectoryInfo temp = Directory.CreateTempSubdirectory("aamio-guide-");
        try
        {
            await Cases(temp.FullName);
            await Answer(temp.FullName);
            await Verifyum(temp.FullName);
            await Words(temp.FullName);
            await Memory(temp.FullName);
            await Transport();
            await Names(temp.FullName);
            await Cancelled(temp.FullName);
        }
        finally
        {
            temp.Delete(recursive: true);
        }
        return Check.Done();
    }

    /// <summary>
    /// Every case as one JSON line, to lay beside what the other clients answer: its number, the exit code, and the JSON and
    /// the text as they are. Case i has the home BASE/i/home, with the names it knows in place first.
    /// </summary>
    internal static async Task<int> Answers(string file, string place, string output)
    {
        Read(file);
        var lines = new List<string>();
        foreach (Case given in Rows("cases").Select(row => new Case(row)))
        {
            string home = Path.Combine(place, lines.Count.ToString(), "home");
            Remembered(home, given.Known);
            GuideResult answer = await given.VerifyAsync(home);
            lines.Add(Json.Write(new Dictionary<string, object?> { ["i"] = lines.Count, ["exit"] = answer.ExitCode, ["json"] = answer.ToJson(), ["text"] = answer.ToText() }) + "\n");
        }
        File.WriteAllText(output, string.Concat(lines));
        return 0;
    }

    /// <summary>One case from a home given, which can be one another client has used before. Nothing is put in it first.</summary>
    internal static async Task<int> One(string file, string name, string home)
    {
        Read(file);
        GuideResult answer = await Of(name).VerifyAsync(home);
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine(answer.ToJson());
        return answer.ExitCode;
    }

    /// <summary>The real guide, as a program that uses this package checks it.</summary>
    internal static async Task<int> Real(string home, bool all)
    {
        GuideResult result = await Guide.VerifyAsync(home, all);
        Console.OutputEncoding = Encoding.UTF8;
        Console.WriteLine(result.ToText());
        Console.WriteLine();
        Console.WriteLine(result.ToJson());
        return result.ExitCode;
    }
}
