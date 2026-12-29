using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace Aamio.Tests;

/// <summary>
/// The vectors every client shares, reproduced here with nothing in between,
/// then the client against a fake service. testdata/vectors.json is the file
/// aamio-js keeps; the gate vectors are the ones the service, aamio-python,
/// aamio-php, aamio-go, aamio-rust and aamio-java check. Nothing here touches
/// the network, except one call to a closed port on this machine.
/// </summary>
internal static class Vectors
{
    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    internal static async Task<int> Run(string file)
    {
        var v = Json.Object(File.ReadAllText(file)) ?? throw new InvalidDataException(file + " is not a JSON object");
        var a = (Dictionary<string, object?>)v["a"]!;
        var b = (Dictionary<string, object?>)v["b"]!;
        string id = (string)v["id"]!;
        string w = (string)v["w"]!;
        string body = (string)v["body"]!;

        Check.Section("encodings");
        Check.Ok(Codec.Sha256Hex("abc") == (string?)v["sha256_abc"], "sha256 of abc");
        Check.Ok(Codec.B64Url(new byte[] { 0xfb, 0xff }) == "-_8", "base64url without padding");
        Check.Ok(Codec.UnB64Url("+/8=").SequenceEqual(new byte[] { 0xfb, 0xff }), "standard base64 with padding is accepted too");
        Check.Ok(Throws(() => Codec.UnB64Url("AA AA")) && Throws(() => Codec.UnB64Url("-+AA")) && Throws(() => Codec.UnB64Url("A")), "whitespace, two alphabets in one value and a length no encoding gives are refused, as the other clients refuse them");
        Check.Ok(Codec.IsKey((string?)a["public"]) && !Codec.IsKey("short"), "key shape");
        Check.Ok(Codec.Base32(Encoding.ASCII.GetBytes("foobar")) == "mzxw6ytboi", "base32, lowercase, without padding");
        Check.Ok(Codec.Hex(Codec.UnHex("00ff10")) == "00ff10", "hex round trip");

        Check.Section("json");
        var parsed = (Dictionary<string, object?>)Json.Parse("{\"a\":[1,2.5,\"x\",true,null,{\"b\":\"\\u00e6\\ud83d\\ude00\"}],\"n\":-7}")!;
        var items = (List<object?>)parsed["a"]!;
        Check.Ok(items[0] is long one && one == 1 && items[1] is double half && half == 2.5 && (string?)items[2] == "x" && items[3] is true && items[4] == null && parsed["n"] is long minus && minus == -7, "integers are long, other numbers double, null is null");
        Check.Ok((string?)((Dictionary<string, object?>)items[5]!)["b"] == "æ😀", "unicode escapes and surrogate pairs decode");
        Check.Ok(Json.Write(parsed) == "{\"a\":[1,2.5,\"x\",true,null,{\"b\":\"æ😀\"}],\"n\":-7}", "write is compact, in order, with UTF-8 raw");
        Check.Ok(Json.Write(new Dictionary<string, object?> { ["s"] = "a\"b\\c/d\n" }) == "{\"s\":\"a\\\"b\\\\c/d\\u0001\\n\"}", "only the quote, the backslash and controls are escaped");
        Check.Ok(Throws(() => Json.Parse("{\"a\":1,}")), "a trailing comma is refused");
        Check.Ok(Json.Object("[1]") == null && Json.Object("nope") == null && Json.Object(null) == null, "Object() is null for a list, for text and for nothing");
        Check.Ok(Json.Write(new { hello = "from .NET", n = 3, tags = new[] { "a" } }) == "{\"hello\":\"from .NET\",\"n\":3,\"tags\":[\"a\"]}", "an anonymous object is written by its properties, in order");

        Check.Section("addresses");
        Check.Ok(Address.W(id) == w, "W(id) is the shared vector");
        Check.Ok(Address.W("aamio0000000000000000000ok") == "5d6gubrpdewztqru2nmi", "W(aamio…ok)");
        string fresh = Address.NewId();
        Check.Ok(fresh.Length == 26 && Address.IsId(fresh) && Address.IsW(Address.W(fresh)), "a fresh id is 26 characters of the alphabet, and its w has the shape");
        Check.Ok(Throws(() => Address.W("short")), "a short id is refused before it is hashed");

        Check.Section("keys");
        Keys ka = Keys.FromSeedHex((string)a["seed"]!);
        Keys kb = Keys.FromSeedHex((string)b["seed"]!);
        Check.Ok(ka.PublicKey == (string?)a["public"] && kb.PublicKey == (string?)b["public"], "public keys from seeds");
        Check.Ok(ka.Hash == (string?)a["hash"] && ka.HashPrefix == ((string)a["hash"]!).Substring(0, 8), "hash of A");
        Check.Ok(Codec.Hex(Keys.CurvePublic(ka.PublicKey)) == (string?)a["curvePublic"] && Codec.Hex(Keys.CurvePublic(kb.PublicKey)) == (string?)b["curvePublic"], "X25519 public keys, as libsodium derives them");
        Check.Ok(Keys.ThreadSigningInput(w, body) == (string?)v["signInput"], "thread signing input");
        string input = (string)v["signInput"]!;
        string sig = (string)v["signature"]!;
        Check.Ok(ka.Sign(input) == sig, "signature of A over it, byte for byte");
        Check.Ok(Keys.Verify(ka.PublicKey, sig, input) && !Keys.Verify(kb.PublicKey, sig, input) && !Keys.Verify(ka.PublicKey, sig, input + "x"), "verify");
        Check.Ok(Keys.FromSeed(ka.Seed).PublicKey == ka.PublicKey, "a key rebuilt from its seed is the same key");
        Check.Ok(!Keys.Verify("not a key", sig, input) && !Keys.Verify(ka.PublicKey, "AAAA", input), "garbage never verifies");

        Check.Section("sealing");
        Check.Ok(Codec.Utf8(kb.Open(ka.PublicKey, (string)v["envelopeFromAToB"]!)) == (string?)v["plaintext"], "B opens the envelope A sealed, made by PyNaCl");
        string env = ka.Seal(kb.PublicKey, "fra .NET til hvem som helst");
        Check.Ok(env.StartsWith("{\"e2ee\":\"nacl.box.v1\",\"to\":\"" + kb.HashPrefix + "\",\"nonce\":\"", StringComparison.Ordinal) && Keys.IsEnvelope(env), "envelope shape");
        Check.Ok(Codec.Utf8(kb.Open(ka.PublicKey, env)) == "fra .NET til hvem som helst", "B opens what A sealed here");
        string why = "";
        try
        {
            ka.Open(kb.PublicKey, env);
        }
        catch (ArgumentException e)
        {
            why = e.Message;
        }
        Check.Ok(why.Contains("sealed to"), "A cannot open an envelope sealed to B, and is told whom it was sealed to");
        Check.Ok(Throws(() => kb.Open(Keys.Generate().PublicKey, env)), "does not open with the wrong sender key");
        Check.Ok(ka.Seal(kb.PublicKey, "x") != env, "a fresh nonce every time");
        Check.Ok(!Keys.IsEnvelope("{\"e2ee\":\"nacl.box.v1\"}") && !Keys.IsEnvelope("plain text"), "a body without nonce and ct is not an envelope");
        byte[] big = new byte[70000];
        new Random(7).NextBytes(big);
        Check.Ok(kb.Open(ka.PublicKey, ka.Seal(kb.PublicKey, big)).SequenceEqual(big), "a box of many blocks opens byte for byte");

        Check.Section("receipt");
        var receipt = (Dictionary<string, object?>)v["receipt"]!;
        var messages = (List<object?>)receipt["messages"]!;
        Check.Ok(Receipt.Root(messages) == (string?)receipt["root"], "the root recomputed from the lines is the published root");
        ReceiptCheck c = Receipt.Verify(receipt, null);
        Check.Ok(c.RootAddsUp && c.CommitmentMatches && c.LocalHashesMatch == null, "root adds up and commitment matches on a real receipt, local unknown");
        Check.Ok(Receipt.Root(new List<object?> { messages[1], messages[0] }) == (string?)receipt["root"], "the order the lines arrive in does not matter, seq does");
        var broken = new Dictionary<string, object?>(receipt);
        var first = new Dictionary<string, object?>((Dictionary<string, object?>)messages[0]!) { ["sha256"] = new string('0', 64) };
        broken["messages"] = new List<object?> { first, messages[1] };
        Check.Ok(!Receipt.Verify(broken, null).RootAddsUp, "one changed hash breaks the root");
        var hashes = new List<string> { (string)((Dictionary<string, object?>)messages[0]!)["sha256"]!, (string)((Dictionary<string, object?>)messages[1]!)["sha256"]! };
        Check.Ok(Receipt.Verify(receipt, hashes).LocalHashesMatch == true, "local hashes that match say so");
        Check.Ok(Receipt.Verify(receipt, hashes.Take(1).ToList()).LocalHashesMatch == null, "fewer local hashes than the receipt counts is null, not a failure");
        Check.Ok(Receipt.Verify(receipt, new List<string> { hashes[1], hashes[0] }).LocalHashesMatch == false, "local hashes in another order do not match");

        Check.Section("gate vectors");
        string gw = "b4netymg7r5nnt2yiscp";
        string gkey = new string('A', 43);
        string gbody = "{\"post\":\"abc\",\"reply_to\":\"xyz\",\"text\":\"hei\"}";
        string gsha = "36751f20147f74e3dfbaf829fb8f04ea9ed596268bd685a69fdfa5992fddd6b8";
        Check.Ok(Codec.Sha256Hex(gbody) == gsha, "the vector body hashes to the published sha256");
        byte[] signedDigest = Gate.PowDigest(gw, gkey, gsha, "7036");
        Check.Ok(Codec.Hex(signedDigest) == "00003a2ac769f2265d621969d9ff1feaaa2b9dcc6f006b6adae1d22c2db8a842" && Gate.ZeroBits(signedDigest) == 18, "signed: nonce 7036 gives 18 bits");
        byte[] unsignedDigest = Gate.PowDigest(gw, "", gsha, "91617");
        Check.Ok(Codec.Hex(unsignedDigest) == "000018b5cc286cf27d2c97296aff9e2e60db0c165e7cf3af7a44857423c08612" && Gate.ZeroBits(unsignedDigest) == 19, "unsigned: nonce 91617 gives 19 bits");
        Check.Ok(Gate.PowInput(gw, "", gsha, "1").Contains("\n\n"), "an unsigned message puts an empty key in the input");
        Check.Ok(Gate.ZeroBits(Gate.PowDigest(gw, new string('B', 43), gsha, "7036")) < 16 && Gate.ZeroBits(Gate.PowDigest(gw, "", gsha, "7036")) < 16
            && Gate.ZeroBits(Gate.PowDigest("aaaaaaaaaaaaaaaaaaaa", gkey, gsha, "7036")) < 16 && Gate.ZeroBits(Gate.PowDigest(gw, gkey, new string('0', 64), "7036")) < 16, "work is bound to what it was done for");
        byte[] twelve = new byte[32];
        twelve[1] = 0x0f;
        Check.Ok(Gate.ZeroBits(new byte[32]) == 256 && Gate.ZeroBits(twelve) == 12 && Gate.ZeroBits(new byte[] { 0x80 }) == 0 && Gate.ZeroBits(new byte[] { 0x01 }) == 7, "zero bits from the top bit of the first byte");
        string nonce = Gate.Solve(gw, gkey, Codec.Utf8(gbody), 8);
        Check.Ok(Gate.IsNonce(nonce) && Gate.ZeroBits(Gate.PowDigest(gw, gkey, gsha, nonce)) >= 8, "Solve reaches the bits");
        Check.Ok(Gate.Solve(gw, gkey, Codec.Utf8(gbody), 16) == "7036", "and it finds the nonce the vector names, counting from 0 as every client does");
        // The search hashes its prefix once and puts the rest in one or two
        // final blocks. A key of 0 to 63 characters moves what is left of the
        // prefix through every length a block can end at, and each nonce found
        // is held against SHA256.HashData: it reaches the bits, and no nonce
        // before it does.
        bool everyTail = true;
        for (int length = 0; length < 64 && everyTail; length++)
        {
            string anyKey = new string('k', length);
            string found = Gate.Solve(gw, anyKey, Codec.Utf8(gbody), 8);
            long foundAt = long.Parse(found, System.Globalization.CultureInfo.InvariantCulture);
            everyTail = Gate.ZeroBits(Gate.PowDigest(gw, anyKey, gsha, found)) >= 8
                && Enumerable.Range(0, (int)foundAt).All(m => Gate.ZeroBits(Gate.PowDigest(gw, anyKey, gsha, m.ToString(System.Globalization.CultureInfo.InvariantCulture))) < 8);
        }
        Check.Ok(everyTail, "the search with its prefix hashed once finds what SHA256.HashData finds, first, for every length a block can end at");
        string boardNonce = Gate.SolveBoard(gkey, Codec.Utf8(gbody), 6);
        Check.Ok(Gate.ZeroBits(Gate.BoardPowDigest(gkey, gsha, boardNonce)) >= 6, "board work solves the same way");
        Check.Ok(!Gate.IsNonce("") && !Gate.IsNonce(new string('a', 65)) && !Gate.IsNonce("a b") && Gate.IsNonce("x_-9"), "nonce shape");

        Check.Section("canonical");
        var g = Gate.Parse("{\"advise\":{\"pow\":{\"covers\":1,\"bits\":16}},\"require\":{}}");
        Check.Ok(Gate.Canonical(g) == "{\"advise\":{\"pow\":{\"bits\":16,\"covers\":1}}}", "keys sorted, empty bucket removed");
        Check.Ok(Gate.Hash(g) == "de2a8fd4c8d7cbf9f6839c810632caf2c4b40fd8ba99ad19678f6c5b063d4d64", "published gate_hash");
        var empty = Gate.Parse("{\"require\":{},\"advise\":{}}");
        Check.Ok(Gate.Canonical(empty) == "{}" && Gate.Hash(empty) == "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", "an empty gate is {} and hashes to the published value");
        int[] points = { 0x61, 0x22, 0x62, 0x5C, 0x63, 0x2F, 0x64, 0x01, 0x65, 0x1F, 0x66, 0x0A, 0x67, 0xE6, 0x68, 0x2028, 0x69, 0x1F600, 0x6A, 0x7F };
        string escaped = string.Concat(points.Select(char.ConvertFromUtf32));
        string canon = Gate.Canonical(new Dictionary<string, object?> { ["s"] = escaped });
        Check.Ok(Codec.Hex(Codec.Utf8(canon)) == "7b2273223a22615c22625c5c632f645c7530303031655c7530303166665c6e67c3a668e280a869f09f98806a7f227d", "string escaping, byte for byte");
        Check.Ok(Codec.Sha256Hex(canon) == "b089754be373b84fb2b5fd2d6db856363986712915c98a5f7a412ff38b313b63", "and it hashes to the published value");
        Check.Ok(Json.Canonical(new Dictionary<string, object?> { ["b"] = 1, ["a"] = 2 }) == "{\"a\":2,\"b\":1}" && Json.Canonical(new Dictionary<string, object?> { ["x"] = 2.0 }) == "{\"x\":2}", "sorted keys, an integral double is an integer");
        Check.Ok(Json.Canonical(new Dictionary<string, object?> { ["😀"] = 1, ["～"] = 2 }) == "{\"～\":2,\"😀\":1}", "keys sort by their UTF-8 bytes, as the other clients do, not by UTF-16 code unit");

        Check.Section("plan");
        Check.Ok(Gate.Plan(null).Bits == -1 && Gate.Plan(null).Stop == null && Gate.Plan(new Dictionary<string, object?>()).Bits == -1, "no gate: nothing to do");
        Check.Ok(Gate.Plan(Gate.Parse("{\"advise\":{\"pow\":{\"bits\":16,\"covers\":1}}}")).Bits == 16, "advised 16 bits are done without asking");
        GatePlan p = Gate.Plan(Gate.Parse("{\"advise\":{\"pow\":{\"bits\":19}}}"));
        Check.Ok(p.Bits == -1 && p.Notes.Count == 1 && p.Stop == null, "advised 19 bits are passed over with a note");
        p = Gate.Plan(Gate.Parse("{\"require\":{\"pow\":{\"bits\":20,\"covers\":1},\"per_key\":3,\"write_until\":1800000000}}"));
        Check.Ok(p.Bits == 20 && p.Stop == null, "required 20 bits are done; per_key and write_until are known");
        Check.Ok(Gate.Plan(Gate.Parse("{\"require\":{\"pow\":{\"bits\":33}}}")).Stop!.Contains("33"), "required 33 bits stop the send");
        Check.Ok(Gate.RequireMaxBits == 32 && Gate.AdviseMaxBits == 18, "the ceilings are the service's, 32 required and 18 advised");
        // A minute: no loop like this one does 32 bits in that, on any machine.
        GatePlan heavy = Gate.Plan(Gate.Parse("{\"require\":{\"pow\":{\"bits\":32}}}"), 60);
        Check.Ok(heavy.Stop != null && heavy.Stop.Contains("not started") && heavy.Stop.Contains("nothing was sent"), "32 bits with a minute left is not started, and says how long it would take");
        GatePlan fits = Gate.Plan(Gate.Parse("{\"require\":{\"pow\":{\"bits\":20}}}"), 3600);
        Check.Ok(fits.Stop == null && fits.Bits == 20 && fits.ExpectedSeconds > 0, "work that fits goes ahead, with how long it takes here");
        long started = Stopwatch.GetTimestamp();
        Check.Ok(Gate.SolveUntil("wwwwwwwwwwwwwwwwwwww", new string('k', 43), Codec.Utf8("body"), 30, DateTimeOffset.UtcNow.AddMilliseconds(300)) == null && Stopwatch.GetElapsedTime(started).TotalSeconds < 5, "work past its deadline is stopped");
        Check.Ok(Math.Abs(Gate.ExpectedSeconds(21) - 2 * Gate.ExpectedSeconds(20)) < 1e-6 * Gate.ExpectedSeconds(21) && Gate.Describe(600) == "10 minutes", "the estimate doubles with each bit, and a time reads as a time");
        Check.Ok(Gate.Plan(Gate.Parse("{\"require\":{\"captcha\":true}}")).Stop!.Contains("captcha"), "an unknown requirement stops the send and names it");
        p = Gate.Plan(Gate.Parse("{\"advise\":{\"captcha\":true,\"pow\":{\"bits\":8}}}"));
        Check.Ok(p.Stop == null && p.Bits == 8 && p.Notes.Count == 1, "an unknown advice is passed over, the known one is done");
        Console.WriteLine("  (this machine: " + Gate.HashRate().ToString("N0", System.Globalization.CultureInfo.InvariantCulture) + " attempts a second, 24 bits " + Gate.Describe(Gate.ExpectedSeconds(24)) + ", 32 bits " + Gate.Describe(Gate.ExpectedSeconds(32)) + ")");

        Check.Section("answers");
        var noAnswer = await Http.CallAsync("GET", "http://127.0.0.1:1/", timeoutSeconds: 10);
        Check.Ok(noAnswer.Status == 0 && noAnswer.Unknown && noAnswer.Error.StartsWith("no answer", StringComparison.Ordinal), "no answer at all is status 0, unknown and never a refusal");
        var stopped = new Answer(400, Json.Object("{\"error\":\"Nothing was sent.\",\"fix\":\"Send less.\"}"), NoHeaders);
        Check.Ok(stopped.Error == "Nothing was sent. Send less.", "a reason that ends in a full stop gets no second one");

        Check.Section("client, against a fake service");
        var log = new List<string>();
        var gates = new Dictionary<string, Dictionary<string, object?>>();
        Http.Override = (method, url, reqBody, headers) =>
        {
            string path = url.Substring(url.IndexOf('/', 8));
            log.Add(method + " " + path + " [" + string.Join(", ", headers.Keys) + "]");
            if (method == "PUT")
            {
                return Reply(201, "{\"w\":\"" + path.Substring(1) + "\",\"expire_at\":1,\"count\":0}");
            }
            if (path.EndsWith("/gate", StringComparison.Ordinal))
            {
                gates.TryGetValue(path.Substring(1, 20), out var gt);
                return Task.FromResult(new Answer(200, gt ?? new Dictionary<string, object?>(), NoHeaders));
            }
            if (method == "POST")
            {
                string at = path.Substring(1);
                gates.TryGetValue(at, out var gt);
                int need = gt?.GetValueOrDefault("require") is IDictionary r && r["pow"] is IDictionary pw && pw["bits"] is long nb ? (int)nb : 0;
                string key = headers.GetValueOrDefault("X-Key") ?? "";
                string? work = headers.GetValueOrDefault("X-Work");
                if (need > 0 && (work == null || Gate.ZeroBits(Gate.PowDigest(at, key, Codec.Sha256Hex(reqBody!), work)) < need))
                {
                    var refusal = new Dictionary<string, object?> { ["error"] = "This address asks for work", ["fix"] = "Send X-Work", ["gate"] = gt };
                    return Task.FromResult(new Answer(428, refusal, NoHeaders));
                }
                if (headers.ContainsKey("X-Key") && !Keys.Verify(key, headers.GetValueOrDefault("X-Sig"), Keys.ThreadSigningInput(at, reqBody!)))
                {
                    return Reply(403, "{\"error\":\"bad signature\",\"fix\":\"sign it\"}");
                }
                var ok = new Dictionary<string, object?> { ["seq"] = 1L, ["verified"] = headers.ContainsKey("X-Key"), ["sealed"] = Keys.IsEnvelope(Codec.Utf8(reqBody!)) };
                return Task.FromResult(new Answer(201, ok, NoHeaders));
            }
            return Reply(404, "{\"error\":\"no\",\"fix\":\"no\"}");
        };
        var client = new Client("https://fake.test", ka);
        var opened = await client.OpenAsync(120, new[] { "*" }, RequirePow(4));
        Check.Ok(opened.Status == 201 && Address.W(opened.Id) == opened.W && log[0].Contains("X-Read") && log[0].Contains("X-TTL") && log[0].Contains("X-Allow"), "open sends the read key, the ttl and the allowlist as headers");
        gates[opened.W] = RequirePow(4);
        var s1 = await client.SendAsync(opened.W, "with work");
        Check.Ok(s1.Status == 201 && s1.Work != null && s1.Answer.Field("verified") is true && !s1.Stopped, "a required gate is read first and the work goes with the first attempt, signed");
        string w2 = Address.W(Address.NewId());
        await client.GateAsync(w2, true);
        gates[w2] = RequirePow(5);
        var s2 = await client.SendAsync(w2, "late gate");
        Check.Ok(s2.Status == 201 && s2.Work != null, "a 428 carrying the gate is answered once with the work");
        string w3 = Address.W(Address.NewId());
        gates[w3] = new Dictionary<string, object?> { ["require"] = new Dictionary<string, object?> { ["captcha"] = true } };
        var s3 = await client.SendAsync(w3, "never");
        Check.Ok(s3.Stopped && s3.Status == 0 && s3.Answer.Error.Contains("captcha") && !log.Any(l => l.StartsWith("POST /" + w3, StringComparison.Ordinal)), "an unknown requirement stops the send before anything is sent");
        var s4 = await client.SendAsync(opened.W, Codec.Utf8("{\"tender\":\"ARC-4471\"}"), Client.SendOptions.SealedTo(kb.PublicKey));
        Check.Ok(s4.Status == 201 && Keys.IsEnvelope(Codec.Utf8(s4.Bytes!)) && s4.Answer.Field("sealed") is true, "a sealed send puts the envelope on the wire");
        var raw = new Dictionary<string, object?> { ["seq"] = 1L, ["at"] = 2L, ["from"] = ka.PublicKey, ["verified"] = true, ["sealed"] = true, ["body"] = Codec.Utf8(s4.Bytes!) };
        var decoded = new Client(null, kb).Decode(raw);
        Check.Ok(decoded.Format == "sealed" && decoded.Json != null && (string?)decoded.Json.GetValueOrDefault("tender") == "ARC-4471" && ka.PublicKey == decoded.From, "the recipient decodes it: format sealed, JSON parsed");
        var notMine = new Client(null, Keys.Generate()).Decode(raw);
        Check.Ok(notMine.Format == "sealed-to-someone-else" && (notMine.Error ?? "").Contains("sealed to") && notMine.Json == null, "somebody else is told it is sealed to someone else, learns whom, and gets no payload");
        // A client with no keys cannot tell whom an envelope is for, and says it
        // has not checked rather than claim it is someone else's.
        var noKeys = new Client(null, null).Decode(raw);
        Check.Ok(noKeys.Format == "sealed-unchecked" && noKeys.Json == null, "a client without keys says it has not checked, rather than claiming it is someone else's");
        // The cursor is the service's. After a reset it is lower than the one
        // sent, and keeping the larger one read the same messages every time.
        Http.Override = (method, url, reqBody, headers) => Reply(200, "{\"exists\":true,\"count\":1,\"messages\":[{\"seq\":1,\"at\":5,\"body\":\"hi\"}],\"next\":1,\"reset\":{\"after\":9,\"newest\":1,\"what\":\"after 9 is past the last message\"}}");
        var afterReset = await client.ReadAsync("wwwwwwwwwwwwwwwwwwww", "read-key", 9, 0);
        Check.Ok(afterReset.Next == 1 && afterReset.Messages.Count == 1, "a read after a reset hands back the service's cursor, lower than the one sent");
        Http.Override = (method, url, reqBody, headers) => Task.FromResult(new Answer(0, Json.Object("{\"error\":\"no answer\",\"fix\":\"wait\"}"), NoHeaders));
        Check.Ok((await client.ReadAsync("wwwwwwwwwwwwwwwwwwww", "read-key", 9, 0)).Next == 9, "and a read that got no answer keeps the cursor the caller had");
        Http.Override = null;

        Check.Section("scopes");
        var scopeVector = (Dictionary<string, object?>)v["scope"]!;
        string scopeKey = (string)scopeVector["key"]!;
        string scopeAddress = (string)scopeVector["address"]!;
        Check.Ok(Address.Scope(scopeKey) == scopeAddress && Address.W(scopeKey) == (string?)scopeVector["thread_w_of_the_same_string"], "Scope(key) is the shared vector, never the thread address of the same string");
        string freshScope = Address.NewScopeKey();
        Check.Ok(Address.IsScopeKey(freshScope) && freshScope.Length == 26 && Address.IsW(Address.Scope(freshScope)) && !Address.IsScopeKey(Address.Scope(freshScope)), "a new scope key has the form, and its address is never a key");
        Check.Ok(Throws(() => Address.Scope(scopeAddress)), "an address is refused where the key goes");
        var boardLog = new List<string[]>();
        string findAnswer = "{\"count\":1,\"live\":1,\"next\":3,\"posts\":[{\"id\":\"pppppppppppppppppppp\"}],\"scope\":\"" + scopeAddress + "\"}";
        int findStatus = 200;
        Http.Override = (method, url, reqBody, headers) =>
        {
            string path = url.Substring(url.IndexOf('/', 8));
            boardLog.Add(new[] { method, path, reqBody == null ? "" : Codec.Utf8(reqBody), headers.GetValueOrDefault("X-Sig") ?? "", headers.GetValueOrDefault("X-Key") ?? "" });
            if (method == "PUT")
            {
                return Reply(201, "{\"w\":\"" + path.Substring(1) + "\",\"expire_at\":4102444800,\"allow\":[\"*\"]}");
            }
            if (path.EndsWith("aamio-board.json", StringComparison.Ordinal))
            {
                return Reply(200, "{\"work\":{\"advise_bits\":0}}");
            }
            if (path == "/find")
            {
                return Reply(findStatus, findAnswer);
            }
            if (method == "POST" && path == "/")
            {
                return Reply(201, "{\"id\":\"pppppppppppppppppppp\"}");
            }
            return Reply(404, "{\"error\":\"no\",\"fix\":\"no\"}");
        };
        var board = new Board(new Client("https://fake.test", ka), "https://board.fake.test");
        var scopedPost = await board.PostAsync("need", "Chapter 3 draft ready", "At commit 4f2a9c1.", new[] { "chapter-03" }, new Board.PostOptions(900, null, null, scopeAddress));
        string[] sentPost = boardLog[^1];
        Check.Ok(scopedPost.Status == 201 && scopeAddress == (string?)Json.Object(sentPost[2])!.GetValueOrDefault("scope") && !sentPost[2].Contains(scopeKey) && Keys.Verify(sentPost[4], sentPost[3], Keys.BoardSigningInput(sentPost[4], Codec.Utf8(sentPost[2]))), "a post in a scope carries the address inside what is signed, and never the key");
        Check.Ok(await ThrowsAsync(() => board.PostAsync("need", "t", "x", Array.Empty<string>(), new Board.PostOptions(900, null, null, scopeKey))), "a key where the address goes is refused");
        var inScope = await board.FindAsync(new Board.FindOptions { Tags = new[] { "chapter-03" }, ScopeKey = scopeKey });
        string[] sentFind = boardLog[^1];
        Check.Ok(inScope.Posts.Count == 1 && inScope.Next == 3 && scopeKey == (string?)Json.Object(sentFind[2])!.GetValueOrDefault("scope_key") && !sentFind[1].Contains(scopeKey), "a find with the scope key sends it in the body and reads the scope");
        findAnswer = "{\"count\":0,\"live\":0,\"next\":0,\"posts\":[]}";
        bool disbelieved = false;
        try
        {
            await board.FindAsync(new Board.FindOptions { ScopeKey = scopeKey });
        }
        catch (InvalidOperationException refused)
        {
            disbelieved = refused.Message.Contains("did not say it read that scope");
        }
        Check.Ok(disbelieved, "an answer that does not name the scope is not believed");
        findStatus = 400;
        findAnswer = "{\"error\":\"Unknown field scope_key\",\"fix\":\"Drop that field\"}";
        Check.Ok((await board.FindAsync(new Board.FindOptions { ScopeKey = scopeKey })).Answer.Status == 400, "a board older than scopes refuses, and the refusal comes back");
        findStatus = 200;
        findAnswer = "{\"count\":0,\"live\":0,\"next\":0,\"posts\":[]}";
        await board.FindAsync();
        Check.Ok(!Json.Object(boardLog[^1][2])!.ContainsKey("scope_key"), "a find without a scope key reads the public board");
        findAnswer = "{\"count\":0,\"live\":0,\"next\":0,\"posts\":[],\"reset\":{\"after\":812,\"newest\":0,\"what\":\"after 812 is past the newest number\"}}";
        Check.Ok((await board.FindAsync(new Board.FindOptions { After = 812 })).Next == 0, "a find after a reset hands back the board's cursor, lower than the one sent");
        // Replies hands over everything it read: a filter here would drop what
        // it filtered, while the cursor moves past it all the same.
        var answers = new List<object?>();
        foreach (var (seq, sha, text) in new[] { (5L, "a", "{\"post\":\"p1\",\"text\":\"for p1\"}"), (6L, "b", "{\"post\":\"p2\",\"text\":\"for another post\"}"), (7L, "c", "a stranger answering in words") })
        {
            answers.Add(new Dictionary<string, object?> { ["seq"] = seq, ["at"] = seq, ["verified"] = true, ["from"] = ka.PublicKey, ["sha256"] = sha, ["body"] = text });
        }
        var readBody = new Dictionary<string, object?> { ["next"] = 7L, ["messages"] = answers };
        Http.Override = (method, url, reqBody, headers) => Task.FromResult(new Answer(200, readBody, NoHeaders));
        var everything = await board.RepliesAsync("wwwwwwwwwwwwwwwwwwww", "read-key", 0, 0);
        Check.Ok(everything.Items.Count == 3 && everything.Items[0].Post == "p1" && everything.Items[1].Post == "p2" && everything.Items[2].Post == null && everything.Next == 7, "replies hands over every message it read, answers to other posts included, and the cursor covers exactly those");

        // A gate kept for an address, and a new inbox at the same address: the
        // time a kept gate said counted down to nothing and stayed there, and a
        // send to the new inbox must not be refused on the old one's terms
        // without the service being asked.
        int lifeReads = 0;
        var lifePosts = new List<string>();
        string[][] lifeGates = { new[] { "{\"require\":{\"pow\":{\"bits\":17,\"covers\":1}}}", "0" }, new[] { "{}", "600" } };
        Http.Override = (method, url, reqBody, headers) =>
        {
            if (url.EndsWith("/gate", StringComparison.Ordinal))
            {
                string[] life = lifeGates[Math.Min(lifeReads++, lifeGates.Length - 1)];
                return Task.FromResult(new Answer(200, Json.Object(life[0]), SecondsLeftHeader(life[1])));
            }
            lifePosts.Add(url);
            return Reply(201, "{\"seq\":1}");
        };
        var lives = new Client("https://fake.test", ka);
        await lives.GateAsync("qqqqqqqqqqqqqqqqqqqq");
        var there = await lives.SendAsync("qqqqqqqqqqqqqqqqqqqq", "hello");
        Check.Ok(!there.Stopped && there.Status == 201 && lifeReads == 2 && lifePosts.Count == 1, "a new inbox at an old address is asked about once more before a no, and the send goes through");
        Http.Override = (method, url, reqBody, headers) => url.EndsWith("/gate", StringComparison.Ordinal)
            ? Task.FromResult(new Answer(200, Json.Object("{}"), SecondsLeftHeader("600")))
            : Reply(410, "{\"error\":\"Thread has expired\",\"fix\":\"open a new one\"}");
        var expired = new Client("https://fake.test", ka);
        Check.Ok((await expired.SendAsync("qqqqqqqqqqqqqqqqqqqq", "hello")).Status == 410 && expired.SecondsLeft("qqqqqqqqqqqqqqqqqqqq") < 0, "an inbox that answers 410 takes its gate with it");

        // What a writer expects at the address, which the service judges where
        // it stores the message: an inbox can close between the look at its
        // gate and the message. It is said when the caller asks for it, and
        // always by an answer to a post, whose inbox the board has seen open.
        var expects = new List<string>();
        int expectStatus = 201;
        Http.Override = (method, url, reqBody, headers) =>
        {
            if (url.EndsWith("/gate", StringComparison.Ordinal))
            {
                return Task.FromResult(new Answer(200, Json.Object("{}"), SecondsLeftHeader("600")));
            }
            expects.Add(headers != null && headers.TryGetValue("X-Expect", out string? expect) ? expect : "-");
            return Codec.Utf8(reqBody!) == "work" && !headers!.ContainsKey("X-Work")
                ? Reply(428, "{\"error\":\"Work is asked for\",\"gate\":{\"require\":{\"pow\":{\"bits\":4,\"covers\":1}}},\"seconds_left\":600}")
                : Reply(expectStatus, "{\"seq\":1,\"error\":\"x\",\"fix\":\"y\"}");
        };
        var expecting = new Client("https://fake.test", ka);
        await expecting.SendAsync("qqqqqqqqqqqqqqqqqqqq", "nothing said");
        await expecting.SendAsync("qqqqqqqqqqqqqqqqqqqq", Codec.Utf8("an open inbox"), new Client.SendOptions { Expect = "open" });
        await expecting.SendAsync("qqqqqqqqqqqqqqqqqqqq", Codec.Utf8("unsigned, that very thread"), new Client.SendOptions { Expect = "abcdefghijklmnop" }.WithoutSignature());
        var afterWork = await expecting.SendAsync("qqqqqqqqqqqqqqqqqqqq", Codec.Utf8("work"), new Client.SendOptions { Expect = "open" });
        Check.Ok(afterWork.Status == 201 && afterWork.Work != null && expects.SequenceEqual(new[] { "-", "open", "abcdefghijklmnop", "open", "open" }), "a message says what it expects only when it is asked to, and again when it goes once more with its work: " + string.Join(" ", expects));
        expects.Clear();
        var answered = await new Board(expecting, "https://board.fake.test").AnswerAsync(new Dictionary<string, object?> { ["id"] = "pppppppppppppppppppp", ["w"] = "qqqqqqqqqqqqqqqqqqqq", ["key"] = kb.PublicKey }, "rrrrrrrrrrrrrrrrrrrr", "I can");
        Check.Ok(answered.Status == 201 && expects.SequenceEqual(new[] { "open" }), "an answer to a post expects its inbox to be open");
        expectStatus = 412;
        var notOpen = await expecting.SendAsync("qqqqqqqqqqqqqqqqqqqq", Codec.Utf8("hello"), new Client.SendOptions { Expect = "open" });
        Check.Ok(notOpen.Status == 412 && !notOpen.Stopped && expecting.SecondsLeft("qqqqqqqqqqqqqqqqqqqq") < 0, "an inbox that is not open takes its gate with it, and the answer is given as it came");

        // A gate says which thread it is the gate of, and a message can be for
        // that very one: an inbox closed and opened again at the same address
        // is another inbox.
        const string inboxAt = "qqqqqqqqqqqqqqqqqqqq", firstThread = "abcdefghijklmn27";
        string? named = firstThread;
        string stores = firstThread;
        int gateStatus = 200;
        Http.Override = (method, url, reqBody, headers) =>
        {
            if (!url.EndsWith("/gate", StringComparison.Ordinal))
            {
                return Reply(headers != null && headers.TryGetValue("X-Expect", out string? expect) && expect == stores ? 201 : 412, "{}");
            }
            var said = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (named != null)
            {
                said["x-instance"] = named;
            }
            return Task.FromResult(new Answer(gateStatus, Json.Object("{}"), said));
        };
        var very = new Client("https://fake.test");
        bool unread = very.Instance(inboxAt) == null;
        await very.GateAsync(inboxAt, true);
        var toIt = await very.SendAsync(inboxAt, Codec.Utf8("hello"), new Client.SendOptions { Expect = very.Instance(inboxAt) });
        Check.Ok(unread && very.Instance(inboxAt) == firstThread && toIt.Status == 201, "a gate that was read names its thread, and a message can be for that very one");
        stores = "bbbbbbbbbbbbbbbb";
        var toAnother = await very.SendAsync(inboxAt, Codec.Utf8("hello"), new Client.SendOptions { Expect = very.Instance(inboxAt) });
        Check.Ok(toAnother.Status == 412 && very.Instance(inboxAt) == null, "another thread at the same address gets nothing, and the one that is gone is forgotten");
        var taken = new List<string>();
        foreach (string? name in new[] { null, "", "abcdefghijklmn2", "abcdefghijklmn277", "ABCDEFGHIJKLMN27", "abcdefghijklmn21", "abcdefg hijklmn2", "open", "abcdefghijklmn27, bbbbbbbbbbbbbbbb" })
        {
            named = firstThread;
            await very.GateAsync(inboxAt, true);
            named = name;
            await very.GateAsync(inboxAt, true);
            if (very.Instance(inboxAt) is string kept)
            {
                taken.Add(name + ": " + kept);
            }
        }
        Check.Ok(taken.Count == 0, "what is no name of a thread is not taken for one, and the one from before is not kept: " + string.Join(", ", taken));
        named = firstThread;
        await very.GateAsync(inboxAt, true);
        gateStatus = 404;
        Check.Ok(await very.GateAsync(inboxAt, true) == null && very.Instance(inboxAt) == null, "a gate that is gone names nobody");

        // The time an inbox still takes writes comes from a header on its gate,
        // and a send whose work cannot fit in it sends nothing and says why.
        var heavyPosts = new List<string>();
        Http.Override = (method, url, reqBody, headers) =>
        {
            if (url.EndsWith("/gate", StringComparison.Ordinal))
            {
                return Task.FromResult(new Answer(200, Json.Object("{\"require\":{\"pow\":{\"bits\":26,\"covers\":1}}}"), SecondsLeftHeader("5")));
            }
            heavyPosts.Add(url);
            return Reply(201, "{\"seq\":1}");
        };
        var timed = new Client("https://fake.test", ka);
        var refusedSend = await timed.SendAsync("qqqqqqqqqqqqqqqqqqqq", "hello");
        double left = timed.SecondsLeft("qqqqqqqqqqqqqqqqqqqq");
        Check.Ok(refusedSend.Stopped && (refusedSend.Answer.Field("error") as string ?? "").Contains("not started") && heavyPosts.Count == 0 && left <= 5 && left > 4, "the time left is read from the gate, and a send whose work cannot fit sends nothing and says why");

        Http.Override = null;
        return Check.Done();
    }

    private static Dictionary<string, object?> RequirePow(long bits) => new()
    {
        ["require"] = new Dictionary<string, object?> { ["pow"] = new Dictionary<string, object?> { ["bits"] = bits } },
    };

    private static Task<Answer> Reply(int status, string json) => Task.FromResult(new Answer(status, Json.Object(json), NoHeaders));

    private static IReadOnlyDictionary<string, string> SecondsLeftHeader(string seconds) =>
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["x-seconds-left"] = seconds };

    private static bool Throws(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (Exception)
        {
            return true;
        }
    }

    private static async Task<bool> ThrowsAsync(Func<Task> action)
    {
        try
        {
            await action();
            return false;
        }
        catch (Exception)
        {
            return true;
        }
    }
}
