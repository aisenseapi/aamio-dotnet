using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace Aamio.Tests;

/// <summary>
/// A reader checks for itself, and keeps the allowlist it opened a thread with.
///
/// From a security review on 18 September 2026. verified in an answer was the
/// service's word, and a read took it: the trust model says an operator cannot
/// forge a signature, which is only true for a reader that checks one. And the
/// service holds an allowlist in memory, so a write to an address after its
/// store was emptied opens a thread with no list at all. Nothing here touches
/// the network.
/// </summary>
internal static class Reader
{
    private const string W = "iiiiiiiiiiiiiiiiiiii";

    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    private static Keys KeysOf(byte n) => Keys.FromSeed(Enumerable.Repeat(n, 32).ToArray());

    /// <summary>One message as GET /{w} returns it, really signed. by null is an unsigned one.</summary>
    private static Dictionary<string, object?> Stored(string w, long seq, string body, Keys? by) => new()
    {
        ["seq"] = seq,
        ["at"] = seq,
        ["type"] = "text",
        ["body"] = body,
        ["sha256"] = Codec.Sha256Hex(body),
        ["from"] = by?.PublicKey,
        ["sig"] = by?.Sign(Keys.ThreadSigningInput(w, body)),
        ["verified"] = by != null,
    };

    /// <summary>Every read from here on answers with these messages.</summary>
    private static void Reading(params Dictionary<string, object?>[] messages)
    {
        var body = new Dictionary<string, object?>
        {
            ["w"] = W,
            ["exists"] = true,
            ["messages"] = messages.Cast<object?>().ToList(),
            ["next"] = (long)messages.Length,
            ["waited"] = 0L,
        };
        Http.Override = (method, url, reqBody, headers) => Task.FromResult(new Answer(200, body, NoHeaders));
    }

    internal static async Task<int> Run(string file)
    {
        var v = Json.Object(File.ReadAllText(file)) ?? throw new InvalidDataException(file + " is not a JSON object");
        string a = (string)((Dictionary<string, object?>)v["a"]!)["public"]!;
        string w = (string)v["w"]!;
        string body = (string)v["body"]!;
        string signature = (string)v["signature"]!;
        Keys alice = KeysOf(1), bob = KeysOf(2), mallory = KeysOf(9);

        Check.Section("the contract vector");
        Check.Ok(Keys.Verify(a, signature, Keys.ThreadSigningInput(w, body)), "the contract vector verifies");
        Check.Ok(!Keys.Verify(a, signature, Keys.ThreadSigningInput("aaaaaaaaaaaaaaaaaaaa", body)), "not at another address");
        Check.Ok(!Keys.Verify(a, signature, Keys.ThreadSigningInput(w, body + " ")), "not over another body");
        Check.Ok(!Keys.Verify(alice.PublicKey, signature, Keys.ThreadSigningInput(w, body)), "not under another key");

        Check.Section("what the service calls verified has to check out");
        var signed = Client.CheckMessage(W, Stored(W, 1, "hello", alice));
        Check.Ok(signed.Verified && signed.WhyNot == null && signed.Sha256?.Length == 64, "a signed message verifies here");
        var unsigned = Client.CheckMessage(W, Stored(W, 1, "hello", null));
        Check.Ok(!unsigned.Verified && unsigned.WhyNot == null, "an unsigned message is unverified without a complaint");
        var moved = Stored("oooooooooooooooooooo", 1, "hello", alice);
        var bare = Stored(W, 1, "hello", null);
        bare["verified"] = true;
        var wrongHash = Stored(W, 1, "hello", alice);
        wrongHash["sha256"] = new string('0', 64);
        var noBody = Stored(W, 1, "hello", alice);
        noBody.Remove("body");
        foreach (var (name, message, want) in new[]
        {
            ("signed for another address", moved, "though the service said it did"),
            ("verified with nothing to check", bare, "gave no key or signature"),
            ("another hash", wrongHash, "does not hash"),
            ("no body", noBody, "no body to check"),
        })
        {
            var got = Client.CheckMessage(W, message);
            Check.Ok(!got.Verified && got.WhyNot != null && got.WhyNot.Contains(want, StringComparison.Ordinal), name + ": " + got.WhyNot);
        }

        Check.Section("a read goes by its own result");
        var forged = Stored(W, 2, "pay the invoice", mallory);
        forged["from"] = alice.PublicKey;
        Reading(Stored(W, 1, "hello", alice), forged);
        var read = (await new Client("https://fake.test").ReadAsync(W, "read-key")).Messages;
        Check.Ok(read.Count == 2 && read[0].Verified && read[0].From == alice.PublicKey && read[0].UnverifiedBecause == null, "the signed message keeps its sender");
        Check.Ok(read.Count == 2 && !read[1].Verified && read[1].From == null && (read[1].UnverifiedBecause ?? "").Contains("though the service said it did", StringComparison.Ordinal), "the forged message keeps nothing of its claim, and says why");

        var sealedForged = Stored(W, 1, mallory.Seal(bob.PublicKey, "for bob"), mallory);
        sealedForged["from"] = alice.PublicKey;
        sealedForged["sealed"] = true;
        Reading(sealedForged);
        read = (await new Client("https://fake.test", bob).ReadAsync(W, "read-key")).Messages;
        Check.Ok(read.Count == 1 && read[0].Opened == null && read[0].Format == "sealed-unchecked", "a sealed message under a forged sender is not opened against the key it claimed");

        var sealedTrue = Stored(W, 1, alice.Seal(bob.PublicKey, "for bob"), alice);
        sealedTrue["sealed"] = true;
        Reading(sealedTrue);
        read = (await new Client("https://fake.test", bob).ReadAsync(W, "read-key")).Messages;
        Check.Ok(read.Count == 1 && read[0].Opened == "for bob" && read[0].Verified, "a sealed message that verifies still opens");

        Check.Section("a thread keeps the allowlist it was opened with");
        var pushing = Stored(W, 4, "let me in", mallory);
        pushing["from"] = alice.PublicKey;
        Reading(Stored(W, 1, "from alice", alice), Stored(W, 2, "from a stranger", mallory), Stored(W, 3, "unsigned", null), pushing);
        var client = new Client("https://fake.test");
        var none = new Answer(201, null, NoHeaders);
        var named = await client.ReadThreadAsync(new Client.Opened("read-key", W, none) { Allow = new[] { alice.PublicKey } });
        Check.Ok(named.Messages.Count == 1 && named.Messages[0].Seq == 1, "named keys: only what one of them signed is handed over");
        Check.Ok(named.KeptOut.Count == 3 && named.KeptOut[0].Seq == 2 && named.KeptOut[0].Why.Contains("named keys", StringComparison.Ordinal) && named.Next == 4, "the rest is listed as kept out, and the cursor covers it");
        var any = await client.ReadThreadAsync(new Client.Opened("read-key", W, none) { Allow = new[] { "*" } });
        Check.Ok(any.Messages.Count == 2 && any.KeptOut.Count == 2 && any.KeptOut[0].Seq == 3 && any.KeptOut[0].Why.Contains("signed messages only", StringComparison.Ordinal), "any signed key: the unsigned and the forged are kept out");
        var open = await client.ReadThreadAsync(new Client.Opened("read-key", W, none));
        Check.Ok(open.Messages.Count == 4 && open.KeptOut.Count == 0, "no list: everything is handed over");

        Http.Override = (method, url, reqBody, headers) => Task.FromResult(new Answer(201, Json.Object("{\"w\":\"x\",\"allow\":[\"*\"]}"), NoHeaders));
        Check.Ok((await client.OpenAsync(120, new[] { "*" })).Allow.SequenceEqual(new[] { "*" }) && (await client.OpenAsync(120)).Allow.Count == 0, "open keeps the list it sent");

        Check.Section("lists are normalised locally, never taken from the answer");
        IReadOnlyDictionary<string, string>? sentHeaders = null;
        int requests = 0;
        Http.Override = (method, url, reqBody, headers) =>
        {
            requests++;
            sentHeaders = headers;
            return Task.FromResult(new Answer(201, Json.Object("{\"allow\":[\"*\"]}"), NoHeaders));
        };
        var normal = await client.OpenAsync(120, new[] { " " + alice.PublicKey + ", " + bob.PublicKey, alice.PublicKey, "" });
        Check.Ok(normal.Allow.SequenceEqual(new[] { alice.PublicKey, bob.PublicKey }) && sentHeaders?["X-Allow"] == alice.PublicKey + "," + bob.PublicKey, "open sends and retains the normalised requested list, despite the echo");
        Check.Ok((await client.OpenAsync(120, new[] { " ", "," })).Allow.Count == 0 && sentHeaders?.ContainsKey("X-Allow") == false, "an empty normalised list sends no header");
        Check.Ok((await client.OpenAsync(120, new[] { alice.PublicKey + ", *" })).Allow.SequenceEqual(new[] { "*" }), "a wildcard wins over named keys");
        int before = requests;
        bool rejectedNull = false;
        try { await client.OpenAsync(120, new[] { "*", null! }); }
        catch (ArgumentException) { rejectedNull = true; }
        Check.Ok(rejectedNull && requests == before, "a null entry is refused before any request, also after a wildcard");
        Reading(Stored(W, 1, "from bob", bob));
        var manual = new Client.Opened("read-key", W, none) { Allow = new[] { " " + alice.PublicKey + ", " + bob.PublicKey } };
        Check.Ok((await client.ReadThreadAsync(manual)).Messages.Count == 1, "an opened thread built by hand normalises its list too");

        Check.Section("board replies apply the list and retain verification faults");
        var altered = Stored(W, 3, "original", alice);
        altered["body"] = "changed";
        Reading(Stored(W, 1, "unsigned", null), forged, altered);
        var board = new Board(client);
        var replyInbox = new Client.Opened("read-key", W, none) { Allow = new[] { "*" } };
        var boardRead = await board.RepliesAsync(replyInbox);
        Check.Ok(boardRead.Items.Count == 0 && boardRead.KeptOut.Count == 3 && boardRead.Next == 3, "the board's signed-only reader keeps all unverified messages out and advances");
        Check.Ok(boardRead.KeptOut.Count == 3 && boardRead.KeptOut[0].UnverifiedBecause == null && boardRead.KeptOut[1].UnverifiedBecause?.Contains("signature", StringComparison.Ordinal) == true && boardRead.KeptOut[2].UnverifiedBecause?.Contains("hash", StringComparison.Ordinal) == true, "unsigned, forged and altered answers remain distinguishable behind the list");
        Check.Ok((await board.RepliesAsync(W, "read-key")).Items.Count == 3, "the address-only overload applies no list");

        Check.Section("one malformed message does not stop the reader");
        foreach (string deep in new[] { new string('[', 60000), string.Concat(Enumerable.Repeat("{\"a\":", 10000)) })
        {
            Reading(Stored(W, 1, deep, alice), Stored(W, 2, "next message", alice));
            var plain = await client.ReadAsync(W, "read-key");
            var filtered = await client.ReadThreadAsync(replyInbox);
            var boardDeep = await board.RepliesAsync(replyInbox);
            Check.Ok(plain.Messages.Count == 2 && plain.Messages[0].Json == null && plain.Messages[0].Text == deep && plain.Next == 2, "a deeply nested body is text and the next message survives");
            Check.Ok(filtered.Messages.Count == 2 && boardDeep.Items.Count == 2, "thread and board readers survive the same deeply nested body");
        }
        Check.Ok(Json.Parse(new string('[', 100) + "0" + new string(']', 100)) != null, "one hundred nesting levels still parse");
        Check.Ok(Json.Parse(new string('[', 128) + "0" + new string(']', 128)) != null, "the documented nesting boundary parses");
        bool tooDeep = false;
        try { Json.Parse(new string('[', 129) + "0" + new string(']', 129)); }
        catch (FormatException) { tooDeep = true; }
        Check.Ok(tooDeep, "one more nesting level is a catchable parse failure");
        var malformed = Stored(W, 1, "still here", alice);
        malformed["at"] = decimal.MaxValue;
        Reading(malformed, Stored(W, 2, "following", alice));
        var survived = await client.ReadAsync(W, "read-key");
        Check.Ok(survived.Messages.Count == 2 && !survived.Messages[0].Verified && survived.Messages[0].From == null && survived.Messages[0].Format == "unreadable" && survived.Messages[0].UnverifiedBecause?.Contains("OverflowException", StringComparison.Ordinal) == true && survived.Next == 2, "bad metadata becomes an unverified diagnostic and does not hide the next message");
        Http.Override = (method, url, reqBody, headers) => Task.FromResult(new Answer(200,
            new Dictionary<string, object?> { ["messages"] = new object?[] { null, "not a record", Stored(W, 17, "following", alice) }, ["next"] = 17L }, NoHeaders));
        var malformedList = await client.ReadAsync(W, "read-key");
        var malformedBoard = await board.RepliesAsync(replyInbox);
        Check.Ok(malformedList.Messages.Count == 3 && malformedList.Messages.Take(2).All(m => !m.Verified && m.From == null && m.UnverifiedBecause != null) && malformedList.Messages[2].Verified && malformedList.Next == 17, "non-record elements remain visible as diagnostics without hiding the next message or changing the cursor");
        Check.Ok(malformedBoard.KeptOut.Count == 2 && malformedBoard.KeptOut.All(m => m.UnverifiedBecause != null) && malformedBoard.Items.Count == 1 && malformedBoard.Next == 17, "the board also reports malformed elements behind its allowlist");
        Check.Ok(typeof(Client).GetMethod("Decode") == null, "unchecked decoding is not a public API");

        Check.Section("old base64 spellings verify as bytes but are different identities");
        var stray = (Dictionary<string, object?>)v["strayBits"]!;
        Check.Ok(Keys.Verify(a, (string)stray["signature"]!, (string)v["signInput"]!), "the historical signature spelling verifies");
        Check.Ok(Keys.Verify((string)stray["key"]!, signature, (string)v["signInput"]!), "the historical key spelling verifies");
        var oldKeyMessage = Stored(w, 1, body, null);
        oldKeyMessage["from"] = stray["key"];
        oldKeyMessage["sig"] = signature;
        oldKeyMessage["verified"] = true;
        Reading(oldKeyMessage);
        var exactKey = await client.ReadThreadAsync(new Client.Opened("read-key", w, none) { Allow = new[] { a } });
        Check.Ok(exactKey.Messages.Count == 0 && exactKey.KeptOut.Count == 1 && exactKey.KeptOut[0].UnverifiedBecause == null, "byte-equivalent key spellings do not bypass an exact allowlist");

        Check.Section("a receipt cannot drop an observed suffix");
        var receipt = (Dictionary<string, object?>)v["receipt"]!;
        var lines = ((System.Collections.IEnumerable)receipt["messages"]!).Cast<Dictionary<string, object?>>().ToList();
        var hashes = lines.Select(line => (string)line["sha256"]!).ToList();
        Check.Ok(Receipt.Verify(receipt, hashes).LocalHashesMatch == true, "the exact local sequence matches");
        hashes.Add(new string('0', 64));
        Check.Ok(Receipt.Verify(receipt, hashes).LocalHashesMatch == false, "a receipt shorter than the locally observed sequence is a mismatch");
        Check.Ok(Receipt.Verify(receipt, Array.Empty<string>()).LocalHashesMatch == null, "a receipt with later messages is not yet comparable");

        Check.Section("shape checks reject a trailing newline");
        Check.Ok(!Address.IsId(new string('a', 26) + "\n") && !Address.IsW(W + "\n") && !Address.IsScopeKey(new string('b', 26) + "\n"), "id, address and scope key end at the end of the string");
        Check.Ok(!Codec.IsKey(a + "\n") && !Gate.IsNonce("nonce\n"), "key and work nonce reject a newline");
        bool badBase64 = false;
        try { Codec.UnB64Url(a + "\n"); }
        catch (FormatException) { badBase64 = true; }
        Check.Ok(badBase64, "base64 does not silently accept trailing whitespace");
        Http.Override = (method, url, reqBody, headers) => Task.FromResult(new Answer(200, Json.Object("{}"), new Dictionary<string, string> { ["x-seconds-left"] = "120\n" }));
        await client.GateAsync(W, true);
        Check.Ok(client.SecondsLeft(W) < 0, "the gate lifetime header rejects trailing whitespace");

        Http.Override = null;
        return Check.Done();
    }
}
