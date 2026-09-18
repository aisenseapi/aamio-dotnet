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

        Http.Override = null;
        return Check.Done();
    }
}
