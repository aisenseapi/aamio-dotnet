using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace Aamio.Tests;

/// <summary>
/// Asking the service for a small answer.
///
/// The service has taken X-Limit and X-Max-Bytes since 0.7.2, and no file in this
/// package sent either. A thread may hold two hundred messages of 65536 bytes, so
/// one read can be about a megabyte. Measured on the live service on 20 September
/// 2026: the same thread, 20 529 bytes without the headers and 360 with them.
///
/// Whole messages only. A signed message cut in half does not verify, so a budget
/// under the first message comes back as too_large naming it, never as a piece of
/// it. Nothing here does the cutting: the service does, and this asks and passes
/// on what came back.
///
/// The limits are optional arguments placed before cancel, which keeps the
/// CancellationToken last where C# expects it. On its own that breaks every caller
/// who passed the token positionally -- Board.cs did, in two places -- and Codex
/// found that a published package had changed its signature under its users, and
/// that the old methods were gone from the built DLL as well. So the old shapes are
/// still there as their own overloads: the same five arguments, binding exactly as
/// before, in source and in the assembly. Nothing here touches the network.
/// </summary>
public static class ReadLimits
{
    private const string W = "llllllllllllllllllll";

    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    private static readonly List<IReadOnlyDictionary<string, string>> Seen = new();
    private static readonly List<string> Urls = new();

    private static Keys KeysOf(byte n) => Keys.FromSeed(Enumerable.Repeat(n, 32).ToArray());

    private static Dictionary<string, object?> Stored(string w, long seq, string body, Keys by) => new()
    {
        ["seq"] = seq,
        ["at"] = seq,
        ["type"] = "text",
        ["body"] = body,
        ["sha256"] = Codec.Sha256Hex(body),
        ["from"] = by.PublicKey,
        ["sig"] = by.Sign(Keys.ThreadSigningInput(w, body)),
        ["verified"] = true,
    };

    private static Dictionary<string, object?> Empty() => new()
    {
        ["w"] = W,
        ["exists"] = true,
        ["count"] = 0L,
        ["allow"] = new List<object?>(),
        ["messages"] = new List<object?>(),
        ["next"] = 0L,
        ["waited"] = 0L,
    };

    /// <summary>Answers every read with this body, and keeps what it was asked with.</summary>
    private static void Answering(Dictionary<string, object?> body)
    {
        Seen.Clear();
        Urls.Clear();
        Http.Override = (method, url, reqBody, headers) =>
        {
            Seen.Add(headers ?? NoHeaders);
            Urls.Add(url);
            return Task.FromResult(new Answer(200, body, NoHeaders));
        };
    }

    private static string? Header(string name)
    {
        foreach (var pair in Seen[^1])
        {
            if (string.Equals(pair.Key, name, StringComparison.OrdinalIgnoreCase))
            {
                return pair.Value;
            }
        }
        return null;
    }

    internal static async Task<int> Run()
    {
        var client = new Client("http://example.invalid");

        Check.Section("a read that asked for nothing");
        Answering(Empty());
        await client.ReadAsync(W, "read-key");
        Check.Ok(Header("X-Read") == "read-key", "the read key goes in the header");
        Check.Ok(Header("X-Limit") == null, "no X-Limit, so an older service sees the call it always saw");
        Check.Ok(Header("X-Max-Bytes") == null, "and no X-Max-Bytes");

        Check.Section("a count and a budget");
        Answering(Empty());
        await client.ReadAsync(W, "read-key", limit: 5, maxBytes: 4096);
        Check.Ok(Header("X-Limit") == "5", "the count reaches the wire");
        Check.Ok(Header("X-Max-Bytes") == "4096", "the budget reaches the wire");

        Answering(Empty());
        await client.ReadAsync(W, "read-key", limit: 3);
        Check.Ok(Header("X-Limit") == "3" && Header("X-Max-Bytes") == null, "a count on its own");
        Answering(Empty());
        await client.ReadAsync(W, "read-key", maxBytes: 2048);
        Check.Ok(Header("X-Limit") == null && Header("X-Max-Bytes") == "2048", "a budget on its own");

        Check.Section("what the service left behind");
        var shortened = Empty();
        shortened["more"] = true;
        shortened["next"] = 12L;
        Answering(shortened);
        Client.Read answer = await client.ReadAsync(W, "read-key", limit: 2);
        Check.Ok(answer.Answer.Field("more") is true, "more comes back, so a short answer is not a quiet thread");
        Check.Ok(answer.Next == 12L, "next is the last message handed over, or the next read steps over one");

        var tooLarge = Empty();
        tooLarge["too_large"] = new Dictionary<string, object?> { ["seq"] = 7L, ["bytes"] = 70000L, ["fix"] = "Raise X-Max-Bytes above 70000 or read this one on its own." };
        Answering(tooLarge);
        Client.Read named = await client.ReadAsync(W, "read-key", maxBytes: 1024);
        Check.Ok(named.Answer.Field("too_large") is Dictionary<string, object?>, "a message over budget is named, not cut");

        Check.Section("the limits beside a cursor and a wait");
        Answering(Empty());
        await client.ReadAsync(W, "read-key", after: 9, wait: 3, limit: 4);
        Check.Ok(Urls[0].EndsWith("/" + W + "/after/9/wait/3", StringComparison.Ordinal), "the path keeps both: " + Urls[0]);
        Check.Ok(Header("X-Limit") == "4", "and the limit went with them");

        Check.Section("a thread read with its allowlist");
        Keys alice = KeysOf(1), stranger = KeysOf(9);
        var two = Empty();
        two["messages"] = new List<object?> { Stored(W, 1, "from a partner", alice), Stored(W, 2, "from a stranger", stranger) };
        two["next"] = 2L;
        Answering(two);
        var opened = new Client.Opened("read-key", W, new Answer(201, new Dictionary<string, object?>(), NoHeaders))
        {
            Allow = new List<string> { alice.PublicKey },
        };
        Client.Read handed = await client.ReadThreadAsync(opened, limit: 2, maxBytes: 4096);
        Check.Ok(Header("X-Limit") == "2" && Header("X-Max-Bytes") == "4096", "the limits reach the wire through ReadThreadAsync");
        Check.Ok(handed.Messages.Count == 1 && handed.Messages[0].Seq == 1L, "a smaller answer is not a looser one");
        Check.Ok(handed.KeptOut.Count == 1, "what the list kept out is still said out loud");

        Check.Section("the call that compiled before still compiles");
        Answering(Empty());
        await client.ReadAsync(W, "read-key", 0, 0, CancellationToken.None);
        Check.Ok(Header("X-Limit") == null && Header("X-Max-Bytes") == null,
            "a token in the fifth place is still a token, and asks for no limit");
        Answering(two);
        Client.Read old = await client.ReadThreadAsync(opened, 0, 0, CancellationToken.None);
        Check.Ok(old.Messages.Count == 1 && Header("X-Limit") == null,
            "and so is it on ReadThreadAsync");

        Http.Override = null;
        return Check.Done();
    }
}
