using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading.Tasks;

namespace Aamio.Tests;

/// <summary>
/// One thread end to end against a running aamio, then a gate with work, a
/// gate that asks for more than fits, presence, and the board's read side.
/// Nothing secret is left behind: every thread is closed and would expire in
/// two minutes anyway. The board is only read. AAMIO_HOST overrides
/// https://aamio.at.
/// </summary>
internal static class Live
{
    internal static async Task<int> Run()
    {
        string? host = Environment.GetEnvironmentVariable("AAMIO_HOST");
        Keys me = Keys.Generate();
        Keys partner = Keys.Generate();
        var client = new Client(host, me);
        var other = new Client(host, partner);

        Check.Section("a thread, start to finish");
        var thread = await client.OpenAsync(120, new[] { me.PublicKey, partner.PublicKey });
        Check.Ok(thread.Status == 201, "open: " + thread.Answer);
        var sent = await client.SendAsync(thread.W, "hello from .NET");
        Check.Ok(sent.Status == 201 && sent.Answer.Field("verified") is true, "signed text write: " + sent.Answer);
        var sealedSend = await other.SendAsync(thread.W, Codec.Utf8("{\"tender\":\"ARC-4471\"}"), Client.SendOptions.SealedTo(me.PublicKey));
        Check.Ok(sealedSend.Status == 201 && sealedSend.Answer.Field("sealed") is true && sealedSend.Answer.Field("verified") is true, "sealed write: " + sealedSend.Answer);
        var refused = await new Client(host, Keys.Generate()).SendAsync(thread.W, "x");
        Check.Ok(refused.Status == 403 && refused.Answer.Field("fix") != null, "a key outside the allowlist is refused with a fix: " + refused.Answer);
        var read = await client.ReadAsync(thread.W, thread.Id);
        Check.Ok(read.Answer.Status == 200 && read.Messages.Count == 2 && read.Next == 2, "read: " + read.Answer.Status + ", " + read.Messages.Count + " messages");
        if (read.Messages.Count == 2)
        {
            var firstMessage = read.Messages[0];
            var second = read.Messages[1];
            Check.Ok(firstMessage.Format == "text" && firstMessage.Body == "hello from .NET" && firstMessage.Verified, "the text message, verified");
            Check.Ok(second.Format == "sealed" && second.Json != null && (string?)second.Json.GetValueOrDefault("tender") == "ARC-4471" && partner.PublicKey == second.From, "the sealed message opens");
        }
        long started = Stopwatch.GetTimestamp();
        var nothing = await client.ReadAsync(thread.W, thread.Id, 2, 3);
        double waited = Stopwatch.GetElapsedTime(started).TotalMilliseconds;
        Check.Ok(nothing.Answer.Status == 200 && nothing.Messages.Count == 0 && waited >= 2500, "a long poll on nothing waits: " + (long)waited + " ms");
        var receipt = await client.ReceiptAsync(thread.W, thread.Id);
        Check.Ok(receipt.Answer.Status == 200 && receipt.Check != null && receipt.Check.RootAddsUp && receipt.Check.CommitmentMatches && receipt.Receipt?.GetValueOrDefault("count") is long count && count == 2, "receipt: root adds up, commitment matches, two messages");
        Check.Ok((await client.CloseAsync(thread.W, thread.Id)).Status == 200, "close");

        Check.Section("gate");
        var gated = await client.OpenAsync(120, new[] { "*" }, new { advise = new { pow = new { bits = 8 } } });
        Check.Ok(gated.Status == 201, "an inbox opens with a gate given as an anonymous object: " + gated.Answer.Status);
        var gate = await client.GateAsync(gated.W, true);
        Check.Ok(gate != null && Gate.Hash(gate) == Gate.Hash(Gate.Parse("{\"advise\":{\"pow\":{\"bits\":8,\"covers\":1}}}")), "the gate reads back, canonical: " + (gate == null ? "null" : Json.Write(gate)));
        Check.Ok(client.SecondsLeft(gated.W) is > 100 and <= 120, "and it says how long the inbox still takes writes: " + (long)client.SecondsLeft(gated.W) + " s");
        var worked = await client.SendAsync(gated.W, "with work");
        Check.Ok(worked.Status == 201 && worked.Work != null && worked.Answer.Field("met") is IDictionary met && met["pow"] is long pow && pow == 8, "the advised work is done and met: " + worked.Answer);
        var required = await client.OpenAsync(120, new[] { "*" }, new { require = new { pow = new { bits = 10 } } });
        var req = await client.SendAsync(required.W, "required");
        Check.Ok(req.Status == 201, "required work is done before the first attempt: " + req.Answer.Status);
        var tooMuch = await client.OpenAsync(60, new[] { "*" }, new { require = new { pow = new { bits = 32 } } });
        long before = Stopwatch.GetTimestamp();
        var notStarted = await client.SendAsync(tooMuch.W, "no");
        Check.Ok(tooMuch.Status == 201 && notStarted.Stopped && notStarted.Answer.Error.Contains("not started") && Stopwatch.GetElapsedTime(before).TotalSeconds < 10, "32 bits with a minute left is refused before any work, by the time the service gave: " + notStarted.Answer.Error);
        await client.CloseAsync(gated.W, gated.Id);
        await client.CloseAsync(required.W, required.Id);
        await client.CloseAsync(tooMuch.W, tooMuch.Id);

        Check.Section("presence");
        var inbox = await client.OpenAsync(120);
        Check.Ok((await client.PresencePublishAsync(inbox.W, new[] { "dotnet.test" }, 30)).Status == 200, "publish");
        Check.Ok((await client.PresenceGetAsync(me.PublicKey)).Status == 200, "get");
        var lookup = await client.PresenceLookupAsync(new[] { me.HashPrefix });
        Check.Ok(lookup.Status == 200 && lookup.Field("count") is long found && found == 1, "lookup by hash prefix: " + lookup);
        Check.Ok((await client.PresenceDeleteAsync()).Status == 200, "delete");
        await client.CloseAsync(inbox.W, inbox.Id);

        Check.Section("the board, read side");
        var board = new Board(client);
        int advised = await board.AdvisedBitsAsync();
        Check.Ok(advised > 0, "the descriptor says what work it advises: " + advised);
        var listing = await board.FindAsync();
        Check.Ok(listing.Answer.Status == 200, "find: " + listing.Answer.Status + ", " + listing.Posts.Count + " posts");
        Check.Ok((await board.TagsAsync()).Status == 200, "tags");
        var reply = await board.ReplyInboxAsync(120);
        Check.Ok(reply.Status == 201, "a reply inbox opens with X-Allow: *");
        await client.CloseAsync(reply.W, reply.Id);

        return Check.Done();
    }
}
