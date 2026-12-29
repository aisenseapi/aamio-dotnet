using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace Aamio;

/// <summary>
/// One aamio host, optionally with keys. Every call returns what the service
/// answered with the status beside it; every refusal carries error and fix.
/// Status 0 means no answer at all: the message may have landed, so it is
/// unknown, never refused. A send the gate stopped before anything left is
/// Stopped, with the reason, and status 0 too.
/// </summary>
public sealed class Client
{
    public const int DefaultTtl = 600;
    public const int MaxBody = 65536;

    private static readonly Regex Digits = new("^[0-9]+\\z", RegexOptions.CultureInvariant);
    private static readonly Regex InstanceName = new("^[a-z2-7]{16}\\z", RegexOptions.CultureInvariant);
    private const string StoppedFix = "Open an address whose conditions this client can meet, or update the client.";

    private readonly ConcurrentDictionary<string, Dictionary<string, object?>?> _gates = new();
    /// <summary>X-Seconds-Left per address, and the Stopwatch timestamp it was read at.</summary>
    private readonly ConcurrentDictionary<string, (double Seconds, long Stamp)> _gateLeft = new();
    /// <summary>X-Instance per address: which thread the gate kept for it is the gate of.</summary>
    private readonly ConcurrentDictionary<string, string> _gateOf = new();
    private readonly int _timeout;

    public Client(string? host = null, Keys? keys = null, int timeoutSeconds = 40)
    {
        Host = (string.IsNullOrEmpty(host) ? Hosts.DefaultHost : host).TrimEnd('/');
        Keys = keys;
        _timeout = timeoutSeconds;
    }

    public string Host { get; }

    public Keys? Keys { get; }

    /// <summary>One HTTP request to this host's URL space, or anywhere: what Http.CallAsync does.</summary>
    public Task<Answer> CallAsync(string method, string url, byte[]? body = null, IReadOnlyDictionary<string, string>? headers = null, CancellationToken cancel = default) =>
        Http.CallAsync(method, url, body, headers, _timeout, cancel);

    // ------------------------------------------------------------- threads --

    /// <summary>
    /// An opened thread: keep Id, share W. Allow is the allowlist it was opened
    /// with, kept here because the service holds it in memory only: see
    /// ReadThreadAsync. It is empty for a thread opened without one.
    /// </summary>
    public sealed record Opened(string Id, string W, Answer Answer)
    {
        private readonly IReadOnlyList<string> _allow = Array.Empty<string>();

        public int Status => Answer.Status;

        public IReadOnlyList<string> Allow { get => _allow; init => _allow = NormalizeAllow(value); }
    }

    private static IReadOnlyList<string> NormalizeAllow(IEnumerable<string>? allow)
    {
        var result = new List<string>();
        foreach (string entry in allow ?? Array.Empty<string>())
        {
            if (entry == null)
            {
                throw new ArgumentException("an allowlist entry cannot be null", nameof(allow));
            }
            foreach (string part in entry.Split(','))
            {
                string key = part.Trim();
                if (key.Length > 0 && !result.Contains(key))
                {
                    result.Add(key);
                }
            }
        }
        return result.Contains("*") ? Array.AsReadOnly(new[] { "*" }) : result.AsReadOnly();
    }

    /// <summary>
    /// Opens a thread with a lifetime, 30 to 3600 seconds. allow lists signer
    /// keys, or ["*"] for any key as long as the message is signed; gate sets
    /// conditions, or null, as a dictionary or any object with those properties.
    /// </summary>
    public async Task<Opened> OpenAsync(int ttl, IEnumerable<string>? allow = null, object? gate = null, CancellationToken cancel = default)
    {
        string id = Address.NewId();
        string w = Address.W(id);
        var headers = new Dictionary<string, string>
        {
            ["X-Read"] = id,
            ["X-TTL"] = ttl.ToString(CultureInfo.InvariantCulture),
            ["Content-Type"] = "application/json",
        };
        IReadOnlyList<string> list = NormalizeAllow(allow);
        if (list.Count > 0)
        {
            headers["X-Allow"] = string.Join(",", list);
        }
        byte[]? body = gate == null ? null : Codec.Utf8(Json.Write(new Dictionary<string, object?> { ["gate"] = gate }));
        Answer answer = await CallAsync("PUT", Host + "/" + w, body, headers, cancel).ConfigureAwait(false);
        return new Opened(id, w, answer) { Allow = list };
    }

    /// <summary>The conditions an inbox was opened with, read once per address unless fresh: an empty dictionary for none, null when the thread is gone.</summary>
    public async Task<Dictionary<string, object?>?> GateAsync(string w, bool fresh = false, CancellationToken cancel = default)
    {
        if (!fresh && _gates.TryGetValue(w, out var kept))
        {
            return kept;
        }
        Answer a = await CallAsync("GET", Host + "/" + w + "/gate", null, null, cancel).ConfigureAwait(false);
        Dictionary<string, object?>? gate = null;
        _gateOf.TryRemove(w, out _);
        if (a.Status == 200)
        {
            gate = a.Map ?? new Dictionary<string, object?>();
            // The time left rides in a header, since the body is the exact bytes
            // the gate hash is taken over.
            if (a.Headers.TryGetValue("x-seconds-left", out string? left) && Digits.IsMatch(left))
            {
                _gateLeft[w] = (double.Parse(left, CultureInfo.InvariantCulture), Stopwatch.GetTimestamp());
            }
            if (a.Headers.TryGetValue("x-instance", out string? instance) && InstanceName.IsMatch(instance.Trim()))
            {
                _gateOf[w] = instance.Trim();
            }
        }
        _gates[w] = gate;
        return gate;
    }

    /// <summary>Drops the gate kept for w and what it said: they belong to an inbox that may not be there now.</summary>
    public void ForgetGate(string w)
    {
        _gates.TryRemove(w, out _);
        _gateLeft.TryRemove(w, out _);
        _gateOf.TryRemove(w, out _);
    }

    /// <summary>
    /// The plan for w's gate, read again once before a no that rests on a gate
    /// read earlier. A gate never changes while its thread lives, which is why
    /// it is kept, but an address can have more than one life, and a new inbox
    /// at the same address must not be refused on the old one's terms without
    /// the service being asked.
    /// </summary>
    public async Task<GatePlan> PlanToAsync(string w, CancellationToken cancel = default)
    {
        bool cached = _gates.ContainsKey(w);
        GatePlan plan = Gate.Plan(await GateAsync(w, false, cancel).ConfigureAwait(false), SecondsLeft(w));
        if (plan.Stop != null && cached)
        {
            ForgetGate(w);
            plan = Gate.Plan(await GateAsync(w, false, cancel).ConfigureAwait(false), SecondsLeft(w));
        }
        return plan;
    }

    /// <summary>How long w still takes writes, counted down from what its gate said; -1 when it did not say.</summary>
    public double SecondsLeft(string w)
    {
        if (!_gateLeft.TryGetValue(w, out var said))
        {
            return -1;
        }
        return Math.Max(0, said.Seconds - Stopwatch.GetElapsedTime(said.Stamp).TotalSeconds);
    }

    /// <summary>
    /// Which thread the gate read for w is the gate of, null when no gate was
    /// read or it did not name one. As Expect it makes a message one for that
    /// very thread: it is stored there or nowhere, also when its owner has
    /// closed it and opened another at the same address since.
    /// </summary>
    public string? Instance(string w) => _gateOf.TryGetValue(w, out string? name) ? name : null;

    /// <summary>How a write is shaped: unsigned, sealed to a key, or marked as JSON.</summary>
    public sealed record SendOptions(bool Unsigned = false, string? SealTo = null, bool IsJson = false)
    {
        public static SendOptions Text { get; } = new();

        public static SendOptions JsonBody { get; } = new(IsJson: true);

        public static SendOptions SealedTo(string key) => new(SealTo: key, IsJson: true);

        /// <summary>
        /// What has to be at the address for the message to be stored, judged
        /// by the service where it stores it. "open" is an inbox its owner has
        /// opened or read, and that is still open. An instance, as Instance or
        /// the answer to OpenAsync gives it, is that very thread. When it is
        /// not there, nothing is stored and the status is 412. Left out, a
        /// message to an address where nothing is opens a new thread there. A
        /// service that does not declare write-expect passes over it.
        /// </summary>
        public string? Expect { get; init; }

        /// <summary>The same options, but the write goes without X-Key and X-Sig.</summary>
        public SendOptions WithoutSignature() => this with { Unsigned = true };
    }

    /// <summary>The outcome of a write: the answer, the exact bytes sent, the nonce when work was done, notes, and Stopped when the gate stopped it before anything was sent.</summary>
    public sealed record Sent(Answer Answer, byte[]? Bytes, string? Work, IReadOnlyList<string> Notes, bool Stopped)
    {
        public int Status => Answer.Status;
    }

    /// <summary>Writes text, signed when this client has keys.</summary>
    public Task<Sent> SendAsync(string w, string text, CancellationToken cancel = default) =>
        SendAsync(w, Codec.Utf8(text), SendOptions.Text, cancel);

    /// <summary>Writes JSON, from a dictionary or any object, signed when this client has keys.</summary>
    public Task<Sent> SendAsync(string w, object json, CancellationToken cancel = default) =>
        SendAsync(w, Codec.Utf8(Json.Write(json)), SendOptions.JsonBody, cancel);

    /// <summary>
    /// Writes bytes to an address. Reads the gate once, does the work it asks
    /// for within the ceilings and the time the inbox has left, answers a 428
    /// once, and stops with a reason rather than send what the gate would
    /// refuse.
    /// </summary>
    public async Task<Sent> SendAsync(string w, byte[] body, SendOptions? options = null, CancellationToken cancel = default)
    {
        if (!Address.IsW(w))
        {
            throw new ArgumentException("not a write address");
        }
        SendOptions o = options ?? SendOptions.Text;
        byte[] bytes = body;
        string contentType = o.IsJson ? "application/json" : "text/plain; charset=utf-8";
        if (o.SealTo != null)
        {
            if (Keys == null)
            {
                throw new InvalidOperationException("sealing needs keys");
            }
            bytes = Codec.Utf8(Keys.Seal(o.SealTo, body));
            contentType = "application/json";
        }
        if (bytes.Length > MaxBody)
        {
            throw new ArgumentException("a message is at most 65536 bytes; send a URL and a hash instead");
        }
        Keys? signer = o.Unsigned ? null : Keys;
        string key = signer?.PublicKey ?? "";
        GatePlan plan = await PlanToAsync(w, cancel).ConfigureAwait(false);
        var notes = new List<string>(plan.Notes);
        if (plan.Stop != null)
        {
            return Stopped(plan.Stop, StoppedFix, notes);
        }

        async Task<(Answer? Answer, string? Work)> Attempt(int bits)
        {
            var headers = new Dictionary<string, string> { ["Content-Type"] = contentType };
            if (signer != null)
            {
                headers["X-Key"] = key;
                headers["X-Sig"] = signer.Sign(Keys.ThreadSigningInput(w, bytes));
            }
            if (o.Expect != null)
            {
                headers["X-Expect"] = o.Expect;
            }
            string? work = null;
            if (bits > 0)
            {
                // The work stops when the inbox would close, less a few seconds
                // for the post itself: past that a nonce buys nothing but a 410.
                double left = SecondsLeft(w);
                DateTimeOffset? deadline = left < 0 ? null : DateTimeOffset.UtcNow.AddSeconds(Math.Max(0, left - 5));
                work = await Task.Run(() => Gate.SolveUntil(w, key, bytes, bits, deadline), cancel).ConfigureAwait(false);
                if (work == null)
                {
                    return (null, null);
                }
                headers["X-Work"] = work;
            }
            return (await CallAsync("POST", Host + "/" + w, bytes, headers, cancel).ConfigureAwait(false), work);
        }

        Sent RanOut(int bits) => Stopped(
            "the proof of work of " + bits + " bits was not done before the inbox stops taking writes, so the work was stopped and nothing was sent",
            "The estimate before it started said it would fit, and this time it took longer, which happens: the work is a lottery. Ask the owner for a longer inbox, or send from a machine with more compute.",
            notes);

        var done = await Attempt(plan.Bits).ConfigureAwait(false);
        if (done.Answer == null)
        {
            return RanOut(plan.Bits);
        }
        if (done.Answer.Status == 428 && done.Answer.Field("gate") is IDictionary again)
        {
            // The refusal carries the whole gate; meet it once, never more.
            var gate = new Dictionary<string, object?>();
            foreach (DictionaryEntry e in again)
            {
                gate[Convert.ToString(e.Key, CultureInfo.InvariantCulture) ?? ""] = e.Value;
            }
            _gates[w] = gate;
            if (AsDouble(done.Answer.Field("seconds_left")) is double secondsLeft)
            {
                _gateLeft[w] = (secondsLeft, Stopwatch.GetTimestamp());
            }
            GatePlan second = Gate.Plan(gate, SecondsLeft(w));
            if (second.Stop != null)
            {
                notes.AddRange(second.Notes);
                return Stopped(second.Stop, StoppedFix, notes);
            }
            if (second.Bits > 0)
            {
                done = await Attempt(second.Bits).ConfigureAwait(false);
                if (done.Answer == null)
                {
                    return RanOut(second.Bits);
                }
                notes.AddRange(second.Notes);
            }
        }
        // An inbox that is not there, or has expired, takes its gate with it:
        // the next send here reads the gate of whatever is there then.
        if (done.Answer.Status is 404 or 410 or 412)
        {
            ForgetGate(w);
        }
        return new Sent(done.Answer, bytes, done.Work, notes, false);
    }

    private static Sent Stopped(string error, string fix, List<string> notes)
    {
        var refusal = new Dictionary<string, object?> { ["error"] = error, ["fix"] = fix };
        return new Sent(new Answer(0, refusal, new Dictionary<string, string>()), null, null, notes, true);
    }

    /// <summary>
    /// One message as read, with Verified and From checked here and,
    /// when this client could open it, the plaintext. Format is text, sealed,
    /// sealed-unchecked, unreadable or sealed-to-someone-else; Json is the body
    /// (or the opened plaintext) as an object when it parses as one.
    /// </summary>
    public sealed record Message(long Seq, long At, string? From, bool Verified, bool Sealed, string Body, string? Opened, string Format, string? Error, Dictionary<string, object?>? Json)
    {
        /// <summary>The opened plaintext when sealed, else the body.</summary>
        public string Text => Opened ?? Body;

        /// <summary>
        /// Set by ReadAsync when something that should have held did not: the
        /// service called the message verified, or gave its hash, and it does
        /// not check out here. Verified is then false and From is null.
        /// </summary>
        public string? UnverifiedBecause { get; init; }
    }

    /// <summary>A message the thread's own allowlist kept out of what ReadThreadAsync handed over.</summary>
    public sealed record KeptOut(long Seq, string Why)
    {
        public string? UnverifiedBecause { get; init; }
    }

    /// <summary>What a read answered, decoded, and the cursor to keep. KeptOut is what ReadThreadAsync left out, and empty for a plain read.</summary>
    public sealed record Read(Answer Answer, IReadOnlyList<Message> Messages, long Next)
    {
        public IReadOnlyList<KeptOut> KeptOut { get; init; } = Array.Empty<KeptOut>();
    }

    /// <summary>What this client found when it checked a message: see CheckMessage.</summary>
    public sealed record Checked(bool Verified, string? WhyNot, string? Sha256);

    /// <summary>
    /// Checks one message as the service returned it: the body is hashed and
    /// compared with the sha256 beside it, and the signature verified over the
    /// address being read. verified in an answer is the service's word, and the
    /// trust model says an operator cannot forge a signature, which only holds
    /// for a reader that checks. WhyNot is null for a message that verified and
    /// for an ordinary unsigned one, and a sentence when something that should
    /// have held did not.
    /// </summary>
    public static Checked CheckMessage(string w, IDictionary raw)
    {
        if (raw["body"] is not string body)
        {
            return new Checked(false, "the message has no body to check", null);
        }
        string digest = Codec.Sha256Hex(body);
        if (raw["sha256"] as string != digest)
        {
            return new Checked(false, "the body does not hash to the sha256 the service gave with it, so these are not the bytes that were stored", digest);
        }
        string from = raw["from"] as string ?? "";
        string signature = raw["sig"] as string ?? "";
        bool claimed = raw["verified"] is true;
        if (from.Length == 0 || signature.Length == 0)
        {
            return new Checked(false, claimed ? "the service calls it verified and gave no key or signature to check" : null, digest);
        }
        if (Keys.Verify(from, signature, Keys.ThreadSigningInput(w, body)))
        {
            return new Checked(true, null, digest);
        }
        return new Checked(false, "the signature does not check out for this key, this address and these bytes" + (claimed ? ", though the service said it did" : ""), digest);
    }

    /// <summary>
    /// ReadAsync for a thread this client opened, with the allowlist it was
    /// opened with applied to what is read. The service enforces the list while
    /// it holds the thread, and it holds it in memory: a write to the address
    /// after its store was emptied opens a thread with no list. With named
    /// keys, only messages verified here from one of them are handed over; with
    /// "*", only messages verified here from any key. The rest is listed under
    /// KeptOut, never dropped in silence. The cursor covers both.
    /// </summary>
    /// <summary>
    /// ReadThreadAsync as it was before the limits, for the same reason.
    /// </summary>
    /// <param name="thread">The thread as it was opened, with the allowlist it carries.</param>
    /// <param name="after">The cursor: only messages after this sequence number.</param>
    /// <param name="wait">Seconds to hold the request open, 25 at most.</param>
    /// <param name="cancel">Cancels the request.</param>
    public Task<Read> ReadThreadAsync(Opened thread, long after, int wait, CancellationToken cancel) =>
        ReadThreadAsync(thread, after, wait, null, null, cancel);

    /// <param name="thread">The thread as it was opened, with the allowlist it carries.</param>
    /// <param name="after">The cursor: only messages after this sequence number.</param>
    /// <param name="wait">Seconds to hold the request open, 25 at most.</param>
    /// <param name="limit">As for ReadAsync. A smaller answer is not a looser one:
    /// the allowlist is checked here exactly as before, and what it keeps out is still
    /// listed rather than dropped in silence.</param>
    /// <param name="maxBytes">As for ReadAsync.</param>
    /// <param name="cancel">Cancels the request.</param>
    public async Task<Read> ReadThreadAsync(Opened thread, long after = 0, int wait = 0, int? limit = null, int? maxBytes = null, CancellationToken cancel = default)
    {
        Read read = await ReadAsync(thread.W, thread.Id, after, wait, limit, maxBytes, cancel).ConfigureAwait(false);
        if (thread.Allow.Count == 0)
        {
            return read;
        }
        bool anySigned = thread.Allow.Contains("*");
        var handed = new List<Message>();
        var kept = new List<KeptOut>();
        foreach (Message m in read.Messages)
        {
            if (m.Verified && m.From != null && (anySigned || thread.Allow.Contains(m.From)))
            {
                handed.Add(m);
                continue;
            }
            kept.Add(new KeptOut(m.Seq, anySigned
                ? "this thread was opened for signed messages only, and this one did not verify here"
                : "this thread was opened for named keys, and this one was not signed by one of them, as checked here") { UnverifiedBecause = m.UnverifiedBecause });
        }
        return new Read(read.Answer, handed, read.Next) { KeptOut = kept };
    }

    /// <summary>
    /// Reads with the read key from after, waiting up to wait seconds (25 at
    /// most). Next is the service's own cursor, lower than after when the
    /// service says the address holds a new thread: keep it as it comes.
    ///
    /// Every message is checked here before it is handed over: the body is
    /// hashed and compared with the sha256 beside it, and the signature is
    /// verified over this address. Verified and From on what comes back are
    /// this client's result, not the service's word, and a message the service
    /// called verified that does not check out says why in UnverifiedBecause.
    /// </summary>
    /// <summary>
    /// The read as it was before the limits: the token in the fifth place, and no
    /// limit asked for. Kept as its own overload because a published package does
    /// not get to change the shape of a method under whoever already called it.
    /// </summary>
    /// <param name="w">The write address of the thread to read.</param>
    /// <param name="id">The read key, which never leaves a header.</param>
    /// <param name="after">The cursor: only messages after this sequence number.</param>
    /// <param name="wait">Seconds to hold the request open, 25 at most.</param>
    /// <param name="cancel">Cancels the request.</param>
    public Task<Read> ReadAsync(string w, string id, long after, int wait, CancellationToken cancel) =>
        ReadAsync(w, id, after, wait, null, null, cancel);

    /// <param name="w">The write address of the thread to read.</param>
    /// <param name="id">The read key, which never leaves a header.</param>
    /// <param name="after">The cursor: only messages after this sequence number.</param>
    /// <param name="wait">Seconds to hold the request open, 25 at most.</param>
    /// <param name="limit">At most this many messages, or null to ask for no limit.</param>
    /// <param name="maxBytes">At most this many bytes of messages, or null to ask for no
    /// budget. Whole messages only: a signed message cut in half does not verify, so a
    /// budget under the first message comes back as too_large naming it. When something
    /// was left behind the answer carries more, and Next is the last message handed over,
    /// so passing it back as after skips nothing. A service that does not offer
    /// read-limits ignores both and answers as it always did.</param>
    /// <param name="cancel">Cancels the request.</param>
    public async Task<Read> ReadAsync(string w, string id, long after = 0, int wait = 0, int? limit = null, int? maxBytes = null, CancellationToken cancel = default)
    {
        string path = "/" + w;
        if (after > 0 || wait > 0)
        {
            path += "/after/" + after.ToString(CultureInfo.InvariantCulture);
        }
        if (wait > 0)
        {
            path += "/wait/" + Math.Min(wait, 25).ToString(CultureInfo.InvariantCulture);
        }
        var headers = new Dictionary<string, string> { ["X-Read"] = id };
        if (limit is int asked)
        {
            headers["X-Limit"] = asked.ToString(CultureInfo.InvariantCulture);
        }
        if (maxBytes is int budget)
        {
            headers["X-Max-Bytes"] = budget.ToString(CultureInfo.InvariantCulture);
        }
        Answer a = await Http.CallAsync("GET", Host + path, null, headers, _timeout + 25, cancel).ConfigureAwait(false);
        var messages = new List<Message>();
        // The cursor the caller already has, so a refusal or a dead connection
        // leaves it where it was. Zero sent the documented loop back to the
        // first message and delivered the whole thread a second time.
        long next = after;
        if (a.Status == 200 && a.Map != null)
        {
            if (AsLong(a.Field("next")) is long n)
            {
                next = n;
            }
            if (a.Field("messages") is IList list)
            {
                foreach (object? item in list)
                {
                    // A malformed element still deserves a diagnostic; the
                    // service cursor may already have advanced past it.
                    messages.Add(DecodeAt(w, item as IDictionary ?? new Dictionary<string, object?>()));
                }
            }
        }
        return new Read(a, messages, next);
    }

    /// <summary>
    /// Decode for a message read at w: the hash and the signature are checked
    /// first, and everything Decode does goes by that result. A message that
    /// does not verify here has no From, so a sealed body under a forged sender
    /// is not opened against the key it claimed.
    /// </summary>
    public Message DecodeAt(string w, IDictionary raw)
    {
        try
        {
            return CheckedDecode(w, raw);
        }
        catch (Exception error)
        {
            string why = "the message could not be checked here: " + error.GetType().Name;
            // Invalid metadata must not make the diagnostic throw too.
            long seq = raw["seq"] is long s ? s : raw["seq"] is int n ? n : 0;
            long at = raw["at"] is long t ? t : raw["at"] is int a ? a : 0;
            return new Message(seq, at, null, false, raw["sealed"] is true,
                raw["body"] as string ?? "", null, "unreadable", why, null) { UnverifiedBecause = why };
        }
    }

    private Message CheckedDecode(string w, IDictionary raw)
    {
        Checked result = CheckMessage(w, raw);
        var copy = new Dictionary<string, object?>();
        foreach (DictionaryEntry entry in raw)
        {
            copy[Convert.ToString(entry.Key, CultureInfo.InvariantCulture) ?? ""] = entry.Value;
        }
        copy["verified"] = result.Verified;
        if (!result.Verified)
        {
            copy["from"] = null;
        }
        if (result.Sha256 != null)
        {
            copy["sha256"] = result.Sha256;
        }
        return Decode(copy) with { UnverifiedBecause = result.WhyNot };
    }

    /// <summary>
    /// One raw message to a Message, opening it when it is sealed to us.
    /// Verified, Sealed and From are never taken from the payload. Decode takes
    /// the service's fields as they are; ReadAsync goes through DecodeAt, which
    /// checks them first.
    /// </summary>
    internal Message Decode(IDictionary raw)
    {
        long seq = AsLong(raw["seq"]) ?? 0;
        long at = AsLong(raw["at"]) ?? 0;
        string? from = raw["from"] as string;
        bool verified = raw["verified"] is true;
        bool isSealed = raw["sealed"] is true;
        string body = raw["body"] as string ?? "";
        string format = "text";
        string? opened = null;
        string? error = null;
        string text = body;
        if (isSealed)
        {
            // The envelope names who it is sealed to, so read that rather than
            // guess. A client with no keys, or a message with no sender, cannot
            // tell, and says it has not checked rather than claim it is someone
            // else's: envelopes sealed to the reader were once dropped on that.
            string? to = Keys.EnvelopeTo(body);
            string? mine = Keys?.HashPrefix;
            if (to != null && mine != null && to != mine)
            {
                format = "sealed-to-someone-else";
                error = "this envelope is sealed to " + to + ", not to " + mine;
            }
            else if (Keys == null || string.IsNullOrEmpty(from))
            {
                format = "sealed-unchecked";
            }
            else
            {
                try
                {
                    opened = Codec.Utf8(Keys.Open(from, body));
                    format = "sealed";
                    text = opened;
                }
                catch (ArgumentException e)
                {
                    format = "unreadable";
                    error = e.Message;
                }
            }
            if (format != "sealed")
            {
                // Nothing was opened, so there is no payload here, and Json
                // stays null rather than hold the envelope itself.
                return new Message(seq, at, from, verified, isSealed, body, opened, format, error, null);
            }
        }
        return new Message(seq, at, from, verified, isSealed, body, opened, format, error, Aamio.Json.Object(text));
    }

    /// <summary>A receipt and this client's own check of it. Receipt is null unless the status was 200.</summary>
    public sealed record Receipted(Answer Answer, Dictionary<string, object?>? Receipt, ReceiptCheck? Check);

    public async Task<Receipted> ReceiptAsync(string w, string id, CancellationToken cancel = default)
    {
        Answer a = await CallAsync("GET", Host + "/" + w + "/receipt", null, new Dictionary<string, string> { ["X-Read"] = id }, cancel).ConfigureAwait(false);
        if (a.Status != 200 || a.Map == null)
        {
            return new Receipted(a, null, null);
        }
        return new Receipted(a, a.Map, Aamio.Receipt.Verify(a.Map, null));
    }

    /// <summary>Closes a thread early.</summary>
    public Task<Answer> CloseAsync(string w, string id, CancellationToken cancel = default) =>
        CallAsync("DELETE", Host + "/" + w, null, new Dictionary<string, string> { ["X-Read"] = id }, cancel);

    // ------------------------------------------------------------ presence --

    /// <summary>Says where this key can be reached, for up to 120 seconds.</summary>
    public Task<Answer> PresencePublishAsync(string w, IEnumerable<string>? tags, int ttl, CancellationToken cancel = default)
    {
        Keys keys = NeedKeys();
        var record = new Dictionary<string, object?>
        {
            ["w"] = w,
            ["tags"] = tags?.ToList() ?? new List<string>(),
            ["ttl"] = ttl,
        };
        byte[] body = Codec.Utf8(Json.Write(record));
        var headers = new Dictionary<string, string>
        {
            ["Content-Type"] = "application/json",
            ["X-Key"] = keys.PublicKey,
            ["X-Sig"] = keys.Sign(Keys.PresenceSigningInput(keys.PublicKey, body)),
        };
        return CallAsync("PUT", Host + "/p/" + keys.PublicKey, body, headers, cancel);
    }

    /// <summary>One key's record.</summary>
    public Task<Answer> PresenceGetAsync(string key, CancellationToken cancel = default) =>
        CallAsync("GET", Host + "/p/" + key, null, null, cancel);

    /// <summary>Live records by hash prefix; with wait it watches.</summary>
    public Task<Answer> PresenceLookupAsync(IEnumerable<string> prefixes, int wait = 0, CancellationToken cancel = default)
    {
        var request = new Dictionary<string, object?> { ["prefixes"] = prefixes.ToList() };
        string route = "/p/lookup";
        if (wait > 0)
        {
            route = "/p/watch";
            request["wait"] = Math.Min(wait, 25);
        }
        return Http.CallAsync("POST", Host + route, Codec.Utf8(Json.Write(request)), new Dictionary<string, string> { ["Content-Type"] = "application/json" }, _timeout + 25, cancel);
    }

    /// <summary>Withdraws this key's record.</summary>
    public Task<Answer> PresenceDeleteAsync(CancellationToken cancel = default)
    {
        Keys keys = NeedKeys();
        byte[] body = Codec.Utf8(Json.Write(new Dictionary<string, object?> { ["at"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() }));
        var headers = new Dictionary<string, string>
        {
            ["Content-Type"] = "application/json",
            ["X-Key"] = keys.PublicKey,
            ["X-Sig"] = keys.Sign(Keys.PresenceDeleteSigningInput(keys.PublicKey, body)),
        };
        return CallAsync("DELETE", Host + "/p/" + keys.PublicKey, body, headers, cancel);
    }

    private Keys NeedKeys() => Keys ?? throw new InvalidOperationException("this call needs keys");

    internal static long? AsLong(object? v) => v switch
    {
        long l => l,
        int i => i,
        short s => s,
        double d => (long)d,
        decimal m => (long)m,
        _ => null,
    };

    internal static double? AsDouble(object? v) => v switch
    {
        long l => l,
        int i => i,
        double d => d,
        decimal m => (double)m,
        _ => null,
    };
}
