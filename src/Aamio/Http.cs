using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Aamio;

/// <summary>
/// What the service said: the status, the decoded body (a dictionary for a
/// JSON object, a string for text), and the headers, looked up without regard
/// to case.
/// </summary>
public sealed record Answer(int Status, object? Body, IReadOnlyDictionary<string, string> Headers)
{
    /// <summary>The body when it is a JSON object, else null.</summary>
    public Dictionary<string, object?>? Map => Body as Dictionary<string, object?>;

    /// <summary>One field of the body when it is an object, else null.</summary>
    public object? Field(string name) => Map != null && Map.TryGetValue(name, out object? v) ? v : null;

    public string Text => Body is string s ? s : Body == null ? "" : Json.Write(Body);

    /// <summary>The refusal contract: every 4xx and 5xx carries error and fix. A reason that ends in a full stop gets no second one.</summary>
    public string Error
    {
        get
        {
            var m = Map;
            if (m == null)
            {
                return Text;
            }
            string error = (Convert.ToString(m.GetValueOrDefault("error"), CultureInfo.InvariantCulture) ?? "").Trim().TrimEnd('.');
            string fix = (Convert.ToString(m.GetValueOrDefault("fix"), CultureInfo.InvariantCulture) ?? "").Trim();
            return string.Join(". ", new[] { error, fix }.Where(part => part.Length > 0));
        }
    }

    /// <summary>Whether the outcome is unknown rather than a refusal: no answer at all, so the request may have landed.</summary>
    public bool Unknown => Status == 0;

    public override string ToString() => Status + " " + Text;
}

/// <summary>A stand-in for the network, for tests: everything Http.CallAsync would do.</summary>
public delegate Task<Answer> Transport(string method, string url, byte[]? body, IReadOnlyDictionary<string, string> headers);

/// <summary>
/// One HTTP call, one answer. The body is decoded when the answer is JSON and
/// left as text otherwise. No answer at all is status 0 with the reason in the
/// body: the request may have landed, which is unknown, and a caller must
/// never confuse it with a refusal.
/// </summary>
public static class Http
{
    public static readonly string UserAgent = "aamio-dotnet/" + Codec.Version;

    private static readonly IReadOnlyDictionary<string, string> NoHeaders = new Dictionary<string, string>();

    private static readonly HttpClient Shared = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(15),
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
    })
    {
        Timeout = Timeout.InfiniteTimeSpan,
    };

    private static Transport? _override;

    /// <summary>When set, every call goes here instead of the network. Null in production.</summary>
    public static Transport? Override
    {
        get => Volatile.Read(ref _override);
        set => Volatile.Write(ref _override, value);
    }

    public static async Task<Answer> CallAsync(string method, string url, byte[]? body = null, IReadOnlyDictionary<string, string>? headers = null, int timeoutSeconds = 40, CancellationToken cancel = default)
    {
        Transport? stub = Override;
        if (stub != null)
        {
            return await stub(method, url, body, headers ?? NoHeaders).ConfigureAwait(false);
        }
        using var request = new HttpRequestMessage(new HttpMethod(method), url);
        request.Headers.TryAddWithoutValidation("Accept", "application/json");
        request.Headers.TryAddWithoutValidation("User-Agent", UserAgent);
        if (body != null)
        {
            request.Content = new ByteArrayContent(body);
        }
        foreach (var (name, value) in headers ?? NoHeaders)
        {
            if (string.IsNullOrEmpty(value))
            {
                continue;
            }
            if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase))
            {
                request.Content ??= new ByteArrayContent(Array.Empty<byte>());
                request.Content.Headers.TryAddWithoutValidation("Content-Type", value);
            }
            else
            {
                request.Headers.TryAddWithoutValidation(name, value);
            }
        }
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        try
        {
            using HttpResponseMessage response = await Shared.SendAsync(request, HttpCompletionOption.ResponseContentRead, timeout.Token).ConfigureAwait(false);
            byte[] bytes = await response.Content.ReadAsByteArrayAsync(timeout.Token).ConfigureAwait(false);
            string text = Codec.Utf8(bytes);
            object? decoded;
            try
            {
                decoded = Json.Parse(text);
            }
            catch (FormatException)
            {
                decoded = text;
            }
            var got = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var h in response.Headers.Concat(response.Content.Headers))
            {
                got[h.Key.ToLowerInvariant()] = string.Join(", ", h.Value);
            }
            return new Answer((int)response.StatusCode, decoded, got);
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or System.IO.IOException)
        {
            return NoAnswer(e);
        }
    }

    private static Answer NoAnswer(Exception e)
    {
        var body = new Dictionary<string, object?>
        {
            ["error"] = "no answer: " + e.GetType().Name + ": " + e.Message,
            ["fix"] = "The request may have landed. Keep the bytes, mark the send unknown, and retry only when somebody has decided it is safe to.",
        };
        return new Answer(0, body, NoHeaders);
    }
}
