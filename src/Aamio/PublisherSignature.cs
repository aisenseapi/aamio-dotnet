using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Aamio;

/// <summary>
/// The bytes a publisher signs, and the name or the address they are signed
/// under. Kind is file, with a Name, or url, with a Url. Sha256 is in lowercase
/// hexadecimal and Size is the number of bytes.
/// </summary>
public sealed record SignedRecord(string Kind, string? Name, string? Url, long Size, string Sha256)
{
    /// <summary>
    /// A file, by its base name and its bytes, read from where the stream is. The
    /// name is put in Unicode NFC, which gives the same name on a Mac and on Windows.
    /// An app built with InvariantGlobalization has no tables for that and takes the
    /// name as it is.
    /// </summary>
    public static SignedRecord File(string name, Stream content)
    {
        (long size, string digest) = Read(content);
        return new SignedRecord("file", Composed(name), null, size, digest);
    }

    /// <summary>A file, by its base name and its bytes.</summary>
    public static SignedRecord File(string name, byte[] content) => new("file", Composed(name), null, content.LongLength, Codec.Sha256Hex(content));

    /// <summary>A web page, by its exact address and the bytes the site answers with.</summary>
    public static SignedRecord Page(string url, Stream content)
    {
        (long size, string digest) = Read(content);
        return new SignedRecord("url", null, url, size, digest);
    }

    /// <summary>A web page, by its exact address and the bytes the site answers with.</summary>
    public static SignedRecord Page(string url, byte[] content) => new("url", null, url, content.LongLength, Codec.Sha256Hex(content));

    private static (long Size, string Digest) Read(Stream content)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[81920];
        long size = 0;
        int count;
        while ((count = content.Read(buffer, 0, buffer.Length)) > 0)
        {
            hash.AppendData(buffer, 0, count);
            size += count;
        }
        return (size, Codec.Hex(hash.GetHashAndReset()));
    }

    private static string Composed(string name)
    {
        try
        {
            return name.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            // Half a character is no name, which signing and checking say.
            return name;
        }
    }
}

/// <summary>
/// What a signature says about a record. Status is verified, mismatch or
/// invalid, and Reason says which rule stopped it, or is null when verified.
/// Detail is a few words on an invalid document. KeyId is the fingerprint of the
/// key the signature names. When the signature itself was good, Signed is what the
/// publisher signed. ContentMatches says that the content is what was signed, which
/// in a mismatch means that only the name or the address is another.
/// </summary>
public sealed record SignatureCheck(string Status, string? Reason, string? Detail, string? KeyId, SignedRecord? Signed, bool ContentMatches);

/// <summary>
/// A publisher's signature on a file or a web page: the format of aamio-sign,
/// aamio-sign-v1+jws.
///
/// The signature is a compact JWS. Its header is exactly alg Ed25519, typ and kid,
/// the RFC 7638 thumbprint of the key. Its payload is exactly the record. The
/// publisher's public keys are a JWK Set at
/// https://&lt;domain&gt;/.well-known/aamio-signing-keys.json, where a reader
/// ignores members it does not know and passes over keys it cannot use.
///
/// This class is the format and nothing else. It opens no file and no connection,
/// so fetching the list is for the caller. Take the domain from your own records
/// and never from the file or a message: anyone can sign with a key on their own
/// site. verified says that a listed key signed exactly these bytes under this
/// name. It says nothing about whether they are safe to run.
///
/// Give a publisher a key of its own, apart from the key an agent writes with.
/// testdata/sign_vectors.json holds what every client answers.
/// </summary>
public static class PublisherSignature
{
    public const string Type = "aamio-sign-v1+jws";
    public const string Path = "/.well-known/aamio-signing-keys.json";
    public const int MaxSignatureLength = 16384;
    public const int MaxKeyFileBytes = 65536;
    public const int MaxKeys = 64;
    public const int MaxUrlLength = 8187;
    private const string Algorithm = "Ed25519";
    private const long MaxSize = (1L << 53) - 1;

    private static readonly UTF8Encoding Strict = new(false, true);
    private static readonly Regex Base64Url = new(@"\A[A-Za-z0-9_-]+\z", RegexOptions.CultureInvariant);
    private static readonly Regex Digest = new(@"\A[0-9a-f]{64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex NotInName = new(@"[/\\\x00-\x1f\x7f]", RegexOptions.CultureInvariant);
    private static readonly Regex UrlPattern = new(@"\Ahttps://([A-Za-z0-9.-]+)(?::443)?(?:[/?][!-~]*)?\z", RegexOptions.CultureInvariant);
    private static readonly Regex NotInUrl = new("[#\"<>\\\\^`{|}]|%(?![0-9a-fA-F]{2})", RegexOptions.CultureInvariant);

    /// <summary>The key fingerprint: the RFC 7638 thumbprint of a public key.</summary>
    public static string KeyId(string publicKey)
    {
        if (!DomainKeys.CanonicalKey(publicKey))
        {
            throw new ArgumentException("not a base64url Ed25519 public key of 32 bytes");
        }
        return Codec.B64Url(Codec.Sha256(Codec.Utf8("{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"" + publicKey + "\"}")));
    }

    /// <summary>Where a publisher's key list is, over HTTPS on the default port, or null when this is no host name.</summary>
    public static string? Url(string? domain)
    {
        string? host = PublicHost(domain);
        return host == null ? null : "https://" + host + Path;
    }

    /// <summary>
    /// The key list to publish, from public keys. The bytes are fixed, so every
    /// client writes the same file for the same keys. No key at all is allowed: an
    /// empty list withdraws every key.
    /// </summary>
    public static byte[] KeyFile(params string[] publicKeys)
    {
        if (publicKeys.Length > MaxKeys)
        {
            throw new ArgumentException("a key list has at most " + MaxKeys.ToString(CultureInfo.InvariantCulture) + " keys");
        }
        var rows = new List<string>(publicKeys.Length);
        foreach (string key in publicKeys)
        {
            rows.Add("    {\n      \"kty\": \"OKP\",\n      \"crv\": \"Ed25519\",\n      \"x\": \"" + key + "\",\n      \"kid\": \"" + KeyId(key)
                + "\",\n      \"alg\": \"Ed25519\",\n      \"use\": \"sig\"\n    }");
        }
        return Encoding.ASCII.GetBytes("{\n  \"keys\": " + (rows.Count == 0 ? "[]" : "[\n" + string.Join(",\n", rows) + "\n  ]") + "\n}\n");
    }

    /// <summary>The signature to publish beside the file, as FILE.jws, or at the page's address with .jws after the path.</summary>
    public static string Sign(Keys publisher, SignedRecord record)
    {
        string? wrong = Wrong(record);
        if (wrong != null)
        {
            throw new ArgumentException("this cannot be signed: " + wrong);
        }
        string header = "{\"alg\":\"" + Algorithm + "\",\"kid\":\"" + KeyId(publisher.PublicKey) + "\",\"typ\":\"" + Type + "\"}";
        string size = record.Size.ToString(CultureInfo.InvariantCulture);
        string payload = record.Kind == "file"
            ? "{\"kind\":\"file\",\"name\":" + Quoted(record.Name!) + ",\"sha256\":\"" + record.Sha256 + "\",\"size\":" + size + "}"
            : "{\"kind\":\"url\",\"sha256\":\"" + record.Sha256 + "\",\"size\":" + size + ",\"url\":" + Quoted(record.Url!) + "}";
        string message = Codec.B64Url(Codec.Utf8(header)) + "." + Codec.B64Url(Codec.Utf8(payload));
        return message + "." + publisher.Sign(message);
    }

    /// <summary>
    /// Checks a signature against what is here and a publisher's key list, as the
    /// bytes the site served. keyId, when it is given, is the fingerprint of the one
    /// key the caller expects. A bad document is an answer here and never an exception.
    /// </summary>
    public static SignatureCheck Verify(string? signature, SignedRecord record, byte[] keyFile, string? keyId = null)
    {
        string? wrong = Wrong(record);
        if (wrong != null)
        {
            return Invalid("invalid_record", wrong);
        }
        string token = (signature ?? "").TrimEnd('\r', '\n');
        string[] parts = token.Split('.');
        if (token.Length > MaxSignatureLength || parts.Length != 3)
        {
            return Invalid("invalid_signature_file", "parts");
        }
        byte[]? head = Decode(parts[0]);
        byte[]? body = Decode(parts[1]);
        byte[]? raw = Decode(parts[2]);
        if (head == null || body == null || raw == null || raw.Length != 64)
        {
            return Invalid("invalid_signature_file", "base64url");
        }
        string kid;
        try
        {
            Dictionary<string, object?> header = DomainKeys.StrictObject(head);
            // The fingerprint has the shape of a key: 32 bytes in one spelling.
            if (header.Count != 3 || !Is(header, "typ", Type) || !Is(header, "alg", Algorithm)
                || header.GetValueOrDefault("kid") is not string named || !DomainKeys.CanonicalKey(named))
            {
                return Invalid("invalid_signature_file", "header");
            }
            kid = named;
        }
        catch (InvalidDomainKeysException error)
        {
            return Invalid("invalid_signature_file", error.Reason);
        }
        if (keyId != null && keyId != kid)
        {
            return Mismatch("key_not_expected", kid);
        }

        string? key;
        try
        {
            key = Find(keyFile, kid, out bool published);
            if (published)
            {
                return Invalid("private_key_published", null, kid);
            }
        }
        catch (InvalidDomainKeysException error)
        {
            return Invalid("invalid_key_list", error.Reason, kid);
        }
        if (key == null)
        {
            return Mismatch("key_not_listed", kid);
        }
        if (!Keys.Verify(key, parts[2], parts[0] + "." + parts[1]))
        {
            return Mismatch("signature_invalid", kid);
        }

        SignedRecord signed;
        try
        {
            signed = Payload(DomainKeys.StrictObject(body));
        }
        catch (InvalidDomainKeysException error)
        {
            return Invalid("invalid_signature_file", error.Reason, kid);
        }
        if (signed == record)
        {
            return new SignatureCheck("verified", null, null, kid, signed, true);
        }
        bool sameContent = signed.Size == record.Size && signed.Sha256 == record.Sha256;
        bool sameName = signed.Kind == record.Kind && signed.Name == record.Name && signed.Url == record.Url;
        string reason = !sameContent ? (sameName ? "content_differs" : "other_content")
            : signed.Kind != record.Kind ? "kind_differs"
            : signed.Kind == "url" ? "url_differs" : "name_differs";
        return new SignatureCheck("mismatch", reason, null, kid, signed, sameContent);
    }

    /// <summary>A plain file name of 1 to 1024 bytes in UTF-8, without a folder or a control character.</summary>
    public static bool ValidName(string? name)
    {
        if (string.IsNullOrEmpty(name) || name.Length > 1024 || name is "." or ".." || NotInName.IsMatch(name))
        {
            return false;
        }
        try
        {
            return Strict.GetByteCount(name) <= 1024;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }

    /// <summary>A whole public HTTPS address in ASCII, on port 443 and without a user name or a fragment.</summary>
    public static bool ValidUrl(string? url)
    {
        if (url == null || url.Length > MaxUrlLength || NotInUrl.IsMatch(url))
        {
            return false;
        }
        Match found = UrlPattern.Match(url);
        return found.Success && PublicHost(found.Groups[1].Value) != null;
    }

    private static string? PublicHost(string? domain)
    {
        string? host = DomainKeys.NormaliseDomain(domain);
        return host == null || host.Substring(host.LastIndexOf('.') + 1) is "local" or "localhost" or "internal" or "onion" ? null : host;
    }

    private static string? Wrong(SignedRecord record)
    {
        string? wrong = record.Kind switch
        {
            "file" => record.Url == null && ValidName(record.Name) ? null : "name",
            "url" => record.Name == null && ValidUrl(record.Url) ? null : "url",
            _ => "kind",
        };
        if (wrong != null)
        {
            return wrong;
        }
        if (record.Size is < 0 or > MaxSize)
        {
            return "size";
        }
        return record.Sha256 != null && Digest.IsMatch(record.Sha256) ? null : "sha256";
    }

    private static SignedRecord Payload(Dictionary<string, object?> payload)
    {
        string? kind = payload.GetValueOrDefault("kind") as string;
        if (payload.Count != 4 || !payload.TryGetValue("size", out object? size) || size is not long bytes
            || payload.GetValueOrDefault("sha256") is not string digest)
        {
            throw new InvalidDomainKeysException("payload");
        }
        var signed = new SignedRecord(kind ?? "", payload.GetValueOrDefault("name") as string, payload.GetValueOrDefault("url") as string, bytes, digest);
        string? wrong = Wrong(signed);
        return wrong == null ? signed : throw new InvalidDomainKeysException(wrong);
    }

    /// <summary>The listed public key with this fingerprint, computed from the key itself. The list's own kid is for other readers.</summary>
    private static string? Find(byte[] keyFile, string kid, out bool published)
    {
        published = false;
        if (keyFile.Length > MaxKeyFileBytes)
        {
            throw new InvalidDomainKeysException("body_limit");
        }
        if (DomainKeys.StrictObject(keyFile).GetValueOrDefault("keys") is not List<object?> rows || rows.Count > MaxKeys)
        {
            throw new InvalidDomainKeysException("invalid_keys");
        }
        string? found = null;
        foreach (object? row in rows)
        {
            if (row is not Dictionary<string, object?>)
            {
                throw new InvalidDomainKeysException("invalid_keys");
            }
        }
        foreach (object? row in rows)
        {
            var entry = (Dictionary<string, object?>)row!;
            if (!Is(entry, "kty", "OKP") || !Is(entry, "crv", "Ed25519") || entry.GetValueOrDefault("x") is not string x
                || !DomainKeys.CanonicalKey(x) || KeyId(x) != kid)
            {
                continue;
            }
            published |= entry.ContainsKey("d");
            if (MayVerify(entry))
            {
                found = x;
            }
        }
        return found;
    }

    private static bool MayVerify(Dictionary<string, object?> entry)
    {
        if (entry.ContainsKey("use") && !Is(entry, "use", "sig"))
        {
            return false;
        }
        if (entry.ContainsKey("alg") && !Is(entry, "alg", Algorithm) && !Is(entry, "alg", "EdDSA"))
        {
            return false;
        }
        return !entry.TryGetValue("key_ops", out object? uses) || (uses is List<object?> list && list.Contains("verify"));
    }

    private static bool Is(Dictionary<string, object?> held, string name, string value) => held.GetValueOrDefault(name) is string text && text == value;

    private static byte[]? Decode(string text)
    {
        if (!Base64Url.IsMatch(text) || text.Length % 4 == 1)
        {
            return null;
        }
        byte[] raw = Codec.UnB64Url(text);
        return Codec.B64Url(raw) == text ? raw : null;
    }

    /// <summary>A JSON string in ASCII, the way every client writes it: anything past printable ASCII as \uXXXX.</summary>
    private static string Quoted(string text)
    {
        var output = new StringBuilder("\"", text.Length + 2);
        foreach (char c in text)
        {
            if (c is '"' or '\\')
            {
                output.Append('\\').Append(c);
            }
            else if (c is < ' ' or > '~')
            {
                output.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
            }
            else
            {
                output.Append(c);
            }
        }
        return output.Append('"').ToString();
    }

    private static SignatureCheck Invalid(string reason, string? detail, string? kid = null) => new("invalid", reason, detail, kid, null, false);

    private static SignatureCheck Mismatch(string reason, string kid) => new("mismatch", reason, null, kid, null, false);
}
