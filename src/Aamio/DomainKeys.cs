using System;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;

namespace Aamio;

/// <summary>A list that is not version 1. Reason says why, without echoing the content.</summary>
public sealed class InvalidDomainKeysException : Exception
{
    public string Reason { get; }

    public InvalidDomainKeysException(string reason)
        : base("invalid domain key list: " + reason)
    {
        Reason = reason;
    }
}

/// <summary>One entry on a list. Name is null when it has none, and it labels and authorises nothing.</summary>
public sealed record DomainKey(string Key, string? Name = null);

/// <summary>
/// What a list says about one key. Status is listed, not_listed or invalid, and
/// not_listed is no evidence of fraud: a key rotated out, the wrong name or the
/// wrong domain look the same. DocumentSha256 is of the exact bytes compared, for
/// comparison and fault finding; the domain did not sign it.
/// </summary>
public sealed record DomainMatch(string Status, string Reason, string? Detail, string? MatchedName, string? DocumentSha256, string SubjectSource);

/// <summary>
/// Domain keys: which public aamio keys a website says are its own.
///
/// A site can publish the public keys of the agents it stands behind at
/// https://&lt;domain&gt;/.well-known/aamio-keys.json, as
/// {"aamio_keys": 1, "keys": [{"key": "&lt;43 characters&gt;", "name": "support"}]}.
/// This class is the format and nothing else: a strict parser, the match, a
/// generator for the file, and the syntax of a domain. It opens no connection and
/// reads no address book. A library has neither the user's list of websites nor a
/// hardened read, so fetching a list is for the caller, who also says which key is
/// compared: the result says subject_source supplied_key, and aamio-python and
/// aamio-php have the whole check.
///
/// Take the domain from your own records and never from the message being
/// checked: anyone can list their own key on their own site. A listed key says
/// that this exact site listed this key when it was read. It is not an identity,
/// an authority to act or proof that a message is true.
///
/// The client's Json keeps the last of two members of the same name, which is
/// right for what it reads from the service and cannot hold the format's rule
/// about duplicates, so the reader here is its own.
/// testdata/domain_keys_vectors.json holds what every client answers.
/// </summary>
public static class DomainKeys
{
    public const int Version = 1;
    public const string Path = "/.well-known/aamio-keys.json";
    public const int MaxBytes = 16384;
    public const int MaxKeys = 64;
    private const int MaxDepth = 16;
    private static readonly BigInteger MaxInteger = (BigInteger.One << 53) - 1;

    // \z and not $, which would let a line break through at the end.
    private static readonly Regex KeyPattern = new(@"\A[A-Za-z0-9_-]{43}\z", RegexOptions.CultureInvariant);
    private static readonly Regex NamePattern = new(@"\A[a-z0-9._-]{1,64}\z", RegexOptions.CultureInvariant);
    private static readonly Regex LabelPattern = new(@"\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\z", RegexOptions.CultureInvariant);
    private static readonly Regex NumericPattern = new(@"\A(?:[0-9]+|0x[0-9a-f]+)\z", RegexOptions.CultureInvariant);

    /// <summary>A public key as aamio writes it: 32 bytes, 43 characters, one spelling only.</summary>
    public static bool CanonicalKey(object? value)
    {
        if (value is not string text || !KeyPattern.IsMatch(text))
        {
            return false;
        }
        // The decoder takes a last character carrying bits past the 32 bytes, which
        // decodes to the same bytes as another string; only one is the key.
        byte[] raw = Convert.FromBase64String(text.Replace('-', '+').Replace('_', '/') + "=");
        return raw.Length == 32 && Codec.B64Url(raw) == text;
    }

    /// <summary>A name a list can carry: 1 to 64 characters of a-z, 0-9, dot, underscore and dash.</summary>
    public static bool ValidName(object? value) => value is string text && NamePattern.IsMatch(text);

    /// <summary>
    /// The exact host a list is read from, in lowercase, or null. Plain ASCII names
    /// of two labels or more. No port, path, IP literal, trailing dot, underscore or
    /// space is trimmed into shape. Internationalised names, xn-- labels, wait until
    /// every client converts them the same way. www.example.org and example.org are
    /// different places, and no parent domain lends its list to a child.
    /// </summary>
    public static string? NormaliseDomain(string? value)
    {
        if (value == null)
        {
            return null;
        }
        foreach (char c in value)
        {
            if (c >= 0x80)
            {
                return null;
            }
        }
        string domain = value.ToLowerInvariant();
        string[] labels = domain.Split('.');
        if (domain.Length < 1 || domain.Length > 253 || labels.Length < 2)
        {
            return null;
        }
        foreach (string label in labels)
        {
            if (!LabelPattern.IsMatch(label) || label.StartsWith("xn--", StringComparison.Ordinal))
            {
                return null;
            }
        }
        // A last label of digits or hex is an old spelling of an IPv4 address.
        return NumericPattern.IsMatch(labels[labels.Length - 1]) ? null : domain;
    }

    /// <summary>Where the list of this exact domain is, over HTTPS on the default port, or null.</summary>
    public static string? Url(string? domain)
    {
        string? host = NormaliseDomain(domain);
        return host == null ? null : "https://" + host + Path;
    }

    /// <summary>
    /// The entries of a version 1 list. A duplicate key, a duplicate member name in
    /// any object or one bad entry makes the whole document invalid: a list is never
    /// valid with the bad part left out.
    /// </summary>
    public static List<DomainKey> Parse(byte[] raw)
    {
        if (raw.Length > MaxBytes)
        {
            throw new InvalidDomainKeysException("body_limit");
        }
        Dictionary<string, object?> document = StrictObject(raw);
        // A long of 1 and nothing looser: 1.0, 1e0 and true are not the integer 1.
        if (!document.TryGetValue("aamio_keys", out object? version) || version is not long number || number != Version)
        {
            throw new InvalidDomainKeysException("unsupported_version");
        }
        if (!document.TryGetValue("keys", out object? list) || list is not List<object?> rows || rows.Count > MaxKeys)
        {
            throw new InvalidDomainKeysException("invalid_keys");
        }
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var entries = new List<DomainKey>(rows.Count);
        foreach (object? row in rows)
        {
            if (row is not Dictionary<string, object?> entry || !entry.TryGetValue("key", out object? held) || !CanonicalKey(held))
            {
                throw new InvalidDomainKeysException("invalid_key");
            }
            string key = (string)held!;
            if (!seen.Add(key))
            {
                throw new InvalidDomainKeysException("duplicate_key");
            }
            string? name = null;
            // A name of null is a bad name and not a missing one.
            if (entry.TryGetValue("name", out object? given))
            {
                if (!ValidName(given))
                {
                    throw new InvalidDomainKeysException("invalid_name");
                }
                name = (string)given!;
            }
            entries.Add(new DomainKey(key, name));
        }
        return entries;
    }

    /// <summary>
    /// One JSON object in UTF-8 under the format's limits: unique member names, finite
    /// numbers, integers within 2^53 - 1 and at most 16 levels. A publisher's key list
    /// and signature are read under the same ones.
    /// </summary>
    internal static Dictionary<string, object?> StrictObject(byte[] raw)
    {
        string text;
        try
        {
            text = new UTF8Encoding(false, true).GetString(raw);
        }
        catch (DecoderFallbackException)
        {
            throw new InvalidDomainKeysException("not_utf8");
        }
        if (text.StartsWith('﻿'))
        {
            throw new InvalidDomainKeysException("byte_order_mark");
        }
        var reader = new Reader(text);
        object? value = reader.Value(1);
        reader.Skip();
        if (reader.At != text.Length)
        {
            throw new InvalidDomainKeysException("invalid_json");
        }
        return value as Dictionary<string, object?> ?? throw new InvalidDomainKeysException("object_required");
    }

    /// <summary>
    /// Whether this exact document lists key, and under name when one is given. The
    /// key is the caller's to choose and to answer for, which the result says as
    /// SubjectSource.
    /// </summary>
    public static DomainMatch Match(byte[] raw, string key, string? name = null)
    {
        const string source = "supplied_key";
        if (!CanonicalKey(key))
        {
            return new DomainMatch("invalid", "invalid_subject_key", null, null, null, source);
        }
        if (name != null && !ValidName(name))
        {
            return new DomainMatch("invalid", "invalid_requested_name", null, null, null, source);
        }
        List<DomainKey> entries;
        try
        {
            entries = Parse(raw);
        }
        catch (InvalidDomainKeysException error)
        {
            return new DomainMatch("invalid", "invalid_document", error.Reason, null, null, source);
        }
        string digest = Codec.Sha256Hex(raw);
        foreach (DomainKey entry in entries)
        {
            if (entry.Key == key && (name == null || entry.Name == name))
            {
                return new DomainMatch("listed", "key_listed", null, entry.Name, digest, source);
            }
        }
        return new DomainMatch("not_listed", "key_or_name_not_listed", null, null, digest, source);
    }

    /// <summary>
    /// The file for a site to publish. The bytes are fixed, so every generator gives
    /// the same file for the same list: two spaces of indentation, aamio_keys before
    /// keys, key before name, ASCII only, and a line break at the end. An empty list
    /// is allowed, since that is how a site says it lists no key, so callers ask for
    /// it on purpose. A list this would refuse to read is refused here as well.
    /// </summary>
    public static byte[] Make(IReadOnlyList<DomainKey> entries)
    {
        var rows = new List<string>(entries.Count);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (DomainKey entry in entries)
        {
            if (!CanonicalKey(entry.Key))
            {
                throw new InvalidDomainKeysException("invalid_key");
            }
            if (!seen.Add(entry.Key))
            {
                throw new InvalidDomainKeysException("duplicate_key");
            }
            string row = "    {\n      \"key\": \"" + entry.Key + "\"";
            if (entry.Name != null)
            {
                if (!ValidName(entry.Name))
                {
                    throw new InvalidDomainKeysException("invalid_name");
                }
                row += ",\n      \"name\": \"" + entry.Name + "\"";
            }
            rows.Add(row + "\n    }");
        }
        if (rows.Count > MaxKeys)
        {
            throw new InvalidDomainKeysException("invalid_keys");
        }
        string list = rows.Count == 0 ? "[]" : "[\n" + string.Join(",\n", rows) + "\n  ]";
        byte[] raw = Encoding.ASCII.GetBytes("{\n  \"aamio_keys\": " + Version.ToString(CultureInfo.InvariantCulture) + ",\n  \"keys\": " + list + "\n}\n");
        Parse(raw);
        return raw;
    }

    /// <summary>
    /// JSON with the format's limits. Objects become a Dictionary, lists a List,
    /// integers a long and other numbers a double. A string holds UTF-16, so a lone
    /// surrogate stays what it is and a pair is the character it spells.
    /// </summary>
    private sealed class Reader
    {
        private readonly string _text;
        internal int At;

        internal Reader(string text)
        {
            _text = text;
        }

        private char Peek() => At < _text.Length ? _text[At] : '￿';

        internal void Skip()
        {
            while (At < _text.Length && _text[At] is ' ' or '\t' or '\r' or '\n')
            {
                At++;
            }
        }

        private bool Word(string word)
        {
            if (string.CompareOrdinal(_text, At, word, 0, word.Length) != 0)
            {
                return false;
            }
            At += word.Length;
            return true;
        }

        internal object? Value(int level)
        {
            Skip();
            switch (Peek())
            {
                case '{':
                    return Members(level);
                case '[':
                    return Rows(level);
                case '"':
                    return Text();
            }
            if (Word("true"))
            {
                return true;
            }
            if (Word("false"))
            {
                return false;
            }
            return Word("null") ? null : Number();
        }

        private Dictionary<string, object?> Members(int level)
        {
            if (level > MaxDepth)
            {
                throw new InvalidDomainKeysException("depth_limit");
            }
            At++;
            var found = new Dictionary<string, object?>(StringComparer.Ordinal);
            Skip();
            if (Peek() == '}')
            {
                At++;
                return found;
            }
            while (true)
            {
                Skip();
                if (Peek() != '"')
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
                string name = Text();
                if (found.ContainsKey(name))
                {
                    throw new InvalidDomainKeysException("duplicate_member");
                }
                Skip();
                if (Peek() != ':')
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
                At++;
                found[name] = Value(level + 1);
                Skip();
                char next = Peek();
                At++;
                if (next == '}')
                {
                    return found;
                }
                if (next != ',')
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
            }
        }

        private List<object?> Rows(int level)
        {
            if (level > MaxDepth)
            {
                throw new InvalidDomainKeysException("depth_limit");
            }
            At++;
            var found = new List<object?>();
            Skip();
            if (Peek() == ']')
            {
                At++;
                return found;
            }
            while (true)
            {
                found.Add(Value(level + 1));
                Skip();
                char next = Peek();
                At++;
                if (next == ']')
                {
                    return found;
                }
                if (next != ',')
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
            }
        }

        private string Text()
        {
            At++;
            var output = new StringBuilder();
            while (true)
            {
                if (At >= _text.Length)
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
                char c = _text[At++];
                if (c == '"')
                {
                    return output.ToString();
                }
                if (c < 0x20)
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
                if (c != '\\')
                {
                    output.Append(c);
                    continue;
                }
                if (At >= _text.Length)
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
                char escape = _text[At++];
                switch (escape)
                {
                    case '"':
                    case '\\':
                    case '/':
                        output.Append(escape);
                        break;
                    case 'b':
                        output.Append('\b');
                        break;
                    case 'f':
                        output.Append('\f');
                        break;
                    case 'n':
                        output.Append('\n');
                        break;
                    case 'r':
                        output.Append('\r');
                        break;
                    case 't':
                        output.Append('\t');
                        break;
                    case 'u':
                        output.Append(Unit());
                        break;
                    default:
                        throw new InvalidDomainKeysException("invalid_json");
                }
            }
        }

        /// <summary>The four hexadecimal digits of a \u escape.</summary>
        private char Unit()
        {
            if (At + 4 > _text.Length)
            {
                throw new InvalidDomainKeysException("invalid_json");
            }
            int value = 0;
            for (int i = 0; i < 4; i++)
            {
                char c = _text[At + i];
                if (!char.IsAsciiHexDigit(c))
                {
                    throw new InvalidDomainKeysException("invalid_json");
                }
                value = value << 4 | Convert.ToInt32(c.ToString(), 16);
            }
            At += 4;
            return (char)value;
        }

        private int Digits()
        {
            int from = At;
            while (Peek() is >= '0' and <= '9')
            {
                At++;
            }
            return At - from;
        }

        private object Number()
        {
            int start = At;
            if (Peek() == '-')
            {
                At++;
            }
            if (Peek() == '0')
            {
                At++;
            }
            else if (Digits() == 0)
            {
                throw new InvalidDomainKeysException("invalid_json");
            }
            bool isDouble = false;
            // A point or an exponent with no digit is not part of the number, and
            // what follows the number then fails as what it is.
            if (Peek() == '.' && At + 1 < _text.Length && _text[At + 1] is >= '0' and <= '9')
            {
                At++;
                Digits();
                isDouble = true;
            }
            if (Peek() is 'e' or 'E')
            {
                int mark = At;
                At++;
                if (Peek() is '+' or '-')
                {
                    At++;
                }
                if (Digits() == 0)
                {
                    At = mark;
                }
                else
                {
                    isDouble = true;
                }
            }
            string token = _text.Substring(start, At - start);
            if (isDouble)
            {
                double value = double.Parse(token, NumberStyles.Float, CultureInfo.InvariantCulture);
                if (double.IsInfinity(value) || double.IsNaN(value))
                {
                    throw new InvalidDomainKeysException("non_finite_number");
                }
                return value;
            }
            BigInteger whole = BigInteger.Parse(token, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);
            if (BigInteger.Abs(whole) > MaxInteger)
            {
                throw new InvalidDomainKeysException("integer_range");
            }
            return (long)whole;
        }
    }
}
