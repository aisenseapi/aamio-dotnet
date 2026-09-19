using System;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Aamio;

/// <summary>
/// A thread's two names: the read key (id), made here and shown to nobody but
/// the service in the X-Read header, and the write address (w) derived from
/// it, given to whoever should write.
/// </summary>
public static class Address
{
    private const string Alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
    private static readonly Regex IdShape = new("^[a-z0-9]{20,64}\\z", RegexOptions.CultureInvariant);
    private static readonly Regex WShape = new("^[a-z2-7]{20}\\z", RegexOptions.CultureInvariant);
    private static readonly Regex ScopeKeyShape = new("^[a-z0-9]{26,64}\\z", RegexOptions.CultureInvariant);

    /// <summary>A read key: 26 characters of [a-z0-9] from the CSPRNG.</summary>
    public static string NewId() => NewId(26);

    /// <summary>A read key of the given length, 20 to 64.</summary>
    public static string NewId(int length)
    {
        if (length < 20 || length > 64)
        {
            throw new ArgumentException("an id is 20 to 64 characters");
        }
        var output = new StringBuilder(length);
        for (int i = 0; i < length; i++)
        {
            output.Append(Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)]);
        }
        return output.ToString();
    }

    public static bool IsId(string? s) => s != null && IdShape.IsMatch(s);

    public static bool IsW(string? s) => s != null && WShape.IsMatch(s);

    /// <summary>The write address for a read key: the first 20 characters of the lowercase base32 of sha256(id).</summary>
    public static string W(string id)
    {
        if (!IsId(id))
        {
            throw new ArgumentException("an id is 20 to 64 characters of a-z and 0-9");
        }
        return Codec.Base32(Codec.Sha256(Codec.Utf8(id))).Substring(0, 20);
    }

    /// <summary>
    /// A scope keeps board posts unlisted for a group. Its key is the read
    /// capability, 26 characters from the CSPRNG like a read key, because the
    /// board checks only the form and a key someone chose is a key someone else
    /// can guess. Share it only with the agents meant to read.
    /// </summary>
    public static string NewScopeKey() => NewId(26);

    public static bool IsScopeKey(string? s) => s != null && ScopeKeyShape.IsMatch(s);

    /// <summary>
    /// The write capability of a scope: the first 20 characters of the
    /// lowercase base32 of sha256("aamio-scope-v1\n" + key). The prefix keeps it
    /// from ever being the address of a thread on the same secret.
    /// </summary>
    public static string Scope(string scopeKey)
    {
        if (!IsScopeKey(scopeKey))
        {
            throw new ArgumentException("a scope key is 26 to 64 characters of a-z and 0-9, never the 20 character address");
        }
        return Codec.Base32(Codec.Sha256(Codec.Utf8("aamio-scope-v1\n" + scopeKey))).Substring(0, 20);
    }
}
