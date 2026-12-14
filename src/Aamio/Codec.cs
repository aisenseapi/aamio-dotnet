using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Aamio;

/// <summary>
/// The encodings the wire uses: base64url without padding for keys,
/// signatures and envelopes, lowercase hex for hashes, sha256 over exact
/// bytes, and lowercase base32 for addresses.
/// </summary>
public static class Codec
{
    /// <summary>This client's version, as it names itself in User-Agent.</summary>
    public const string Version = "0.2.2";

    private static readonly Regex KeyShape = new("^[A-Za-z0-9_-]{43}\\z", RegexOptions.CultureInvariant);
    private static readonly Regex Base64Chars = new("^[A-Za-z0-9+/_-]*\\z", RegexOptions.CultureInvariant);
    private const string Base32Alphabet = "abcdefghijklmnopqrstuvwxyz234567";
    private static readonly UTF8Encoding Utf8Strict = new(false);

    public static string B64Url(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>
    /// Decodes base64url without padding, and standard base64 with or without
    /// padding too, as the service does. One alphabet at a time, and no
    /// whitespace: what the other clients refuse, this one refuses.
    /// </summary>
    public static byte[] UnB64Url(string text)
    {
        string s = text.TrimEnd('=');
        if (!Base64Chars.IsMatch(s))
        {
            throw new FormatException("not base64: characters outside the alphabet");
        }
        bool standard = s.IndexOfAny(new[] { '+', '/' }) >= 0;
        if (standard && s.IndexOfAny(new[] { '-', '_' }) >= 0)
        {
            throw new FormatException("not base64: two alphabets in one value");
        }
        s = s.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 1:
                throw new FormatException("not base64: a length no encoding gives");
            case 2:
                s += "==";
                break;
            case 3:
                s += "=";
                break;
        }
        return Convert.FromBase64String(s);
    }

    public static byte[] Sha256(byte[] bytes) => SHA256.HashData(bytes);

    public static byte[] Sha512(byte[] bytes) => SHA512.HashData(bytes);

    /// <summary>Lowercase hex of sha256 over the exact bytes.</summary>
    public static string Sha256Hex(byte[] bytes) => Hex(Sha256(bytes));

    public static string Sha256Hex(string text) => Sha256Hex(Utf8(text));

    public static string Hex(ReadOnlySpan<byte> bytes) => Convert.ToHexString(bytes).ToLowerInvariant();

    public static byte[] UnHex(string hex)
    {
        if (hex.Length % 2 != 0)
        {
            throw new ArgumentException("hex has an even number of digits");
        }
        try
        {
            return Convert.FromHexString(hex);
        }
        catch (FormatException)
        {
            throw new ArgumentException("not hex: " + hex);
        }
    }

    /// <summary>RFC 4648 base32, lowercased, without padding.</summary>
    public static string Base32(byte[] bytes)
    {
        var output = new StringBuilder((bytes.Length * 8 + 4) / 5);
        int buffer = 0;
        int bits = 0;
        foreach (byte b in bytes)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                output.Append(Base32Alphabet[(buffer >> bits) & 31]);
            }
            buffer &= (1 << bits) - 1;
        }
        if (bits > 0)
        {
            output.Append(Base32Alphabet[(buffer << (5 - bits)) & 31]);
        }
        return output.ToString();
    }

    /// <summary>Whether s has the shape of a public key: 43 characters of base64url.</summary>
    public static bool IsKey(string? s) => s != null && KeyShape.IsMatch(s);

    public static byte[] Utf8(string text) => Utf8Strict.GetBytes(text);

    public static string Utf8(byte[] bytes) => Utf8Strict.GetString(bytes);

    internal static BigInteger LeToBig(ReadOnlySpan<byte> little) => new(little, isUnsigned: true, isBigEndian: false);

    internal static byte[] BigToLe(BigInteger value, int length)
    {
        byte[] little = value.ToByteArray(isUnsigned: true, isBigEndian: false);
        byte[] output = new byte[length];
        Array.Copy(little, output, Math.Min(little.Length, length));
        return output;
    }
}
