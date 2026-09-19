using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Numerics;
using System.Reflection;
using System.Text;

namespace Aamio;

/// <summary>
/// The little JSON this client needs, so that what it signs is exactly what it
/// writes. Objects become <c>Dictionary&lt;string, object?&gt;</c> in the order
/// they arrived, arrays <c>List&lt;object?&gt;</c>, integers <c>long</c> (or
/// <c>BigInteger</c> past it), other numbers <c>double</c>, and null stays
/// null. Write() is compact in insertion order, which is what goes on the wire
/// and gets signed; Canonical() is the form a gate_hash is taken over: keys
/// sorted by their UTF-8 bytes at every level, no whitespace, integers as
/// integers, strings escaped only where JSON requires it.
/// </summary>
public static class Json
{
    public static object? Parse(string text)
    {
        var p = new Parser(text);
        p.Skip();
        object? value = p.Value();
        p.Skip();
        if (p.Pos != text.Length)
        {
            throw p.Err("trailing characters");
        }
        return value;
    }

    /// <summary>Parse() when the text must be an object; null when it is not JSON or not an object.</summary>
    public static Dictionary<string, object?>? Object(string? text)
    {
        if (text == null)
        {
            return null;
        }
        try
        {
            return Parse(text) as Dictionary<string, object?>;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    /// <summary>
    /// Compact JSON in insertion order. Takes dictionaries, lists and arrays,
    /// strings, numbers, booleans and null, and any other object by its public
    /// properties in declaration order, so <c>new { hello = "world" }</c> works.
    /// </summary>
    public static string Write(object? value)
    {
        var output = new StringBuilder();
        Emit(output, value, false);
        return output.ToString();
    }

    public static string Canonical(object? value)
    {
        var output = new StringBuilder();
        Emit(output, value, true);
        return output.ToString();
    }

    private static void Emit(StringBuilder output, object? v, bool canonical)
    {
        switch (v)
        {
            case null:
                output.Append("null");
                return;
            case bool b:
                output.Append(b ? "true" : "false");
                return;
            case string s:
                Quote(output, s);
                return;
            case char c:
                Quote(output, c.ToString());
                return;
            case sbyte or byte or short or ushort or int or uint or long or ulong or BigInteger:
                output.Append(Convert.ToString(v, CultureInfo.InvariantCulture));
                return;
            case float or double or decimal:
                output.Append(Number(Convert.ToDouble(v, CultureInfo.InvariantCulture)));
                return;
            case IDictionary map:
                var entries = new List<KeyValuePair<string, object?>>();
                foreach (DictionaryEntry e in map)
                {
                    entries.Add(new KeyValuePair<string, object?>(Convert.ToString(e.Key, CultureInfo.InvariantCulture) ?? "", e.Value));
                }
                Members(output, entries, canonical);
                return;
            case IEnumerable items:
                output.Append('[');
                bool first = true;
                foreach (object? item in items)
                {
                    if (!first)
                    {
                        output.Append(',');
                    }
                    first = false;
                    Emit(output, item, canonical);
                }
                output.Append(']');
                return;
            default:
                var properties = new List<KeyValuePair<string, object?>>();
                foreach (PropertyInfo property in v.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
                {
                    if (property.CanRead && property.GetIndexParameters().Length == 0)
                    {
                        properties.Add(new KeyValuePair<string, object?>(property.Name, property.GetValue(v)));
                    }
                }
                Members(output, properties, canonical);
                return;
        }
    }

    private static void Members(StringBuilder output, List<KeyValuePair<string, object?>> entries, bool canonical)
    {
        if (canonical)
        {
            entries.Sort((a, b) => CompareUtf8(a.Key, b.Key));
        }
        output.Append('{');
        bool first = true;
        foreach (var e in entries)
        {
            if (!first)
            {
                output.Append(',');
            }
            first = false;
            Quote(output, e.Key);
            output.Append(':');
            Emit(output, e.Value, canonical);
        }
        output.Append('}');
    }

    private static string Number(double d)
    {
        if (double.IsNaN(d) || double.IsInfinity(d))
        {
            throw new ArgumentException("not a JSON number: " + d.ToString(CultureInfo.InvariantCulture));
        }
        if (d == Math.Round(d) && Math.Abs(d) < 9.0e18)
        {
            return ((long)d).ToString(CultureInfo.InvariantCulture);
        }
        return d.ToString("R", CultureInfo.InvariantCulture);
    }

    /// <summary>Escapes only what JSON requires: the quote, the backslash and control characters below 0x20. "/" and U+2028 stay raw.</summary>
    private static void Quote(StringBuilder output, string s)
    {
        output.Append('"');
        foreach (char c in s)
        {
            switch (c)
            {
                case '"':
                    output.Append("\\\"");
                    break;
                case '\\':
                    output.Append("\\\\");
                    break;
                case '\n':
                    output.Append("\\n");
                    break;
                case '\r':
                    output.Append("\\r");
                    break;
                case '\t':
                    output.Append("\\t");
                    break;
                case '\b':
                    output.Append("\\b");
                    break;
                case '\f':
                    output.Append("\\f");
                    break;
                default:
                    if (c < 0x20)
                    {
                        output.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        output.Append(c);
                    }
                    break;
            }
        }
        output.Append('"');
    }

    /// <summary>Orders keys by their UTF-8 bytes, as the other clients do, and not by UTF-16 code unit.</summary>
    private static int CompareUtf8(string a, string b) => Codec.Utf8(a).AsSpan().SequenceCompareTo(Codec.Utf8(b));

    private sealed class Parser
    {
        private readonly string _s;
        private int _depth;
        public int Pos;

        public Parser(string s)
        {
            _s = s;
        }

        public void Skip()
        {
            while (Pos < _s.Length && " \t\n\r".IndexOf(_s[Pos]) >= 0)
            {
                Pos++;
            }
        }

        public object? Value()
        {
            bool container = Peek() is '{' or '[';
            if (!container)
            {
                return ReadValue();
            }
            // A message can be deeper than the process stack. Reject it while
            // it can still be returned as text by Object's FormatException path.
            if (_depth >= 128)
            {
                throw Err("nested too deep");
            }
            _depth++;
            try
            {
                return ReadValue();
            }
            finally
            {
                _depth--;
            }
        }

        private object? ReadValue()
        {
            char c = Peek();
            switch (c)
            {
                case '{':
                    return ObjectValue();
                case '[':
                    return ArrayValue();
                case '"':
                    return StringValue();
                case 't':
                    Expect("true");
                    return true;
                case 'f':
                    Expect("false");
                    return false;
                case 'n':
                    Expect("null");
                    return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9'))
                    {
                        return NumberValue();
                    }
                    throw Err("unexpected character '" + c + "'");
            }
        }

        private Dictionary<string, object?> ObjectValue()
        {
            var m = new Dictionary<string, object?>();
            Pos++;
            Skip();
            if (Peek() == '}')
            {
                Pos++;
                return m;
            }
            while (true)
            {
                Skip();
                if (Peek() != '"')
                {
                    throw Err("expected a key");
                }
                string key = StringValue();
                Skip();
                if (Peek() != ':')
                {
                    throw Err("expected ':'");
                }
                Pos++;
                Skip();
                m[key] = Value();
                Skip();
                char c = Peek();
                Pos++;
                if (c == '}')
                {
                    return m;
                }
                if (c != ',')
                {
                    throw Err("expected ',' or '}'");
                }
            }
        }

        private List<object?> ArrayValue()
        {
            var list = new List<object?>();
            Pos++;
            Skip();
            if (Peek() == ']')
            {
                Pos++;
                return list;
            }
            while (true)
            {
                Skip();
                list.Add(Value());
                Skip();
                char c = Peek();
                Pos++;
                if (c == ']')
                {
                    return list;
                }
                if (c != ',')
                {
                    throw Err("expected ',' or ']'");
                }
            }
        }

        private string StringValue()
        {
            Pos++;
            var sb = new StringBuilder();
            while (true)
            {
                if (Pos >= _s.Length)
                {
                    throw Err("unterminated string");
                }
                char c = _s[Pos++];
                if (c == '"')
                {
                    return sb.ToString();
                }
                if (c == '\\')
                {
                    if (Pos >= _s.Length)
                    {
                        throw Err("unterminated escape");
                    }
                    char e = _s[Pos++];
                    switch (e)
                    {
                        case '"':
                            sb.Append('"');
                            break;
                        case '\\':
                            sb.Append('\\');
                            break;
                        case '/':
                            sb.Append('/');
                            break;
                        case 'b':
                            sb.Append('\b');
                            break;
                        case 'f':
                            sb.Append('\f');
                            break;
                        case 'n':
                            sb.Append('\n');
                            break;
                        case 'r':
                            sb.Append('\r');
                            break;
                        case 't':
                            sb.Append('\t');
                            break;
                        case 'u':
                            if (Pos + 4 > _s.Length || !int.TryParse(_s.AsSpan(Pos, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out int code))
                            {
                                throw Err("bad unicode escape");
                            }
                            sb.Append((char)code);
                            Pos += 4;
                            break;
                        default:
                            throw Err("bad escape");
                    }
                }
                else if (c < 0x20)
                {
                    throw Err("control character in string");
                }
                else
                {
                    sb.Append(c);
                }
            }
        }

        private object NumberValue()
        {
            int start = Pos;
            bool integral = true;
            if (_s[Pos] == '-')
            {
                Pos++;
            }
            Digits();
            if (Pos < _s.Length && _s[Pos] == '.')
            {
                integral = false;
                Pos++;
                Digits();
            }
            if (Pos < _s.Length && (_s[Pos] == 'e' || _s[Pos] == 'E'))
            {
                integral = false;
                Pos++;
                if (Pos < _s.Length && (_s[Pos] == '+' || _s[Pos] == '-'))
                {
                    Pos++;
                }
                Digits();
            }
            string t = _s.Substring(start, Pos - start);
            if (integral)
            {
                if (long.TryParse(t, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out long l))
                {
                    return l;
                }
                if (BigInteger.TryParse(t, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out BigInteger big))
                {
                    return big;
                }
            }
            else if (double.TryParse(t, NumberStyles.Float, CultureInfo.InvariantCulture, out double d))
            {
                return d;
            }
            throw Err("bad number " + t);
        }

        private void Digits()
        {
            while (Pos < _s.Length && _s[Pos] >= '0' && _s[Pos] <= '9')
            {
                Pos++;
            }
        }

        private char Peek()
        {
            if (Pos >= _s.Length)
            {
                throw Err("unexpected end");
            }
            return _s[Pos];
        }

        private void Expect(string word)
        {
            if (string.CompareOrdinal(_s, Pos, word, 0, word.Length) != 0)
            {
                throw Err("expected " + word);
            }
            Pos += word.Length;
        }

        public FormatException Err(string what) => new("JSON: " + what + " at " + Pos);
    }
}
