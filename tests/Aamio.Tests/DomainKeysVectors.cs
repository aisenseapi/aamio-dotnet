using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Aamio.Tests;

/// <summary>
/// The vectors every client that takes the format up shares, the same file
/// aamio-python keeps. Nothing here touches the network.
/// </summary>
internal static class DomainKeysVectors
{
    private static List<DomainKey> Entries(Dictionary<string, object?> row)
    {
        var found = new List<DomainKey>();
        foreach (object? each in (List<object?>)row["entries"]!)
        {
            var entry = (Dictionary<string, object?>)each!;
            found.Add(new DomainKey((string)entry["key"]!, entry.TryGetValue("name", out object? name) ? (string?)name : null));
        }
        return found;
    }

    internal static int Run(string file)
    {
        byte[] here = File.ReadAllBytes(file);
        var v = Json.Object(Encoding.UTF8.GetString(here))!;

        Check.Section("domain keys");
        string there = Path.Combine("..", "aamio-python", "tests", "domain_keys_vectors.json");
        if (File.Exists(there))
        {
            // Compared without what a checkout does to line breaks.
            string theirs = File.ReadAllText(there).Replace("\r\n", "\n");
            Check.Ok(theirs == Encoding.UTF8.GetString(here).Replace("\r\n", "\n"), "the vectors are the ones aamio-python keeps");
        }

        foreach (object? each in (List<object?>)v["documents"]!)
        {
            var row = (Dictionary<string, object?>)each!;
            byte[] raw = row.TryGetValue("text", out object? text) ? Encoding.UTF8.GetBytes((string)text!) : Convert.FromBase64String((string)row["b64"]!);
            bool valid = (bool)row["valid"]!;
            bool right;
            try
            {
                int count = DomainKeys.Parse(raw).Count;
                right = valid && count == Convert.ToInt32(row["keys"]);
            }
            catch (InvalidDomainKeysException)
            {
                right = !valid;
            }
            Check.Ok(right, "document: " + row["case"]);
        }
        foreach (object? each in (List<object?>)v["matches"]!)
        {
            var row = (Dictionary<string, object?>)each!;
            row.TryGetValue("name", out object? name);
            row.TryGetValue("document_sha256", out object? digest);
            DomainMatch found = DomainKeys.Match(Encoding.UTF8.GetBytes((string)row["text"]!), (string)row["key"]!, (string?)name);
            bool right = found.Status == (string)row["status"]!
                && (!row.TryGetValue("reason", out object? reason) || found.Reason == (string?)reason)
                && (!row.TryGetValue("matched_name", out object? matched) || found.MatchedName == (string?)matched)
                && found.DocumentSha256 == (string?)digest
                && found.SubjectSource == "supplied_key";
            Check.Ok(right, "match: " + row["case"]);
        }
        var domains = (Dictionary<string, object?>)v["domains"]!;
        foreach (object? each in (List<object?>)domains["valid"]!)
        {
            var pair = (List<object?>)each!;
            Check.Ok(DomainKeys.NormaliseDomain((string)pair[0]!) == (string)pair[1]!, "domain: " + pair[0]);
        }
        foreach (object? each in (List<object?>)domains["invalid"]!)
        {
            Check.Ok(DomainKeys.NormaliseDomain((string)each!) == null, "not a domain: " + Json.Write(each));
        }
        Check.Ok(DomainKeys.NormaliseDomain(null) == null, "null is no domain");
        Check.Ok(DomainKeys.Url("Example.ORG") == "https://example.org/.well-known/aamio-keys.json" && DomainKeys.Url("https://example.org") == null, "the address is built from a host alone");
        foreach (object? each in (List<object?>)v["generated"]!)
        {
            var row = (Dictionary<string, object?>)each!;
            Check.Ok(Encoding.UTF8.GetString(DomainKeys.Make(Entries(row))) == (string)row["text"]!, "generated: " + row["case"]);
        }
        foreach (object? each in (List<object?>)v["refused"]!)
        {
            var row = (Dictionary<string, object?>)each!;
            bool refused = false;
            try
            {
                DomainKeys.Make(Entries(row));
            }
            catch (InvalidDomainKeysException)
            {
                refused = true;
            }
            Check.Ok(refused, "refused: " + row["case"]);
        }
        DomainMatch invalid = DomainKeys.Match(Encoding.UTF8.GetBytes("{\"aamio_keys\":2,\"keys\":[],\"x\":\"secret text\"}"), "29VTeOqp8srcy1SyPZ3NtHy9XBnLf4h7D2LDrCzo7S4");
        Check.Ok(invalid.Reason == "invalid_document" && invalid.Detail == "unsupported_version", "an invalid document says why without its content");
        return Check.Done();
    }
}
