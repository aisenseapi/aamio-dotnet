using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Aamio.Tests;

/// <summary>
/// A publisher's signature against the vectors every client that takes the format
/// up shares, the same file aamio-python keeps. Nothing here touches the network.
/// </summary>
internal static class SignVectors
{
    private static List<Dictionary<string, object?>> Rows(Dictionary<string, object?> held, string name)
    {
        var rows = new List<Dictionary<string, object?>>();
        foreach (object? each in (List<object?>)held[name]!)
        {
            rows.Add((Dictionary<string, object?>)each!);
        }
        return rows;
    }

    private static SignedRecord Record(object? held)
    {
        var row = (Dictionary<string, object?>)held!;
        return new SignedRecord((string)row["kind"]!, row.GetValueOrDefault("name") as string, row.GetValueOrDefault("url") as string, Convert.ToInt64(row["size"]), (string)row["sha256"]!);
    }

    private static byte[] KeyFile(Dictionary<string, object?> row)
    {
        if (row.TryGetValue("keys_b64", out object? encoded))
        {
            return Convert.FromBase64String((string)encoded!);
        }
        string text = (string)row["keys"]!;
        return Encoding.UTF8.GetBytes(row.TryGetValue("keys_padded_to", out object? length) ? text.PadRight(Convert.ToInt32(length)) : text);
    }

    private static bool Refuses(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }

    internal static int Run(string file)
    {
        byte[] here = File.ReadAllBytes(file);
        var v = Json.Object(Encoding.UTF8.GetString(here))!;

        Check.Section("a publisher's signature");
        string there = Path.Combine("..", "aamio-python", "tests", "sign_vectors.json");
        if (File.Exists(there))
        {
            // Compared without what a checkout does to line breaks.
            string theirs = File.ReadAllText(there).Replace("\r\n", "\n");
            Check.Ok(theirs == Encoding.UTF8.GetString(here).Replace("\r\n", "\n"), "the vectors are the ones aamio-python keeps");
        }
        Check.Ok(PublisherSignature.Path == (string)v["path"]!, "the key list has the shared address");

        foreach (Dictionary<string, object?> row in Rows(v, "publishers"))
        {
            Keys publisher = Keys.FromSeedHex((string)row["seed"]!);
            Check.Ok(publisher.PublicKey == (string)row["key"]! && PublisherSignature.KeyId(publisher.PublicKey) == (string)row["kid"]!, "fingerprint: " + row["case"]);
        }
        foreach (Dictionary<string, object?> row in Rows(v, "key_files"))
        {
            string[] keys = ((List<object?>)row["keys"]!).ConvertAll(key => (string)key!).ToArray();
            Check.Ok(Encoding.UTF8.GetString(PublisherSignature.KeyFile(keys)) == (string)row["text"]!, "key list: " + row["case"]);
        }
        foreach (Dictionary<string, object?> row in Rows(v, "signed"))
        {
            Keys publisher = Keys.FromSeedHex((string)row["seed"]!);
            SignedRecord record = Record(row["record"]);
            string signature = PublisherSignature.Sign(publisher, record);
            Check.Ok(signature == (string)row["token"]!, "signed, byte for byte: " + row["case"]);
            SignatureCheck found = PublisherSignature.Verify(signature, record, PublisherSignature.KeyFile(publisher.PublicKey));
            Check.Ok(found.Status == "verified" && found.Signed == record, "and verified: " + row["case"]);
        }

        string kid = (string)Rows(v, "publishers")[1]["kid"]!;
        foreach (Dictionary<string, object?> row in Rows(v, "checks"))
        {
            SignatureCheck found = PublisherSignature.Verify((string)row["token"]!, Record(row["record"]), KeyFile(row), row.GetValueOrDefault("kid") as string);
            string? reason = row.GetValueOrDefault("reason") as string;
            bool right = found.Status == (string)row["status"]! && found.Reason == reason
                // Only a signature that was good has a signed record to show, and only a name or an address can differ with the content intact.
                && (found.Signed != null) == (reason is null or "content_differs" or "name_differs" or "url_differs" or "kind_differs" or "other_content")
                && found.ContentMatches == (reason is null or "name_differs" or "url_differs" or "kind_differs")
                && (reason != null || found.KeyId == kid);
            Check.Ok(right, "check: " + row["case"] + (right ? "" : ", said " + found));
        }

        var names = (Dictionary<string, object?>)v["names"]!;
        var urls = (Dictionary<string, object?>)v["urls"]!;
        foreach (bool valid in new[] { true, false })
        {
            string list = valid ? "valid" : "invalid";
            foreach (object? each in (List<object?>)names[list]!)
            {
                string written = Json.Write(each);
                Check.Ok(PublisherSignature.ValidName((string)each!) == valid, list + " name: " + (written.Length > 60 ? written.Substring(0, 60) + " and on" : written));
            }
            foreach (object? each in (List<object?>)urls[list]!)
            {
                string written = Json.Write(each);
                Check.Ok(PublisherSignature.ValidUrl((string)each!) == valid, list + " address: " + (written.Length > 60 ? written.Substring(0, 60) + " and on" : written));
            }
        }

        Check.Section("what a program gives it");
        byte[] content = Encoding.UTF8.GetBytes("abc");
        Keys me = Keys.FromSeedHex((string)Rows(v, "publishers")[1]["seed"]!);
        byte[] listed = PublisherSignature.KeyFile(me.PublicKey);
        SignedRecord addon = SignedRecord.File("addon.zip", content);
        SignedRecord page = SignedRecord.Page("https://publisher.example/news", content);
        Check.Ok(addon == Record(Rows(v, "signed")[0]["record"]), "a record made from bytes is the shared one");
        Check.Ok(addon == SignedRecord.File("addon.zip", new MemoryStream(content)) && page == SignedRecord.Page(page.Url!, new MemoryStream(content)), "a stream gives the same record as the bytes");
        byte[] large = new byte[300_000];
        new Random(7).NextBytes(large);
        Check.Ok(SignedRecord.File("a", new MemoryStream(large)) == SignedRecord.File("a", large), "also when it is longer than one read");
        Check.Ok(PublisherSignature.Verify(PublisherSignature.Sign(me, page), page, listed).Status == "verified", "a page is signed and verified");
        Check.Ok(PublisherSignature.Verify(null, addon, listed).Reason == "invalid_signature_file" && PublisherSignature.Verify("a.b.c", addon, listed).Status == "invalid", "no signature and a short one are answers and not exceptions");
        Check.Ok(PublisherSignature.Verify(PublisherSignature.Sign(me, addon), addon with { Url = page.Url }, listed).Reason == "invalid_record", "a record with a name and an address is refused");
        Check.Ok(PublisherSignature.Verify(PublisherSignature.Sign(me, addon), addon with { Kind = "text" }, listed).Reason == "invalid_record", "so is one of an unknown kind");
        Check.Ok(Refuses(() => PublisherSignature.Sign(me, addon with { Name = "../addon.zip" })) && Refuses(() => PublisherSignature.Sign(me, addon with { Size = -1 }))
            && Refuses(() => PublisherSignature.Sign(me, addon with { Sha256 = addon.Sha256.ToUpperInvariant() })) && Refuses(() => PublisherSignature.Sign(me, SignedRecord.File("a\ud800", content))), "nothing is signed that a reader would refuse");
        Check.Ok(Refuses(() => PublisherSignature.KeyFile("not a key")) && Refuses(() => PublisherSignature.KeyId(me.PublicKey + "=")), "a key list takes nothing but public keys");
        Check.Ok(PublisherSignature.Url("Example.ORG") == "https://example.org/.well-known/aamio-signing-keys.json", "the key list is read from a host alone");
        Check.Ok(PublisherSignature.Url("https://example.org") == null && PublisherSignature.Url("printer.local") == null && PublisherSignature.Url(null) == null, "an address, a name on the local network and nothing are no host");

        // The runtime decides whether it can put a name together. This runner is built without the tables for it unless
        // it is started with --runtimeconfig, and then both ways of writing the name have to give one record.
        string composed = "H\u00e5kon.txt", apart = "Ha\u030akon.txt";
        bool tables = apart.Normalize(NormalizationForm.FormC) == composed;
        Check.Ok(SignedRecord.File(apart, content) == SignedRecord.File(tables ? composed : apart, content), tables ? "a name from a Mac and from Windows is one name" : "without globalization a name is taken as it is");
        return Check.Done();
    }
}
