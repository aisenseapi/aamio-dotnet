using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace Aamio;

/// <summary>
/// What a client can say about a receipt. LocalHashesMatch is null when the
/// receipt counts more messages than the client holds, which is a receipt
/// taken later, not a failure. Fewer messages than were seen here is a mismatch.
/// </summary>
public sealed record ReceiptCheck(bool RootAddsUp, bool CommitmentMatches, bool? LocalHashesMatch);

/// <summary>
/// What GET /{w}/receipt answers: hashes, times, keys and one root, no
/// content. A client checks it on its own: whether the lines hash to the root
/// it claims, whether the commitment is that root in the sha256: form, and,
/// given the hashes this process saw, whether they agree.
/// </summary>
public static class Receipt
{
    /// <summary>The root recomputed: sha256 of the lines "seq&lt;TAB&gt;at&lt;TAB&gt;sha256&lt;TAB&gt;from-or-dash&lt;LF&gt;" in seq order.</summary>
    public static string Root(IEnumerable messages)
    {
        var lines = new StringBuilder();
        foreach (IDictionary m in Sorted(messages))
        {
            string signer = m["from"] is string s && s.Length > 0 ? s : "-";
            lines.Append(Number(m["seq"]).ToString(CultureInfo.InvariantCulture)).Append('\t')
                .Append(Number(m["at"]).ToString(CultureInfo.InvariantCulture)).Append('\t')
                .Append(Convert.ToString(m["sha256"], CultureInfo.InvariantCulture)).Append('\t')
                .Append(signer).Append('\n');
        }
        return Codec.Sha256Hex(lines.ToString());
    }

    /// <summary>Recomputes and compares. localHashes may be null.</summary>
    public static ReceiptCheck Verify(IDictionary receipt, IReadOnlyList<string>? localHashes)
    {
        IEnumerable messages = receipt["messages"] as IEnumerable ?? Array.Empty<object>();
        if (messages is string)
        {
            messages = Array.Empty<object>();
        }
        string claimed = Convert.ToString(receipt["root"], CultureInfo.InvariantCulture) ?? "";
        bool rootAddsUp = CryptographicOperations.FixedTimeEquals(Codec.Utf8(Root(messages)), Codec.Utf8(claimed));
        bool commitmentMatches = ("sha256:" + claimed).Equals(receipt["commitment"] as string, StringComparison.Ordinal);
        bool? local = null;
        List<IDictionary> sorted = Sorted(messages);
        if (localHashes != null && sorted.Count < localHashes.Count)
        {
            local = false;
        }
        else if (localHashes != null && sorted.Count == localHashes.Count)
        {
            bool match = true;
            for (int i = 0; i < sorted.Count; i++)
            {
                if (!localHashes[i].Equals(sorted[i]["sha256"] as string, StringComparison.Ordinal))
                {
                    match = false;
                    break;
                }
            }
            local = match;
        }
        return new ReceiptCheck(rootAddsUp, commitmentMatches, local);
    }

    private static List<IDictionary> Sorted(IEnumerable messages) =>
        messages.OfType<IDictionary>().OrderBy(m => Number(m["seq"])).ToList();

    /// <summary>A number from the receipt, and 0 for anything else, as the other clients read it.</summary>
    private static long Number(object? v) => v switch
    {
        long l => l,
        int i => i,
        short s => s,
        double d => (long)d,
        float f => (long)f,
        decimal m => (long)m,
        _ => 0,
    };
}
