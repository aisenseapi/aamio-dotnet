using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Aamio;

/// <summary>No server gave an answer that could be read. That is not the same as a name without a record.</summary>
internal sealed class Unanswered : Exception
{
    internal Unanswered(string said) : base(said)
    {
    }
}

/// <summary>
/// The TXT records of one name, from the resolver this machine is set up with. The .NET base library has no such lookup.
///
/// Windows is asked through its own DnsQuery, which knows the machine's servers and policies. Everywhere else the question
/// goes to the servers in /etc/resolv.conf, over UDP and again over TCP when the answer did not fit. Only the name asked
/// for leaves the machine, and what comes back is a stranger's word until the caller has compared it with something.
/// </summary>
internal static class DnsTxt
{
    private const int Txt = 16;
    private const int Cname = 5;

    /// <summary>For one server, before the next is asked.</summary>
    private static readonly TimeSpan TryTime = TimeSpan.FromSeconds(3);

    /// <summary>For one name.</summary>
    private static readonly TimeSpan WholeTime = TimeSpan.FromSeconds(9);

    /// <summary>What each TXT record at name holds, its strings joined. A name with none, or that is an alias, has an empty list.</summary>
    internal static Task<List<string>> LookUpAsync(string name, CancellationToken cancel) =>
        OperatingSystem.IsWindows() ? WindowsAsync(name, cancel) : AskAsync(name, Servers("/etc/resolv.conf"), TryTime, WholeTime, cancel);

    /// <summary>As the C library does: three at most, and this machine itself when none is named.</summary>
    internal static List<IPEndPoint> Servers(string path)
    {
        var found = new List<IPEndPoint>();
        try
        {
            foreach (string line in File.ReadLines(path))
            {
                string[] words = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                if (words.Length > 1 && words[0] == "nameserver" && IPAddress.TryParse(words[1], out IPAddress? address))
                {
                    found.Add(new IPEndPoint(address, 53));
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // The same as a file that names none.
        }
        return found.Count == 0 ? new List<IPEndPoint> { new(IPAddress.Loopback, 53) } : found.Take(3).ToList();
    }

    /// <summary>The records of name from the first of these servers that answers, each tried twice.</summary>
    internal static async Task<List<string>> AskAsync(string name, IReadOnlyList<IPEndPoint> servers, TimeSpan each, TimeSpan all, CancellationToken cancel)
    {
        using var whole = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        whole.CancelAfter(all);
        string why = "no answer in time";
        foreach (IPEndPoint server in servers.Concat(servers))
        {
            using var one = CancellationTokenSource.CreateLinkedTokenSource(whole.Token);
            one.CancelAfter(each);
            try
            {
                return await AskOneAsync(name, server, one.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is Unanswered or SocketException or OperationCanceledException)
            {
                cancel.ThrowIfCancellationRequested();
                if (whole.IsCancellationRequested)
                {
                    break;
                }
                why = e is Unanswered ? e.Message : e is SocketException socket ? socket.SocketErrorCode.ToString() : why;
            }
        }
        throw new Unanswered(name + ": " + why);
    }

    private static async Task<List<string>> AskOneAsync(string name, IPEndPoint server, CancellationToken cancel)
    {
        // A number nobody can guess, and a socket that takes answers from that server alone.
        byte[] query = Query(name);
        using var socket = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(server, cancel).ConfigureAwait(false);
        await socket.SendAsync(query, SocketFlags.None, cancel).ConfigureAwait(false);
        byte[] space = new byte[65535];
        int size;
        do
        {
            // Another answer to this port, late or made up, is passed over and the real one waited for.
            size = await socket.ReceiveAsync(space, SocketFlags.None, cancel).ConfigureAwait(false);
        }
        while (size < 12 || space[0] != query[0] || space[1] != query[1]);
        bool cut = (space[2] & 0x02) != 0;
        return Records(cut ? await OverTcpAsync(query, server, cancel).ConfigureAwait(false) : space[..size], query);
    }

    private static byte[] Query(string name)
    {
        var query = new List<byte>(RandomNumberGenerator.GetBytes(2));
        query.AddRange(new byte[] { 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 });
        foreach (string label in name.Split('.'))
        {
            query.Add((byte)label.Length);
            query.AddRange(Encoding.ASCII.GetBytes(label));
        }
        query.AddRange(new byte[] { 0, 0, Txt, 0, 1 });
        return query.ToArray();
    }

    private static async Task<byte[]> OverTcpAsync(byte[] query, IPEndPoint server, CancellationToken cancel)
    {
        using var socket = new Socket(server.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(server, cancel).ConfigureAwait(false);
        byte[] sent = new byte[query.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(sent, (ushort)query.Length);
        query.CopyTo(sent, 2);
        await socket.SendAsync(sent, SocketFlags.None, cancel).ConfigureAwait(false);
        byte[] size = await ExactlyAsync(socket, 2, cancel).ConfigureAwait(false);
        return await ExactlyAsync(socket, BinaryPrimitives.ReadUInt16BigEndian(size), cancel).ConfigureAwait(false);
    }

    private static async Task<byte[]> ExactlyAsync(Socket socket, int size, CancellationToken cancel)
    {
        byte[] data = new byte[size];
        for (int held = 0; held < size;)
        {
            int more = await socket.ReceiveAsync(data.AsMemory(held), SocketFlags.None, cancel).ConfigureAwait(false);
            held += more > 0 ? more : throw new Unanswered("the answer was cut short");
        }
        return data;
    }

    /// <summary>The TXT records in one answer to this query, for the name asked about and no other.</summary>
    private static List<string> Records(byte[] answer, byte[] query)
    {
        var read = new Reading(answer);
        read.Skip(2);
        int flags = read.Number(), questions = read.Number(), answers = read.Number();
        if (answer[0] != query[0] || answer[1] != query[1] || (flags & 0x8000) == 0 || (flags & 0x7A00) != 0)
        {
            throw new Unanswered("the answer was not to this question");
        }
        if ((flags & 15) == 3)
        {
            return new List<string>();
        }
        if ((flags & 15) != 0)
        {
            throw new Unanswered("the name server answered code " + (flags & 15));
        }
        if (questions != 1 || answer.Length < query.Length || !Ascii.EqualsIgnoreCase(answer.AsSpan(12, query.Length - 12), query.AsSpan(12)))
        {
            throw new Unanswered("the answer was not to this question");
        }
        var asking = new Reading(query);
        asking.To(12);
        string asked = asking.Name();
        read.To(query.Length);
        var found = new List<string>();
        bool alias = false;
        for (int i = 0; i < answers; i++)
        {
            string owner = read.Name();
            int kind = read.Number(), group = read.Number();
            read.Skip(4);
            int size = read.Number(), start = read.At;
            read.Skip(size);
            if (group == 1 && owner == asked)
            {
                alias |= kind == Cname;
                if (kind == Txt)
                {
                    found.Add(Joined(answer.AsSpan(start, size)));
                }
            }
        }
        return alias ? new List<string>() : found;
    }

    /// <summary>One record's strings, joined: a record can hold several, and they are one value.</summary>
    private static string Joined(ReadOnlySpan<byte> data)
    {
        var joined = new StringBuilder();
        while (data.Length > 0)
        {
            int size = data[0];
            if (size >= data.Length)
            {
                throw new Unanswered("the answer was cut short");
            }
            joined.Append(Encoding.Latin1.GetString(data.Slice(1, size)));
            data = data[(1 + size)..];
        }
        return joined.ToString();
    }

    /// <summary>One answer and how far it is read. Nothing is read past its end.</summary>
    private sealed class Reading
    {
        private readonly byte[] _data;

        internal Reading(byte[] data)
        {
            _data = data;
        }

        internal int At { get; private set; }

        internal void To(int place)
        {
            At = place <= _data.Length ? place : throw new Unanswered("the answer was cut short");
        }

        internal void Skip(int count) => To(At + count);

        internal int Number() => Byte() << 8 | Byte();

        /// <summary>The name that starts here, in lower case. It can go on at another place in the answer, and what follows it starts here.</summary>
        internal string Name()
        {
            var labels = new List<string>();
            int after = -1;
            for (int jumps = 0; ;)
            {
                int size = Byte();
                if (size >= 0xC0)
                {
                    int place = (size & 0x3F) << 8 | Byte();
                    after = after < 0 ? At : after;
                    To(place);
                    if (++jumps > 20)
                    {
                        throw new Unanswered("the answer goes in a ring");
                    }
                }
                else if (size > 63 || labels.Count > 127)
                {
                    throw new Unanswered("the answer could not be read");
                }
                else if (size > 0)
                {
                    Skip(size);
                    labels.Add(Encoding.Latin1.GetString(_data, At - size, size).ToLowerInvariant());
                }
                else
                {
                    To(after < 0 ? At : after);
                    return string.Join('.', labels);
                }
            }
        }

        private int Byte()
        {
            Skip(1);
            return _data[At - 1];
        }
    }

    /// <summary>
    /// Windows' own call takes no time limit from its caller, so it is left when the time is up. It then ends by itself, on
    /// a thread that keeps no program from ending.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static async Task<List<string>> WindowsAsync(string name, CancellationToken cancel)
    {
        Task<List<string>?> asked = Task.Factory.StartNew(() => FromWindows(name), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        try
        {
            return await asked.WaitAsync(WholeTime, cancel).ConfigureAwait(false) ?? throw new Unanswered(name);
        }
        catch (TimeoutException)
        {
            throw new Unanswered(name + ": no answer in time");
        }
    }

    /// <summary>The records Windows finds, and null when it had no answer.</summary>
    [SupportedOSPlatform("windows")]
    private static List<string>? FromWindows(string name)
    {
        // 0x1000 is the name as it stands, with no suffix of this machine's put after it.
        int status = DnsQuery(name, Txt, 0x1000, IntPtr.Zero, out IntPtr first, IntPtr.Zero);
        try
        {
            // 9003 is no such name, and 9501 a name with no such record.
            return status is 9003 or 9501 ? new List<string>() : status == 0 ? Listed(first, name) : null;
        }
        finally
        {
            if (first != IntPtr.Zero)
            {
                DnsRecordListFree(first, 1);
            }
        }
    }

    /// <summary>What every record in Windows' list begins with, DNS_RECORDW in windns.h. What the record holds comes after it.</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct WindowsRecord
    {
        internal IntPtr Next;
        internal IntPtr Name;
        internal ushort Kind;
        internal ushort Length;
        internal uint Flags;
        internal uint Ttl;
        internal uint Reserved;
    }

    /// <summary>The TXT records for name in Windows' list. It holds the other parts of an answer too, and an alias it went through.</summary>
    internal static List<string> Listed(IntPtr first, string name)
    {
        var found = new List<string>();
        bool alias = false;
        for (IntPtr at = first; at != IntPtr.Zero;)
        {
            var record = Marshal.PtrToStructure<WindowsRecord>(at);
            string owner = (Marshal.PtrToStringUni(record.Name) ?? "").TrimEnd('.');
            // The low two bits say which part: 1 is the answer itself.
            if ((record.Flags & 3) == 1 && owner.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                alias |= record.Kind == Cname;
                if (record.Kind == Txt)
                {
                    // How many strings, and then a pointer to each.
                    IntPtr held = at + Marshal.SizeOf<WindowsRecord>();
                    found.Add(string.Concat(Enumerable.Range(1, Marshal.ReadInt32(held)).Select(i => Marshal.PtrToStringUni(Marshal.ReadIntPtr(held, i * IntPtr.Size)))));
                }
            }
            at = record.Next;
        }
        return alias ? new List<string>() : found;
    }

    [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern int DnsQuery(string name, ushort kind, uint options, IntPtr extra, out IntPtr results, IntPtr reserved);

    [DllImport("dnsapi.dll", ExactSpelling = true)]
    private static extern void DnsRecordListFree(IntPtr list, int how);
}
