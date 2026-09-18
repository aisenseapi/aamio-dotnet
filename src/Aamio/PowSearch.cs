using System;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Numerics;
using System.Runtime.CompilerServices;

namespace Aamio;

/// <summary>
/// The proof of work search: sha256 over a fixed prefix and a decimal nonce,
/// with the prefix hashed once. What is left of it after its full 64-byte
/// blocks goes into one or two final blocks with each nonce, so a candidate
/// costs one compression, or two, instead of every block again. The search
/// only needs the leading zero bits, and no ceiling is above 32, so only the
/// first word of the digest is read.
///
/// .NET's own SHA256 answers each call through the operating system, and that
/// call costs more than the hashing: about a million candidates a second, and
/// 32 bits then takes longer than any inbox lives. The tests hold this against
/// SHA256.HashData for every length of the tail.
/// </summary>
internal sealed class PowSearch
{
    private static readonly uint[] K =
    {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    };

    private readonly uint[] _midstate;
    private readonly byte[] _tail;
    private readonly long _prefixLength;

    internal PowSearch(byte[] prefix)
    {
        uint[] h = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
        Span<uint> w = stackalloc uint[64];
        int full = prefix.Length / 64;
        for (int i = 0; i < full; i++)
        {
            Compress(h, prefix.AsSpan(i * 64, 64), w);
        }
        _midstate = h;
        _tail = prefix.AsSpan(full * 64).ToArray();
        _prefixLength = prefix.Length;
    }

    /// <summary>The leading zero bits of sha256(prefix + nonce in decimal), up to 32.</summary>
    // Optimized from the first call: the rate is timed over a quarter of a
    // second, and code the JIT has not optimized yet made it read half of
    // what the search does a moment later, which says no to work that fits.
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    internal int ZeroBits(long nonce, Span<byte> blocks, Span<uint> state, Span<uint> w)
    {
        _tail.CopyTo(blocks);
        Utf8Formatter.TryFormat(nonce, blocks.Slice(_tail.Length), out int digits);
        int length = _tail.Length + digits;
        int end = length + 9 <= 64 ? 64 : 128;
        blocks[length] = 0x80;
        blocks.Slice(length + 1, end - length - 9).Clear();
        BinaryPrimitives.WriteInt64BigEndian(blocks.Slice(end - 8, 8), (_prefixLength + digits) * 8);
        _midstate.CopyTo(state);
        Compress(state, blocks.Slice(0, 64), w);
        if (end == 128)
        {
            Compress(state, blocks.Slice(64, 64), w);
        }
        return BitOperations.LeadingZeroCount(state[0]);
    }

    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    private static void Compress(Span<uint> h, ReadOnlySpan<byte> block, Span<uint> w)
    {
        // The hot loop of every search. Pointers, so the JIT checks no bounds
        // sixty-four times a round; the tests hold the result against
        // SHA256.HashData for every length the last block can have.
        unsafe
        {
            fixed (uint* hp = h)
            fixed (byte* bp = block)
            fixed (uint* wp = w)
            fixed (uint* kp = K)
            {
                for (int i = 0; i < 16; i++)
                {
                    byte* q = bp + 4 * i;
                    wp[i] = (uint)(q[0] << 24 | q[1] << 16 | q[2] << 8 | q[3]);
                }
                for (int i = 16; i < 64; i++)
                {
                    uint x = wp[i - 15];
                    uint y = wp[i - 2];
                    uint s0 = BitOperations.RotateRight(x, 7) ^ BitOperations.RotateRight(x, 18) ^ (x >> 3);
                    uint s1 = BitOperations.RotateRight(y, 17) ^ BitOperations.RotateRight(y, 19) ^ (y >> 10);
                    wp[i] = wp[i - 16] + s0 + wp[i - 7] + s1;
                }
                uint a = hp[0], b = hp[1], c = hp[2], d = hp[3], e = hp[4], f = hp[5], g = hp[6], hh = hp[7];
                for (int i = 0; i < 64; i++)
                {
                    uint t1 = hh + (BitOperations.RotateRight(e, 6) ^ BitOperations.RotateRight(e, 11) ^ BitOperations.RotateRight(e, 25)) + ((e & f) ^ (~e & g)) + kp[i] + wp[i];
                    uint t2 = (BitOperations.RotateRight(a, 2) ^ BitOperations.RotateRight(a, 13) ^ BitOperations.RotateRight(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
                    hh = g;
                    g = f;
                    f = e;
                    e = d + t1;
                    d = c;
                    c = b;
                    b = a;
                    a = t1 + t2;
                }
                hp[0] += a;
                hp[1] += b;
                hp[2] += c;
                hp[3] += d;
                hp[4] += e;
                hp[5] += f;
                hp[6] += g;
                hp[7] += hh;
            }
        }
    }
}
