using System;
using System.Numerics;
using System.Security.Cryptography;

namespace Aamio;

/// <summary>
/// crypto_box the NaCl way: the X25519 agreement comes from BouncyCastle, and
/// HSalsa20, XSalsa20 and Poly1305, which .NET does not have, are here, as in
/// the JVM client. A box sealed by libsodium, PyNaCl, TweetNaCl or
/// golang.org/x/crypto opens here, and the other way round; the shared vectors
/// prove it.
/// </summary>
internal static class Nacl
{
    private static readonly uint[] Sigma = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
    private static readonly BigInteger P1305 = BigInteger.Pow(2, 130) - 5;
    private static readonly BigInteger Clamp = BigInteger.Parse("0ffffffc0ffffffc0ffffffc0fffffff", System.Globalization.NumberStyles.HexNumber, System.Globalization.CultureInfo.InvariantCulture);
    private static readonly BigInteger Mask128 = (BigInteger.One << 128) - 1;

    private static uint Load(ReadOnlySpan<byte> b, int i) => (uint)(b[i] | b[i + 1] << 8 | b[i + 2] << 16 | b[i + 3] << 24);

    private static void Store(Span<byte> b, int i, uint v)
    {
        b[i] = (byte)v;
        b[i + 1] = (byte)(v >> 8);
        b[i + 2] = (byte)(v >> 16);
        b[i + 3] = (byte)(v >> 24);
    }

    private static uint Rotl(uint v, int c) => (v << c) | (v >> (32 - c));

    private static uint[] State(ReadOnlySpan<byte> key, uint n0, uint n1, uint n2, uint n3) => new[]
    {
        Sigma[0], Load(key, 0), Load(key, 4), Load(key, 8),
        Load(key, 12), Sigma[1], n0, n1,
        n2, n3, Sigma[2], Load(key, 16),
        Load(key, 20), Load(key, 24), Load(key, 28), Sigma[3],
    };

    /// <summary>The 20 Salsa20 rounds over a state, without the feed-forward.</summary>
    private static uint[] Rounds(uint[] input)
    {
        uint[] x = (uint[])input.Clone();
        for (int i = 0; i < 20; i += 2)
        {
            x[4] ^= Rotl(x[0] + x[12], 7);
            x[8] ^= Rotl(x[4] + x[0], 9);
            x[12] ^= Rotl(x[8] + x[4], 13);
            x[0] ^= Rotl(x[12] + x[8], 18);
            x[9] ^= Rotl(x[5] + x[1], 7);
            x[13] ^= Rotl(x[9] + x[5], 9);
            x[1] ^= Rotl(x[13] + x[9], 13);
            x[5] ^= Rotl(x[1] + x[13], 18);
            x[14] ^= Rotl(x[10] + x[6], 7);
            x[2] ^= Rotl(x[14] + x[10], 9);
            x[6] ^= Rotl(x[2] + x[14], 13);
            x[10] ^= Rotl(x[6] + x[2], 18);
            x[3] ^= Rotl(x[15] + x[11], 7);
            x[7] ^= Rotl(x[3] + x[15], 9);
            x[11] ^= Rotl(x[7] + x[3], 13);
            x[15] ^= Rotl(x[11] + x[7], 18);
            x[1] ^= Rotl(x[0] + x[3], 7);
            x[2] ^= Rotl(x[1] + x[0], 9);
            x[3] ^= Rotl(x[2] + x[1], 13);
            x[0] ^= Rotl(x[3] + x[2], 18);
            x[6] ^= Rotl(x[5] + x[4], 7);
            x[7] ^= Rotl(x[6] + x[5], 9);
            x[4] ^= Rotl(x[7] + x[6], 13);
            x[5] ^= Rotl(x[4] + x[7], 18);
            x[11] ^= Rotl(x[10] + x[9], 7);
            x[8] ^= Rotl(x[11] + x[10], 9);
            x[9] ^= Rotl(x[8] + x[11], 13);
            x[10] ^= Rotl(x[9] + x[8], 18);
            x[12] ^= Rotl(x[15] + x[14], 7);
            x[13] ^= Rotl(x[12] + x[15], 9);
            x[14] ^= Rotl(x[13] + x[12], 13);
            x[15] ^= Rotl(x[14] + x[13], 18);
        }
        return x;
    }

    /// <summary>HSalsa20: a 32-byte key and 16 bytes of input to a 32-byte key.</summary>
    internal static byte[] HSalsa20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> in16)
    {
        uint[] x = Rounds(State(key, Load(in16, 0), Load(in16, 4), Load(in16, 8), Load(in16, 12)));
        int[] pick = { 0, 5, 10, 15, 6, 7, 8, 9 };
        byte[] output = new byte[32];
        for (int i = 0; i < 8; i++)
        {
            Store(output, 4 * i, x[pick[i]]);
        }
        return output;
    }

    /// <summary>The XSalsa20 keystream for a key and a 24-byte nonce, from block 0.</summary>
    internal static byte[] XSalsa20(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce24, int length)
    {
        byte[] sub = HSalsa20(key, nonce24.Slice(0, 16));
        uint n0 = Load(nonce24, 16);
        uint n1 = Load(nonce24, 20);
        byte[] output = new byte[length];
        byte[] block = new byte[64];
        ulong counter = 0;
        for (int off = 0; off < length; off += 64)
        {
            uint[] input = State(sub, n0, n1, (uint)counter, (uint)(counter >> 32));
            uint[] x = Rounds(input);
            for (int i = 0; i < 16; i++)
            {
                Store(block, 4 * i, x[i] + input[i]);
            }
            Array.Copy(block, 0, output, off, Math.Min(64, length - off));
            counter++;
        }
        return output;
    }

    /// <summary>crypto_box_beforenm: the shared X25519 secret to the box key.</summary>
    internal static byte[] BeforeNm(byte[] shared) => HSalsa20(shared, new byte[16]);

    /// <summary>crypto_secretbox: tag then ciphertext.</summary>
    internal static byte[] Secretbox(byte[] key, byte[] nonce, byte[] plaintext)
    {
        byte[] stream = XSalsa20(key, nonce, 32 + plaintext.Length);
        byte[] ct = new byte[plaintext.Length];
        for (int i = 0; i < ct.Length; i++)
        {
            ct[i] = (byte)(plaintext[i] ^ stream[32 + i]);
        }
        byte[] tag = Poly1305(stream.AsSpan(0, 32), ct);
        byte[] output = new byte[16 + ct.Length];
        tag.CopyTo(output, 0);
        ct.CopyTo(output, 16);
        return output;
    }

    /// <summary>crypto_secretbox_open: the plaintext, or null when the tag does not match.</summary>
    internal static byte[]? SecretboxOpen(byte[] key, byte[] nonce, byte[] boxed)
    {
        if (boxed.Length < 16)
        {
            return null;
        }
        byte[] ct = boxed.AsSpan(16).ToArray();
        byte[] stream = XSalsa20(key, nonce, 32 + ct.Length);
        byte[] tag = Poly1305(stream.AsSpan(0, 32), ct);
        if (!CryptographicOperations.FixedTimeEquals(tag, boxed.AsSpan(0, 16)))
        {
            return null;
        }
        byte[] plain = new byte[ct.Length];
        for (int i = 0; i < ct.Length; i++)
        {
            plain[i] = (byte)(ct[i] ^ stream[32 + i]);
        }
        return plain;
    }

    /// <summary>Poly1305 over a message with a one-time 32-byte key.</summary>
    internal static byte[] Poly1305(ReadOnlySpan<byte> key32, byte[] message)
    {
        BigInteger r = Codec.LeToBig(key32.Slice(0, 16)) & Clamp;
        BigInteger s = Codec.LeToBig(key32.Slice(16, 16));
        BigInteger acc = BigInteger.Zero;
        for (int off = 0; off < message.Length; off += 16)
        {
            int len = Math.Min(16, message.Length - off);
            byte[] block = new byte[len + 1];
            Array.Copy(message, off, block, 0, len);
            block[len] = 1;
            acc = (acc + Codec.LeToBig(block)) * r % P1305;
        }
        return Codec.BigToLe((acc + s) & Mask128, 16);
    }
}
