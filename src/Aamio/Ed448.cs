using System;
using System.Numerics;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Aamio;

/// <summary>
/// Ed448 signatures checked and never made, as RFC 8032 has them, and the hash that goes with them. The signed guide has
/// such signatures, and nothing else in aamio does.
/// </summary>
internal static class Ed448
{
    private const int KeyBytes = 57;
    internal const int SignatureBytes = 114;

    private static readonly BigInteger P = BigInteger.Pow(2, 448) - BigInteger.Pow(2, 224) - 1;

    /// <summary>Whether signature, 114 bytes, is the Ed448 signature of message by the key public, 57 bytes.</summary>
    internal static bool Verify(byte[] key, byte[] message, byte[] signature)
    {
        if (key.Length != KeyBytes || signature.Length != SignatureBytes || !Usable(key) || !Usable(signature.AsSpan(0, KeyBytes)))
        {
            return false;
        }
        try
        {
            var signer = new Ed448Signer(Array.Empty<byte>());
            signer.Init(false, new Ed448PublicKeyParameters(key));
            signer.BlockUpdate(message, 0, message.Length);
            return signer.VerifySignature(signature);
        }
        catch (ArgumentException)
        {
            // Not a point on the curve, so not a key.
            return false;
        }
    }

    /// <summary>
    /// False for the four points of small order, whose y is 0, 1 or -1, and for a y past the field. BouncyCastle takes a
    /// first half that is one of the four, and every other client of aamio refuses it.
    /// </summary>
    private static bool Usable(ReadOnlySpan<byte> point)
    {
        BigInteger y = Codec.LeToBig(point[..(KeyBytes - 1)]);
        return y > 1 && y < P - 1;
    }

    /// <summary>SHAKE256 with 32 bytes out, in lowercase hex.</summary>
    internal static string Shake256Hex(byte[] data)
    {
        var digest = new ShakeDigest(256);
        digest.BlockUpdate(data, 0, data.Length);
        byte[] output = new byte[32];
        digest.OutputFinal(output, 0, output.Length);
        return Codec.Hex(output);
    }
}
