using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Rfc7748;

namespace Aamio;

/// <summary>
/// One Ed25519 identity: it signs what leaves, seals to partners and opens
/// what arrives. The X25519 pair used for sealing is derived from the Ed25519
/// pair the way libsodium does it, so a box sealed here opens in the other
/// clients, and theirs open here. Ed25519 and the X25519 agreement are
/// BouncyCastle's, since the .NET base library has neither.
/// </summary>
public sealed class Keys
{
    /// <summary>The name a sealed body carries in its e2ee field.</summary>
    public const string Envelope = "nacl.box.v1";

    private static readonly BigInteger P = BigInteger.Pow(2, 255) - 19;
    private static readonly BigInteger D = Mod(-121665 * Inverse(121666));

    private readonly byte[] _seed;
    private readonly Ed25519PrivateKeyParameters _signingKey;
    private readonly byte[] _curveSecret;

    private Keys(byte[] seed)
    {
        _seed = (byte[])seed.Clone();
        _signingKey = new Ed25519PrivateKeyParameters(_seed, 0);
        // libsodium: the X25519 secret is sha512(seed)[:32], clamped.
        byte[] h = Codec.Sha512(_seed);
        _curveSecret = h.AsSpan(0, 32).ToArray();
        _curveSecret[0] &= 248;
        _curveSecret[31] &= 127;
        _curveSecret[31] |= 64;
        byte[] publicRaw = _signingKey.GeneratePublicKey().GetEncoded();
        PublicKey = Codec.B64Url(publicRaw);
        Hash = Codec.Sha256Hex(publicRaw);
    }

    /// <summary>A fresh identity from the system's CSPRNG.</summary>
    public static Keys Generate() => new(RandomNumberGenerator.GetBytes(32));

    /// <summary>The identity for 32 seed bytes.</summary>
    public static Keys FromSeed(byte[] seed)
    {
        if (seed == null || seed.Length != 32)
        {
            throw new ArgumentException("a seed is 32 bytes");
        }
        return new Keys(seed);
    }

    /// <summary>FromSeed over a hex string.</summary>
    public static Keys FromSeedHex(string hex) => FromSeed(Codec.UnHex(hex));

    /// <summary>The 32 bytes to keep in a file only its owner can read, and nowhere else.</summary>
    public byte[] Seed => (byte[])_seed.Clone();

    /// <summary>The key as it travels: base64url, 43 characters.</summary>
    public string PublicKey { get; }

    /// <summary>sha256 hex over the raw 32 bytes.</summary>
    public string Hash { get; }

    /// <summary>The first 8 of Hash: what partners put in their address book.</summary>
    public string HashPrefix => Hash.Substring(0, 8);

    // ------------------------------------------------------------- signing --

    /// <summary>A detached signature over the exact string, base64url.</summary>
    public string Sign(string input)
    {
        byte[] message = Codec.Utf8(input);
        var signer = new Ed25519Signer();
        signer.Init(true, _signingKey);
        signer.BlockUpdate(message, 0, message.Length);
        return Codec.B64Url(signer.GenerateSignature());
    }

    /// <summary>Whether signature is by the holder of key over the exact string.</summary>
    public static bool Verify(string? key, string? signature, string? input)
    {
        if (!Codec.IsKey(key) || signature == null || input == null)
        {
            return false;
        }
        try
        {
            byte[] raw = Codec.UnB64Url(key!);
            byte[] sig = Codec.UnB64Url(signature);
            if (raw.Length != 32 || sig.Length != 64)
            {
                return false;
            }
            byte[] message = Codec.Utf8(input);
            var verifier = new Ed25519Signer();
            verifier.Init(false, new Ed25519PublicKeyParameters(raw, 0));
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(sig);
        }
        catch (Exception)
        {
            // A key that is not a point, or bytes that are not base64: never verified.
            return false;
        }
    }

    /// <summary>What a thread write is signed over.</summary>
    public static string ThreadSigningInput(string w, byte[] body) => "aamio-v1\n" + w + "\n" + Codec.Sha256Hex(body);

    public static string ThreadSigningInput(string w, string body) => ThreadSigningInput(w, Codec.Utf8(body));

    /// <summary>What a presence publish is signed over.</summary>
    public static string PresenceSigningInput(string key, byte[] body) => "aamio-presence-v1\n" + key + "\n" + Codec.Sha256Hex(body);

    /// <summary>What a presence delete is signed over.</summary>
    public static string PresenceDeleteSigningInput(string key, byte[] body) => "aamio-presence-delete-v1\n" + key + "\n" + Codec.Sha256Hex(body);

    /// <summary>What a board post is signed over.</summary>
    public static string BoardSigningInput(string key, byte[] body) => "aamio-board-v1\n" + key + "\n" + Codec.Sha256Hex(body);

    /// <summary>What a board withdrawal is signed over.</summary>
    public static string BoardDeleteSigningInput(string id, byte[] body) => "aamio-board-delete-v1\n" + id + "\n" + Codec.Sha256Hex(body);

    // ------------------------------------------------------------- sealing --

    /// <summary>The X25519 public key for an Ed25519 public key, as libsodium's crypto_sign_ed25519_pk_to_curve25519: 32 bytes, little-endian u.</summary>
    public static byte[] CurvePublic(string key)
    {
        if (!Codec.IsKey(key))
        {
            throw new ArgumentException("not a base64url Ed25519 public key of 32 bytes");
        }
        byte[] raw = Codec.UnB64Url(key);
        if (raw.Length != 32)
        {
            throw new ArgumentException("not a base64url Ed25519 public key of 32 bytes");
        }
        byte[] yBytes = (byte[])raw.Clone();
        yBytes[31] &= 0x7f;
        BigInteger y = Codec.LeToBig(yBytes);
        if (y >= P)
        {
            throw new ArgumentException("not a point on the curve");
        }
        // -x^2 + y^2 = 1 + d x^2 y^2, so x^2 = (y^2 - 1) / (d y^2 + 1) must be a square.
        BigInteger y2 = Mod(y * y);
        BigInteger x2 = Mod(Mod(y2 - 1) * Inverse(Mod(D * y2 + 1)));
        BigInteger legendre = BigInteger.ModPow(x2, (P - 1) >> 1, P);
        if (!x2.IsZero && !legendre.IsOne)
        {
            throw new ArgumentException("not a point on the curve");
        }
        BigInteger u = Mod((1 + y) * Inverse(Mod(1 - y)));
        return Codec.BigToLe(u, 32);
    }

    /// <summary>The first 8 hex characters of sha256 over a key's raw bytes.</summary>
    public static string HashPrefixOf(string key) => Codec.Sha256Hex(Codec.UnB64Url(key)).Substring(0, 8);

    /// <summary>The envelope, as JSON text, sealed to the recipient's key. The recipient opens it with our public key.</summary>
    public string Seal(string recipientKey, byte[] plaintext)
    {
        byte[] peer = CurvePublic(recipientKey);
        byte[] nonce = RandomNumberGenerator.GetBytes(24);
        byte[] boxed = Nacl.Secretbox(Nacl.BeforeNm(Shared(peer)), nonce, plaintext);
        var envelope = new Dictionary<string, object?>
        {
            ["e2ee"] = Envelope,
            ["to"] = HashPrefixOf(recipientKey),
            ["nonce"] = Codec.B64Url(nonce),
            ["ct"] = Codec.B64Url(boxed),
        };
        return Json.Write(envelope);
    }

    public string Seal(string recipientKey, string plaintext) => Seal(recipientKey, Codec.Utf8(plaintext));

    /// <summary>
    /// The recipient an envelope names, the first 8 hex of sha256 over their
    /// public key, or null when the body does not say. It answers the question
    /// a reader would otherwise guess at: is this sealed to me.
    /// </summary>
    public static string? EnvelopeTo(string? body)
    {
        var envelope = Json.Object(body);
        if (envelope == null || !Envelope.Equals(envelope.GetValueOrDefault("e2ee")))
        {
            return null;
        }
        return envelope.GetValueOrDefault("to") is string to && to.Length > 0 ? to : null;
    }

    /// <summary>Whether a body claims to be a sealed envelope.</summary>
    public static bool IsEnvelope(string? body)
    {
        var e = Json.Object(body);
        return e != null && Envelope.Equals(e.GetValueOrDefault("e2ee")) && NonEmpty(e.GetValueOrDefault("nonce")) && NonEmpty(e.GetValueOrDefault("ct"));
    }

    private static bool NonEmpty(object? v) => v is string s && s.Length > 0;

    /// <summary>Opens an envelope sealed to us by the holder of senderKey.</summary>
    public byte[] Open(string senderKey, string envelopeText)
    {
        var e = Json.Object(envelopeText);
        if (e == null || !Envelope.Equals(e.GetValueOrDefault("e2ee")))
        {
            throw new ArgumentException("not an envelope");
        }
        string to = e.GetValueOrDefault("to") as string ?? "";
        if (to != HashPrefix)
        {
            throw new ArgumentException("this envelope is sealed to " + to + ", not to " + HashPrefix);
        }
        byte[] peer = CurvePublic(senderKey);
        byte[] nonce;
        byte[] boxed;
        try
        {
            nonce = Codec.UnB64Url(Convert.ToString(e.GetValueOrDefault("nonce")) ?? "");
            boxed = Codec.UnB64Url(Convert.ToString(e.GetValueOrDefault("ct")) ?? "");
        }
        catch (FormatException x)
        {
            throw new ArgumentException("the envelope is not base64: " + x.Message);
        }
        if (nonce.Length != 24)
        {
            throw new ArgumentException("the nonce is not 24 bytes");
        }
        return Nacl.SecretboxOpen(Nacl.BeforeNm(Shared(peer)), nonce, boxed)
            ?? throw new ArgumentException("the envelope does not open with this key pair");
    }

    private byte[] Shared(byte[] peerU)
    {
        byte[] shared = new byte[32];
        // False when the result is all zeros: a point of small order, which
        // libsodium refuses the same way.
        if (!X25519.CalculateAgreement(_curveSecret, 0, peerU, 0, shared, 0))
        {
            throw new ArgumentException("no shared secret with that key");
        }
        return shared;
    }

    private static BigInteger Mod(BigInteger v)
    {
        BigInteger r = v % P;
        return r.Sign < 0 ? r + P : r;
    }

    private static BigInteger Inverse(BigInteger v) => BigInteger.ModPow(Mod(v), P - 2, P);
}
