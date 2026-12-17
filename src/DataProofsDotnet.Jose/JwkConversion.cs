using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;
using NetCid;
using NetCrypto;
using NetCryptoJwkConverter = NetCrypto.JwkConverter;

namespace DataProofsDotnet.Jose;

/// <summary>
/// Conversions between the JOSE <see cref="Jwk"/> model, the
/// <see cref="Microsoft.IdentityModel.Tokens.JsonWebKey"/> boundary type, NetCrypto raw key
/// representations, and the W3C Multikey (<c>publicKeyMultibase</c>) encoding via NetCid
/// (PRD FR-15).
/// </summary>
/// <remarks>
/// Ported from didcomm-dotnet <c>DidComm.Jose.JwkConversion</c> (PRD §1.4 item 2), rerouted to
/// NetCrypto's <c>JwkConverter</c> (which owns the EC invalid-curve defense per RFC 7518
/// §6.2.2) and extended with the Multikey direction. Coordinate-width and off-curve point
/// validation happen automatically inside <see cref="ExtractPublicKey(Jwk)"/>: since NetCrypto
/// 2.0.0, an EC coordinate that is not the curve's full width (RFC 7518 §6.2.1.2–3) is an
/// <see cref="ArgumentException"/>, and full-width coordinates that are not a point on the curve
/// are a <see cref="System.Security.Cryptography.CryptographicException"/>, before any key bytes
/// are returned.
/// </remarks>
public static class JwkConversion
{
    /// <summary>Convert a <see cref="Jwk"/> to the <see cref="JsonWebKey"/> boundary representation.</summary>
    /// <param name="source">The JWK to convert.</param>
    /// <exception cref="MalformedJoseException">When an OKP key's <c>x</c> does not decode to exactly 32 bytes.</exception>
    public static JsonWebKey ToJsonWebKey(Jwk source)
    {
        ArgumentNullException.ThrowIfNull(source);

        // Defense-in-depth for OKP (Ed25519 / X25519): the EC path validates the point is on-curve,
        // but OKP keys import raw bytes straight into the primitive. Reject any 'x' that does not
        // decode to exactly 32 bytes (RFC 8037 §2) before it reaches the crypto layer, so a
        // truncated, oversized, or otherwise malformed attacker-supplied OKP key can't hit the
        // primitive. This is the single chokepoint every public-key import (JWE epk/sender,
        // JWS signer) flows through.
        if (string.Equals(source.Kty, "OKP", StringComparison.Ordinal) && !IsValid32ByteKey(source.X))
            throw new MalformedJoseException("OKP JWK 'x' must decode to exactly 32 bytes (Ed25519/X25519).");

        return new JsonWebKey
        {
            Kty = source.Kty,
            Crv = source.Crv,
            X = source.X,
            Y = source.Y,
            D = source.D,
            Kid = source.Kid,
            Alg = source.Alg,
            Use = source.Use,
        };
    }

    /// <summary>
    /// Extract the (key type, raw public key bytes) pair from a JWK. Delegates to NetCrypto's
    /// <c>JwkConverter.ExtractPublicKey</c> so the invalid-curve defense (RFC 7518 §6.2.2) runs
    /// before any bytes are returned. EC keys come back as compressed SEC1 points — the
    /// canonical NetCrypto encoding, directly usable with <c>DeriveSharedSecret</c> and
    /// <c>Verify</c>.
    /// </summary>
    /// <param name="jwk">The JWK to extract from.</param>
    /// <exception cref="System.Security.Cryptography.CryptographicException">When the JWK's full-width EC coordinates are not a point on the curve.</exception>
    /// <exception cref="ArgumentException">When the JWK <c>kty</c>/<c>crv</c> combination is unsupported or malformed, including an EC <c>x</c> or <c>y</c> that is not the curve's full coordinate width.</exception>
    /// <exception cref="MalformedJoseException">When an OKP key's <c>x</c> is not exactly 32 bytes.</exception>
    public static (KeyType KeyType, byte[] PublicKey) ExtractPublicKey(Jwk jwk)
        => NetCryptoJwkConverter.ExtractPublicKey(ToJsonWebKey(jwk));

    /// <summary>Build a public-only <see cref="Jwk"/> from a raw public key and key type.</summary>
    /// <param name="keyType">NetCrypto key type.</param>
    /// <param name="publicKey">Raw public key bytes (OKP raw 32; EC compressed or uncompressed SEC1).</param>
    /// <param name="kid">Optional key identifier to carry on the resulting JWK.</param>
    public static Jwk ToPublicJwk(KeyType keyType, byte[] publicKey, string? kid = null)
    {
        var boundary = NetCryptoJwkConverter.ToPublicJwk(keyType, publicKey);
        return new Jwk
        {
            Kty = boundary.Kty,
            Crv = boundary.Crv,
            X = boundary.X,
            Y = boundary.Y,
            Kid = kid,
        };
    }

    /// <summary>Build a private <see cref="Jwk"/> from a NetCrypto <see cref="KeyPair"/>.</summary>
    /// <param name="keyPair">The key pair (private key included).</param>
    /// <param name="kid">Optional key identifier to carry on the resulting JWK.</param>
    /// <exception cref="ArgumentException">When the private key's length is wrong for the key type
    /// (naming <c>privateKey</c>), or the public key's is (naming <c>publicKey</c>).</exception>
    public static Jwk ToPrivateJwk(KeyPair keyPair, string? kid = null)
    {
        ArgumentNullException.ThrowIfNull(keyPair);
        var boundary = NetCryptoJwkConverter.ToPrivateJwk(keyPair);
        return new Jwk
        {
            Kty = boundary.Kty,
            Crv = boundary.Crv,
            X = boundary.X,
            Y = boundary.Y,
            D = boundary.D,
            Kid = kid,
        };
    }

    /// <summary>
    /// Encode the public half of <paramref name="jwk"/> as a W3C Multikey
    /// (<c>publicKeyMultibase</c>: base58-btc multibase of multicodec-prefixed raw key bytes)
    /// via NetCid (PRD FR-15).
    /// </summary>
    /// <param name="jwk">A JWK whose public material to encode. Private members are ignored.</param>
    /// <exception cref="ArgumentNullException">When <paramref name="jwk"/> is null.</exception>
    /// <exception cref="MalformedJoseException">When no public key can be read from the JWK (an unsupported
    /// or missing key type or curve, an undecodable coordinate, an EC coordinate that is not the curve's full
    /// width, or an OKP <c>x</c> that is not 32 bytes), or when its EC point is invalid.</exception>
    public static string ToMultikey(Jwk jwk)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        KeyType keyType;
        byte[] raw;
        try
        {
            (keyType, raw) = ExtractPublicKey(jwk);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            throw new MalformedJoseException("JWK cannot be converted to Multikey: unsupported or malformed key.", ex);
        }
        return Multikey.Encode(keyType.GetMulticodec(), raw);
    }

    /// <summary>
    /// Decode a W3C Multikey (<c>publicKeyMultibase</c>) string into a public-only
    /// <see cref="Jwk"/> via NetCid (PRD FR-15). EC points are decompressed to JWK
    /// <c>x</c>/<c>y</c> coordinates by NetCrypto.
    /// </summary>
    /// <remarks>
    /// Supports Ed25519, X25519, P-256, P-384, P-521, and secp256k1. For validated
    /// BLS12-381 conversion, call <see cref="PublicKeyMaterial.FromMultikey"/> and then
    /// <see cref="PublicKeyMaterial.ToJsonWebKey"/> to obtain a <see cref="JsonWebKey"/>.
    /// </remarks>
    /// <param name="publicKeyMultibase">The <c>z</c>-prefixed base58-btc Multikey string.</param>
    /// <param name="kid">Optional key identifier to carry on the resulting JWK.</param>
    /// <exception cref="ArgumentNullException">When <paramref name="publicKeyMultibase"/> is null.</exception>
    /// <exception cref="ArgumentException">When <paramref name="publicKeyMultibase"/> is empty.</exception>
    /// <exception cref="MalformedJoseException">When the value is malformed, has an invalid EC point,
    /// or uses an unsupported key type such as BLS12-381.</exception>
    public static Jwk FromMultikey(string publicKeyMultibase, string? kid = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(publicKeyMultibase);
        if (!Multikey.TryDecode(publicKeyMultibase, out var codec, out var raw) || raw is null)
            throw new MalformedJoseException("Value is not a valid publicKeyMultibase (Multikey) string.");

        KeyType keyType;
        try
        {
            keyType = KeyTypeExtensions.FromMulticodec(codec);
        }
        catch (ArgumentException ex)
        {
            throw new MalformedJoseException($"Multikey codec 0x{codec:X} has no NetCrypto key-type mapping.", ex);
        }

        if (keyType is KeyType.Bls12381G1 or KeyType.Bls12381G2)
            throw new MalformedJoseException(
                "JOSE Multikey conversion does not support BLS12-381 keys. Use Core PublicKeyMaterial.FromMultikey instead.");

        try
        {
            return ToPublicJwk(keyType, raw, kid);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            throw new MalformedJoseException("Multikey cannot be converted to a JWK: invalid public key.", ex);
        }
    }

    private static bool IsValid32ByteKey(string? x)
    {
        if (string.IsNullOrEmpty(x))
            return false;
        try
        {
            return Base64Url.Decode(x).Length == 32;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
