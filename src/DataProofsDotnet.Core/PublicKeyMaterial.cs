using Microsoft.IdentityModel.Tokens;
using NetCid;
using NetCrypto;

namespace DataProofsDotnet;

/// <summary>
/// Public verification key material (FR-8). Accepts the two key envelopes this library
/// supports — W3C Multikey (<c>publicKeyMultibase</c>) and JWK — and normalizes them to
/// the raw key representation NetCrypto providers consume.
/// </summary>
/// <remarks>
/// Byte conventions match NetCrypto/NetCid: raw 32 bytes for Ed25519/X25519, SEC1
/// compressed points for the NIST and secp256k1 curves (33/49/67 bytes), and compressed
/// G1/G2 points for BLS12-381. Raw and Multikey imports require canonical key
/// lengths, and JWK import requires an Ed25519 or X25519 <c>x</c> of exactly 32 bytes.
/// NetCrypto validates NIST and secp256k1 points on their curves and
/// validates compressed BLS12-381 points through all three import factories.
/// Instances are immutable and thread-safe.
/// </remarks>
public sealed class PublicKeyMaterial
{
    private static readonly DefaultKeyGenerator KeyGenerator = new();

    private readonly byte[] _keyBytes;

    private PublicKeyMaterial(KeyType keyType, byte[] keyBytes)
    {
        KeyType = keyType;
        _keyBytes = keyBytes;
    }

    /// <summary>The NetCrypto key type of this key.</summary>
    public KeyType KeyType { get; }

    /// <summary>The raw public key bytes in the canonical NetCrypto encoding.</summary>
    public ReadOnlyMemory<byte> KeyBytes => _keyBytes;

    /// <summary>
    /// Creates key material from raw public key bytes in the canonical encoding for
    /// <paramref name="keyType"/>.
    /// </summary>
    /// <exception cref="ArgumentException">The bytes are not a valid public key for the key type, or the key type is not a defined <see cref="NetCrypto.KeyType"/> value.</exception>
    /// <exception cref="BlsPublicKeyValidationUnavailableException">The native BLS validator is unavailable.</exception>
    public static PublicKeyMaterial FromRaw(KeyType keyType, ReadOnlySpan<byte> keyBytes)
        => FromCanonicalKey(keyType, keyBytes, nameof(keyBytes));

    /// <summary>
    /// Creates key material from a W3C Multikey <c>publicKeyMultibase</c> string
    /// (base58-btc multibase of a multicodec-prefixed raw key), decoded via NetCid
    /// and checked by NetCrypto.
    /// </summary>
    /// <exception cref="ArgumentException">The value is not a valid Multikey.</exception>
    /// <exception cref="BlsPublicKeyValidationUnavailableException">The native BLS validator is unavailable.</exception>
    public static PublicKeyMaterial FromMultikey(string publicKeyMultibase)
    {
        ArgumentException.ThrowIfNullOrEmpty(publicKeyMultibase);

        if (!Multikey.TryDecode(publicKeyMultibase, out var codec, out var rawKey) || rawKey is null)
        {
            throw new ArgumentException("The value is not a valid publicKeyMultibase Multikey.",
                nameof(publicKeyMultibase));
        }

        KeyType keyType;
        try
        {
            keyType = KeyTypeExtensions.FromMulticodec(codec);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException("The Multikey uses an unsupported key codec.",
                nameof(publicKeyMultibase), ex);
        }

        return FromCanonicalKey(keyType, rawKey, nameof(publicKeyMultibase));
    }

    /// <summary>
    /// Creates key material from a public <see cref="JsonWebKey"/> (the single
    /// Microsoft.IdentityModel.Tokens type admitted by this library's API surface).
    /// Ed25519 and X25519 public keys must decode to exactly 32 bytes.
    /// EC <c>x</c> and <c>y</c> must each be the curve's full coordinate width (RFC 7518
    /// §6.2.1.2–3), so a coordinate written without its leading zero bytes is refused; the
    /// coordinates are then validated on-curve and normalized to compressed SEC1 form.
    /// BLS public keys are validated as canonical compressed points in the prime-order subgroup,
    /// with the identity excluded.
    /// </summary>
    /// <exception cref="ArgumentException">The JWK is malformed (including an EC coordinate that is not the curve's full width) or unsupported, or its BLS key is invalid.</exception>
    /// <exception cref="BlsPublicKeyValidationUnavailableException">The native BLS validator is unavailable.</exception>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The EC coordinates are full width but not a point on the curve.</exception>
    public static PublicKeyMaterial FromJsonWebKey(JsonWebKey publicKeyJwk)
    {
        ArgumentNullException.ThrowIfNull(publicKeyJwk);

        // NetCrypto's ExtractPublicKey reads these four fields (1.9.1 and 2.0.0). Use the
        // same owned snapshot for extraction and classification.
        var jwk = new JsonWebKey
        {
            Kty = publicKeyJwk.Kty,
            Crv = publicKeyJwk.Crv,
            X = publicKeyJwk.X,
            Y = publicKeyJwk.Y,
        };
        var isBls = jwk.Kty == "OKP" && jwk.Crv is "BLS12381G1" or "BLS12381G2";
        var isOkp25519 = jwk.Kty == "OKP" && jwk.Crv is "Ed25519" or "X25519";
        try
        {
            var (keyType, publicKey) = JwkConverter.ExtractPublicKey(jwk);
            if (keyType is KeyType.Ed25519 or KeyType.X25519)
            {
                ValidateCanonicalKeyLength(keyType, publicKey.Length, nameof(publicKeyJwk));
            }

            return new PublicKeyMaterial(keyType, publicKey);
        }
        catch (ArgumentException ex) when (isOkp25519)
        {
            // Since NetCrypto 2.0.0, ExtractPublicKey refuses a wrong-length Ed25519 or X25519 'x'
            // itself, naming its own parameter. Keep this method's contract (issue #94): the
            // fault is reported against publicKeyJwk.
            throw new ArgumentException($"The {jwk.Crv} JWK is not a valid public key.", nameof(publicKeyJwk), ex);
        }
        catch (Exception ex) when (isBls && IsBlsValidatorUnavailable(ex))
        {
            throw new BlsPublicKeyValidationUnavailableException(ex);
        }
    }

    /// <summary>Encodes this key as a W3C Multikey <c>publicKeyMultibase</c> string.</summary>
    public string ToMultikey() => Multikey.Encode(KeyType.GetMulticodec(), _keyBytes);

    /// <summary>Converts this key to a public <see cref="JsonWebKey"/>.</summary>
    public JsonWebKey ToJsonWebKey() => JwkConverter.ToPublicJwk(KeyType, _keyBytes);

    private static PublicKeyMaterial FromCanonicalKey(KeyType keyType, ReadOnlySpan<byte> keyBytes, string parameterName)
    {
        // Reject the wrong length before NetCrypto copies the supplied buffer.
        ValidateCanonicalKeyLength(keyType, keyBytes.Length, parameterName);

        try
        {
            var validated = KeyGenerator.FromPublicKey(keyType, keyBytes);
            return new PublicKeyMaterial(keyType, validated.PublicKey);
        }
        catch (ArgumentException ex)
        {
            throw new ArgumentException($"The bytes are not a valid {keyType} public key.", parameterName, ex);
        }
        catch (Exception ex) when (
            (keyType is KeyType.Bls12381G1 or KeyType.Bls12381G2) && IsBlsValidatorUnavailable(ex))
        {
            throw new BlsPublicKeyValidationUnavailableException(ex);
        }
    }

    private static bool IsBlsValidatorUnavailable(Exception exception)
    {
        // Both callers have selected BLS. A duplicate native resolver is reported
        // from its binding initializer, and Native AOT may omit initializer names.
        var initializationFailed = exception is TypeInitializationException;
        while (exception is TypeInitializationException { InnerException: { } cause })
        {
            exception = cause;
        }

        return exception is DllNotFoundException or EntryPointNotFoundException
            or BadImageFormatException or PlatformNotSupportedException
            || (initializationFailed && exception is InvalidOperationException);
    }

    private static void ValidateCanonicalKeyLength(KeyType keyType, int length, string parameterName)
    {
        if (!keyType.IsValidKeyLength(length))
        {
            throw new ArgumentException(
                $"Invalid public key length {length} for key type {keyType}.", parameterName);
        }
    }
}
