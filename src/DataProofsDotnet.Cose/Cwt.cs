using DataProofsDotnet.Cose.Internal;
using NetCrypto;

namespace DataProofsDotnet.Cose;

/// <summary>
/// CBOR Web Tokens per RFC 8392 (FR-19): a CWT claims set carried as the payload of a signed
/// COSE_Sign1. Handles the CWT CBOR tag (61) and the COSE_Sign1 tag (18) on both emit and
/// accept. MACed (COSE_Mac0) and encrypted (COSE_Encrypt0) CWTs are out of v1 scope and are
/// rejected with <see cref="CoseVerificationErrorCode.UnsupportedCoseStructure"/>.
/// Stateless and thread-safe.
/// </summary>
public static class Cwt
{
    /// <summary>
    /// Encodes <paramref name="claims"/> as a CWT claims set and signs it as a COSE_Sign1.
    /// Emits <c>18(…)</c>, or <c>61(18(…))</c> when <see cref="CwtSignOptions.IncludeCwtTag"/> is set.
    /// </summary>
    /// <exception cref="CoseException">Misconfiguration (algorithm/key-type mismatch).</exception>
    public static async Task<byte[]> SignAsync(
        CwtClaims claims,
        ISigner signer,
        CwtSignOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(claims);
        ArgumentNullException.ThrowIfNull(signer);
        ArgumentNullException.ThrowIfNull(options);
        byte[] claimsSet = CwtClaimsCodec.Encode(claims);
        var signOptions = new CoseSign1SignOptions
        {
            Algorithm = options.Algorithm,
            KeyId = options.KeyId,
        };
        byte[] coseSign1 = await CoseSign1.SignAsync(claimsSet, signer, signOptions, cancellationToken).ConfigureAwait(false);
        return options.IncludeCwtTag ? CoseSign1Codec.WrapInCwtTag(coseSign1) : coseSign1;
    }

    /// <summary>
    /// Verifies a signed CWT: accepts <c>61(18(…))</c>, <c>18(…)</c>, or an untagged COSE_Sign1;
    /// verifies the signature against the raw public key; then validates exp/nbf against
    /// <see cref="CwtValidationOptions.ValidationTime"/> with the configured clock skew.
    /// All invalid inputs yield a structured result, never an exception. As for
    /// <see cref="CoseSign1.Verify"/>, the algorithm (1) header is taken only from the protected
    /// bucket (RFC 9052 §3.1): a token that carries it in the unprotected bucket does not verify,
    /// with <see cref="CoseVerificationErrorCode.MissingAlgorithm"/> once it decodes and passes the
    /// crit (2) checks. A token with a typ (16) header in the unprotected bucket does not verify
    /// either (RFC 9596 §2); after the same crit (2) checks and the check that the algorithm is in
    /// the protected bucket, the code is <see cref="CoseVerificationErrorCode.InvalidType"/>.
    /// NumericDates (exp, nbf, iat) are supported from -62135596800 to 253402300799 seconds
    /// (0001-01-01 to 9999-12-31); a value outside that range fails with
    /// <see cref="CoseVerificationErrorCode.MalformedClaims"/>. The clock skew is compared without
    /// adding it to a date, so exp and nbf at the ends of the range are judged like any other.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Deduplication: after a CWT has verified, identify it by the verification key and a signed identifier, not by its
    /// bytes. The issuer and <c>cti</c> (RFC 8392 §3.1.7) serve as that identifier only when the token carries both and
    /// its profile makes <c>cti</c> unique for the issuer, since RFC 8392 §3.1 makes no registered claim mandatory.
    /// Otherwise use another signed identifier that the profile defines, or do not deduplicate.
    /// <see cref="CwtVerificationResult.Claims"/> holds the registered claims only. A token's bytes are not unique to
    /// its content: for example, RFC 9052 §9 restricts the encoding of the signed structure only, so the parts of a CWT
    /// outside it (its tags, the outer array, the unprotected header and the length and chunking of its byte strings)
    /// have more than one encoding.
    /// </para>
    /// <para>
    /// Reusing a result: a verification result applies only to exactly the same inputs, which are the same encoded
    /// token (its signature included), the same key type and key and the same clock skew, and only at the time it was
    /// computed. <c>exp</c> and <c>nbf</c>, with the clock skew, must be checked again against the current time on each
    /// use. Otherwise verify again rather than reuse a result.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException">The configured clock skew is negative (misconfiguration).</exception>
    public static CwtVerificationResult Verify(
        ReadOnlyMemory<byte> encodedCwt,
        KeyType keyType,
        ReadOnlyMemory<byte> publicKey,
        CwtValidationOptions? options = null)
    {
        TimeSpan clockSkew = options?.ClockSkew ?? TimeSpan.Zero;
        if (clockSkew < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "ClockSkew must not be negative.");
        }

        if (!CoseSign1Codec.TryDecode(encodedCwt, CoseTagAcceptance.Cwt, out CoseSign1Message? message, out CoseVerificationFailure? failure))
        {
            return CwtVerificationResult.Fail(failure);
        }

        CoseSign1VerificationResult signatureResult = CoseSign1.VerifyCore(message, keyType, publicKey, externalData: default, detachedPayload: null);
        if (!signatureResult.Verified)
        {
            return CwtVerificationResult.Fail(signatureResult.Failure!);
        }

        if (!CwtClaimsCodec.TryDecode(message.PayloadBytes!, out CwtClaims? claims, out string? claimsError))
        {
            return CwtVerificationResult.Fail(CoseVerificationErrorCode.MalformedClaims, claimsError);
        }

        // RFC 8392 §3.1.4 / RFC 7519 §4.1.4: the validation time MUST be *before* exp —
        // a token is already invalid at exactly exp. nbf (§3.1.5) is inclusive: valid at exactly nbf.
        // The skew is compared with the difference of two dates, never added to a date: any two
        // DateTimeOffset values differ by less than TimeSpan.MaxValue, so this cannot overflow at the
        // ends of the range, whatever the skew.
        DateTimeOffset validationTime = options?.ValidationTime ?? DateTimeOffset.UtcNow;
        if (claims.ExpirationTime is { } exp && validationTime - exp >= clockSkew)
        {
            return CwtVerificationResult.Fail(
                CoseVerificationErrorCode.Expired,
                $"The token expired at {exp:O} (validation time {validationTime:O}, clock skew {clockSkew}).",
                claims);
        }

        if (claims.NotBefore is { } nbf && nbf - validationTime > clockSkew)
        {
            return CwtVerificationResult.Fail(
                CoseVerificationErrorCode.NotYetValid,
                $"The token is not valid before {nbf:O} (validation time {validationTime:O}, clock skew {clockSkew}).",
                claims);
        }

        return CwtVerificationResult.Success(claims);
    }

    /// <summary>
    /// Decodes a bare CWT claims set (the CBOR map of RFC 8392 §3) without any signature
    /// processing — e.g. the RFC 8392 Appendix A.1 example.
    /// </summary>
    /// <exception cref="CoseException">
    /// The input is not a well-formed CWT claims set, including a NumericDate (exp, nbf, iat) outside
    /// -62135596800 to 253402300799 seconds (0001-01-01 to 9999-12-31).
    /// </exception>
    public static CwtClaims DecodeClaims(ReadOnlyMemory<byte> encodedClaimsSet)
    {
        if (!CwtClaimsCodec.TryDecode(encodedClaimsSet, out CwtClaims? claims, out string? error))
        {
            throw new CoseException(error);
        }

        return claims;
    }
}
