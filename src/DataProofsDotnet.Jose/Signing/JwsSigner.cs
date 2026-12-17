using NetCrypto;

namespace DataProofsDotnet.Jose.Signing;

/// <summary>
/// One JWS signer: a NetCrypto <see cref="ISigner"/> plus the JOSE metadata (<c>alg</c>,
/// <c>kid</c>) the protected header needs. Signing entry points across this package accept
/// <see cref="JwsSigner"/> — never raw private-key bytes — so an <c>ICapableKeyStore</c>-held key is
/// sufficient for a JWS (PRD AC-8 posture, NFR-3 async signing) whose signing input,
/// <c>BASE64URL(header) "." BASE64URL(payload)</c>, is within the store signer's bound: such a signer
/// refuses input longer than the <c>MaxInputBytes</c> its store advertises for the key's Sign
/// capability with an <see cref="ArgumentException"/> naming <c>data</c>, which reaches the caller
/// unchanged.
/// </summary>
/// <remarks>
/// <para>
/// The JOSE algorithm is derived from the signer's <see cref="ISigner.KeyType"/>:
/// Ed25519 → <c>EdDSA</c>, secp256k1 → <c>ES256K</c>, P-256 → <c>ES256</c>, P-384 → <c>ES384</c>.
/// P-521 (<c>ES512</c>) and RSA are out of v1 scope (PRD FR-13).
/// </para>
/// <para>
/// <b>Signature-format normalization (PRD FR-13 gotcha):</b> NetCrypto's shipped signers return
/// NIST-curve ECDSA signatures in DER, while JOSE requires fixed-width IEEE P1363 R‖S. For
/// <c>ES256</c>/<c>ES384</c> the output of <see cref="ISigner.SignAsync"/> is transcoded by
/// <see cref="EcdsaSignatureCodec"/> (pure byte parsing, AC-6-clean). Ed25519 and secp256k1
/// signatures are already JOSE-native and pass through untouched.
/// </para>
/// </remarks>
public sealed class JwsSigner
{
    private readonly int _p1363CoordinateLength;

    /// <summary>Create a JWS signer over a NetCrypto signer.</summary>
    /// <param name="signer">The NetCrypto signer holding (or proxying) the private key.</param>
    /// <param name="kid">Optional key identifier written into the JWS headers.</param>
    /// <param name="kidPlacement">
    /// Which JWS header carries <paramref name="kid"/>. Defaults to
    /// <see cref="JwsKidPlacement.Auto"/> — the protected header for every media type except the
    /// DIDComm signed one, where the per-signature unprotected header is used instead. No
    /// specification requires that: RFC 7515 §4.1.4 and DIDComm v2.1 both leave placement open,
    /// but DIDComm's Appendix C.2 examples and both reference implementations use the unprotected
    /// header, and they reject an envelope without it (issue #25). Ignored when
    /// <paramref name="kid"/> is null or empty.
    /// </param>
    /// <exception cref="NotSupportedException">When the signer's key type has no v1 JWS algorithm (PRD FR-13).</exception>
    /// <exception cref="ArgumentOutOfRangeException">When <paramref name="kidPlacement"/> is not a defined enum value.</exception>
    public JwsSigner(ISigner signer, string? kid = null, JwsKidPlacement kidPlacement = JwsKidPlacement.Auto)
    {
        Signer = signer ?? throw new ArgumentNullException(nameof(signer));
        if (!Enum.IsDefined(kidPlacement))
            throw new ArgumentOutOfRangeException(nameof(kidPlacement), kidPlacement, "Undefined JWS kid placement.");
        (Algorithm, _p1363CoordinateLength) = signer.KeyType switch
        {
            KeyType.Ed25519 => (JoseAlgorithms.EdDSA, 0),
            KeyType.Secp256k1 => (JoseAlgorithms.ES256K, 0), // NetCrypto secp256k1 already emits compact R‖S
            KeyType.P256 => (JoseAlgorithms.ES256, 32),
            KeyType.P384 => (JoseAlgorithms.ES384, 48),
            _ => throw new NotSupportedException(
                $"Key type '{signer.KeyType}' has no JWS algorithm in v1 (PRD FR-13: EdDSA, ES256K, ES256, ES384)."),
        };
        Kid = kid;
        KidPlacement = kidPlacement;
    }

    /// <summary>The underlying NetCrypto signer.</summary>
    public ISigner Signer { get; }

    /// <summary>The JOSE <c>alg</c> this signer produces (derived from the key type).</summary>
    public string Algorithm { get; }

    /// <summary>The key identifier written into the JWS headers; <c>null</c> to omit.</summary>
    public string? Kid { get; }

    /// <summary>Which JWS header carries <see cref="Kid"/> (see <see cref="JwsKidPlacement"/>).</summary>
    public JwsKidPlacement KidPlacement { get; }

    /// <summary>
    /// The X.509 certificate chain to carry as the <c>x5c</c> header parameter (RFC 7515 §4.1.6), or <c>null</c>
    /// (the default) to carry none. Every JWS this signer produces, compact or JSON, and so every JWT, VC-JOSE
    /// envelope, SD-JWT and SD-JWT VC, then has <c>x5c</c> in its <b>protected</b> header, as
    /// draft-ietf-oauth-sd-jwt-vc-27 §2.5 requires; a <see cref="Kid"/> is still written as well.
    /// </summary>
    /// <remarks>
    /// The end-entity certificate's key must be this signer's key, so that the JWS verifies under the key a verifier
    /// takes from <c>x5c</c>. The chain is not validated here: whoever verifies validates it against their own trust
    /// anchors (see <see cref="X509CertificateChain"/>).
    /// </remarks>
    /// <exception cref="ArgumentException">
    /// When set to a chain whose end-entity public key is not <see cref="Signer"/>'s public key, or whose end-entity
    /// certificate has a Key Usage extension without <c>digitalSignature</c> (the message starts with <c>X5C_KEY_USAGE</c>).
    /// </exception>
    public X509CertificateChain? CertificateChain
    {
        get => _certificateChain;
        init
        {
            if (value is not null && !value.EndEntityMaySign)
                throw new ArgumentException(X509CertificateChain.KeyUsageMessage, nameof(CertificateChain));
            if (value is not null && !EndEntityKeyIsSignerKey(value))
                throw new ArgumentException(
                    "The end-entity certificate's public key is not the signer's public key; a verifier taking the key "
                    + "from 'x5c' could not verify this signer's signatures.",
                    nameof(CertificateChain));
            _certificateChain = value;
        }
    }

    private readonly X509CertificateChain? _certificateChain;

    private bool EndEntityKeyIsSignerKey(X509CertificateChain chain)
    {
        var (keyType, publicKey) = chain.EndEntityKey;
        if (keyType != Signer.KeyType)
            return false;
        // Both sides as JWK coordinates, so a compressed and an uncompressed encoding of one point compare equal.
        Jwk signerKey;
        try
        {
            signerKey = JwkConversion.ToPublicJwk(Signer.KeyType, Signer.PublicKey.ToArray());
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or ArgumentException)
        {
            return false;
        }
        var certificateKey = JwkConversion.ToPublicJwk(keyType, publicKey);
        return string.Equals(signerKey.X, certificateKey.X, StringComparison.Ordinal)
            && string.Equals(signerKey.Y, certificateKey.Y, StringComparison.Ordinal);
    }

    /// <summary>Sign the JWS signing input and return the signature in JOSE wire format.</summary>
    /// <param name="signingInput">The ASCII bytes of <c>BASE64URL(header) "." BASE64URL(payload)</c>.</param>
    /// <param name="cancellationToken">Cancels the signing operation.</param>
    internal async Task<byte[]> SignAsync(ReadOnlyMemory<byte> signingInput, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var signature = await Signer.SignAsync(signingInput, cancellationToken).ConfigureAwait(false);
        return _p1363CoordinateLength == 0
            ? signature
            : EcdsaSignatureCodec.EnsureIeeeP1363(signature, _p1363CoordinateLength);
    }
}
