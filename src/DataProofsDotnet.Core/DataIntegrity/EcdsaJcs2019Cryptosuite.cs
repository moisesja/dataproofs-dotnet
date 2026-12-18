using DataProofsDotnet.Internal;
using NetCrypto;

namespace DataProofsDotnet.DataIntegrity;

/// <summary>
/// The <c>ecdsa-jcs-2019</c> cryptosuite of Data Integrity ECDSA Cryptosuites v1.0
/// (FR-5), supporting P-256 (SHA-256) and P-384 (SHA-384): JCS canonicalization,
/// <c>hashData = hash(canonicalProofConfig) ‖ hash(canonicalDocument)</c> with the
/// curve-mandated hash, and an IEEE P1363 fixed-width <c>r ‖ s</c> ECDSA signature —
/// the W3C-correct wire form — encoded as base58-btc multibase <c>proofValue</c>.
/// DER signatures returned by NetCrypto signers are transcoded to P1363 byte-level,
/// so a non-exporting key-store signer suffices (AC-8).
/// </summary>
/// <remarks>
/// The proof carries the document's <c>@context</c> (Create Proof step 2). For a document without one, proof
/// options that carry an <c>@context</c> are refused with <see cref="ProofGenerationException"/>: the proof would
/// keep the options' <c>@context</c>, which Verify Proof step 4.1 refuses because the document's does not start with it.
/// A document whose <c>@context</c> is JSON <c>null</c> is refused too: verification refuses a proof whose <c>@context</c>
/// is null.
/// <para>
/// Through <see cref="DataIntegrityProofPipeline"/>, verification hashes the proof as the secured document carries it,
/// without its <c>proofValue</c> (Verify Proof step 2), and the pipeline refuses a proof whose modeled member is JSON
/// <c>null</c> (issue #100). <see cref="VerifyProof"/> called directly takes a <see cref="DataIntegrityProof"/> and
/// hashes that model's serialization, which omits every member that is not set.
/// </para>
/// </remarks>
public sealed class EcdsaJcs2019Cryptosuite : ICryptosuite, IReceivedProofVerifier
{
    /// <summary>The cryptosuite identifier, <c>ecdsa-jcs-2019</c>.</summary>
    public const string CryptosuiteName = "ecdsa-jcs-2019";

    private readonly Engine _engine = new();

    /// <inheritdoc />
    public string Name => CryptosuiteName;

    /// <inheritdoc />
    public Task<DataIntegrityProof> CreateProofAsync(
        System.Text.Json.JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ISigner signer,
        CancellationToken cancellationToken = default)
        => _engine.CreateProofAsync(unsecuredDocument, proofOptions, signer, cancellationToken);

    /// <inheritdoc />
    public ProofVerificationResult VerifyProof(
        System.Text.Json.JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        PublicKeyMaterial publicKey)
        => _engine.VerifyProof(unsecuredDocument, proof, publicKey);

    // The pipeline's path: the proof as the secured document carries it is what is hashed (issue #100).
    ProofVerificationResult IReceivedProofVerifier.VerifyReceivedProof(
        System.Text.Json.JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        System.Text.Json.JsonElement receivedProof,
        PublicKeyMaterial publicKey)
        => _engine.VerifyProof(unsecuredDocument, proof, receivedProof, publicKey);

    private sealed class Engine : JcsCryptosuite
    {
        public override string Name => CryptosuiteName;

        protected override bool IsSupportedKeyType(KeyType keyType)
            => keyType is KeyType.P256 or KeyType.P384;

        protected override byte[] ComputeHash(ReadOnlySpan<byte> data, KeyType keyType)
            => keyType == KeyType.P384 ? Hash.Sha384(data) : Hash.Sha256(data);

        protected override byte[]? NormalizeSignature(byte[] signature, KeyType keyType)
            => EcdsaSignatureEncoding.TryNormalizeToP1363(signature, FieldWidth(keyType), out var p1363)
                ? p1363
                : null;

        protected override bool VerifySignature(PublicKeyMaterial publicKey, ReadOnlySpan<byte> hashData, ReadOnlySpan<byte> signature)
            => Crypto.Verify(publicKey.KeyType, publicKey.KeyBytes.Span, hashData, signature, EcdsaSignatureFormat.IeeeP1363);

        private static int FieldWidth(KeyType keyType) => keyType == KeyType.P384 ? 48 : 32;
    }
}
