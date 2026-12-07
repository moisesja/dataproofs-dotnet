using System.Text.Json;
using DataProofsDotnet;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Internal;
using DataProofsDotnet.Rdfc.Internal;
using NetCid;
using NetCrypto;

namespace DataProofsDotnet.Rdfc.DataIntegrity;

/// <summary>
/// Shared mechanics of the RDFC cryptosuites (FR-11), implementing the conformant
/// transform → hash → serialize pipeline of VC Data Integrity 1.0 with RDF Dataset
/// Canonicalization (RDFC-1.0) as the transformation:
/// <list type="number">
/// <item><description>Transformation: RDFC-1.0 canonicalization of the unsecured document.</description></item>
/// <item><description>Proof configuration: the proof options carrying the document's <c>@context</c>
/// and without <c>proofValue</c>, RDFC-1.0-canonicalized separately.</description></item>
/// <item><description>Hashing: <c>hashData = hash(canonicalProofConfig) ‖ hash(canonicalDocument)</c>
/// with the suite/curve-mandated hash via NetCrypto.</description></item>
/// <item><description>Serialization: signature over <c>hashData</c> via the NetCrypto
/// <see cref="ISigner"/>; <c>proofValue</c> is base58-btc multibase via NetCid.</description></item>
/// </list>
/// Ported from zcap-dotnet's RDFC hash-concat (already conformant), generalized to arbitrary
/// documents and rerouted to NetCrypto/NetCid. Immutable and thread-safe (NFR-4).
/// </summary>
internal abstract class RdfcCryptosuite : ICryptosuite
{
    private protected static readonly DefaultCryptoProvider Crypto = new();

    private readonly IRdfCanonicalizer _canonicalizer;

    protected RdfcCryptosuite(IRdfCanonicalizer canonicalizer)
    {
        ArgumentNullException.ThrowIfNull(canonicalizer);
        _canonicalizer = canonicalizer;
    }

    /// <inheritdoc />
    public abstract string Name { get; }

    /// <summary>Whether the given key type is usable with this suite.</summary>
    protected abstract bool IsSupportedKeyType(KeyType keyType);

    /// <summary>The RDFC-1.0 internal hash algorithm for the given key type.</summary>
    protected abstract RdfCanonicalizationHashAlgorithm CanonicalizationHash(KeyType keyType);

    /// <summary>The suite/curve-mandated hash of <paramref name="data"/> (NetCrypto).</summary>
    protected abstract byte[] ComputeHash(ReadOnlySpan<byte> data, KeyType keyType);

    /// <summary>
    /// Normalizes the signer's raw signature to the suite's wire form, or returns
    /// <c>null</c> when the signature encoding is unrecognized.
    /// </summary>
    protected abstract byte[]? NormalizeSignature(byte[] signature, KeyType keyType);

    /// <summary>Verifies the wire-form signature over <paramref name="hashData"/>.</summary>
    protected abstract bool VerifySignature(PublicKeyMaterial publicKey, ReadOnlySpan<byte> hashData, ReadOnlySpan<byte> signature);

    /// <inheritdoc />
    public async Task<DataIntegrityProof> CreateProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ISigner signer,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(proofOptions);
        ArgumentNullException.ThrowIfNull(signer);

        // The proof is built from this document and these options after the signer is awaited (issue #61), so both
        // are copied before anything reads them. The document comes first: reading the options' extension dictionary
        // runs the caller's code, and that code must not change the document before it is copied (PR #62).
        unsecuredDocument = JsonInputCheck.Owned(unsecuredDocument, "The document to secure");
        proofOptions = JsonInputCheck.OwnedCopy(proofOptions);

        if (unsecuredDocument.ValueKind != JsonValueKind.Object)
        {
            throw new ProofGenerationException("The document to secure must be a JSON object.");
        }

        // Before the @context lookup below, which compares member names; the JSON-LD processor
        // would otherwise resolve duplicates and invalid text silently (issue #33).
        unsecuredDocument = JsonInputCheck.RequireValid(unsecuredDocument, "The document to secure");

        // The signer's KeyType getter is the caller's code too. Read it once, where it was first read, so every step
        // below sees one key type and the checks above keep their precedence (PR #62 follow-up d3).
        var keyType = signer.KeyType;
        if (!IsSupportedKeyType(keyType))
        {
            throw new ProofGenerationException($"Key type {keyType} is not supported by the {Name} cryptosuite.");
        }

        if (!string.Equals(proofOptions.Type, DataIntegrityProof.DataIntegrityProofType, StringComparison.Ordinal))
        {
            throw new ProofGenerationException($"Proof options type must be '{DataIntegrityProof.DataIntegrityProofType}'.");
        }

        var cryptosuite = proofOptions.Cryptosuite ?? Name;
        if (!string.Equals(cryptosuite, Name, StringComparison.Ordinal))
        {
            throw new ProofGenerationException($"Proof options cryptosuite '{cryptosuite}' does not match '{Name}'.");
        }

        if (string.IsNullOrEmpty(proofOptions.ProofPurpose))
        {
            throw new ProofGenerationException("Proof options must declare a proofPurpose.");
        }

        if (string.IsNullOrEmpty(proofOptions.VerificationMethod))
        {
            throw new ProofGenerationException("Proof options must declare a verificationMethod.");
        }

        if (proofOptions.Created is not null && !XmlDateTimeStamp.TryParse(proofOptions.Created, out _))
        {
            throw new ProofGenerationException("Proof options 'created' is not a valid dateTimeStamp.");
        }

        if (proofOptions.Expires is not null && !XmlDateTimeStamp.TryParse(proofOptions.Expires, out _))
        {
            throw new ProofGenerationException("Proof options 'expires' is not a valid dateTimeStamp.");
        }

        // Per the RDFC suites' Create Proof algorithm: the proof configuration carries the
        // same @context as the unsecured document so JSON-LD processing of the config uses
        // the document's vocabulary.
        var context = unsecuredDocument.TryGetProperty("@context", out var documentContext)
            ? documentContext.Clone()
            : proofOptions.Context;

        var proofConfig = proofOptions with
        {
            Cryptosuite = cryptosuite,
            Context = context,
            ProofValue = null,
        };

        // The configuration carries the caller's raw JSON (@context, extension members), which
        // serialization cannot always write (issue #33).
        var proofConfigElement = JsonInputCheck.SerializeChecked(
            proofConfig, RdfcJson.ProofTypeInfo, "The proof configuration");

        byte[] canonicalProofConfig;
        byte[] canonicalDocument;
        try
        {
            var hash = CanonicalizationHash(keyType);
            canonicalProofConfig = _canonicalizer.CanonicalizeJsonLd(proofConfigElement, hash);
            canonicalDocument = _canonicalizer.CanonicalizeJsonLd(unsecuredDocument, hash);
        }
        catch (JsonLdDataLossException ex)
        {
            // VC Data Integrity 1.0 §2.4.3: what JSON-LD processing drops would not be signed (issue #36).
            throw new ProofGenerationException(
                "The document or proof configuration cannot be RDFC-canonicalized without losing data, so it cannot be secured.", ex);
        }
        catch (RdfCanonicalizationException ex)
        {
            throw new ProofGenerationException("The document or proof configuration could not be RDFC-canonicalized.", ex);
        }

        // Never issue a proof the verifier would refuse.
        if (ProofOptionsBinding.Mismatch(canonicalProofConfig, proofConfig) is { } mismatch)
        {
            throw new ProofGenerationException(mismatch);
        }

        var hashData = ConcatenateHashes(canonicalProofConfig, canonicalDocument, keyType);

        var rawSignature = await signer.SignAsync(hashData, cancellationToken).ConfigureAwait(false);
        var signature = NormalizeSignature(rawSignature, keyType)
            ?? throw new ProofGenerationException("The signer returned a signature in an unrecognized encoding.");

        return proofConfig with
        {
            ProofValue = Multibase.Encode(signature, MultibaseEncoding.Base58Btc),
        };
    }

    /// <inheritdoc />
    public ProofVerificationResult VerifyProof(
        JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        PublicKeyMaterial publicKey)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(publicKey);

        try
        {
            if (JsonInputCheck.KindOf(unsecuredDocument) != JsonValueKind.Object)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The secured document must be a JSON object.", proof);
            }

            // Verified from copies the caller cannot dispose or rewrite during the call: a document disposed on another
            // thread meanwhile could be read as whichever document rented its buffers, and verify (PR #62 review). The
            // document comes first, because reading the proof's extension dictionary runs the caller's code. What the
            // copies find is a failed result, below, as every other fault is; a result reached after them carries the
            // proof copy.
            unsecuredDocument = JsonInputCheck.CloneUndisposed(unsecuredDocument);
            proof = JsonInputCheck.OwnedCopy(proof);

            if (!string.Equals(proof.Type, DataIntegrityProof.DataIntegrityProofType, StringComparison.Ordinal)
                || !string.Equals(proof.Cryptosuite, Name, StringComparison.Ordinal))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError,
                    $"The proof type/cryptosuite is not supported by the {Name} cryptosuite.", proof);
            }

            if (proof.Created is not null && !XmlDateTimeStamp.TryParse(proof.Created, out _))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proof 'created' is not a valid dateTimeStamp.", proof);
            }

            if (!IsSupportedKeyType(publicKey.KeyType))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError,
                    $"Key type {publicKey.KeyType} is not supported by the {Name} cryptosuite.", proof);
            }

            if (string.IsNullOrEmpty(proof.ProofValue))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proof carries no proofValue.", proof);
            }

            // The 2022/2019 RDFC suites REQUIRE base58-btc multibase proofValues ('z' header).
            if (!Multibase.TryDecode(proof.ProofValue, out var signature, out var encoding)
                || encoding != MultibaseEncoding.Base58Btc)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proofValue is not base58-btc multibase.", proof);
            }

            // The proof configuration is the proof without proofValue. For RDFC the proof
            // config carries an @context for JSON-LD processing: prefer the proof's own, else
            // borrow the secured document's (proofs created here always carry @context).
            var proofConfig = proof with { ProofValue = null };
            if (proofConfig.Context is null && unsecuredDocument.TryGetProperty("@context", out var docContext))
            {
                proofConfig = proofConfig with { Context = docContext.Clone() };
            }

            byte[] canonicalProofConfig;
            byte[] canonicalDocument;
            try
            {
                var hash = CanonicalizationHash(publicKey.KeyType);
                canonicalProofConfig = _canonicalizer.CanonicalizeJsonLd(
                    JsonSerializer.SerializeToElement(proofConfig, RdfcJson.ProofTypeInfo), hash);
                canonicalDocument = _canonicalizer.CanonicalizeJsonLd(unsecuredDocument, hash);
            }
            catch (JsonLdDataLossException)
            {
                // Content the canonical form would drop is unsigned, so it may have been altered (issue #36).
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.DataLossDetectionError,
                    "The document or proof configuration cannot be RDFC-canonicalized without losing data.", proof);
            }
            catch (RdfCanonicalizationException)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofTransformationError,
                    "The document or proof configuration could not be RDFC-canonicalized.", proof);
            }

            // The pipeline decided on the proof's JSON; the signature covers these bytes.
            if (ProofOptionsBinding.Mismatch(canonicalProofConfig, proofConfig) is { } mismatch)
            {
                return ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError, mismatch, proof);
            }

            var hashData = ConcatenateHashes(canonicalProofConfig, canonicalDocument, publicKey.KeyType);

            return VerifySignature(publicKey, hashData, signature)
                ? ProofVerificationResult.Success(proof)
                : ProofVerificationResult.FailureWithReason(
                    ProofProblemCodes.ProofVerificationError, "The signature did not verify.", proof,
                    ProofProblemCodes.CryptographicVerificationFailed);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Fail closed on anything unexpected; never throw for hostile input (FR-3).
            return ProofVerificationResult.Failure(
                ProofProblemCodes.ProofVerificationError,
                $"Verification failed unexpectedly ({ex.GetType().Name}).", proof);
        }
    }

    /// <summary>
    /// Builds <c>hashData = hash(canonicalProofConfig) ‖ hash(canonicalDocument)</c> —
    /// proof-configuration hash FIRST, per the suites' hashing algorithms.
    /// </summary>
    private byte[] ConcatenateHashes(byte[] canonicalProofConfig, byte[] canonicalDocument, KeyType keyType)
    {
        var proofConfigHash = ComputeHash(canonicalProofConfig, keyType);
        var documentHash = ComputeHash(canonicalDocument, keyType);

        var hashData = new byte[proofConfigHash.Length + documentHash.Length];
        proofConfigHash.CopyTo(hashData, 0);
        documentHash.CopyTo(hashData, proofConfigHash.Length);
        return hashData;
    }
}
