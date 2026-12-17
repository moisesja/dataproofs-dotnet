using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.Internal;
using NetCid;
using NetCrypto;

namespace DataProofsDotnet.DataIntegrity;

/// <summary>
/// Shared mechanics of the JCS cryptosuites (FR-5), implementing the conformant
/// transform → hash → serialize pipeline of VC Data Integrity 1.0:
/// <list type="number">
/// <item><description>Transformation: JCS (RFC 8785) canonicalization of the unsecured document via NetCid.</description></item>
/// <item><description>Proof configuration: the proof options with the document's <c>@context</c> and
/// without <c>proofValue</c>, JCS-canonicalized separately.</description></item>
/// <item><description>Hashing: <c>hashData = hash(canonicalProofConfig) ‖ hash(canonicalDocument)</c>
/// with the suite/curve-mandated hash via NetCrypto.</description></item>
/// <item><description>Serialization: signature over <c>hashData</c> via the NetCrypto
/// <see cref="ISigner"/>; <c>proofValue</c> is base58-btc multibase via NetCid.</description></item>
/// </list>
/// Note this deliberately does NOT use the 2020-era embedded-proof JCS convention
/// (signing the document with the proof nested inside it) — the 2022/2019 suites require
/// the separate-proof-config + hash-concat mechanic.
/// </summary>
internal abstract class JcsCryptosuite : ICryptosuite
{
    private const string CanonicalizationFailedMessage = "The document or proof configuration could not be JCS-canonicalized.";

    private protected static readonly DefaultCryptoProvider Crypto = new();

    /// <inheritdoc />
    public abstract string Name { get; }

    /// <summary>Whether the given key type is usable with this suite.</summary>
    protected abstract bool IsSupportedKeyType(KeyType keyType);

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

        // Before the @context lookup below, which compares member names (issue #33).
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

        // Per the JCS suites' Create Proof algorithm (step 2): when the unsecured document has an
        // @context, the proof carries the same @context. Without one the proof would keep the
        // options' own, and Verify Proof (step 4.1) refuses a proof whose @context the document's
        // does not start with, so never issue it (PR #62 follow-up b).
        var hasContext = unsecuredDocument.TryGetProperty("@context", out var documentContext);
        if (!hasContext && proofOptions.Context is not null)
        {
            throw new ProofGenerationException(
                "The proof options carry an @context but the document to secure has none, so the proof would not verify.");
        }

        // A JSON null @context would be signed as "@context":null, a proof member the pipeline refuses when it reads the
        // proof (PR #62 review; issue #100).
        if (hasContext && documentContext.ValueKind == JsonValueKind.Null)
        {
            throw new ProofGenerationException(
                "The document to secure has a null @context, which the proof cannot carry, so the proof would not verify.");
        }

        var context = hasContext ? documentContext.Clone() : (JsonElement?)null;

        var proofConfig = proofOptions with
        {
            Cryptosuite = cryptosuite,
            Context = context,
            ProofValue = null,
        };

        // The configuration carries the caller's raw JSON (@context, extension members), which
        // serialization cannot always write (issue #33).
        var proofConfigElement = JsonInputCheck.SerializeChecked(
            proofConfig, DataProofsJsonOptions.ProofTypeInfo, "The proof configuration");

        byte[] canonicalProofConfig;
        byte[] canonicalDocument;
        try
        {
            canonicalProofConfig = JcsCanonicalizer.Canonicalize(proofConfigElement);
            canonicalDocument = JcsCanonicalizer.Canonicalize(unsecuredDocument);
        }
        catch (JcsFormatException ex)
        {
            throw new ProofGenerationException("The document or proof configuration could not be JCS-canonicalized.", ex);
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
        => VerifyProof(unsecuredDocument, proof, receivedProof: null, publicKey);

    /// <summary>
    /// Verifies a proof. The proof configuration hashed is <paramref name="receivedProof"/> with its
    /// <c>proofValue</c> member removed, as Verify Proof step 2 reads (issue #100); without one, the model's own
    /// serialization stands for it, because the model is then the proof that was received.
    /// </summary>
    /// <param name="unsecuredDocument">The secured document without its proof.</param>
    /// <param name="proof">The proof model: its members are checked.</param>
    /// <param name="receivedProof">The proof object the pipeline read <paramref name="proof"/> from, or <c>null</c>.</param>
    /// <param name="publicKey">The verification key material.</param>
    internal ProofVerificationResult VerifyProof(
        JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        JsonElement? receivedProof,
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

            if (!IsSupportedKeyType(publicKey.KeyType))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError,
                    $"Key type {publicKey.KeyType} is not supported by the {Name} cryptosuite.", proof);
            }

            if (proof.Created is not null && !XmlDateTimeStamp.TryParse(proof.Created, out _))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proof 'created' is not a valid dateTimeStamp.", proof);
            }

            if (proof.Expires is not null && !XmlDateTimeStamp.TryParse(proof.Expires, out _))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proof 'expires' is not a valid dateTimeStamp.", proof);
            }

            if (string.IsNullOrEmpty(proof.ProofValue))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proof carries no proofValue.", proof);
            }

            // The 2022/2019 suites REQUIRE base58-btc multibase proofValues ('z' header).
            if (!Multibase.TryDecode(proof.ProofValue, out var signature, out var encoding)
                || encoding != MultibaseEncoding.Base58Btc)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proofValue is not base58-btc multibase.", proof);
            }

            // JCS suites: when the proof carries @context, the secured document's @context
            // must start with the proof's @context values (in order); the document is then
            // canonicalized under the proof's @context.
            JsonObject? rewrittenDocument = null;
            if (proof.Context is { } proofContext)
            {
                if (!ContextStartsWith(unsecuredDocument, proofContext))
                {
                    return ProofVerificationResult.Failure(
                        ProofProblemCodes.ProofVerificationError,
                        "The secured document's @context does not start with the proof's @context.", proof);
                }

                rewrittenDocument = JsonObject.Create(unsecuredDocument)!;
                rewrittenDocument["@context"] = JsonNode.Parse(proofContext.GetRawText());
            }

            // Canonicalize an element, never a node: NetCid's JsonNode overloads of
            // JcsCanonicalizer.Canonicalize serialize through reflection-based System.Text.Json, which
            // trimmed and native-AOT hosts disable, so every proof carrying @context failed to verify
            // there (issue #27; the overloads are banned in BannedSymbols.txt). The conversion is a
            // transformation step: a document the node path rejected as untranscodable or over-deep
            // (JcsFormatException there) is rejected here as a JsonException, and both are the same
            // transformation failure. Only this conversion is mapped, so every other failure keeps the
            // problem code it had before.
            var documentToCanonicalize = unsecuredDocument;
            if (rewrittenDocument is not null)
            {
                try
                {
                    documentToCanonicalize = JsonSerializer.SerializeToElement(rewrittenDocument, DataProofsJsonOptions.JsonObjectTypeInfo);
                }
                catch (JsonException)
                {
                    return ProofVerificationResult.Failure(
                        ProofProblemCodes.ProofTransformationError, CanonicalizationFailedMessage, proof);
                }
            }

            // Verify Proof step 2: "a copy of securedDocument.proof with proofValue removed", hashed as received. The
            // model does not write back a member that was null in the JSON it was read from, so a re-serialized model
            // would drop members the received proof carries (issue #100). The pipeline refuses a null modeled member before this; this keeps every other member
            // exactly as received.
            var proofConfig = receivedProof is { } received
                ? WithoutProofValue(received)
                : JsonSerializer.SerializeToElement(proof with { ProofValue = null }, DataProofsJsonOptions.ProofTypeInfo);

            byte[] canonicalProofConfig;
            byte[] canonicalDocument;
            try
            {
                canonicalProofConfig = JcsCanonicalizer.Canonicalize(proofConfig);
                canonicalDocument = JcsCanonicalizer.Canonicalize(documentToCanonicalize);
            }
            catch (JcsFormatException)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofTransformationError, CanonicalizationFailedMessage, proof);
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

    // The received proof object without its proofValue member, every other member as received. An element, never a
    // node, goes to the canonicalizer (issue #27).
    private static JsonElement WithoutProofValue(JsonElement receivedProof)
    {
        var proofOptions = JsonObject.Create(receivedProof)!;
        proofOptions.Remove("proofValue");
        return JsonSerializer.SerializeToElement(proofOptions, DataProofsJsonOptions.JsonObjectTypeInfo);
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

    /// <summary>
    /// Returns <c>true</c> when the document's <c>@context</c> starts with all values of
    /// the proof's <c>@context</c> in the same order (scalars treated as single-element
    /// sequences), per the JCS suites' verification algorithms.
    /// </summary>
    private static bool ContextStartsWith(JsonElement document, JsonElement proofContext)
    {
        if (!document.TryGetProperty("@context", out var documentContext))
        {
            return false;
        }

        var proofValues = AsContextSequence(proofContext);
        var documentValues = AsContextSequence(documentContext);

        if (proofValues.Count > documentValues.Count)
        {
            return false;
        }

        for (var i = 0; i < proofValues.Count; i++)
        {
            if (!JsonElement.DeepEquals(proofValues[i], documentValues[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static List<JsonElement> AsContextSequence(JsonElement context)
        => context.ValueKind == JsonValueKind.Array
            ? [.. context.EnumerateArray()]
            : [context];
}
