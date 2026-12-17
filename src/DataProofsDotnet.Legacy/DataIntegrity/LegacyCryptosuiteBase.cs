using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Legacy.Internal;
using DataProofsDotnet.Rdfc;
using DataProofsDotnet.Rdfc.Internal;
using NetCid;
using NetCrypto;

namespace DataProofsDotnet.Legacy.DataIntegrity;

/// <summary>
/// Shared mechanics of the legacy Linked-Data-Signature cryptosuites
/// (<c>Ed25519Signature2020</c>, <c>EcdsaSecp256r1Signature2019</c>), implementing
/// zcap-dotnet's 2020-era wire convention byte-for-byte.
/// </summary>
/// <remarks>
/// <para>
/// This is deliberately NOT the 2022/2019 "separate proof-config + hash-concat" mechanic
/// of <c>JcsCryptosuite</c>/<c>RdfcCryptosuite</c> — those algorithms are wrong for this
/// family, which is why these suites do not subclass them.
/// </para>
/// <list type="bullet">
/// <item><description><see cref="LegacyCanonicalization.Jcs"/> (the back-compat default):
/// the signing input is <c>JCS(document-with-nested-proof)</c> — the document with the
/// proof (minus <c>proofValue</c>) re-inserted under a <c>proof</c> member. The canonical
/// UTF-8 bytes are fed DIRECTLY to the signer; the primitive hashes internally (Ed25519
/// over the message, P-256 ECDSA over <c>SHA-256(message)</c>).</description></item>
/// <item><description><see cref="LegacyCanonicalization.Rdfc"/>: the signing input is
/// <c>SHA-256(RDFC(proofOptions+@context)) ‖ SHA-256(RDFC(document))</c> — proof-options
/// hash FIRST, the 64-byte concatenation fed directly to the signer. Proof configuration
/// uses the document's <c>@context</c> when present. For RDFC verification a supplied proof
/// context must then match that value. A proof with no context inherits the document's.
/// </description></item>
/// </list>
/// <para>
/// The legacy family carries NO <c>cryptosuite</c> member on the wire and dispatches by
/// proof <c>type</c>. Two variants of the same algorithm share that <c>type</c>, so this
/// suite verifies under both conventions (the construction-time variant first), making the
/// JCS/RDFC distinction transparent to the verifier, unless it was constructed with
/// <see cref="LegacyVariantVerification.ConstructedVariantOnly"/>. The bridge to the DataProofs pipeline
/// (which strips the proof before calling) is re-nesting the proof at sign/verify time.
/// Immutable and thread-safe after construction (NFR-4).
/// </para>
/// <para>
/// <b>Limitations (fail-closed / documented).</b>
/// <list type="bullet">
/// <item><description><b>Proof chains:</b> the JCS convention nests only the single current
/// proof, so it cannot bind a W3C proof chain. When the unsecured document already carries a
/// <c>proof</c> member (the pipeline injects predecessors there for <c>previousProof</c>
/// chains), JCS <em>fails closed</em> — create throws, verify does not pass. Use the RDFC
/// variant (predecessors live in the canonicalized document) or a 2022/2019 suite for chains.
/// </description></item>
/// <item><description><b>RDFC needs every term defined:</b> RDF Dataset Canonicalization can
/// only sign terms the active JSON-LD <c>@context</c> defines, so the RDFC variant <em>fails
/// closed</em> on anything else (issue #36): create throws <see cref="ProofGenerationException"/>
/// and verify does not pass. That includes the proof configuration. The credentials/v2 context
/// does not define <c>Ed25519Signature2020</c> or <c>EcdsaSecp256r1Signature2019</c>, and without
/// them <c>created</c>, <c>proofPurpose</c>, <c>verificationMethod</c>, <c>challenge</c> and
/// <c>domain</c> would go unsigned. Include <c>https://w3id.org/security/suites/ed25519-2020/v1</c>
/// (bundled offline) for <c>Ed25519Signature2020</c>. No context is published for
/// <c>EcdsaSecp256r1Signature2019</c>, so supply one that defines its terms. Unmodeled proof
/// extensions such as <c>capabilityChain</c> need a defining context too. The
/// <see cref="LegacyCanonicalization.Jcs"/> default binds every member verbatim.</description></item>
/// </list>
/// </para>
/// </remarks>
internal abstract class LegacyCryptosuiteBase : ICryptosuite
{
    private protected static readonly DefaultCryptoProvider Crypto = new();

    private readonly LegacyCanonicalization _canonicalization;
    private readonly LegacyVariantVerification _verification;
    private readonly IRdfCanonicalizer? _rdfCanonicalizer;

    /// <param name="canonicalization">The canonicalization mechanic the create path uses
    /// (JCS is the back-compat default).</param>
    /// <param name="rdfCanonicalizer">The RDFC canonicalizer; defaults to the offline-default
    /// <see cref="RdfcDocumentCanonicalizer"/> when <see cref="LegacyCanonicalization.Rdfc"/>
    /// is selected. A canonicalizer is always retained so verify can fall back to RDFC.</param>
    /// <param name="verification">Whether verify falls back to the other variant.</param>
    protected LegacyCryptosuiteBase(
        LegacyCanonicalization canonicalization,
        IRdfCanonicalizer? rdfCanonicalizer,
        LegacyVariantVerification verification)
    {
        // An undefined value (a numeric string parsed from configuration) would otherwise act as
        // JCS or as Both and accept the variant the caller meant to refuse: every comparison below
        // reads "== Rdfc" or "== ConstructedVariantOnly", so any other value takes the default branch.
        if (!Enum.IsDefined(canonicalization))
            throw new ArgumentOutOfRangeException(nameof(canonicalization), canonicalization, "Undefined legacy canonicalization.");
        if (!Enum.IsDefined(verification))
            throw new ArgumentOutOfRangeException(nameof(verification), verification, "Undefined legacy variant verification.");

        _canonicalization = canonicalization;
        _verification = verification;
        // Always keep a canonicalizer available: by default verify falls back from JCS to RDFC
        // (and vice-versa) regardless of the create-path variant. Construct the offline
        // default lazily-but-eagerly here so the suite stays immutable and thread-safe.
        _rdfCanonicalizer = rdfCanonicalizer ?? new RdfcDocumentCanonicalizer();
    }

    /// <summary>The legacy proof <c>type</c> string (e.g. <c>Ed25519Signature2020</c>).</summary>
    protected abstract string LegacyProofType { get; }

    /// <inheritdoc />
    public abstract string Name { get; }

    /// <inheritdoc />
    public IReadOnlyCollection<string> SupportedProofTypes => [LegacyProofType];

    /// <summary>Whether the given key type is usable with this suite.</summary>
    protected abstract bool IsSupportedKeyType(KeyType keyType);

    /// <summary>
    /// Normalizes the signer's raw signature to the legacy wire form, or returns
    /// <c>null</c> when the encoding is unrecognized. Ed25519 is the 64-byte identity;
    /// P-256 transcodes DER → IEEE P1363.
    /// </summary>
    protected abstract byte[]? NormalizeSignature(byte[] signature, KeyType keyType);

    /// <summary>Verifies the wire-form signature over <paramref name="signingInput"/>.</summary>
    protected abstract bool VerifySignature(
        PublicKeyMaterial publicKey, ReadOnlySpan<byte> signingInput, ReadOnlySpan<byte> signature);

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

        // Before the proof-member and @context lookups and the JCS re-nesting below, which read
        // member names and materialize the document (issue #33).
        unsecuredDocument = JsonInputCheck.RequireValid(unsecuredDocument, "The document to secure");

        // The signer's KeyType getter is the caller's code too. Read it once, where it was first read, so every step
        // below sees one key type and the checks above keep their precedence (PR #62 follow-up d3).
        var keyType = signer.KeyType;
        if (!IsSupportedKeyType(keyType))
        {
            throw new ProofGenerationException(
                $"Key type {keyType} is not supported by the {Name} cryptosuite.");
        }

        // The legacy family is dispatched by type and names its algorithm by type. Accept
        // either the default Data Integrity type or this suite's own legacy type on the way
        // in; always EMIT the legacy type on the wire.
        if (!string.Equals(proofOptions.Type, DataIntegrityProof.DataIntegrityProofType, StringComparison.Ordinal)
            && !string.Equals(proofOptions.Type, LegacyProofType, StringComparison.Ordinal))
        {
            throw new ProofGenerationException(
                $"Proof options type must be '{DataIntegrityProof.DataIntegrityProofType}' or '{LegacyProofType}'.");
        }

        // Accept proof options whose cryptosuite names this suite (pipeline dispatch via
        // GetByName), but the legacy wire shape MUST NOT carry a cryptosuite member.
        if (proofOptions.Cryptosuite is { } requestedSuite
            && !string.Equals(requestedSuite, Name, StringComparison.Ordinal))
        {
            throw new ProofGenerationException(
                $"Proof options cryptosuite '{requestedSuite}' does not match '{Name}'.");
        }

        if (string.IsNullOrEmpty(proofOptions.ProofPurpose))
        {
            throw new ProofGenerationException("Proof options must declare a proofPurpose.");
        }

        if (string.IsNullOrEmpty(proofOptions.VerificationMethod))
        {
            throw new ProofGenerationException("Proof options must declare a verificationMethod.");
        }

        // proofConfig is what rides on the wire (and, minus proofValue, what is signed):
        // legacy type, NO cryptosuite, no proofValue. @context handling differs by variant.
        var proofConfig = proofOptions with
        {
            Type = LegacyProofType,
            Cryptosuite = null,
            ProofValue = null,
        };

        // The configuration carries the caller's raw JSON (@context, extension members), which
        // serialization cannot always write (issue #33).
        _ = JsonInputCheck.SerializeChecked(proofConfig, LegacyJson.ProofTypeInfo, "The proof configuration");

        // The JCS 2020-era convention nests the single current proof under "proof"; it has no
        // representation for a W3C proof chain. The pipeline injects predecessor proofs under the
        // document's "proof" member for chains (DataIntegrityProofPipeline), so a JCS create over
        // such a document would silently drop them — fail closed instead. The RDFC variant binds
        // chains (the predecessors live in the canonicalized document), as do the 2022/2019 suites.
        if (_canonicalization == LegacyCanonicalization.Jcs && HasProofMember(unsecuredDocument))
        {
            throw new ProofGenerationException(
                "The legacy JCS Linked-Data-Signature convention cannot secure a document that "
                + "already carries a 'proof' member (e.g. a W3C proof chain): those bytes would not "
                + "be bound. Use the RDFC variant or a 2022/2019 Data Integrity suite for proof chains.");
        }

        DataIntegrityProof wireProof;
        byte[] signingInput;
        string? mismatch = null;
        try
        {
            // For JCS the wire proof carries no @context (zcap nests the proof verbatim, without
            // one); for RDFC the proof options carry the document's @context. Either way the
            // emitted proof must equal the proofConfig that was used to build the signing input,
            // so it is fixed here, before the signer is awaited (issue #61 adversarial review).
            wireProof = _canonicalization == LegacyCanonicalization.Rdfc
                ? WithDocumentContext(proofConfig, unsecuredDocument)
                : proofConfig;
            signingInput = _canonicalization == LegacyCanonicalization.Rdfc
                ? BuildRdfcSigningInput(unsecuredDocument, wireProof, keyType, out mismatch)
                : BuildJcsSigningInput(unsecuredDocument, proofConfig);
        }
        catch (JcsFormatException ex) when (_canonicalization == LegacyCanonicalization.Jcs)
        {
            throw new ProofGenerationException(
                "The document or proof configuration could not be JCS-canonicalized.", ex);
        }
        catch (JsonLdDataLossException ex)
        {
            // VC Data Integrity 1.0 §2.4.3: what JSON-LD processing drops would not be signed (issue #36).
            throw new ProofGenerationException(
                "The document or proof configuration cannot be RDFC-canonicalized without losing data, so it cannot be secured.", ex);
        }
        catch (RdfCanonicalizationException ex)
        {
            throw new ProofGenerationException(
                "The document or proof configuration could not be RDFC-canonicalized.", ex);
        }
        catch (Exception ex) when (_canonicalization == LegacyCanonicalization.Jcs
            && ex is (JsonException or ArgumentException or InvalidOperationException))
        {
            // The separately valid document/configuration can exceed the JSON depth limit when
            // JCS nests the configuration under "proof". Map only transformation faults here;
            // the signer below must retain its own exception contract (PR #35 review).
            throw new ProofGenerationException(
                "The document or proof configuration could not be prepared for signing.", ex);
        }

        // Never issue a proof the verifier would refuse.
        if (mismatch is not null)
        {
            throw new ProofGenerationException(mismatch);
        }

        // The pipeline refuses a proof member that is JSON null (issue #100). The JCS variant emits the caller's @context
        // as given, so a Context holding a JSON null element would be written as "@context":null. Its signing input
        // strips null members, which is why nothing else noticed.
        if (JsonInputCheck.NullProofMember(
            JsonSerializer.SerializeToElement(wireProof, LegacyJson.ProofTypeInfo), LegacyJson.ProofTypeInfo) is { } nullMember)
        {
            throw new ProofGenerationException($"The proof member '{nullMember}' would be null, which verification refuses.");
        }

        var rawSignature = await signer.SignAsync(signingInput, cancellationToken).ConfigureAwait(false);
        var signature = NormalizeSignature(rawSignature, keyType)
            ?? throw new ProofGenerationException("The signer returned a signature in an unrecognized encoding.");

        return wireProof with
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

            // Legacy family: dispatch is by type; cryptosuite MUST be absent on the wire.
            if (!string.Equals(proof.Type, LegacyProofType, StringComparison.Ordinal))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError,
                    $"The proof type is not supported by the {Name} cryptosuite.", proof);
            }

            if (proof.Cryptosuite is not null)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError,
                    "A legacy Linked-Data-Signature proof must not carry a cryptosuite.", proof);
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

            // The legacy family REQUIRES base58-btc multibase proofValues ('z' header).
            if (!Multibase.TryDecode(proof.ProofValue, out var signature, out var encoding)
                || encoding != MultibaseEncoding.Base58Btc)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proofValue is not base58-btc multibase.", proof);
            }

            // The proof configuration is the proof without proofValue (and never a cryptosuite).
            var proofConfig = proof with { Cryptosuite = null, ProofValue = null };

            // A verifier cannot tell JCS from RDFC by the proof alone (same type, no
            // cryptosuite). Try the construction-time variant first, then (unless the suite accepts
            // only that variant) the other. NOTE: when the first variant does not verify, the second
            // attempt re-canonicalizes the same document — a second canonicalization pass on the hot
            // verify path. Construct the suite with the canonicalization its corpus actually uses so
            // the common case verifies on the first try.
            var first = _canonicalization;
            var second = first == LegacyCanonicalization.Jcs
                ? LegacyCanonicalization.Rdfc
                : LegacyCanonicalization.Jcs;

            if (TryVerifyVariant(unsecuredDocument, proofConfig, publicKey, signature, first, out var firstTransformError, out var firstDataLoss, out var firstSignatureRejected))
            {
                return ProofVerificationResult.Success(proof);
            }

            if (_verification == LegacyVariantVerification.ConstructedVariantOnly)
            {
                // One variant, so a data-loss failure is unambiguous: report it as the RDFC suites do.
                if (firstDataLoss)
                {
                    return ProofVerificationResult.Failure(
                        ProofProblemCodes.DataLossDetectionError,
                        "The document or proof configuration cannot be RDFC-canonicalized without losing data.", proof);
                }

                return firstTransformError
                    ? ProofVerificationResult.Failure(
                        ProofProblemCodes.ProofTransformationError,
                        "The document or proof configuration could not be canonicalized.", proof)
                    : ProofVerificationResult.FailureWithReason(
                        ProofProblemCodes.ProofVerificationError, "The signature did not verify.", proof,
                        firstSignatureRejected ? ProofProblemCodes.CryptographicVerificationFailed : null);
            }

            if (TryVerifyVariant(unsecuredDocument, proofConfig, publicKey, signature, second, out var secondTransformError, out _, out var secondSignatureRejected))
            {
                return ProofVerificationResult.Success(proof);
            }

            // If BOTH variants failed only because canonicalization could not be performed,
            // surface a transformation error; otherwise the signature simply did not verify.
            return firstTransformError && secondTransformError
                ? ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofTransformationError,
                    "The document or proof configuration could not be canonicalized.", proof)
                : ProofVerificationResult.FailureWithReason(
                    ProofProblemCodes.ProofVerificationError, "The signature did not verify.", proof,
                    firstSignatureRejected || secondSignatureRejected ? ProofProblemCodes.CryptographicVerificationFailed : null);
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
    /// Attempts verification under a single canonicalization variant. Returns <c>true</c>
    /// when the signature verifies; sets <paramref name="transformationFailed"/> when the
    /// failure was a canonicalization error (so the caller can distinguish a bad signature
    /// from an untransformable document), and <paramref name="dataLoss"/> when that error was
    /// RDFC refusing to drop or respell data. <paramref name="signatureRejected"/> is set when
    /// the cryptographic check ran and rejected the signature.
    /// </summary>
    private bool TryVerifyVariant(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofConfig,
        PublicKeyMaterial publicKey,
        byte[] signature,
        LegacyCanonicalization variant,
        out bool transformationFailed,
        out bool dataLoss,
        out bool signatureRejected)
    {
        transformationFailed = false;
        dataLoss = false;
        signatureRejected = false;

        // JCS cannot bind a document that still carries a "proof" member (a W3C proof chain the
        // pipeline injected): the convention nests only the current proof. Treat the JCS variant
        // as inapplicable so the RDFC fallback can run; if neither variant verifies, the overall
        // result is a fail-closed "the signature did not verify" (never a silent pass over the
        // unbound chain).
        if (variant == LegacyCanonicalization.Jcs && HasProofMember(unsecuredDocument))
        {
            transformationFailed = true;
            return false;
        }

        byte[] signingInput;
        string? mismatch = null;
        try
        {
            signingInput = variant == LegacyCanonicalization.Rdfc
                ? BuildRdfcSigningInput(
                    unsecuredDocument, WithDocumentContext(proofConfig, unsecuredDocument), publicKey.KeyType, out mismatch)
                : BuildJcsSigningInput(unsecuredDocument, proofConfig);
        }
        catch (Exception ex) when (ex is JcsFormatException or RdfCanonicalizationException)
        {
            transformationFailed = true;
            dataLoss = ex is JsonLdDataLossException;
            return false;
        }

        // RDFC uses the document context when present. Only accept a supplied proof
        // context when it agrees with that configuration. JCS signs its own nested proof.
        // This runs after canonicalization, so canonicalization failures, data loss included,
        // keep their own results.
        if (variant == LegacyCanonicalization.Rdfc
            && proofConfig.Context is { } proofContext
            && unsecuredDocument.TryGetProperty("@context", out var documentContext)
            && !JsonElement.DeepEquals(proofContext, documentContext))
        {
            return false;
        }

        // The pipeline decided on the proof's JSON; the signature covers the RDF. If the JCS variant
        // runs next it checks other bytes, which a proof rewritten for RDFC does not match.
        if (mismatch is not null)
        {
            return false;
        }

        signatureRejected = !VerifySignature(publicKey, signingInput, signature);
        return !signatureRejected;
    }

    /// <summary>
    /// Builds the JCS signing input: the document with the proof configuration (minus
    /// <c>proofValue</c>, minus <c>cryptosuite</c>) re-nested under a <c>proof</c> member,
    /// JCS-canonicalized. The UTF-8 bytes are signed directly (no explicit pre-hash).
    /// </summary>
    private static byte[] BuildJcsSigningInput(JsonElement unsecuredDocument, DataIntegrityProof proofConfig)
    {
        var docNode = JsonObject.Create(unsecuredDocument)!;
        docNode["proof"] = JsonSerializer.SerializeToNode(proofConfig, LegacyJson.ProofTypeInfo);
        var combined = JsonSerializer.SerializeToElement(docNode, LegacyJson.JsonObjectTypeInfo);

        // Drop null object members (preserving null array elements) before canonicalizing, so a
        // JsonElement round-tripped from the wire canonicalizes identically to a WhenWritingNull-
        // serialized model. This mirrors zcap-dotnet's JsonCanonicalizer.StripNullMembers and is
        // load-bearing for cross-stack byte-identity on any document/proof carrying explicit nulls
        // (RFC 8785 itself keeps nulls; the legacy stacks strip object-member nulls before signing).
        // An object root never strips to null, hence the null-forgiving operator.
        var stripped = StripNullMembers(combined)!;
        return JcsCanonicalizer.Canonicalize(
            JsonSerializer.SerializeToElement(stripped, LegacyJson.JsonNodeTypeInfo));
    }

    /// <summary>Whether <paramref name="document"/> already carries a top-level <c>proof</c> member.</summary>
    private static bool HasProofMember(JsonElement document)
        => document.ValueKind == JsonValueKind.Object && document.TryGetProperty("proof", out _);

    /// <summary>
    /// Rebuilds <paramref name="element"/> dropping every null-valued <em>object member</em> at any
    /// depth while preserving null <em>array elements</em> (RFC 8785 keeps those). Byte-for-byte
    /// equivalent to zcap-dotnet's <c>JsonCanonicalizer.StripNullMembers</c>.
    /// </summary>
    private static JsonNode? StripNullMembers(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var obj = new JsonObject();
                foreach (var property in element.EnumerateObject())
                {
                    if (property.Value.ValueKind == JsonValueKind.Null)
                    {
                        continue;
                    }

                    obj[property.Name] = StripNullMembers(property.Value);
                }

                return obj;

            case JsonValueKind.Array:
                var arr = new JsonArray();
                foreach (var item in element.EnumerateArray())
                {
                    arr.Add(item.ValueKind == JsonValueKind.Null ? null : StripNullMembers(item));
                }

                return arr;

            default:
                return JsonNode.Parse(element.GetRawText());
        }
    }

    /// <summary>
    /// Builds the RDFC signing input: <c>SHA-256(RDFC(proofOptions)) ‖ SHA-256(RDFC(document))</c>
    /// — proof-options hash FIRST. <paramref name="proofOptions"/> must already carry the
    /// context used for JSON-LD processing. <paramref name="mismatch"/> says how
    /// the proof options differ from their own canonical form, if they do.
    /// </summary>
    private byte[] BuildRdfcSigningInput(
        JsonElement unsecuredDocument, DataIntegrityProof proofOptions, KeyType keyType, out string? mismatch)
    {
        var canonicalProofOptions = _rdfCanonicalizer!.CanonicalizeJsonLd(
            JsonSerializer.SerializeToElement(proofOptions, LegacyJson.ProofTypeInfo),
            RdfCanonicalizationHashAlgorithm.Sha256);
        var canonicalDocument = _rdfCanonicalizer.CanonicalizeJsonLd(
            unsecuredDocument, RdfCanonicalizationHashAlgorithm.Sha256);
        mismatch = ProofOptionsBinding.Mismatch(canonicalProofOptions, proofOptions);

        // The legacy 2019/2020 suites are P-256/Ed25519 only — SHA-256 for both the RDFC
        // internal blank-node hash and the message digest. Concat is proofOptions ‖ document.
        var proofOptionsHash = Hash.Sha256(canonicalProofOptions);
        var documentHash = Hash.Sha256(canonicalDocument);

        var signingInput = new byte[proofOptionsHash.Length + documentHash.Length];
        proofOptionsHash.CopyTo(signingInput, 0);
        documentHash.CopyTo(signingInput, proofOptionsHash.Length);
        return signingInput;
    }

    /// <summary>
    /// Returns the proof options carrying the document's <c>@context</c> (the RDFC proof
    /// options always do). When the document has no <c>@context</c>, the proof's own is kept.
    /// </summary>
    private static DataIntegrityProof WithDocumentContext(DataIntegrityProof proofOptions, JsonElement document)
        => document.TryGetProperty("@context", out var documentContext)
            ? proofOptions with { Context = documentContext.Clone() }
            : proofOptions;
}
