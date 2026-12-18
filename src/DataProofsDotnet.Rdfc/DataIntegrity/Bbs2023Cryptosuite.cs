using System.Diagnostics.CodeAnalysis;
using System.Formats.Cbor;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Internal;
using DataProofsDotnet.Rdfc.Internal;
using NetCrypto;

namespace DataProofsDotnet.Rdfc.DataIntegrity;

/// <summary>
/// The <c>bbs-2023</c> selective-disclosure cryptosuite of Data Integrity BBS Cryptosuites
/// v1.0 (FR-12; CRD snapshot 2026-09-10). Unlike the deterministic-signature RDFC suites,
/// <c>bbs-2023</c> has a three-stage lifecycle that does not fit a plain sign/verify
/// <see cref="ICryptosuite"/>:
/// <list type="number">
/// <item><description><b>Base proof</b> (issuer): RDFC-1.0 canonicalize, HMAC-shuffle the
/// blank-node labels (FR-12), partition the N-Quads into a mandatory group (addressed by
/// JSON Pointers) and a selectively-disclosable remainder, BBS-sign the ordered messages,
/// and pack <c>bbsSignature</c>, <c>bbsHeader</c>, issuer <c>publicKey</c>, <c>hmacKey</c>,
/// and the mandatory pointers into a CBOR <c>proofValue</c> (<c>u2V0C…</c>).</description></item>
/// <item><description><b>Derive</b> (holder): re-partition against a selective-pointer set,
/// BBS-derive a zero-knowledge proof revealing only mandatory + selected messages, and emit
/// a reveal document with a derived CBOR <c>proofValue</c> (<c>u2V0D…</c>).</description></item>
/// <item><description><b>Verify</b> (verifier): reconstruct the disclosed messages from the
/// reveal document and the derived proof's label map, then BBS-verify the proof.</description></item>
/// </list>
/// </summary>
/// <remarks>
/// <para>
/// All cryptography routes through NetCrypto: BBS via <see cref="IBbsCryptoProvider"/>
/// (<see cref="BbsCiphersuite.Bls12381Sha256"/>), HMAC via the SHA-256-composed
/// <see cref="HmacSha256"/>, and multibase via NetCid. The CBOR coupling is contained in
/// <see cref="Bbs2023ProofValue"/>; no CBOR, dotNetRDF, or Newtonsoft type appears on this
/// type's surface (AC-7).
/// </para>
/// <para>
/// <b>Capability behavior (AC-6):</b> construction always succeeds; the lifecycle methods
/// throw NetCrypto's <see cref="BbsUnavailableException"/> when the BBS native library is
/// absent on the host. <see cref="IsAvailable"/> reports the capability without throwing.
/// </para>
/// <para>
/// <b>Key custody (issue #44).</b> A base proof can be created with a key that never leaves a key
/// store: the <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ICapableKeyStore, string, KeyInstanceId, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/> overload reads the public key from an
/// <see cref="ICapableKeyStore"/> and has the store produce the BBS signature
/// (<see cref="ICapableKeyStore.SignBbsAsync"/>), and takes no private-key bytes. The
/// <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/> overload takes the key as bytes; for the same key and inputs both produce
/// the same <c>proofValue</c>.
/// Baseline derivation and verification use only public material; holder-binding and pseudonym derivation and the
/// holder's base verification also use the holder's NetCrypto state (<see cref="DeriveHolderBindingProof"/>,
/// <see cref="DerivePseudonymProof"/>).
/// </para>
/// <para>
/// <b>Mandatory-disclosure binding.</b> The W3C suite binds the mandatory group into the BBS
/// signature <c>header</c>: <c>bbsHeader = SHA-256(proofConfig) ‖ SHA-256(mandatory N-Quads)</c>,
/// supplied at <see cref="IBbsCryptoProvider.Sign"/> (issuer) and
/// <see cref="IBbsCryptoProvider.DeriveProof"/> (holder, from the value carried in the base
/// proofValue). At verification the header is <em>recomputed</em> from the revealed mandatory
/// messages — never taken from the holder-controlled derived proofValue — so a holder that drops
/// or alters a mandatory statement produces a header that no longer matches the one committed by
/// the proof, and verification fails. This makes mandatory disclosure cryptographically enforced
/// (requires NetCrypto's BBS <c>header</c> parameter, ≥ 1.0.0).
/// </para>
/// <para>
/// The lifecycle follows the specification's algorithms as the reference implementation runs them
/// (<c>@digitalbazaar/bbs-2023-cryptosuite</c> over <c>di-sd-primitives</c>): the base proof signs
/// the non-mandatory N-Quads, with the mandatory ones bound through the BBS header; the derived
/// proof's indexes are relative (mandatory within the revealed N-Quads, selective within the
/// non-mandatory messages); the reveal document is selected from the document as the issuer wrote
/// it, so its blank nodes stay blank, and a node on a pointer's path keeps a blank node identifier only when its string
/// occurs elsewhere in the reveal, which keeps a shared node one node, or the node is a root whose selection has no
/// type, which keeps a graph the root names named (VC Data Integrity 1.1 §4.7.14 copies only identifiers that are not
/// blank node identifiers), while a value selected whole, or an identifier a pointer addresses, is copied as it is;
/// and the derived proof's label map is keyed by the reveal's canonical (<c>c14n*</c>) labels, which the verifier
/// recomputes by canonicalizing the reveal as given. The W3C derived-proof vector verifies here; the committed
/// cross-stack check exercises four sample disclosures, including mandatory-only disclosure and a disclosure from an
/// all-mandatory base. Unicode code-point ordering differs from the reference's UTF-16
/// ordering for some character pairs. The suite is pinned to a Candidate Recommendation draft (PRD §12.3).
/// </para>
/// <para>
/// Creation and derivation require <c>@context</c> only at the document root. Nested members
/// with that name are conservatively refused even inside literal JSON; root context definitions
/// can contain scoped contexts. With the built-in canonicalizer, JSON Pointers address the
/// original source layout and JSON literals can be disclosed only as whole values.
/// Derivation preserves the base proof context. Other skolemizer restrictions are recorded in FR-12.
/// </para>
/// </remarks>
public sealed class Bbs2023Cryptosuite : ICryptosuite
{
    /// <summary>The cryptosuite identifier, <c>bbs-2023</c>.</summary>
    public const string CryptosuiteName = "bbs-2023";

    private const string DataLossMessage =
        "The document or proof configuration cannot be RDFC-canonicalized without losing data, so it cannot be secured.";

    private const string PartOfAValue = "A JSON pointer selects part of a value, not a whole statement of the document.";
    private const string PointerMismatch = "A JSON pointer does not match the document.";
    private const string StoredMandatoryPointerMismatch =
        "A mandatory pointer in the base proof does not resolve to a selectable value.";

    private const string InvalidPrivateKey = "The bbs-2023 private key is not a valid BLS12-381-G2 key.";

    private const string SingleBaseProof = "The secured base document must carry a single proof object.";

    private const string InvalidHolderCommitment =
        "The holder commitment is not a valid Blind BBS draft-05 holder-binding commitment and proof.";

    private const string InvalidPseudonymCommitment =
        "The pseudonym commitment is not a valid BBS per-verifier linkability draft-05 commitment and proof for this feature.";

    private const string InvalidSignerNymEntropy =
        "The signer_nym_entropy must be 32 bytes, a BLS12-381 scalar greater than zero and less than the group order.";

    // NetCrypto 2.0.0 accepts a pseudonym context (nym_domain) of 1 byte through 1 MiB.
    private const int MaxPseudonymContextLength = 1024 * 1024;

    // NetCrypto 2.0.0 limits the Blind BBS holder-binding profile, and its two pseudonym profiles (issue #74), to this
    // many issuer messages at signing, derivation and verification, whatever MaxProofMessageCount allows.
    internal const int HolderBindingMaxMessages = 4096;

    // A throwaway issuer key: SignHolderBinding validates the holder's commitment and its proof before it signs, and
    // that check does not depend on the key or the messages, so signing nothing under this key checks a commitment
    // without the issuer's key. The signature is discarded (issue #73 Decision 7).
    private static readonly byte[] CommitmentCheckKey =
    [
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ];

    // A BLS12-381 secret scalar.
    internal const int PrivateKeyLength = 32;

    private static readonly DefaultKeyGenerator KeyGenerator = new();

    private readonly IRdfCanonicalizer _canonicalizer;
    private readonly IBbsCryptoProvider _bbs;

    /// <summary>
    /// Creates the suite over <paramref name="canonicalizer"/>, or over the offline-default RDFC
    /// canonicalizer (FR-10) when it is omitted or <see langword="null"/>. One public constructor,
    /// so reflection-based activation has a single candidate (PR #39).
    /// </summary>
    public Bbs2023Cryptosuite(IRdfCanonicalizer? canonicalizer = null)
        : this(canonicalizer, new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256))
    {
    }

    /// <summary>Creates a suite with a custom message limit for native verification of derived BBS proofs.</summary>
    /// <param name="maxProofMessageCount">
    /// The maximum count of non-mandatory N-Quads in the issued credential, including the BBS messages
    /// revealed in the derived proof and those that remain undisclosed.
    /// </param>
    /// <param name="canonicalizer">The RDF canonicalizer, or <see langword="null"/> to use the offline default.</param>
    /// <returns>A suite configured with the requested limit.</returns>
    /// <remarks>
    /// The limit applies separately to native verification of each derived proof. Zero permits only
    /// proofs covering zero BBS messages. <see cref="int.MaxValue"/> disables the message-count budget.
    /// The 1 MiB <c>proofValue</c> character limit and any separate document-processing or application
    /// admission limits still apply. With an available BBS provider, an over-limit result reports the
    /// total message count and the configured limit before calling the verifier. If the provider is
    /// unavailable at this stage, <see cref="BbsUnavailableException"/> propagates. A holder-binding or pseudonym derived
    /// proof (experimental) is also bound by NetCrypto 2.0.0's cap of 4,096 issuer messages for those profiles: a larger
    /// limit, <see cref="int.MaxValue"/> included, still refuses more, and the result then reports 4,096.
    /// </remarks>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="maxProofMessageCount"/> is negative.</exception>
    public static Bbs2023Cryptosuite CreateWithProofMessageLimit(
        int maxProofMessageCount, IRdfCanonicalizer? canonicalizer = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxProofMessageCount);
        return new Bbs2023Cryptosuite(canonicalizer, new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256)
        {
            MaxProofMessageCount = maxProofMessageCount,
        });
    }

    // Tests can substitute a BBS provider and supply a limit for it. The default provider owns
    // its limit. Reflection-based activation still has a single public candidate (PR #39).
    internal Bbs2023Cryptosuite(
        IRdfCanonicalizer? canonicalizer, IBbsCryptoProvider bbs, int? proofMessageLimit = null)
    {
        _canonicalizer = canonicalizer ?? new RdfcDocumentCanonicalizer();
        _bbs = bbs;
        ProofMessageLimit = (bbs as DefaultBbsCryptoProvider)?.MaxProofMessageCount ?? proofMessageLimit;
    }

    internal int? ProofMessageLimit { get; }

    /// <inheritdoc />
    public string Name => CryptosuiteName;

    /// <summary>
    /// Whether the BBS native library is usable on this host. When <c>false</c>, the
    /// lifecycle methods throw <see cref="BbsUnavailableException"/>; registration and
    /// construction still succeed (AC-6). Importing BLS public keys through
    /// <see cref="PublicKeyMaterial"/> and generating BLS keys through the default
    /// key generator use a separate native BLS binding.
    /// </summary>
    public bool IsAvailable => _bbs.IsAvailable;

    /// <summary>
    /// Whether this host can use anonymous holder binding: the BBS native library is present and provides NetCrypto's
    /// Blind BBS draft-05 holder-binding operations. When <see langword="false"/>, the holder-binding methods throw
    /// <see cref="BbsUnavailableException"/> when they reach a BBS operation. Derived-proof verification of a
    /// well-formed holder-binding proof returns the reason <see cref="ProofProblemCodes.UnsupportedBbsFeature"/> when the
    /// library is present without these operations, and throws <see cref="BbsUnavailableException"/>, as for any
    /// <c>bbs-2023</c> proof, when there is no library.
    /// </summary>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.UrlFormat)]
    public bool IsHolderBindingAvailable => HolderBindingSupported;

    // The same answer for the suite's own non-experimental code, which may not use an experimental member.
    private bool HolderBindingSupported => _bbs is IBbsHolderBindingProvider holder && holder.IsHolderBindingAvailable;

    // The holder-binding operations of the configured provider; a provider without them cannot hold the feature.
    private IBbsHolderBindingProvider HolderBindingProvider => _bbs as IBbsHolderBindingProvider
        ?? throw new BbsUnavailableException(
            "The configured BBS provider does not offer holder binding, so bbs-2023 anonymous holder binding cannot be used.");

    /// <summary>
    /// Whether this host can use <c>bbs-2023</c> pseudonyms (issue #74): the BBS native library is present and provides
    /// NetCrypto's BBS per-verifier linkability draft-05 operations. When <see langword="false"/>, the pseudonym methods
    /// throw <see cref="BbsUnavailableException"/> when they reach a BBS operation. Derived-proof verification of a
    /// well-formed pseudonym proof returns the reason <see cref="ProofProblemCodes.UnsupportedBbsFeature"/> when the
    /// library is present without these operations, and throws <see cref="BbsUnavailableException"/>, as for any
    /// <c>bbs-2023</c> proof, when there is no library.
    /// </summary>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    public bool IsPseudonymAvailable => PseudonymSupported;

    // The same answer for the suite's own non-experimental code.
    private bool PseudonymSupported => _bbs is IBbsPseudonymProvider pseudonyms && pseudonyms.IsPseudonymAvailable;

    // The pseudonym operations of the configured provider.
    private IBbsPseudonymProvider PseudonymProvider => _bbs as IBbsPseudonymProvider
        ?? throw new BbsUnavailableException(
            "The configured BBS provider does not offer pseudonyms, so bbs-2023 pseudonyms cannot be used.");

    // Whether the host provides an optional feature's operations; the baseline needs only the BBS library.
    private bool FeatureSupported(Bbs2023Feature feature) => feature switch
    {
        Bbs2023Feature.HolderBinding => HolderBindingSupported,
        Bbs2023Feature.Pseudonym or Bbs2023Feature.HolderBindingPseudonym => PseudonymSupported,
        _ => _bbs.IsAvailable,
    };

    /// <summary>
    /// Not supported: <c>bbs-2023</c> base proofs require an ordered BBS multi-message
    /// signing key, not a single-message <see cref="ISigner"/>. Use a <c>CreateBaseProofAsync</c>
    /// overload: <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ICapableKeyStore, string, KeyInstanceId, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/> signs with a key held in a key store, and
    /// <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/> takes the key as bytes.
    /// </summary>
    /// <exception cref="NotSupportedException">Always.</exception>
    public Task<DataIntegrityProof> CreateProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ISigner signer,
        CancellationToken cancellationToken = default)
        => throw new NotSupportedException(
            "bbs-2023 base proofs are created with CreateBaseProofAsync (an ordered BBS key), not a single-message ISigner.");

    /// <summary>
    /// Creates a <c>bbs-2023</c> <b>base proof</b> over <paramref name="unsecuredDocument"/>
    /// (issuer side, spec §3.3.1). The mandatory N-Quad group is addressed by
    /// <paramref name="mandatoryPointers"/>; everything else is selectively disclosable by a
    /// holder via <see cref="DeriveProof"/>.
    /// </summary>
    /// <remarks>
    /// This overload takes the private key as bytes. An issuer whose key must stay in a key store
    /// uses the <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ICapableKeyStore, string, KeyInstanceId, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/> overload, which produces the same <c>proofValue</c> for the
    /// same key and inputs (issue #44). The key is read once, into a pinned copy that is cleared after use, and the
    /// public key the proof carries and the signature both come from that copy.
    /// </remarks>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>,
    /// cryptosuite <c>bbs-2023</c>); no <c>proofValue</c>.</param>
    /// <param name="bbsPrivateKey">The issuer's 32-byte BLS12-381-G2 BBS private key.</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the
    /// always-revealed group. A set covering every statement is valid. The empty pointer
    /// (<c>""</c>) selects the whole document.</param>
    /// <param name="cancellationToken">Cancels the signing operation.</param>
    /// <returns>The completed base proof including its <c>u2V0C…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ProofGenerationException">The options, document, pointers or keys are invalid
    /// for this suite, or a mandatory pointer selects only part of a value.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "Owner's choice (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public Task<DataIntegrityProof> CreateBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ReadOnlyMemory<byte> bbsPrivateKey,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(proofOptions);
        ArgumentNullException.ThrowIfNull(mandatoryPointers);

        // The document is copied first, as at every entry point: reading the key can run code of the caller's (the
        // GetSpan of a MemoryManager<byte> behind it), which must not change the document before it is copied (PR #62
        // review). The key is then read once, before the options' dictionary and the pointer collection run. A
        // canonicalizer of the caller's runs between deriving the public key and signing, so both use this copy;
        // otherwise the proof could pack one key's public key with another key's signature (PR #62 follow-up d1).
        unsecuredDocument = JsonInputCheck.Owned(unsecuredDocument, "The document to secure");
        return WithKeyCopy(bbsPrivateKey.Span, privateKey =>
        {
            var request = ValidateBaseProofRequest(unsecuredDocument, proofOptions, hmacKey, mandatoryPointers);
            cancellationToken.ThrowIfCancellationRequested();

            var publicKey = PublicKeyOf(privateKey, bbsPrivateKey.Length);
            var input = PrepareBaseProof(request);
            var bbsSignature = _bbs.Sign(privateKey, input.Messages, input.BbsHeader);

            return Task.FromResult(PackBaseProof(request, input, bbsSignature, publicKey));
        });
    }

    /// <summary>
    /// Runs <paramref name="use"/> over one copy of the caller's private key, which the collector never moves and
    /// which is cleared when <paramref name="use"/> returns or throws (PR #62 review). A key of another length than
    /// <see cref="PrivateKeyLength"/> is refused by the length the caller gave (<see cref="PublicKeyOf"/>), so at most one
    /// byte more is copied: a caller's oversized buffer is never copied or pinned whole, and a cut-down copy is never a
    /// key's length. The copy is cleared as soon as <paramref name="use"/> returns, so <paramref name="use"/> must be
    /// done with the key by then: one that awaits would carry on with a cleared key.
    /// </summary>
    internal static T WithKeyCopy<T>(ReadOnlySpan<byte> privateKey, Func<byte[], T> use)
    {
        var copy = GC.AllocateUninitializedArray<byte>(Math.Min(privateKey.Length, PrivateKeyLength + 1), pinned: true);
        try
        {
            privateKey[..copy.Length].CopyTo(copy);
            return use(copy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(copy);
        }
    }

    /// <summary>
    /// Creates a <c>bbs-2023</c> <b>base proof</b> over <paramref name="unsecuredDocument"/>
    /// (issuer side, spec §3.3.1) with a BLS12-381-G2 key that stays in
    /// <paramref name="keyStore"/>: the store produces the BBS signature
    /// (<see cref="ICapableKeyStore.SignBbsAsync"/>) and reports the public key, and no private-key
    /// bytes pass through this overload (issue #44). Everything else is as in the
    /// <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/> overload, which takes the key as bytes and produces the same
    /// <c>proofValue</c> for the same key and inputs.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The store is called twice, after every input has been checked:
    /// <see cref="ICapableKeyStore.GetInfoAsync(string, KeyInstanceId, CancellationToken)"/> for the
    /// public key, which the base proof carries, then <see cref="ICapableKeyStore.SignBbsAsync"/> under
    /// <see cref="KeyStoreAlgorithms.BbsBls12381Sha256"/>. <paramref name="instanceId"/> names the key
    /// instance the caller means, so an alias rebound to another key since fails instead of signing
    /// under it.
    /// </para>
    /// <para>
    /// The signature the store returns is verified under the key's public key over the signed
    /// messages and header before the proof is assembled, so a store that answers with another key's
    /// signature, or a malformed one, issues no proof. This costs
    /// one BBS verification per base proof and needs the BBS native library on this host, as the
    /// other lifecycle methods do.
    /// </para>
    /// <para>
    /// <b>What the store sees.</b> A BBS signature covers the messages themselves, not a hash of them,
    /// so the store receives the document's non-mandatory statements as canonical N-Quads, in the
    /// clear: the claims a holder may later withhold. The mandatory statements reach it only through
    /// the header, as a SHA-256 hash, and the HMAC key does not reach it. A remote key service
    /// therefore learns the credential's selectively disclosable content, which an
    /// <see cref="ISigner"/> for the other suites, signing a hash, never sees.
    /// When every statement is mandatory, <see cref="ICapableKeyStore.SignBbsAsync"/> receives an
    /// empty message list and the BBS header. The store must support that request to issue the proof.
    /// </para>
    /// <para>
    /// The HMAC key is not signing-key material: the holder receives it inside the base proof to
    /// derive. Draw a fresh one per credential, for example with
    /// <c>RandomNumberGenerator.GetBytes(32)</c>.
    /// </para>
    /// </remarks>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>,
    /// cryptosuite <c>bbs-2023</c>); no <c>proofValue</c>.</param>
    /// <param name="keyStore">The store that holds the issuer's BLS12-381-G2 key.</param>
    /// <param name="alias">The key's alias in <paramref name="keyStore"/>.</param>
    /// <param name="instanceId">The key instance <paramref name="alias"/> must hold, as returned when
    /// the key was generated or imported (<see cref="StoredKeyInfo.InstanceId"/>).</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the
    /// always-revealed group. A set covering every statement is valid. The empty pointer
    /// (<c>""</c>) selects the whole document.</param>
    /// <param name="cancellationToken">Cancels the operation; passed to both store calls.</param>
    /// <returns>The completed base proof including its <c>u2V0C…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofOptions"/>,
    /// <paramref name="keyStore"/>, <paramref name="alias"/> or <paramref name="mandatoryPointers"/> is
    /// <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException"><paramref name="alias"/> is empty or
    /// <paramref name="instanceId"/> is the default value; or the store refuses the alias, the instance
    /// id or a request exceeding its message-count or <see cref="KeyStoreCapability.MaxInputBytes"/>
    /// bounds.</exception>
    /// <exception cref="ProofGenerationException">The options, document or pointers are invalid for
    /// this suite, or a mandatory pointer selects only part of a value. Also thrown when the stored
    /// key is not a BLS12-381-G2 key or the store's signature does not verify under its public key.</exception>
    /// <exception cref="KeyNotFoundException"><paramref name="alias"/> holds no key in the store, or a
    /// key instance other than <paramref name="instanceId"/>.</exception>
    /// <exception cref="KeyStoreException">The store does not offer BBS signing for the key
    /// (<see cref="KeyStoreError.Unsupported"/>), or its backend failed.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable on this host;
    /// raised before the store is called.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was
    /// canceled.</exception>
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "Owner's choice (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public async Task<DataIntegrityProof> CreateBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ICapableKeyStore keyStore,
        string alias,
        KeyInstanceId instanceId,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        CancellationToken cancellationToken = default)
    {
        RequireStoreKey(keyStore, alias, instanceId);
        var request = ValidateBaseProofRequest(unsecuredDocument, proofOptions, hmacKey, mandatoryPointers);
        return await CreateBaseProofInStoreAsync(request, keyStore, alias, instanceId, cancellationToken).ConfigureAwait(false);
    }

    private static void RequireStoreKey(ICapableKeyStore keyStore, string alias, KeyInstanceId instanceId)
    {
        ArgumentNullException.ThrowIfNull(keyStore);
        ArgumentException.ThrowIfNullOrEmpty(alias);
        if (string.IsNullOrEmpty(instanceId.Value))
        {
            throw new ArgumentException("The key instance id must be the one the store returned for the key.", nameof(instanceId));
        }
    }

    // The key-store issuance of both features, after the caller's inputs were copied and checked.
    private async Task<DataIntegrityProof> CreateBaseProofInStoreAsync(
        BaseProofRequest request, ICapableKeyStore keyStore, string alias, KeyInstanceId instanceId,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // A host without BBS could not check the store's signature; say so before asking the store to sign.
        if (!_bbs.IsAvailable)
        {
            throw new BbsUnavailableException("The BBS native library is not available on this host, so bbs-2023 cannot be used.");
        }

        // Everything that reads the caller's inputs runs before the first await, so every input fault
        // is reported before the store is called and nothing the caller holds is read after it. That includes the
        // holder's commitment: the store would refuse an invalid one only after it is called.
        var input = PrepareBaseProof(request);
        RequireValidCommitment(request);

        cancellationToken.ThrowIfCancellationRequested();

        var info = await keyStore.GetInfoAsync(alias, instanceId, cancellationToken).ConfigureAwait(false)
            ?? throw new KeyNotFoundException($"The key store holds no key under alias '{alias}' with the given instance id.");
        if (info.KeyType != KeyType.Bls12381G2)
        {
            throw new ProofGenerationException($"The key-store key has type {info.KeyType}; bbs-2023 needs a BLS12-381-G2 key.");
        }

        var publicKey = info.PublicKey;
        if (publicKey.Length != Bbs2023ProofValue.BbsPublicKeyLength)
        {
            throw new ProofGenerationException(
                $"The key store reported a BLS12-381-G2 public key of {publicKey.Length} bytes, not {Bbs2023ProofValue.BbsPublicKeyLength}.");
        }

        // The store gets copies, so whatever it does with the buffers it is handed, the check below
        // runs over the messages and header this method computed.
        var messages = input.Messages.Select(message => (ReadOnlyMemory<byte>)message.AsSpan().ToArray()).ToArray();
        if (request.Feature == Bbs2023Feature.HolderBinding && request.Commitment is { } holderCommitment)
        {
            var blindRequest = new KeyBbsBlindSignRequest(
                alias,
                instanceId,
                KeyStoreAlgorithms.BbsBlindBls12381Sha256,
                messages,
                input.BbsHeader.AsSpan().ToArray(),
                holderCommitment.AsSpan().ToArray());
            var blind = await keyStore.SignBbsBlindAsync(blindRequest, cancellationToken).ConfigureAwait(false);

            // NetCrypto 2.0.0 verifies a blind signature only with the holder's secret and blinding factor, so the
            // issuer can check its length and nothing more; the holder verifies it on receipt
            // (VerifyHolderBindingBaseProof).
            var blindSignature = blind is null ? [] : blind.AsSpan().ToArray();
            if (blindSignature.Length != Bbs2023ProofValue.BbsSignatureLength)
            {
                throw new ProofGenerationException(FormattableString.Invariant(
                    $"The key store returned a blind BBS signature of {blindSignature.Length} bytes, not {Bbs2023ProofValue.BbsSignatureLength}, so no base proof was created."));
            }

            return PackBaseProof(request, input, blindSignature, publicKey);
        }

        if (Bbs2023ProofValue.IsPseudonymFeature(request.Feature))
        {
            var pseudonymRequest = new KeyBbsPseudonymSignRequest(
                alias,
                instanceId,
                KeyStoreAlgorithms.BbsPseudonymBls12381Sha256,
                messages,
                input.BbsHeader.AsSpan().ToArray(),
                ProfileOf(request.Feature),
                request.Commitment!.AsSpan().ToArray(),
                request.SignerNymEntropy!.AsSpan().ToArray());
            var returnedPseudonym = await keyStore.SignBbsPseudonymAsync(pseudonymRequest, cancellationToken).ConfigureAwait(false);

            // As for a blind signature: NetCrypto 2.0.0 verifies a pseudonym signature only with the holder's nym secret
            // and blinding factor, so the issuer checks its length; the holder verifies it on receipt
            // (VerifyPseudonymBaseProof).
            var pseudonymSignature = returnedPseudonym is null ? [] : returnedPseudonym.AsSpan().ToArray();
            if (pseudonymSignature.Length != Bbs2023ProofValue.BbsSignatureLength)
            {
                throw new ProofGenerationException(FormattableString.Invariant(
                    $"The key store returned a pseudonym BBS signature of {pseudonymSignature.Length} bytes, not {Bbs2023ProofValue.BbsSignatureLength}, so no base proof was created."));
            }

            return PackBaseProof(request, input, pseudonymSignature, publicKey);
        }

        var signRequest = new KeyBbsSignRequest(
            alias,
            instanceId,
            KeyStoreAlgorithms.BbsBls12381Sha256,
            messages,
            input.BbsHeader.AsSpan().ToArray());
        var returned = await keyStore.SignBbsAsync(signRequest, cancellationToken).ConfigureAwait(false);

        // A copy, so the bytes checked are the bytes packed.
        var bbsSignature = returned is null ? [] : returned.AsSpan().ToArray();
        if (!SignatureVerifies(publicKey, bbsSignature, input))
        {
            throw new ProofGenerationException(
                "The key store's BBS signature does not verify under the key's public key, so no base proof was created.");
        }

        return PackBaseProof(request, input, bbsSignature, publicKey);
    }

    /// <summary>
    /// Creates a <c>bbs-2023</c> base proof with <b>anonymous holder binding</b> (spec §3.3.1–3.3.2,
    /// <c>featureOption</c> <c>"anonymous_holder_binding"</c>, §4.1): the BBS signature is a Blind BBS signature over
    /// the document's non-mandatory statements and the holder's committed secret, so only the holder who knows that
    /// secret can derive a proof that verifies (<see cref="DeriveHolderBindingProof"/>).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The profile is Blind BBS draft-05 (<c>draft-irtf-cfrg-bbs-blind-signatures-05</c>) with BLS12-381-SHA-256, interface
    /// identifier <c>BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_BLIND_H2G_HM2S_</c>, one hashed holder message, and NetCrypto
    /// 2.0.0's implementation. The W3C specification cites draft-02 and marks its optional features at risk, and later
    /// drafts changed the proof format, so this API is experimental and its wire profile can change in a minor
    /// release. The base proof's header is <c>0xd95d04</c>; it has the baseline's five components.
    /// </para>
    /// <para>
    /// The holder creates the commitment with NetCrypto (<see cref="IBbsHolderBindingProvider.CreateHolderBindingCommitment"/>
    /// or <see cref="IBbsHolderBindingCustody"/>) and sends its <see cref="IBbsHolderBindingCommitment.CommitmentWithProof"/>.
    /// Signing validates the commitment's proof of knowledge. BBS signing is deterministic, so for the same key,
    /// commitment and inputs both overloads produce the same <c>proofValue</c>. Other inputs, copying and the HMAC key are
    /// as for <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/>.
    /// NetCrypto 2.0.0 limits the profile to 4,096 non-mandatory statements.
    /// </para>
    /// </remarks>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>, cryptosuite <c>bbs-2023</c>); no
    /// <c>proofValue</c>.</param>
    /// <param name="bbsPrivateKey">The issuer's 32-byte BLS12-381-G2 BBS private key.</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the always-revealed
    /// group.</param>
    /// <param name="holderCommitment">The holder's 144-byte <c>commitment_with_proof</c>.</param>
    /// <param name="cancellationToken">Cancels the signing operation.</param>
    /// <returns>The completed base proof including its <c>u2V0E…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofOptions"/> or <paramref name="mandatoryPointers"/>
    /// is null.</exception>
    /// <exception cref="ProofGenerationException">The options, document, pointers or keys are invalid for this suite;
    /// the commitment is not 144 bytes or its proof is invalid; or the document has more than 4,096 non-mandatory
    /// statements.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its holder-binding operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.UrlFormat)]
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "As for CreateBaseProofAsync (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public Task<DataIntegrityProof> CreateHolderBindingBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ReadOnlyMemory<byte> bbsPrivateKey,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> holderCommitment,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(proofOptions);
        ArgumentNullException.ThrowIfNull(mandatoryPointers);

        // As in CreateBaseProofAsync: the document is copied first, then the key once; the other inputs, the
        // commitment among them, are copied by ValidateBaseProofRequest.
        unsecuredDocument = JsonInputCheck.Owned(unsecuredDocument, "The document to secure");
        return WithKeyCopy(bbsPrivateKey.Span, privateKey =>
        {
            var request = ValidateBaseProofRequest(
                unsecuredDocument, proofOptions, hmacKey, mandatoryPointers, Bbs2023Feature.HolderBinding, holderCommitment);
            cancellationToken.ThrowIfCancellationRequested();

            var publicKey = PublicKeyOf(privateKey, bbsPrivateKey.Length);
            var input = PrepareBaseProof(request);
            var bbsSignature = SignHolderBinding(privateKey, request.Commitment!, input);

            return Task.FromResult(PackBaseProof(request, input, bbsSignature, publicKey));
        });
    }

    /// <summary>
    /// Creates a <c>bbs-2023</c> base proof with anonymous holder binding, as the raw-key
    /// <see cref="CreateHolderBindingBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, ReadOnlyMemory{byte}, CancellationToken)"/>
    /// overload does, with a BLS12-381-G2 key that stays in <paramref name="keyStore"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every input is checked before the store is called, as in the baseline key-store overload (issue #44), and so is
    /// the holder's commitment: its proof of knowledge is checked by signing nothing under a throwaway key, because
    /// NetCrypto 2.0.0 offers no other check. The store is then called twice:
    /// <see cref="ICapableKeyStore.GetInfoAsync(string, KeyInstanceId, CancellationToken)"/> for the public key, then
    /// <see cref="ICapableKeyStore.SignBbsBlindAsync"/> under <see cref="KeyStoreAlgorithms.BbsBlindBls12381Sha256"/>
    /// with copies of the messages, the header and the commitment.
    /// </para>
    /// <para>
    /// <b>The returned signature is checked for length only.</b> Unlike the baseline overload, this one cannot verify
    /// what the store returns: NetCrypto 2.0.0 verifies a blind signature only with the holder's secret and blinding
    /// factor. A wrong signature yields a base proof the holder refuses on receipt with
    /// <see cref="VerifyHolderBindingBaseProof"/>. What the store sees is as for the baseline overload, plus the
    /// holder's public commitment.
    /// </para>
    /// </remarks>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>, cryptosuite <c>bbs-2023</c>); no
    /// <c>proofValue</c>.</param>
    /// <param name="keyStore">The store that holds the issuer's BLS12-381-G2 key.</param>
    /// <param name="alias">The key's alias in <paramref name="keyStore"/>.</param>
    /// <param name="instanceId">The key instance <paramref name="alias"/> must hold.</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the always-revealed
    /// group.</param>
    /// <param name="holderCommitment">The holder's 144-byte <c>commitment_with_proof</c>.</param>
    /// <param name="cancellationToken">Cancels the operation; passed to both store calls.</param>
    /// <returns>The completed base proof including its <c>u2V0E…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofOptions"/>, <paramref name="keyStore"/>,
    /// <paramref name="alias"/> or <paramref name="mandatoryPointers"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="alias"/> is empty or <paramref name="instanceId"/> is the
    /// default value; or the store refuses the request.</exception>
    /// <exception cref="ProofGenerationException">The options, document, pointers or commitment are invalid, the
    /// document has more than 4,096 non-mandatory statements, the stored key is not a BLS12-381-G2 key, or the store
    /// returns a signature that is not 80 bytes.</exception>
    /// <exception cref="KeyNotFoundException"><paramref name="alias"/> holds no key in the store, or a key instance
    /// other than <paramref name="instanceId"/>.</exception>
    /// <exception cref="KeyStoreException">The store does not offer blind BBS signing for the key, or its backend
    /// failed.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its holder-binding operations, are
    /// unavailable on this host; raised before the store is called.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.UrlFormat)]
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "As for CreateBaseProofAsync (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public async Task<DataIntegrityProof> CreateHolderBindingBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ICapableKeyStore keyStore,
        string alias,
        KeyInstanceId instanceId,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> holderCommitment,
        CancellationToken cancellationToken = default)
    {
        RequireStoreKey(keyStore, alias, instanceId);
        var request = ValidateBaseProofRequest(
            unsecuredDocument, proofOptions, hmacKey, mandatoryPointers, Bbs2023Feature.HolderBinding, holderCommitment);
        if (!IsHolderBindingAvailable)
        {
            throw new BbsUnavailableException(
                "The BBS native library does not provide Blind BBS holder binding on this host, so the base proof cannot be created.");
        }

        return await CreateBaseProofInStoreAsync(request, keyStore, alias, instanceId, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Creates a <c>bbs-2023</c> base proof with <b>credential-bound pseudonyms</b> (spec §3.3.1–3.3.2,
    /// <c>featureOption</c> <c>"pseudonym"</c>, §4.2): the BBS signature binds the holder's committed nym secret, mixed
    /// with <paramref name="signerNymEntropy"/>, so the holder can later prove a pseudonym that is stable for one context
    /// and unlinkable across contexts (<see cref="DerivePseudonymProof"/>).
    /// </summary>
    /// <remarks>
    /// <para>
    /// The profile is BBS per-verifier linkability draft-05 (<c>draft-irtf-cfrg-bbs-per-verifier-linkability-05</c>) with
    /// BLS12-381-SHA-256, interface identifier <c>BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_</c>, one nym
    /// secret and no committed messages, as NetCrypto 2.0.0 implements it. The W3C specification cites an earlier
    /// individual draft and marks its optional features at risk, and later drafts changed the proof format, so this API is
    /// experimental and its wire profile can change in a minor release. The base proof's header is <c>0xd95d06</c>; it
    /// has the baseline's five components followed by <paramref name="signerNymEntropy"/> (§3.2.1 step 4).
    /// </para>
    /// <para>
    /// The holder creates the commitment with NetCrypto (<see cref="IBbsPseudonymProvider.CreatePseudonymCommitment"/>
    /// without a holder secret, or <see cref="IBbsPseudonymCustody"/>) and sends its
    /// <see cref="IBbsPseudonymCommitment.CommitmentWithProof"/>. Create a fresh <paramref name="signerNymEntropy"/> for
    /// every issuance, for example with <see cref="IBbsPseudonymProvider.CreatePseudonymIssuerEntropy"/>. The base proof
    /// carries it to the holder; keep it only to reissue to the same holder with the same pseudonymous identity (§3.3.2
    /// step 4.3). Signing validates the commitment's proof of knowledge. BBS signing is deterministic, so for the same
    /// key, commitment, entropy and inputs both overloads produce the same <c>proofValue</c>. Other inputs, copying and
    /// the HMAC key are as for <see cref="CreateBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, CancellationToken)"/>.
    /// NetCrypto 2.0.0 limits the profile to 4,096 non-mandatory statements.
    /// </para>
    /// </remarks>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>, cryptosuite <c>bbs-2023</c>); no
    /// <c>proofValue</c>.</param>
    /// <param name="bbsPrivateKey">The issuer's 32-byte BLS12-381-G2 BBS private key.</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the always-revealed
    /// group.</param>
    /// <param name="pseudonymCommitment">The holder's 144-byte <c>commitment_with_proof</c> for one nym secret.</param>
    /// <param name="signerNymEntropy">The issuer's 32-byte <c>signer_nym_entropy</c>: a big-endian BLS12-381 scalar
    /// greater than zero and less than the group order.</param>
    /// <param name="cancellationToken">Cancels the signing operation.</param>
    /// <returns>The completed base proof including its <c>u2V0G…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofOptions"/> or <paramref name="mandatoryPointers"/>
    /// is null.</exception>
    /// <exception cref="ProofGenerationException">The options, document, pointers or keys are invalid for this suite;
    /// the commitment is not 144 bytes or its proof is invalid; the entropy is not a valid scalar; or the document has
    /// more than 4,096 non-mandatory statements.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its pseudonym operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "As for CreateBaseProofAsync (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public Task<DataIntegrityProof> CreatePseudonymBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ReadOnlyMemory<byte> bbsPrivateKey,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> pseudonymCommitment,
        ReadOnlyMemory<byte> signerNymEntropy,
        CancellationToken cancellationToken = default)
        => CreatePseudonymBaseProofCoreAsync(Bbs2023Feature.Pseudonym, unsecuredDocument, proofOptions, bbsPrivateKey,
            hmacKey, mandatoryPointers, pseudonymCommitment, signerNymEntropy, cancellationToken);

    /// <summary>
    /// Creates a <c>bbs-2023</c> base proof with credential-bound pseudonyms, as the raw-key
    /// <see cref="CreatePseudonymBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, CancellationToken)"/>
    /// overload does, with a BLS12-381-G2 key that stays in <paramref name="keyStore"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every input is checked before the store is called, as in the baseline key-store overload (issue #44), and so are
    /// the holder's commitment and the entropy: they are checked by signing nothing under a throwaway key, because
    /// NetCrypto 2.0.0 offers no other check. The store is then called twice:
    /// <see cref="ICapableKeyStore.GetInfoAsync(string, KeyInstanceId, CancellationToken)"/> for the public key, then
    /// <see cref="ICapableKeyStore.SignBbsPseudonymAsync"/> under <see cref="KeyStoreAlgorithms.BbsPseudonymBls12381Sha256"/>
    /// with copies of the messages, the header, the commitment and the entropy.
    /// </para>
    /// <para>
    /// <b>The returned signature is checked for length only.</b> NetCrypto 2.0.0 verifies a pseudonym signature only
    /// with the holder's nym secret and blinding factor. A wrong signature yields a base proof the holder refuses on
    /// receipt with <see cref="VerifyPseudonymBaseProof"/>. What the store sees is as for the baseline overload, plus the
    /// holder's public commitment and the entropy; NetCrypto's in-memory store counts the entropy against the input bound
    /// it advertises.
    /// </para>
    /// </remarks>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>, cryptosuite <c>bbs-2023</c>); no
    /// <c>proofValue</c>.</param>
    /// <param name="keyStore">The store that holds the issuer's BLS12-381-G2 key.</param>
    /// <param name="alias">The key's alias in <paramref name="keyStore"/>.</param>
    /// <param name="instanceId">The key instance <paramref name="alias"/> must hold.</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the always-revealed
    /// group.</param>
    /// <param name="pseudonymCommitment">The holder's 144-byte <c>commitment_with_proof</c> for one nym secret.</param>
    /// <param name="signerNymEntropy">The issuer's 32-byte <c>signer_nym_entropy</c> scalar.</param>
    /// <param name="cancellationToken">Cancels the operation; passed to both store calls.</param>
    /// <returns>The completed base proof including its <c>u2V0G…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofOptions"/>, <paramref name="keyStore"/>,
    /// <paramref name="alias"/> or <paramref name="mandatoryPointers"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="alias"/> is empty or <paramref name="instanceId"/> is the
    /// default value; or the store refuses the request.</exception>
    /// <exception cref="ProofGenerationException">The options, document, pointers, commitment or entropy are invalid,
    /// the document has more than 4,096 non-mandatory statements, the stored key is not a BLS12-381-G2 key, or the store
    /// returns a signature that is not 80 bytes.</exception>
    /// <exception cref="KeyNotFoundException"><paramref name="alias"/> holds no key in the store, or a key instance
    /// other than <paramref name="instanceId"/>.</exception>
    /// <exception cref="KeyStoreException">The store does not offer pseudonym BBS signing for the key, or its backend
    /// failed.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its pseudonym operations, are unavailable on
    /// this host; raised before the store is called.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "As for CreateBaseProofAsync (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public Task<DataIntegrityProof> CreatePseudonymBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ICapableKeyStore keyStore,
        string alias,
        KeyInstanceId instanceId,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> pseudonymCommitment,
        ReadOnlyMemory<byte> signerNymEntropy,
        CancellationToken cancellationToken = default)
        => CreatePseudonymBaseProofInStoreAsync(Bbs2023Feature.Pseudonym, unsecuredDocument, proofOptions, keyStore, alias,
            instanceId, hmacKey, mandatoryPointers, pseudonymCommitment, signerNymEntropy, cancellationToken);

    /// <summary>
    /// Creates a <c>bbs-2023</c> base proof with <b>pseudonyms and anonymous holder binding</b> (spec §3.3.1–3.3.2,
    /// <c>featureOption</c> <c>"holder_binding_pseudonym"</c>, §4.3): as
    /// <see cref="CreatePseudonymBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, CancellationToken)"/>,
    /// and the holder's commitment also covers a holder secret, so only a holder who knows that secret can derive a
    /// proof that verifies.
    /// </summary>
    /// <remarks>
    /// The profile is as for the pseudonym overloads, with the holder secret as one hashed, always hidden committed
    /// message (NetCrypto's <see cref="BbsPseudonymProfile.HolderBindingPseudonym"/>); the commitment is 176 bytes and the
    /// base proof's header is <c>0xd95d08</c>. The holder creates the commitment with
    /// <see cref="IBbsPseudonymProvider.CreatePseudonymCommitment"/> and an <see cref="IBbsHolderBindingSecret"/>. Every
    /// other contract is as for the pseudonym overload.
    /// </remarks>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>, cryptosuite <c>bbs-2023</c>); no
    /// <c>proofValue</c>.</param>
    /// <param name="bbsPrivateKey">The issuer's 32-byte BLS12-381-G2 BBS private key.</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the always-revealed
    /// group.</param>
    /// <param name="pseudonymCommitment">The holder's 176-byte <c>commitment_with_proof</c> for one nym secret and one
    /// holder secret.</param>
    /// <param name="signerNymEntropy">The issuer's 32-byte <c>signer_nym_entropy</c> scalar.</param>
    /// <param name="cancellationToken">Cancels the signing operation.</param>
    /// <returns>The completed base proof including its <c>u2V0I…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofOptions"/> or <paramref name="mandatoryPointers"/>
    /// is null.</exception>
    /// <exception cref="ProofGenerationException">The options, document, pointers or keys are invalid for this suite;
    /// the commitment is not 176 bytes or its proof is invalid; the entropy is not a valid scalar; or the document has
    /// more than 4,096 non-mandatory statements.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its pseudonym operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "As for CreateBaseProofAsync (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public Task<DataIntegrityProof> CreateHolderBindingPseudonymBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ReadOnlyMemory<byte> bbsPrivateKey,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> pseudonymCommitment,
        ReadOnlyMemory<byte> signerNymEntropy,
        CancellationToken cancellationToken = default)
        => CreatePseudonymBaseProofCoreAsync(Bbs2023Feature.HolderBindingPseudonym, unsecuredDocument, proofOptions,
            bbsPrivateKey, hmacKey, mandatoryPointers, pseudonymCommitment, signerNymEntropy, cancellationToken);

    /// <summary>
    /// Creates a <c>bbs-2023</c> base proof with pseudonyms and anonymous holder binding, as the raw-key
    /// <see cref="CreateHolderBindingPseudonymBaseProofAsync(JsonElement, DataIntegrityProof, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, IReadOnlyList{string}, ReadOnlyMemory{byte}, ReadOnlyMemory{byte}, CancellationToken)"/>
    /// overload does, with a BLS12-381-G2 key that stays in <paramref name="keyStore"/>. The store calls, what is checked
    /// before them and the length-only check of the returned signature are as for the pseudonym key-store overload.
    /// </summary>
    /// <param name="unsecuredDocument">The JSON-LD object to secure. It must contain at least one RDF statement.</param>
    /// <param name="proofOptions">The proof options (type <c>DataIntegrityProof</c>, cryptosuite <c>bbs-2023</c>); no
    /// <c>proofValue</c>.</param>
    /// <param name="keyStore">The store that holds the issuer's BLS12-381-G2 key.</param>
    /// <param name="alias">The key's alias in <paramref name="keyStore"/>.</param>
    /// <param name="instanceId">The key instance <paramref name="alias"/> must hold.</param>
    /// <param name="hmacKey">The per-credential 32-byte HMAC key used to shuffle blank-node labels.</param>
    /// <param name="mandatoryPointers">RFC 6901 JSON Pointers selecting whole statements for the always-revealed
    /// group.</param>
    /// <param name="pseudonymCommitment">The holder's 176-byte <c>commitment_with_proof</c>.</param>
    /// <param name="signerNymEntropy">The issuer's 32-byte <c>signer_nym_entropy</c> scalar.</param>
    /// <param name="cancellationToken">Cancels the operation; passed to both store calls.</param>
    /// <returns>The completed base proof including its <c>u2V0I…</c> <c>proofValue</c>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="proofOptions"/>, <paramref name="keyStore"/>,
    /// <paramref name="alias"/> or <paramref name="mandatoryPointers"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="alias"/> is empty or <paramref name="instanceId"/> is the
    /// default value; or the store refuses the request.</exception>
    /// <exception cref="ProofGenerationException">The options, document, pointers, commitment or entropy are invalid,
    /// the document has more than 4,096 non-mandatory statements, the stored key is not a BLS12-381-G2 key, or the store
    /// returns a signature that is not 80 bytes.</exception>
    /// <exception cref="KeyNotFoundException"><paramref name="alias"/> holds no key in the store, or a key instance
    /// other than <paramref name="instanceId"/>.</exception>
    /// <exception cref="KeyStoreException">The store does not offer pseudonym BBS signing for the key, or its backend
    /// failed.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its pseudonym operations, are unavailable on
    /// this host; raised before the store is called.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was canceled.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    [SuppressMessage("ApiDesign", "RS0026:Do not add multiple public overloads with optional parameters",
        Justification = "As for CreateBaseProofAsync (issue #44): the two overloads' required parameters differ in number and type, so no call binds to both.")]
    public Task<DataIntegrityProof> CreateHolderBindingPseudonymBaseProofAsync(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ICapableKeyStore keyStore,
        string alias,
        KeyInstanceId instanceId,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> pseudonymCommitment,
        ReadOnlyMemory<byte> signerNymEntropy,
        CancellationToken cancellationToken = default)
        => CreatePseudonymBaseProofInStoreAsync(Bbs2023Feature.HolderBindingPseudonym, unsecuredDocument, proofOptions,
            keyStore, alias, instanceId, hmacKey, mandatoryPointers, pseudonymCommitment, signerNymEntropy, cancellationToken);

    // The raw-key issuance of both pseudonym features: the document is copied first, then the key once; the other
    // inputs, the commitment and the entropy among them, are copied by ValidateBaseProofRequest.
    private Task<DataIntegrityProof> CreatePseudonymBaseProofCoreAsync(
        Bbs2023Feature feature, JsonElement unsecuredDocument, DataIntegrityProof proofOptions,
        ReadOnlyMemory<byte> bbsPrivateKey, ReadOnlyMemory<byte> hmacKey, IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> pseudonymCommitment, ReadOnlyMemory<byte> signerNymEntropy, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(proofOptions);
        ArgumentNullException.ThrowIfNull(mandatoryPointers);

        unsecuredDocument = JsonInputCheck.Owned(unsecuredDocument, "The document to secure");
        return WithKeyCopy(bbsPrivateKey.Span, privateKey =>
        {
            var request = ValidateBaseProofRequest(
                unsecuredDocument, proofOptions, hmacKey, mandatoryPointers, feature, pseudonymCommitment, signerNymEntropy);
            cancellationToken.ThrowIfCancellationRequested();

            var publicKey = PublicKeyOf(privateKey, bbsPrivateKey.Length);
            var input = PrepareBaseProof(request);
            var bbsSignature = SignPseudonym(privateKey, request, input);

            return Task.FromResult(PackBaseProof(request, input, bbsSignature, publicKey));
        });
    }

    // The key-store issuance of both pseudonym features: every input is checked before the capability check, and that
    // before the store is called.
    private async Task<DataIntegrityProof> CreatePseudonymBaseProofInStoreAsync(
        Bbs2023Feature feature, JsonElement unsecuredDocument, DataIntegrityProof proofOptions, ICapableKeyStore keyStore,
        string alias, KeyInstanceId instanceId, ReadOnlyMemory<byte> hmacKey, IReadOnlyList<string> mandatoryPointers,
        ReadOnlyMemory<byte> pseudonymCommitment, ReadOnlyMemory<byte> signerNymEntropy, CancellationToken cancellationToken)
    {
        RequireStoreKey(keyStore, alias, instanceId);
        var request = ValidateBaseProofRequest(
            unsecuredDocument, proofOptions, hmacKey, mandatoryPointers, feature, pseudonymCommitment, signerNymEntropy);
        if (!PseudonymSupported)
        {
            throw new BbsUnavailableException(
                "The BBS native library does not provide BBS pseudonyms on this host, so the base proof cannot be created.");
        }

        return await CreateBaseProofInStoreAsync(request, keyStore, alias, instanceId, cancellationToken).ConfigureAwait(false);
    }

    private static BbsPseudonymProfile ProfileOf(Bbs2023Feature feature)
        => feature == Bbs2023Feature.HolderBindingPseudonym
            ? BbsPseudonymProfile.HolderBindingPseudonym
            : BbsPseudonymProfile.Pseudonym;

    // The raw-key pseudonym signature. NetCrypto names the commitment when it refuses one; the entropy was checked when
    // the request was validated, with NetCrypto's own rule (32 bytes, a scalar in [1, r)).
    private byte[] SignPseudonym(byte[] privateKey, BaseProofRequest request, BaseProofInput input)
        => SignPseudonymCatching(() => PseudonymProvider.SignPseudonym(
            privateKey, ProfileOf(request.Feature), request.Commitment, request.SignerNymEntropy, input.Messages, input.BbsHeader));

    private static byte[] SignPseudonymCatching(Func<byte[]> sign)
    {
        try
        {
            return sign();
        }
        catch (ArgumentException ex) when (ex.ParamName == "commitmentWithProof")
        {
            throw new ProofGenerationException(InvalidPseudonymCommitment, ex);
        }
    }

    // Before a store is called: an optional feature's commitment (and, for pseudonyms, the entropy) is checked by signing
    // nothing under a throwaway key (Decision 7 of issues #73 and #74).
    private void RequireValidCommitment(BaseProofRequest request)
    {
        if (request.Feature == Bbs2023Feature.HolderBinding)
        {
            RequireValidHolderCommitment(request.Commitment!);
        }
        else if (Bbs2023ProofValue.IsPseudonymFeature(request.Feature))
        {
            _ = SignPseudonymCatching(() => PseudonymProvider.SignPseudonym(
                CommitmentCheckKey, ProfileOf(request.Feature), request.Commitment, request.SignerNymEntropy, [], default));
        }
    }

    // The raw-key holder-binding signature. NetCrypto names the commitment when it refuses one.
    private byte[] SignHolderBinding(byte[] privateKey, byte[] commitment, BaseProofInput input)
    {
        try
        {
            return HolderBindingProvider.SignHolderBinding(privateKey, commitment, input.Messages, input.BbsHeader);
        }
        catch (ArgumentException ex) when (ex.ParamName == "commitmentWithProof")
        {
            throw new ProofGenerationException(InvalidHolderCommitment, ex);
        }
    }

    // Checks a commitment's proof of knowledge without the issuer's key (Decision 7).
    private void RequireValidHolderCommitment(byte[] commitment)
    {
        try
        {
            _ = HolderBindingProvider.SignHolderBinding(CommitmentCheckKey, commitment, [], default);
        }
        catch (ArgumentException ex) when (ex.ParamName == "commitmentWithProof")
        {
            throw new ProofGenerationException(InvalidHolderCommitment, ex);
        }
    }

    // What both base-proof overloads take from the caller, checked, with the options, the HMAC key and
    // the pointers copied: the key-store overload awaits the store, and a caller that changes its objects
    // meanwhile must not get a proof whose packed parts differ from the ones it was computed with.
    private readonly record struct BaseProofRequest(
        JsonElement Document,
        DataIntegrityProof ProofOptions,
        byte[] HmacKey,
        IReadOnlyList<string> MandatoryPointers,
        Bbs2023Feature Feature = Bbs2023Feature.Baseline,
        byte[]? Commitment = null,
        byte[]? SignerNymEntropy = null);

    // The base proof before signing: the proof configuration, the BBS messages and the BBS header.
    private readonly record struct BaseProofInput(
        DataIntegrityProof ProofConfig,
        IReadOnlyList<byte[]> Messages,
        byte[] BbsHeader);

    private BaseProofRequest ValidateBaseProofRequest(
        JsonElement unsecuredDocument,
        DataIntegrityProof proofOptions,
        ReadOnlyMemory<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        Bbs2023Feature feature = Bbs2023Feature.Baseline,
        ReadOnlyMemory<byte>? featureCommitment = null,
        ReadOnlyMemory<byte>? signerNymEntropy = null)
    {
        ArgumentNullException.ThrowIfNull(proofOptions);
        ArgumentNullException.ThrowIfNull(mandatoryPointers);

        // A canonicalizer of the caller's runs while the base proof is prepared, and the key-store overload then awaits
        // the store, so every input is copied first, once (PR #62). The document comes first: reading any other input
        // can run code of the caller's (the GetSpan of a MemoryManager<byte> behind the HMAC key, the options'
        // dictionary, the pointer collection), and that code must not change the document before it is copied.
        unsecuredDocument = JsonInputCheck.Owned(unsecuredDocument, "The document to secure");
        var hmac = hmacKey.ToArray();
        var commitment = featureCommitment?.ToArray();
        var entropy = signerNymEntropy?.ToArray();
        proofOptions = JsonInputCheck.OwnedCopy(proofOptions);
        ValidateProofOptions(proofOptions);

        if (feature == Bbs2023Feature.HolderBinding && commitment!.Length != Bbs2023ProofValue.HolderCommitmentLength)
        {
            throw new ProofGenerationException(FormattableString.Invariant(
                $"The holder commitment must be {Bbs2023ProofValue.HolderCommitmentLength} bytes, a Blind BBS draft-05 holder-binding commitment and its proof."));
        }

        if (Bbs2023ProofValue.IsPseudonymFeature(feature))
        {
            var length = Bbs2023ProofValue.PseudonymCommitmentLength(feature);
            if (commitment!.Length != length)
            {
                var covers = feature == Bbs2023Feature.HolderBindingPseudonym ? "one nym secret and one holder secret" : "one nym secret";
                throw new ProofGenerationException(FormattableString.Invariant(
                    $"The pseudonym commitment must be {length} bytes, a BBS per-verifier linkability draft-05 commitment and its proof for {covers}."));
            }

            // §3.3.2: the entropy is required for both pseudonym features; NetCrypto 2.0.0 signs only a scalar in [1, r).
            if (!Bbs2023ProofValue.IsCanonicalNonzeroScalar(entropy))
            {
                throw new ProofGenerationException(InvalidSignerNymEntropy);
            }
        }

        // The base proof parser requires this length, as the reference does, so a proof issued with
        // another could never be derived from.
        if (hmac.Length != Bbs2023ProofValue.HmacKeyLength)
        {
            throw new ProofGenerationException($"The bbs-2023 HMAC key must be {Bbs2023ProofValue.HmacKeyLength} bytes.");
        }

        if (unsecuredDocument.ValueKind != JsonValueKind.Object)
        {
            throw new ProofGenerationException("The document to secure must be a JSON object.");
        }

        // Before skolemization and the @context lookup, which read member names (issue #33).
        unsecuredDocument = JsonInputCheck.RequireValid(unsecuredDocument, "The document to secure");
        // Copied by enumeration, so no array the caller's collection was handed is grouped, checked and packed while
        // the store or a canonicalizer of the caller's runs, and its Count is not trusted (PR #62 review).
        var pointers = JsonInputCheck.OwnedArray(mandatoryPointers);
        RequirePointers(pointers, "A mandatory pointer is invalid.");

        return new BaseProofRequest(unsecuredDocument, proofOptions, hmac, pointers, feature, commitment, entropy);
    }

    private BaseProofInput PrepareBaseProof(BaseProofRequest request)
    {
        var proofConfig = BuildProofConfig(request.Document, request.ProofOptions);
        _ = JsonInputCheck.SerializeChecked(proofConfig, RdfcJson.ProofTypeInfo, "The proof configuration");
        var transformed = Transform(request.Document, request.HmacKey);
        var mandatory = Group(transformed, request.MandatoryPointers);

        if (transformed.NQuads.Count == 0)
        {
            throw new ProofGenerationException("bbs-2023 needs at least one statement.");
        }

        if (request.Feature != Bbs2023Feature.Baseline)
        {
            RequireHolderBindingMessageCount(mandatory.NonMatching.Count, request.Feature);
        }

        // Every base-proof entry point prepares its input here, before it signs or calls a key store, so a proof that
        // could never be returned for its size is refused before any signing work (PR #104 review 6404327216).
        var input = ComputeBaseProofInput(proofConfig, mandatory, transformed.Contexts);
        Bbs2023ProofValue.RequireBaseProofFits(
            input.BbsHeader, request.HmacKey, request.MandatoryPointers, request.Feature, request.SignerNymEntropy);
        return input;
    }

    internal static void RequireHolderBindingMessageCount(int messageCount, Bbs2023Feature feature = Bbs2023Feature.HolderBinding)
    {
        if (messageCount > HolderBindingMaxMessages)
        {
            throw new ProofGenerationException(OverCapMessage(messageCount, feature));
        }
    }

    // NetCrypto 2.0.0's cap, named for the feature it applies to.
    private static string OverCapMessage(int messageCount, Bbs2023Feature feature)
    {
        var subject = feature == Bbs2023Feature.HolderBinding ? "Anonymous holder binding supports" : "BBS pseudonyms support";
        return FormattableString.Invariant(
            $"{subject} at most {HolderBindingMaxMessages} non-mandatory statements; the document has {messageCount}.");
    }

    private BaseProofInput ComputeBaseProofInput(
        DataIntegrityProof proofConfig, GroupResult mandatory, JsonLdContextCache? contexts)
        => BaseProofInputOf(proofConfig, HashProofConfig(proofConfig, contexts), mandatory);

    private static BaseProofInput BaseProofInputOf(DataIntegrityProof proofConfig, byte[] proofHash, GroupResult mandatory)
    {
        // The BBS messages are the ordered non-mandatory N-Quads (§3.3.2).
        // The BBS header binds the proof configuration and mandatory N-Quads.
        var bbsHeader = Concat(proofHash, HashMandatory(mandatory.Matching));
        var messages = mandatory.NonMatching.Select(nq => Encoding.UTF8.GetBytes(nq)).ToList();
        return new BaseProofInput(proofConfig, messages, bbsHeader);
    }

    private static DataIntegrityProof PackBaseProof(
        BaseProofRequest request, BaseProofInput input, byte[] bbsSignature, byte[] publicKey)
    {
        var proofValue = Bbs2023ProofValue.SerializeBaseProof(
            bbsSignature, input.BbsHeader, publicKey, request.HmacKey, request.MandatoryPointers, request.Feature,
            request.SignerNymEntropy);

        return input.ProofConfig with { ProofValue = proofValue };
    }

    // The key-store overload's check of the signature it was handed. A signature of the wrong length,
    // or a public key that is not a valid point, makes the provider throw rather than return false.
    private bool SignatureVerifies(ReadOnlySpan<byte> publicKey, byte[] bbsSignature, BaseProofInput input)
    {
        if (bbsSignature.Length != Bbs2023ProofValue.BbsSignatureLength)
        {
            return false;
        }

        try
        {
            return _bbs.Verify(publicKey, bbsSignature, input.Messages, input.BbsHeader);
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException && ex is not BbsUnavailableException)
        {
            return false;
        }
    }

    // The holder's check of a blind signature with its own state. A disposed or foreign holder handle is the caller's
    // fault and leaves as a HolderStateFault, which the base verifiers rethrow as the original exception.
    private bool HolderBindingSignatureVerifies(
        byte[] publicKey, byte[] signature, IBbsHolderBindingCommitment holder, BaseProofInput input)
    {
        try
        {
            return HolderBindingProvider.VerifyHolderBindingSignature(publicKey, signature, holder, input.Messages, input.BbsHeader);
        }
        catch (Exception ex) when (ex is ObjectDisposedException || (ex is ArgumentException { ParamName: "commitment" }))
        {
            throw new HolderStateFault(ex);
        }
        catch (CryptographicException ex) when (ex is not BbsUnavailableException)
        {
            return false;
        }
    }

    // The holder's check of a pseudonym signature with its own state and the entropy the base proof carries
    // (draft-05 §7.1.3). The finalized credential is not kept. A disposed or foreign handle leaves as a HolderStateFault.
    private bool PseudonymSignatureVerifies(
        byte[] publicKey, byte[] signature, IBbsPseudonymCommitment holder, byte[] signerNymEntropy, BaseProofInput input)
    {
        try
        {
            using var credential = PseudonymProvider.VerifyAndFinalizePseudonym(
                publicKey, signature, holder, signerNymEntropy, input.Messages, input.BbsHeader);
            return credential is not null;
        }
        catch (Exception ex) when (ex is ObjectDisposedException || (ex is ArgumentException { ParamName: "commitment" }))
        {
            throw new HolderStateFault(ex);
        }
        catch (CryptographicException ex) when (ex is not BbsUnavailableException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies a secured <c>bbs-2023</c> base document using the public key already trusted
    /// for its verification method. Uses the pipeline's proof-option checks.
    /// </summary>
    /// <param name="securedDocument">The original document carrying the base proof.</param>
    /// <param name="verificationMethodKey">The trusted key, obtained independently of the base proof.</param>
    /// <param name="options">Verification policy, including proof purpose and expiry clock.</param>
    /// <returns>The base verification result. A base proof has no presentation header. A document whose <c>proof</c>
    /// is not a single object fails as a document. To verify one base proof of a proof set, verify a copy whose
    /// <c>proof</c> is that entry, and pass the same copy to <see cref="DeriveProof"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="verificationMethodKey"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The document's <see cref="JsonDocument"/> has been disposed.</exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    public DocumentVerificationResult VerifyBaseProof(
        JsonElement securedDocument, PublicKeyMaterial verificationMethodKey, ProofVerificationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(verificationMethodKey);
        var (document, refused) = SingleBaseProofDocument(securedDocument);
        return refused ?? CreateBaseVerificationPipeline(HolderState.None).Verify(document, verificationMethodKey, options);
    }

    /// <summary>
    /// Verifies a secured <c>bbs-2023</c> base document using the pipeline's verification-method
    /// resolution, controller authorization and proof-option checks.
    /// </summary>
    /// <param name="securedDocument">The original document carrying the base proof.</param>
    /// <param name="resolver">The trusted verification-method resolver.</param>
    /// <param name="options">Verification policy, including proof purpose and expiry clock.</param>
    /// <param name="cancellationToken">Cancels verification-method resolution.</param>
    /// <returns>The base verification result. A base proof has no presentation header. A document whose <c>proof</c>
    /// is not a single object fails as a document. To verify one base proof of a proof set, verify a copy whose
    /// <c>proof</c> is that entry, and pass the same copy to <see cref="DeriveProof"/>.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="resolver"/> is null; thrown before a task is
    /// returned.</exception>
    /// <exception cref="ObjectDisposedException">The document's <see cref="JsonDocument"/> has been disposed; the
    /// returned task faults with it.</exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    public Task<DocumentVerificationResult> VerifyBaseProofAsync(
        JsonElement securedDocument, IVerificationMethodResolver resolver, ProofVerificationOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        return VerifyBaseProofCoreAsync(securedDocument, resolver, options, binding: null, pseudonym: null, cancellationToken);
    }

    /// <summary>
    /// Verifies a secured <c>bbs-2023</c> base document with anonymous holder binding, as the holder receives it from the
    /// issuer, using the public key already trusted for its verification method and the holder's own state for this
    /// issuance. NetCrypto 2.0.0 verifies a blind signature only with the holder's secret and blinding factor, so with
    /// this library only the holder can run this check; it is how a holder detects a wrong signature, including one a
    /// key store returned to the issuer.
    /// </summary>
    /// <remarks>
    /// Proof-option checks, the key match, the single-proof rule and the failure classification are as for
    /// <see cref="VerifyBaseProof"/>. A successful result sets <see cref="ProofVerificationResult.HolderBindingProven"/>.
    /// A baseline base proof fails with the reason <see cref="ProofProblemCodes.UnexpectedBbsFeature"/>. The profile and
    /// its experimental status are as for <see cref="DeriveHolderBindingProof"/>.
    /// </remarks>
    /// <param name="securedDocument">The original document carrying the holder-binding base proof.</param>
    /// <param name="verificationMethodKey">The trusted key, obtained independently of the base proof.</param>
    /// <param name="holderCommitment">The holder's state for this issuance: the handle whose
    /// <see cref="IBbsHolderBindingCommitment.CommitmentWithProof"/> the issuer signed, created or reopened through
    /// NetCrypto.</param>
    /// <param name="options">Verification policy, including proof purpose and expiry clock.</param>
    /// <returns>The base verification result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="verificationMethodKey"/> or
    /// <paramref name="holderCommitment"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="holderCommitment"/> comes from another implementation than
    /// NetCrypto's default provider, and verification reached the signature check.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="holderCommitment"/>, or the holder secret it uses, has
    /// been disposed, and verification reached the signature check; a failure found before it is returned as a result.
    /// </exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its holder-binding operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.UrlFormat)]
    public DocumentVerificationResult VerifyHolderBindingBaseProof(
        JsonElement securedDocument, PublicKeyMaterial verificationMethodKey, IBbsHolderBindingCommitment holderCommitment,
        ProofVerificationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(verificationMethodKey);
        ArgumentNullException.ThrowIfNull(holderCommitment);
        var (document, refused) = SingleBaseProofDocument(securedDocument);
        if (refused is not null)
        {
            return refused;
        }

        return VerifyBaseProofWithState(document, verificationMethodKey, options, HolderState.Of(holderCommitment));
    }

    private DocumentVerificationResult VerifyBaseProofWithState(
        JsonElement document, PublicKeyMaterial verificationMethodKey, ProofVerificationOptions? options, HolderState holder)
    {
        try
        {
            return CreateBaseVerificationPipeline(holder).Verify(document, verificationMethodKey, options);
        }
        catch (HolderStateFault fault)
        {
            ExceptionDispatchInfo.Throw(fault.InnerException!);
            throw;
        }
    }

    /// <summary>
    /// Verifies a secured <c>bbs-2023</c> base document with anonymous holder binding, as
    /// <see cref="VerifyHolderBindingBaseProof"/> does, using the pipeline's verification-method resolution, controller
    /// authorization and proof-option checks, as <see cref="VerifyBaseProofAsync"/> does.
    /// </summary>
    /// <param name="securedDocument">The original document carrying the holder-binding base proof.</param>
    /// <param name="resolver">The trusted verification-method resolver.</param>
    /// <param name="holderCommitment">The holder's state for this issuance.</param>
    /// <param name="options">Verification policy, including proof purpose and expiry clock.</param>
    /// <param name="cancellationToken">Cancels verification-method resolution.</param>
    /// <returns>The base verification result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="resolver"/> or <paramref name="holderCommitment"/> is
    /// null; thrown before a task is returned.</exception>
    /// <exception cref="ArgumentException"><paramref name="holderCommitment"/> comes from another implementation than
    /// NetCrypto's default provider, and verification reached the signature check; the returned task faults with
    /// it.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="holderCommitment"/>, or the holder secret it uses, has
    /// been disposed, and verification reached the signature check; the returned task faults with it.</exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its holder-binding operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.UrlFormat)]
    public Task<DocumentVerificationResult> VerifyHolderBindingBaseProofAsync(
        JsonElement securedDocument, IVerificationMethodResolver resolver, IBbsHolderBindingCommitment holderCommitment,
        ProofVerificationOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(holderCommitment);
        return VerifyBaseProofCoreAsync(securedDocument, resolver, options, holderCommitment, pseudonym: null, cancellationToken);
    }

    /// <summary>
    /// Verifies a secured <c>bbs-2023</c> base document with pseudonyms (with or without anonymous holder binding), as the
    /// holder receives it from the issuer, using the public key already trusted for its verification method and the
    /// holder's own state for this issuance: the draft-05 "Verification and Finalization" step (spec §4.2 step 3,
    /// <c>draft-irtf-cfrg-bbs-per-verifier-linkability-05</c> §7.1.3) with the entropy the base proof carries. NetCrypto
    /// 2.0.0 verifies a pseudonym signature only with the holder's nym secret and blinding factor, so with this library
    /// only the holder can run this check; it is how a holder detects a wrong signature, including one a key store
    /// returned to the issuer.
    /// </summary>
    /// <remarks>
    /// The handle's <see cref="IBbsPseudonymCommitment.Profile"/> selects the feature: a
    /// <see cref="BbsPseudonymProfile.Pseudonym"/> handle accepts a <c>0xd95d06</c> base proof, a
    /// <see cref="BbsPseudonymProfile.HolderBindingPseudonym"/> handle a <c>0xd95d08</c> one; any other base proof fails
    /// with the reason <see cref="ProofProblemCodes.UnexpectedBbsFeature"/>. Proof-option checks, the key match, the
    /// single-proof rule and the failure classification are as for <see cref="VerifyBaseProof"/>. A successful result with
    /// holder binding sets <see cref="ProofVerificationResult.HolderBindingProven"/>. The profile and its experimental
    /// status are as for <see cref="DerivePseudonymProof"/>.
    /// </remarks>
    /// <param name="securedDocument">The original document carrying the pseudonym base proof.</param>
    /// <param name="verificationMethodKey">The trusted key, obtained independently of the base proof.</param>
    /// <param name="pseudonymCommitment">The holder's state for this issuance: the handle whose
    /// <see cref="IBbsPseudonymCommitment.CommitmentWithProof"/> the issuer signed, created or reopened through
    /// NetCrypto.</param>
    /// <param name="options">Verification policy, including proof purpose and expiry clock.</param>
    /// <returns>The base verification result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="verificationMethodKey"/> or
    /// <paramref name="pseudonymCommitment"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="pseudonymCommitment"/> reports a profile NetCrypto does not
    /// define; or it comes from another implementation than NetCrypto's default provider, and verification reached the
    /// signature check.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="pseudonymCommitment"/>, or a secret it uses, has been
    /// disposed, and verification reached the signature check; a failure found before it is returned as a result.
    /// </exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its pseudonym operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    public DocumentVerificationResult VerifyPseudonymBaseProof(
        JsonElement securedDocument, PublicKeyMaterial verificationMethodKey, IBbsPseudonymCommitment pseudonymCommitment,
        ProofVerificationOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(verificationMethodKey);
        ArgumentNullException.ThrowIfNull(pseudonymCommitment);

        // The handle's profile is read after the document is copied, as every other input is.
        var (document, refused) = SingleBaseProofDocument(securedDocument);
        return refused ?? VerifyBaseProofWithState(document, verificationMethodKey, options, HolderState.Of(pseudonymCommitment));
    }

    /// <summary>
    /// Verifies a secured <c>bbs-2023</c> base document with pseudonyms, as <see cref="VerifyPseudonymBaseProof"/> does,
    /// using the pipeline's verification-method resolution, controller authorization and proof-option checks, as
    /// <see cref="VerifyBaseProofAsync"/> does.
    /// </summary>
    /// <param name="securedDocument">The original document carrying the pseudonym base proof.</param>
    /// <param name="resolver">The trusted verification-method resolver.</param>
    /// <param name="pseudonymCommitment">The holder's state for this issuance.</param>
    /// <param name="options">Verification policy, including proof purpose and expiry clock.</param>
    /// <param name="cancellationToken">Cancels verification-method resolution.</param>
    /// <returns>The base verification result.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="resolver"/> or <paramref name="pseudonymCommitment"/> is
    /// null; thrown before a task is returned.</exception>
    /// <exception cref="ArgumentException"><paramref name="pseudonymCommitment"/> reports a profile NetCrypto does not
    /// define, or it comes from another implementation than NetCrypto's default provider and verification reached the
    /// signature check; the returned task faults with it.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="pseudonymCommitment"/>, or a secret it uses, has been
    /// disposed, and verification reached the signature check; the returned task faults with it.</exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its pseudonym operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    public Task<DocumentVerificationResult> VerifyPseudonymBaseProofAsync(
        JsonElement securedDocument, IVerificationMethodResolver resolver, IBbsPseudonymCommitment pseudonymCommitment,
        ProofVerificationOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        ArgumentNullException.ThrowIfNull(pseudonymCommitment);
        return VerifyBaseProofCoreAsync(securedDocument, resolver, options, binding: null, pseudonymCommitment, cancellationToken);
    }

    // The holder's handle, if any, is read after the document is copied. The public method's parameter type, not the
    // handle's runtime type, decides which feature it holds state for.
    private async Task<DocumentVerificationResult> VerifyBaseProofCoreAsync(
        JsonElement securedDocument, IVerificationMethodResolver resolver, ProofVerificationOptions? options,
        IBbsHolderBindingCommitment? binding, IBbsPseudonymCommitment? pseudonym, CancellationToken cancellationToken)
    {
        var (document, refused) = SingleBaseProofDocument(securedDocument);
        if (refused is not null)
        {
            return refused;
        }

        try
        {
            var holder = pseudonym is not null ? HolderState.Of(pseudonym)
                : binding is not null ? HolderState.Of(binding)
                : HolderState.None;
            return await CreateBaseVerificationPipeline(holder)
                .VerifyAsync(document, resolver, options, cancellationToken).ConfigureAwait(false);
        }
        catch (HolderStateFault fault)
        {
            ExceptionDispatchInfo.Throw(fault.InnerException!);
            throw;
        }
    }

    // The pipeline reads ArgumentException and InvalidOperationException (ObjectDisposedException among them) from a
    // suite as a transformation fault. A disposed or foreign holder handle is the caller's fault, not the document's,
    // so it is carried past the pipeline in this type and rethrown as itself.
    private sealed class HolderStateFault(Exception fault)
        : Exception("The holder-binding state could not be used.", fault);

    // The holder's state for one issuance under an optional feature, or none for the baseline. A pseudonym handle's
    // profile selects its feature; it is read once, here.
    private readonly record struct HolderState(
        Bbs2023Feature Feature, IBbsHolderBindingCommitment? Binding = null, IBbsPseudonymCommitment? Pseudonym = null)
    {
        public static HolderState None => new(Bbs2023Feature.Baseline);

        public bool ProvesHolderBinding => Feature is Bbs2023Feature.HolderBinding or Bbs2023Feature.HolderBindingPseudonym;

        public static HolderState Of(IBbsHolderBindingCommitment binding) => new(Bbs2023Feature.HolderBinding, binding);


        public static HolderState Of(IBbsPseudonymCommitment pseudonym) => pseudonym.Profile switch
        {
            BbsPseudonymProfile.Pseudonym => new(Bbs2023Feature.Pseudonym, Pseudonym: pseudonym),
            BbsPseudonymProfile.HolderBindingPseudonym => new(Bbs2023Feature.HolderBindingPseudonym, Pseudonym: pseudonym),
            _ => throw new ArgumentException(
                "The pseudonym commitment reports a profile NetCrypto 2.0.0 does not define.", "pseudonymCommitment"),
        };
    }

    // The holder APIs verify one base proof object and refuse a proof array, which the pipeline would verify proof by
    // proof (PR #89 review). DeriveProof selects a base proof from a set (issue #69); a holder verifies that proof as a
    // single-proof copy and derives from the same copy (PR #90 review). The pipeline verifies the copy that was
    // checked, and runs its own input check on it. This check runs the input check only for a proof member that is
    // not an object, so a valid document is not scanned twice, and a document the pipeline refuses keeps the
    // pipeline's result (PR #89 review 2).
    private static (JsonElement Document, DocumentVerificationResult? Refused) SingleBaseProofDocument(
        JsonElement securedDocument)
    {
        if (JsonInputCheck.KindOf(securedDocument) != JsonValueKind.Object)
        {
            return (securedDocument, null);
        }

        var copy = JsonInputCheck.CloneUndisposed(securedDocument);
        var refused = ProofIsNotAnObject(copy) && JsonInputCheck.TryAccept(copy, out _, out _);
        return (copy, refused ? new DocumentVerificationResult
        {
            Verified = false,
            Problems = [new ProofProblem { Code = ProofProblemCodes.ProofVerificationError, Message = SingleBaseProof }],
        } : null);
    }

    // False when a member name cannot be read; the pipeline's input check reports that document.
    private static bool ProofIsNotAnObject(JsonElement document)
    {
        try
        {
            return document.TryGetProperty("proof", out var proof) && proof.ValueKind != JsonValueKind.Object;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }

    /// <summary>
    /// Inspects a <c>bbs-2023</c> proof value, baseline or of an optional feature (anonymous holder binding, pseudonyms,
    /// pseudonyms with holder binding), without verifying it.
    /// </summary>
    /// <remarks>
    /// The mandatory pointers are listed in the order the proof value gives them. A proof value carrying a pointer
    /// that RFC 6901 does not allow is not parsed. After <see cref="VerifyBaseProof"/> or
    /// <see cref="VerifyBaseProofAsync"/> succeeds, for a holder-binding base proof
    /// <see cref="VerifyHolderBindingBaseProof"/> or <see cref="VerifyHolderBindingBaseProofAsync"/>, or for a pseudonym
    /// base proof <see cref="VerifyPseudonymBaseProof"/> or <see cref="VerifyPseudonymBaseProofAsync"/>, the pointers
    /// select, in the verified document, exactly the
    /// mandatory statements the issuer signed. The signature covers those statements, not the pointer strings or
    /// their order, so a different list that selects the same statements also verifies.
    /// </remarks>
    /// <param name="proofValue">The proof value to parse.</param>
    /// <param name="metadata">The proof kind, its feature and any mandatory pointers when parsing succeeds.</param>
    /// <returns><see langword="true"/> if a baseline, holder-binding or pseudonym proof value could be parsed.</returns>
    public static bool TryGetProofMetadata(
        string? proofValue, [NotNullWhen(true)] out Bbs2023ProofMetadata? metadata)
        => Bbs2023ProofValue.TryReadMetadata(proofValue, out metadata);

    // A canonicalizer of the caller's is seen through CallerCanonicalizer, so that a ProofGenerationException it throws
    // is not read as one of the suite's own refusals. The built-in canonicalizer reports its loader's failures as its
    // own typed exception.
    private DataIntegrityProofPipeline CreateBaseVerificationPipeline(HolderState holder)
    {
        var registry = new CryptosuiteRegistry();
        registry.Register(new BaseProofVerifier(_canonicalizer is RdfcDocumentCanonicalizer
            ? this
            : new Bbs2023Cryptosuite(new CallerCanonicalizer(_canonicalizer), _bbs, ProofMessageLimit), holder));
        return new DataIntegrityProofPipeline(registry);
    }

    // Base verification reuses the issuer's transformation, which refuses a document with ProofGenerationException. A
    // canonicalizer of the caller's can throw that type too, with or without a data-loss cause, so it is carried out in a
    // CallerCanonicalizerFault, which verification reports as an unexpected failure, as for a derived proof (PR #86).
    // Its RdfCanonicalizationExceptions are read as issuance and derivation read them: JsonLdDataLossException, or a
    // failure to canonicalize the skolemized document, is data loss, and any other is a transformation failure. The
    // returned map is copied here, so what its enumeration throws is carried out the same way (PR #89 review).
    private sealed class CallerCanonicalizer(IRdfCanonicalizer canonicalizer) : IRdfCanonicalizer
    {
        public byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => Call(() => canonicalizer.CanonicalizeJsonLd(document, hashAlgorithm));

        public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => Call(() => canonicalizer.CanonicalizeNQuads(nQuads, hashAlgorithm));

        public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(
            string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => Call<IReadOnlyDictionary<string, string>>(() => new Dictionary<string, string>(
                canonicalizer.CanonicalizeNQuadsToMap(nQuads, hashAlgorithm), StringComparer.Ordinal));

        private static T Call<T>(Func<T> call)
        {
            try
            {
                return call();
            }
            catch (ProofGenerationException ex)
            {
                throw new CallerCanonicalizerFault(ex);
            }
        }
    }

    private sealed class CallerCanonicalizerFault(ProofGenerationException fault)
        : Exception("The caller's canonicalizer threw a ProofGenerationException.", fault);

    // Only the explicit holder path registers this adapter. The suite's normal VerifyProof
    // dispatch continues to verify derived proofs.
    private sealed class BaseProofVerifier(Bbs2023Cryptosuite suite, HolderState holder) : ICryptosuite
    {
        public string Name => suite.Name;

        public Task<DataIntegrityProof> CreateProofAsync(
            JsonElement unsecuredDocument, DataIntegrityProof proofOptions, ISigner signer,
            CancellationToken cancellationToken = default)
            => suite.CreateProofAsync(unsecuredDocument, proofOptions, signer, cancellationToken);

        public ProofVerificationResult VerifyProof(
            JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey)
            => suite.VerifyBaseProofCore(unsecuredDocument, proof, publicKey, holder);
    }

    // The private adapter receives the pipeline's owned document and deserialized proof,
    // after suite dispatch, proof-option checks, and verification key selection.
    private ProofVerificationResult VerifyBaseProofCore(
        JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey,
        HolderState holder)
    {
        // Derivation refuses a malformed timestamp too (PR #89 review).
        if (InvalidTimestamp(proof) is { } invalidTimestamp)
        {
            return invalidTimestamp;
        }

        if (publicKey.KeyType != KeyType.Bls12381G2)
        {
            return ProofVerificationResult.Failure(ProofProblemCodes.InvalidVerificationMethod,
                "bbs-2023 requires a BLS12-381-G2 verification key.", proof);
        }

        if (string.IsNullOrEmpty(proof.ProofValue))
        {
            return ProofVerificationResult.Failure(
                ProofProblemCodes.ProofVerificationError, "The proof carries no proofValue.", proof);
        }

        var feature = holder.Feature;
        if (!Bbs2023ProofValue.TryParseBaseProof(proof.ProofValue, feature, out var components, out var reason))
        {
            return ProofVerificationResult.FailureWithReason(
                ProofProblemCodes.ProofVerificationError,
                "The proofValue is not a valid bbs-2023 base proof.", proof, reason);
        }

        // Keep the same trusted key snapshot across the caller's canonicalizer callbacks.
        var verificationKey = publicKey.KeyBytes.ToArray();
        if (!verificationKey.AsSpan().SequenceEqual(components.PublicKey))
        {
            return ProofVerificationResult.Failure(ProofProblemCodes.InvalidVerificationMethod,
                "The base proof's embedded key does not match the verification method key.", proof);
        }

        try
        {
            var (input, failure) = PrepareBaseVerification(unsecuredDocument, proof, components);
            if (failure is not null)
            {
                return failure;
            }

            // NetCrypto refuses the profile's over-cap message lists with an exception; report the cap instead. A host
            // without the feature reports its capability error below, as derived verification does.
            if (feature != Bbs2023Feature.Baseline && FeatureSupported(feature) && input.Messages.Count > HolderBindingMaxMessages)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, OverCapMessage(input.Messages.Count, feature), proof);
            }

            // The BBS provider is called outside the transformation's classification (PR #89 review). SignatureVerifies
            // reads its ArgumentException and CryptographicException as a signature that does not verify; anything
            // else it throws is reported as unexpected.
            return input.BbsHeader.AsSpan().SequenceEqual(components.BbsHeader)
                && feature switch
                {
                    Bbs2023Feature.Baseline => SignatureVerifies(verificationKey, components.BbsSignature, input),
                    Bbs2023Feature.HolderBinding =>
                        HolderBindingSignatureVerifies(verificationKey, components.BbsSignature, holder.Binding!, input),
                    _ => PseudonymSignatureVerifies(
                        verificationKey, components.BbsSignature, holder.Pseudonym!, components.SignerNymEntropy!, input),
                }
                ? new ProofVerificationResult { Verified = true, Proof = proof, HolderBindingProven = holder.ProvesHolderBinding }
                : ProofVerificationResult.FailureWithReason(
                    ProofProblemCodes.ProofVerificationError, "The BBS base proof did not verify.", proof,
                    ProofProblemCodes.CryptographicVerificationFailed);
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or BbsUnavailableException or HolderStateFault))
        {
            var fault = ex is CallerCanonicalizerFault caller ? caller.InnerException! : ex;
            return ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError,
                $"Verification failed unexpectedly ({fault.GetType().Name}).", proof);
        }
    }

    // The base proof's inputs, recomputed as the issuer computed them, or the failure of the document or proof
    // configuration. The ProofGenerationExceptions caught here are the suite's own: a canonicalizer of the caller's
    // is seen through CallerCanonicalizer. The parsed proof's mandatory pointers are already RFC 6901 pointers.
    private (BaseProofInput Input, ProofVerificationResult? Failure) PrepareBaseVerification(
        JsonElement unsecuredDocument, DataIntegrityProof proof, Bbs2023ProofValue.BaseProofComponents components)
    {
        try
        {
            var transformed = Transform(unsecuredDocument, components.HmacKey);
            var mandatory = Group(transformed, components.MandatoryPointers);
            var proofConfig = BuildVerifiedProofConfig(unsecuredDocument, proof);
            var canonicalProofConfig = CanonicalizeProofConfig(proofConfig, transformed.Contexts);

            // FR-3: the pipeline decided on the proof's JSON, and the header covers these bytes. Checked as the
            // derived verifier checks it, where issuance throws (PR #89 review).
            if (ProofOptionsBinding.Mismatch(canonicalProofConfig, proofConfig) is { } mismatch)
            {
                return (default, ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError, mismatch, proof));
            }

            return (BaseProofInputOf(proofConfig, Hash.Sha256(canonicalProofConfig), mandatory), null);
        }
        catch (ProofGenerationException ex) when (ex.InnerException is JsonLdDataLossException)
        {
            // The canonicalizer's typed JsonLdDataLossException, or the transformation's own finding.
            return (default, ProofVerificationResult.Failure(ProofProblemCodes.DataLossDetectionError,
                "The base document or proof configuration cannot be RDFC-canonicalized without losing data.", proof));
        }
        catch (ProofGenerationException)
        {
            return (default, ProofVerificationResult.Failure(ProofProblemCodes.ProofTransformationError,
                "The base document or proof configuration could not be transformed.", proof));
        }
    }

    /// <summary>
    /// Derives a <c>bbs-2023</c> reveal document (holder side, spec §3.3.3): from a document
    /// carrying a unique <c>bbs-2023</c> base proof, discloses the mandatory group plus the values
    /// addressed by <paramref name="selectivePointers"/>. The reveal document carries only the selected
    /// proof's derived form.
    /// </summary>
    /// <remarks>
    /// <para>The <c>proof</c> member may be a proof object or a set of independent proofs. When several
    /// <c>bbs-2023</c> entries are present, one counts as a base proof when its <c>proofValue</c> starts with the
    /// base-proof header, before its payload is validated, so a malformed entry with that header, beside a base
    /// proof, makes the set ambiguous. A base proof without an <c>id</c> is selected only when no other base proof is in the set, and
    /// <see cref="DeriveProofById"/> cannot select it. To derive from such a proof, or from one of several base proofs
    /// that share an <c>id</c>, pass a copy of the document whose <c>proof</c> is that entry.</para>
    /// <para>The derived proof keeps every signed option of the selected base proof, its <c>id</c> included, so
    /// verifiers can link the presentations derived from a base proof that has an <c>id</c> (BBS spec §6.2.4). This
    /// operation does not support base proofs whose signed input depends on predecessor proof graphs. An independently
    /// signed base proof that names a <c>previousProof</c> can derive a reveal, which the Data Integrity pipeline
    /// refuses for the missing predecessor; the suite's own <see cref="VerifyProof"/> checks the BBS proof, not proof
    /// chains.</para>
    /// <para>The base document, the selective pointers and the presentation header are copied before a canonicalizer
    /// of the caller's runs, and each is read once, so code that changes them meanwhile does not change the derived
    /// proof.</para>
    /// </remarks>
    /// <param name="securedBaseDocument">The document secured with a <c>bbs-2023</c> base proof.</param>
    /// <param name="selectivePointers">RFC 6901 JSON Pointers selecting additional values to reveal.
    /// Pass an empty list to reveal only the mandatory statements when the base proof covers any.</param>
    /// <param name="presentationHeader">The holder's presentation header (binds the derived proof).</param>
    /// <returns>The reveal document carrying the <c>u2V0D…</c> derived proof.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="selectivePointers"/> is null.</exception>
    /// <exception cref="ProofGenerationException">The base document or pointers are invalid, no unique base proof
    /// can be selected, or the disclosure would reveal no RDF statements.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    public JsonElement DeriveProof(
        JsonElement securedBaseDocument,
        IReadOnlyList<string> selectivePointers,
        ReadOnlyMemory<byte> presentationHeader)
    {
        ArgumentNullException.ThrowIfNull(selectivePointers);
        return DeriveProofCore(securedBaseDocument, selectivePointers, presentationHeader, proofId: null, HolderState.None);
    }

    /// <summary>Derives a <c>bbs-2023</c> disclosure, selecting the base proof by its ID.</summary>
    /// <param name="securedBaseDocument">The document secured with one or more independent proofs.</param>
    /// <param name="selectivePointers">RFC 6901 JSON Pointers selecting additional values to reveal.
    /// Pass an empty list to reveal only the mandatory statements when the base proof covers any.</param>
    /// <param name="presentationHeader">The holder's presentation header (binds the derived proof).</param>
    /// <param name="proofId">The exact <c>id</c> of the <c>bbs-2023</c> base proof, compared ordinally.</param>
    /// <returns>The reveal document carrying only the selected proof's derived form.</returns>
    /// <remarks>
    /// Selection among several matching entries, proof chains and input copying are as for <see cref="DeriveProof"/>.
    /// The selected proof's <c>id</c> is copied into every proof derived from it, so verifiers can link those
    /// presentations even when they reveal different claims (BBS spec §6.2.4). An issuer can avoid this
    /// <c>id</c>-based linkage by issuing the base proof without an <c>id</c>, which <see cref="DeriveProof"/> selects
    /// when no other <c>bbs-2023</c> base proof is in the set. Other proof options, such as <c>created</c>, can link
    /// presentations too (§6.2.4).
    /// This method has its own name, not a <see cref="DeriveProof"/> overload, so that code taking
    /// <see cref="DeriveProof"/> as a method group or looking it up by name still binds (PR #90 review).
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="selectivePointers"/> or <paramref name="proofId"/> is
    /// null.</exception>
    /// <exception cref="ProofGenerationException">The base document or pointers are invalid, no unique base proof
    /// can be selected, or the disclosure would reveal no RDF statements.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    public JsonElement DeriveProofById(
        JsonElement securedBaseDocument,
        IReadOnlyList<string> selectivePointers,
        ReadOnlyMemory<byte> presentationHeader,
        string proofId)
    {
        ArgumentNullException.ThrowIfNull(selectivePointers);
        ArgumentNullException.ThrowIfNull(proofId);
        return DeriveProofCore(securedBaseDocument, selectivePointers, presentationHeader, proofId, HolderState.None);
    }

    /// <summary>
    /// Derives a <c>bbs-2023</c> reveal document from a base proof with <b>anonymous holder binding</b> (spec
    /// §3.3.3–3.3.4, §4.1), proving knowledge of the holder secret the base proof is bound to. Selection, copying and
    /// the reveal document are as for <see cref="DeriveProof"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Profile.</b> The derived proof's header is <c>0xd95d05</c>, with the baseline's five components followed by
    /// <c>lengthBBSMessages</c>; its BBS proof is a Blind BBS draft-05 proof
    /// (<c>draft-irtf-cfrg-bbs-blind-signatures-05</c>, BLS12-381-SHA-256, interface identifier
    /// <c>BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_BLIND_H2G_HM2S_</c>) with the holder secret as one hashed, always hidden
    /// committed message, as NetCrypto 2.0.0 implements it. The W3C Candidate Recommendation Draft of 10 September 2026
    /// cites draft-02 and marks its optional features at risk, and drafts -06 and -07 changed the proof format, so a
    /// derived proof made here does not verify under draft-02 or -07 implementations, and the W3C HolderBinding derived
    /// test vector does not verify here. This API is experimental: its wire profile can change in a minor release.
    /// </para>
    /// <para>
    /// The base proof's signature is first verified with <paramref name="holderCommitment"/>, as derivation always
    /// verifies the base signature, so a wrong holder secret, another issuance's state or a changed base document is a
    /// <see cref="ProofGenerationException"/> and no proof is produced. The handle is used, not copied: keep it
    /// undisposed until the call returns. NetCrypto 2.0.0 limits the profile to 4,096 non-mandatory statements.
    /// </para>
    /// </remarks>
    /// <param name="securedBaseDocument">The document secured with a <c>bbs-2023</c> holder-binding base proof.</param>
    /// <param name="selectivePointers">RFC 6901 JSON Pointers selecting additional values to reveal. Pass an empty list
    /// to reveal only the mandatory statements when the base proof covers any.</param>
    /// <param name="presentationHeader">The holder's presentation header (binds the derived proof).</param>
    /// <param name="holderCommitment">The holder's state for this issuance: the handle whose
    /// <see cref="IBbsHolderBindingCommitment.CommitmentWithProof"/> the issuer signed, created with
    /// <see cref="IBbsHolderBindingProvider.CreateHolderBindingCommitment"/> or reopened through
    /// <see cref="IBbsHolderBindingCustody"/>.</param>
    /// <param name="proofId">The exact <c>id</c> of the holder-binding base proof, compared ordinally, or
    /// <see langword="null"/> to select the unique one, as <see cref="DeriveProof"/> and <see cref="DeriveProofById"/>
    /// do. Only holder-binding base proofs compete.</param>
    /// <returns>The reveal document carrying the <c>u2V0F…</c> derived proof.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="selectivePointers"/> or
    /// <paramref name="holderCommitment"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="holderCommitment"/> comes from another implementation than
    /// NetCrypto's default provider, and derivation reached the signature check.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="holderCommitment"/>, or the holder secret it uses, has
    /// been disposed, and derivation reached the signature check; an input fault found earlier is a
    /// <see cref="ProofGenerationException"/>.</exception>
    /// <exception cref="ProofGenerationException">The base document or pointers are invalid, no unique holder-binding
    /// base proof can be selected (a baseline base proof is refused, naming <see cref="DeriveProof"/>), the base
    /// signature does not verify with <paramref name="holderCommitment"/>, the document has more than 4,096
    /// non-mandatory statements, or the disclosure would reveal no RDF statements.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its holder-binding operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.UrlFormat)]
    public JsonElement DeriveHolderBindingProof(
        JsonElement securedBaseDocument,
        IReadOnlyList<string> selectivePointers,
        ReadOnlyMemory<byte> presentationHeader,
        IBbsHolderBindingCommitment holderCommitment,
        string? proofId = null)
    {
        ArgumentNullException.ThrowIfNull(selectivePointers);
        ArgumentNullException.ThrowIfNull(holderCommitment);
        return DeriveProofCore(securedBaseDocument, selectivePointers, presentationHeader, proofId, HolderState.Of(holderCommitment));
    }

    /// <summary>
    /// Derives a <c>bbs-2023</c> reveal document from a base proof with <b>pseudonyms</b> (spec §3.3.3–3.3.4, §4.2–4.3):
    /// the derived proof carries the holder's pseudonym for <paramref name="pseudonymContext"/> and proves that it was
    /// computed from the nym secret the base proof is bound to. Two reveals derived from one credential for the same
    /// context carry the same pseudonym; reveals for different contexts carry unlinkable ones. Selection, copying and the
    /// reveal document are as for <see cref="DeriveProof"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Profile.</b> BBS per-verifier linkability draft-05 (<c>draft-irtf-cfrg-bbs-per-verifier-linkability-05</c>,
    /// BLS12-381-SHA-256, interface identifier <c>BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_</c>) with one nym
    /// secret, as NetCrypto 2.0.0 implements it; with holder binding, the holder secret is one hashed, always hidden
    /// committed message. The derived proof follows the W3C Candidate Recommendation Draft of 10 September 2026: header
    /// <c>0xd95d07</c> (<c>0xd95d09</c> with holder binding) and eight components, the baseline's five followed by
    /// <c>nym_domain</c> (the context), the 48-byte pseudonym and <c>lengthBBSMessages</c>. That draft cites an earlier
    /// individual draft and marks its optional features at risk, its published pseudonym test vectors use another layout,
    /// and later IRTF drafts changed the proof format, so a derived proof made here does not verify under those vectors'
    /// layout or later drafts. This API is experimental: its wire profile can change in a minor release.
    /// </para>
    /// <para>
    /// <b>The context.</b> The verifier chooses it and tells the holder, or the holder chooses it (spec §4.2); it is
    /// carried in the proof, and a verifier requires its own with
    /// <see cref="ProofVerificationOptions.ExpectedPseudonymContext"/> or <see cref="VerifyProofWithPseudonymContext"/>.
    /// It is bytes: pass a text identifier, such as a verifier's origin, as its UTF-8 encoding.
    /// </para>
    /// <para>
    /// The base proof's signature is first verified, and the nym secret computed, with
    /// <paramref name="pseudonymCommitment"/> and the entropy in the base proof, so another holder's state, another
    /// issuance's state, the wrong holder secret, or a changed base document is a <see cref="ProofGenerationException"/>
    /// and no proof is produced. The handle is used, not copied: keep it, and with holder binding the holder secret it
    /// uses, undisposed until the call returns. NetCrypto 2.0.0 limits the profile to 4,096 non-mandatory statements.
    /// </para>
    /// </remarks>
    /// <param name="securedBaseDocument">The document secured with a <c>bbs-2023</c> pseudonym base proof.</param>
    /// <param name="selectivePointers">RFC 6901 JSON Pointers selecting additional values to reveal. Pass an empty list
    /// to reveal only the mandatory statements when the base proof covers any.</param>
    /// <param name="presentationHeader">The holder's presentation header (binds the derived proof).</param>
    /// <param name="pseudonymCommitment">The holder's state for this issuance: the handle whose
    /// <see cref="IBbsPseudonymCommitment.CommitmentWithProof"/> the issuer signed, created with
    /// <see cref="IBbsPseudonymProvider.CreatePseudonymCommitment"/> or reopened through <see cref="IBbsPseudonymCustody"/>.
    /// Its <see cref="IBbsPseudonymCommitment.Profile"/> selects the feature.</param>
    /// <param name="pseudonymContext">The context the pseudonym is for (the <c>nym_domain</c>), 1 byte through 1 MiB;
    /// the derived <c>proofValue</c> must still fit its 1 MiB character limit.</param>
    /// <param name="proofId">The exact <c>id</c> of the base proof, compared ordinally, or <see langword="null"/> to
    /// select the unique one, as <see cref="DeriveProof"/> and <see cref="DeriveProofById"/> do. Only base proofs of the
    /// handle's feature compete.</param>
    /// <returns>The reveal document carrying the <c>u2V0H…</c> (<c>u2V0J…</c> with holder binding) derived proof.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="selectivePointers"/> or
    /// <paramref name="pseudonymCommitment"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="pseudonymCommitment"/> reports a profile NetCrypto does not
    /// define; or it comes from another implementation than NetCrypto's default provider, and derivation reached the
    /// signature check.</exception>
    /// <exception cref="ObjectDisposedException"><paramref name="pseudonymCommitment"/>, or a secret it uses, has been
    /// disposed, and derivation reached the signature check; an input fault found earlier is a
    /// <see cref="ProofGenerationException"/>.</exception>
    /// <exception cref="ProofGenerationException">The base document, pointers or context are invalid, no unique base
    /// proof of the handle's feature can be selected (another feature's base proof is refused, naming the method that
    /// fits it), the base signature does not verify with <paramref name="pseudonymCommitment"/>, the document has more
    /// than 4,096 non-mandatory statements, the disclosure would reveal no RDF statements, or the derived
    /// <c>proofValue</c> would exceed its limit.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library, or its pseudonym operations, are
    /// unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    public JsonElement DerivePseudonymProof(
        JsonElement securedBaseDocument,
        IReadOnlyList<string> selectivePointers,
        ReadOnlyMemory<byte> presentationHeader,
        IBbsPseudonymCommitment pseudonymCommitment,
        ReadOnlyMemory<byte> pseudonymContext,
        string? proofId = null)
    {
        ArgumentNullException.ThrowIfNull(selectivePointers);
        ArgumentNullException.ThrowIfNull(pseudonymCommitment);
        return DeriveProofCore(
            securedBaseDocument, selectivePointers, presentationHeader, proofId, HolderState.None, pseudonymCommitment,
            pseudonymContext);
    }

    // A null proofId selects the unique bbs-2023 base proof of the feature: a holder's state selects holder binding.
    private JsonElement DeriveProofCore(
        JsonElement securedBaseDocument,
        IReadOnlyList<string> selectivePointers,
        ReadOnlyMemory<byte> presentationHeader,
        string? proofId,
        HolderState holder,
        IBbsPseudonymCommitment? pseudonymCommitment = null,
        ReadOnlyMemory<byte> pseudonymContext = default)
    {

        // A canonicalizer of the caller's runs while the proof is derived, and the selective pointers and the header
        // are each used more than once. So every input is copied once, before it is read. The document comes first:
        // reading the header can run code of the caller's (the GetSpan of a MemoryManager<byte> behind it), and so
        // does enumerating the pointers, and that code must not change the document before it is copied. The pointers
        // are copied by enumeration, so their Count is not trusted and their CopyTo is not handed an array (PR #62
        // follow-ups c and d2).
        securedBaseDocument = JsonInputCheck.Owned(securedBaseDocument, "The secured base document");
        var header = presentationHeader.ToArray();
        var context = pseudonymCommitment is null ? null : pseudonymContext.ToArray();
        var pointers = JsonInputCheck.OwnedArray(selectivePointers);

        // NetCrypto refuses another length with an ArgumentException; a holder input fault is this method's exception.
        if (context is not null && (context.Length == 0 || context.Length > MaxPseudonymContextLength))
        {
            throw new ProofGenerationException("The pseudonym context must be 1 byte through 1 MiB.");
        }

        // A pseudonym handle's profile selects the feature; read after the other inputs are copied and checked.
        if (pseudonymCommitment is not null)
        {
            holder = HolderState.Of(pseudonymCommitment);
        }

        var feature = holder.Feature;

        if (securedBaseDocument.ValueKind != JsonValueKind.Object)
        {
            throw new ProofGenerationException("The secured base document must be a JSON object.");
        }

        // The holder derives over a document an issuer sent: check it before splitting off the
        // proof, which reads member names (issue #33).
        securedBaseDocument = JsonInputCheck.RequireValid(securedBaseDocument, "The secured base document");

        var (baseProof, unsecured) = SplitProof(securedBaseDocument, proofId, feature);
        if (baseProof.Created is not null && !XmlDateTimeStamp.TryParse(baseProof.Created, out _))
        {
            throw new ProofGenerationException("The base proof 'created' is not a valid dateTimeStamp.");
        }

        if (baseProof.Expires is not null && !XmlDateTimeStamp.TryParse(baseProof.Expires, out _))
        {
            throw new ProofGenerationException("The base proof 'expires' is not a valid dateTimeStamp.");
        }

        // Another feature's base proof names the method, or the handle, that derives from it.
        if (Bbs2023ProofValue.BaseHeaderFeature(baseProof.ProofValue) is { } baseFeature && baseFeature != feature)
        {
            throw new ProofGenerationException(baseFeature switch
            {
                Bbs2023Feature.HolderBinding =>
                    "The base proof binds a holder secret (anonymous holder binding); derive with DeriveHolderBindingProof.",
                Bbs2023Feature.Pseudonym =>
                    "The base proof binds a nym secret (pseudonyms); derive with DerivePseudonymProof and a pseudonym commitment without holder binding.",
                Bbs2023Feature.HolderBindingPseudonym =>
                    "The base proof binds a nym secret and a holder secret (pseudonyms with holder binding); derive with DerivePseudonymProof and a pseudonym commitment with holder binding.",
                _ => feature == Bbs2023Feature.HolderBinding
                    ? "The base proof does not bind a holder secret; derive with DeriveProof or DeriveProofById."
                    : "The base proof does not bind a nym secret; derive with DeriveProof or DeriveProofById.",
            });
        }

        Bbs2023ProofValue.BaseProofComponents components;
        try
        {
            components = Bbs2023ProofValue.ParseBaseProof(baseProof.ProofValue
                ?? throw new ProofGenerationException("The base proof carries no proofValue."), feature);
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException or InvalidOperationException or CborContentException)
        {
            // CborReader reports an item of the wrong kind as InvalidOperationException and a
            // malformed encoding as CborContentException (PR #35 review).
            throw new ProofGenerationException("The base proofValue is not a valid bbs-2023 base proof.", ex);
        }

        // The mandatory pointers come from the issuer's document, the selective ones from the
        // caller; both are parsed here so a malformed one fails as the documented exception.
        RequirePointers(components.MandatoryPointers, "The base proof carries an invalid mandatory pointer.");
        RequirePointers(pointers, "A selective pointer is invalid.");

        var disclosure = CreateDisclosureData(unsecured, baseProof, components, pointers, header, holder, context);

        // Build the reveal document: the JSON-LD selection over the combined pointers,
        // re-secured with the derived proof carrying the same proof options.
        var revealDocument = (JsonObject)disclosure.RevealDocument;
        var derivedProofValue = Bbs2023ProofValue.SerializeDerivedProof(
            disclosure.BbsProof, disclosure.LabelMap, disclosure.MandatoryIndexes,
            disclosure.SelectiveIndexes, header, feature, disclosure.MessageCount, context, disclosure.Pseudonym);

        // Add Derived Proof copies the proof and replaces only proofValue. A document can be
        // re-compacted without changing its RDF; its current context need not interpret the
        // signed proof extensions the same way as the base proof's own context.
        var derivedProof = baseProof with { ProofValue = derivedProofValue };
        revealDocument["proof"] = JsonSerializer.SerializeToNode(derivedProof, RdfcJson.ProofTypeInfo);

        return JsonSerializer.SerializeToElement(revealDocument, RdfcJson.JsonObjectTypeInfo);
    }

    /// <summary>
    /// Verifies a <c>bbs-2023</c> <b>derived</b> proof (verifier side, spec §3.3.5), baseline, with anonymous holder
    /// binding (see <see cref="DeriveHolderBindingProof"/>) or with pseudonyms (see <see cref="DerivePseudonymProof"/>).
    /// The pipeline calls this for any <c>bbs-2023</c> proof. Base proofs and invalid derived proofs return a failed
    /// result. A verified pseudonym proof sets <see cref="ProofVerificationResult.Pseudonym"/> and
    /// <see cref="ProofVerificationResult.PseudonymContext"/> to the pseudonym and the context it carries, verified
    /// together; this method does not compare the context with any expectation (see
    /// <see cref="VerifyProofWithPseudonymContext"/>). On a host whose BBS library is present but lacks a feature's
    /// operations, a proof of that feature that passes the type, cryptosuite, timestamp, key-type and proof-value checks
    /// fails with the reason <see cref="ProofProblemCodes.UnsupportedBbsFeature"/> before the document is canonicalized. The reveal document, then the proof, are copied before either is read, so a
    /// canonicalizer of the caller's, or a document disposed during the call, cannot change what is verified; a result
    /// reached after the copy carries the proof copy (PR #62).
    /// </summary>
    /// <remarks>
    /// <para>
    /// Presentation identity: neither a derived proof's <c>proofValue</c> nor the reveal document's bytes identify a
    /// presentation. The reveal document is verified through its RDF canonical form (RDFC-1.0), so many JSON
    /// serializations of one reveal are equivalent; a derived proof's components are not determined uniquely by the
    /// reveal in every case; and each derivation generates a fresh BBS proof. To recognize a presentation again, or to
    /// detect a repeated one, have the verifier choose the presentation header, a fresh nonce for each request, and
    /// require it with <see cref="VerifyProofWithPresentationHeader"/> (or the pipeline's
    /// <see cref="ProofVerificationOptions.ExpectedPresentationHeader"/>). After the proof has verified, use that header
    /// and the verified content, not the proof value or the document bytes.
    /// </para>
    /// <para>
    /// Reusing a result: a verification result applies only to exactly the same inputs, which are the same reveal
    /// document, proof and key, with an unchanged verifier configuration: the same suite, including its proof-message
    /// limit (<see cref="CreateWithProofMessageLimit"/>) and its canonicalizer and document loader. Otherwise verify
    /// again rather than reuse a result.
    /// </para>
    /// </remarks>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    public ProofVerificationResult VerifyProof(
        JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        PublicKeyMaterial publicKey)
        => VerifyProofCore(unsecuredDocument, proof, publicKey, expectedPresentationHeader: null, expectedPseudonymContext: null);

    /// <summary>
    /// Verifies a <c>bbs-2023</c> derived proof as <see cref="VerifyProof"/> does and requires the given
    /// presentation header bytes. Pass an empty array to require an empty header; a null array is refused rather than
    /// read as empty. The method has its own name, not a <see cref="VerifyProof"/> overload, so that the
    /// <see cref="VerifyProof"/> method group keeps one candidate (PR #88 review).
    /// </summary>
    /// <remarks>
    /// A verifier that chooses a fresh header for each request can recognize a presentation again, or detect a repeated
    /// one, by that header and the verified content; neither the proof value nor the document bytes identify a
    /// presentation (see <see cref="VerifyProof"/>). A verification result applies only to exactly the same inputs,
    /// which are the same reveal document, proof, key and expected header, with an unchanged verifier configuration, as
    /// for <see cref="VerifyProof"/>.
    /// </remarks>
    /// <param name="unsecuredDocument">The disclosed document without the proof.</param>
    /// <param name="proof">The derived proof to verify.</param>
    /// <param name="publicKey">The issuer's BBS public key.</param>
    /// <param name="expectedPresentationHeader">The verifier's expected header bytes, copied before the proof is read
    /// or a canonicalizer is called.</param>
    /// <exception cref="ArgumentNullException"><paramref name="expectedPresentationHeader"/> is null.</exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    public ProofVerificationResult VerifyProofWithPresentationHeader(
        JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        PublicKeyMaterial publicKey,
        byte[] expectedPresentationHeader)
    {
        ArgumentNullException.ThrowIfNull(expectedPresentationHeader);
        return VerifyProofCore(unsecuredDocument, proof, publicKey, expectedPresentationHeader, expectedPseudonymContext: null);
    }

    /// <summary>
    /// Verifies a <c>bbs-2023</c> derived proof as <see cref="VerifyProof"/> does and requires a pseudonym verified for
    /// exactly the given context, as <see cref="ProofVerificationOptions.ExpectedPseudonymContext"/> does in the pipeline: a
    /// proof that verifies without a pseudonym, or with one for another context, fails with the reason
    /// <see cref="ProofProblemCodes.PseudonymContextMismatch"/>. The successful result carries the
    /// <see cref="ProofVerificationResult.Pseudonym"/> to track. An empty array matches no proof. The method has its own
    /// name, not a <see cref="VerifyProof"/> overload, as <see cref="VerifyProofWithPresentationHeader"/> does.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Presenter identity: a pseudonym is the intended identity of a presenter at one context. After the proof has
    /// verified, a verifier may key on the issuer's verification key and the pair
    /// (<see cref="ProofVerificationResult.PseudonymContext"/>, <see cref="ProofVerificationResult.Pseudonym"/>), not on
    /// the pseudonym alone.
    /// </para>
    /// <para>
    /// Presentation identity is as <see cref="VerifyProof"/> describes: the pseudonym identifies the presenter, not a
    /// presentation. This method does not check the presentation header, so to recognize a presentation again, or to detect
    /// a repeated one, compare the result's <see cref="ProofVerificationResult.PresentationHeader"/> with the fresh
    /// header the verifier chose, or use the pipeline with <see cref="ProofVerificationOptions.ExpectedPresentationHeader"/>
    /// and <see cref="ProofVerificationOptions.ExpectedPseudonymContext"/>. Reusing a result is as for
    /// <see cref="VerifyProof"/>, with the expected context among the inputs.
    /// </para>
    /// </remarks>
    /// <param name="unsecuredDocument">The disclosed document without the proof.</param>
    /// <param name="proof">The derived proof to verify.</param>
    /// <param name="publicKey">The issuer's BBS public key.</param>
    /// <param name="expectedPseudonymContext">The verifier's context bytes, such as the UTF-8 encoding of its origin,
    /// copied before the proof is read or a canonicalizer is called.</param>
    /// <exception cref="ArgumentNullException"><paramref name="expectedPseudonymContext"/> is null.</exception>
    /// <exception cref="OperationCanceledException">Caller code canceled verification.</exception>
    /// <exception cref="BbsUnavailableException">The BBS native library is unavailable.</exception>
    [Experimental(HolderBindingExperiment.DiagnosticId, UrlFormat = HolderBindingExperiment.PseudonymUrlFormat)]
    public ProofVerificationResult VerifyProofWithPseudonymContext(
        JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        PublicKeyMaterial publicKey,
        byte[] expectedPseudonymContext)
    {
        ArgumentNullException.ThrowIfNull(expectedPseudonymContext);
        return VerifyProofCore(unsecuredDocument, proof, publicKey, expectedPresentationHeader: null, expectedPseudonymContext);
    }

    private ProofVerificationResult VerifyProofCore(
        JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        PublicKeyMaterial publicKey,
        byte[]? expectedPresentationHeader,
        byte[]? expectedPseudonymContext)
    {
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(publicKey);

        try
        {
            if (JsonInputCheck.KindOf(unsecuredDocument) != JsonValueKind.Object)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The reveal document must be a JSON object.", proof);
            }

            // Verified from copies the caller cannot dispose or rewrite during the call: a document disposed on another
            // thread meanwhile could be read as whichever document rented its buffers, and verify (PR #62 review). The
            // document comes first, because reading the proof's extension dictionary runs the caller's code. What the
            // copies find is a failed result, below, as every other fault is; a result reached after them carries the
            // proof copy.
            unsecuredDocument = JsonInputCheck.CloneUndisposed(unsecuredDocument);
            var expectedHeader = expectedPresentationHeader is null ? null : expectedPresentationHeader.AsSpan().ToArray();
            var expectedContext = expectedPseudonymContext is null ? null : expectedPseudonymContext.AsSpan().ToArray();
            proof = JsonInputCheck.OwnedCopy(proof);

            if (!string.Equals(proof.Type, DataIntegrityProof.DataIntegrityProofType, StringComparison.Ordinal)
                || !string.Equals(proof.Cryptosuite, Name, StringComparison.Ordinal))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError,
                    $"The proof type/cryptosuite is not supported by the {Name} cryptosuite.", proof);
            }

            if (InvalidTimestamp(proof) is { } invalidTimestamp)
            {
                return invalidTimestamp;
            }

            if (publicKey.KeyType != KeyType.Bls12381G2)
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError,
                    "bbs-2023 requires a BLS12-381-G2 verification key.", proof);
            }

            if (string.IsNullOrEmpty(proof.ProofValue))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, "The proof carries no proofValue.", proof);
            }

            if (!Bbs2023ProofValue.TryParseDerivedProof(proof.ProofValue, out var components, out var reason))
            {
                return ProofVerificationResult.FailureWithReason(
                    ProofProblemCodes.ProofVerificationError,
                    "The proofValue is not a valid bbs-2023 derived proof.", proof, reason);
            }

            // A host whose BBS library verifies baseline proofs but lacks the holder-binding operations reports the
            // feature as unsupported, as for a feature this library does not implement: a presented proof must not
            // turn into the host's capability exception. Without any BBS library, verification still throws below.
            if (components.Feature == Bbs2023Feature.HolderBinding && _bbs.IsAvailable && !HolderBindingSupported)
            {
                return ProofVerificationResult.FailureWithReason(
                    ProofProblemCodes.ProofVerificationError,
                    "This host's BBS library does not provide Blind BBS holder binding, so the derived proof cannot be verified here.",
                    proof, ProofProblemCodes.UnsupportedBbsFeature);
            }

            // The same for pseudonyms (issue #74 Decision 9).
            if (Bbs2023ProofValue.IsPseudonymFeature(components.Feature) && _bbs.IsAvailable && !PseudonymSupported)
            {
                return ProofVerificationResult.FailureWithReason(
                    ProofProblemCodes.ProofVerificationError,
                    "This host's BBS library does not provide BBS pseudonyms, so the derived proof cannot be verified here.",
                    proof, ProofProblemCodes.UnsupportedBbsFeature);
            }

            var proofConfig = BuildVerifiedProofConfig(unsecuredDocument, proof);

            VerifyData disclosed;
            try
            {
                disclosed = CreateVerifyData(unsecuredDocument, components);
            }
            catch (JsonLdDataLossException)
            {
                return DataLossResult(proof);
            }

            if (disclosed.Problem is not null)
            {
                return ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError, disclosed.Problem, proof);
            }

            // Recompute the BBS signature header the issuer bound (spec createVerifyData):
            // bbsHeader = SHA-256(proofConfig) ‖ SHA-256(revealed mandatory N-Quads). A holder that
            // drops or alters a mandatory statement changes this recomputed header, so it no longer
            // equals the header committed by the proof and BBS verification fails — this is what
            // enforces mandatory disclosure. The header is recomputed here, NOT taken from the
            // holder-controlled derived proofValue.
            byte[] canonicalProofConfig;
            try
            {
                canonicalProofConfig = CanonicalizeProofConfig(proofConfig, verifying: true);
            }
            catch (JsonLdDataLossException)
            {
                return DataLossResult(proof);
            }

            // The pipeline decided on the proof's JSON; the header covers these bytes.
            if (ProofOptionsBinding.Mismatch(canonicalProofConfig, proofConfig) is { } mismatch)
            {
                return ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError, mismatch, proof);
            }

            var bbsHeader = Concat(Hash.Sha256(canonicalProofConfig), HashMandatory(disclosed.Mandatory));
            var keyBytes = publicKey.KeyBytes.Span;
            var messageCount = (long)disclosed.NonMandatory.Count + components.UndisclosedMessageCount;
            if (CheckProofMessageLimit(messageCount, proof, components.Feature) is { } overLimit)
            {
                return overLimit;
            }

            // The revealed non-mandatory N-Quads are the disclosed BBS messages, at the selective
            // indexes of the issuer's non-mandatory message list.
            // A holder-binding proof is a Blind BBS draft-05 proof; NetCrypto derives the issuer-message count from its
            // length, which the parser required lengthBBSMessages to equal (issue #73).
            // A pseudonym proof is a per-verifier linkability draft-05 proof, verified with the pseudonym and context it
            // carries (§3.3.5 has no context input): NetCrypto checks that the pseudonym was computed for that context
            // from the nym secret the signature binds, and returns a copy of it.
            var revealedMessages = disclosed.NonMandatory.Select(nq => Encoding.UTF8.GetBytes(nq)).ToList();
            byte[]? verifiedPseudonym = null;
            var verified = components.Feature switch
            {
                Bbs2023Feature.HolderBinding => HolderBindingProvider.VerifyHolderBindingProof(
                    keyBytes,
                    components.BbsProof,
                    revealedMessages,
                    components.SelectiveIndexes,
                    components.PresentationHeader,
                    bbsHeader),
                Bbs2023Feature.Pseudonym or Bbs2023Feature.HolderBindingPseudonym =>
                    (verifiedPseudonym = PseudonymProvider.VerifyPseudonymProof(
                        keyBytes,
                        ProfileOf(components.Feature),
                        components.BbsProof,
                        components.Pseudonym,
                        components.NymDomain,
                        revealedMessages,
                        components.SelectiveIndexes,
                        components.PresentationHeader,
                        bbsHeader)) is not null,
                _ => _bbs.VerifyProof(
                    keyBytes,
                    components.BbsProof,
                    revealedMessages,
                    components.SelectiveIndexes,
                    components.PresentationHeader,
                    bbsHeader),
            };

            return verified
                ? PseudonymContextVerification.Require(PresentationHeaderVerification.Require(new ProofVerificationResult
                {
                    Verified = true,
                    Proof = proof,
                    PresentationHeader = components.PresentationHeader,
                    HolderBindingProven = components.Feature is Bbs2023Feature.HolderBinding or Bbs2023Feature.HolderBindingPseudonym,
                    Pseudonym = verifiedPseudonym,
                    PseudonymContext = verifiedPseudonym is null ? null : components.NymDomain,
                }, expectedHeader), expectedContext)
                : ProofVerificationResult.FailureWithReason(
                    ProofProblemCodes.ProofVerificationError, "The BBS derived proof did not verify.", proof,
                    ProofProblemCodes.CryptographicVerificationFailed);
        }
        catch (BbsUnavailableException)
        {
            // Capability faults propagate (a verifier with no BBS cannot make a verdict).
            throw;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return ProofVerificationResult.Failure(
                ProofProblemCodes.ProofVerificationError,
                $"Verification failed unexpectedly ({ex.GetType().Name}).", proof);
        }
    }

    // Both verifiers refuse a malformed timestamp, as derivation does (issue #72, PR #89 review).
    private static ProofVerificationResult? InvalidTimestamp(DataIntegrityProof proof)
    {
        foreach (var (member, value) in new[] { ("created", proof.Created), ("expires", proof.Expires) })
        {
            if (value is not null && !XmlDateTimeStamp.TryParse(value, out _))
            {
                return ProofVerificationResult.Failure(
                    ProofProblemCodes.ProofVerificationError, $"The proof '{member}' is not a valid dateTimeStamp.", proof);
            }
        }

        return null;
    }

    // Content the canonical form would drop is unsigned, so it may have been altered (issue #36). Reported for the
    // canonicalizer's JsonLdDataLossException at the two canonicalization calls only, as the RDFC suites do: a
    // ProofGenerationException it throws, or that type from other caller code, is unexpected (PR #86).
    private static ProofVerificationResult DataLossResult(DataIntegrityProof proof) => ProofVerificationResult.Failure(
        ProofProblemCodes.DataLossDetectionError,
        "The reveal document or proof configuration cannot be RDFC-canonicalized without losing data.", proof);

    internal ProofVerificationResult? CheckProofMessageLimit(
        long messageCount, DataIntegrityProof proof, Bbs2023Feature feature = Bbs2023Feature.Baseline)
    {
        // NetCrypto caps the holder-binding and pseudonym profiles at 4,096 issuer messages whatever its configured
        // limit, so for those profiles the lower of the two is the limit that applies (adversarial pass 1, issue #73).
        var configured = feature != Bbs2023Feature.Baseline
            ? Math.Min(ProofMessageLimit ?? HolderBindingMaxMessages, HolderBindingMaxMessages)
            : ProofMessageLimit;

        // An unavailable provider still reports its own capability error.
        return configured is int limit && messageCount > limit && _bbs.IsAvailable
            ? ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError, FormattableString.Invariant(
                $"The BBS derived proof has a message count of {messageCount}, exceeding the verification limit of {limit}."), proof)
            : null;
    }

    // ---- spec sub-algorithms (canonicalizeAndGroup family + DI-ECDSA primitives) ----
    //
    // The group partition is made label-stable by SKOLEMIZATION: blank nodes are replaced by
    // urn:bnid:_:b* URIs in document order BEFORE any selection, so a selected sub-document's
    // RDF nodes keep the identity they had in the whole document. Those ids are read back as
    // blank nodes (_:b*, the "input labels"), the whole document is canonicalized once to map each
    // input label to its c14n label, and the HMAC label map shuffles the c14n labels into b*
    // labels (spec createShuffledIdLabelMapFunction). A selection's N-Quads, relabeled through the
    // same input-label map, are an exact string-subset of the whole document's. A blank node the
    // skolemizer cannot name (an RDF list's) would have no stable input label, so it is refused.

    // The whole document's relabeled, sorted canonical N-Quads (the BBS message universe), the
    // input-label → b-label map a selection is relabeled through, the skolemized document the
    // selections are taken from, and the document as given, which a reveal is taken from.
    private readonly record struct TransformResult(
        IReadOnlyList<string> NQuads,
        IReadOnlyDictionary<string, string> LabelMap,
        JsonObject SkolemizedDocument,
        JsonElement Original,
        JsonNode Document,
        ExpandedSkolemization? ExpandedLayout,
        JsonLdContextCache? Contexts);

    // One pointer group's partition of TransformResult.NQuads: the matching statements with their
    // absolute indexes, the rest with theirs, and the selection's deskolemized N-Quads.
    private readonly record struct GroupResult(
        IReadOnlyList<int> MatchingIndexes,
        IReadOnlyList<string> Matching,
        IReadOnlyList<int> NonMatchingIndexes,
        IReadOnlyList<string> NonMatching,
        IReadOnlyList<string> DeskolemizedNQuads);

    // canonicalizeAndGroup, the shared part: skolemize, read the skolem ids back as blank nodes,
    // canonicalize once to learn each input label's c14n label, HMAC-shuffle those, relabel and sort.
    private TransformResult Transform(JsonElement document, ReadOnlySpan<byte> hmacKey)
    {
        if (JsonPointer.HasNestedContext(document))
        {
            throw new ProofGenerationException(
                "bbs-2023 selection requires @context only at the document root; nested @context members are not supported.");
        }

        var builtIn = _canonicalizer as RdfcDocumentCanonicalizer;
        var contexts = builtIn?.CreateContextCache();
        var canonicalDocument = RequireNoSkolemIris(document, contexts);
        ExpandedSkolemization? expanded = null;
        if (builtIn is not null)
        {
            try
            {
                expanded = builtIn.SkolemizeJsonLd(document, contexts!);
            }
            catch (JsonLdDataLossException ex)
            {
                throw new ProofGenerationException(DataLossMessage, ex);
            }
            catch (RdfCanonicalizationException ex)
            {
                throw new ProofGenerationException("The JSON-LD identifiers could not be prepared for disclosure.", ex);
            }
        }

        var skolemized = expanded?.Document ?? JsonLdSkolemizer.Skolemize(document);
        IReadOnlyList<string> deskolemized;
        try
        {
            deskolemized = DeskolemizedNQuads(skolemized, canonicalDocument, contexts);
        }
        catch (ProofGenerationException ex) when (expanded is not null && ex.InnerException is JsonLdDataLossException)
        {
            // Compaction may choose another spelling for a source term. Preserve
            // previously supported layouts if the compact projection passes the
            // same dataset check. The expanded layout still guards JSON literals.
            skolemized = JsonLdSkolemizer.Skolemize(document);
            deskolemized = DeskolemizedNQuads(skolemized, canonicalDocument, contexts);
        }

        var canonicalIdMap = CanonicalIdMap(deskolemized);
        var shuffled = BlankNodeLabels.CreateShuffledIdLabelMap(canonicalIdMap.Values, hmacKey);
        var labelMap = canonicalIdMap.ToDictionary(pair => pair.Key, pair => shuffled[pair.Value], StringComparer.Ordinal);
        var nquads = BlankNodeLabels.RelabelAndSort(deskolemized, labelMap);

        return new TransformResult(nquads, labelMap, skolemized, document,
            JsonNode.Parse(document.GetRawText())!, expanded, contexts);
    }

    // The group of TransformResult.NQuads a pointer set addresses: the skolemized selection's
    // N-Quads, relabeled through the shared label map, are an exact string-subset of the whole.
    private GroupResult Group(
        TransformResult transformed, IReadOnlyList<string> pointers, string pointerMismatch = PointerMismatch)
    {
        // Against the document as given: a pointer to an @id that only skolemization added would select
        // here and then fail in the reveal, after a base proof that could never be derived from.
        if (!pointers.All(pointer => JsonPointer.Resolves(transformed.Document, pointer)))
        {
            throw new ProofGenerationException(pointerMismatch);
        }

        var sourceLayout = transformed.ExpandedLayout?.Document ?? transformed.Document;
        if (pointers.Any(pointer => JsonPointer.SelectsPartOfAValue(sourceLayout, pointer, transformed.ExpandedLayout?.WholeValues)))
        {
            throw new ProofGenerationException(PartOfAValue);
        }

        var deskolemizedSelection = SelectionNQuads(transformed, pointers);
        if (transformed.ExpandedLayout is not null
            && SelectJsonLd(transformed.Original, pointers, transformed.ExpandedLayout) is JsonObject originalSelection)
        {
            var canonicalSelection = CanonicalNQuadLines(JsonSerializer.SerializeToElement(originalSelection, RdfcJson.JsonObjectTypeInfo),
                transformed.Contexts);
            RequireSameDataset(canonicalSelection, deskolemizedSelection);
        }

        var selected = new HashSet<string>(
            BlankNodeLabels.RelabelAndSort(deskolemizedSelection, transformed.LabelMap), StringComparer.Ordinal);

        var matchingIndexes = new List<int>();
        var matching = new List<string>();
        var nonMatchingIndexes = new List<int>();
        var nonMatching = new List<string>();
        for (var i = 0; i < transformed.NQuads.Count; i++)
        {
            if (selected.Contains(transformed.NQuads[i]))
            {
                matchingIndexes.Add(i);
                matching.Add(transformed.NQuads[i]);
            }
            else
            {
                nonMatchingIndexes.Add(i);
                nonMatching.Add(transformed.NQuads[i]);
            }
        }

        // This is a consistency check, not a substitute for preserving selection semantics:
        // a rewritten statement can accidentally match another original statement. Nested
        // contexts are refused before transformation and selection preserves copied literal data.
        if (matching.Count != selected.Count)
        {
            throw new ProofGenerationException(PartOfAValue);
        }

        return new GroupResult(matchingIndexes, matching, nonMatchingIndexes, nonMatching, deskolemizedSelection);
    }

    private readonly record struct DisclosureData(
        byte[] BbsProof,
        IReadOnlyDictionary<string, string> LabelMap,
        IReadOnlyList<int> MandatoryIndexes,
        IReadOnlyList<int> SelectiveIndexes,
        JsonNode RevealDocument,
        int MessageCount,
        byte[]? Pseudonym = null);

    // createDisclosureData: recompute the partition over the base document for the mandatory,
    // selective and combined pointer groups; express the mandatory indexes relative to the revealed
    // (combined) N-Quads and the selective indexes relative to the non-mandatory messages; BBS-derive
    // a proof over the non-mandatory messages revealing the selective ones; select the reveal
    // document from the document as the issuer wrote it; and key the verifier's label map by the
    // canonical labels the verifier will compute from that reveal document.
    private DisclosureData CreateDisclosureData(
        JsonElement document,
        DataIntegrityProof baseProof,
        Bbs2023ProofValue.BaseProofComponents baseComponents,
        IReadOnlyList<string> selectivePointers,
        ReadOnlySpan<byte> presentationHeader,
        HolderState holder,
        byte[]? pseudonymContext)
    {
        var transformed = Transform(document, baseComponents.HmacKey);
        var combinedPointers = baseComponents.MandatoryPointers.Concat(selectivePointers).ToList();
        var mandatory = Group(transformed, baseComponents.MandatoryPointers, StoredMandatoryPointerMismatch);
        var selective = Group(transformed, selectivePointers);
        var combined = Group(transformed, combinedPointers);

        // Mandatory statements can make up the entire reveal.
        if (combined.Matching.Count == 0)
        {
            throw new ProofGenerationException("The selective disclosure reveals no statements.");
        }

        // Mandatory indexes, relative to the revealed N-Quads (the combined group's matches, ascending).
        var mandatorySet = new HashSet<int>(mandatory.MatchingIndexes);
        var mandatoryIndexes = new List<int>();
        for (var relative = 0; relative < combined.MatchingIndexes.Count; relative++)
        {
            if (mandatorySet.Contains(combined.MatchingIndexes[relative]))
            {
                mandatoryIndexes.Add(relative);
            }
        }

        // Selective indexes, relative to the non-mandatory messages (the BBS message list).
        var selectiveSet = new HashSet<int>(selective.MatchingIndexes);
        var selectiveIndexes = new List<int>();
        for (var relative = 0; relative < mandatory.NonMatchingIndexes.Count; relative++)
        {
            if (selectiveSet.Contains(mandatory.NonMatchingIndexes[relative]))
            {
                selectiveIndexes.Add(relative);
            }
        }

        // The derived proof commits to the same BBS header the issuer bound at sign time
        // (bbsHeader = proofHash ‖ mandatoryHash, carried in the base proofValue); the verifier
        // recomputes it from the revealed mandatory N-Quads. BBS proof generation checks nothing, so
        // a base document or proof configuration altered since signing would derive a proof that can
        // never verify: recompute the header from what the holder has and check the signature over
        // the non-mandatory messages first, and say which failed (PR #42 review).
        var proofConfig = BuildVerifiedProofConfig(document, baseProof);
        var input = ComputeBaseProofInput(proofConfig, mandatory, transformed.Contexts);
        if (!input.BbsHeader.AsSpan().SequenceEqual(baseComponents.BbsHeader))
        {
            throw new ProofGenerationException(
                "The base proof's BBS header does not match the document and proof configuration. The input or the issuer's mandatory selection rules may differ.");
        }

        byte[] bbsProof;
        byte[]? pseudonym = null;
        try
        {
            if (holder.Feature == Bbs2023Feature.Baseline)
            {
                if (!_bbs.Verify(baseComponents.PublicKey, baseComponents.BbsSignature, input.Messages, input.BbsHeader))
                {
                    throw new ProofGenerationException("The base proof's BBS signature could not be used to derive a proof.");
                }

                bbsProof = _bbs.DeriveProof(
                    baseComponents.PublicKey, baseComponents.BbsSignature, input.Messages, selectiveIndexes,
                    presentationHeader, input.BbsHeader);
            }
            else if (holder.Feature == Bbs2023Feature.HolderBinding)
            {
                // NetCrypto's proof generation assumes a valid signature and emits a proof that cannot verify when the
                // holder state is not the one the issuer signed, so the signature is verified with that state first.
                RequireHolderBindingMessageCount(input.Messages.Count);
                var holderBinding = HolderBindingProvider;
                if (!holderBinding.VerifyHolderBindingSignature(
                    baseComponents.PublicKey, baseComponents.BbsSignature, holder.Binding!, input.Messages, input.BbsHeader))
                {
                    throw new ProofGenerationException(
                        "The base proof's BBS signature does not verify with this holder state, so no proof was derived.");
                }

                bbsProof = holderBinding.DeriveHolderBindingProof(
                    baseComponents.PublicKey, baseComponents.BbsSignature, holder.Binding!, input.Messages, selectiveIndexes,
                    presentationHeader, input.BbsHeader);
            }
            else
            {
                // Draft-05 derives from the finalized credential only: finalization verifies the signature with the
                // holder's state and the entropy the base proof carries, and computes the nym secret (§7.1.3), so a
                // state that does not fit the base derives nothing.
                RequireHolderBindingMessageCount(input.Messages.Count, holder.Feature);
                var pseudonyms = PseudonymProvider;
                using var credential = pseudonyms.VerifyAndFinalizePseudonym(
                    baseComponents.PublicKey, baseComponents.BbsSignature, holder.Pseudonym!, baseComponents.SignerNymEntropy!,
                    input.Messages, input.BbsHeader)
                    ?? throw new ProofGenerationException(
                        "The base proof's BBS signature does not verify with this pseudonym state, so no proof was derived.");
                var presentation = pseudonyms.DerivePseudonymProof(
                    credential, pseudonymContext, selectiveIndexes, presentationHeader);
                bbsProof = presentation.Proof;
                pseudonym = presentation.Pseudonym;
            }
        }
        catch (CryptographicException ex) when (ex is not BbsUnavailableException)
        {
            // A BBS provider may reject the parsed base signature in either operation. Scope the
            // mapping to those calls so a canonicalizer's exception retains its own contract.
            throw new ProofGenerationException("The base proof's BBS signature could not be used to derive a proof.", ex);
        }

        // The reveal document is selected from the document as given, so its blank nodes stay blank
        // and a verifier sees no skolem id.
        var revealDocument = SelectJsonLd(document, combinedPointers, transformed.ExpandedLayout)
            ?? throw new ProofGenerationException("The selective disclosure produced an empty reveal document.");

        // The verifier canonicalizes that reveal document and gets c14n labels; the deskolemized
        // combined selection is the same dataset, so canonicalizing it tells which c14n label each
        // input label becomes. Map those to the HMAC labels (spec createDisclosureData steps 9–10).
        var verifierLabelMap = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (inputLabel, canonicalLabel) in CanonicalIdMap(combined.DeskolemizedNQuads))
        {
            verifierLabelMap[canonicalLabel] = transformed.LabelMap[inputLabel];
        }

        return new DisclosureData(
            bbsProof, verifierLabelMap, mandatoryIndexes, selectiveIndexes, revealDocument, input.Messages.Count, pseudonym);
    }

    // The revealed N-Quads split by the derived proof's mandatory indexes, or the reason the reveal
    // document and the derived proof do not fit together.
    private readonly record struct VerifyData(IReadOnlyList<string> Mandatory, IReadOnlyList<string> NonMandatory, string? Problem);

    // createVerifyData: canonicalize the reveal document as given (its blank nodes get c14n labels),
    // relabel through the derived proof's label map, sort, and split by the mandatory indexes. The
    // reveal is never skolemized: it is canonicalized exactly as a reference verifier would. Every derived
    // proof of every feature is checked here against its reveal.
    private VerifyData CreateVerifyData(JsonElement revealDocument, Bbs2023ProofValue.DerivedProofComponents components)
    {
        var canonical = CanonicalNQuadLines(revealDocument, verifying: true);
        var labels = BlankNodeLabels.LabelsOf(canonical);

        // Every blank node of the reveal must be in the holder's label map; an unmapped label would
        // keep its c14n name and could never match a signed message.
        if (labels.Any(label => !components.LabelMap.ContainsKey(label)))
        {
            return new VerifyData([], [], "The derived proof's label map does not cover the reveal document.");
        }

        var nquads = BlankNodeLabels.RelabelAndSort(canonical, components.LabelMap);

        var mandatorySet = new HashSet<int>(components.MandatoryIndexes);
        if (mandatorySet.Count != components.MandatoryIndexes.Count || mandatorySet.Any(index => index < 0 || index >= nquads.Count))
        {
            return new VerifyData([], [], "The derived proof's mandatory indexes do not address the reveal document.");
        }

        if (components.SelectiveIndexes.Distinct().Count() != components.SelectiveIndexes.Count || components.SelectiveIndexes.Any(index => index < 0))
        {
            return new VerifyData([], [], "The derived proof's selective indexes are not distinct non-negative positions.");
        }

        var mandatory = new List<string>();
        var nonMandatory = new List<string>();
        for (var i = 0; i < nquads.Count; i++)
        {
            (mandatorySet.Contains(i) ? mandatory : nonMandatory).Add(nquads[i]);
        }

        if (nonMandatory.Count != components.SelectiveIndexes.Count)
        {
            return new VerifyData([], [], "The number of disclosed non-mandatory statements does not equal the number of selective indexes.");
        }

        // The components as their writers build them (VC Data Integrity 1.1 §4.4.3 CreateDisclosureData steps 6–11 and
        // 13–15): both index lists in ascending order, and a label map from the canonical blank-node identifiers of the
        // reveal, one entry for each and no other. Any other order, and any other set of labels, is refused. These run after
        // the checks above, so a value those refuse keeps their message.
        if (!IsAscending(components.MandatoryIndexes))
        {
            return new VerifyData([], [], "The derived proof's mandatory indexes are not in ascending order.");
        }

        if (!IsAscending(components.SelectiveIndexes))
        {
            return new VerifyData([], [], "The derived proof's selective indexes are not in ascending order.");
        }

        if (components.LabelMap.Count != labels.Count)
        {
            return new VerifyData([], [], "The derived proof's label map has a label the reveal document does not use.");
        }

        return new VerifyData(mandatory, nonMandatory, null);
    }

    private static bool IsAscending(IReadOnlyList<int> indexes)
    {
        for (var i = 1; i < indexes.Count; i++)
        {
            if (indexes[i - 1] >= indexes[i])
            {
                return false;
            }
        }

        return true;
    }

    // Skolem ids are urn:bnid: IRIs that deskolemization reads back as blank nodes, so the issuer's
    // document must not hold one of its own: it would become a blank node too, and could merge with
    // the skolemized node it collides with (adversarial review). Checked on the canonical form, so a
    // compact IRI that only a context expands into urn:bnid: is caught as well. Verification
    // canonicalizes the reveal document as given and does not skolemize, so it does not run this.
    private IReadOnlyList<string> RequireNoSkolemIris(JsonElement document, JsonLdContextCache? contexts)
    {
        var usesNamespace = false;
        var canonical = CanonicalNQuadLines(document, contexts);
        foreach (var line in canonical)
        {
            BlankNodeLabels.RewriteTerms(line, iri: iri =>
            {
                usesNamespace |= iri.StartsWith(JsonLdSkolemizer.UrnPrefix, StringComparison.Ordinal);
                return iri;
            });
        }

        if (usesNamespace)
        {
            throw new ProofGenerationException(DataLossMessage, new JsonLdDataLossException(
                "The JSON-LD input cannot be canonicalized without losing data: it uses the urn:bnid: namespace, "
                + "which bbs-2023 reserves for its blank-node identifiers."));
        }

        return canonical;
    }

    // Skolemization may change identifiers, but must preserve the document's RDF dataset.
    // Check the whole document and each projected selection after reading the identifiers
    // back as blank nodes. Verification canonicalizes the reveal document as given.
    private void RequireSameDataset(IReadOnlyList<string> document, IReadOnlyList<string> deskolemized)
    {
        string given;
        string skolemized;
        try
        {
            given = _canonicalizer.CanonicalizeNQuads(string.Concat(document));
            skolemized = _canonicalizer.CanonicalizeNQuads(string.Concat(deskolemized));
        }
        catch (RdfCanonicalizationException ex)
        {
            throw new ProofGenerationException("The document could not be RDFC-canonicalized.", ex);
        }

        if (!string.Equals(given, skolemized, StringComparison.Ordinal))
        {
            throw SkolemizationWouldChange();
        }
    }

    private static ProofGenerationException SkolemizationWouldChange()
        => new(DataLossMessage, new JsonLdDataLossException(
            "The JSON-LD input cannot be canonicalized without losing data: bbs-2023 skolemization would change it. "
            + "The original JSON Pointer layout could not be preserved with stable blank-node identifiers."));

    // The skolemized document's canonical N-Quads with the skolem ids read back as blank nodes: the
    // document's statements under document-order-stable input labels (_:b*), sorted.
    private IReadOnlyList<string> DeskolemizedNQuads(JsonObject skolemized, IReadOnlyList<string> canonicalDocument,
        JsonLdContextCache? contexts)
    {
        var element = JsonSerializer.SerializeToElement(skolemized, RdfcJson.JsonObjectTypeInfo);
        IReadOnlyList<string> skolemizedNQuads;
        try
        {
            skolemizedNQuads = CanonicalLines(element, contexts);
        }
        catch (RdfCanonicalizationException)
        {
            // The original document canonicalized. An identifier that makes the
            // projected layout invalid cannot be used for disclosure. Anything a
            // caller's canonicalizer throws outside this contract is its own (PR #86).
            throw SkolemizationWouldChange();
        }

        // After skolemization every node object has an IRI. A blank node still here has no stable
        // input label, so a selection could not be relabeled consistently: an RDF list's nodes, or a
        // blank node identifier used as a plain value, which compact JSON cannot tell from a string
        // (the reference implementation cannot sign a @list either).
        if (BlankNodeLabels.LabelsOf(skolemizedNQuads).Count > 0)
        {
            throw new ProofGenerationException(DataLossMessage, new JsonLdDataLossException(
                "The JSON-LD input cannot be canonicalized without losing data: it holds a blank node that bbs-2023 "
                + "skolemization cannot name, such as a @list's or a blank node identifier used as a plain value."));
        }

        var deskolemized = JsonLdSkolemizer.Deskolemize(skolemizedNQuads).ToList();
        deskolemized.Sort(UnicodeCodePointComparer.Instance);
        RequireSameDataset(canonicalDocument, deskolemized);
        return deskolemized;
    }

    // Each input blank-node label (without _:) → its RDFC-1.0 canonical label (without _:).
    private IReadOnlyDictionary<string, string> CanonicalIdMap(IReadOnlyList<string> nquads)
    {
        try
        {
            return _canonicalizer.CanonicalizeNQuadsToMap(string.Concat(nquads));
        }
        catch (RdfCanonicalizationException ex)
        {
            throw new ProofGenerationException("The document could not be RDFC-canonicalized.", ex);
        }
    }

    // Creation and derivation report the canonicalizer's typed failures as ProofGenerationException.
    // Verification keeps its JsonLdDataLossException as thrown, so that VerifyProof reports data loss
    // for that type only and not for a ProofGenerationException a caller's canonicalizer throws (PR #86).
    private IReadOnlyList<string> CanonicalNQuadLines(JsonElement document, JsonLdContextCache? contexts = null,
        bool verifying = false)
    {
        try
        {
            return CanonicalLines(document, contexts);
        }
        catch (JsonLdDataLossException ex) when (!verifying)
        {
            // VC Data Integrity 1.0 §2.4.3: what JSON-LD processing drops would not be signed (issue #36).
            throw new ProofGenerationException(DataLossMessage, ex);
        }
        catch (RdfCanonicalizationException ex) when (ex is not JsonLdDataLossException)
        {
            throw new ProofGenerationException("The document could not be RDFC-canonicalized.", ex);
        }
    }

    // The canonical N-Quads lines, with the canonicalizer's exceptions as it threw them.
    private IReadOnlyList<string> CanonicalLines(JsonElement document, JsonLdContextCache? contexts)
        => BlankNodeLabels.SplitLines(Encoding.UTF8.GetString(CanonicalizeJsonLd(document, contexts)));

    private byte[] CanonicalizeJsonLd(JsonElement document, JsonLdContextCache? contexts)
        => contexts is not null && _canonicalizer is RdfcDocumentCanonicalizer builtIn
            ? builtIn.CanonicalizeJsonLd(document, RdfCanonicalizationHashAlgorithm.Sha256, contexts)
            : _canonicalizer.CanonicalizeJsonLd(document, RdfCanonicalizationHashAlgorithm.Sha256);

    // The deskolemized N-Quads of the skolemized selection over the given pointers: the selection
    // carries the whole document's skolem ids, so its statements are the whole document's, under
    // the same input labels. Empty when the pointers select nothing.
    private IReadOnlyList<string> SelectionNQuads(TransformResult transformed, IReadOnlyList<string> pointers)
    {
        var element = JsonSerializer.SerializeToElement(transformed.SkolemizedDocument, RdfcJson.JsonObjectTypeInfo);
        if (SelectJsonLd(element, pointers, transformed.ExpandedLayout) is not JsonObject selection)
        {
            return [];
        }

        var canonical = CanonicalNQuadLines(JsonSerializer.SerializeToElement(selection, RdfcJson.JsonObjectTypeInfo), transformed.Contexts);
        return JsonLdSkolemizer.Deskolemize(canonical);
    }

    private static JsonNode? SelectJsonLd(JsonElement document, IReadOnlyList<string> pointers, ExpandedSkolemization? layout)
        => JsonPointer.SelectJsonLd(document, pointers, layout);

    private DataIntegrityProof BuildProofConfig(JsonElement document, DataIntegrityProof proofOptions)
    {
        var context = document.TryGetProperty("@context", out var documentContext)
            ? documentContext.Clone()
            : proofOptions.Context;

        return proofOptions with
        {
            Cryptosuite = proofOptions.Cryptosuite ?? Name,
            Context = context,
            ProofValue = null,
        };
    }

    private static DataIntegrityProof BuildVerifiedProofConfig(JsonElement document, DataIntegrityProof proof)
        => proof with
        {
            ProofValue = null,
            Context = proof.Context ?? (document.TryGetProperty("@context", out var context) ? context.Clone() : null),
        };

    // At creation, derivation and base verification, require the modeled options to be bound.
    private byte[] HashProofConfig(DataIntegrityProof proofConfig, JsonLdContextCache? contexts)
    {
        var canonical = CanonicalizeProofConfig(proofConfig, contexts);
        if (ProofOptionsBinding.Mismatch(canonical, proofConfig) is { } mismatch)
        {
            throw new ProofGenerationException(mismatch);
        }

        return Hash.Sha256(canonical);
    }

    // Translated as CanonicalNQuadLines translates.
    private byte[] CanonicalizeProofConfig(DataIntegrityProof proofConfig, JsonLdContextCache? contexts = null,
        bool verifying = false)
    {
        try
        {
            return CanonicalizeJsonLd(JsonSerializer.SerializeToElement(proofConfig, RdfcJson.ProofTypeInfo), contexts);
        }
        catch (JsonLdDataLossException ex) when (!verifying)
        {
            throw new ProofGenerationException(DataLossMessage, ex);
        }
        catch (RdfCanonicalizationException ex) when (ex is not JsonLdDataLossException)
        {
            throw new ProofGenerationException("The proof configuration could not be RDFC-canonicalized.", ex);
        }
    }

    private static byte[] HashMandatory(IReadOnlyList<string> mandatoryNQuads)
    {
        var joined = string.Concat(mandatoryNQuads);
        return Hash.Sha256(Encoding.UTF8.GetBytes(joined));
    }

    // A key of the wrong length is refused by the length the caller gave, since the copy holds at most
    // PrivateKeyLength + 1 bytes of it. KeyGenerator reports an invalid scalar as ArgumentException.
    private static byte[] PublicKeyOf(ReadOnlySpan<byte> privateKey, int givenLength)
    {
        if (givenLength != PrivateKeyLength)
        {
            throw new ProofGenerationException(InvalidPrivateKey, new ArgumentException(
                $"A BLS12-381-G2 private key must be {PrivateKeyLength} bytes, but was {givenLength}.", "bbsPrivateKey"));
        }

        try
        {
            // The key pair keeps its own pinned copy of the private key, which only Dispose clears, and PublicKey
            // returns a copy, read before the dispose (PR #62 review).
            using var keyPair = KeyGenerator.FromPrivateKey(KeyType.Bls12381G2, privateKey);
            return keyPair.PublicKey;
        }
        catch (ArgumentException ex)
        {
            throw new ProofGenerationException(InvalidPrivateKey, ex);
        }
    }

    private static (DataIntegrityProof Proof, JsonElement Unsecured) SplitProof(
        JsonElement securedDocument, string? proofId, Bbs2023Feature feature)
    {
        var proofElement = SelectBaseProof(securedDocument, proofId, feature);
        DataIntegrityProof? proof;
        try
        {
            proof = proofElement.Deserialize(RdfcJson.ProofTypeInfo);
        }
        catch (JsonException ex)
        {
            // A member of the wrong JSON kind ("type": 1, "previousProof": {}) (PR #35 review).
            throw new ProofGenerationException("The base proof could not be parsed.", ex);
        }

        if (proof is null)
        {
            throw new ProofGenerationException("The base proof could not be parsed.");
        }

        // What the pipeline refuses when it reads a proof, derivation refuses too: the model reads a null member as
        // unset and supplies a missing type, so derivation would not see either (issue #100).
        if (JsonInputCheck.NullProofMember(proofElement, RdfcJson.ProofTypeInfo) is { } nullMember)
        {
            throw new ProofGenerationException($"The base proof member '{nullMember}' is null.");
        }

        if (!proofElement.TryGetProperty("type", out _))
        {
            throw new ProofGenerationException("The base proof carries no type.");
        }

        var unsecured = JsonObject.Create(securedDocument)!;
        unsecured.Remove("proof");
        return (proof, JsonSerializer.SerializeToElement(unsecured, RdfcJson.JsonObjectTypeInfo));
    }

    private static JsonElement SelectBaseProof(JsonElement securedDocument, string? proofId, Bbs2023Feature feature)
    {
        const string missing = "The secured base document carries no matching bbs-2023 base proof.";
        const string invalidShape = "The secured base document must carry a proof object or a nonempty proof array.";

        if (!securedDocument.TryGetProperty("proof", out var proof))
        {
            throw new ProofGenerationException(invalidShape);
        }

        if (proof.ValueKind == JsonValueKind.Object)
        {
            return MatchesBaseProofOptions(proof, proofId) ? proof : throw new ProofGenerationException(missing);
        }

        if (proof.ValueKind != JsonValueKind.Array || proof.GetArrayLength() == 0)
        {
            throw new ProofGenerationException(invalidShape);
        }

        var matches = new List<JsonElement>();
        foreach (var entry in proof.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Object)
            {
                throw new ProofGenerationException("Each entry in the secured base document's proof array must be an object.");
            }

            if (MatchesBaseProofOptions(entry, proofId))
            {
                matches.Add(entry);
            }
        }

        // Keep the existing parsing diagnostics when only one proof matches the suite and ID.
        // When several compete, the base header of the feature distinguishes them from derived proofs and from the
        // other feature's base proofs (issue #73).
        if (matches.Count > 1)
        {
            matches.RemoveAll(entry => !entry.TryGetProperty("proofValue", out var value)
                || value.ValueKind != JsonValueKind.String || !Bbs2023ProofValue.HasBaseHeader(value, feature));
        }

        return matches.Count switch
        {
            1 => matches[0],
            0 => throw new ProofGenerationException(missing),
            _ => throw new ProofGenerationException(
                "The secured base document carries multiple matching bbs-2023 base proofs. Specify a unique proof id."),
        };
    }

    private static bool MatchesBaseProofOptions(JsonElement proof, string? proofId)
        => proof.TryGetProperty("cryptosuite", out var suite) && suite.ValueKind == JsonValueKind.String
            && suite.ValueEquals(CryptosuiteName)
            && (proofId is null || (proof.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String
                && IdEquals(id, proofId)));

    // JsonElement.ValueEquals(string) sizes its buffer at three bytes per character with checked arithmetic, so a
    // caller's ID of more than about 715 million characters would throw OverflowException or OutOfMemoryException
    // (adversarial pass, PR #90). A JSON string's content takes at least one raw byte and at most six (an escape) per
    // UTF-16 code unit it decodes to, so an ID whose raw content is shorter than proofId, or more than six times longer,
    // cannot match and is skipped before decoding (adversarial pass 2, PR #90). An ID within those bounds is decoded in
    // full and compared, so the copy is at most six times the requested ID's length (PR #90 review 3).
    private static bool IdEquals(JsonElement id, string proofId)
    {
        var content = JsonMarshal.GetRawUtf8Value(id).Length - 2;
        return proofId.Length <= content && content <= 6L * proofId.Length
            && string.Equals(id.GetString(), proofId, StringComparison.Ordinal);
    }

    private static void RequirePointers(IReadOnlyList<string> pointers, string message)
    {
        try
        {
            foreach (var pointer in pointers)
            {
                if (pointer is null)
                {
                    throw new ProofGenerationException(message);
                }

                _ = JsonPointer.Parse(pointer);
            }
        }
        catch (ArgumentException ex)
        {
            throw new ProofGenerationException(message, ex);
        }
    }

    private void ValidateProofOptions(DataIntegrityProof proofOptions)
    {
        if (!string.Equals(proofOptions.Type, DataIntegrityProof.DataIntegrityProofType, StringComparison.Ordinal))
        {
            throw new ProofGenerationException($"Proof options type must be '{DataIntegrityProof.DataIntegrityProofType}'.");
        }

        var cryptosuite = proofOptions.Cryptosuite ?? Name;
        if (!string.Equals(cryptosuite, Name, StringComparison.Ordinal))
        {
            throw new ProofGenerationException($"Proof options cryptosuite '{cryptosuite}' does not match '{Name}'.");
        }

        if (proofOptions.ProofValue is not null)
        {
            throw new ProofGenerationException("Proof options must not carry a proofValue.");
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
    }

    private static byte[] Concat(byte[] left, byte[] right)
    {
        var result = new byte[left.Length + right.Length];
        left.CopyTo(result, 0);
        right.CopyTo(result, left.Length);
        return result;
    }
}
