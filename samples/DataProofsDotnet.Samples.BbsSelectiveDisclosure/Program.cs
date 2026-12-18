using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using NetCrypto;

// ============================================================
// DataProofsDotnet Samples — bbs-2023 selective disclosure
// ============================================================
// FR-12: the BBS Data Integrity lifecycle — three distinct roles.
//   1. ISSUER creates a BASE proof over the document with a set of MANDATORY JSON pointers
//      (RFC 6901) that must always be revealed, plus an HMAC key that pseudonymizes blank
//      nodes. Its BLS12-381 G2 key stays in a key store, which signs (issue #44). The base proof's proofValue is the W3C base wire form (multibase 'u', CBOR
//      header u2V0C) and carries everything a holder needs to derive.
//   2. HOLDER derives a DERIVED proof revealing only the mandatory fields plus a chosen set of
//      SELECTIVE pointers — a zero-knowledge BBS proof, no issuer interaction. The derived
//      proofValue is the W3C derived wire form (CBOR header u2V0D).
//   3. VERIFIER verifies the derived proof; withheld fields are absent from the reveal document.
//
// BBS uses pairing-friendly BLS12-381 G2 keys and rides NetCrypto's IBbsCryptoProvider, which
// has a documented capability model: registration always succeeds, but USE throws
// BbsUnavailableException when the native binaries are absent. This host ships them, so the
// live path runs; the calls are wrapped so a binary-less CI leg still exits 0 (FR-12 posture).
//
// Constructed by hand (no DI package).

var keyGen = new DefaultKeyGenerator();
var suite = new Bbs2023Cryptosuite();

Console.WriteLine("=== bbs-2023 selective disclosure (issuer -> holder -> verifier) ===");
Console.WriteLine($"suite name: {suite.Name}; native BBS available on this host: {suite.IsAvailable}");
Console.WriteLine();

// A credential whose @context entries are all in the offline bundle (incl. the BBS context),
// so RDFC expansion succeeds with no network I/O.
JsonElement Unsigned() => JsonSerializer.Deserialize<JsonElement>(
    """
    {
      "@context": [
        "https://www.w3.org/ns/credentials/v2",
        "https://www.w3.org/ns/credentials/examples/v2"
      ],
      "type": ["VerifiableCredential", "AlumniCredential"],
      "issuer": "https://vc.example/issuers/5678",
      "validFrom": "2026-01-01T00:00:00Z",
      "credentialSubject": {
        "id": "did:example:abcdefgh",
        "alumniOf": "The School of Examples",
        "gpa": "4.0",
        "favoriteColor": "purple"
      }
    }
    """);

// The baseline issuer always reveals the issuer and the subject id (mandatory pointers); the holder-binding and pseudonym
// sections use their own (below).
string[] mandatoryPointers = ["/issuer", "/credentialSubject/id"];

// The credentials of the holder-binding and pseudonym sections come from the same credential without its subject id,
// carry no proof id, and make only the issuer mandatory. Selection keeps every id that is not a blank node identifier
// on the path to a disclosed claim (VC Data Integrity 1.1 section 4.7.14, createInitialSelection: "All non-blank node
// identifiers in the path of any JSON Pointer MUST be included in the selection"), so a subject id in the signed
// credential, such as its DID, reaches every presentation that discloses a subject claim, and a proof id is in every
// derived proof: either links presentations whatever the holder binding or the pseudonym (BBS sections 6.2.3 and
// 6.2.4). The issuer leaves the id out before signing.
JsonElement AnonymousUnsigned() => Mutate(Unsigned(), document => ((JsonObject)document["credentialSubject"]!).Remove("id"));
string[] anonymousMandatory = ["/issuer"];

try
{
    // --- 1. ISSUER: base proof, with a key that never leaves its key store (issue #44) ---
    // The store mints the BLS12-381 G2 key and keeps it; the issuer holds only the alias and the
    // instance id. Given the store, CreateBaseProofAsync reads the public key from it and has it
    // sign (ICapableKeyStore.SignBbsAsync), so no private-key bytes reach this code. A KMS or HSM
    // backend implementing ICapableKeyStore plugs in the same way.
    using var keyStore = new CapableInMemoryKeyStore(
        keyGen, new DefaultCryptoProvider(), new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256));
    const string issuerAlias = "bbs-issuer";
    // Generating is a mutation. Mint one operation id for it and keep it: to retry this
    // generation, send the same request under the same id, and the store returns the original
    // result (Replayed is true) instead of creating a second key. A new id would be a new mutation,
    // not a retry. The result's Info carries the key instance id that every later request names,
    // so a request made after the alias was deleted and re-created fails instead of using the new key.
    var generateIssuerKey = new KeyOperationId(Guid.NewGuid().ToString());
    KeyMutationResult generated = await keyStore.GenerateAsync(
        new KeyGenerateRequest(generateIssuerKey, issuerAlias, KeyType.Bls12381G2));
    StoredKeyInfo issuerKey = generated.Info;

    // The HMAC key is not signing-key material: the holder receives it inside the base proof.
    // Draw a fresh one per credential.
    byte[] hmacKey = RandomNumberGenerator.GetBytes(32);

    const string baseProofId = "urn:uuid:a9fd5351-5025-4248-9941-23e13233c4df";
    var baseOptions = new DataIntegrityProof
    {
        Id = baseProofId,
        Cryptosuite = Bbs2023Cryptosuite.CryptosuiteName,
        Created = "2026-01-02T00:00:00Z",
        VerificationMethod = $"did:key:{issuerKey.MultibasePublicKey}#{issuerKey.MultibasePublicKey}",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    // The holder-binding and pseudonym sections: no proof id (see AnonymousUnsigned). They keep created, at midnight UTC
    // so that it is coarse (BBS section 6.2.4).
    DataIntegrityProof anonymousOptions = baseOptions with { Id = null };

    DataIntegrityProof baseProof = await suite.CreateBaseProofAsync(
        Unsigned(), baseOptions, keyStore, issuerAlias, issuerKey.InstanceId, hmacKey, mandatoryPointers);

    // Embed the base proof to form the secured base document the holder receives.
    JsonElement securedBase = Embed(Unsigned(), baseProof);
    string baseProofValue = baseProof.ProofValue!;
    Console.WriteLine($"  ISSUER  base proofValue: {baseProofValue[..12]}... ({baseProofValue.Length} chars), signed inside the key store");
    Check(baseProofValue.StartsWith("u2V0C", StringComparison.Ordinal), "base proof is the W3C base wire form (u2V0C)");

    PublicKeyMaterial issuerPublicKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, issuerKey.PublicKey);

    // A holder obtains the key through a trusted resolver or supplies an already trusted key.
    // The sample resolver holds the issuer's method and controller authorization out of band.
    // Trust assumption: the resolver decides which methods are trusted and for which purpose. Neither call checks that
    // the credential's issuer controls the method, so a holder whose resolver serves several issuers pins each issuer
    // to the methods it trusts for that issuer, as below.
    var trustedIssuerMethods = new Dictionary<string, string>
    {
        ["https://vc.example/issuers/5678"] = baseOptions.VerificationMethod!,
    };
    var resolver = new StaticVerificationMethodResolver([new ResolvedVerificationMethod
    {
        Id = baseOptions.VerificationMethod!,
        Controller = $"did:key:{issuerKey.MultibasePublicKey}",
        PublicKey = issuerPublicKey,
        Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
    }]);
    var holderPolicy = new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod };
    Check((await suite.VerifyBaseProofAsync(securedBase, resolver, holderPolicy)).Verified,
        "the holder verifies the original credential with a method its resolver authorizes");
    // Read after verification, when the issuer and the proof's method are both signed.
    Check(trustedIssuerMethods.TryGetValue(securedBase.GetProperty("issuer").GetString()!, out var pinnedMethod)
        && pinnedMethod == securedBase.GetProperty("proof").GetProperty("verificationMethod").GetString(),
        "the holder pins the credential's issuer to the method it trusts for that issuer");
    Check(suite.VerifyBaseProof(securedBase, issuerPublicKey, holderPolicy).Verified,
        "the holder can also use an independently trusted issuer key");
    Check(Bbs2023Cryptosuite.TryGetProofMetadata(baseProofValue, out Bbs2023ProofMetadata? original)
        && original.Kind == Bbs2023ProofKind.Base && original.Feature == Bbs2023Feature.Baseline
        && original.MandatoryPointers.SequenceEqual(mandatoryPointers),
        "the base proof provides the issuer's mandatory pointers");

    // --- 2. HOLDER: derive a proof revealing gpa but withholding favoriteColor ---
    string[] selectivePointers = ["/credentialSubject/gpa"];
    // Interoperability fixture: a fixed value, the presentation header of the W3C bbs-2023 derived-proof vector,
    // which the holder binds here and the verifier below expects. A live verifier generates a
    // fresh, unpredictable header for each presentation request, sends it to the holder, and accepts it only once.
    // The library compares the bytes; freshness and one-time use are the application's (README.md).
    byte[] presentationHeader = [0x11, 0x33, 0x77, 0xaa];

    JsonElement reveal = suite.DeriveProof(securedBase, selectivePointers, presentationHeader);
    DataIntegrityProof derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
    string derivedProofValue = derivedProof.ProofValue!;
    Console.WriteLine($"  HOLDER  derived proofValue: {derivedProofValue[..12]}... ({derivedProofValue.Length} chars)");
    Check(derivedProofValue.StartsWith("u2V0D", StringComparison.Ordinal), "derived proof is the W3C derived wire form (u2V0D)");

    // The reveal carries the mandatory + selected fields; the withheld field is gone.
    var subject = reveal.GetProperty("credentialSubject");
    Console.WriteLine($"  reveal subject keys: {string.Join(", ", subject.EnumerateObject().Select(p => p.Name))}");
    Check(subject.TryGetProperty("id", out _), "mandatory subject id is revealed");
    Check(subject.TryGetProperty("gpa", out _), "selected gpa is revealed");
    Check(!subject.TryGetProperty("favoriteColor", out _), "withheld favoriteColor is absent from the reveal");

    // --- 3. VERIFIER: verify the derived proof ---
    ProofVerificationResult verified = VerifyReveal(suite, reveal, derivedProof, issuerPublicKey, presentationHeader);
    Console.WriteLine($"  VERIFIER derived proof verified: {verified.Verified}");
    Check(verified.Verified, "the derived proof verifies against the issuer's BBS public key");
    Check(verified.PresentationHeader is { } verifiedHeader && verifiedHeader.AsSpan().SequenceEqual(presentationHeader),
        "the successful verification result exposes the authenticated presentation header");
    var wrongHeader = VerifyReveal(suite, reveal, derivedProof, issuerPublicKey, Array.Empty<byte>());
    Check(!wrongHeader.Verified && wrongHeader.Problems.Single().Reason == ProofProblemCodes.PresentationHeaderMismatch,
        "the verifier refuses a different expected presentation header");
    // A service admits a bounded small-document profile before JSON-LD expansion or native BBS.
    // See README.md in this sample for request, concurrency and operational limits.
    var wire = JsonSerializer.SerializeToUtf8Bytes(reveal, DataProofsJsonOptions.Default);
    Check(VerificationAdmission.TryVerify(wire, issuerPublicKey, out var admitted, presentationHeader) && admitted!.Verified,
        "the bounded verifier profile accepts this small credential under the same header expectation");
    Check(!VerificationAdmission.TryVerify(new byte[VerificationAdmission.MaxBodyBytes + 1], issuerPublicKey, out _),
        "oversized requests are refused before parsing");
    var longProof = Mutate(reveal, node => node["proof"]!["proofValue"] = new string('u', VerificationAdmission.MaxProofCharacters + 1));
    Check(!VerificationAdmission.TryVerify(JsonSerializer.SerializeToUtf8Bytes(longProof, DataProofsJsonOptions.Default), issuerPublicKey, out _),
        "oversized proofs are refused before native verification");
    var longArray = Mutate(reveal, node => node["credentialSubject"]!["name"] = new JsonArray(Enumerable.Range(0, 129).Select(i => (JsonNode?)JsonValue.Create(i)).ToArray()));
    Check(!VerificationAdmission.TryVerify(JsonSerializer.SerializeToUtf8Bytes(longArray, DataProofsJsonOptions.Default), issuerPublicKey, out _),
        "long arrays are refused before JSON-LD expansion");
    Check(!reveal.GetRawText().Contains("urn:bnid", StringComparison.Ordinal), "the reveal carries blank nodes, not skolem ids: a reference verifier can read it");

    // Derive a second presentation from the same base, this time received in a proof set.
    JsonElement baseProofSet = Mutate(securedBase, node => node["proof"] = new JsonArray(node["proof"]!.DeepClone()));
    JsonElement reveal2 = suite.DeriveProofById(
        baseProofSet, ["/credentialSubject/favoriteColor"], presentationHeader, baseProofId);
    DataIntegrityProof derived2 = reveal2.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
    Check(Bbs2023Cryptosuite.TryGetProofMetadata(derived2.ProofValue, out var presentation)
        && presentation.Kind == Bbs2023ProofKind.Derived && presentation.MandatoryPointers.Count == 0,
        "metadata distinguishes a derived proof");
    Check(VerifyReveal(suite, reveal2, derived2, issuerPublicKey).Verified, "a second selective disclosure from the same base verifies");
    Check(reveal2.GetProperty("credentialSubject").TryGetProperty("favoriteColor", out _), "second reveal discloses favoriteColor");
    // Every derived proof keeps the base proof's options, its id included, so a verifier can link these two
    // presentations by that id even though they reveal different claims. Here they are linkable regardless: both
    // carry the same created, and the mandatory pointers reveal credentialSubject.id in both (BBS spec §6.2.4).
    Check(derivedProof.Id == baseProofId && derived2.Id == baseProofId && derivedProof.ProofValue != derived2.ProofValue,
        "both presentations carry the base proof's id, which links them");
    Console.WriteLine("  a second, different disclosure derived from the SAME base proof also verifies");

    // Development-only cross-stack check: export public artifacts, never private signing material.
    if (args is ["--interop-output", var outputPath])
    {
        JsonElement mandatoryOnlyReveal = suite.DeriveProof(securedBase, [], presentationHeader);

        // The empty JSON Pointer selects the whole document as mandatory.
        JsonElement allMandatoryDocument = Unsigned();
        DataIntegrityProof allMandatoryBase = await suite.CreateBaseProofAsync(
            allMandatoryDocument, baseOptions, keyStore, issuerAlias, issuerKey.InstanceId,
            RandomNumberGenerator.GetBytes(32), [""]);
        JsonElement allMandatoryReveal = suite.DeriveProof(
            Embed(allMandatoryDocument, allMandatoryBase), [], presentationHeader);

        var export = new JsonObject
        {
            ["reveals"] = new JsonArray(JsonNode.Parse(reveal.GetRawText()), JsonNode.Parse(reveal2.GetRawText())),
            ["mandatoryOnlyReveal"] = JsonNode.Parse(mandatoryOnlyReveal.GetRawText()),
            ["allMandatoryReveal"] = JsonNode.Parse(allMandatoryReveal.GetRawText()),
            ["publicKeyMultibase"] = issuerKey.MultibasePublicKey,
            ["verificationMethod"] = baseOptions.VerificationMethod,
            ["controller"] = $"did:key:{issuerKey.MultibasePublicKey}",
        };
        File.WriteAllText(outputPath, export.ToJsonString(DataProofsJsonOptions.Default));
    }

    // --- Negatives (results, not exceptions) ---
    // Wrong verification key fails closed.
    var wrongKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, keyGen.Generate(KeyType.Bls12381G2).PublicKey);
    var wrongKeyResult = VerifyReveal(suite, reveal, derivedProof, wrongKey);
    Check(!wrongKeyResult.Verified, "a wrong BBS key fails verification");
    var problem = wrongKeyResult.Problems.Single();
    var diagnostic = problem.Reason switch
    {
        ProofProblemCodes.UnsupportedProofSuite => "unsupported suite",
        ProofProblemCodes.ProofExpired => "proof expired",
        ProofProblemCodes.UnexpectedProofKind => "wrong proof kind",
        ProofProblemCodes.UnsupportedBbsFeature => "unsupported BBS feature",
        ProofProblemCodes.CryptographicVerificationFailed => "cryptographic verification failed",
        _ => problem.Code,
    };
    Console.WriteLine($"  verification diagnostic: {diagnostic}");

    // Tampering a disclosed mandatory value fails closed.
    JsonElement tampered = Mutate(reveal, o => o["issuer"] = "https://evil.example/");
    ProofVerificationResult tamperResult = VerifyReveal(suite, tampered, derivedProof, issuerPublicKey);
    Check(!tamperResult.Verified, "tampering a disclosed value fails verification");
    Check(tamperResult.Problems.Any(p => p.Code == ProofProblemCodes.ProofVerificationError),
        "BBS tamper reports PROOF_VERIFICATION_ERROR");
    Console.WriteLine("  wrong-key and tampered-value negatives both fail closed (results, never exceptions)");

    // The generic ICryptosuite.CreateProofAsync(ISigner) entry point is NOT how BBS is used —
    // BBS needs the HMAC key + mandatory pointers, so the generic signer path is unsupported.
    bool genericUnsupported;
    try
    {
        var generic = (ICryptosuite)suite;
        await generic.CreateProofAsync(Unsigned(), baseOptions, new KeyPairSigner(keyGen.Generate(KeyType.Ed25519), new DefaultCryptoProvider()));
        genericUnsupported = false;
    }
    catch (NotSupportedException)
    {
        genericUnsupported = true;
    }
    Check(genericUnsupported, "the generic ICryptosuite signer path is unsupported for BBS (needs a base-proof method)");
    Console.WriteLine("  the generic ICryptosuite.CreateProofAsync path throws NotSupportedException (BBS needs the base-proof API)");

    // --- Not an issuer flow: a key held as bytes, such as a test fixture ---
    // An issuer keeps its key in a store, as in step 1. Code that already holds a BLS12-381 G2 key
    // as bytes, a test fixture for instance, can pass the key bytes to CreateBaseProofAsync instead.
    // BBS signing is deterministic, so for the same key and inputs it gives the same proofValue as
    // the store does.
    using KeyPair fixtureKey = keyGen.Generate(KeyType.Bls12381G2);
    byte[] fixtureScalar = fixtureKey.PrivateKey;
    StoredKeyInfo importedFixture;
    using (var material = TransferableKeyMaterial.FromKeyPair(fixtureKey))
    {
        // Import is a mutation too, with its own operation id, reused only for this import. If its
        // outcome is unknown (KeyStoreException with KeyStoreError.OutcomeUnknown), ask
        // GetMutationOutcomeAsync(KeyMutationKind.Import, importFixtureKey) whether the store took the
        // key, rather than sending the private key again. The store keeps its own copy of the key;
        // fixtureKey stays ours to dispose.
        var importFixtureKey = new KeyOperationId(Guid.NewGuid().ToString());
        importedFixture = (await keyStore.ImportAsync(
            new KeyImportRequest(importFixtureKey, "bbs-fixture", material))).Info;
    }
    DataIntegrityProof fromBytes = await suite.CreateBaseProofAsync(
        Unsigned(), baseOptions, fixtureScalar, hmacKey, mandatoryPointers);
    DataIntegrityProof fromStore = await suite.CreateBaseProofAsync(
        Unsigned(), baseOptions, keyStore, "bbs-fixture", importedFixture.InstanceId, hmacKey, mandatoryPointers);
    CryptographicOperations.ZeroMemory(fixtureScalar);
    Check(fromBytes.ProofValue == fromStore.ProofValue, "the raw-key and key-store overloads give the same proofValue for the same key");
    Console.WriteLine("  a key held as bytes (a test fixture) gives the same base proof through the raw-key overload");

    // --- 4. Anonymous holder binding (issue #73; experimental, DPD0001) ---
    // The credential is bound to a secret only the holder knows: the issuer blind-signs the holder's commitment, and
    // every derived proof proves knowledge of the secret without revealing it. The profile is Blind BBS draft-05 as
    // NetCrypto 2.0.0 implements it; the W3C feature is at risk and later IETF drafts changed the proof format, so the
    // API is experimental and its wire profile can change in a minor release.
    Console.WriteLine();
    Console.WriteLine("=== anonymous holder binding (experimental) ===");
#pragma warning disable DPD0001
    if (suite.IsHolderBindingAvailable)
    {
        // HOLDER: a long-lived secret, and one commitment per issuance; both stay in NetCrypto handles. A wallet that
        // must survive restarts keeps them with BbsHolderStateCustody instead.
        IBbsHolderBindingProvider holderBinding = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
        using IBbsHolderBindingSecret holderSecret = holderBinding.CreateHolderBindingSecret();
        using IBbsHolderBindingCommitment issuance = holderBinding.CreateHolderBindingCommitment(holderSecret);

        // ISSUER: signs over the holder's public commitment, with the key in the store. The store's blind signature
        // cannot be checked by the issuer (NetCrypto 2.0.0), so the holder checks it on receipt, below.
        DataIntegrityProof boundBase = await suite.CreateHolderBindingBaseProofAsync(
            AnonymousUnsigned(), anonymousOptions, keyStore, issuerAlias, issuerKey.InstanceId, RandomNumberGenerator.GetBytes(32),
            anonymousMandatory, issuance.CommitmentWithProof);
        JsonElement boundCredential = Embed(AnonymousUnsigned(), boundBase);
        Check(Bbs2023Cryptosuite.TryGetProofMetadata(boundBase.ProofValue, out var boundMetadata)
            && boundMetadata.Kind == Bbs2023ProofKind.Base && boundMetadata.Feature == Bbs2023Feature.HolderBinding,
            "the base proof's header selects anonymous holder binding (u2V0E)");

        // HOLDER: only the holder can verify a blind signature, with its own state.
        Check((await suite.VerifyHolderBindingBaseProofAsync(boundCredential, resolver, issuance, holderPolicy)).Verified
            && suite.VerifyHolderBindingBaseProof(boundCredential, issuerPublicKey, issuance).Verified,
            "the holder verifies the bound credential with its own state");
        JsonElement boundReveal = suite.DeriveHolderBindingProof(
            boundCredential, ["/credentialSubject/gpa"], presentationHeader, issuance);
        Check(CarriesNoLinkingId(boundReveal), "the holder-bound presentation carries no credential, subject or proof id");

        // VERIFIER: requires holder binding, and a fresh presentation header, since holder binding alone proves
        // knowledge of the secret, not freshness.
        var bindingPipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var bindingPolicy = new ProofVerificationOptions { RequireHolderBinding = true, ExpectedPresentationHeader = presentationHeader };
        DocumentVerificationResult bound = bindingPipeline.Verify(boundReveal, issuerPublicKey, bindingPolicy);
        Check(bound.Verified && bound.ProofResults.Single().HolderBindingProven, "a holder-bound presentation verifies and proves holder binding");
        DocumentVerificationResult unbound = bindingPipeline.Verify(reveal, issuerPublicKey, bindingPolicy);
        Check(!unbound.Verified && unbound.ProofResults.Single().Problems.Single().Reason == ProofProblemCodes.HolderBindingRequired,
            "a baseline presentation fails when holder binding is required");

        // A baseline holder API refuses the other feature's proofs, and says so.
        Check(suite.VerifyBaseProof(boundCredential, issuerPublicKey).ProofResults.Single().Problems.Single().Reason
            == ProofProblemCodes.UnexpectedBbsFeature, "the baseline base verifier reports the holder-binding base proof's feature");

        // Another holder's state cannot use the credential.
        using IBbsHolderBindingSecret thief = holderBinding.CreateHolderBindingSecret();
        using IBbsHolderBindingCommitment thiefState = holderBinding.CreateHolderBindingCommitment(thief);
        bool refused;
        try
        {
            suite.DeriveHolderBindingProof(boundCredential, [], presentationHeader, thiefState);
            refused = false;
        }
        catch (ProofGenerationException)
        {
            refused = true;
        }

        Check(refused, "another holder's state cannot derive from the bound credential");

        // The raw-key overload, for a key held as bytes (a test fixture). The fixture key gets its own verification
        // method and resolver, the holder a fresh commitment for this issuance, and the credential a fresh HMAC key.
        using KeyPair boundFixtureKey = keyGen.Generate(KeyType.Bls12381G2);
        var fixturePublicKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, boundFixtureKey.PublicKey);
        string fixtureMultikey = fixturePublicKey.ToMultikey();
        var fixtureOptions = anonymousOptions with { VerificationMethod = $"did:key:{fixtureMultikey}#{fixtureMultikey}" };
        var fixtureResolver = new StaticVerificationMethodResolver([new ResolvedVerificationMethod
        {
            Id = fixtureOptions.VerificationMethod!,
            Controller = $"did:key:{fixtureMultikey}",
            PublicKey = fixturePublicKey,
            Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
        }]);
        using IBbsHolderBindingCommitment fixtureIssuance = holderBinding.CreateHolderBindingCommitment(holderSecret);
        byte[] boundFixtureScalar = boundFixtureKey.PrivateKey;
        DataIntegrityProof boundFromBytes = await suite.CreateHolderBindingBaseProofAsync(
            AnonymousUnsigned(), fixtureOptions, boundFixtureScalar, RandomNumberGenerator.GetBytes(32), anonymousMandatory,
            fixtureIssuance.CommitmentWithProof);
        CryptographicOperations.ZeroMemory(boundFixtureScalar);
        Check(boundFromBytes.ProofValue!.StartsWith("u2V0E", StringComparison.Ordinal)
            && (await suite.VerifyHolderBindingBaseProofAsync(Embed(AnonymousUnsigned(), boundFromBytes), fixtureResolver, fixtureIssuance, holderPolicy)).Verified,
            "the raw-key overload issues a holder-binding base proof that its holder verifies");
        Console.WriteLine("  holder-bound credential: issued over a commitment, verified by its holder, presented with holder binding required");
    }
    else
    {
        Console.WriteLine("  NOTE: this native BBS library has no Blind BBS holder binding; skipping.");
    }
#pragma warning restore DPD0001

    // --- 5. Pseudonyms (issue #74; experimental, DPD0001) ---
    // The holder shows each verifier a pseudonym: the same in every presentation of this credential to that verifier,
    // and different at another verifier. The issuer signs over the holder's committed nym secret and entropy the issuer
    // draws for this issuance. The profile is BBS per-verifier linkability draft-05 as NetCrypto 2.0.0 implements it;
    // the W3C feature is at risk and later drafts changed the proof format, so the API is experimental and its wire
    // profile can change in a minor release.
    Console.WriteLine();
    Console.WriteLine("=== pseudonyms (experimental) ===");
#pragma warning disable DPD0001
    if (suite.IsPseudonymAvailable)
    {
        // HOLDER: a long-lived nym secret, and one commitment per issuance; both stay in NetCrypto handles. A wallet that
        // must survive restarts keeps them with BbsHolderStateCustody instead.
        IBbsPseudonymProvider nym = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
        using IBbsPseudonymSecret nymSecret = nym.CreatePseudonymSecret();
        using IBbsPseudonymCommitment nymIssuance = nym.CreatePseudonymCommitment(nymSecret);

        // ISSUER: fresh entropy for every issuance, which the base proof carries to the holder, and the key in the store,
        // over the credential without a subject id, with no proof id and only the issuer mandatory (see
        // AnonymousUnsigned): a subject id or a proof id would link the holder's presentations across verifiers whatever
        // the pseudonym.
        DataIntegrityProof nymOptions = anonymousOptions;
        string[] nymMandatory = anonymousMandatory;
        DataIntegrityProof nymBase = await suite.CreatePseudonymBaseProofAsync(
            AnonymousUnsigned(), nymOptions, keyStore, issuerAlias, issuerKey.InstanceId, RandomNumberGenerator.GetBytes(32),
            nymMandatory, nymIssuance.CommitmentWithProof, nym.CreatePseudonymIssuerEntropy());
        JsonElement nymCredential = Embed(AnonymousUnsigned(), nymBase);
        Check(Bbs2023Cryptosuite.TryGetProofMetadata(nymBase.ProofValue, out var nymMetadata)
            && nymMetadata.Kind == Bbs2023ProofKind.Base && nymMetadata.Feature == Bbs2023Feature.Pseudonym
            && nymBase.ProofValue!.StartsWith("u2V0G", StringComparison.Ordinal),
            "the base proof's header selects pseudonyms (u2V0G)");

        // HOLDER: as with holder binding, only the holder can verify the signature, with its own state.
        Check((await suite.VerifyPseudonymBaseProofAsync(nymCredential, resolver, nymIssuance, holderPolicy)).Verified
            && suite.VerifyPseudonymBaseProof(nymCredential, issuerPublicKey, nymIssuance).Verified,
            "the holder verifies the pseudonym credential with its own state");

        // VERIFIERS: each chooses its context, here its origin as UTF-8, and sends it with a fresh presentation header for
        // each request.
        byte[] verifierA = "https://verifier-a.example/"u8.ToArray();
        byte[] verifierB = "https://verifier-b.example/"u8.ToArray();
        byte[] challengeA1 = RandomNumberGenerator.GetBytes(16);
        byte[] challengeA2 = RandomNumberGenerator.GetBytes(16);
        byte[] challengeB = RandomNumberGenerator.GetBytes(16);

        // HOLDER: two presentations to A, revealing different claims, and one to B.
        JsonElement toA1 = suite.DerivePseudonymProof(nymCredential, ["/credentialSubject/gpa"], challengeA1, nymIssuance, verifierA);
        JsonElement toA2 = suite.DerivePseudonymProof(nymCredential, ["/credentialSubject/alumniOf"], challengeA2, nymIssuance, verifierA);
        JsonElement toB = suite.DerivePseudonymProof(nymCredential, ["/credentialSubject/gpa"], challengeB, nymIssuance, verifierB);
        Check(CarriesNoLinkingId(toA1) && CarriesNoLinkingId(toA2) && CarriesNoLinkingId(toB),
            "no pseudonym presentation carries a credential, subject or proof id");
        DataIntegrityProof proofA1 = toA1.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        Check(Bbs2023Cryptosuite.TryGetProofMetadata(proofA1.ProofValue, out var presentedNym)
            && presentedNym.Kind == Bbs2023ProofKind.Derived && presentedNym.Feature == Bbs2023Feature.Pseudonym
            && proofA1.ProofValue!.StartsWith("u2V0H", StringComparison.Ordinal),
            "the derived proof's header selects pseudonyms (u2V0H)");

        // VERIFIER: requires its own context and the header it sent. A pseudonym identifies the holder only together with
        // the context it was verified for, which ExpectedPseudonymContext checks; it does not prove freshness.
        var nymPipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        // It reads a pseudonym only from a document that verified with exactly one proof: a document that fails can still
        // list the results of its proofs that verified, and a document that verifies can carry several proofs, each with
        // its own pseudonym.
        ProofVerificationResult VerifyAt(JsonElement presentation, byte[] context, byte[] challenge, bool requireHolderBinding = false)
        {
            DocumentVerificationResult document = nymPipeline.Verify(presentation, issuerPublicKey, new ProofVerificationOptions
            {
                ExpectedPseudonymContext = context,
                ExpectedPresentationHeader = challenge,
                RequireHolderBinding = requireHolderBinding,
            });
            Check(document.Verified && document.ProofResults.Count == 1, "the presentation verifies as a document with one proof");
            return document.ProofResults[0];
        }
        ProofVerificationResult atA1 = VerifyAt(toA1, verifierA, challengeA1);
        ProofVerificationResult atA2 = VerifyAt(toA2, verifierA, challengeA2);
        ProofVerificationResult atB = VerifyAt(toB, verifierB, challengeB);
        Check(atA1.Verified && atA2.Verified && atB.Verified, "each presentation verifies at the verifier it was made for");
        Check(atA1.PseudonymContext is { } verifiedContext && verifiedContext.AsSpan().SequenceEqual(verifierA),
            "the result carries the context its pseudonym was verified for");
        byte[] nymAtA = atA1.Pseudonym!;
        byte[] nymAtB = atB.Pseudonym!;
        Check(nymAtA.AsSpan().SequenceEqual(atA2.Pseudonym), "verifier A sees the same pseudonym in both presentations");
        Check(!nymAtA.AsSpan().SequenceEqual(nymAtB), "verifier B sees a different pseudonym");
        Console.WriteLine($"  VERIFIER A pseudonym: {Convert.ToHexString(nymAtA)[..16]}... (both presentations)");
        Console.WriteLine($"  VERIFIER B pseudonym: {Convert.ToHexString(nymAtB)[..16]}...");

        // A presentation made for A fails at B: its pseudonym was computed for A's context. B's own fresh header would
        // refuse it as well; here B checks the context alone.
        ProofVerificationResult forwarded = nymPipeline.Verify(toA1, issuerPublicKey,
            new ProofVerificationOptions { ExpectedPseudonymContext = verifierB }).ProofResults.Single();
        Check(!forwarded.Verified && forwarded.Problems.Single().Reason == ProofProblemCodes.PseudonymContextMismatch,
            "a presentation made for verifier A fails for verifier B (PSEUDONYM_CONTEXT_MISMATCH)");
        ProofVerificationResult withoutNym = nymPipeline.Verify(reveal, issuerPublicKey,
            new ProofVerificationOptions { ExpectedPseudonymContext = verifierA }).ProofResults.Single();
        Check(withoutNym.Problems.Single().Reason == ProofProblemCodes.PseudonymContextMismatch,
            "a presentation without a pseudonym fails when a context is expected");

        // The suite's direct verifier takes the context as an argument (see VerifyReveal for when to call the suite). It
        // does not check the presentation header, so the verifier compares the result's header with its challenge.
        JsonElement disclosedA1 = Mutate(toA1, node => node.Remove("proof"));
        ProofVerificationResult directA = suite.VerifyProofWithPseudonymContext(disclosedA1, proofA1, issuerPublicKey, verifierA);
        ProofVerificationResult directB = suite.VerifyProofWithPseudonymContext(disclosedA1, proofA1, issuerPublicKey, verifierB);
        Check(directA.Verified && directA.Pseudonym is { } directNym && directNym.AsSpan().SequenceEqual(nymAtA)
            && directA.PresentationHeader is { } directHeader && directHeader.AsSpan().SequenceEqual(challengeA1)
            && directB.Problems.Single().Reason == ProofProblemCodes.PseudonymContextMismatch,
            "VerifyProofWithPseudonymContext gives A the same pseudonym and refuses the presentation for B");

        // Pseudonyms with anonymous holder binding: the holder's commitment also covers its holder-binding secret, so
        // only that holder can present, and each presentation proves it.
        IBbsHolderBindingProvider binding = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
        using IBbsHolderBindingSecret bindingSecret = binding.CreateHolderBindingSecret();
        using IBbsPseudonymCommitment boundNymIssuance = nym.CreatePseudonymCommitment(nymSecret, bindingSecret);
        DataIntegrityProof boundNymBase = await suite.CreateHolderBindingPseudonymBaseProofAsync(
            AnonymousUnsigned(), nymOptions, keyStore, issuerAlias, issuerKey.InstanceId, RandomNumberGenerator.GetBytes(32),
            nymMandatory, boundNymIssuance.CommitmentWithProof, nym.CreatePseudonymIssuerEntropy());
        JsonElement boundNymCredential = Embed(AnonymousUnsigned(), boundNymBase);
        Check(Bbs2023Cryptosuite.TryGetProofMetadata(boundNymBase.ProofValue, out var boundNymMetadata)
            && boundNymMetadata.Feature == Bbs2023Feature.HolderBindingPseudonym
            && boundNymBase.ProofValue!.StartsWith("u2V0I", StringComparison.Ordinal),
            "the base proof's header selects pseudonyms with holder binding (u2V0I)");
        DocumentVerificationResult boundNymReceipt = suite.VerifyPseudonymBaseProof(boundNymCredential, issuerPublicKey, boundNymIssuance);
        Check(boundNymReceipt.Verified && boundNymReceipt.ProofResults.Single().HolderBindingProven,
            "the holder verifies the holder-bound pseudonym credential with its own state");
        byte[] challengeA3 = RandomNumberGenerator.GetBytes(16);
        JsonElement boundToA = suite.DerivePseudonymProof(
            boundNymCredential, ["/credentialSubject/gpa"], challengeA3, boundNymIssuance, verifierA);
        Check(CarriesNoLinkingId(boundToA), "the holder-bound pseudonym presentation carries no credential, subject or proof id");
        ProofVerificationResult boundAtA = VerifyAt(boundToA, verifierA, challengeA3, requireHolderBinding: true);
        Check(boundAtA.Verified && boundAtA.HolderBindingProven && boundAtA.Pseudonym is not null,
            "a holder-bound pseudonym presentation verifies with holder binding required");
        Check(!boundAtA.Pseudonym.AsSpan().SequenceEqual(nymAtA),
            "another credential, issued with fresh entropy, gives the holder another pseudonym at A");
        DocumentVerificationResult unbound = nymPipeline.Verify(toA1, issuerPublicKey, new ProofVerificationOptions
        {
            ExpectedPseudonymContext = verifierA,
            ExpectedPresentationHeader = challengeA1,
            RequireHolderBinding = true,
        });
        Check(!unbound.Verified && unbound.ProofResults.Single().Problems.Single().Reason == ProofProblemCodes.HolderBindingRequired,
            "a pseudonym presentation without holder binding fails when holder binding is required");

        // The raw-key overloads, for a key held as bytes (a test fixture): BBS signing is deterministic, so for the same
        // key, commitment, entropy and inputs they give the same proofValue as the store.
        byte[] fixtureEntropy = nym.CreatePseudonymIssuerEntropy();
        byte[] nymFixtureScalar = fixtureKey.PrivateKey;
        DataIntegrityProof nymFromBytes = await suite.CreatePseudonymBaseProofAsync(
            AnonymousUnsigned(), nymOptions, nymFixtureScalar, hmacKey, nymMandatory, nymIssuance.CommitmentWithProof, fixtureEntropy);
        DataIntegrityProof boundNymFromBytes = await suite.CreateHolderBindingPseudonymBaseProofAsync(
            AnonymousUnsigned(), nymOptions, nymFixtureScalar, hmacKey, nymMandatory, boundNymIssuance.CommitmentWithProof, fixtureEntropy);
        CryptographicOperations.ZeroMemory(nymFixtureScalar);
        DataIntegrityProof nymFromStore = await suite.CreatePseudonymBaseProofAsync(
            AnonymousUnsigned(), nymOptions, keyStore, "bbs-fixture", importedFixture.InstanceId, hmacKey, nymMandatory,
            nymIssuance.CommitmentWithProof, fixtureEntropy);
        DataIntegrityProof boundNymFromStore = await suite.CreateHolderBindingPseudonymBaseProofAsync(
            AnonymousUnsigned(), nymOptions, keyStore, "bbs-fixture", importedFixture.InstanceId, hmacKey, nymMandatory,
            boundNymIssuance.CommitmentWithProof, fixtureEntropy);
        Check(nymFromBytes.ProofValue == nymFromStore.ProofValue && boundNymFromBytes.ProofValue == boundNymFromStore.ProofValue,
            "the raw-key and key-store overloads give the same pseudonym base proofs for the same key");
        Console.WriteLine("  pseudonym credentials: one pseudonym per verifier context, refused for another context, with or without holder binding");
    }
    else
    {
        Console.WriteLine("  NOTE: this native BBS library has no BBS pseudonyms; skipping.");
    }
#pragma warning restore DPD0001
}
catch (BbsUnavailableException)
{
    // CI-portable fallback: a host without the BBS native binaries reports cleanly and still exits 0.
    Console.WriteLine("  NOTE: BBS native binaries not available on this host — skipping the live lifecycle.");
    Console.WriteLine("  (Suite registration still succeeds per NetCrypto's documented capability model; only USE throws.)");
}

Console.WriteLine();
Console.WriteLine("Done! bbs-2023 selective-disclosure example completed successfully.");
return 0;

// --- helpers ---

static JsonElement Embed(JsonElement unsecured, DataIntegrityProof proof)
{
    var node = JsonObject.Create(unsecured)!;
    node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default);
    return JsonSerializer.SerializeToElement(node, DataProofsJsonOptions.Default);
}

// Calls the suite directly, to show its API. A verifier that receives a presentation as JSON verifies it through
// DataIntegrityProofPipeline, as VerificationAdmission does: the pipeline checks the proof object as received, which
// the model passed here no longer shows (issue #100).
static ProofVerificationResult VerifyReveal(Bbs2023Cryptosuite suite, JsonElement reveal, DataIntegrityProof proof,
    PublicKeyMaterial pk, byte[]? expectedPresentationHeader = null)
{
    var unsecured = JsonObject.Create(reveal)!;
    unsecured.Remove("proof");
    var document = JsonSerializer.SerializeToElement(unsecured, DataProofsJsonOptions.Default);
    return expectedPresentationHeader is { } expected
        ? suite.VerifyProofWithPresentationHeader(document, proof, pk, expected)
        : suite.VerifyProof(document, proof, pk);
}

static JsonElement Mutate(JsonElement source, Action<JsonObject> mutate)
{
    var node = JsonObject.Create(source)!;
    mutate(node);
    return JsonSerializer.SerializeToElement(node, DataProofsJsonOptions.Default);
}

// True when a presentation carries no credential id, no subject id and no proof id, as id or @id, any of which links
// presentations whatever the holder binding or the pseudonym (BBS sections 6.2.3 and 6.2.4).
static bool CarriesNoLinkingId(JsonElement presentation)
    => !new[] { presentation, presentation.GetProperty("credentialSubject"), presentation.GetProperty("proof") }
        .Any(node => node.TryGetProperty("id", out _) || node.TryGetProperty("@id", out _));

static void Check(bool condition, string what)
{
    if (condition) return;
    Console.WriteLine($"  FAILED: {what}");
    Environment.Exit(1);
}
