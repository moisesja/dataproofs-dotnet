using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// bbs-2023 conformance against the W3C <c>vc-di-bbs</c> test vectors and the reference
/// implementation's algorithms (PR #42). Before this, the suite signed every N-Quad as a BBS
/// message, used absolute indexes, exposed skolem IRIs in the reveal document and keyed the derived
/// label map by skolem labels: its proofs verified only here. Now the W3C derived-proof vector
/// verifies, the deterministic intermediates (BBS header, label map, indexes, reveal document) equal
/// the vectors', and a reveal made here verifies on the reference verifier (checked out of band with
/// <c>@digitalbazaar/bbs-2023-cryptosuite</c>; see the PR).
/// </summary>
public sealed class Bbs2023ConformanceTests
{
    private const string Vectors = "TestVectors";

    private static JsonElement Vector(string name) => Fx.Json("w3c", "vc-di-bbs", Vectors, name);

    private static (byte[] Sk, byte[] HmacKey) KeyMaterial()
    {
        var keyMaterial = Vector("BBSKeyMaterial.json");
        return (
            Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!));
    }

    /// <summary>The vector's proof options (addProofConfig.json without its @context, which the suite adds).</summary>
    private static DataIntegrityProof VectorOptions()
    {
        var config = Vector("addProofConfig.json");
        return new DataIntegrityProof
        {
            Type = config.GetProperty("type").GetString()!,
            Cryptosuite = config.GetProperty("cryptosuite").GetString()!,
            Created = config.GetProperty("created").GetString()!,
            VerificationMethod = config.GetProperty("verificationMethod").GetString()!,
            ProofPurpose = config.GetProperty("proofPurpose").GetString()!,
        };
    }

    private static string[] Pointers(string name) => JsonSerializer.Deserialize<string[]>(Fx.Text("w3c", "vc-di-bbs", Vectors, name))!;

    private static PublicKeyMaterial VectorPublicKey(string verificationMethod)
    {
        var start = "did:key:".Length;
        return PublicKeyMaterial.FromMultikey(verificationMethod[start..verificationMethod.IndexOf('#')]);
    }

    private static (DataIntegrityProof Proof, JsonElement Unsecured) Split(JsonElement secured)
        => (secured.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!,
            Fx.Mutate(secured, document => document.Remove("proof")));

    private static async Task<JsonElement> SecuredWindDocAsync(Bbs2023Cryptosuite suite, byte[] sk, byte[] hmacKey)
    {
        var baseProof = await suite.CreateBaseProofAsync(Vector("windDoc.json"), VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));
        return Fx.Mutate(Vector("windDoc.json"), document => document["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
    }

    // ------------------------------------------------------------------ the W3C vectors

    [BbsFact]
    public async Task PublishedBaseProof_VerifiesWithTrustedKeyAndAuthorizedResolver()
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, _) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var options = new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod };
        var resolver = BaseProofResolver(proof, key, ProofPurposes.AssertionMethod);

        suite.VerifyBaseProof(document, key, options).Verified.Should().BeTrue();
        var resolved = await suite.VerifyBaseProofAsync(document, resolver, options);
        resolved.Verified.Should().BeTrue();
        resolved.ProofResults.Single().PresentationHeader.Should().BeNull();

        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        pipeline.Verify(document, key).ProofResults.Single().Problems.Single().Reason
            .Should().Be(ProofProblemCodes.UnexpectedProofKind);
        var derived = Vector("derivedRevealDocument.json");
        pipeline.Verify(derived, key).Verified.Should().BeTrue();
        suite.VerifyBaseProof(derived, key).ProofResults.Single().Problems.Single().Reason
            .Should().Be(ProofProblemCodes.UnexpectedProofKind);
    }

    [BbsFact]
    public async Task BaseProof_RequiresTheResolvedKeyAndControllerAuthorization()
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, _) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        using var other = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var otherKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, other.PublicKey);
        var suite = new Bbs2023Cryptosuite();

        var resolved = await suite.VerifyBaseProofAsync(
            document, BaseProofResolver(proof, otherKey, ProofPurposes.AssertionMethod));
        resolved.ProofResults.Single().Problems.Single().Should().Match<ProofProblem>(problem =>
            problem.Code == ProofProblemCodes.InvalidVerificationMethod
            && problem.Message == "The base proof's embedded key does not match the verification method key.");
        suite.VerifyBaseProof(document, otherKey).Verified.Should().BeFalse();

        var unauthorized = await suite.VerifyBaseProofAsync(
            document, BaseProofResolver(proof, key, ProofPurposes.Authentication));
        unauthorized.ProofResults.Single().Problems.Single().Should().Match<ProofProblem>(problem =>
            problem.Code == ProofProblemCodes.InvalidVerificationMethod
            && problem.Message!.Contains("does not authorize"));
    }

    [BbsTheory]
    [InlineData(true)]
    [InlineData(false)]
    public void BaseProof_BindsBothGroupsOfStatements(bool mandatory)
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, _) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var changed = Fx.Mutate(document, node =>
        {
            if (mandatory)
            {
                node["credentialSubject"]!["sailNumber"] = "Earth102";
            }
            else
            {
                node["credentialSubject"]!["boards"]![1]!["brand"] = "Kihei";
            }
        });

        new Bbs2023Cryptosuite().VerifyBaseProof(changed, key).ProofResults.Single().Problems.Single().Reason
            .Should().Be(ProofProblemCodes.CryptographicVerificationFailed);
    }

    [BbsFact]
    public async Task BaseProof_AppliesPurposeExpiryAndPresentationHeaderPolicies()
    {
        var suite = new Bbs2023Cryptosuite();
        var (secret, hmacKey) = KeyMaterial();
        var options = VectorOptions() with { Expires = "2030-01-02T00:00:00Z" };
        var unsecured = Vector("windDoc.json");
        var proof = await suite.CreateBaseProofAsync(
            unsecured, options, secret, hmacKey, Pointers("windMandatory.json"));
        var signed = Fx.Mutate(unsecured, node =>
            node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        var key = VectorPublicKey(proof.VerificationMethod!);
        var expiry = DateTimeOffset.Parse(options.Expires, System.Globalization.CultureInfo.InvariantCulture);
        var at = new ProofVerificationOptions
        {
            ExpectedProofPurpose = ProofPurposes.AssertionMethod,
            VerificationTime = expiry.AddTicks(-1),
        };

        suite.VerifyBaseProof(signed, key, at).Verified.Should().BeTrue();
        suite.VerifyBaseProof(signed, key, at with { VerificationTime = expiry })
            .ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.ProofExpired);
        suite.VerifyBaseProof(signed, key, at with { ExpectedProofPurpose = ProofPurposes.Authentication })
            .ProofResults.Single().Problems.Single().Message.Should().Contain("does not match the expected");
        suite.VerifyBaseProof(signed, key, at with { ExpectedPresentationHeader = ReadOnlyMemory<byte>.Empty })
            .ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);
    }

    [Fact]
    public void BaseAndDerivedProofMetadata_ReadsSupportedVectorsWithoutBbs()
    {
        var (baseProof, _) = Split(Vector("addSignedSDBase.json"));
        var (derivedProof, _) = Split(Vector("derivedRevealDocument.json"));

        Bbs2023Cryptosuite.TryGetProofMetadata(baseProof.ProofValue!, out var original).Should().BeTrue();
        original!.Kind.Should().Be(Bbs2023ProofKind.Base);
        original.MandatoryPointers.Should().Equal(Pointers("windMandatory.json"));
        ((IList<string>)original.MandatoryPointers).Invoking(pointers => pointers[0] = "/other")
            .Should().Throw<NotSupportedException>();

        Bbs2023Cryptosuite.TryGetProofMetadata(derivedProof.ProofValue!, out var presentation).Should().BeTrue();
        presentation!.Kind.Should().Be(Bbs2023ProofKind.Derived);
        presentation.MandatoryPointers.Should().BeEmpty();

        Bbs2023Cryptosuite.TryGetProofMetadata("u2V0C", out var absent).Should().BeFalse();
        absent.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata("not a proof", out absent).Should().BeFalse();
        absent.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata(null, out absent).Should().BeFalse();
        absent.Should().BeNull();

        Bbs2023Cryptosuite.TryGetProofMetadata(WithTrailingCborItem(baseProof.ProofValue!), out absent)
            .Should().BeFalse();
        absent.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata(WithTrailingCborItem(derivedProof.ProofValue!), out absent)
            .Should().BeFalse();
        absent.Should().BeNull();
    }

    [BbsFact]
    public void BaseProof_RejectsTrailingCborAndPreservesCallerCancellation()
    {
        var baseDocument = Vector("addSignedSDBase.json");
        var (baseProof, _) = Split(baseDocument);
        var key = VectorPublicKey(baseProof.VerificationMethod!);
        var extraItem = Fx.Mutate(baseDocument,
            node => node["proof"]!["proofValue"] = WithTrailingCborItem(baseProof.ProofValue!));

        new Bbs2023Cryptosuite().VerifyBaseProof(extraItem, key)
            .ProofResults.Single().Problems.Single().Message.Should().Be("The proofValue is not a valid bbs-2023 base proof.");

        var canceled = new OperationCanceledException("The caller canceled the validation.");
        var suite = new Bbs2023Cryptosuite(new DuringCanonicalizer(() => throw canceled));
        Action verify = () => suite.VerifyBaseProof(baseDocument, key);
        verify.Should().Throw<OperationCanceledException>().Which.Should().BeSameAs(canceled);
    }

    private static string WithTrailingCborItem(string proofValue)
    {
        Multibase.TryDecode(proofValue, out var bytes, out _).Should().BeTrue();
        return Multibase.Encode([.. bytes!, 0x00], MultibaseEncoding.Base64Url);
    }

    private static StaticVerificationMethodResolver BaseProofResolver(
        DataIntegrityProof proof, PublicKeyMaterial key, string relationship)
        => new([new ResolvedVerificationMethod
        {
            Id = proof.VerificationMethod!,
            Controller = proof.VerificationMethod!.Split('#')[0],
            PublicKey = key,
            Relationships = new HashSet<string> { relationship },
        }]);

    [BbsFact]
    public void DerivedRevealVector_Verifies_DirectlyAndThroughThePipeline()
    {
        // The headline: a reveal document and derived proof the reference implementation produced.
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        suite.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        pipeline.Verify(reveal, publicKey).Verified.Should().BeTrue();

        // And the mandatory binding holds on the vector too: a mandatory value changed in the reveal fails.
        var tampered = Fx.Mutate(unsecured, document => document["issuer"] = "https://evil.example/");
        suite.VerifyProof(tampered, proof, publicKey).Verified.Should().BeFalse();
    }

    [BbsFact]
    public void DerivedProof_RequireOrReadPresentationHeader()
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        byte[] expected = [0x11, 0x33, 0x77, 0xaa];
        byte[] different = [0x11, 0x33, 0x77, 0xbb];

        AssertVerifiedHeader(suite.VerifyProof(unsecured, proof, key), expected);
        AssertVerifiedHeader(suite.VerifyProof(unsecured, proof, key, expected), expected);
        AssertHeaderMismatch(suite.VerifyProof(unsecured, proof, key, different));

        AssertVerifiedHeader(pipeline.Verify(reveal, key).ProofResults.Single(), expected);
        var accepted = pipeline.Verify(reveal, key, new() { ExpectedPresentationHeader = expected });
        accepted.Verified.Should().BeTrue();
        AssertVerifiedHeader(accepted.ProofResults.Single(), expected);

        var rejected = pipeline.Verify(reveal, key, new() { ExpectedPresentationHeader = different });
        rejected.Verified.Should().BeFalse();
        AssertHeaderMismatch(rejected.ProofResults.Single());
    }

    [BbsFact]
    public void DerivedProof_EmptyExpectationIsDistinctFromMissingExpectation()
    {
        var baseDocument = Vector("addSignedSDBase.json");
        var suite = new Bbs2023Cryptosuite();
        var reveal = suite.DeriveProof(baseDocument, Pointers("windSelective.json"), ReadOnlyMemory<byte>.Empty);
        var nonempty = Vector("derivedRevealDocument.json");
        var (emptyProof, unsecured) = Split(reveal);
        var (nonemptyProof, nonemptyUnsecured) = Split(nonempty);
        var key = VectorPublicKey(emptyProof.VerificationMethod!);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var expectEmpty = new ProofVerificationOptions { ExpectedPresentationHeader = ReadOnlyMemory<byte>.Empty };

        AssertVerifiedHeader(suite.VerifyProof(unsecured, emptyProof, key), []);
        AssertVerifiedHeader(suite.VerifyProof(unsecured, emptyProof, key, ReadOnlySpan<byte>.Empty), []);
        AssertHeaderMismatch(suite.VerifyProof(nonemptyUnsecured, nonemptyProof, key, ReadOnlySpan<byte>.Empty));
        AssertHeaderMismatch(suite.VerifyProof(unsecured, emptyProof, key, new byte[] { 1 }));

        AssertVerifiedHeader(pipeline.Verify(reveal, key).ProofResults.Single(), []);
        AssertVerifiedHeader(pipeline.Verify(reveal, key, expectEmpty).ProofResults.Single(), []);
        AssertHeaderMismatch(pipeline.Verify(nonempty, key, expectEmpty).ProofResults.Single());
    }

    [BbsFact]
    public async Task RequirePresentationHeader_SnapshotSurvivesResolverAndCanonicalizerCallbacks()
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var key = VectorPublicKey(proof.VerificationMethod!);
        byte[] expected = [0x11, 0x33, 0x77, 0xaa];
        byte[] directExpectation = [.. expected];
        byte[] resolverExpectation = [.. expected];
        var options = new ProofVerificationOptions { ExpectedPresentationHeader = resolverExpectation };
        var suite = new Bbs2023Cryptosuite(new DuringCanonicalizer(() => directExpectation[0] = 0xff));

        AssertVerifiedHeader(suite.VerifyProof(unsecured, proof, key, directExpectation), expected);
        directExpectation[0].Should().Be(0xff);

        var method = new ResolvedVerificationMethod
        {
            Id = proof.VerificationMethod!,
            Controller = proof.VerificationMethod!.Split('#')[0],
            PublicKey = key,
            Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
        };
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var resolver = new HeaderTestResolver(method, () => resolverExpectation[0] = 0xff);
        var accepted = await pipeline.VerifyAsync(reveal, resolver, options);
        accepted.Verified.Should().BeTrue();
        AssertVerifiedHeader(accepted.ProofResults.Single(), expected);
        resolverExpectation[0].Should().Be(0xff);

        var rejected = await pipeline.VerifyAsync(reveal, resolver, options);
        rejected.Verified.Should().BeFalse();
        AssertHeaderMismatch(rejected.ProofResults.Single());
    }

    [BbsFact]
    public async Task RequirePresentationHeader_EveryProofInAMixedSetMustCarryIt()
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, _) = Split(reveal);
        var bbsKey = VectorPublicKey(proof.VerificationMethod!);
        using var other = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var otherKey = PublicKeyMaterial.FromRaw(KeyType.Ed25519, other.PublicKey);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var second = new DataIntegrityProof
        {
            Cryptosuite = EddsaJcs2022Cryptosuite.CryptosuiteName,
            ProofPurpose = ProofPurposes.AssertionMethod,
            VerificationMethod = "https://example.org/issuer#key",
        };
        var set = await pipeline.AddProofAsync(reveal, second, new KeyPairSigner(other, new DefaultCryptoProvider()));
        var resolver = new StaticVerificationMethodResolver([
            new()
            {
                Id = proof.VerificationMethod!,
                Controller = proof.VerificationMethod!.Split('#')[0],
                PublicKey = bbsKey,
                Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
            },
            new()
            {
                Id = second.VerificationMethod!,
                Controller = "https://example.org/issuer",
                PublicKey = otherKey,
                Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
            },
        ]);
        byte[] header = [0x11, 0x33, 0x77, 0xaa];
        var options = new ProofVerificationOptions { ExpectedPresentationHeader = header };

        var uncheckedResult = await pipeline.VerifyAsync(set, resolver);
        uncheckedResult.Verified.Should().BeTrue();
        AssertVerifiedHeader(uncheckedResult.ProofResults[0], header);
        uncheckedResult.ProofResults[1].PresentationHeader.Should().BeNull();

        var requiredResult = await pipeline.VerifyAsync(set, resolver, options);
        requiredResult.Verified.Should().BeFalse();
        AssertVerifiedHeader(requiredResult.ProofResults[0], header);
        AssertHeaderMismatch(requiredResult.ProofResults[1]);

        var jcsOnly = Fx.Mutate(set, node => node["proof"] = ((JsonArray)node["proof"]!)[1]!.DeepClone());
        (await pipeline.VerifyAsync(jcsOnly, resolver)).Verified.Should().BeTrue();
        var jcsRequired = await pipeline.VerifyAsync(jcsOnly, resolver, options);
        jcsRequired.Verified.Should().BeFalse();
        AssertHeaderMismatch(jcsRequired.ProofResults.Single());
    }

    private static void AssertVerifiedHeader(ProofVerificationResult result, byte[] expected)
    {
        result.Verified.Should().BeTrue();
        result.Problems.Should().BeEmpty();
        result.PresentationHeader.HasValue.Should().BeTrue();
        result.PresentationHeader.GetValueOrDefault().ToArray().Should().Equal(expected);
    }

    private static void AssertHeaderMismatch(ProofVerificationResult result)
    {
        AssertReason(result, "PRESENTATION_HEADER_MISMATCH", "The proof does not carry the expected presentation header.");
        result.PresentationHeader.Should().BeNull();
    }

    private sealed class HeaderTestResolver(ResolvedVerificationMethod method, Action onResolve) : IVerificationMethodResolver
    {
        public async Task<ResolvedVerificationMethod?> ResolveAsync(string verificationMethodUrl, CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            onResolve();
            return method;
        }
    }

    [BbsFact]
    public void VerifyReportsWhyThePublishedBaseVectorCannotBeVerifiedAsDerived()
    {
        var document = Vector("addSignedSDBase.json");
        var (proof, unsecured) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        AssertReason(suite.VerifyProof(unsecured, proof, key), "UNEXPECTED_PROOF_KIND",
            "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(pipeline.Verify(document, key).ProofResults.Single(), "UNEXPECTED_PROOF_KIND",
            "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsFact]
    public void VerificationRecognizesThePublishedHolderBindingFeature()
    {
        var document = Fx.Json("w3c", "vc-di-bbs", Vectors, "HolderBinding", "derivedRevealDocument.json");
        var (proof, unsecured) = Split(document);
        var key = VectorPublicKey(proof.VerificationMethod!);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        AssertReason(suite.VerifyProof(unsecured, proof, key), "UNSUPPORTED_BBS_FEATURE",
            "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(pipeline.Verify(document, key).ProofResults.Single(), "UNSUPPORTED_BBS_FEATURE",
            "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsTheory]
    [InlineData(0x04, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x05, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x06, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x07, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x08, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x09, "UNSUPPORTED_BBS_FEATURE")]
    [InlineData(0x0a, null)]
    public void VerificationClassifiesKnownOptionalHeaders(byte header, string? expectedReason)
    {
        var (proof, unsecured) = Split(Vector("derivedRevealDocument.json"));
        var key = VectorPublicKey(proof.VerificationMethod!);

        // Only the header is relevant to an unsupported feature. Use a placeholder
        // array to exercise dispatch without needing a specific feature implementation.
        var value = Multibase.Encode([0xd9, 0x5d, header, 0x80], MultibaseEncoding.Base64Url);
        var result = new Bbs2023Cryptosuite().VerifyProof(unsecured, proof with { ProofValue = value }, key);

        AssertReason(result, expectedReason, "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsFact]
    public void VerificationLeavesARecognizedHeaderWithNoPayloadUnclassified()
    {
        var (proof, unsecured) = Split(Vector("derivedRevealDocument.json"));
        var key = VectorPublicKey(proof.VerificationMethod!);
        var headerOnly = Multibase.Encode([0xd9, 0x5d, 0x04], MultibaseEncoding.Base64Url);

        var result = new Bbs2023Cryptosuite().VerifyProof(unsecured, proof with { ProofValue = headerOnly }, key);

        AssertReason(result, null, "The proofValue is not a valid bbs-2023 derived proof.");
    }

    [BbsFact]
    public void TheDerivedVectorReportsCryptographicRejectionWithAnUnrelatedKey()
    {
        var document = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(document);
        using var unrelated = new DefaultKeyGenerator().Generate(KeyType.Bls12381G2);
        var otherKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, unrelated.PublicKey);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        AssertReason(suite.VerifyProof(unsecured, proof, otherKey), "CRYPTOGRAPHIC_VERIFICATION_FAILED",
            "The BBS derived proof did not verify.");
        AssertReason(pipeline.Verify(document, otherKey).ProofResults.Single(), "CRYPTOGRAPHIC_VERIFICATION_FAILED",
            "The BBS derived proof did not verify.");

        var direct = suite.VerifyProof(unsecured, proof, otherKey, ReadOnlySpan<byte>.Empty);
        var throughPipeline = pipeline.Verify(document, otherKey,
            new() { ExpectedPresentationHeader = ReadOnlyMemory<byte>.Empty }).ProofResults.Single();
        foreach (var failure in new[] { direct, throughPipeline })
        {
            AssertReason(failure, "CRYPTOGRAPHIC_VERIFICATION_FAILED", "The BBS derived proof did not verify.");
            failure.PresentationHeader.Should().BeNull();
        }
    }

    private static void AssertReason(ProofVerificationResult result, string? expectedReason, string expectedMessage)
    {
        result.Verified.Should().BeFalse();
        var problem = result.Problems.Should().ContainSingle().Which;
        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Message.Should().Be(expectedMessage);
        problem.Reason.Should().Be(expectedReason);
    }

    [BbsTheory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void VerifyProof_CallerCancellationKeepsItsOriginalInstance(bool throughPipeline, bool throughContextLoader)
    {
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        using var cancellation = new CancellationTokenSource();
        var fault = new OperationCanceledException("caller canceled", cancellation.Token);
        IRdfCanonicalizer canonicalizer = throughContextLoader
            ? new RdfcDocumentCanonicalizer(new CancelingDocumentLoader(fault))
            : new DuringCanonicalizer(() => throw fault);
        var suite = new Bbs2023Cryptosuite(canonicalizer);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);
        var pipeline = new DataIntegrityProofPipeline(registry);

        var thrown = Record.Exception(() =>
        {
            if (throughPipeline)
            {
                _ = pipeline.Verify(reveal, publicKey);
            }
            else
            {
                _ = suite.VerifyProof(unsecured, proof, publicKey);
            }
        });

        // The verification API has no cancellation token of its own. This is the caller's
        // original exception and token from the canonicalizer or its loader.
        Assert.Same(fault, thrown);
        Assert.Equal(cancellation.Token, ((OperationCanceledException)thrown!).CancellationToken);
    }

    [BbsTheory]
    [InlineData(14, true)]
    [InlineData(13, false)]
    public void DerivedRevealVector_EnforcesConfiguredMessageLimit(int limit, bool expected)
    {
        // The vector's BBS signature covers 14 non-mandatory statements. The reveal
        // discloses six of them, so the limit must count the other eight as well.
        var reveal = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);
        var canonicalizerCalls = 0;
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(
            limit, new DuringCanonicalizer(() => canonicalizerCalls++));
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);

        var direct = suite.VerifyProof(unsecured, proof, publicKey);
        var throughPipeline = new DataIntegrityProofPipeline(registry).Verify(reveal, publicKey);

        new[] { direct.Verified, throughPipeline.Verified }.Should().Equal(expected, expected);
        canonicalizerCalls.Should().BePositive();
        if (!expected)
        {
            direct.Problems.Should().ContainSingle()
                .Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            throughPipeline.ProofResults.Should().ContainSingle()
                .Which.Problems.Should().ContainSingle()
                .Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        }
    }

    [Fact]
    public void CreateWithProofMessageLimit_RejectsNegativeLimit()
        => FluentActions.Invoking(() => Bbs2023Cryptosuite.CreateWithProofMessageLimit(-1))
            .Should().Throw<ArgumentOutOfRangeException>().WithParameterName("maxProofMessageCount");

    [BbsFact]
    public async Task BaseProof_MatchesPublishedVectorByteForByte()
    {
        // bbsHeader = proofHash ‖ mandatoryHash is deterministic for the vector's options and HMAC key,
        // and it pins the proof configuration, the canonical N-Quads, the HMAC labels and the mandatory partition.
        var (sk, hmacKey) = KeyMaterial();
        var hashes = Vector("addHashData.json");
        var expectedHeader = Convert.FromHexString(hashes.GetProperty("proofHash").GetString()! + hashes.GetProperty("mandatoryHash").GetString()!);

        var baseProof = await new Bbs2023Cryptosuite().CreateBaseProofAsync(
            Vector("windDoc.json"), VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));
        var components = Bbs2023ProofValue.ParseBaseProof(baseProof.ProofValue!);

        components.BbsHeader.Should().Equal(expectedHeader);
        components.MandatoryPointers.Should().Equal(Pointers("windMandatory.json"));
        components.HmacKey.Should().Equal(hmacKey);
        baseProof.ProofValue.Should().Be(Vector("addSignedSDBase.json").GetProperty("proof").GetProperty("proofValue").GetString());
    }

    [BbsFact]
    public void DeriveProof_FromPublishedBase_Verifies()
    {
        var signedBase = Vector("addSignedSDBase.json");
        var header = Convert.FromHexString(Vector("BBSDeriveMaterial.json").GetProperty("presentationHeaderHex").GetString()!);
        var suite = new Bbs2023Cryptosuite();

        var reveal = suite.DeriveProof(signedBase, Pointers("windSelective.json"), header);
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(signedBase.GetProperty("proof").GetProperty("verificationMethod").GetString()!);

        suite.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023())
            .Verify(reveal, publicKey).Verified.Should().BeTrue();
    }

    [BbsFact]
    public async Task DerivedProof_MatchesTheVectorsDisclosureData()
    {
        // The label map (keyed by the reveal's canonical labels), the relative index sets and the
        // reveal document are deterministic; only the BBS proof bytes are randomized.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        var expected = Vector("derivedDisclosureData.json");
        var adjusted = Vector("derivedAdjIndexes.json");

        var reveal = suite.DeriveProof(secured, Pointers("windSelective.json"), Convert.FromHexString("113377aa"));
        var components = Bbs2023ProofValue.ParseDerivedProof(reveal.GetProperty("proof").GetProperty("proofValue").GetString()!);

        var expectedLabelMap = expected.GetProperty("labelMap").GetProperty("value").EnumerateArray()
            .ToDictionary(pair => pair[0].GetString()!, pair => pair[1].GetString()!);
        components.LabelMap.Should().BeEquivalentTo(expectedLabelMap);
        components.MandatoryIndexes.Should().Equal(adjusted.GetProperty("adjMandatoryIndexes").Deserialize<int[]>()!);
        components.SelectiveIndexes.Should().Equal(adjusted.GetProperty("adjSelectiveIndexes").Deserialize<int[]>()!);
        components.PresentationHeader.Should().Equal(Convert.FromHexString("113377aa"));

        var (proof, unsecured) = Split(reveal);
        JsonNode.DeepEquals(JsonNode.Parse(unsecured.GetRawText()), JsonNode.Parse(Vector("derivedUnsignedReveal.json").GetRawText()))
            .Should().BeTrue("the reveal document is the selection of the document as written");
        reveal.GetRawText().Should().NotContain("urn:bnid", "a verifier sees blank nodes, not skolem ids");
        proof.VerificationMethod.Should().Be(VectorOptions().VerificationMethod);
    }

    // ------------------------------------------------------------------ refusals

    [BbsTheory]
    [InlineData("yesterday")]
    [InlineData("2023-08-15T23:36:38")]
    public async Task InvalidCreated_IsRefusedAtCreation(string created)
    {
        var (sk, hmacKey) = KeyMaterial();
        var options = VectorOptions() with { Created = created };

        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(
            Vector("windDoc.json"), options, sk, hmacKey, Pointers("windMandatory.json"));

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*created*dateTimeStamp*");
    }

    [BbsTheory]
    [InlineData("01")]
    [InlineData("+1")]
    public async Task InvalidArrayIndex_IsRefusedAtCreation(string index)
    {
        var (sk, hmacKey) = KeyMaterial();
        var badPointer = $"/credentialSubject/boards/{index}";
        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(
            Vector("windDoc.json"), VectorOptions(), sk, hmacKey, ["/issuer", badPointer]);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*pointer does not match*");
    }

    [BbsTheory]
    [InlineData("01")]
    [InlineData("+1")]
    public void InvalidArrayIndex_IsRefusedAtDerivation(string index)
    {
        var badPointer = $"/credentialSubject/boards/{index}";
        var act = () => new Bbs2023Cryptosuite().DeriveProof(
            Vector("addSignedSDBase.json"), ["/credentialSubject/boards/0", badPointer], new byte[4]);

        act.Should().Throw<ProofGenerationException>().WithMessage("*pointer does not match*");
    }

    /// <summary>The wind credential with a list-valued property on the subject.</summary>
    private static JsonElement WindDocWithList()
        => Fx.Mutate(Vector("windDoc.json"), document =>
        {
            ((JsonArray)document["@context"]!).Add(new JsonObject { ["steps"] = new JsonObject { ["@id"] = "https://e.example/vocab#steps", ["@container"] = "@list" } });
            document["credentialSubject"]!["steps"] = new JsonArray("a", "b");
        });

    [BbsFact]
    public async Task ListDocument_IsRefusedAtCreation()
    {
        // The reference implementation cannot sign a document holding an @list either (its skolemizer
        // makes the list object invalid). Here the list's blank nodes have no stable label, so the
        // document is refused up front instead of failing at verification (#43).
        var (sk, hmacKey) = KeyMaterial();

        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(WindDocWithList(), VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));

        (await act.Should().ThrowAsync<ProofGenerationException>())
            .WithInnerException<JsonLdDataLossException>().WithMessage("*blank node that bbs-2023 skolemization cannot name, such as a @list's*");
    }

    [BbsFact]
    public async Task ListDocument_IsRefusedAtDerivation_BeforeTheSignatureIsRead()
    {
        // A base proof from a list-free document attached to a list document: the holder's boundary
        // refuses the document before the base proof's signature matters.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        var withList = Fx.Mutate(WindDocWithList(), document => document["proof"] = JsonNode.Parse(secured.GetProperty("proof").GetRawText()));

        var act = () => suite.DeriveProof(withList, ["/credentialSubject/sails/0"], Convert.FromHexString("113377aa"));

        act.Should().Throw<ProofGenerationException>()
            .WithInnerException<JsonLdDataLossException>().WithMessage("*blank node that bbs-2023 skolemization cannot name*");
    }

    [BbsFact]
    public async Task LanguageMap_WithANoneEntry_DisclosesOnlyTheSelectedLanguage()
    {
        var (sk, hmacKey) = KeyMaterial();
        var document = Fx.Mutate(Vector("windDoc.json"), vc =>
        {
            ((JsonArray)vc["@context"]!).Add(new JsonObject { ["label"] = new JsonObject { ["@id"] = "https://schema.org/name", ["@container"] = "@language" } });
            vc["credentialSubject"]!["label"] = new JsonObject { ["en"] = "x", ["@none"] = "y" };
        });

        var suite = new Bbs2023Cryptosuite();
        var baseProof = await suite.CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, Pointers("windMandatory.json"));
        var secured = Fx.Mutate(document, vc => vc["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
        var reveal = suite.DeriveProof(secured, ["/credentialSubject/label/en"], default);
        var (proof, unsecured) = Split(reveal);

        var label = unsecured.GetProperty("credentialSubject").GetProperty("label");
        label.GetProperty("en").GetString().Should().Be("x");
        label.TryGetProperty("@none", out _).Should().BeFalse();
        suite.VerifyProof(unsecured, proof, VectorPublicKey(proof.VerificationMethod!)).Verified.Should().BeTrue();
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MandatoryOnlyDisclosure_Verifies(bool repeatMandatoryPointer)
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        string[] selective = repeatMandatoryPointer ? ["/credentialSubject/sails/1"] : [];

        var reveal = suite.DeriveProof(secured, selective, Convert.FromHexString("113377aa"));
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);

        var components = Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!);
        components.SelectiveIndexes.Should().BeEmpty();
        components.MandatoryIndexes.Should().NotBeEmpty();
        var boards = unsecured.GetProperty("credentialSubject").GetProperty("boards");
        boards.GetArrayLength().Should().Be(1);
        boards[0].GetProperty("year").GetInt32().Should().Be(2022);
        boards[0].TryGetProperty("boardName", out _).Should().BeFalse();
        suite.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023())
            .Verify(reveal, publicKey).Verified.Should().BeTrue();
    }

    [BbsFact]
    public async Task AllMandatoryDocument_IssuesDerivesAndVerifies()
    {
        var (sk, hmacKey) = KeyMaterial();
        var document = Vector("windDoc.json");
        var suite = new Bbs2023Cryptosuite();
        var baseProof = await suite.CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, [""]);
        var secured = Fx.Mutate(document, value =>
            value["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));

        var reveal = suite.DeriveProof(secured, [], Convert.FromHexString("113377aa"));
        var (proof, unsecured) = Split(reveal);
        var publicKey = VectorPublicKey(proof.VerificationMethod!);

        JsonNode.DeepEquals(JsonNode.Parse(unsecured.GetRawText()), JsonNode.Parse(document.GetRawText()))
            .Should().BeTrue();
        var components = Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!);
        components.SelectiveIndexes.Should().BeEmpty();
        components.MandatoryIndexes.Should().NotBeEmpty();
        suite.VerifyProof(unsecured, proof, publicKey).Verified.Should().BeTrue();
        new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023())
            .Verify(reveal, publicKey).Verified.Should().BeTrue();
    }

    [BbsFact]
    public async Task DocumentWithoutRdfStatements_IsRefused()
    {
        var (sk, hmacKey) = KeyMaterial();
        var document = JsonSerializer.Deserialize<JsonElement>("""{"@context":"https://www.w3.org/ns/credentials/v2"}""");
        var act = () => new Bbs2023Cryptosuite().CreateBaseProofAsync(document, VectorOptions(), sk, hmacKey, []);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("bbs-2023 needs at least one statement.");
    }

    [BbsFact]
    public async Task UnmappedBlankNodeInTheReveal_IsAVerificationFailure()
    {
        // A holder adds a blank node the derived proof's label map does not cover: the verifier cannot
        // relabel it to a signed message and fails closed with a clear reason.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await SecuredWindDocAsync(suite, sk, hmacKey);
        var reveal = suite.DeriveProof(secured, Pointers("windSelective.json"), Convert.FromHexString("113377aa"));
        var (proof, unsecured) = Split(reveal);
        var publicKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
        var extra = Fx.Mutate(unsecured, document => document["credentialSubject"]!["sponsor"] = new JsonObject { ["sailName"] = "x" });

        var result = suite.VerifyProof(extra, proof, publicKey);

        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Message.Should().Contain("label map does not cover");
    }
}
