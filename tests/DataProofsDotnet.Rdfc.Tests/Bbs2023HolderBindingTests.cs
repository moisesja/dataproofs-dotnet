using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCid;
using NetCrypto;
using NSubstitute;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// bbs-2023 anonymous holder binding (issue #73) on the Blind BBS draft-05 profile. The W3C <c>HolderBinding/</c>
/// vectors supply the inputs: their issuance is the same under draft-02 and draft-05, so the base proof is reproduced
/// byte for byte, and their holder secret and prover blind, loaded through NetCrypto's documented v1 holder-state
/// record format, verify that base and derive from it. The W3C derived proof is a draft-02 proof and is refused.
/// </summary>
public sealed class Bbs2023HolderBindingTests
{
    private static readonly byte[] PresentationHeader = Convert.FromHexString("113377aa");
    private static readonly IBbsHolderBindingProvider Provider = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);

    // ------------------------------------------------------------------ the W3C vectors, reproduced

    [BbsFact]
    public async Task IssuanceReproducesThePublishedHolderBindingBaseByteForByte()
    {
        var (sk, hmac) = KeyMaterial();

        var proof = await Suite().CreateHolderBindingBaseProofAsync(
            License(), LicenseOptions(), sk, hmac, Pointers("licenseMandatory.json"), W3cCommitment());

        proof.ProofValue.Should().StartWith("u2V0E").And.Be(PublishedProofValue());
        proof.Should().BeEquivalentTo(LicenseOptions(), o => o.Excluding(p => p.ProofValue).Excluding(p => p.Context));
    }

    [BbsFact]
    public async Task KeyStoreIssuanceReproducesThePublishedBase()
    {
        var (store, info) = await StoreWithVectorKeyAsync();
        var (_, hmac) = KeyMaterial();

        var proof = await Suite().CreateHolderBindingBaseProofAsync(
            License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, Pointers("licenseMandatory.json"), W3cCommitment());

        proof.ProofValue.Should().Be(PublishedProofValue());
        store.Calls.Should().Equal("GetInfoAsync(alias, instanceId)", nameof(ICapableKeyStore.SignBbsBlindAsync));
        var request = store.LastBlindRequest!;
        request.Algorithm.Should().Be(KeyStoreAlgorithms.BbsBlindBls12381Sha256);
        request.CommitmentWithProof.ToArray().Should().Equal(W3cCommitment());
        request.Messages.Should().HaveCount(23);
        request.Header.ToArray().Should().Equal(Convert.FromHexString(HB("addRawBaseSignatureInfo.json").GetProperty("bbsHeader").GetString()!));
    }

    [BbsFact]
    public async Task TheHolderVerifiesThePublishedBaseWithItsState()
    {
        using var holder = await W3cHolderAsync();
        var suite = Suite();

        var direct = suite.VerifyHolderBindingBaseProof(PublishedBase(), IssuerKey(), holder);
        var resolved = await suite.VerifyHolderBindingBaseProofAsync(PublishedBase(), IssuerResolver(), holder);

        foreach (var result in new[] { direct, resolved })
        {
            result.Verified.Should().BeTrue();
            result.ProofResults.Should().ContainSingle().Which.HolderBindingProven.Should().BeTrue();
        }
    }

    [BbsFact]
    public async Task AnotherHoldersStateDoesNotVerifyThePublishedBase()
    {
        using var secret = Provider.CreateHolderBindingSecret();
        using var other = Provider.CreateHolderBindingCommitment(secret);

        var result = Suite().VerifyHolderBindingBaseProof(PublishedBase(), IssuerKey(), other);

        result.Verified.Should().BeFalse();
        AssertReason(result.ProofResults.Single(), ProofProblemCodes.CryptographicVerificationFailed, "The BBS base proof did not verify.");
        result.ProofResults.Single().HolderBindingProven.Should().BeFalse();
    }

    [BbsFact]
    public async Task DerivationFromThePublishedBaseMatchesTheVectorExceptTheBbsProof()
    {
        using var holder = await W3cHolderAsync();
        var reveal = Suite().DeriveHolderBindingProof(PublishedBase(), Pointers("licenseSelective.json"), PresentationHeader, holder);

        var ours = Derived.Decode(reveal.GetProperty("proof").GetProperty("proofValue").GetString()!);
        var published = Derived.Decode(HB("derivedRevealDocument.json").GetProperty("proof").GetProperty("proofValue").GetString()!);
        ours.Header.Should().Be(0x05);
        ours.Count.Should().Be(6);
        ours.LabelMap.Should().BeEquivalentTo(published.LabelMap, o => o.WithStrictOrdering());
        ours.Mandatory.Should().Equal(published.Mandatory);
        ours.Selective.Should().Equal(published.Selective);
        ours.Ph.Should().Equal(PresentationHeader);
        ours.Length.Should().Be(23UL).And.Be(published.Length);
        ours.BbsProof.Should().NotEqual(published.BbsProof, "the published proof is a draft-02 proof");
        ours.BbsProof.Length.Should().Be(published.BbsProof.Length + 8, "draft-05 frames the same core proof with its 8-byte length");

        var withoutProof = Fx.Mutate(reveal, document => document.Remove("proof"));
        var publishedWithoutProof = Fx.Mutate(HB("derivedRevealDocument.json"), document => document.Remove("proof"));
        JsonNode.DeepEquals(JsonNode.Parse(withoutProof.GetRawText()), JsonNode.Parse(publishedWithoutProof.GetRawText()))
            .Should().BeTrue();
    }

    [BbsFact]
    public async Task ADerivedProofVerifiesOnEveryEntryPointAndProvesHolderBinding()
    {
        using var holder = await W3cHolderAsync();
        var suite = Suite();
        var reveal = suite.DeriveHolderBindingProof(PublishedBase(), Pointers("licenseSelective.json"), PresentationHeader, holder);
        var (proof, unsecured) = Split(reveal);
        var pipeline = Pipeline();
        var required = new ProofVerificationOptions { RequireHolderBinding = true, ExpectedPresentationHeader = PresentationHeader };

        var results = new[]
        {
            suite.VerifyProof(unsecured, proof, IssuerKey()),
            suite.VerifyProofWithPresentationHeader(unsecured, proof, IssuerKey(), PresentationHeader),
            pipeline.Verify(reveal, IssuerKey(), required).ProofResults.Single(),
            (await pipeline.VerifyAsync(reveal, IssuerResolver(), required)).ProofResults.Single(),
        };

        foreach (var result in results)
        {
            result.Verified.Should().BeTrue(string.Join("; ", result.Problems.Select(p => p.Message)));
            result.HolderBindingProven.Should().BeTrue();
            result.PresentationHeader.Should().Equal(PresentationHeader);
        }
    }

    [BbsFact]
    public void ThePublishedDraft02DerivedProofIsRefused()
    {
        // A draft-02 proof has no 8-byte length frame, so it is refused as a malformed proof value; framed as draft-05
        // frames it, the draft-05 verifier refuses its challenge.
        var document = HB("derivedRevealDocument.json");
        var (proof, unsecured) = Split(document);
        var derived = Derived.Decode(proof.ProofValue!);
        var framed = derived with { BbsProof = Reframed([.. new byte[8], .. derived.BbsProof]) };

        AssertReason(Suite().VerifyProof(unsecured, proof, IssuerKey()), null, "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(Pipeline().Verify(document, IssuerKey()).ProofResults.Single(), null,
            "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = framed.Encode() }, IssuerKey()),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS derived proof did not verify.");
    }

    [BbsFact]
    public void TheGrottoDraft05DerivedFixtureVerifies()
    {
        // The W3C HolderBinding reveal with its BBS proof regenerated under draft-05 by an independent implementation,
        // Grotto's Blind BBS at 98bcb8f195fe07ec3b46f26ce4d53df1e317a6fd (fixture PROVENANCE.md).
        var document = Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json");
        var (proof, unsecured) = Split(document);

        var direct = Suite().VerifyProof(unsecured, proof, IssuerKey());
        var piped = Pipeline().Verify(document, IssuerKey(), new ProofVerificationOptions { RequireHolderBinding = true });

        direct.Verified.Should().BeTrue(string.Join("; ", direct.Problems.Select(p => p.Message)));
        direct.HolderBindingProven.Should().BeTrue();
        piped.Verified.Should().BeTrue();

        var tampered = Fx.Mutate(document, d => d["credentialSubject"]!["driversLicense"]!["issuing_country"] = "XX");
        Pipeline().Verify(tampered, IssuerKey()).Verified.Should().BeFalse();
    }

    // ------------------------------------------------------------------ the issue's negative cases

    [BbsFact]
    public async Task DerivationWithAnotherHoldersSecretFails()
    {
        using var other = Provider.CreateHolderBindingSecret();
        using var otherIssuance = Provider.CreateHolderBindingCommitment(other);

        var act = () => Suite().DeriveHolderBindingProof(PublishedBase(), Pointers("licenseSelective.json"), PresentationHeader, otherIssuance);

        act.Should().Throw<ProofGenerationException>().WithMessage("*does not verify with this holder state*");
    }

    [BbsFact]
    public async Task DerivationWithAnotherIssuanceOfTheSameSecretFails()
    {
        using var secret = Provider.CreateHolderBindingSecret();
        using var issued = Provider.CreateHolderBindingCommitment(secret);
        using var sibling = Provider.CreateHolderBindingCommitment(secret);
        var secured = await IssueAsync(issued.CommitmentWithProof);

        Suite().DeriveHolderBindingProof(secured, Pointers("licenseSelective.json"), PresentationHeader, issued)
            .ValueKind.Should().Be(JsonValueKind.Object, "the matching issuance state derives");
        var act = () => Suite().DeriveHolderBindingProof(secured, Pointers("licenseSelective.json"), PresentationHeader, sibling);

        act.Should().Throw<ProofGenerationException>().WithMessage("*does not verify with this holder state*");
    }

    [BbsFact]
    public async Task RequiringHolderBindingRefusesABaselineProof()
    {
        var baseline = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(baseline);
        var key = BaselineKey(proof);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var required = new ProofVerificationOptions { RequireHolderBinding = true };

        var control = pipeline.Verify(baseline, key);
        control.Verified.Should().BeTrue("the baseline proof verifies when holder binding is not required");
        control.ProofResults.Single().HolderBindingProven.Should().BeFalse();
        new Bbs2023Cryptosuite().VerifyProof(unsecured, proof, key).HolderBindingProven.Should().BeFalse();

        var resolver = Fx.SingleMethodResolver(proof.VerificationMethod!, MultikeyOf(proof.VerificationMethod!));
        foreach (var result in new[]
        {
            pipeline.Verify(baseline, key, required),
            await pipeline.VerifyAsync(baseline, resolver, required),
        })
        {
            result.Verified.Should().BeFalse();
            AssertReason(result.ProofResults.Single(), ProofProblemCodes.HolderBindingRequired, "The proof does not prove holder binding.");
        }
    }

    [BbsFact]
    public async Task AHolderBindingProofRewrittenToTheBaselineHeaderFails()
    {
        var reveal = await DeriveFromPublishedAsync();
        var (proof, unsecured) = Split(reveal);
        var derived = Derived.Decode(proof.ProofValue!);

        // As is, the framed proof is not a baseline BBS proof's length; with its frame removed it reaches the baseline
        // verifier, which refuses it.
        var rewritten = derived with { Header = 0x03, Length = null };
        var unframed = rewritten with { BbsProof = derived.BbsProof[8..] };

        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = rewritten.Encode() }, IssuerKey()),
            null, "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = unframed.Encode() }, IssuerKey()),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS derived proof did not verify.");
    }

    [BbsFact]
    public void ABaselineProofRewrittenToTheHolderBindingHeaderFails()
    {
        var (proof, unsecured) = Split(Vector("derivedRevealDocument.json"));
        var derived = Derived.Decode(proof.ProofValue!);
        var rewritten = derived with { Header = 0x05, Length = (ulong)(derived.Selective.Length + (derived.BbsProof.Length - 272) / 32) };

        var result = new Bbs2023Cryptosuite().VerifyProof(unsecured, proof with { ProofValue = rewritten.Encode() }, BaselineKey(proof));

        AssertReason(result, null, "The proofValue is not a valid bbs-2023 derived proof.");
    }

    // ------------------------------------------------------------------ the derived proof value's own checks

    public static TheoryData<string> WireMutations => new()
    {
        "length+1", "length-1", "five components", "seven components", "frame value", "short proof", "unaligned proof",
        "selective index at length", "negative length",
    };

    [BbsTheory]
    [MemberData(nameof(WireMutations))]
    public async Task AMalformedHolderBindingProofValueIsRefusedBeforeTheBbsVerifier(string mutation)
    {
        var reveal = await DeriveFromPublishedAsync();
        var (proof, unsecured) = Split(reveal);
        var derived = Derived.Decode(proof.ProofValue!);
        var suite = Suite();

        // Positive control: the same value, decoded and re-encoded, verifies.
        suite.VerifyProof(unsecured, proof with { ProofValue = derived.Encode() }, IssuerKey()).Verified.Should().BeTrue();

        var mutated = mutation switch
        {
            "length+1" => derived with { Length = derived.Length + 1 },
            "length-1" => derived with { Length = derived.Length - 1 },
            "five components" => derived with { Length = null },
            "seven components" => derived with { Extra = true },
            "frame value" => derived with { BbsProof = Reframe(derived.BbsProof, (ulong)derived.BbsProof.Length) },
            "short proof" => derived with { BbsProof = Reframed(derived.BbsProof[..343]), Length = (ulong)derived.Selective.Length },
            "unaligned proof" => derived with { BbsProof = Reframed([.. derived.BbsProof, 0]) },
            "selective index at length" => derived with
            {
                Selective = [.. derived.Selective[..^1], (int)derived.Length!.Value],
            },
            "negative length" => derived with { NegativeLength = true },
            _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
        };

        var result = suite.VerifyProof(unsecured, proof with { ProofValue = mutated.Encode() }, IssuerKey());

        AssertReason(result, null, "The proofValue is not a valid bbs-2023 derived proof.");
        Bbs2023Cryptosuite.TryGetProofMetadata(mutated.Encode(), out _).Should().BeFalse();
    }

    // ------------------------------------------------------------------ one CBOR encoding per value (RFC 8949 §4.2.1)

    // Every rewrite of one item of the proof value (Bbs2023DeterministicEncodingTests) is refused by every holder-binding
    // entry point, with the result it gives any malformed proof value.
    [BbsFact]
    public async Task TheHolderBaseVerifiersAndDerivationRefuseEveryVariantOfAHolderBindingBase()
    {
        using var holder = await W3cHolderAsync();
        var suite = Suite();
        var selective = Pointers("licenseSelective.json");

        suite.VerifyHolderBindingBaseProof(PublishedBase(), IssuerKey(), holder).Verified.Should().BeTrue();
        (await suite.VerifyHolderBindingBaseProofAsync(PublishedBase(), IssuerResolver(), holder)).Verified.Should().BeTrue();
        suite.DeriveHolderBindingProof(PublishedBase(), selective, PresentationHeader, holder).ValueKind.Should().Be(JsonValueKind.Object);

        foreach (var variant in CborEncodingVariants.Of(PublishedProofValue()))
        {
            var changed = CborEncodingVariants.WithProofValue(PublishedBase(), variant.ProofValue);
            Bbs2023DeterministicEncodingTests.AssertMalformed(
                suite.VerifyHolderBindingBaseProof(changed, IssuerKey(), holder), Bbs2023DeterministicEncodingTests.BaseMessage, variant);
            Bbs2023DeterministicEncodingTests.AssertMalformed(
                await suite.VerifyHolderBindingBaseProofAsync(changed, IssuerResolver(), holder),
                Bbs2023DeterministicEncodingTests.BaseMessage, variant);
            FluentActions.Invoking(() => suite.DeriveHolderBindingProof(changed, selective, PresentationHeader, holder))
                .Should().Throw<ProofGenerationException>(variant.ToString()).WithMessage(Bbs2023DeterministicEncodingTests.DeriveMessage);
        }
    }

    [BbsFact]
    public async Task TheDerivedVerifiersRefuseEveryVariantOfAHolderBindingReveal()
    {
        var document = Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json");
        var (proof, unsecured) = Split(document);
        var header = Derived.Decode(proof.ProofValue!).Ph;
        var suite = Suite();
        var pipeline = Pipeline();
        const string message = Bbs2023DeterministicEncodingTests.DerivedMessage;

        suite.VerifyProof(unsecured, proof, IssuerKey()).Verified.Should().BeTrue();
        suite.VerifyProofWithPresentationHeader(unsecured, proof, IssuerKey(), header).Verified.Should().BeTrue();
        pipeline.Verify(document, IssuerKey()).Verified.Should().BeTrue();
        (await pipeline.VerifyAsync(document, IssuerResolver())).Verified.Should().BeTrue();

        foreach (var variant in CborEncodingVariants.Of(proof.ProofValue!))
        {
            var changed = proof with { ProofValue = variant.ProofValue };
            var changedDocument = CborEncodingVariants.WithProofValue(document, variant.ProofValue);
            Bbs2023DeterministicEncodingTests.AssertMalformed(suite.VerifyProof(unsecured, changed, IssuerKey()), message, variant);
            Bbs2023DeterministicEncodingTests.AssertMalformed(
                suite.VerifyProofWithPresentationHeader(unsecured, changed, IssuerKey(), header), message, variant);
            Bbs2023DeterministicEncodingTests.AssertMalformed(pipeline.Verify(changedDocument, IssuerKey()), message, variant);
            Bbs2023DeterministicEncodingTests.AssertMalformed(await pipeline.VerifyAsync(changedDocument, IssuerResolver()), message, variant);
        }
    }

    // Index lists out of ascending order, and a label map with a label the reveal does not use (Bbs2023DerivedComponentsTests).
    [BbsFact]
    public async Task TheDerivedVerifiersRefuseHolderBindingIndexesOutOfOrderAndUnusedLabels()
    {
        var document = Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json");
        var (proof, unsecured) = Split(document);
        var header = Derived.Decode(proof.ProofValue!).Ph;
        var suite = Suite();
        var pipeline = Pipeline();

        suite.VerifyProof(unsecured, proof, IssuerKey()).Verified.Should().BeTrue();

        var variants = DerivedComponentVariants.Of(proof.ProofValue!).ToList();
        variants.Select(v => v.Message).Distinct().Should().BeEquivalentTo(DerivedComponentVariants.MessagesFor(proof.ProofValue!));
        foreach (var (name, proofValue, message) in variants)
        {
            var changed = proof with { ProofValue = proofValue };
            var changedDocument = CborEncodingVariants.WithProofValue(document, proofValue);
            Bbs2023Cryptosuite.TryGetProofMetadata(proofValue, out _).Should().BeTrue(name);
            AssertComponentRefusal(suite.VerifyProof(unsecured, changed, IssuerKey()), message, name);
            AssertComponentRefusal(suite.VerifyProofWithPresentationHeader(unsecured, changed, IssuerKey(), header), message, name);
            AssertComponentRefusal(pipeline.Verify(changedDocument, IssuerKey()).ProofResults.Single(), message, name);
            AssertComponentRefusal((await pipeline.VerifyAsync(changedDocument, IssuerResolver())).ProofResults.Single(), message, name);
        }

        static void AssertComponentRefusal(ProofVerificationResult result, string message, string because)
        {
            result.Verified.Should().BeFalse(because);
            var problem = result.Problems.Should().ContainSingle(because).Which;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError, because);
            problem.Message.Should().Be(message, because);
            problem.Reason.Should().BeNull(because);
        }
    }

    [BbsFact]
    public async Task TheHolderBindingProofsThisLibraryMakesAreDeterministic()
    {
        var issued = await IssueAsync(W3cCommitment());
        var reveal = await DeriveFromPublishedAsync();

        foreach (var proofValue in new[] { CborEncodingVariants.ProofValueOf(issued), CborEncodingVariants.ProofValueOf(reveal) })
        {
            CborItem.IsDeterministic(CborEncodingVariants.Decode(proofValue).AsSpan(3)).Should().BeTrue();
            Bbs2023Cryptosuite.TryGetProofMetadata(proofValue, out _).Should().BeTrue();
        }

        var (proof, unsecured) = Split(reveal);
        Suite().VerifyProof(unsecured, proof, IssuerKey()).Verified.Should().BeTrue();
    }

    // ------------------------------------------------------------------ classification (Decision 8)

    public static TheoryData<string, string?> DerivedVerifierHeaders => new()
    {
        { "baseline base", ProofProblemCodes.UnexpectedProofKind },
        { "holder-binding base", ProofProblemCodes.UnexpectedProofKind },
        // Issue #74 implements the pseudonym headers: their base proofs are the other kind, and these placeholder
        // derived payloads are malformed.
        { "0x06", ProofProblemCodes.UnexpectedProofKind },
        { "0x07", null },
        { "0x08", ProofProblemCodes.UnexpectedProofKind },
        { "0x09", null },
    };

    [BbsTheory]
    [MemberData(nameof(DerivedVerifierHeaders))]
    public void TheDerivedVerifierClassifiesHeaders(string value, string? reason)
    {
        var (proof, unsecured) = Split(HB("derivedRevealDocument.json"));
        var proofValue = ProofValueOf(value);
        var document = Fx.Mutate(HB("derivedRevealDocument.json"), d => d["proof"]!["proofValue"] = proofValue);

        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = proofValue }, IssuerKey()), reason,
            "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(Pipeline().Verify(document, IssuerKey()).ProofResults.Single(), reason,
            "The proofValue is not a valid bbs-2023 derived proof.");
    }

    public static TheoryData<string, bool, string?> BaseVerifierHeaders => new()
    {
        { "holder-binding base", false, ProofProblemCodes.UnexpectedBbsFeature },
        { "baseline base", true, ProofProblemCodes.UnexpectedBbsFeature },
        { "baseline derived", false, ProofProblemCodes.UnexpectedProofKind },
        { "baseline derived", true, ProofProblemCodes.UnexpectedProofKind },
        { "holder-binding derived", false, ProofProblemCodes.UnexpectedProofKind },
        { "holder-binding derived", true, ProofProblemCodes.UnexpectedProofKind },
        // Issue #74: a pseudonym base proof is another supported feature for both verifiers.
        { "0x06", false, ProofProblemCodes.UnexpectedBbsFeature },
        { "0x08", true, ProofProblemCodes.UnexpectedBbsFeature },
    };

    [BbsTheory]
    [MemberData(nameof(BaseVerifierHeaders))]
    public async Task TheBaseVerifiersClassifyHeaders(string value, bool holderBinding, string? reason)
    {
        var document = Fx.Mutate(PublishedBase(), d => d["proof"]!["proofValue"] = ProofValueOf(value));
        using var holder = await W3cHolderAsync();
        var suite = Suite();

        var results = holderBinding
            ? new[]
            {
                suite.VerifyHolderBindingBaseProof(document, IssuerKey(), holder),
                await suite.VerifyHolderBindingBaseProofAsync(document, IssuerResolver(), holder),
            }
            : new[] { suite.VerifyBaseProof(document, IssuerKey()), await suite.VerifyBaseProofAsync(document, IssuerResolver()) };

        foreach (var result in results)
        {
            result.Verified.Should().BeFalse();
            AssertReason(result.ProofResults.Single(), reason, "The proofValue is not a valid bbs-2023 base proof.");
        }
    }

    [BbsFact]
    public void BaselineDerivationRefusesAHolderBindingBaseAndNamesTheMethod()
    {
        var act = () => Suite().DeriveProof(PublishedBase(), Pointers("licenseSelective.json"), PresentationHeader);

        act.Should().Throw<ProofGenerationException>().WithMessage("*derive with DeriveHolderBindingProof*");
    }

    [BbsFact]
    public async Task HolderBindingDerivationRefusesABaselineBaseAndNamesTheMethod()
    {
        using var holder = await W3cHolderAsync();
        var act = () => new Bbs2023Cryptosuite().DeriveHolderBindingProof(Vector("addSignedSDBase.json"), [], PresentationHeader, holder);

        act.Should().Throw<ProofGenerationException>().WithMessage("*derive with DeriveProof or DeriveProofById*");
    }

    [BbsTheory]
    [InlineData("baseline base", Bbs2023ProofKind.Base, Bbs2023Feature.Baseline)]
    [InlineData("baseline derived", Bbs2023ProofKind.Derived, Bbs2023Feature.Baseline)]
    [InlineData("holder-binding base", Bbs2023ProofKind.Base, Bbs2023Feature.HolderBinding)]
    [InlineData("holder-binding derived", Bbs2023ProofKind.Derived, Bbs2023Feature.HolderBinding)]
    public void MetadataReportsTheFeature(string value, Bbs2023ProofKind kind, Bbs2023Feature feature)
    {
        Bbs2023Cryptosuite.TryGetProofMetadata(ProofValueOf(value), out var metadata).Should().BeTrue();

        metadata!.Kind.Should().Be(kind);
        metadata.Feature.Should().Be(feature);
        if (value == "holder-binding base")
        {
            metadata.MandatoryPointers.Should().Equal("/issuer", "/expirationDate");
        }
    }

    // ------------------------------------------------------------------ issuance inputs

    [BbsTheory]
    [InlineData(0)]
    [InlineData(143)]
    [InlineData(145)]
    [InlineData(-1)]
    public async Task IssuanceRefusesAnInvalidCommitmentBeforeTheStoreIsCalled(int length)
    {
        var commitment = length < 0 ? Tampered(W3cCommitment()) : new byte[length];
        var (sk, hmac) = KeyMaterial();
        var (store, info) = await StoreWithVectorKeyAsync();

        var raw = () => Suite().CreateHolderBindingBaseProofAsync(License(), LicenseOptions(), sk, hmac, Pointers("licenseMandatory.json"), commitment);
        var stored = () => Suite().CreateHolderBindingBaseProofAsync(
            License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, Pointers("licenseMandatory.json"), commitment);

        var expected = length < 0 ? "*not a valid Blind BBS draft-05 holder-binding commitment*" : "*must be 144 bytes*";
        await raw.Should().ThrowAsync<ProofGenerationException>().WithMessage(expected);
        await stored.Should().ThrowAsync<ProofGenerationException>().WithMessage(expected);
        store.Calls.Should().BeEmpty();
    }

    [BbsTheory]
    [InlineData(79)]
    [InlineData(0)]
    public async Task KeyStoreIssuanceRefusesASignatureOfTheWrongLength(int length)
    {
        var (store, info) = await StoreWithVectorKeyAsync();
        store.TamperBlindSignature = (_, signature) => length == 0 ? null : signature[..length];
        var (_, hmac) = KeyMaterial();

        var act = () => Suite().CreateHolderBindingBaseProofAsync(
            License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, Pointers("licenseMandatory.json"), W3cCommitment());

        await act.Should().ThrowAsync<ProofGenerationException>().WithMessage($"*blind BBS signature of {length} bytes, not 80*");
    }

    // PR #104 review 6404327216 (P2): the proofValue's size depends only on inputs known before the store is called (the
    // signature and the public key have fixed widths), so an oversized proof is refused before the store signs. With
    // the W3C license, 98,267 copies of "/issuer" give a 1,048,568-character proofValue and 98,268 exceed 1,048,576.
    [BbsTheory]
    [InlineData(false, 98_268)]
    [InlineData(true, 98_268)]
    [InlineData(false, 98_267)]
    [InlineData(true, 98_267)]
    public async Task KeyStoreIssuanceRefusesAnOversizedProofBeforeTheStoreIsCalled(bool holderBinding, int pointerCount)
    {
        var (store, info) = await StoreWithVectorKeyAsync();
        var (_, hmac) = KeyMaterial();
        var pointers = Enumerable.Repeat("/issuer", pointerCount).ToArray();
        var suite = Suite();

        Task<DataIntegrityProof> Issue() => holderBinding
            ? suite.CreateHolderBindingBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, pointers, W3cCommitment())
            : suite.CreateBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, pointers);

        if (pointerCount > 98_267)
        {
            await ((Func<Task>)Issue).Should().ThrowAsync<ProofGenerationException>()
                .WithMessage("The bbs-2023 proofValue would exceed 1048576 characters.");
            store.Calls.Should().BeEmpty();
            return;
        }

        var proof = await Issue();
        proof.ProofValue!.Length.Should().Be(1_048_568);
        store.Calls.Should().Equal("GetInfoAsync(alias, instanceId)",
            holderBinding ? nameof(ICapableKeyStore.SignBbsBlindAsync) : nameof(ICapableKeyStore.SignBbsAsync));
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RawKeyIssuanceRefusesAnOversizedProofBeforeSigning(bool holderBinding)
    {
        // A provider that counts every BBS call and throws: the size refusal must come first (adversarial pass 3).
        var provider = new FakeHolderBindingProvider(available: true, holderBinding: true);
        var (sk, hmac) = KeyMaterial();
        var pointers = Enumerable.Repeat("/issuer", 98_268).ToArray();
        var suite = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), provider);

        Func<Task> issue = holderBinding
            ? () => suite.CreateHolderBindingBaseProofAsync(License(), LicenseOptions(), sk, hmac, pointers, W3cCommitment())
            : () => suite.CreateBaseProofAsync(License(), LicenseOptions(), sk, hmac, pointers);

        await issue.Should().ThrowAsync<ProofGenerationException>().WithMessage("The bbs-2023 proofValue would exceed 1048576 characters.");
        provider.Calls.Should().Be(0);
    }

    [BbsFact]
    public async Task AWrongStoreSignatureIsCaughtByTheHoldersBaseVerification()
    {
        // The issuer cannot verify a blind signature with NetCrypto 2.0.0 (documented); the holder can.
        using var secret = Provider.CreateHolderBindingSecret();
        using var issuance = Provider.CreateHolderBindingCommitment(secret);
        using var other = Provider.CreateHolderBindingCommitment(secret);
        var (store, info) = await StoreWithVectorKeyAsync();
        store.TamperBlindSignature = (request, _) =>
        {
            var (sk, _) = KeyMaterial();
            return Provider.SignHolderBinding(sk, other.CommitmentWithProof, request.Messages.Select(m => m.ToArray()).ToList(), request.Header.Span);
        };
        var (_, hmac) = KeyMaterial();

        var proof = await Suite().CreateHolderBindingBaseProofAsync(
            License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, Pointers("licenseMandatory.json"), issuance.CommitmentWithProof);
        var secured = Embed(License(), proof);

        AssertReason(Suite().VerifyHolderBindingBaseProof(secured, IssuerKey(), issuance).ProofResults.Single(),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS base proof did not verify.");
    }

    [BbsFact]
    public void TheProfileCapIsTheNumberOfNonMandatoryStatements()
    {
        var accept = () => Bbs2023Cryptosuite.RequireHolderBindingMessageCount(Bbs2023Cryptosuite.HolderBindingMaxMessages);
        var refuse = () => Bbs2023Cryptosuite.RequireHolderBindingMessageCount(Bbs2023Cryptosuite.HolderBindingMaxMessages + 1);

        accept.Should().NotThrow();
        refuse.Should().Throw<ProofGenerationException>().WithMessage("*at most 4096 non-mandatory statements; the document has 4097*");
    }

    [BbsFact]
    public async Task IssuanceOverTheProfileCapIsRefused()
    {
        var document = new JsonObject { ["@context"] = new JsonObject { ["@vocab"] = "https://example.org/" }, ["id"] = "urn:example:subject" };
        // "id" is an ordinary property under this context, so the document has 4,097 statements.
        for (var i = 0; i < Bbs2023Cryptosuite.HolderBindingMaxMessages; i++)
        {
            document["p" + i] = "v";
        }

        var (sk, hmac) = KeyMaterial();
        var options = LicenseOptions();
        var act = () => new Bbs2023Cryptosuite().CreateHolderBindingBaseProofAsync(
            JsonSerializer.SerializeToElement(document), options, sk, hmac, [], W3cCommitment());

        await act.Should().ThrowAsync<ProofGenerationException>().WithMessage("*the document has 4097*");
    }

    // ------------------------------------------------------------------ holder state

    [BbsFact]
    public async Task AFreshHolderIssuesVerifiesDerivesAndPresents()
    {
        using var secret = Provider.CreateHolderBindingSecret();
        using var issuance = Provider.CreateHolderBindingCommitment(secret);
        var secured = await IssueAsync(issuance.CommitmentWithProof);
        var suite = Suite();

        suite.VerifyHolderBindingBaseProof(secured, IssuerKey(), issuance).Verified.Should().BeTrue();
        var reveal = suite.DeriveHolderBindingProof(secured, ["/credentialSubject/driversLicense/document_number"], ReadOnlyMemory<byte>.Empty, issuance);

        var result = Pipeline().Verify(reveal, IssuerKey(), new ProofVerificationOptions { RequireHolderBinding = true });
        result.Verified.Should().BeTrue();
        result.ProofResults.Single().PresentationHeader.Should().BeEmpty();
    }

    [BbsFact]
    public async Task ADurableCustodyHandleReopenedAfterIssuanceDerives()
    {
        using var stateStore = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(stateStore);
        var holder = await custody.CreateHolderBindingSecretAsync();
        BbsHolderBindingIssuanceReference reference;
        byte[] commitment;
        using (var created = await custody.CreateHolderBindingCommitmentAsync(holder))
        {
            reference = created.Reference;
            commitment = created.CommitmentWithProof;
        }

        var secured = await IssueAsync(commitment);
        using var reopened = await custody.OpenHolderBindingCommitmentAsync(holder, reference);

        Suite().VerifyHolderBindingBaseProof(secured, IssuerKey(), reopened).Verified.Should().BeTrue();
        var reveal = Suite().DeriveHolderBindingProof(secured, Pointers("licenseSelective.json"), PresentationHeader, reopened);
        Pipeline().Verify(reveal, IssuerKey()).Verified.Should().BeTrue();
    }

    [BbsFact]
    public async Task ADisposedHolderHandleThrowsObjectDisposedException()
    {
        var holder = await W3cHolderAsync();
        holder.Dispose();
        var suite = Suite();

        var derive = () => suite.DeriveHolderBindingProof(PublishedBase(), Pointers("licenseSelective.json"), PresentationHeader, holder);
        var verify = () => suite.VerifyHolderBindingBaseProof(PublishedBase(), IssuerKey(), holder);
        var verifyAsync = () => suite.VerifyHolderBindingBaseProofAsync(PublishedBase(), IssuerResolver(), holder);

        derive.Should().Throw<ObjectDisposedException>();
        verify.Should().Throw<ObjectDisposedException>();
        await verifyAsync.Should().ThrowAsync<ObjectDisposedException>();
    }

    [BbsFact]
    public async Task AHolderHandleFromAnotherImplementationThrowsArgumentException()
    {
        var foreign = Substitute.For<IBbsHolderBindingCommitment>();
        foreign.CommitmentWithProof.Returns(W3cCommitment());
        var suite = Suite();

        var derive = () => suite.DeriveHolderBindingProof(PublishedBase(), Pointers("licenseSelective.json"), PresentationHeader, foreign);
        var verify = () => suite.VerifyHolderBindingBaseProof(PublishedBase(), IssuerKey(), foreign);
        var verifyAsync = () => suite.VerifyHolderBindingBaseProofAsync(PublishedBase(), IssuerResolver(), foreign);

        derive.Should().Throw<ArgumentException>().Which.Should().NotBeOfType<ArgumentNullException>();
        verify.Should().Throw<ArgumentException>();
        await verifyAsync.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public void NullArgumentsThrowArgumentNullException()
    {
        var suite = new Bbs2023Cryptosuite();
        var key = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Convert.FromHexString(Vector("BBSKeyMaterial.json").GetProperty("publicKeyHex").GetString()!));

        ((Action)(() => suite.DeriveHolderBindingProof(default, [], default, null!))).Should().Throw<ArgumentNullException>();
        ((Action)(() => suite.DeriveHolderBindingProof(default, null!, default, Substitute.For<IBbsHolderBindingCommitment>())))
            .Should().Throw<ArgumentNullException>();
        ((Action)(() => suite.VerifyHolderBindingBaseProof(default, key, null!))).Should().Throw<ArgumentNullException>();
        ((Action)(() => suite.VerifyHolderBindingBaseProofAsync(default, Substitute.For<IVerificationMethodResolver>(), null!)))
            .Should().Throw<ArgumentNullException>();
    }

    // ------------------------------------------------------------------ composition

    [BbsFact]
    public async Task MandatoryOnlyAndAllMandatoryDisclosuresVerify()
    {
        using var secret = Provider.CreateHolderBindingSecret();
        using var issuance = Provider.CreateHolderBindingCommitment(secret);
        var suite = Suite();
        var (sk, hmac) = KeyMaterial();

        var secured = await IssueAsync(issuance.CommitmentWithProof);
        var mandatoryOnly = suite.DeriveHolderBindingProof(secured, [], PresentationHeader, issuance);

        var allMandatory = Embed(License(), await suite.CreateHolderBindingBaseProofAsync(
            License(), LicenseOptions(), sk, hmac, [""], issuance.CommitmentWithProof));
        var whole = suite.DeriveHolderBindingProof(allMandatory, [], PresentationHeader, issuance);

        foreach (var reveal in new[] { mandatoryOnly, whole })
        {
            var result = Pipeline().Verify(reveal, IssuerKey(), new ProofVerificationOptions { RequireHolderBinding = true });
            result.Verified.Should().BeTrue();
        }

        Derived.Decode(whole.GetProperty("proof").GetProperty("proofValue").GetString()!).Length.Should().Be(0UL);
    }

    [BbsFact]
    public async Task EachDerivationSelectsItsOwnFeaturesBaseFromAProofSet()
    {
        using var secret = Provider.CreateHolderBindingSecret();
        using var issuance = Provider.CreateHolderBindingCommitment(secret);
        var suite = Suite();
        var (sk, hmac) = KeyMaterial();
        var baseline = await suite.CreateBaseProofAsync(License(), LicenseOptions() with { Id = "urn:proof:baseline" }, sk, hmac,
            Pointers("licenseMandatory.json"));
        var bound = await suite.CreateHolderBindingBaseProofAsync(License(), LicenseOptions() with { Id = "urn:proof:bound" }, sk, hmac,
            Pointers("licenseMandatory.json"), issuance.CommitmentWithProof);
        var set = Fx.Mutate(License(), d => d["proof"] = new JsonArray(
            JsonSerializer.SerializeToNode(baseline, DataProofsJsonOptions.Default),
            JsonSerializer.SerializeToNode(bound, DataProofsJsonOptions.Default)));

        var fromBaseline = suite.DeriveProof(set, [], PresentationHeader);
        var fromBound = suite.DeriveHolderBindingProof(set, [], PresentationHeader, issuance);
        var fromBoundById = suite.DeriveHolderBindingProof(set, [], PresentationHeader, issuance, "urn:proof:bound");

        fromBaseline.GetProperty("proof").GetProperty("id").GetString().Should().Be("urn:proof:baseline");
        Pipeline().Verify(fromBaseline, IssuerKey()).ProofResults.Single().HolderBindingProven.Should().BeFalse();
        foreach (var reveal in new[] { fromBound, fromBoundById })
        {
            reveal.GetProperty("proof").GetProperty("id").GetString().Should().Be("urn:proof:bound");
            Pipeline().Verify(reveal, IssuerKey()).ProofResults.Single().HolderBindingProven.Should().BeTrue();
        }

        var missing = () => suite.DeriveHolderBindingProof(set, [], PresentationHeader, issuance, "urn:proof:baseline");
        missing.Should().Throw<ProofGenerationException>();
    }

    [BbsTheory]
    [InlineData(23, true)]
    [InlineData(22, false)]
    public async Task TheConfiguredMessageLimitCountsIssuerMessages(int limit, bool verifies)
    {
        var reveal = await DeriveFromPublishedAsync();
        var (proof, unsecured) = Split(reveal);
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(limit, new RdfcDocumentCanonicalizer(new VdlLoader()));
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);

        var direct = suite.VerifyProof(unsecured, proof, IssuerKey());
        var piped = new DataIntegrityProofPipeline(registry).Verify(reveal, IssuerKey()).ProofResults.Single();

        foreach (var result in new[] { direct, piped })
        {
            result.Verified.Should().Be(verifies);
            if (!verifies)
            {
                result.Problems.Single().Message.Should().Be(
                    "The BBS derived proof has a message count of 23, exceeding the verification limit of 22.");
            }
        }
    }

    [BbsTheory]
    [InlineData(10_000)]
    [InlineData(int.MaxValue)]
    public async Task TheProfileCapBoundsAConfiguredLimitAboveIt(int limit)
    {
        // A proof shaped as 5,000 issuer messages: the configured limit allows it, the profile's 4,096 does not, and the
        // reported limit is the one that applies (adversarial pass 1).
        var reveal = await DeriveFromPublishedAsync();
        var (proof, unsecured) = Split(reveal);
        var derived = Derived.Decode(proof.ProofValue!);
        var undisclosed = 5_000 - derived.Selective.Length;
        var shaped = derived with { BbsProof = Reframed(new byte[344 + 32 * undisclosed]), Length = 5_000 };
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(limit, new RdfcDocumentCanonicalizer(new VdlLoader()));

        var result = suite.VerifyProof(unsecured, proof with { ProofValue = shaped.Encode() }, IssuerKey());

        AssertReason(result, null, "The BBS derived proof has a message count of 5000, exceeding the verification limit of 4096.");
    }

    [BbsFact]
    public void HolderBaseVerificationOverTheProfileCapReportsTheCap()
    {
        // The count is known only after the document is transformed; it is reported before the signature check.
        var document = new JsonObject
        {
            ["@context"] = new JsonArray(LicenseContext()[0]!.DeepClone(), LicenseContext()[1]!.DeepClone(),
                new JsonObject { ["@vocab"] = "https://example.org/" }),
            ["issuer"] = "did:example:issuer",
            ["expirationDate"] = "2028-11-15T12:00:00-06:00",
        };
        // The mandatory pointers of the published proof select issuer and expirationDate; the rest are 4,097.
        for (var i = 0; i <= Bbs2023Cryptosuite.HolderBindingMaxMessages; i++)
        {
            document["p" + i] = "v";
        }

        document["proof"] = JsonSerializer.SerializeToNode(PublishedBase().GetProperty("proof"));
        using var holder = Provider.CreateHolderBindingCommitment(Provider.CreateHolderBindingSecret());

        var result = Suite().VerifyHolderBindingBaseProof(JsonSerializer.SerializeToElement(document), IssuerKey(), holder);

        result.ProofResults.Single().Problems.Single().Message.Should().Be(
            "Anonymous holder binding supports at most 4096 non-mandatory statements; the document has 4097.");
    }

    [BbsFact]
    public async Task AProviderReportingHolderBindingUnavailableFailsTheProofOnEveryEntryPoint()
    {
        // NetCrypto's own shape on a native library without the holder-binding exports (adversarial pass 2).
        var provider = new FakeHolderBindingProvider(available: true, holderBinding: false);
        var verifier = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), provider);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(verifier);
        var pipeline = new DataIntegrityProofPipeline(registry);
        var fixture = Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json");
        var (proof, unsecured) = Split(fixture);

        verifier.IsHolderBindingAvailable.Should().BeFalse();
        foreach (var result in new[]
        {
            verifier.VerifyProof(unsecured, proof, IssuerKey()),
            verifier.VerifyProofWithPresentationHeader(unsecured, proof, IssuerKey(), PresentationHeader),
            pipeline.Verify(fixture, IssuerKey()).ProofResults.Single(),
            (await pipeline.VerifyAsync(fixture, IssuerResolver())).ProofResults.Single(),
        })
        {
            AssertReason(result, ProofProblemCodes.UnsupportedBbsFeature,
                "This host's BBS library does not provide Blind BBS holder binding, so the derived proof cannot be verified here.");
        }

        provider.HolderBindingCalls.Should().Be(0);
    }

    [Fact]
    public void WithoutAnyBbsLibraryAHolderBindingProofStillThrowsTheCapabilityException()
    {
        var absent = new FakeHolderBindingProvider(available: false, holderBinding: false);
        var verifier = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), absent);
        var (proof, unsecured) = Split(Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json"));

        var act = () => verifier.VerifyProof(unsecured, proof, IssuerKey());

        act.Should().Throw<BbsUnavailableException>();
    }

    [BbsFact]
    public async Task TheProfileCapDoesNotLimitBaselineProofs()
    {
        // Baseline derived proofs keep the configured limit; the 4,096 cap is the holder-binding profile's alone.
        var (proof, unsecured) = Split(Vector("derivedRevealDocument.json"));
        var derived = Derived.Decode(proof.ProofValue!);
        var shaped = derived with { BbsProof = new byte[272 + 32 * (5_000 - derived.Selective.Length)] };
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(10_000);

        var result = suite.VerifyProof(unsecured, proof with { ProofValue = shaped.Encode() }, BaselineKey(proof));

        result.Verified.Should().BeFalse();
        result.Problems.Single().Message.Should().NotContain("exceeding the verification limit");

        // Baseline base verification has no cap: a base proof over 4,097 non-mandatory statements verifies.
        var document = new JsonObject
        {
            ["@context"] = new JsonArray(LicenseContext()[0]!.DeepClone(), LicenseContext()[1]!.DeepClone(),
                new JsonObject { ["@vocab"] = "https://example.org/" }),
        };
        for (var i = 0; i <= Bbs2023Cryptosuite.HolderBindingMaxMessages; i++)
        {
            document["p" + i] = "v";
        }

        var unsigned = JsonSerializer.SerializeToElement(document);
        var (sk, hmac) = KeyMaterial();
        var baseProof = await new Bbs2023Cryptosuite().CreateBaseProofAsync(unsigned, LicenseOptions(), sk, hmac, []);
        new Bbs2023Cryptosuite().VerifyBaseProof(Embed(unsigned, baseProof), IssuerKey()).Verified.Should().BeTrue();
    }

    [BbsFact]
    public void HolderBindingIsAvailableWithTheNativeLibrary() => new Bbs2023Cryptosuite().IsHolderBindingAvailable.Should().BeTrue();

    [Fact]
    public async Task AProviderWithoutHolderBindingReportsItAndRefusesTheFeature()
    {
        var plain = Substitute.For<IBbsCryptoProvider>();
        plain.IsAvailable.Returns(true);
        var suite = new Bbs2023Cryptosuite(null, plain);
        var (sk, hmac) = KeyMaterial();
        var (store, info) = await StoreWithVectorKeyAsync();

        suite.IsHolderBindingAvailable.Should().BeFalse();

        // A hostile holder-binding proof gets a failed result, not this host's capability exception (adversarial pass 1).
        var fixture = Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json");
        var (proof, unsecured) = Split(fixture);
        var verifier = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), plain);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(verifier);
        foreach (var result in new[]
        {
            verifier.VerifyProof(unsecured, proof, IssuerKey()),
            new DataIntegrityProofPipeline(registry).Verify(fixture, IssuerKey()).ProofResults.Single(),
        })
        {
            AssertReason(result, ProofProblemCodes.UnsupportedBbsFeature,
                "This host's BBS library does not provide Blind BBS holder binding, so the derived proof cannot be verified here.");
        }

        var stored = () => suite.CreateHolderBindingBaseProofAsync(
            License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, Pointers("licenseMandatory.json"), W3cCommitment());
        await stored.Should().ThrowAsync<BbsUnavailableException>();
        store.Calls.Should().BeEmpty();
    }

    // ------------------------------------------------------------------ helpers

    private const string Alias = "issuer";

    private static JsonElement Vector(params string[] path) => Fx.Json(["w3c", "vc-di-bbs", "TestVectors", .. path]);

    private static JsonElement HB(string name) => Vector("HolderBinding", name);

    private static string[] Pointers(string name)
        => Vector("FeatureInputs", name).EnumerateArray().Select(pointer => pointer.GetString()!).ToArray();

    private static JsonElement License() => Vector("FeatureInputs", "license.json");

    private static JsonArray LicenseContext() => (JsonArray)JsonNode.Parse(License().GetProperty("@context").GetRawText())!;

    private static JsonElement PublishedBase() => HB("addSignedSDBase.json");

    private static string PublishedProofValue() => PublishedBase().GetProperty("proof").GetProperty("proofValue").GetString()!;

    private static DataIntegrityProof LicenseOptions()
        => PublishedBase().GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)! with { ProofValue = null };

    private static byte[] W3cCommitment() => Convert.FromHexString(HB("commitmentInfo.json").GetProperty("commitmentWithProof").GetString()!);

    private static byte[] Tampered(byte[] value)
    {
        var copy = value.ToArray();
        copy[100] ^= 1;
        return copy;
    }

    private static (byte[] Sk, byte[] Hmac) KeyMaterial()
    {
        var keyMaterial = Vector("BBSKeyMaterial.json");
        return (Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!));
    }

    private static string MultikeyOf(string verificationMethod)
        => verificationMethod["did:key:".Length..verificationMethod.IndexOf('#')];

    private static PublicKeyMaterial IssuerKey() => PublicKeyMaterial.FromMultikey(MultikeyOf(LicenseOptions().VerificationMethod!));

    private static PublicKeyMaterial BaselineKey(DataIntegrityProof proof) => PublicKeyMaterial.FromMultikey(MultikeyOf(proof.VerificationMethod!));

    private static StaticVerificationMethodResolver IssuerResolver()
        => Fx.SingleMethodResolver(LicenseOptions().VerificationMethod!, MultikeyOf(LicenseOptions().VerificationMethod!));

    private static Bbs2023Cryptosuite Suite() => new(new RdfcDocumentCanonicalizer(new VdlLoader()));

    private static DataIntegrityProofPipeline Pipeline()
        => new(CryptosuiteRegistry.CreateDefault().AddBbs2023(new RdfcDocumentCanonicalizer(new VdlLoader())));

    private static (DataIntegrityProof Proof, JsonElement Unsecured) Split(JsonElement secured)
        => (secured.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!,
            Fx.Mutate(secured, document => document.Remove("proof")));

    private static JsonElement Embed(JsonElement document, DataIntegrityProof proof)
        => Fx.Mutate(document, d => d["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));

    private static async Task<JsonElement> IssueAsync(byte[] commitment)
    {
        var (sk, hmac) = KeyMaterial();
        var proof = await Suite().CreateHolderBindingBaseProofAsync(License(), LicenseOptions(), sk, hmac, Pointers("licenseMandatory.json"), commitment);
        return Embed(License(), proof);
    }

    private static async Task<JsonElement> DeriveFromPublishedAsync()
    {
        using var holder = await W3cHolderAsync();
        return Suite().DeriveHolderBindingProof(PublishedBase(), Pointers("licenseSelective.json"), PresentationHeader, holder);
    }

    private static async Task<(RecordingCapableKeyStore Store, StoredKeyInfo Info)> StoreWithVectorKeyAsync()
    {
        var (sk, _) = KeyMaterial();
        var store = RecordingCapableKeyStore.WithBbs();
        using var keyPair = Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk);
        var info = await store.ImportKeyAsync(Alias, keyPair);
        store.ClearCalls();
        return (store, info);
    }

    // The W3C holder secret and prover blind, loaded through NetCrypto's v1 holder-state record format: "NCHB", version 1,
    // the kind (1 secret, 2 holder-binding issuance), the record's 16-byte id, then the secret, or the holder secret's id,
    // the 144-byte commitment and the 32-byte blinding factor (NetCrypto 2.0.0 BbsHolderStateRecord).
    private static async Task<IBbsStoredHolderBindingCommitment> W3cHolderAsync()
    {
        var store = new InMemoryBbsHolderStateStore();
        var secretId = RandomNumberGenerator.GetBytes(16);
        var issuanceId = RandomNumberGenerator.GetBytes(16);
        byte[] secretRecord = [.. "NCHB"u8, 1, 1, .. secretId, .. Convert.FromHexString(Vector("FeatureInputs", "holderSecret.json").GetProperty("holderSecretHex").GetString()!)];
        byte[] issuanceRecord = [.. "NCHB"u8, 1, 2, .. issuanceId, .. secretId, .. W3cCommitment(),
            .. Convert.FromHexString(HB("commitmentInfo.json").GetProperty("secretProverBlind").GetString()!)];
        var secret = new BbsHolderBindingSecretReference("hbs-" + Convert.ToHexStringLower(secretId));
        var issuance = new BbsHolderBindingIssuanceReference("hbi-" + Convert.ToHexStringLower(issuanceId));
        await store.CreateAsync(secret.Value, secretRecord, CancellationToken.None);
        await store.CreateAsync(issuance.Value, issuanceRecord, CancellationToken.None);
        return await new BbsHolderStateCustody(store).OpenHolderBindingCommitmentAsync(secret, issuance);
    }

    // A proof value by name: the published baseline and holder-binding proofs, one derived here, or a placeholder
    // payload behind another header (malformed for the pseudonym headers since issue #74).
    private static string ProofValueOf(string name) => name switch
    {
        "baseline base" => Vector("addSignedSDBase.json").GetProperty("proof").GetProperty("proofValue").GetString()!,
        "baseline derived" => Vector("derivedRevealDocument.json").GetProperty("proof").GetProperty("proofValue").GetString()!,
        "holder-binding base" => PublishedProofValue(),
        "holder-binding derived" => DeriveFromPublishedAsync().GetAwaiter().GetResult().GetProperty("proof").GetProperty("proofValue").GetString()!,
        _ => Multibase.Encode([0xd9, 0x5d, Convert.ToByte(name, 16), 0x80], MultibaseEncoding.Base64Url),
    };

    private static void AssertReason(ProofVerificationResult result, string? expectedReason, string expectedMessage)
    {
        result.Verified.Should().BeFalse();
        var problem = result.Problems.Should().ContainSingle().Which;
        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Message.Should().Be(expectedMessage);
        problem.Reason.Should().Be(expectedReason);
    }

    private static byte[] Reframed(byte[] proof) => Reframe(proof, (ulong)(proof.Length - 8));

    private static byte[] Reframe(byte[] proof, ulong frame)
    {
        var copy = proof.ToArray();
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(copy, frame);
        return copy;
    }

    // A derived proof value's components, for building variants.
    private sealed record Derived(
        byte Header, byte[] BbsProof, int[][] LabelMap, int[] Mandatory, int[] Selective, byte[] Ph, ulong? Length, int Count)
    {
        public bool Extra { get; init; }

        public bool NegativeLength { get; init; }

        public static Derived Decode(string proofValue)
        {
            var bytes = Multibase.Decode(proofValue);
            var reader = new CborReader(bytes.AsMemory(3));
            var count = reader.ReadStartArray()!.Value;
            var bbsProof = reader.ReadByteString();
            var labels = new List<int[]>();
            var mapCount = reader.ReadStartMap()!.Value;
            for (var i = 0; i < mapCount; i++)
            {
                labels.Add([(int)reader.ReadUInt32(), (int)reader.ReadUInt32()]);
            }

            reader.ReadEndMap();
            var mandatory = ReadInts(reader);
            var selective = ReadInts(reader);
            var ph = reader.ReadByteString();
            ulong? length = count > 5 ? reader.ReadUInt64() : null;
            return new Derived(bytes[2], bbsProof, [.. labels], mandatory, selective, ph, length, count);
        }

        public string Encode()
        {
            var writer = new CborWriter();
            writer.WriteStartArray(5 + (Length is null && !NegativeLength ? 0 : 1) + (Extra ? 1 : 0));
            writer.WriteByteString(BbsProof);
            writer.WriteStartMap(LabelMap.Length);
            foreach (var pair in LabelMap)
            {
                writer.WriteUInt32((uint)pair[0]);
                writer.WriteUInt32((uint)pair[1]);
            }

            writer.WriteEndMap();
            WriteInts(writer, Mandatory);
            WriteInts(writer, Selective);
            writer.WriteByteString(Ph);
            if (NegativeLength)
            {
                writer.WriteInt64(-1);
            }
            else if (Length is { } length)
            {
                writer.WriteUInt64(length);
            }

            if (Extra)
            {
                writer.WriteUInt64(0);
            }

            writer.WriteEndArray();
            return Multibase.Encode([0xd9, 0x5d, Header, .. writer.Encode()], MultibaseEncoding.Base64Url);
        }

        private static int[] ReadInts(CborReader reader)
        {
            var count = reader.ReadStartArray()!.Value;
            var values = new int[count];
            for (var i = 0; i < count; i++)
            {
                values[i] = reader.ReadInt32();
            }

            reader.ReadEndArray();
            return values;
        }

        private static void WriteInts(CborWriter writer, int[] values)
        {
            writer.WriteStartArray(values.Length);
            foreach (var value in values)
            {
                writer.WriteInt32(value);
            }

            writer.WriteEndArray();
        }
    }

    // A provider with NetCrypto's interfaces whose native capabilities are switched off: every operation throws the
    // capability exception, as NetCrypto's does, and counts the holder-binding calls.
    private sealed class FakeHolderBindingProvider(bool available, bool holderBinding) : IBbsHolderBindingProvider
    {
        public int HolderBindingCalls { get; private set; }

        public int Calls { get; private set; }

        public BbsCiphersuite Ciphersuite => BbsCiphersuite.Bls12381Sha256;

        public bool IsAvailable => available;

        public bool IsHolderBindingAvailable => holderBinding;

        public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default) => throw Absent();

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => throw Absent();

        public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages, IReadOnlyList<int> revealedIndices,
            ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default) => throw Absent();

        public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices,
            ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default) => throw Absent();

        public IBbsHolderBindingSecret CreateHolderBindingSecret() => throw HolderAbsent();

        public IBbsHolderBindingCommitment CreateHolderBindingCommitment(IBbsHolderBindingSecret secret) => throw HolderAbsent();

        public byte[] SignHolderBinding(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> commitmentWithProof, IReadOnlyList<byte[]> messages,
            ReadOnlySpan<byte> header = default) => throw HolderAbsent();

        public bool VerifyHolderBindingSignature(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IBbsHolderBindingCommitment commitment,
            IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default) => throw HolderAbsent();

        public byte[] DeriveHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IBbsHolderBindingCommitment commitment,
            IReadOnlyList<byte[]> messages, IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default,
            ReadOnlySpan<byte> header = default) => throw HolderAbsent();

        public bool VerifyHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> proof, IReadOnlyList<byte[]> revealedMessages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw HolderAbsent();

        private BbsUnavailableException Absent()
        {
            Calls++;
            return new("The fake BBS library is absent.");
        }

        private BbsUnavailableException HolderAbsent()
        {
            Calls++;
            HolderBindingCalls++;
            return new("The fake BBS library has no holder binding.");
        }
    }

    // The offline contexts plus the two vocabulary contexts the W3C license credential names.
    private sealed class VdlLoader : IDocumentLoader
    {
        private static readonly Dictionary<string, string> Contexts = new(StringComparer.Ordinal)
        {
            ["https://w3id.org/vdl/v1"] = File.ReadAllText(Fx.PathOf("w3c-ccg", "vdl-vocab", "vdl-v1.jsonld")),
            ["https://w3id.org/vdl/aamva/v1"] = File.ReadAllText(Fx.PathOf("w3c-ccg", "vdl-vocab", "vdl-aamva-v1.jsonld")),
        };

        public LoadedContextDocument Load(Uri url)
            => Contexts.TryGetValue(url.AbsoluteUri, out var content)
                ? new LoadedContextDocument(url, content)
                : OfflineDocumentLoader.Instance.Load(url);
    }
}
