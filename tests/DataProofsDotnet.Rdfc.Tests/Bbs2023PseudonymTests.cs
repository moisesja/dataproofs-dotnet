using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// bbs-2023 pseudonyms, with and without anonymous holder binding (issue #74), on the BBS per-verifier linkability
/// draft-05 profile and the W3C Candidate Recommendation Draft of 10 September 2026's proof-value layouts. The draft's
/// section 13.1 values pin the profile; the W3C <c>Pseudonym/</c> and <c>PseudonymHB/</c> inputs (commitments, holder
/// state, entropy, verifier id) drive issuance and derivation, whose non-cryptographic components and pseudonym equal the
/// W3C vectors'. The W3C vectors' own proof values use another layout and are refused.
/// </summary>
public sealed class Bbs2023PseudonymTests
{
    private static readonly byte[] PresentationHeader = Convert.FromHexString("113377aa");
    private static readonly IBbsPseudonymProvider Provider = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
    private static readonly byte[] ContextA = "https://car.rental.verifier.example/"u8.ToArray();
    private static readonly byte[] ContextB = "https://other.verifier.example/"u8.ToArray();

    public static TheoryData<bool> BothFeatures => new() { false, true };

    // ------------------------------------------------------------------ draft-05 section 13.1 known answers

    [BbsFact]
    public void TheIssuerProfileReproducesTheDraft05Signature()
    {
        var vector = Draft05("nymSignature003");

        var signature = Provider.SignPseudonym(Hex(vector, "secretKey"), BbsPseudonymProfile.Pseudonym,
            Hex(vector, "commitmentWithProof"), Hex(vector, "signerNymEntropy"), Draft05Messages(), Hex(vector, "header"));

        signature.Should().Equal(Hex(vector, "signature"));
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task BothProfilesReproduceTheDraft05PseudonymForItsContext(bool holderBinding)
    {
        var vector = Draft05("nymSignature003");
        var proof = Draft05("nymProof004");
        using var state = holderBinding
            ? await StateAsync(Hex(vector, "proverNym"), holderSecret: RandomScalar())
            : await StateAsync(Hex(vector, "proverNym"), null, Hex(vector, "commitmentWithProof"), Hex(vector, "proverBlind"));
        var signature = Provider.SignPseudonym(Hex(vector, "secretKey"), state.Profile, state.CommitmentWithProof,
            Hex(vector, "signerNymEntropy"), Draft05Messages(), Hex(vector, "header"));
        if (!holderBinding)
        {
            signature.Should().Equal(Hex(vector, "signature"));
        }

        using var credential = Provider.VerifyAndFinalizePseudonym(Hex(vector, "publicKey"), signature, state,
            Hex(vector, "signerNymEntropy"), Draft05Messages(), Hex(vector, "header"));
        var presentation = Provider.DerivePseudonymProof(credential!, Hex(proof, "contextId"), [0, 2], Hex(proof, "presentationHeader"));

        presentation.Pseudonym.Should().Equal(Hex(proof, "pseudonym"));
        Provider.VerifyPseudonymProof(Hex(vector, "publicKey"), state.Profile, presentation.Proof, presentation.Pseudonym,
            Hex(proof, "contextId"), [Draft05Messages()[0], Draft05Messages()[2]], [0, 2], Hex(proof, "presentationHeader"),
            Hex(vector, "header")).Should().Equal(Hex(proof, "pseudonym"));
    }

    // ------------------------------------------------------------------ issuance from the W3C inputs

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task IssuanceIsDeterministicHasTheCrdLayoutAndIsPinned(bool holderBinding)
    {
        var (sk, hmac) = KeyMaterial();
        var proof = await CreateAsync(holderBinding, sk, hmac, W3cCommitment(holderBinding), W3cEntropy());
        var (store, info) = await StoreWithVectorKeyAsync();
        var stored = holderBinding
            ? await Suite().CreateHolderBindingPseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac,
                Pointers("licenseMandatory.json"), W3cCommitment(true), W3cEntropy())
            : await Suite().CreatePseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac,
                Pointers("licenseMandatory.json"), W3cCommitment(false), W3cEntropy());

        proof.ProofValue.Should().StartWith(holderBinding ? "u2V0I" : "u2V0G").And.Be(PinnedBase(holderBinding));
        stored.ProofValue.Should().Be(proof.ProofValue);
        var bytes = Multibase.Decode(proof.ProofValue!);
        var reader = new CborReader(bytes.AsMemory(3));
        reader.ReadStartArray().Should().Be(6);
        for (var i = 0; i < 4; i++)
        {
            reader.ReadByteString();
        }

        reader.SkipValue();
        reader.PeekState().Should().Be(CborReaderState.ByteString, "§3.2.1 step 6: no CBOR tag on any component");
        reader.ReadByteString().Should().Equal(W3cEntropy());
        reader.ReadEndArray();
        reader.BytesRemaining.Should().Be(0);

        store.Calls.Should().Equal("GetInfoAsync(alias, instanceId)", nameof(ICapableKeyStore.SignBbsPseudonymAsync));
        var request = store.LastPseudonymRequest!;
        request.Algorithm.Should().Be(KeyStoreAlgorithms.BbsPseudonymBls12381Sha256);
        request.Profile.Should().Be(holderBinding ? BbsPseudonymProfile.HolderBindingPseudonym : BbsPseudonymProfile.Pseudonym);
        request.CommitmentWithProof.ToArray().Should().Equal(W3cCommitment(holderBinding));
        request.IssuerEntropy.ToArray().Should().Equal(W3cEntropy());
        request.Messages.Should().HaveCount(23);
        request.Header.ToArray().Should().Equal(Convert.FromHexString(
            Vector("Pseudonym", "addRawBaseSignatureInfo.json").GetProperty("bbsHeader").GetString()!));
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task TheHolderVerifiesTheBaseWithTheW3cState(bool holderBinding)
    {
        var secured = await IssueW3cAsync(holderBinding);
        using var state = await W3cStateAsync(holderBinding);
        var suite = Suite();

        var direct = suite.VerifyPseudonymBaseProof(secured, IssuerKey(), state);
        var resolved = await suite.VerifyPseudonymBaseProofAsync(secured, IssuerResolver(), state);

        foreach (var result in new[] { direct, resolved })
        {
            result.Verified.Should().BeTrue(string.Join("; ", result.ProofResults.SelectMany(r => r.Problems).Select(p => p.Message)));
            result.ProofResults.Single().HolderBindingProven.Should().Be(holderBinding);
            result.ProofResults.Single().Pseudonym.Should().BeNull("a base proof carries no pseudonym");
        }
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task AnotherProversStateOrAnotherEntropyDoesNotVerifyTheBase(bool holderBinding)
    {
        var secured = await IssueW3cAsync(holderBinding);
        using var other = await FreshStateAsync(holderBinding);
        var otherEntropy = Rewrite(secured, components => components[5] = RandomScalar());
        using var state = await W3cStateAsync(holderBinding);

        foreach (var (document, handle) in new[] { (secured, (IBbsPseudonymCommitment)other), (otherEntropy, state) })
        {
            var result = Suite().VerifyPseudonymBaseProof(document, IssuerKey(), handle);
            AssertReason(result.ProofResults.Single(), ProofProblemCodes.CryptographicVerificationFailed, "The BBS base proof did not verify.");
        }
    }

    // ------------------------------------------------------------------ derivation and the W3C vectors

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task DerivationMatchesTheW3cVectorsComponentsAndReproducesItsPseudonym(bool holderBinding)
    {
        var reveal = await DeriveW3cAsync(holderBinding, ContextA);
        var dir = holderBinding ? "PseudonymHB" : "Pseudonym";

        var ours = Nym.Decode(reveal.GetProperty("proof").GetProperty("proofValue").GetString()!);
        var published = Nym.DecodeVector(Vector(dir, "derivedRevealDocument.json").GetProperty("proof").GetProperty("proofValue").GetString()!);
        ours.Header.Should().Be(holderBinding ? (byte)0x09 : (byte)0x07);
        ours.Count.Should().Be(8);
        ours.LabelMap.Should().BeEquivalentTo(published.LabelMap, o => o.WithStrictOrdering());
        ours.Mandatory.Should().Equal(published.Mandatory);
        ours.Selective.Should().Equal(published.Selective);
        ours.Ph.Should().Equal(PresentationHeader);
        ours.Length.Should().Be(23UL).And.Be(published.Length);
        ours.NymDomain.Should().Equal(Encoding.UTF8.GetBytes(Vector("FeatureInputs", "verifierInfo.json").GetProperty("verifierId").GetString()!));
        ours.Pseudonym.Should().Equal(published.Pseudonym, "the W3C vector's pseudonym for its verifierId");
        ours.Pseudonym.Should().Equal(Convert.FromHexString(Vector(dir, "derivedDisclosureData.json").GetProperty("pseudonym").GetString()!));
        ours.BbsProof.Length.Should().Be(published.BbsProof.Length + 8, "draft-05 frames the core proof with its 8-byte length");

        var withoutProof = Fx.Mutate(reveal, document => document.Remove("proof"));
        var publishedWithoutProof = Fx.Mutate(Vector(dir, "derivedRevealDocument.json"), document => document.Remove("proof"));
        JsonNode.DeepEquals(JsonNode.Parse(withoutProof.GetRawText()), JsonNode.Parse(publishedWithoutProof.GetRawText())).Should().BeTrue();
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task ADerivedProofVerifiesOnEveryEntryPointAndReturnsThePseudonym(bool holderBinding)
    {
        var reveal = await DeriveW3cAsync(holderBinding, ContextA);
        var (proof, unsecured) = Split(reveal);
        var suite = Suite();
        var pipeline = Pipeline();
        var expected = new ProofVerificationOptions
        {
            ExpectedPseudonymContext = ContextA,
            ExpectedPresentationHeader = PresentationHeader,
            RequireHolderBinding = holderBinding,
        };

        var results = new[]
        {
            suite.VerifyProof(unsecured, proof, IssuerKey()),
            suite.VerifyProofWithPresentationHeader(unsecured, proof, IssuerKey(), PresentationHeader),
            suite.VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), ContextA),
            pipeline.Verify(reveal, IssuerKey(), expected).ProofResults.Single(),
            (await pipeline.VerifyAsync(reveal, IssuerResolver(), expected)).ProofResults.Single(),
        };

        var w3cPseudonym = Convert.FromHexString(
            Vector(holderBinding ? "PseudonymHB" : "Pseudonym", "derivedDisclosureData.json").GetProperty("pseudonym").GetString()!);
        foreach (var result in results)
        {
            result.Verified.Should().BeTrue(string.Join("; ", result.Problems.Select(p => p.Message)));
            result.Pseudonym.Should().Equal(w3cPseudonym);
            result.PseudonymContext.Should().Equal(ContextA);
            result.HolderBindingProven.Should().Be(holderBinding);
            result.PresentationHeader.Should().Equal(PresentationHeader);
        }
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task ThePinnedGrottoRevealVerifiesAndCarriesItsPseudonym(bool holderBinding)
    {
        var fixture = Fx.Json("generated", "bbs-2023-pseudonym", holderBinding ? "grotto-derived-reveal-hb.json" : "grotto-derived-reveal.json");
        var options = new ProofVerificationOptions { ExpectedPseudonymContext = ContextA, RequireHolderBinding = holderBinding };
        var w3cPseudonym = Convert.FromHexString(
            Vector(holderBinding ? "PseudonymHB" : "Pseudonym", "derivedDisclosureData.json").GetProperty("pseudonym").GetString()!);

        var result = Pipeline().Verify(fixture, IssuerKey(), options);

        result.Verified.Should().BeTrue(string.Join("; ", result.ProofResults.SelectMany(r => r.Problems).Select(p => p.Message)));
        result.ProofResults.Single().Pseudonym.Should().Equal(w3cPseudonym);
        var changed = Fx.Mutate(fixture, d => d["credentialSubject"]!["driversLicense"]!["issuing_country"] = "XX");
        Pipeline().Verify(changed, IssuerKey(), options).Verified.Should().BeFalse();
    }

    [BbsFact]
    public void ThePublishedW3cPseudonymVectorsAreRefused()
    {
        foreach (var dir in new[] { "Pseudonym", "PseudonymHB" })
        {
            var derived = Vector(dir, "derivedRevealDocument.json");
            var (proof, unsecured) = Split(derived);
            AssertReason(Suite().VerifyProof(unsecured, proof, IssuerKey()), null, "The proofValue is not a valid bbs-2023 derived proof.");
            Bbs2023Cryptosuite.TryGetProofMetadata(proof.ProofValue, out _).Should().BeFalse("seven components and no nym_domain");
            Bbs2023Cryptosuite.TryGetProofMetadata(
                Vector(dir, "addSignedSDBase.json").GetProperty("proof").GetProperty("proofValue").GetString(), out _)
                .Should().BeFalse("its entropy carries CBOR tag 2");
        }
    }

    // ------------------------------------------------------------------ the issue's behaviour tests

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task TheSameHolderAndContextGiveTheSamePseudonymAcrossDerivations(bool holderBinding)
    {
        var (secured, state) = await FreshIssuanceAsync(holderBinding);
        using (state)
        {
            var first = Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), "challenge 1"u8.ToArray(), state, ContextA);
            var second = Suite().DerivePseudonymProof(secured, [], "challenge 2"u8.ToArray(), state, ContextA);

            var a = VerifiedPseudonym(first, ContextA);
            var b = VerifiedPseudonym(second, ContextA);
            a.Should().Equal(b);
            ProofValueOf(first).Should().NotBe(ProofValueOf(second));
        }
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task ADifferentContextGivesADifferentPseudonym(bool holderBinding)
    {
        var (secured, state) = await FreshIssuanceAsync(holderBinding);
        using (state)
        {
            var forA = Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), PresentationHeader, state, ContextA);
            var forB = Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), PresentationHeader, state, ContextB);

            VerifiedPseudonym(forA, ContextA).Should().NotEqual(VerifiedPseudonym(forB, ContextB));
        }
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task AProofDerivedForAFailsForB(bool holderBinding)
    {
        var reveal = await DeriveW3cAsync(holderBinding, ContextA);
        var (proof, unsecured) = Split(reveal);
        var forB = new ProofVerificationOptions { ExpectedPseudonymContext = ContextB };

        // Positive control: it verifies for A.
        Suite().VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), ContextA).Verified.Should().BeTrue();

        foreach (var result in new[]
        {
            Suite().VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), ContextB),
            Pipeline().Verify(reveal, IssuerKey(), forB).ProofResults.Single(),
            (await Pipeline().VerifyAsync(reveal, IssuerResolver(), forB)).ProofResults.Single(),
        })
        {
            AssertReason(result, ProofProblemCodes.PseudonymContextMismatch, "The proof does not carry a pseudonym for the expected context.");
        }

        // Claiming B on the wire does not help: the pseudonym was computed for A.
        var claimsB = Nym.Decode(proof.ProofValue!) with { NymDomain = ContextB };
        AssertReason(Suite().VerifyProofWithPseudonymContext(unsecured, proof with { ProofValue = claimsB.Encode() }, IssuerKey(), ContextB),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS derived proof did not verify.");
    }

    // ------------------------------------------------------------------ holder negatives

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task DerivationWithAnotherProversStateFails(bool holderBinding)
    {
        var secured = await IssueW3cAsync(holderBinding);
        using var other = await FreshStateAsync(holderBinding);

        var act = () => Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), PresentationHeader, other, ContextA);

        act.Should().Throw<ProofGenerationException>().WithMessage("*does not verify with this pseudonym state*");
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task DerivationWithAnotherIssuanceOfTheSameNymSecretFails(bool holderBinding)
    {
        using var nym = Provider.CreatePseudonymSecret();
        using var holder = holderBinding ? Provider.CreateHolderBindingSecret() : null;
        using var issued = Provider.CreatePseudonymCommitment(nym, holder);
        using var another = Provider.CreatePseudonymCommitment(nym, holder);
        var secured = await IssueAsync(holderBinding, issued.CommitmentWithProof, W3cEntropy());

        var act = () => Suite().DerivePseudonymProof(secured, [], PresentationHeader, another, ContextA);

        act.Should().Throw<ProofGenerationException>().WithMessage("*does not verify with this pseudonym state*");
    }

    [BbsFact]
    public async Task HolderBindingPseudonymDerivationWithAnotherHolderSecretFails()
    {
        var secured = await IssueW3cAsync(holderBinding: true);
        using var wrongHolder = await StateAsync(ProverNym(), holderSecret: RandomScalar(),
            commitment: W3cCommitment(true), blind: W3cBlind(true));

        var act = () => Suite().DerivePseudonymProof(secured, [], PresentationHeader, wrongHolder, ContextA);

        act.Should().Throw<ProofGenerationException>().WithMessage("*does not verify with this pseudonym state*");
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task DerivationRefusesABaseWhoseEntropyChanged(bool holderBinding)
    {
        var changed = Rewrite(await IssueW3cAsync(holderBinding), components => components[5] = RandomScalar());
        using var state = await W3cStateAsync(holderBinding);

        var act = () => Suite().DerivePseudonymProof(changed, [], PresentationHeader, state, ContextA);

        act.Should().Throw<ProofGenerationException>().WithMessage("*does not verify with this pseudonym state*");
    }

    [BbsTheory]
    [InlineData(0)]
    [InlineData(1024 * 1024 + 1)]
    public async Task DerivationRefusesAContextOutsideItsBounds(int length)
    {
        var secured = await IssueW3cAsync(false);
        using var state = await W3cStateAsync(false);

        var act = () => Suite().DerivePseudonymProof(secured, [], PresentationHeader, state, new byte[length]);

        act.Should().Throw<ProofGenerationException>().WithMessage("The pseudonym context must be 1 byte through 1 MiB.");
    }

    [BbsFact]
    public async Task TheDerivedProofValueLimitBoundsTheContext()
    {
        var secured = await IssueW3cAsync(false);
        using var state = await W3cStateAsync(false);

        var act = () => Suite().DerivePseudonymProof(secured, [], PresentationHeader, state, new byte[1024 * 1024]);

        act.Should().Throw<ProofGenerationException>().WithMessage("*would exceed 1048576 characters*");
    }

    [BbsFact]
    public async Task EachDerivationMethodRefusesAnotherFeaturesBaseAndNamesTheMethod()
    {
        var pseudonymBase = await IssueW3cAsync(false);
        var hbPseudonymBase = await IssueW3cAsync(true);
        using var pseudonymState = await W3cStateAsync(false);
        using var hbPseudonymState = await W3cStateAsync(true);
        var suite = Suite();

        FluentActions.Invoking(() => suite.DeriveProof(pseudonymBase, [], PresentationHeader))
            .Should().Throw<ProofGenerationException>().WithMessage("*pseudonym commitment without holder binding*");
        FluentActions.Invoking(() => suite.DeriveProof(hbPseudonymBase, [], PresentationHeader))
            .Should().Throw<ProofGenerationException>().WithMessage("*pseudonym commitment with holder binding*");
        FluentActions.Invoking(() => suite.DerivePseudonymProof(hbPseudonymBase, [], PresentationHeader, pseudonymState, ContextA))
            .Should().Throw<ProofGenerationException>().WithMessage("*pseudonym commitment with holder binding*");
        FluentActions.Invoking(() => suite.DerivePseudonymProof(pseudonymBase, [], PresentationHeader, hbPseudonymState, ContextA))
            .Should().Throw<ProofGenerationException>().WithMessage("*pseudonym commitment without holder binding*");
        FluentActions.Invoking(() => suite.DerivePseudonymProof(Vector("addSignedSDBase.json"), [], PresentationHeader, pseudonymState, ContextA))
            .Should().Throw<ProofGenerationException>().WithMessage("The base proof does not bind a nym secret; derive with DeriveProof or DeriveProofById.");
        FluentActions.Invoking(() => suite.DerivePseudonymProof(HB("addSignedSDBase.json"), [], PresentationHeader, pseudonymState, ContextA))
            .Should().Throw<ProofGenerationException>().WithMessage("*derive with DeriveHolderBindingProof*");
    }

    [BbsFact]
    public async Task EachDerivationSelectsItsOwnFeaturesBaseFromAProofSet()
    {
        var pseudonymProof = (await IssueW3cAsync(false)).GetProperty("proof").Clone();
        var hbProof = (await IssueW3cAsync(true)).GetProperty("proof").Clone();
        var baseline = Vector("addSignedSDBase.json").GetProperty("proof").Clone();
        var set = Fx.Mutate(License(), d => d["proof"] = new JsonArray(
            JsonNode.Parse(baseline.GetRawText()), JsonNode.Parse(pseudonymProof.GetRawText()), JsonNode.Parse(hbProof.GetRawText())));
        using var pseudonymState = await W3cStateAsync(false);
        using var hbState = await W3cStateAsync(true);

        var plain = Suite().DerivePseudonymProof(set, [], PresentationHeader, pseudonymState, ContextA);
        var bound = Suite().DerivePseudonymProof(set, [], PresentationHeader, hbState, ContextA);

        ProofValueOf(plain).Should().StartWith("u2V0H");
        ProofValueOf(bound).Should().StartWith("u2V0J");
    }

    [BbsFact]
    public async Task MandatoryOnlyDisclosureVerifies()
    {
        using var state = await W3cStateAsync(false);
        var reveal = Suite().DerivePseudonymProof(await IssueW3cAsync(false), [], PresentationHeader, state, ContextA);

        VerifiedPseudonym(reveal, ContextA).Should().HaveCount(48);
        Nym.Decode(ProofValueOf(reveal)).Selective.Should().BeEmpty();
    }

    // ------------------------------------------------------------------ the wire format

    public static TheoryData<string> WireMutations => new()
    {
        "length+1", "length-1", "seven components", "nine components", "frame value", "short proof", "unaligned proof",
        "selective index at length", "empty nym_domain", "47-byte pseudonym", "49-byte pseudonym", "text nym_domain",
    };

    [BbsTheory]
    [MemberData(nameof(WireMutations))]
    public async Task AMalformedPseudonymProofValueIsRefusedBeforeTheBbsVerifier(string mutation)
    {
        foreach (var holderBinding in new[] { false, true })
        {
            var (proof, unsecured) = Split(await DeriveW3cAsync(holderBinding, ContextA));
            var derived = Nym.Decode(proof.ProofValue!);
            var suite = Suite();

            // Positive control: the same value, decoded and re-encoded, verifies.
            suite.VerifyProof(unsecured, proof with { ProofValue = derived.Encode() }, IssuerKey()).Verified.Should().BeTrue();

            var minimum = holderBinding ? 376 : 344;
            var mutated = mutation switch
            {
                "length+1" => derived with { Length = derived.Length + 1 },
                "length-1" => derived with { Length = derived.Length - 1 },
                "seven components" => derived with { DropLength = true },
                "nine components" => derived with { Extra = true },
                "frame value" => derived with { BbsProof = Reframe(derived.BbsProof, (ulong)derived.BbsProof.Length) },
                "short proof" => derived with { BbsProof = Reframed(derived.BbsProof[..(minimum - 1)]), Length = (ulong)derived.Selective.Length },
                "unaligned proof" => derived with { BbsProof = Reframed([.. derived.BbsProof, 0]) },
                "selective index at length" => derived with { Selective = [.. derived.Selective[..^1], (int)derived.Length!.Value] },
                "empty nym_domain" => derived with { NymDomain = [] },
                "47-byte pseudonym" => derived with { Pseudonym = derived.Pseudonym[..47] },
                "49-byte pseudonym" => derived with { Pseudonym = [.. derived.Pseudonym, 0] },
                "text nym_domain" => derived with { TextNymDomain = true },
                _ => throw new ArgumentOutOfRangeException(nameof(mutation)),
            };

            var result = suite.VerifyProof(unsecured, proof with { ProofValue = mutated.Encode() }, IssuerKey());

            AssertReason(result, null, "The proofValue is not a valid bbs-2023 derived proof.");
            Bbs2023Cryptosuite.TryGetProofMetadata(mutated.Encode(), out _).Should().BeFalse();
        }
    }

    public static TheoryData<string> BaseMutations => new()
    {
        "tagged entropy", "31-byte entropy", "33-byte entropy", "zero entropy", "entropy at the group order", "five components", "seven components",
    };

    [BbsTheory]
    [MemberData(nameof(BaseMutations))]
    public async Task AMalformedPseudonymBaseProofValueIsRefused(string mutation)
    {
        var secured = await IssueW3cAsync(false);
        var proofValue = ProofValueOf(secured);
        using var state = await W3cStateAsync(false);

        var mutated = MutateBase(proofValue, mutation);
        var document = Fx.Mutate(secured, d => d["proof"]!["proofValue"] = mutated);

        // Positive control: re-encoding the unchanged components gives the same value, which verifies.
        MutateBase(proofValue, "none").Should().Be(proofValue);
        Suite().VerifyPseudonymBaseProof(secured, IssuerKey(), state).Verified.Should().BeTrue();

        AssertReason(Suite().VerifyPseudonymBaseProof(document, IssuerKey(), state).ProofResults.Single(), null,
            "The proofValue is not a valid bbs-2023 base proof.");
        Bbs2023Cryptosuite.TryGetProofMetadata(mutated, out _).Should().BeFalse();
        FluentActions.Invoking(() => Suite().DerivePseudonymProof(document, [], PresentationHeader, state, ContextA))
            .Should().Throw<ProofGenerationException>().WithMessage("The base proofValue is not a valid bbs-2023 base proof.");
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task AProofRelabeledAsTheOtherPseudonymFeatureFails(bool holderBinding)
    {
        var (proof, unsecured) = Split(await DeriveW3cAsync(holderBinding, ContextA));
        var derived = Nym.Decode(proof.ProofValue!);
        var relabeled = derived with { Header = holderBinding ? (byte)0x07 : (byte)0x09 };

        // As is, the length no longer fits the other profile's proof shape.
        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = relabeled.Encode() }, IssuerKey()), null,
            "The proofValue is not a valid bbs-2023 derived proof.");

        // With lengthBBSMessages adjusted to fit, it reaches the verifier, which refuses it.
        var fitted = relabeled with { Length = holderBinding ? derived.Length + 1 : derived.Length - 1 };
        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = fitted.Encode() }, IssuerKey()),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS derived proof did not verify.");
    }

    [BbsFact]
    public async Task APseudonymProofRewrittenToTheHolderBindingLayoutFails()
    {
        var (proof, unsecured) = Split(await DeriveW3cAsync(false, ContextA));
        var derived = Nym.Decode(proof.ProofValue!);

        var asHolderBinding = derived with { Header = 0x05, DropPseudonym = true };

        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = asHolderBinding.Encode() }, IssuerKey()),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS derived proof did not verify.");
    }

    [BbsFact]
    public async Task AHolderBindingProofRewrittenToThePseudonymLayoutFails()
    {
        var holderReveal = Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json");
        var (proof, unsecured) = Split(holderReveal);
        var pseudonym = Convert.FromHexString(Vector("Pseudonym", "derivedDisclosureData.json").GetProperty("pseudonym").GetString()!);
        var derived = Nym.DecodeHolderBinding(proof.ProofValue!) with { Header = 0x07, NymDomain = ContextA, Pseudonym = pseudonym };

        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = derived.Encode() }, IssuerKey()),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS derived proof did not verify.");
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task ASubstitutedPseudonymFails(bool holderBinding)
    {
        var (proof, unsecured) = Split(await DeriveW3cAsync(holderBinding, ContextA));
        var derived = Nym.Decode(proof.ProofValue!);
        var (other, state) = await FreshIssuanceAsync(holderBinding);
        byte[] otherPseudonym;
        using (state)
        {
            otherPseudonym = Nym.Decode(ProofValueOf(Suite().DerivePseudonymProof(other, [], PresentationHeader, state, ContextA))).Pseudonym;
        }

        var identity = new byte[48];
        identity[0] = 0xc0;
        foreach (var pseudonym in new[] { otherPseudonym, identity })
        {
            AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = (derived with { Pseudonym = pseudonym }).Encode() }, IssuerKey()),
                ProofProblemCodes.CryptographicVerificationFailed, "The BBS derived proof did not verify.");
        }
    }

    // Index lists out of ascending order, and a label map with a label the reveal does not use (PR #105,
    // Bbs2023DerivedComponentsTests): the pseudonym layouts go through the same verify-data checks.
    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task TheDerivedVerifiersRefusePseudonymIndexesOutOfOrderAndUnusedLabels(bool holderBinding)
    {
        var document = Fx.Json("generated", "bbs-2023-pseudonym", holderBinding ? "grotto-derived-reveal-hb.json" : "grotto-derived-reveal.json");
        var (proof, unsecured) = Split(document);
        var suite = Suite();
        var pipeline = Pipeline();
        var expect = new ProofVerificationOptions { ExpectedPseudonymContext = ContextA };

        suite.VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), ContextA).Verified.Should().BeTrue();

        var variants = DerivedComponentVariants.Of(proof.ProofValue!).ToList();
        variants.Select(v => v.Message).Distinct().Should().BeEquivalentTo(DerivedComponentVariants.MessagesFor(proof.ProofValue!));
        foreach (var (name, proofValue, message) in variants)
        {
            var changed = proof with { ProofValue = proofValue };
            var changedDocument = Fx.Mutate(document, d => d["proof"]!["proofValue"] = proofValue);
            Bbs2023Cryptosuite.TryGetProofMetadata(proofValue, out _).Should().BeTrue(name);
            foreach (var result in new[]
            {
                suite.VerifyProof(unsecured, changed, IssuerKey()),
                suite.VerifyProofWithPresentationHeader(unsecured, changed, IssuerKey(), PresentationHeader),
                suite.VerifyProofWithPseudonymContext(unsecured, changed, IssuerKey(), ContextA),
                pipeline.Verify(changedDocument, IssuerKey(), expect).ProofResults.Single(),
                (await pipeline.VerifyAsync(changedDocument, IssuerResolver(), expect)).ProofResults.Single(),
            })
            {
                AssertReason(result, null, message);
                result.Pseudonym.Should().BeNull(name);
            }
        }
    }

    // PR #106 review 6411897819: a document fails as a whole when any of its proofs fails, and the per-proof result of a
    // proof that verified still carries its pseudonym; and a document that verifies can carry several proofs, each with
    // its own pseudonym. The README's verifier snippet therefore uses a pseudonym only from a document that verified with
    // exactly one proof; this test pins the behaviour that guard relies on, and the guard.
    [BbsFact]
    public async Task AFailedDocumentKeepsAPseudonymInItsVerifiedProofsResultSoTheVerifierChecksTheDocument()
    {
        var secured = await IssueW3cAsync(false);
        using var state = await W3cStateAsync(false);
        var forA = Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), PresentationHeader, state, ContextA);
        var forB = Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), "another challenge"u8.ToArray(), state, ContextB);
        var both = Fx.Mutate(forA, d => d["proof"] = new JsonArray(
            JsonNode.Parse(forA.GetProperty("proof").GetRawText()), JsonNode.Parse(forB.GetProperty("proof").GetRawText())));
        var none = Fx.Mutate(forA, d => d["proof"] = new JsonArray());
        var expected = new ProofVerificationOptions { ExpectedPseudonymContext = ContextA, ExpectedPresentationHeader = PresentationHeader };

        var mixed = Pipeline().Verify(both, IssuerKey(), expected);
        mixed.Verified.Should().BeFalse();
        mixed.ProofResults[0].Verified.Should().BeTrue();
        mixed.ProofResults[0].Pseudonym.Should().HaveCount(48, "a verified proof's result keeps its pseudonym in a failed document");
        mixed.ProofResults[1].Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);
        var empty = Pipeline().Verify(none, IssuerKey(), expected);
        empty.Verified.Should().BeFalse();
        empty.ProofResults.Should().BeEmpty();

        // The README's guard rejects both and accepts the single presentation.
        static byte[]? Presenter(DocumentVerificationResult result)
            => !result.Verified || result.ProofResults.Count != 1 || result.ProofResults[0].Pseudonym is not { Length: 48 } pseudonym
                ? null
                : pseudonym;
        Presenter(mixed).Should().BeNull();
        Presenter(empty).Should().BeNull();
        Presenter(Pipeline().Verify(forA, IssuerKey(), expected)).Should().HaveCount(48);

        // A document that verifies can carry two holders' proofs over the same disclosure, for the same context and
        // header, each with its own pseudonym; the guard's Count clause refuses it.
        var (other, otherState) = await FreshIssuanceAsync(false);
        using (otherState)
        {
            var otherForA = Suite().DerivePseudonymProof(other, Pointers("licenseSelective.json"), PresentationHeader, otherState, ContextA);
            var twoHolders = Fx.Mutate(forA, d => d["proof"] = new JsonArray(
                JsonNode.Parse(forA.GetProperty("proof").GetRawText()), JsonNode.Parse(otherForA.GetProperty("proof").GetRawText())));

            var set = Pipeline().Verify(twoHolders, IssuerKey(), expected);
            set.Verified.Should().BeTrue(string.Join("; ", set.ProofResults.SelectMany(r => r.Problems).Select(p => p.Message)));
            set.ProofResults.Should().HaveCount(2);
            set.ProofResults[0].Pseudonym.Should().NotEqual(set.ProofResults[1].Pseudonym);
            Presenter(set).Should().BeNull();
        }
    }

    // PR #106 review 6411897819: selection keeps every identifier that is not a blank node identifier on the path to a
    // disclosed claim, as VC Data Integrity 1.1 section 4.7.14 (createInitialSelection) requires: "All non-blank node
    // identifiers in the path of any JSON Pointer MUST be included in the selection, this includes any root document
    // identifier." Such a credential id the issuer signs therefore reaches every presentation, and such a subject id
    // every presentation that discloses a subject claim, whatever the mandatory pointers and the pseudonym; the README
    // tells issuers to leave such ids out.
    [BbsFact]
    public async Task SelectionKeepsEveryIdOnTheDisclosedPathSoPresentationsToTwoContextsShareThem()
    {
        const string credentialId = "urn:uuid:5f2c6a0e-8d1b-4b7e-9c3a-2e4f6a8b0c1d";
        const string subjectId = "did:example:holder";
        var identified = Fx.Mutate(License(), d =>
        {
            d["id"] = credentialId;
            ((JsonObject)d["credentialSubject"]!)["id"] = subjectId;
        });
        var (sk, hmac) = KeyMaterial();
        var secured = Embed(identified, await Suite().CreatePseudonymBaseProofAsync(identified, LicenseOptions(), sk, hmac,
            Pointers("licenseMandatory.json"), W3cCommitment(false), W3cEntropy()));
        using var state = await W3cStateAsync(false);

        var toA = Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), PresentationHeader, state, ContextA);
        var toB = Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), PresentationHeader, state, ContextB);

        VerifiedPseudonym(toA, ContextA).Should().NotEqual(VerifiedPseudonym(toB, ContextB));
        foreach (var reveal in new[] { toA, toB })
        {
            reveal.GetProperty("id").GetString().Should().Be(credentialId, "the root document identifier is on every path");
            reveal.GetProperty("credentialSubject").GetProperty("id").GetString().Should().Be(subjectId,
                "the subject is on the path to the disclosed licence claims, and neither id is a mandatory pointer");
        }

        // Kept because it is on the path, not always: a presentation that discloses no subject claim (only the mandatory
        // issuer and expiration date) keeps the credential id and not the subject id.
        var noSubjectClaim = Suite().DerivePseudonymProof(secured, [], PresentationHeader, state, ContextA);
        noSubjectClaim.GetProperty("id").GetString().Should().Be(credentialId);
        noSubjectClaim.TryGetProperty("credentialSubject", out _).Should().BeFalse();

        // Negative control: the W3C input carries neither id, and its presentation carries none.
        var plain = await DeriveW3cAsync(false, ContextA);
        plain.TryGetProperty("id", out _).Should().BeFalse();
        plain.GetProperty("credentialSubject").TryGetProperty("id", out _).Should().BeFalse();
    }

    // ------------------------------------------------------------------ policies

    [BbsFact]
    public async Task RequiringHolderBindingRefusesAPseudonymProofWithoutIt()
    {
        var plain = await DeriveW3cAsync(false, ContextA);
        var bound = await DeriveW3cAsync(true, ContextA);
        var required = new ProofVerificationOptions { RequireHolderBinding = true };

        AssertReason(Pipeline().Verify(plain, IssuerKey(), required).ProofResults.Single(),
            ProofProblemCodes.HolderBindingRequired, "The proof does not prove holder binding.");
        Pipeline().Verify(bound, IssuerKey(), required).Verified.Should().BeTrue();
    }

    [BbsFact]
    public void ExpectingAContextRefusesAProofWithoutAPseudonym()
    {
        var baseline = Vector("derivedRevealDocument.json");
        var holderBound = Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json");

        Pipeline().Verify(baseline, BaselineKey(baseline)).Verified.Should().BeTrue("positive control without the policy");
        AssertReason(Pipeline().Verify(baseline, BaselineKey(baseline), new ProofVerificationOptions { ExpectedPseudonymContext = ContextA })
            .ProofResults.Single(), ProofProblemCodes.PseudonymContextMismatch, "The proof does not carry a pseudonym for the expected context.");
        var (proof, unsecured) = Split(holderBound);
        AssertReason(Suite().VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), ContextA),
            ProofProblemCodes.PseudonymContextMismatch, "The proof does not carry a pseudonym for the expected context.");
    }

    // ------------------------------------------------------------------ classification (Decision 9)

    public static TheoryData<string, string?> DerivedVerifierHeaders => new()
    {
        { "pseudonym base", ProofProblemCodes.UnexpectedProofKind },
        { "holder-binding pseudonym base", ProofProblemCodes.UnexpectedProofKind },
        { "0x07", null },
        { "0x09", null },
        { "0x0a", null },
    };

    [BbsTheory]
    [MemberData(nameof(DerivedVerifierHeaders))]
    public async Task TheDerivedVerifierClassifiesHeaders(string value, string? reason)
    {
        var proofValue = await ProofValueOfAsync(value);
        var (proof, unsecured) = Split(Vector("Pseudonym", "derivedRevealDocument.json"));
        var document = Fx.Mutate(Vector("Pseudonym", "derivedRevealDocument.json"), d => d["proof"]!["proofValue"] = proofValue);

        AssertReason(Suite().VerifyProof(unsecured, proof with { ProofValue = proofValue }, IssuerKey()), reason,
            "The proofValue is not a valid bbs-2023 derived proof.");
        AssertReason(Pipeline().Verify(document, IssuerKey()).ProofResults.Single(), reason,
            "The proofValue is not a valid bbs-2023 derived proof.");
    }

    public static TheoryData<string, string, string?> BaseVerifierHeaders => new()
    {
        { "pseudonym base", "baseline", ProofProblemCodes.UnexpectedBbsFeature },
        { "holder-binding pseudonym base", "baseline", ProofProblemCodes.UnexpectedBbsFeature },
        { "pseudonym base", "holder binding", ProofProblemCodes.UnexpectedBbsFeature },
        { "holder-binding pseudonym base", "holder binding", ProofProblemCodes.UnexpectedBbsFeature },
        { "baseline base", "pseudonym", ProofProblemCodes.UnexpectedBbsFeature },
        { "holder-binding base", "pseudonym", ProofProblemCodes.UnexpectedBbsFeature },
        { "holder-binding pseudonym base", "pseudonym", ProofProblemCodes.UnexpectedBbsFeature },
        { "pseudonym base", "holder-binding pseudonym", ProofProblemCodes.UnexpectedBbsFeature },
        { "baseline derived", "pseudonym", ProofProblemCodes.UnexpectedProofKind },
        { "holder-binding derived", "pseudonym", ProofProblemCodes.UnexpectedProofKind },
        { "pseudonym derived", "pseudonym", ProofProblemCodes.UnexpectedProofKind },
        { "holder-binding pseudonym derived", "holder-binding pseudonym", ProofProblemCodes.UnexpectedProofKind },
        { "pseudonym derived", "baseline", ProofProblemCodes.UnexpectedProofKind },
    };

    [BbsTheory]
    [MemberData(nameof(BaseVerifierHeaders))]
    public async Task TheBaseVerifiersClassifyHeaders(string value, string verifier, string? reason)
    {
        var proofValue = await ProofValueOfAsync(value);
        var document = Fx.Mutate(HB("addSignedSDBase.json"), d => d["proof"]!["proofValue"] = proofValue);
        using var pseudonymState = await W3cStateAsync(false);
        using var hbPseudonymState = await W3cStateAsync(true);
        using var holderSecret = ((IBbsHolderBindingProvider)Provider).CreateHolderBindingSecret();
        using var holder = ((IBbsHolderBindingProvider)Provider).CreateHolderBindingCommitment(holderSecret);
        var suite = Suite();

        var result = verifier switch
        {
            "baseline" => suite.VerifyBaseProof(document, IssuerKey()),
            "holder binding" => suite.VerifyHolderBindingBaseProof(document, IssuerKey(), holder),
            "pseudonym" => suite.VerifyPseudonymBaseProof(document, IssuerKey(), pseudonymState),
            _ => suite.VerifyPseudonymBaseProof(document, IssuerKey(), hbPseudonymState),
        };

        AssertReason(result.ProofResults.Single(), reason, "The proofValue is not a valid bbs-2023 base proof.");
    }

    [BbsTheory]
    [InlineData("pseudonym base", Bbs2023ProofKind.Base, Bbs2023Feature.Pseudonym)]
    [InlineData("holder-binding pseudonym base", Bbs2023ProofKind.Base, Bbs2023Feature.HolderBindingPseudonym)]
    [InlineData("pseudonym derived", Bbs2023ProofKind.Derived, Bbs2023Feature.Pseudonym)]
    [InlineData("holder-binding pseudonym derived", Bbs2023ProofKind.Derived, Bbs2023Feature.HolderBindingPseudonym)]
    public async Task MetadataReportsTheFeature(string value, Bbs2023ProofKind kind, Bbs2023Feature feature)
    {
        Bbs2023Cryptosuite.TryGetProofMetadata(await ProofValueOfAsync(value), out var metadata).Should().BeTrue();

        metadata!.Kind.Should().Be(kind);
        metadata.Feature.Should().Be(feature);
        metadata.MandatoryPointers.Should().Equal(kind == Bbs2023ProofKind.Base ? Pointers("licenseMandatory.json") : []);
    }

    // ------------------------------------------------------------------ issuance inputs

    public static TheoryData<bool, int> CommitmentLengths => new()
    {
        { false, 0 }, { false, 143 }, { false, 145 }, { false, 176 }, { false, -1 }, { false, -2 },
        { true, 0 }, { true, 144 }, { true, 175 }, { true, 177 }, { true, -1 },
    };

    [BbsTheory]
    [MemberData(nameof(CommitmentLengths))]
    public async Task IssuanceRefusesAnInvalidCommitmentBeforeTheStoreIsCalled(bool holderBinding, int length)
    {
        using var blindSecret = ((IBbsHolderBindingProvider)Provider).CreateHolderBindingSecret();
        using var blindCommitment = ((IBbsHolderBindingProvider)Provider).CreateHolderBindingCommitment(blindSecret);
        var commitment = length switch
        {
            -1 => Tampered(W3cCommitment(holderBinding)),
            -2 => blindCommitment.CommitmentWithProof,
            _ => new byte[length],
        };
        var (sk, hmac) = KeyMaterial();
        var (store, info) = await StoreWithVectorKeyAsync();

        var expected = length < 0 ? "*not a valid BBS per-verifier linkability draft-05 commitment*" : $"*must be {(holderBinding ? 176 : 144)} bytes*";
        await FluentActions.Awaiting(() => CreateAsync(holderBinding, sk, hmac, commitment, W3cEntropy()))
            .Should().ThrowAsync<ProofGenerationException>().WithMessage(expected);
        await FluentActions.Awaiting(() => CreateInStoreAsync(holderBinding, store, info, hmac, commitment, W3cEntropy()))
            .Should().ThrowAsync<ProofGenerationException>().WithMessage(expected);
        store.Calls.Should().BeEmpty();
    }

    public static TheoryData<string> Entropies => new() { "empty", "31 bytes", "33 bytes", "zero", "group order", "all ones" };

    [BbsTheory]
    [MemberData(nameof(Entropies))]
    public async Task IssuanceRefusesAnInvalidEntropyBeforeTheStoreIsCalled(string entropy)
    {
        var value = entropy switch
        {
            "empty" => [],
            "31 bytes" => W3cEntropy()[..31],
            "33 bytes" => [0, .. W3cEntropy()],
            "zero" => new byte[32],
            "group order" => Convert.FromHexString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"),
            _ => Enumerable.Repeat((byte)0xff, 32).ToArray(),
        };
        var (sk, hmac) = KeyMaterial();
        var (store, info) = await StoreWithVectorKeyAsync();

        foreach (var holderBinding in new[] { false, true })
        {
            await FluentActions.Awaiting(() => CreateAsync(holderBinding, sk, hmac, W3cCommitment(holderBinding), value))
                .Should().ThrowAsync<ProofGenerationException>().WithMessage("The signer_nym_entropy must be 32 bytes*");
            await FluentActions.Awaiting(() => CreateInStoreAsync(holderBinding, store, info, hmac, W3cCommitment(holderBinding), value))
                .Should().ThrowAsync<ProofGenerationException>().WithMessage("The signer_nym_entropy must be 32 bytes*");
        }

        store.Calls.Should().BeEmpty();
    }

    [BbsTheory]
    [InlineData(79)]
    [InlineData(0)]
    public async Task KeyStoreIssuanceRefusesASignatureOfTheWrongLength(int length)
    {
        var (store, info) = await StoreWithVectorKeyAsync();
        store.TamperPseudonymSignature = (_, signature) => length == 0 ? null : signature[..length];
        var (_, hmac) = KeyMaterial();

        foreach (var holderBinding in new[] { false, true })
        {
            await FluentActions.Awaiting(() => CreateInStoreAsync(holderBinding, store, info, hmac, W3cCommitment(holderBinding), W3cEntropy()))
                .Should().ThrowAsync<ProofGenerationException>().WithMessage($"*pseudonym BBS signature of {length} bytes, not 80*");
        }
    }

    // As PR #104 does for the baseline and holder binding: a base proof's size depends only on inputs known before
    // signing (the signature and the public key have fixed widths, the entropy is an input), so an oversized pseudonym
    // base proof is refused before anything signs or the store is called. With the W3C license, a pseudonym base proof is
    // 323 + 8·n bytes for n copies of "/issuer" (34 bytes more than a holder-binding one, for the entropy): 98,263 copies
    // give a 1,048,571-character proofValue and 98,264 exceed 1,048,576.
    [BbsTheory]
    [InlineData(false, 98_264)]
    [InlineData(true, 98_264)]
    [InlineData(false, 98_263)]
    [InlineData(true, 98_263)]
    public async Task KeyStoreIssuanceRefusesAnOversizedProofBeforeTheStoreIsCalled(bool holderBinding, int pointerCount)
    {
        var (store, info) = await StoreWithVectorKeyAsync();
        var (_, hmac) = KeyMaterial();
        var pointers = Enumerable.Repeat("/issuer", pointerCount).ToArray();
        var suite = Suite();

        Task<DataIntegrityProof> Issue() => holderBinding
            ? suite.CreateHolderBindingPseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, pointers,
                W3cCommitment(true), W3cEntropy())
            : suite.CreatePseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac, pointers,
                W3cCommitment(false), W3cEntropy());

        if (pointerCount > 98_263)
        {
            await ((Func<Task>)Issue).Should().ThrowAsync<ProofGenerationException>()
                .WithMessage("The bbs-2023 proofValue would exceed 1048576 characters.");
            store.Calls.Should().BeEmpty();
            return;
        }

        var proof = await Issue();
        proof.ProofValue!.Length.Should().Be(1_048_571);
        store.Calls.Should().Equal("GetInfoAsync(alias, instanceId)", nameof(ICapableKeyStore.SignBbsPseudonymAsync));
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task RawKeyIssuanceRefusesAnOversizedProofBeforeSigning(bool holderBinding)
    {
        // A provider that counts every BBS call and throws: the size refusal must come first.
        var provider = new FakePseudonymProvider(available: true, pseudonyms: true);
        var (sk, hmac) = KeyMaterial();
        var pointers = Enumerable.Repeat("/issuer", 98_264).ToArray();
        var suite = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), provider);

        Func<Task> issue = holderBinding
            ? () => suite.CreateHolderBindingPseudonymBaseProofAsync(License(), LicenseOptions(), sk, hmac, pointers, W3cCommitment(true), W3cEntropy())
            : () => suite.CreatePseudonymBaseProofAsync(License(), LicenseOptions(), sk, hmac, pointers, W3cCommitment(false), W3cEntropy());

        await issue.Should().ThrowAsync<ProofGenerationException>().WithMessage("The bbs-2023 proofValue would exceed 1048576 characters.");
        provider.Calls.Should().Be(0);
    }

    [BbsFact]
    public async Task AWrongStoreSignatureIsCaughtByTheHoldersBaseVerification()
    {
        // The issuer cannot verify a pseudonym signature with NetCrypto 2.0.0 (documented); the holder can.
        var (store, info) = await StoreWithVectorKeyAsync();
        store.TamperPseudonymSignature = (request, _) =>
        {
            var (sk, _) = KeyMaterial();
            return Provider.SignPseudonym(sk, request.Profile, request.CommitmentWithProof.Span, RandomScalar(),
                request.Messages.Select(m => m.ToArray()).ToList(), request.Header.Span);
        };
        var (_, hmac) = KeyMaterial();

        var proof = await CreateInStoreAsync(false, store, info, hmac, W3cCommitment(false), W3cEntropy());
        using var state = await W3cStateAsync(false);

        AssertReason(Suite().VerifyPseudonymBaseProof(Embed(License(), proof), IssuerKey(), state).ProofResults.Single(),
            ProofProblemCodes.CryptographicVerificationFailed, "The BBS base proof did not verify.");
    }

    [BbsFact]
    public async Task IssuanceOverTheProfileCapIsRefused()
    {
        var document = License().Deserialize<JsonObject>()!;
        var subject = (JsonObject)document["credentialSubject"]!;
        for (var i = 0; i <= Bbs2023Cryptosuite.HolderBindingMaxMessages; i++)
        {
            subject["https://example.org/p" + i] = "v";
        }

        var (sk, hmac) = KeyMaterial();
        var act = () => Suite().CreatePseudonymBaseProofAsync(JsonSerializer.SerializeToElement(document), LicenseOptions(), sk, hmac,
            Pointers("licenseMandatory.json"), W3cCommitment(false), W3cEntropy());

        await act.Should().ThrowAsync<ProofGenerationException>().WithMessage("BBS pseudonyms support at most 4096 non-mandatory statements*");
    }

    [BbsFact]
    public async Task NullArgumentsThrowArgumentNullException()
    {
        var suite = Suite();
        using var state = await W3cStateAsync(false);
        var secured = await IssueW3cAsync(false);
        var (sk, hmac) = KeyMaterial();
        var (proof, unsecured) = Split(await DeriveW3cAsync(false, ContextA));

        FluentActions.Invoking(() => suite.DerivePseudonymProof(secured, [], PresentationHeader, null!, ContextA)).Should().Throw<ArgumentNullException>();
        FluentActions.Invoking(() => suite.DerivePseudonymProof(secured, null!, PresentationHeader, state, ContextA)).Should().Throw<ArgumentNullException>();
        FluentActions.Invoking(() => suite.VerifyPseudonymBaseProof(secured, IssuerKey(), null!)).Should().Throw<ArgumentNullException>();
        FluentActions.Invoking(() => { _ = suite.VerifyPseudonymBaseProofAsync(secured, IssuerResolver(), null!); }).Should().Throw<ArgumentNullException>();
        FluentActions.Invoking(() => suite.VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), null!)).Should().Throw<ArgumentNullException>();
        await FluentActions.Awaiting(() => suite.CreatePseudonymBaseProofAsync(License(), LicenseOptions(), sk, hmac, null!, W3cCommitment(false), W3cEntropy()))
            .Should().ThrowAsync<ArgumentNullException>();
    }

    // ------------------------------------------------------------------ holder handles

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task ADurableCustodyHandleReopenedAfterIssuanceDerives(bool holderBinding)
    {
        var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nymSecret = await custody.CreatePseudonymSecretAsync();
        BbsHolderBindingSecretReference? holderSecret = holderBinding ? await custody.CreateHolderBindingSecretAsync() : null;
        BbsPseudonymIssuanceReference issuance;
        byte[] commitment;
        using (var created = await custody.CreatePseudonymCommitmentAsync(nymSecret, holderSecret))
        {
            issuance = created.Reference;
            commitment = created.CommitmentWithProof;
        }

        var secured = await IssueAsync(holderBinding, commitment, RandomScalar());
        using var reopened = await custody.OpenPseudonymCommitmentAsync(nymSecret, issuance, holderSecret);

        Suite().VerifyPseudonymBaseProof(secured, IssuerKey(), reopened).Verified.Should().BeTrue();
        VerifiedPseudonym(Suite().DerivePseudonymProof(secured, [], PresentationHeader, reopened, ContextA), ContextA).Should().HaveCount(48);
    }

    [BbsFact]
    public async Task DisposedHandlesThrowObjectDisposedException()
    {
        var secured = await IssueW3cAsync(false);
        var state = await W3cStateAsync(false);
        state.Dispose();

        FluentActions.Invoking(() => Suite().DerivePseudonymProof(secured, [], PresentationHeader, state, ContextA))
            .Should().Throw<ObjectDisposedException>();
        FluentActions.Invoking(() => Suite().VerifyPseudonymBaseProof(secured, IssuerKey(), state))
            .Should().Throw<ObjectDisposedException>();

        using var nym = Provider.CreatePseudonymSecret();
        var holder = ((IBbsHolderBindingProvider)Provider).CreateHolderBindingSecret();
        using var bound = Provider.CreatePseudonymCommitment(nym, holder);
        var boundBase = await IssueAsync(true, bound.CommitmentWithProof, RandomScalar());
        holder.Dispose();
        FluentActions.Invoking(() => Suite().DerivePseudonymProof(boundBase, [], PresentationHeader, bound, ContextA))
            .Should().Throw<ObjectDisposedException>();
    }

    [BbsFact]
    public async Task AHandleWithAnUnknownProfileOrFromAnotherImplementationThrowsArgumentException()
    {
        var secured = await IssueW3cAsync(false);

        FluentActions.Invoking(() => Suite().DerivePseudonymProof(secured, [], PresentationHeader, new ForeignCommitment((BbsPseudonymProfile)7), ContextA))
            .Should().Throw<ArgumentException>().WithParameterName("pseudonymCommitment");
        await FluentActions.Awaiting(() => Suite().VerifyPseudonymBaseProofAsync(secured, IssuerResolver(), new ForeignCommitment((BbsPseudonymProfile)7)))
            .Should().ThrowAsync<ArgumentException>().WithParameterName("pseudonymCommitment");
        FluentActions.Invoking(() => Suite().DerivePseudonymProof(secured, [], PresentationHeader, new ForeignCommitment(BbsPseudonymProfile.Pseudonym), ContextA))
            .Should().Throw<ArgumentException>().WithParameterName("commitment");
        FluentActions.Invoking(() => Suite().VerifyPseudonymBaseProof(secured, IssuerKey(), new ForeignCommitment(BbsPseudonymProfile.Pseudonym)))
            .Should().Throw<ArgumentException>().WithParameterName("commitment");
    }

    // ------------------------------------------------------------------ limits and capability

    [BbsTheory]
    [InlineData(23, true)]
    [InlineData(22, false)]
    public async Task TheConfiguredMessageLimitCountsIssuerMessages(int limit, bool verifies)
    {
        foreach (var holderBinding in new[] { false, true })
        {
            var reveal = await DeriveW3cAsync(holderBinding, ContextA);
            var (proof, unsecured) = Split(reveal);
            var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(limit, new RdfcDocumentCanonicalizer(new VdlLoader()));
            var registry = CryptosuiteRegistry.CreateDefault();
            registry.Register(suite);

            foreach (var result in new[] { suite.VerifyProof(unsecured, proof, IssuerKey()), new DataIntegrityProofPipeline(registry).Verify(reveal, IssuerKey()).ProofResults.Single() })
            {
                result.Verified.Should().Be(verifies);
                if (!verifies)
                {
                    result.Problems.Single().Message.Should().Be("The BBS derived proof has a message count of 23, exceeding the verification limit of 22.");
                }
            }
        }
    }

    [BbsFact]
    public async Task TheProfileCapBoundsAConfiguredLimitAboveIt()
    {
        var (proof, unsecured) = Split(await DeriveW3cAsync(false, ContextA));
        var derived = Nym.Decode(proof.ProofValue!);
        var shaped = derived with { BbsProof = Reframed(new byte[344 + 32 * (5_000 - derived.Selective.Length)]), Length = 5_000 };
        var suite = Bbs2023Cryptosuite.CreateWithProofMessageLimit(int.MaxValue, new RdfcDocumentCanonicalizer(new VdlLoader()));

        AssertReason(suite.VerifyProof(unsecured, proof with { ProofValue = shaped.Encode() }, IssuerKey()), null,
            "The BBS derived proof has a message count of 5000, exceeding the verification limit of 4096.");
    }

    [BbsFact]
    public void PseudonymsAreAvailableWithTheNativeLibrary() => new Bbs2023Cryptosuite().IsPseudonymAvailable.Should().BeTrue();

    [BbsFact]
    public async Task AProviderWithoutPseudonymsFailsTheProofOnEveryEntryPointAndRefusesIssuance()
    {
        var provider = new FakePseudonymProvider(available: true, pseudonyms: false);
        var verifier = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), provider);
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(verifier);
        var pipeline = new DataIntegrityProofPipeline(registry);
        var reveal = await DeriveW3cAsync(false, ContextA);
        var (proof, unsecured) = Split(reveal);

        verifier.IsPseudonymAvailable.Should().BeFalse();
        foreach (var result in new[]
        {
            verifier.VerifyProof(unsecured, proof, IssuerKey()),
            verifier.VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), ContextA),
            pipeline.Verify(reveal, IssuerKey()).ProofResults.Single(),
            (await pipeline.VerifyAsync(reveal, IssuerResolver())).ProofResults.Single(),
        })
        {
            AssertReason(result, ProofProblemCodes.UnsupportedBbsFeature,
                "This host's BBS library does not provide BBS pseudonyms, so the derived proof cannot be verified here.");
        }

        provider.PseudonymCalls.Should().Be(0);
        var (store, info) = await StoreWithVectorKeyAsync();
        var (_, hmac) = KeyMaterial();
        await FluentActions.Awaiting(() => verifier.CreatePseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac,
            Pointers("licenseMandatory.json"), W3cCommitment(false), W3cEntropy())).Should().ThrowAsync<BbsUnavailableException>();
        store.Calls.Should().BeEmpty();
    }

    [Fact]
    public void WithoutAnyBbsLibraryAPseudonymProofStillThrowsTheCapabilityException()
    {
        var verifier = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), new FakePseudonymProvider(available: false, pseudonyms: false));
        var (proof, unsecured) = Split(Fx.Json("generated", "bbs-2023-pseudonym", "grotto-derived-reveal.json"));

        FluentActions.Invoking(() => verifier.VerifyProof(unsecured, proof, IssuerKey())).Should().Throw<BbsUnavailableException>();
    }

    // ------------------------------------------------------------------ guards the mutation sweep found untested

    // A copy of the license credential with 4,097 extra non-mandatory statements, carrying the given base proof.
    private static JsonElement OverCap(JsonElement secured)
    {
        var document = secured.Deserialize<JsonObject>()!;
        var subject = (JsonObject)document["credentialSubject"]!;
        for (var i = 0; i <= Bbs2023Cryptosuite.HolderBindingMaxMessages; i++)
        {
            subject["https://example.org/p" + i] = "v";
        }

        return JsonSerializer.SerializeToElement(document);
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task PseudonymBaseVerificationOverTheProfileCapReportsTheCap(bool holderBinding)
    {
        var overCap = OverCap(await IssueW3cAsync(holderBinding));
        using var state = await W3cStateAsync(holderBinding);

        foreach (var result in new[]
        {
            Suite().VerifyPseudonymBaseProof(overCap, IssuerKey(), state),
            await Suite().VerifyPseudonymBaseProofAsync(overCap, IssuerResolver(), state),
        })
        {
            result.ProofResults.Single().Problems.Single().Message.Should().StartWith(
                "BBS pseudonyms support at most 4096 non-mandatory statements; the document has ");
        }
    }

    [BbsFact]
    public async Task AHostWithoutPseudonymsThrowsItsCapabilityErrorForAnOverCapBase()
    {
        // FakePseudonymProvider(available: true, pseudonyms: false) reports holder binding as available.
        var verifier = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), new FakePseudonymProvider(available: true, pseudonyms: false));
        var overCap = OverCap(await IssueW3cAsync(false));
        using var state = await W3cStateAsync(false);

        FluentActions.Invoking(() => verifier.VerifyPseudonymBaseProof(overCap, IssuerKey(), state)).Should().Throw<BbsUnavailableException>();
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task DerivationOverTheProfileCapIsRefused(bool holderBinding)
    {
        var overCap = OverCap(await IssueW3cAsync(holderBinding));
        using var state = await W3cStateAsync(holderBinding);

        FluentActions.Invoking(() => Suite().DerivePseudonymProof(overCap, [], PresentationHeader, state, ContextA))
            .Should().Throw<ProofGenerationException>().WithMessage("BBS pseudonyms support at most 4096 non-mandatory statements; the document has *");
    }

    [BbsFact]
    public async Task KeyStoreIssuanceOnAHostWithoutPseudonymsCallsNoPseudonymOperation()
    {
        var provider = new FakePseudonymProvider(available: true, pseudonyms: false);
        var issuer = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(new VdlLoader()), provider);
        var (store, info) = await StoreWithVectorKeyAsync();
        var (_, hmac) = KeyMaterial();

        await FluentActions.Awaiting(() => issuer.CreatePseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac,
                Pointers("licenseMandatory.json"), W3cCommitment(false), W3cEntropy()))
            .Should().ThrowAsync<BbsUnavailableException>().WithMessage("*does not provide BBS pseudonyms on this host*");
        await FluentActions.Awaiting(() => issuer.CreateHolderBindingPseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac,
                Pointers("licenseMandatory.json"), W3cCommitment(true), W3cEntropy()))
            .Should().ThrowAsync<BbsUnavailableException>().WithMessage("*does not provide BBS pseudonyms on this host*");
        provider.PseudonymCalls.Should().Be(0);
        store.Calls.Should().BeEmpty();
    }

    [BbsFact]
    public async Task TheExpectedContextIsSnapshotBeforeCallerCallbacks()
    {
        var (proof, unsecured) = Split(await DeriveW3cAsync(false, ContextA));
        byte[] expectation = [.. ContextA];
        var suite = new Bbs2023Cryptosuite(new HookedVdlCanonicalizer(() => expectation[0] = 0));

        var result = suite.VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), expectation);

        result.Verified.Should().BeTrue(string.Join("; ", result.Problems.Select(p => p.Message)));
        result.PseudonymContext.Should().Equal(ContextA);
        expectation[0].Should().Be(0, "the caller's canonicalizer ran and changed the caller's array");
    }

    private sealed class HookedVdlCanonicalizer(Action during) : IRdfCanonicalizer
    {
        private readonly RdfcDocumentCanonicalizer _inner = new(new VdlLoader());

        public byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
        {
            during();
            return _inner.CanonicalizeJsonLd(document, hashAlgorithm);
        }

        public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
        {
            during();
            return _inner.CanonicalizeNQuads(nQuads, hashAlgorithm);
        }

        public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
        {
            during();
            return _inner.CanonicalizeNQuadsToMap(nQuads, hashAlgorithm);
        }
    }

    [BbsTheory]
    [MemberData(nameof(BothFeatures))]
    public async Task AnInvalidEntropyIsRefusedBeforeTheDocumentIsProcessed(bool holderBinding)
    {
        // The document is also over the profile cap; the entropy is the input fault reported, before the document is
        // transformed (ValidateBaseProofRequest runs before PrepareBaseProof).
        var (sk, hmac) = KeyMaterial();
        var overCap = OverCap(License());
        Task<DataIntegrityProof> Create() => holderBinding
            ? Suite().CreateHolderBindingPseudonymBaseProofAsync(overCap, LicenseOptions(), sk, hmac, Pointers("licenseMandatory.json"), W3cCommitment(true), new byte[32])
            : Suite().CreatePseudonymBaseProofAsync(overCap, LicenseOptions(), sk, hmac, Pointers("licenseMandatory.json"), W3cCommitment(false), new byte[32]);

        await FluentActions.Awaiting(Create).Should().ThrowAsync<ProofGenerationException>().WithMessage("The signer_nym_entropy must be 32 bytes*");
    }

    [BbsFact]
    public async Task BothBaseVerifiersReadAHandleAsThePseudonymStateTheirParameterNames()
    {
        // A handle that implements both NetCrypto interfaces: the parameter type, not the runtime type, selects the
        // feature, for the sync and async verifiers alike (adversarial pass 1).
        var pseudonymBase = await IssueW3cAsync(false);
        var dual = new DualHandle();

        FluentActions.Invoking(() => Suite().VerifyPseudonymBaseProof(pseudonymBase, IssuerKey(), dual))
            .Should().Throw<ArgumentException>().WithParameterName("commitment");
        await FluentActions.Awaiting(() => Suite().VerifyPseudonymBaseProofAsync(pseudonymBase, IssuerResolver(), dual))
            .Should().ThrowAsync<ArgumentException>().WithParameterName("commitment");
        AssertReason(Suite().VerifyPseudonymBaseProof(HB("addSignedSDBase.json"), IssuerKey(), dual).ProofResults.Single(),
            ProofProblemCodes.UnexpectedBbsFeature, "The proofValue is not a valid bbs-2023 base proof.");
        AssertReason((await Suite().VerifyPseudonymBaseProofAsync(HB("addSignedSDBase.json"), IssuerResolver(), dual)).ProofResults.Single(),
            ProofProblemCodes.UnexpectedBbsFeature, "The proofValue is not a valid bbs-2023 base proof.");
    }

    [BbsFact]
    public async Task DerivationChecksTheContextBeforeReadingTheHandle()
    {
        var secured = await IssueW3cAsync(false);

        FluentActions.Invoking(() => Suite().DerivePseudonymProof(secured, [], PresentationHeader, new ThrowingProfileHandle(), Array.Empty<byte>()))
            .Should().Throw<ProofGenerationException>().WithMessage("The pseudonym context must be 1 byte through 1 MiB.");
        FluentActions.Invoking(() => Suite().DerivePseudonymProof(secured, [], PresentationHeader, new ThrowingProfileHandle(), ContextA))
            .Should().Throw<InvalidOperationException>().WithMessage("profile read");
    }

    private sealed class DualHandle : IBbsPseudonymCommitment, IBbsHolderBindingCommitment
    {
        public BbsPseudonymProfile Profile => BbsPseudonymProfile.Pseudonym;

        public byte[] CommitmentWithProof => new byte[144];

        public void Dispose()
        {
        }
    }

    private sealed class ThrowingProfileHandle : IBbsPseudonymCommitment
    {
        public BbsPseudonymProfile Profile => throw new InvalidOperationException("profile read");

        public byte[] CommitmentWithProof => new byte[144];

        public void Dispose()
        {
        }
    }

    // ------------------------------------------------------------------ helpers

    private const string Alias = "issuer";

    private static JsonElement Vector(params string[] path) => Fx.Json(["w3c", "vc-di-bbs", "TestVectors", .. path]);

    private static JsonElement HB(string name) => Vector("HolderBinding", name);

    private static JsonElement Draft05(string name) => Fx.Json("ietf", "bbs-per-verifier-linkability-05", "sha256-known-answers.json").GetProperty(name);

    private static byte[] Hex(JsonElement element, string name) => Convert.FromHexString(element.GetProperty(name).GetString()!);

    private static List<byte[]> Draft05Messages()
        => Draft05("nymSignature003").GetProperty("messages").EnumerateArray().Select(m => Convert.FromHexString(m[1].GetString()!)).ToList();

    private static string[] Pointers(string name)
        => Vector("FeatureInputs", name).EnumerateArray().Select(pointer => pointer.GetString()!).ToArray();

    private static JsonElement License() => Vector("FeatureInputs", "license.json");

    private static DataIntegrityProof LicenseOptions()
        => Vector("Pseudonym", "addSignedSDBase.json").GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)! with { ProofValue = null };

    private static byte[] W3cCommitment(bool holderBinding)
        => Convert.FromHexString(Vector(holderBinding ? "PseudonymHB" : "Pseudonym", "commitmentInfo.json").GetProperty("commitmentWithProof").GetString()!);

    private static byte[] W3cBlind(bool holderBinding)
        => Convert.FromHexString(Vector(holderBinding ? "PseudonymHB" : "Pseudonym", "commitmentInfo.json").GetProperty("secretProverBlind").GetString()!);

    private static byte[] W3cEntropy() => Convert.FromHexString(Vector("FeatureInputs", "signerNymEntropy.json").GetProperty("signerNymEntropyHex").GetString()!);

    private static byte[] ProverNym() => Convert.FromHexString(Vector("FeatureInputs", "proverNym.json").GetProperty("proverNymHex").GetString()!);

    private static byte[] HolderSecret() => Convert.FromHexString(Vector("FeatureInputs", "holderSecret.json").GetProperty("holderSecretHex").GetString()!);

    private static string PinnedBase(bool holderBinding)
        => Fx.Json("generated", "bbs-2023-pseudonym", "w3c-input-bases.json").GetProperty(holderBinding ? "holderBindingPseudonym" : "pseudonym").GetString()!;

    // A canonical nonzero scalar: 32 random bytes with the top bits cleared, so below the group order.
    private static byte[] RandomScalar()
    {
        var scalar = RandomNumberGenerator.GetBytes(32);
        scalar[0] &= 0x3f;
        scalar[31] |= 1;
        return scalar;
    }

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

    private static string MultikeyOf(string verificationMethod) => verificationMethod["did:key:".Length..verificationMethod.IndexOf('#')];

    private static PublicKeyMaterial IssuerKey() => PublicKeyMaterial.FromMultikey(MultikeyOf(LicenseOptions().VerificationMethod!));

    private static PublicKeyMaterial BaselineKey(JsonElement document)
        => PublicKeyMaterial.FromMultikey(MultikeyOf(document.GetProperty("proof").GetProperty("verificationMethod").GetString()!));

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

    private static string ProofValueOf(JsonElement secured) => secured.GetProperty("proof").GetProperty("proofValue").GetString()!;

    private static Task<DataIntegrityProof> CreateAsync(bool holderBinding, byte[] sk, byte[] hmac, byte[] commitment, byte[] entropy)
        => holderBinding
            ? Suite().CreateHolderBindingPseudonymBaseProofAsync(License(), LicenseOptions(), sk, hmac, Pointers("licenseMandatory.json"), commitment, entropy)
            : Suite().CreatePseudonymBaseProofAsync(License(), LicenseOptions(), sk, hmac, Pointers("licenseMandatory.json"), commitment, entropy);

    private static Task<DataIntegrityProof> CreateInStoreAsync(
        bool holderBinding, RecordingCapableKeyStore store, StoredKeyInfo info, byte[] hmac, byte[] commitment, byte[] entropy)
        => holderBinding
            ? Suite().CreateHolderBindingPseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac,
                Pointers("licenseMandatory.json"), commitment, entropy)
            : Suite().CreatePseudonymBaseProofAsync(License(), LicenseOptions(), store, Alias, info.InstanceId, hmac,
                Pointers("licenseMandatory.json"), commitment, entropy);

    private static async Task<JsonElement> IssueAsync(bool holderBinding, byte[] commitment, byte[] entropy)
    {
        var (sk, hmac) = KeyMaterial();
        return Embed(License(), await CreateAsync(holderBinding, sk, hmac, commitment, entropy));
    }

    private static Task<JsonElement> IssueW3cAsync(bool holderBinding) => IssueAsync(holderBinding, W3cCommitment(holderBinding), W3cEntropy());

    private static async Task<JsonElement> DeriveW3cAsync(bool holderBinding, byte[] context)
    {
        var secured = await IssueW3cAsync(holderBinding);
        using var state = await W3cStateAsync(holderBinding);
        return Suite().DerivePseudonymProof(secured, Pointers("licenseSelective.json"), PresentationHeader, state, context);
    }

    private static async Task<(JsonElement Secured, IBbsPseudonymCommitment State)> FreshIssuanceAsync(bool holderBinding)
    {
        var state = await FreshStateAsync(holderBinding);
        return (await IssueAsync(holderBinding, state.CommitmentWithProof, RandomScalar()), state);
    }

    // A fresh holder through durable custody, so the holder secret's lifetime follows the handle.
    private static async Task<IBbsStoredPseudonymCommitment> FreshStateAsync(bool holderBinding)
    {
        var custody = new BbsHolderStateCustody(new InMemoryBbsHolderStateStore());
        var nym = await custody.CreatePseudonymSecretAsync();
        BbsHolderBindingSecretReference? holder = holderBinding ? await custody.CreateHolderBindingSecretAsync() : null;
        return await custody.CreatePseudonymCommitmentAsync(nym, holder);
    }

    private static Task<IBbsStoredPseudonymCommitment> W3cStateAsync(bool holderBinding)
        => StateAsync(ProverNym(), holderBinding ? HolderSecret() : null, W3cCommitment(holderBinding), W3cBlind(holderBinding));

    // Holder state loaded through NetCrypto's v1 holder-state record format: "NCHB", version 1, the kind (1 holder-binding
    // secret, 3 nym secret, 4 pseudonym issuance), the record's 16-byte id, then the secret; or the nym secret's id, the
    // profile byte, the holder secret's id (profile 1 only), the commitment and the 32-byte blinding factor (NetCrypto 2.0.0
    // BbsHolderStateRecord). Without a commitment, custody creates a fresh issuance over the given secrets.
    private static async Task<IBbsStoredPseudonymCommitment> StateAsync(
        byte[] proverNym, byte[]? holderSecret, byte[]? commitment = null, byte[]? blind = null)
    {
        var store = new InMemoryBbsHolderStateStore();
        var custody = new BbsHolderStateCustody(store);
        var nymId = RandomNumberGenerator.GetBytes(16);
        var nym = new BbsPseudonymSecretReference("pns-" + Convert.ToHexStringLower(nymId));
        await store.CreateAsync(nym.Value, (byte[])[.. "NCHB"u8, 1, 3, .. nymId, .. proverNym], CancellationToken.None);
        BbsHolderBindingSecretReference? holder = null;
        byte[] holderId = [];
        if (holderSecret is not null)
        {
            holderId = RandomNumberGenerator.GetBytes(16);
            holder = new BbsHolderBindingSecretReference("hbs-" + Convert.ToHexStringLower(holderId));
            await store.CreateAsync(holder.Value.Value, (byte[])[.. "NCHB"u8, 1, 1, .. holderId, .. holderSecret], CancellationToken.None);
        }

        if (commitment is null)
        {
            return await custody.CreatePseudonymCommitmentAsync(nym, holder);
        }

        var issuanceId = RandomNumberGenerator.GetBytes(16);
        var issuance = new BbsPseudonymIssuanceReference("pni-" + Convert.ToHexStringLower(issuanceId));
        byte[] record = [.. "NCHB"u8, 1, 4, .. issuanceId, .. nymId, (byte)(holderSecret is null ? 0 : 1), .. holderId, .. commitment, .. blind!];
        await store.CreateAsync(issuance.Value, record, CancellationToken.None);
        return await custody.OpenPseudonymCommitmentAsync(nym, issuance, holder);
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

    private static byte[] VerifiedPseudonym(JsonElement reveal, byte[] context)
    {
        var (proof, unsecured) = Split(reveal);
        var result = Suite().VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), context);
        result.Verified.Should().BeTrue(string.Join("; ", result.Problems.Select(p => p.Message)));
        return result.Pseudonym!;
    }

    // A base document whose proof value's components were changed by the caller and re-encoded.
    private static JsonElement Rewrite(JsonElement secured, Action<List<object>> change)
    {
        var bytes = Multibase.Decode(ProofValueOf(secured));
        var reader = new CborReader(bytes.AsMemory(3));
        var count = reader.ReadStartArray()!.Value;
        var components = new List<object>();
        for (var i = 0; i < count; i++)
        {
            components.Add(reader.PeekState() == CborReaderState.ByteString ? reader.ReadByteString() : reader.ReadEncodedValue().ToArray());
        }

        change(components);
        var writer = new CborWriter();
        writer.WriteStartArray(components.Count);
        for (var i = 0; i < components.Count; i++)
        {
            if (i == 4)
            {
                writer.WriteEncodedValue((byte[])components[i]);
            }
            else
            {
                writer.WriteByteString((byte[])components[i]);
            }
        }

        writer.WriteEndArray();
        var value = Multibase.Encode([.. bytes[..3], .. writer.Encode()], MultibaseEncoding.Base64Url);
        return Fx.Mutate(secured, d => d["proof"]!["proofValue"] = value);
    }

    private static string MutateBase(string proofValue, string mutation)
    {
        var bytes = Multibase.Decode(proofValue);
        var reader = new CborReader(bytes.AsMemory(3));
        reader.ReadStartArray();
        var parts = Enumerable.Range(0, 4).Select(_ => reader.ReadByteString()).ToArray();
        var pointers = reader.ReadEncodedValue().ToArray();
        var entropy = reader.ReadByteString();
        var writer = new CborWriter();
        writer.WriteStartArray(mutation switch { "five components" => 5, "seven components" => 7, _ => 6 });
        foreach (var part in parts)
        {
            writer.WriteByteString(part);
        }

        writer.WriteEncodedValue(pointers);
        switch (mutation)
        {
            case "five components":
                break;
            case "tagged entropy":
                writer.WriteTag(CborTag.UnsignedBigNum);
                writer.WriteByteString(entropy);
                break;
            case "31-byte entropy":
                writer.WriteByteString(entropy[..31]);
                break;
            case "33-byte entropy":
                writer.WriteByteString([0, .. entropy]);
                break;
            case "zero entropy":
                writer.WriteByteString(new byte[32]);
                break;
            case "entropy at the group order":
                writer.WriteByteString(Convert.FromHexString("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"));
                break;
            case "seven components":
                writer.WriteByteString(entropy);
                writer.WriteByteString(entropy);
                break;
            default:
                writer.WriteByteString(entropy);
                break;
        }

        writer.WriteEndArray();
        return Multibase.Encode([.. bytes[..3], .. writer.Encode()], MultibaseEncoding.Base64Url);
    }

    private static async Task<string> ProofValueOfAsync(string name) => name switch
    {
        "baseline base" => ProofValueOf(Vector("addSignedSDBase.json")),
        "baseline derived" => ProofValueOf(Vector("derivedRevealDocument.json")),
        "holder-binding base" => ProofValueOf(HB("addSignedSDBase.json")),
        "holder-binding derived" => ProofValueOf(Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json")),
        "pseudonym base" => ProofValueOf(await IssueW3cAsync(false)),
        "holder-binding pseudonym base" => ProofValueOf(await IssueW3cAsync(true)),
        "pseudonym derived" => ProofValueOf(await DeriveW3cAsync(false, ContextA)),
        "holder-binding pseudonym derived" => ProofValueOf(await DeriveW3cAsync(true, ContextA)),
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

    // A derived proof value's components, for building variants: the CRD's eight-component pseudonym layout, or a
    // holder-binding or W3C-vector layout read into the same shape.
    private sealed record Nym(
        byte Header, byte[] BbsProof, int[][] LabelMap, int[] Mandatory, int[] Selective, byte[] Ph, byte[] NymDomain,
        byte[] Pseudonym, ulong? Length, int Count)
    {
        public bool Extra { get; init; }

        public bool DropLength { get; init; }

        public bool DropPseudonym { get; init; }

        public bool TextNymDomain { get; init; }

        public static Nym Decode(string proofValue) => Read(proofValue, (reader, _) => (reader.ReadByteString(), reader.ReadByteString()));

        // The W3C vectors' seven components: no nym_domain, the pseudonym, then lengthBBSMessages.
        public static Nym DecodeVector(string proofValue) => Read(proofValue, (reader, _) => ([], reader.ReadByteString()));

        public static Nym DecodeHolderBinding(string proofValue) => Read(proofValue, (_, _) => ([], []));

        private static Nym Read(string proofValue, Func<CborReader, int, (byte[] Domain, byte[] Pseudonym)> pseudonymPart)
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
            var (domain, pseudonym) = pseudonymPart(reader, count);
            ulong? length = reader.PeekState() == CborReaderState.UnsignedInteger ? reader.ReadUInt64() : null;
            return new Nym(bytes[2], bbsProof, [.. labels], mandatory, selective, ph, domain, pseudonym, length, count);
        }

        public string Encode()
        {
            var pseudonymParts = Header is 0x07 or 0x09 && !DropPseudonym ? 2 : 0;
            var writer = new CborWriter();
            writer.WriteStartArray(5 + pseudonymParts + (DropLength || Length is null ? 0 : 1) + (Extra ? 1 : 0));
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
            if (pseudonymParts == 2)
            {
                if (TextNymDomain)
                {
                    writer.WriteTextString(Encoding.UTF8.GetString(NymDomain));
                }
                else
                {
                    writer.WriteByteString(NymDomain);
                }

                writer.WriteByteString(Pseudonym);
            }

            if (!DropLength && Length is { } length)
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

    // A pseudonym handle from another implementation, reporting the given profile.
    private sealed class ForeignCommitment(BbsPseudonymProfile profile) : IBbsPseudonymCommitment
    {
        public BbsPseudonymProfile Profile => profile;

        public byte[] CommitmentWithProof => new byte[144];

        public void Dispose()
        {
        }
    }

    // A provider with NetCrypto's interfaces whose native capabilities are switched off: every operation throws the
    // capability exception, as NetCrypto's does, and counts the pseudonym calls.
    private sealed class FakePseudonymProvider(bool available, bool pseudonyms) : IBbsPseudonymProvider
    {
        public int PseudonymCalls { get; private set; }

        public int Calls { get; private set; }

        public BbsCiphersuite Ciphersuite => BbsCiphersuite.Bls12381Sha256;

        public bool IsAvailable => available;

        public bool IsHolderBindingAvailable => available;

        public bool IsPseudonymAvailable => pseudonyms;

        public byte[] Sign(ReadOnlySpan<byte> privateKey, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default) => throw Absent();

        public bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default)
            => throw Absent();

        public byte[] DeriveProof(ReadOnlySpan<byte> publicKey, byte[] signature, IReadOnlyList<byte[]> messages, IReadOnlyList<int> revealedIndices,
            ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default) => throw Absent();

        public bool VerifyProof(ReadOnlySpan<byte> publicKey, byte[] proof, IReadOnlyList<byte[]> revealedMessages, IReadOnlyList<int> revealedIndices,
            ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default) => throw Absent();

        public IBbsHolderBindingSecret CreateHolderBindingSecret() => throw Absent();

        public IBbsHolderBindingCommitment CreateHolderBindingCommitment(IBbsHolderBindingSecret secret) => throw Absent();

        public byte[] SignHolderBinding(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> commitmentWithProof, IReadOnlyList<byte[]> messages,
            ReadOnlySpan<byte> header = default) => throw Absent();

        public bool VerifyHolderBindingSignature(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IBbsHolderBindingCommitment commitment,
            IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default) => throw Absent();

        public byte[] DeriveHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature, IBbsHolderBindingCommitment commitment,
            IReadOnlyList<byte[]> messages, IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default,
            ReadOnlySpan<byte> header = default) => throw Absent();

        public bool VerifyHolderBindingProof(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> proof, IReadOnlyList<byte[]> revealedMessages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw Absent();

        public IBbsPseudonymSecret CreatePseudonymSecret() => throw NymAbsent();

        public IBbsPseudonymCommitment CreatePseudonymCommitment(IBbsPseudonymSecret secret, IBbsHolderBindingSecret? holderBinding = null)
            => throw NymAbsent();

        public byte[] CreatePseudonymIssuerEntropy() => throw NymAbsent();

        public byte[] SignPseudonym(ReadOnlySpan<byte> privateKey, BbsPseudonymProfile profile, ReadOnlySpan<byte> commitmentWithProof,
            ReadOnlySpan<byte> issuerEntropy, IReadOnlyList<byte[]> messages, ReadOnlySpan<byte> header = default) => throw NymAbsent();

        public IBbsPseudonymCredential? VerifyAndFinalizePseudonym(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> signature,
            IBbsPseudonymCommitment commitment, ReadOnlySpan<byte> issuerEntropy, IReadOnlyList<byte[]> messages,
            ReadOnlySpan<byte> header = default) => throw NymAbsent();

        public BbsPseudonymPresentation DerivePseudonymProof(IBbsPseudonymCredential credential, ReadOnlySpan<byte> verifierContext,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default) => throw NymAbsent();

        public byte[]? VerifyPseudonymProof(ReadOnlySpan<byte> publicKey, BbsPseudonymProfile profile, ReadOnlySpan<byte> proof,
            ReadOnlySpan<byte> pseudonym, ReadOnlySpan<byte> verifierContext, IReadOnlyList<byte[]> revealedMessages,
            IReadOnlyList<int> revealedIndices, ReadOnlySpan<byte> presentationHeader = default, ReadOnlySpan<byte> header = default)
            => throw NymAbsent();

        private BbsUnavailableException Absent()
        {
            Calls++;
            return new("The fake BBS library is absent.");
        }

        private BbsUnavailableException NymAbsent()
        {
            Calls++;
            PseudonymCalls++;
            return new("The fake BBS library has no pseudonyms.");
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
