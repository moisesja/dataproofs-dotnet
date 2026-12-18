using System.Text.Json;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// The pseudonym headers (issue #74) go through the shared proof-value reader, so a pseudonym proof value must be in
/// CBOR's core deterministic encoding (RFC 8949 §4.2.1) as every other one must (see
/// <see cref="Bbs2023DeterministicEncodingTests"/>). Each variant rewrites one item of a pinned proof value: the bases this
/// library issues from the W3C inputs (<c>0x06</c>, <c>0x08</c>) and the Grotto-derived reveals (<c>0x07</c>,
/// <c>0x09</c>); every reader and every pseudonym entry point refuses each as a malformed proof value.
/// </summary>
public sealed class Bbs2023PseudonymEncodingTests
{
    private const string BaseMessage = "The proofValue is not a valid bbs-2023 base proof.";
    private const string DerivedMessage = "The proofValue is not a valid bbs-2023 derived proof.";
    private const string DeriveMessage = "The base proofValue is not a valid bbs-2023 base proof.";
    private static readonly byte[] PresentationHeader = Convert.FromHexString("113377aa");
    private static readonly byte[] Context = "https://car.rental.verifier.example/"u8.ToArray();

    private static readonly Dictionary<string, string> Fixtures = new(StringComparer.Ordinal)
    {
        ["0x06"] = Bases().GetProperty("pseudonym").GetString()!,
        ["0x07"] = CborEncodingVariants.ProofValueOf(Fx.Json("generated", "bbs-2023-pseudonym", "grotto-derived-reveal.json")),
        ["0x08"] = Bases().GetProperty("holderBindingPseudonym").GetString()!,
        ["0x09"] = CborEncodingVariants.ProofValueOf(Fx.Json("generated", "bbs-2023-pseudonym", "grotto-derived-reveal-hb.json")),
    };

    public static TheoryData<string, string, string> Forms()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var (header, proofValue) in Fixtures)
        {
            foreach (var (form, component) in CborEncodingVariants.Of(proofValue).Select(v => (v.Form, v.Component)).Distinct())
            {
                data.Add(header, form, component);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Forms))]
    public void TheReaderRefusesEveryEncodingButTheDeterministicOne(string header, string form, string component)
    {
        var proofValue = Fixtures[header];
        var original = CborEncodingVariants.Payload(proofValue);
        var variants = CborEncodingVariants.Of(proofValue).Where(v => v.Form == form && v.Component == component).ToList();

        // Positive control: the pinned value is deterministic and reads.
        original.IsDeterministic().Should().BeTrue();
        Parses(proofValue).Should().BeTrue();

        variants.Should().NotBeEmpty();
        foreach (var variant in variants)
        {
            if (variant.SameValue)
            {
                CborItem.Decode(variant.Payload, out _).SameValueAs(original).Should().BeTrue($"{variant} re-encodes the same value");
            }

            Parses(variant.ProofValue).Should().BeFalse($"{variant} is not the deterministic encoding");
        }
    }

    [Fact]
    public void EveryFormIsAppliedToEveryComponentOfEveryPseudonymHeader()
    {
        foreach (var (header, proofValue) in Fixtures)
        {
            var variants = CborEncodingVariants.Of(proofValue).ToList();
            var components = CborEncodingVariants.ComponentsOf(proofValue);
            components.Should().HaveCount(CborEncodingVariants.Payload(proofValue).Items.Length, header);
            foreach (var component in components)
            {
                var forms = variants.Where(v => v.Component == component).Select(v => v.Form).ToHashSet();
                forms.Should().Contain(["argument in 8 bytes", "tag 55799", "repeated component"], $"{header} {component}");
                if (component is not "lengthBBSMessages")
                {
                    forms.Should().Contain(f => f.StartsWith("indefinite length", StringComparison.Ordinal), $"{header} {component}");
                }
            }

            variants.Select(v => v.Form).Should().Contain(["trailing byte", "trailing item", "extra component"]);
            if (header is "0x06" or "0x08")
            {
                // The CBOR tag 2 (bignum) the W3C vectors put on signer_nym_entropy is among the refused tags.
                variants.Where(v => v.Component == "signer_nym_entropy").Select(v => v.Form).Should().Contain("tag 64");
            }
            else
            {
                variants.Where(v => v.Component is "nym_domain" or "pseudonym").Select(v => v.Form)
                    .Should().Contain(["indefinite length, two chunks", "tag 55799"]);
            }
        }
    }

    [BbsFact]
    public async Task ThePseudonymBaseVerifiersAndDerivationRefuseEveryVariantOfABaseProof()
    {
        foreach (var holderBinding in new[] { false, true })
        {
            var secured = Fx.Mutate(License(), d => d["proof"] = JsonSerializer.SerializeToNode(
                Options() with { ProofValue = Fixtures[holderBinding ? "0x08" : "0x06"] }, DataProofsJsonOptions.Default));
            using var state = await W3cStateAsync(holderBinding);
            var suite = Suite();

            suite.VerifyPseudonymBaseProof(secured, IssuerKey(), state).Verified.Should().BeTrue();
            (await suite.VerifyPseudonymBaseProofAsync(secured, IssuerResolver(), state)).Verified.Should().BeTrue();
            suite.DerivePseudonymProof(secured, [], PresentationHeader, state, Context).ValueKind.Should().Be(JsonValueKind.Object);

            foreach (var variant in CborEncodingVariants.Of(CborEncodingVariants.ProofValueOf(secured)))
            {
                var changed = CborEncodingVariants.WithProofValue(secured, variant.ProofValue);
                Bbs2023DeterministicEncodingTests.AssertMalformed(suite.VerifyPseudonymBaseProof(changed, IssuerKey(), state), BaseMessage, variant);
                Bbs2023DeterministicEncodingTests.AssertMalformed(
                    await suite.VerifyPseudonymBaseProofAsync(changed, IssuerResolver(), state), BaseMessage, variant);
                FluentActions.Invoking(() => suite.DerivePseudonymProof(changed, [], PresentationHeader, state, Context))
                    .Should().Throw<ProofGenerationException>(variant.ToString()).WithMessage(DeriveMessage);
            }
        }
    }

    [BbsFact]
    public async Task TheDerivedVerifiersRefuseEveryVariantOfAPseudonymProof()
    {
        var suite = Suite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023(new RdfcDocumentCanonicalizer(new VdlLoader())));
        var expect = new ProofVerificationOptions { ExpectedPseudonymContext = Context };
        foreach (var name in new[] { "grotto-derived-reveal.json", "grotto-derived-reveal-hb.json" })
        {
            var document = Fx.Json("generated", "bbs-2023-pseudonym", name);
            var proof = document.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
            var unsecured = Fx.Mutate(document, d => d.Remove("proof"));

            suite.VerifyProof(unsecured, proof, IssuerKey()).Verified.Should().BeTrue();
            suite.VerifyProofWithPseudonymContext(unsecured, proof, IssuerKey(), Context).Verified.Should().BeTrue();
            pipeline.Verify(document, IssuerKey(), expect).Verified.Should().BeTrue();
            (await pipeline.VerifyAsync(document, IssuerResolver(), expect)).Verified.Should().BeTrue();

            foreach (var variant in CborEncodingVariants.Of(proof.ProofValue!))
            {
                var changed = proof with { ProofValue = variant.ProofValue };
                var changedDocument = CborEncodingVariants.WithProofValue(document, variant.ProofValue);
                Bbs2023DeterministicEncodingTests.AssertMalformed(suite.VerifyProof(unsecured, changed, IssuerKey()), DerivedMessage, variant);
                Bbs2023DeterministicEncodingTests.AssertMalformed(
                    suite.VerifyProofWithPresentationHeader(unsecured, changed, IssuerKey(), PresentationHeader), DerivedMessage, variant);
                Bbs2023DeterministicEncodingTests.AssertMalformed(
                    suite.VerifyProofWithPseudonymContext(unsecured, changed, IssuerKey(), Context), DerivedMessage, variant);
                Bbs2023DeterministicEncodingTests.AssertMalformed(pipeline.Verify(changedDocument, IssuerKey(), expect), DerivedMessage, variant);
                Bbs2023DeterministicEncodingTests.AssertMalformed(
                    await pipeline.VerifyAsync(changedDocument, IssuerResolver(), expect), DerivedMessage, variant);
            }
        }
    }

    [Fact]
    public void TheW3cVectorsTaggedEntropyIsRefused()
    {
        // The W3C Pseudonym/ and PseudonymHB/ base vectors carry signer_nym_entropy as CBOR tag 2 (bignum); §3.2.1 step 6
        // forbids tags on the components. Their header and layout are otherwise refused too (Bbs2023PseudonymTests).
        foreach (var dir in new[] { "Pseudonym", "PseudonymHB" })
        {
            var proofValue = CborEncodingVariants.ProofValueOf(Fx.Json("w3c", "vc-di-bbs", "TestVectors", dir, "addSignedSDBase.json"));
            CborEncodingVariants.Payload(proofValue).Items[5].Tag.Should().Be(2UL);
            Bbs2023ProofValue.TryParseBaseProof(proofValue, Bbs2023Feature.HolderBindingPseudonym, out _, out _).Should().BeFalse();
        }
    }

    // ------------------------------------------------------------------ helpers

    private static JsonElement Bases() => Fx.Json("generated", "bbs-2023-pseudonym", "w3c-input-bases.json");

    private static JsonElement Vector(params string[] path) => Fx.Json(["w3c", "vc-di-bbs", "TestVectors", .. path]);

    private static JsonElement License() => Vector("FeatureInputs", "license.json");

    private static DataIntegrityProof Options()
        => Vector("Pseudonym", "addSignedSDBase.json").GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!
            with { ProofValue = null };

    private static PublicKeyMaterial IssuerKey() => PublicKeyMaterial.FromMultikey(Fx.MultikeyOf(Options().VerificationMethod!));

    private static StaticVerificationMethodResolver IssuerResolver()
        => Fx.SingleMethodResolver(Options().VerificationMethod!, Fx.MultikeyOf(Options().VerificationMethod!));

    private static Bbs2023Cryptosuite Suite() => new(new RdfcDocumentCanonicalizer(new VdlLoader()));

    private static bool Parses(string proofValue)
    {
        var header = CborEncodingVariants.Decode(proofValue)[2];
        bool parsed;
        string? reason;
        if (header is 0x06 or 0x08)
        {
            parsed = Bbs2023ProofValue.TryParseBaseProof(
                proofValue, header == 0x06 ? Bbs2023Feature.Pseudonym : Bbs2023Feature.HolderBindingPseudonym, out _, out reason);
        }
        else
        {
            parsed = Bbs2023ProofValue.TryParseDerivedProof(proofValue, out _, out reason);
        }

        reason.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata(proofValue, out _).Should().Be(parsed, "the metadata and verification readers agree");
        return parsed;
    }

    // The W3C holder state, through NetCrypto's v1 holder-state record format (see Bbs2023PseudonymTests).
    private static async Task<IBbsStoredPseudonymCommitment> W3cStateAsync(bool holderBinding)
    {
        var dir = holderBinding ? "PseudonymHB" : "Pseudonym";
        var info = Vector(dir, "commitmentInfo.json");
        var store = new InMemoryBbsHolderStateStore();
        var nymId = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var nym = new BbsPseudonymSecretReference("pns-" + Convert.ToHexStringLower(nymId));
        await store.CreateAsync(nym.Value, (byte[])[.. "NCHB"u8, 1, 3, .. nymId,
            .. Convert.FromHexString(Vector("FeatureInputs", "proverNym.json").GetProperty("proverNymHex").GetString()!)], CancellationToken.None);
        BbsHolderBindingSecretReference? holder = null;
        byte[] holderId = [];
        if (holderBinding)
        {
            holderId = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
            holder = new BbsHolderBindingSecretReference("hbs-" + Convert.ToHexStringLower(holderId));
            await store.CreateAsync(holder.Value.Value, (byte[])[.. "NCHB"u8, 1, 1, .. holderId,
                .. Convert.FromHexString(Vector("FeatureInputs", "holderSecret.json").GetProperty("holderSecretHex").GetString()!)], CancellationToken.None);
        }

        var issuanceId = System.Security.Cryptography.RandomNumberGenerator.GetBytes(16);
        var issuance = new BbsPseudonymIssuanceReference("pni-" + Convert.ToHexStringLower(issuanceId));
        byte[] record = [.. "NCHB"u8, 1, 4, .. issuanceId, .. nymId, (byte)(holderBinding ? 1 : 0), .. holderId,
            .. Convert.FromHexString(info.GetProperty("commitmentWithProof").GetString()!),
            .. Convert.FromHexString(info.GetProperty("secretProverBlind").GetString()!)];
        await store.CreateAsync(issuance.Value, record, CancellationToken.None);
        return await new BbsHolderStateCustody(store).OpenPseudonymCommitmentAsync(nym, issuance, holder);
    }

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
