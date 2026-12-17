using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Legacy.DataIntegrity;
using DataProofsDotnet.Legacy.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Legacy.Tests;

/// <summary>
/// <see cref="LegacyVariantVerification.ConstructedVariantOnly"/>: a verifier whose profile allows
/// one canonicalization variant must not accept a proof made with the other. The default,
/// <see cref="LegacyVariantVerification.Both"/>, still falls back (see <see cref="VariantIsolationTests"/>).
/// </summary>
public class ConstructedVariantOnlyTests
{
    // ed25519-2020/v1 defines the Ed25519Signature2020 proof terms. EcdsaSecp256r1Signature2019 has
    // no published context, so its proof terms come from undefined-terms/v2 (VCDM 2.0 §5.2).
    private const string Ed25519Contexts = """
        "https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/suites/ed25519-2020/v1",
        "https://www.w3.org/ns/credentials/undefined-terms/v2"
        """;

    private const string P256Contexts = """
        "https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"
        """;

    public static TheoryData<string, LegacyCanonicalization> Matrix() => new()
    {
        { Ed25519Signature2020Cryptosuite.ProofType, LegacyCanonicalization.Jcs },
        { Ed25519Signature2020Cryptosuite.ProofType, LegacyCanonicalization.Rdfc },
        { EcdsaSecp256r1Signature2019Cryptosuite.ProofType, LegacyCanonicalization.Jcs },
        { EcdsaSecp256r1Signature2019Cryptosuite.ProofType, LegacyCanonicalization.Rdfc },
    };

    private static ICryptosuite Suite(
        string legacyType, LegacyCanonicalization variant, LegacyVariantVerification verification)
        => legacyType == Ed25519Signature2020Cryptosuite.ProofType
            ? new Ed25519Signature2020Cryptosuite(variant, verification: verification)
            : new EcdsaSecp256r1Signature2019Cryptosuite(variant, verification: verification);

    private static LegacyCanonicalization Other(LegacyCanonicalization variant)
        => variant == LegacyCanonicalization.Jcs ? LegacyCanonicalization.Rdfc : LegacyCanonicalization.Jcs;

    private static JsonElement Document(string legacyType) => JsonSerializer.Deserialize<JsonElement>($$"""
        {
          "@context": [{{(legacyType == Ed25519Signature2020Cryptosuite.ProofType ? Ed25519Contexts : P256Contexts)}}],
          "id": "urn:uuid:constructed-variant-only",
          "claim": "value"
        }
        """);

    private static async Task<(DataIntegrityProof Proof, PublicKeyMaterial PublicKey)> SignAsync(
        string legacyType, LegacyCanonicalization variant, JsonElement? document = null, JsonElement? proofContext = null)
    {
        var keyType = legacyType == Ed25519Signature2020Cryptosuite.ProofType ? KeyType.Ed25519 : KeyType.P256;
        var keyPair = Fx.SeedKey(0x2c, keyType);
        var signer = Fx.Signer(keyPair);
        var options = new DataIntegrityProof
        {
            Type = legacyType,
            VerificationMethod = $"did:key:{signer.MultibasePublicKey}#{signer.MultibasePublicKey}",
            ProofPurpose = ProofPurposes.AssertionMethod,
            Created = "2026-10-28T00:00:00Z",
            Context = proofContext,
        };
        var proof = await Suite(legacyType, variant, LegacyVariantVerification.Both)
            .CreateProofAsync(document ?? Document(legacyType), options, signer);
        return (proof, PublicKeyMaterial.FromRaw(keyType, keyPair.PublicKey));
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task AcceptsItsOwnVariant(string legacyType, LegacyCanonicalization variant)
    {
        var (proof, publicKey) = await SignAsync(legacyType, variant);

        Suite(legacyType, variant, LegacyVariantVerification.ConstructedVariantOnly)
            .VerifyProof(Document(legacyType), proof, publicKey).Verified.Should().BeTrue();
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task RejectsTheOtherVariant(string legacyType, LegacyCanonicalization variant)
    {
        var (proof, publicKey) = await SignAsync(legacyType, Other(variant));

        var result = Suite(legacyType, variant, LegacyVariantVerification.ConstructedVariantOnly)
            .VerifyProof(Document(legacyType), proof, publicKey);

        result.Verified.Should().BeFalse("a proof made with the other variant must not verify");
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
    }

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task Default_StillAcceptsTheOtherVariant(string legacyType, LegacyCanonicalization variant)
    {
        var (proof, publicKey) = await SignAsync(legacyType, Other(variant));

        Suite(legacyType, variant, LegacyVariantVerification.Both)
            .VerifyProof(Document(legacyType), proof, publicKey).Verified.Should().BeTrue();
        (legacyType == Ed25519Signature2020Cryptosuite.ProofType
                ? (ICryptosuite)new Ed25519Signature2020Cryptosuite(variant)
                : new EcdsaSecp256r1Signature2019Cryptosuite(variant))
            .VerifyProof(Document(legacyType), proof, publicKey).Verified.Should().BeTrue(
                "omitting the verification argument keeps the fallback");
    }

    private static JsonElement LocalProofContext() => JsonSerializer.Deserialize<JsonElement>("""
        {"title":"https://schema.org/name"}
        """);

    private static ProofVerificationResult VerifyThroughPipeline(
        ICryptosuite suite, JsonElement document, DataIntegrityProof proof, PublicKeyMaterial publicKey)
    {
        var registry = new CryptosuiteRegistry();
        registry.Register(suite);
        var secured = Fx.Mutate(document, value => value["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        return new DataIntegrityProofPipeline(registry).Verify(secured, publicKey)
            .ProofResults.Should().ContainSingle().Which;
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, false)]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, true)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, false)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, true)]
    public async Task Rdfc_RequiresAnExplicitProofContextToMatchTheDocument(string legacyType, bool throughPipeline)
    {
        var document = Fx.Mutate(Document(legacyType), value =>
            value["@context"]!.AsArray().Add(LocalProofContext().Deserialize<JsonNode>()));
        var (issued, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Rdfc, document);
        var strict = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);
        ProofVerificationResult Verify(ICryptosuite suite, DataIntegrityProof proof) => throughPipeline
            ? VerifyThroughPipeline(suite, document, proof, publicKey)
            : suite.VerifyProof(document, proof, publicKey);

        Verify(strict, issued).Verified.Should().BeTrue();

        // Both arrays have the same shape. The last entry defines a different, unused term.
        var context = document.GetProperty("@context").Deserialize<JsonArray>()!;
        context[^1] = new JsonObject { ["summary"] = "https://schema.org/description" };
        var differentContext = issued with { Context = Fx.ToElement(context) };
        var result = Verify(strict, differentContext);
        result.Problems.Single().Reason.Should().BeNull();
        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);

        // The signing input took the document's context, so the same proofValue verifies once the
        // conflicting context is removed or set to the document's.
        Verify(strict, differentContext with { Context = null }).Verified.Should().BeTrue();
        Verify(strict, differentContext with { Context = document.GetProperty("@context").Clone() }).Verified.Should().BeTrue();

        // A JCS-first verifier also applies the context rule when it tries RDFC.
        var fallback = Suite(legacyType, LegacyCanonicalization.Jcs, LegacyVariantVerification.Both);
        Verify(fallback, issued).Verified.Should().BeTrue();
        Verify(fallback, differentContext).Verified.Should().BeFalse();
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, false)]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, true)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, false)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, true)]
    public async Task Rdfc_ComparesTheProofContextAsJson(string legacyType, bool throughPipeline)
    {
        var document = Fx.Mutate(Document(legacyType), value => value["@context"]!.AsArray().Add(new JsonObject
        {
            ["title"] = "https://schema.org/name",
            ["summary"] = "https://schema.org/description",
        }));
        var (issued, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Rdfc, document);
        var strict = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);

        // The same members in another order: equal as JSON, different as text.
        var context = document.GetProperty("@context").Deserialize<JsonArray>()!;
        context[^1] = new JsonObject
        {
            ["summary"] = "https://schema.org/description",
            ["title"] = "https://schema.org/name",
        };
        var reordered = issued with { Context = Fx.ToElement(context) };
        reordered.Context!.Value.GetRawText().Should().NotBe(document.GetProperty("@context").GetRawText());

        var result = throughPipeline
            ? VerifyThroughPipeline(strict, document, reordered, publicKey)
            : strict.VerifyProof(document, reordered, publicKey);

        result.Verified.Should().BeTrue();
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType)]
    public async Task Rdfc_UsesTheDocumentContextWhenTheProofOmitsIt(string legacyType)
    {
        var document = Document(legacyType);
        var (issued, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Rdfc);
        var suite = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);
        var inherited = issued with { Context = null };

        var direct = suite.VerifyProof(document, inherited, publicKey);
        var throughPipeline = VerifyThroughPipeline(suite, document, inherited, publicKey);

        direct.Verified.Should().BeTrue();
        direct.Proof!.Context.Should().BeNull();
        throughPipeline.Verified.Should().BeTrue();
        throughPipeline.Proof!.Context.Should().BeNull();
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType)]
    public async Task Rdfc_UsesTheProofContextWhenTheDocumentOmitsItsOwn(string legacyType)
    {
        var proofContext = Document(legacyType).GetProperty("@context");
        var document = JsonSerializer.Deserialize<JsonElement>("""
            {"@id":"urn:uuid:proof-context-only","https://schema.org/name":"Example"}
            """);
        var (proof, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Rdfc, document, proofContext);
        var suite = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);

        suite.VerifyProof(document, proof, publicKey).Verified.Should().BeTrue();
        VerifyThroughPipeline(suite, document, proof, publicKey).Verified.Should().BeTrue();
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType)]
    public async Task JcsFallback_VerifiesItsOwnExplicitProofContext(string legacyType)
    {
        var document = Document(legacyType);
        var (proof, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Jcs, proofContext: LocalProofContext());
        var suite = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.Both);

        suite.VerifyProof(document, proof, publicKey).Verified.Should().BeTrue();
        VerifyThroughPipeline(suite, document, proof, publicKey).Verified.Should().BeTrue();
    }

    [Fact]
    public async Task Rdfc_JsonNullProofContext_IsRefused_DirectlyAndThroughThePipeline()
    {
        const string legacyType = Ed25519Signature2020Cryptosuite.ProofType;
        var document = Document(legacyType);
        var (issued, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Rdfc);
        var proof = issued with { Context = JsonSerializer.Deserialize<JsonElement>("null") };
        var suite = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);

        // Direct callers can supply a JsonElement with an explicit JSON null value.
        var direct = suite.VerifyProof(document, proof, publicKey);
        direct.Verified.Should().BeFalse();
        direct.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);

        // The pipeline refuses a proof member that is JSON null (issue #100). Before, it read the null as absent and
        // verified the proof as if it carried no @context.
        var throughPipeline = VerifyThroughPipeline(suite, document, proof, publicKey);
        throughPipeline.Verified.Should().BeFalse();
        throughPipeline.Problems.Should().ContainSingle().Which.Message.Should().Be("The proof member '@context' is null.");
    }

    [Fact]
    public void Rdfc_VerifiesTheW3cEd25519Signature2020VectorWithInheritedContext()
    {
        var secured = Fx.Json("w3c", "vc-di-eddsa", "TestVectors", "Ed25519Signature2020", "signedEdSig.json");
        var proof = secured.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var document = Fx.Mutate(secured, value => value.Remove("proof"));
        var multikey = proof.VerificationMethod!.Split('#')[1];
        var publicKey = PublicKeyMaterial.FromMultikey(multikey);
        var suite = Suite(proof.Type, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);

        proof.Context.Should().BeNull();
        suite.VerifyProof(document, proof, publicKey).Verified.Should().BeTrue();
        VerifyThroughPipeline(suite, document, proof, publicKey).Verified.Should().BeTrue();
    }

    [Fact]
    public async Task Rdfc_DataLoss_IsReportedAsDataLossDetectionError()
    {
        // With one variant the failure is unambiguous, so it is reported as the RDFC suites do.
        var legacyType = Ed25519Signature2020Cryptosuite.ProofType;
        var (proof, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Rdfc);
        // RDFC would sign this id as https://e.example/users/alice, so the canonicalizer refuses it.
        var tampered = Fx.Mutate(Document(legacyType), document => document["id"] = "https://e.example/x/%2E%2E/users/alice");

        var strict = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly)
            .VerifyProof(tampered, proof, publicKey);
        var both = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.Both)
            .VerifyProof(tampered, proof, publicKey);

        strict.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
        both.Verified.Should().BeFalse();
        both.Problems.Should().ContainSingle().Which.Code.Should().NotBe(ProofProblemCodes.DataLossDetectionError,
            "Both keeps its dual-variant result codes");
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, false)]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, true)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, false)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, true)]
    public async Task Rdfc_DataLoss_IsReportedWhenTheProofKeepsItsIssuedContext(string legacyType, bool throughPipeline)
    {
        var (issued, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Rdfc);
        issued.Context.Should().NotBeNull("an issued RDFC proof carries the document's context");

        // Without undefined-terms/v2, its last entry, nothing defines "claim", so RDFC would drop it.
        var tampered = Fx.Mutate(Document(legacyType), document =>
        {
            var context = document["@context"]!.AsArray();
            context.RemoveAt(context.Count - 1);
        });
        var strict = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);

        var result = throughPipeline
            ? VerifyThroughPipeline(strict, tampered, issued, publicKey)
            : strict.VerifyProof(tampered, issued, publicKey);

        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.DataLossDetectionError);
    }

    [Fact]
    public async Task Rdfc_SignsAStringsBaseDirection()
    {
        // The RDFC canonicalizer carries @direction in the i18n datatype (issue #40), so the legacy RDFC
        // variant signs it and a flipped direction fails. The strict mode shows the RDFC result alone.
        var legacyType = Ed25519Signature2020Cryptosuite.ProofType;
        var document = Fx.Mutate(Document(legacyType), d => d["name"] = new JsonObject
        {
            ["@value"] = "x", ["@language"] = "ar", ["@direction"] = "rtl",
        });
        var keyPair = Fx.SeedKey(0x40);
        var signer = Fx.Signer(keyPair);
        var publicKey = PublicKeyMaterial.FromRaw(KeyType.Ed25519, keyPair.PublicKey);
        var options = new DataIntegrityProof
        {
            Type = legacyType,
            VerificationMethod = $"did:key:{signer.MultibasePublicKey}#{signer.MultibasePublicKey}",
            ProofPurpose = ProofPurposes.AssertionMethod,
            Created = "2026-10-30T00:00:00Z",
        };
        var strict = Suite(legacyType, LegacyCanonicalization.Rdfc, LegacyVariantVerification.ConstructedVariantOnly);

        var proof = await strict.CreateProofAsync(document, options, signer);
        var flipped = Fx.Mutate(document, d => d["name"]!["@direction"] = "ltr");

        strict.VerifyProof(document, proof, publicKey).Verified.Should().BeTrue();
        var result = strict.VerifyProof(flipped, proof, publicKey);
        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
    }

    [Fact]
    public async Task Jcs_DocumentWithProofMember_IsATransformationError()
    {
        var legacyType = Ed25519Signature2020Cryptosuite.ProofType;
        var (proof, publicKey) = await SignAsync(legacyType, LegacyCanonicalization.Jcs);
        var chained = Fx.Mutate(Document(legacyType), document => document["proof"] = new System.Text.Json.Nodes.JsonObject());

        var result = Suite(legacyType, LegacyCanonicalization.Jcs, LegacyVariantVerification.ConstructedVariantOnly)
            .VerifyProof(chained, proof, publicKey);

        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofTransformationError);
    }

    [Theory]
    [InlineData(typeof(Ed25519Signature2020Cryptosuite))]
    [InlineData(typeof(EcdsaSecp256r1Signature2019Cryptosuite))]
    public void UndefinedVerificationValue_IsRefused(Type suite)
    {
        // Enum.TryParse and configuration binding accept "2"; it must not act as Both.
        Enum.TryParse<LegacyVariantVerification>("2", out var undefined).Should().BeTrue();

        var act = () => Activator.CreateInstance(suite, LegacyCanonicalization.Rdfc, null, undefined);

        act.Should().Throw<System.Reflection.TargetInvocationException>()
            .WithInnerException<ArgumentOutOfRangeException>().Which.ParamName.Should().Be("verification");
    }

    [Theory]
    [InlineData(typeof(Ed25519Signature2020Cryptosuite))]
    [InlineData(typeof(EcdsaSecp256r1Signature2019Cryptosuite))]
    public void UndefinedCanonicalizationValue_IsRefused(Type suite)
    {
        // Every variant comparison reads "== Rdfc", so an undefined value would act as JCS: a verifier
        // configured "RDFC only" from a bad setting would accept JCS proofs, which is what strict mode
        // exists to refuse (PR #39 adversarial review).
        Enum.TryParse<LegacyCanonicalization>("2", out var undefined).Should().BeTrue();

        var act = () => Activator.CreateInstance(suite, undefined, null, LegacyVariantVerification.ConstructedVariantOnly);

        act.Should().Throw<System.Reflection.TargetInvocationException>()
            .WithInnerException<ArgumentOutOfRangeException>().Which.ParamName.Should().Be("canonicalization");
    }
}
