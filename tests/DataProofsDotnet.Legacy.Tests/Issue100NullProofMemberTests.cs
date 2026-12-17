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
/// Issue #100 for the legacy suites. The pipeline refuses a proof whose modeled member is JSON <c>null</c> for every
/// suite, these included, and a legacy suite never emits one: the JCS variant wrote a caller's <c>Context</c> whose
/// value is JSON null as <c>"@context":null</c>, a proof the pipeline now refuses.
/// </summary>
public class Issue100NullProofMemberTests
{
    private const string Contexts = """
        "https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"
        """;

    private const string Ed25519Contexts = """
        "https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/suites/ed25519-2020/v1",
        "https://www.w3.org/ns/credentials/undefined-terms/v2"
        """;

    public static TheoryData<string, KeyType, LegacyCanonicalization> Matrix() => new()
    {
        { Ed25519Signature2020Cryptosuite.ProofType, KeyType.Ed25519, LegacyCanonicalization.Jcs },
        { Ed25519Signature2020Cryptosuite.ProofType, KeyType.Ed25519, LegacyCanonicalization.Rdfc },
        { EcdsaSecp256r1Signature2019Cryptosuite.ProofType, KeyType.P256, LegacyCanonicalization.Jcs },
        { EcdsaSecp256r1Signature2019Cryptosuite.ProofType, KeyType.P256, LegacyCanonicalization.Rdfc },
    };

    private static ICryptosuite Suite(string legacyType, LegacyCanonicalization variant)
        => legacyType == Ed25519Signature2020Cryptosuite.ProofType
            ? new Ed25519Signature2020Cryptosuite(variant)
            : new EcdsaSecp256r1Signature2019Cryptosuite(variant);

    private static JsonElement Document(string legacyType) => JsonSerializer.Deserialize<JsonElement>($$"""
        {
          "@context": [{{(legacyType == Ed25519Signature2020Cryptosuite.ProofType ? Ed25519Contexts : Contexts)}}],
          "id": "urn:uuid:legacy-issue-100",
          "type": ["VerifiableCredential", "ExampleCredential"],
          "issuer": "did:example:issuer",
          "credentialSubject": { "id": "did:example:subject", "claim": "value" }
        }
        """);

    private static DataIntegrityProof Options(string legacyType) => new()
    {
        Type = legacyType,
        Cryptosuite = legacyType,
        VerificationMethod = "did:example:issuer#key-1",
        ProofPurpose = ProofPurposes.AssertionMethod,
        Created = "2026-12-17T00:00:00Z",
    };

    private static JsonElement JsonNull() => JsonSerializer.Deserialize<JsonElement>("null");

    [Theory]
    [MemberData(nameof(Matrix))]
    public async Task Pipeline_RefusesANullProofMember(string legacyType, KeyType keyType, LegacyCanonicalization variant)
    {
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(Suite(legacyType, variant));
        var pipeline = new DataIntegrityProofPipeline(registry);
        var key = Fx.SeedKey(0x64, keyType);
        var publicKey = PublicKeyMaterial.FromRaw(keyType, key.PublicKey);
        var secured = await pipeline.AddProofAsync(Document(legacyType), Options(legacyType), Fx.Signer(key));
        pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();

        // A legacy proof carries no cryptosuite, so a null one is added too.
        foreach (var member in new[] { "id", "cryptosuite", "expires", "challenge", "domain", "nonce", "previousProof", "@context" })
        {
            var result = pipeline.Verify(Fx.Mutate(secured, node => node["proof"]!.AsObject()[member] = null), publicKey);

            result.Verified.Should().BeFalse();
            var problem = result.ProofResults.Should().ContainSingle().Subject.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be($"The proof member '{member}' is null.");
        }
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, KeyType.Ed25519)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, KeyType.P256)]
    public async Task JcsVariant_ThroughThePipeline_StillStripsNullExtensionAndDocumentMembers(string legacyType, KeyType keyType)
    {
        // zcap-dotnet's convention, unchanged: the JCS variant strips null object members before it signs, so only a
        // null modeled member is refused.
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(Suite(legacyType, LegacyCanonicalization.Jcs));
        var pipeline = new DataIntegrityProofPipeline(registry);
        var key = Fx.SeedKey(0x64, keyType);
        var publicKey = PublicKeyMaterial.FromRaw(keyType, key.PublicKey);
        var secured = await pipeline.AddProofAsync(Document(legacyType), Options(legacyType), Fx.Signer(key));

        pipeline.Verify(Fx.Mutate(secured, node => node["proof"]!["note"] = null), publicKey).Verified.Should().BeTrue();
        pipeline.Verify(Fx.Mutate(secured, node => node["extra"] = null), publicKey).Verified.Should().BeTrue();
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, KeyType.Ed25519)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, KeyType.P256)]
    public async Task JcsVariant_RefusesToEmitANullContext(string legacyType, KeyType keyType)
    {
        var suite = Suite(legacyType, LegacyCanonicalization.Jcs);
        var options = Options(legacyType) with { Context = JsonNull() };

        var act = () => suite.CreateProofAsync(Document(legacyType), options, Fx.Signer(Fx.SeedKey(0x64, keyType)));

        await act.Should().ThrowAsync<ProofGenerationException>()
            .WithMessage("The proof member '@context' would be null, which verification refuses.");
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, KeyType.Ed25519)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, KeyType.P256)]
    public async Task RdfcVariant_ReplacesANullContextWithTheDocuments_AsBefore(string legacyType, KeyType keyType)
    {
        var suite = Suite(legacyType, LegacyCanonicalization.Rdfc);
        var key = Fx.SeedKey(0x64, keyType);
        var options = Options(legacyType) with { Context = JsonNull() };

        var proof = await suite.CreateProofAsync(Document(legacyType), options, Fx.Signer(key));

        proof.Context!.Value.ValueKind.Should().Be(JsonValueKind.Array, "the proof carries the document's @context");
        suite.VerifyProof(Document(legacyType), proof, PublicKeyMaterial.FromRaw(keyType, key.PublicKey)).Verified.Should().BeTrue();
    }
}
