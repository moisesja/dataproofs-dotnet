using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// Issue #100 for the RDF suites. The pipeline refuses a proof whose modeled member is JSON <c>null</c> for every suite
/// (VC DI 1.0 §2.1, §1.3). For these suites a null <c>id</c> was the observable case: the model reads it as absent and
/// the proof verified, while JSON-LD expansion of the received proof refuses it (JSON-LD 1.1 API, Expansion Algorithm
/// step 13.4.3.1: an <c>@id</c> value that is not a string is an invalid @id value). <c>bbs-2023</c> derivation reads
/// the issuer's base proof the same way the pipeline does.
/// </summary>
public sealed class Issue100NullProofMemberTests
{
    private const string Document = """
        {"@context":"https://www.w3.org/ns/credentials/v2","id":"urn:uuid:10010010-0000-4000-8000-000000000100",
         "type":"VerifiableCredential","issuer":"did:example:issuer",
         "credentialSubject":{"id":"did:example:alice","name":"Alice"}}
        """;

    private static readonly DataIntegrityProofPipeline Pipeline = new(RdfcCryptosuiteRegistration.CreateWithRdfcSuites());

    private static string NullMember(string member) => $"The proof member '{member}' is null.";

    private static JsonElement Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    private static DataIntegrityProof Options(string suite) => new()
    {
        Cryptosuite = suite,
        Created = "2026-12-17T00:00:00Z",
        VerificationMethod = "did:example:issuer#key-1",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    private static JsonElement WithProofMember(JsonElement secured, string member, JsonNode? value)
        => Fx.Mutate(secured, node => node["proof"]!.AsObject()[member] = value);

    private static ProofProblem SingleProblem(DocumentVerificationResult result)
    {
        result.Verified.Should().BeFalse();
        var proofResult = result.ProofResults.Should().ContainSingle().Subject;
        return proofResult.Problems.Should().ContainSingle().Subject;
    }

    public static TheoryData<string, KeyType, string> RdfcSuitesAndMembers()
    {
        var data = new TheoryData<string, KeyType, string>();
        foreach (var (suite, keyType) in new[]
        {
            (EddsaRdfc2022Cryptosuite.CryptosuiteName, KeyType.Ed25519),
            (EcdsaRdfc2019Cryptosuite.CryptosuiteName, KeyType.P256),
        })
        {
            foreach (var member in new[] { "id", "expires", "challenge", "domain", "nonce", "previousProof" })
            {
                data.Add(suite, keyType, member);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(RdfcSuitesAndMembers))]
    public async Task RdfcSuites_RefuseANullProofMember(string suite, KeyType keyType, string member)
    {
        var key = Fx.KeyGen.FromPrivateKey(keyType, Enumerable.Repeat((byte)0x64, 32).ToArray());
        var publicKey = PublicKeyMaterial.FromRaw(keyType, key.PublicKey);
        var secured = await Pipeline.AddProofAsync(Parse(Document), Options(suite), Fx.Signer(key));
        Pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();

        var problem = SingleProblem(Pipeline.Verify(WithProofMember(secured, member, null), publicKey));

        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Message.Should().Be(NullMember(member));

        var resolver = new KeyResolver(publicKey);
        (await Pipeline.VerifyAsync(secured, resolver)).Verified.Should().BeTrue();
        SingleProblem(await Pipeline.VerifyAsync(WithProofMember(secured, member, null), resolver))
            .Message.Should().Be(NullMember(member));
    }

    [Fact]
    public async Task RdfcSuites_ANullId_IsWhatJsonLdExpansionRefuses()
    {
        // The case where the model diverged from the received proof: expanding the received proof fails.
        var key = Fx.KeyGen.FromPrivateKey(KeyType.Ed25519, Enumerable.Repeat((byte)0x64, 32).ToArray());
        var secured = await Pipeline.AddProofAsync(
            Parse(Document), Options(EddsaRdfc2022Cryptosuite.CryptosuiteName), Fx.Signer(key));
        var receivedProof = WithProofMember(secured, "id", null).GetProperty("proof");

        var act = () => new RdfcDocumentCanonicalizer().CanonicalizeJsonLd(
            Fx.Mutate(receivedProof, proof => proof.Remove("proofValue")), RdfCanonicalizationHashAlgorithm.Sha256);

        act.Should().Throw<RdfCanonicalizationException>();
    }

    // ------------------------------------------------------------------ bbs-2023

    private static (byte[] Sk, byte[] Hmac, PublicKeyMaterial PublicKey) BbsKeys()
    {
        var material = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json");
        var sk = Convert.FromHexString(material.GetProperty("privateKeyHex").GetString()!);
        return (sk, Convert.FromHexString(material.GetProperty("hmacKeyString").GetString()!),
            PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey));
    }

    private static async Task<(Bbs2023Cryptosuite Suite, JsonElement Secured, PublicKeyMaterial PublicKey)> BbsBaseAsync()
    {
        var (sk, hmac, publicKey) = BbsKeys();
        var suite = new Bbs2023Cryptosuite();
        var proof = await suite.CreateBaseProofAsync(Parse(Document), Options(Bbs2023Cryptosuite.CryptosuiteName), sk, hmac, ["/issuer"]);
        var secured = Fx.Mutate(Parse(Document), node => node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        return (suite, secured, publicKey);
    }

    [BbsFact]
    public async Task Bbs2023_BaseVerification_RefusesANullProofMember()
    {
        var (suite, secured, publicKey) = await BbsBaseAsync();
        suite.VerifyBaseProof(secured, publicKey).Verified.Should().BeTrue();

        (await suite.VerifyBaseProofAsync(secured, new KeyResolver(publicKey))).Verified.Should().BeTrue();

        foreach (var member in new[] { "id", "expires", "nonce" })
        {
            var problem = SingleProblem(suite.VerifyBaseProof(WithProofMember(secured, member, null), publicKey));

            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be(NullMember(member));

            SingleProblem(await suite.VerifyBaseProofAsync(WithProofMember(secured, member, null), new KeyResolver(publicKey)))
                .Message.Should().Be(NullMember(member));
        }
    }

    [BbsFact]
    public async Task Bbs2023_DerivedVerification_RefusesANullProofMember()
    {
        var (suite, secured, publicKey) = await BbsBaseAsync();
        var registry = new CryptosuiteRegistry();
        registry.Register(suite);
        var pipeline = new DataIntegrityProofPipeline(registry);
        var reveal = suite.DeriveProof(secured, ["/credentialSubject/name"], new byte[4]);
        pipeline.Verify(reveal, publicKey).Verified.Should().BeTrue();

        foreach (var member in new[] { "id", "expires", "nonce" })
        {
            var problem = SingleProblem(pipeline.Verify(WithProofMember(reveal, member, null), publicKey));

            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be(NullMember(member));
        }
    }

    [BbsFact]
    public async Task Bbs2023_Derivation_RefusesABaseProofWithANullMember()
    {
        var (suite, secured, _) = await BbsBaseAsync();

        foreach (var member in new[] { "id", "expires", "challenge", "domain", "nonce", "previousProof", "@context" })
        {
            var act = () => suite.DeriveProof(WithProofMember(secured, member, null), ["/credentialSubject/name"], new byte[4]);

            act.Should().Throw<ProofGenerationException>().WithMessage($"The base proof member '{member}' is null.");
        }
    }

    [BbsFact]
    public async Task Bbs2023_Derivation_RefusesABaseProofWithoutType_AsVerificationDoes()
    {
        var (suite, secured, publicKey) = await BbsBaseAsync();
        var untyped = Fx.Mutate(secured, node => node["proof"]!.AsObject().Remove("type"));
        SingleProblem(suite.VerifyBaseProof(untyped, publicKey)).Message
            .Should().Be("The proof must carry type, verificationMethod, and proofPurpose.");

        var act = () => suite.DeriveProof(untyped, ["/credentialSubject/name"], new byte[4]);

        act.Should().Throw<ProofGenerationException>().WithMessage("The base proof carries no type.");
    }

    // Resolves every method to one key, authorized for assertionMethod.
    private sealed class KeyResolver(PublicKeyMaterial publicKey) : IVerificationMethodResolver
    {
        public Task<ResolvedVerificationMethod?> ResolveAsync(string verificationMethodUrl, CancellationToken cancellationToken = default)
            => Task.FromResult<ResolvedVerificationMethod?>(new ResolvedVerificationMethod
            {
                Id = verificationMethodUrl,
                Controller = verificationMethodUrl.Split('#')[0],
                PublicKey = publicKey,
                Relationships = new HashSet<string>(StringComparer.Ordinal) { ProofPurposes.AssertionMethod },
            });
    }
}
