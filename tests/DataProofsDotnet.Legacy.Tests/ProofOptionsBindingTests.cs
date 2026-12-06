using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Legacy.DataIntegrity;
using DataProofsDotnet.Legacy.Tests.TestSupport;
using DataProofsDotnet.Rdfc.DataIntegrity;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Legacy.Tests;

/// <summary>
/// The legacy RDFC variant binds what the 2022/2019 suites bind: a proof verifies only if the proof
/// options the library reads are what the issuer signed (see the Rdfc package's tests of the same
/// name). This variant takes its proof <c>@context</c> from the document, so that is the way in.
/// </summary>
public class ProofOptionsBindingTests
{
    private const string Sec = "https://w3id.org/security#";
    private const string XsdDateTime = "http://www.w3.org/2001/XMLSchema#dateTime";
    private const string Expiry = "2027-01-01T00:00:00Z";
    private const string CredentialsV1 = "https://www.w3.org/2018/credentials/v1";
    private const string CredentialsV2 = "https://www.w3.org/ns/credentials/v2";
    private const string Ed25519Context = "https://w3id.org/security/suites/ed25519-2020/v1";

    private static readonly DateTimeOffset BeforeExpiry = DateTimeOffset.Parse("2026-11-01T00:00:00Z");
    private static readonly DateTimeOffset AfterExpiry = DateTimeOffset.Parse("2028-01-01T00:00:00Z");

    private const string Renamed = "{\"renamed\":{\"@id\":\"" + Sec + "expiration\",\"@type\":\"" + XsdDateTime + "\"}}";

    private static JsonElement Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    private static JsonElement Credential(string context) => Parse(
        "{\"@context\":" + context + ",\"id\":\"urn:uuid:46464646-0000-4000-8000-000000000042\","
        + "\"type\":\"VerifiableCredential\",\"issuer\":\"did:example:issuer\","
        + "\"credentialSubject\":{\"id\":\"did:example:alice\"}}");

    // The suite, its key, the proof type, and contexts that define that proof type.
    private static (DataIntegrityProofPipeline Pipeline, KeyPairSigner Signer, PublicKeyMaterial PublicKey, string Type, string[] Contexts) Setup(string type)
    {
        var registry = CryptosuiteRegistry.CreateDefault();
        KeyPair key;
        string[] contexts;
        if (type == Ed25519Signature2020Cryptosuite.ProofType)
        {
            registry.Register(new Ed25519Signature2020Cryptosuite(LegacyCanonicalization.Rdfc));
            key = Fx.SeedKey(0x21, KeyType.Ed25519);
            contexts = [CredentialsV2, Ed25519Context];
        }
        else
        {
            registry.Register(new EcdsaSecp256r1Signature2019Cryptosuite(LegacyCanonicalization.Rdfc));
            key = Fx.SeedKey(0x22, KeyType.P256);
            contexts = [CredentialsV1];
        }

        return (new DataIntegrityProofPipeline(registry), Fx.Signer(key), PublicKeyMaterial.FromRaw(key.KeyType, key.PublicKey), type, contexts);
    }

    private static DataIntegrityProof Options(string type, string? expires = null) => new()
    {
        Type = type,
        Cryptosuite = type,
        Created = "2026-10-30T00:00:00Z",
        VerificationMethod = "did:example:issuer#key-1",
        ProofPurpose = ProofPurposes.AssertionMethod,
        Expires = expires,
    };

    private const string UndefinedTerms = "https://www.w3.org/ns/credentials/undefined-terms/v2";
    private const string UndefinedTerm = "https://www.w3.org/ns/credentials/undefined-term#";

    // The proof terms, written inline so that no protected context limits what a term can mean.
    private const string ProofTerms =
        "\"id\":\"@id\",\"type\":\"@type\",\"Ed25519Signature2020\":\"" + Sec + "Ed25519Signature2020\","
        + "\"created\":{\"@id\":\"http://purl.org/dc/terms/created\",\"@type\":\"" + XsdDateTime + "\"},"
        + "\"verificationMethod\":{\"@id\":\"" + Sec + "verificationMethod\",\"@type\":\"@id\"},"
        + "\"proofPurpose\":{\"@id\":\"" + Sec + "proofPurpose\",\"@type\":\"@vocab\"},"
        + "\"assertionMethod\":{\"@id\":\"" + Sec + "assertionMethod\",\"@type\":\"@id\"},"
        + "\"claim\":\"https://example.org/claim\"";

    private static JsonElement Inline(string extraTerms) => Parse(
        "{\"@context\":{" + ProofTerms + extraTerms + "},\"id\":\"urn:uuid:46464646-0000-4000-8000-000000000042\",\"claim\":\"value\"}");

    private static string ContextArray(string[] contexts, params string[] inlineContexts)
        => "[" + string.Join(",", contexts.Select(context => "\"" + context + "\"").Concat(inlineContexts)) + "]";

    private static ProofVerificationOptions At(DateTimeOffset time) => new() { VerificationTime = time };

    // Issuance copies the document context into the proof, and the legacy RDFC verifier refuses a
    // proof context that differs from the document's (issue #65). An attack that respells the
    // document context rewrites the proof's copy too; otherwise that check refuses it whatever the
    // comparison these tests are about finds. Each test first shows the respelled document still
    // verifies, which for a legacy proof means it passes that check.
    private static JsonElement Recontext(JsonElement secured, JsonNode context) => Fx.Mutate(secured, node =>
    {
        node["@context"] = context;
        ((JsonObject)node["proof"]!)["@context"] = context.DeepClone();
    });

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType)]
    public async Task ExpiredProofStaysExpiredWhenTheDocumentContextRenamesExpires(string type)
    {
        var (pipeline, signer, publicKey, _, contexts) = Setup(type);
        var secured = await pipeline.AddProofAsync(Credential(ContextArray(contexts)), Options(type, Expiry), signer);
        pipeline.Verify(secured, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();
        pipeline.Verify(secured, publicKey, At(AfterExpiry)).Verified.Should().BeFalse();

        var recontexted = Recontext(secured, JsonNode.Parse(ContextArray(contexts, Renamed))!);
        pipeline.Verify(recontexted, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();

        var attacked = Fx.Mutate(recontexted, node =>
        {
            var proof = (JsonObject)node["proof"]!;
            proof.Remove("expires");
            proof["renamed"] = Expiry;
        });

        pipeline.Verify(attacked, publicKey, At(AfterExpiry)).Verified.Should().BeFalse();
    }

    [Fact]
    public async Task AChallengeTheIssuerNeverSignedIsRefusedUnderAnUnprotectedContext()
    {
        var (pipeline, signer, publicKey, type, _) = Setup(Ed25519Signature2020Cryptosuite.ProofType);
        var secured = await pipeline.AddProofAsync(Inline(string.Empty), Options(type), signer);
        pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();

        var recontexted = Recontext(secured,
            Inline(",\"challenge\":\"@type\",\"abc\":\"" + Sec + "Ed25519Signature2020\"").GetProperty("@context").Deserialize<JsonNode>()!);
        pipeline.Verify(recontexted, publicKey).Verified.Should().BeTrue();

        var attacked = Fx.Mutate(recontexted, node => ((JsonObject)node["proof"]!)["challenge"] = "abc");

        pipeline.Verify(attacked, publicKey, new ProofVerificationOptions { ExpectedChallenge = "abc" }).Verified.Should().BeFalse();
    }

    // EcdsaSecp256r1Signature2019 has no published context: under undefined-terms/v2 its whole proof
    // reads under that context's @vocab, so that is where the signed statements are.
    [Fact]
    public async Task ExpiredProofStaysExpiredWhenRenamedUnderAVocab()
    {
        var type = EcdsaSecp256r1Signature2019Cryptosuite.ProofType;
        var (pipeline, signer, publicKey, _, _) = Setup(type);
        var contexts = new[] { CredentialsV2, UndefinedTerms };
        var secured = await pipeline.AddProofAsync(Credential(ContextArray(contexts)), Options(type, Expiry), signer);
        pipeline.Verify(secured, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();
        pipeline.Verify(secured, publicKey, At(AfterExpiry)).Verified.Should().BeFalse();

        var recontexted = Recontext(secured, JsonNode.Parse(ContextArray(contexts, "{\"renamed\":\"" + UndefinedTerm + "expires\"}"))!);
        pipeline.Verify(recontexted, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();

        var attacked = Fx.Mutate(recontexted, node =>
        {
            var proof = (JsonObject)node["proof"]!;
            proof.Remove("expires");
            proof["renamed"] = Expiry;
        });

        pipeline.Verify(attacked, publicKey, At(AfterExpiry)).Verified.Should().BeFalse();
    }

    [Theory]
    [InlineData(Ed25519Signature2020Cryptosuite.ProofType, false)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, false)]
    [InlineData(EcdsaSecp256r1Signature2019Cryptosuite.ProofType, true)]
    public async Task EveryMemberRoundTrips(string type, bool underAVocab)
    {
        var (pipeline, signer, publicKey, _, contexts) = Setup(type);
        var context = underAVocab ? [CredentialsV2, UndefinedTerms] : contexts;
        var options = Options(type, Expiry) with
        {
            Id = "urn:uuid:46464646-0000-4000-8000-000000000043",
            Domain = "https://a.example/path?q=1",
            Challenge = "a\"b\\c\nd\U0001F600e\u0301",
            Nonce = "n",
        };

        var secured = await pipeline.AddProofAsync(Credential(ContextArray(context)), options, signer);

        pipeline.Verify(secured, publicKey, new ProofVerificationOptions
        {
            VerificationTime = BeforeExpiry,
            ExpectedProofPurpose = ProofPurposes.AssertionMethod,
            ExpectedDomain = options.Domain,
            ExpectedChallenge = options.Challenge,
        }).Verified.Should().BeTrue();
    }

    [Fact]
    public async Task AProofIsNotIssuedWhenItsMemberWouldNotBindAtVerification()
    {
        var (pipeline, signer, _, type, _) = Setup(Ed25519Signature2020Cryptosuite.ProofType);

        var act = () => pipeline.AddProofAsync(
            Inline(",\"domain\":\"https://example.org/elsewhere\""), Options(type) with { Domain = "a.example" }, signer);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*domain*");
    }

    // eddsa-rdfc-2022 and the legacy RDFC variant build the same signing input, so nothing but the
    // comparison tells one's proof from the other's under a context that renames the type.
    private static (DataIntegrityProofPipeline Pipeline, KeyPairSigner Signer, PublicKeyMaterial PublicKey) BothEd25519Suites()
    {
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(new EddsaRdfc2022Cryptosuite());
        registry.Register(new Ed25519Signature2020Cryptosuite(LegacyCanonicalization.Rdfc));
        var key = Fx.SeedKey(0x21, KeyType.Ed25519);
        return (new DataIntegrityProofPipeline(registry), Fx.Signer(key), PublicKeyMaterial.FromRaw(KeyType.Ed25519, key.PublicKey));
    }

    private const string BothProofTypes =
        ",\"DataIntegrityProof\":\"" + Sec + "DataIntegrityProof\",\"cryptosuite\":\"" + Sec + "cryptosuite\"";

    [Fact]
    public async Task ADataIntegrityProofCannotBePresentedAsALegacyOne()
    {
        var (pipeline, signer, publicKey) = BothEd25519Suites();
        var secured = await pipeline.AddProofAsync(Inline(BothProofTypes), new DataIntegrityProof
        {
            Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
            Created = "2026-10-30T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = ProofPurposes.AssertionMethod,
        }, signer);
        pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();

        var context = secured.GetProperty("@context").Deserialize<JsonObject>()!;
        context[Ed25519Signature2020Cryptosuite.ProofType] = Sec + "DataIntegrityProof";
        context["suite"] = Sec + "cryptosuite";
        var recontexted = Recontext(secured, context);
        pipeline.Verify(recontexted, publicKey).Verified.Should().BeTrue();

        var attacked = Fx.Mutate(recontexted, node =>
        {
            var proof = (JsonObject)node["proof"]!;
            proof["type"] = Ed25519Signature2020Cryptosuite.ProofType;
            proof["suite"] = proof["cryptosuite"]!.DeepClone();
            proof.Remove("cryptosuite");
        });

        pipeline.Verify(attacked, publicKey).ProofResults.Should().ContainSingle().Which.Verified.Should().BeFalse();
    }

    [Fact]
    public async Task ALegacyProofCannotBePresentedAsADataIntegrityOne()
    {
        var (pipeline, signer, publicKey) = BothEd25519Suites();
        var secured = await pipeline.AddProofAsync(Inline(string.Empty), Options(Ed25519Signature2020Cryptosuite.ProofType), signer);
        pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();

        var attacked = Fx.Mutate(secured, node =>
        {
            var context = (JsonObject)node["@context"]!;
            context["DataIntegrityProof"] = Sec + "Ed25519Signature2020";
            context["cryptosuite"] = "@type";
            context[EddsaRdfc2022Cryptosuite.CryptosuiteName] = Sec + "Ed25519Signature2020";
            var proof = (JsonObject)node["proof"]!;
            proof["type"] = "DataIntegrityProof";
            proof["cryptosuite"] = EddsaRdfc2022Cryptosuite.CryptosuiteName;
            proof.Remove("@context");
        });

        pipeline.Verify(attacked, publicKey).ProofResults.Should().ContainSingle().Which.Verified.Should().BeFalse();
    }

    private const string NestedProofTerms = BothProofTypes
        + ",\"authentication\":{\"@id\":\"" + Sec + "authenticationMethod\",\"@type\":\"@id\"}"
        + ",\"child\":\"https://example.org/child\",\"parent\":{\"@reverse\":\"https://example.org/child\"}";

    private const string NestedLegacyProof =
        "{\"type\":\"Ed25519Signature2020\",\"created\":\"2026-10-30T00:00:00Z\","
        + "\"verificationMethod\":\"did:example:issuer#key-1\",\"proofPurpose\":\"authentication\"}";

    private const string NestedModernProof =
        "{\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"eddsa-rdfc-2022\",\"created\":\"2026-10-30T00:00:00Z\","
        + "\"verificationMethod\":\"did:example:issuer#key-1\",\"proofPurpose\":\"authentication\"}";

    // Moves a signed nested node to the outer proof, with the outer proof under @reverse. The dataset,
    // so the signature, does not change, and no signing or context edit is involved.
    private static JsonElement PromoteChild(JsonElement secured) => Fx.Mutate(secured, node =>
    {
        var outer = (JsonObject)node["proof"]!;
        var child = (JsonObject)outer["child"]!.DeepClone();
        child["proofValue"] = outer["proofValue"]!.DeepClone();
        outer.Remove("proofValue");
        outer.Remove("@context");
        outer.Remove("child");
        child["parent"] = outer.DeepClone();
        node["proof"] = child;
    });

    private static DataIntegrityProof WithChild(DataIntegrityProof options, string child) => options with
    {
        AdditionalProperties = new Dictionary<string, JsonElement>(StringComparer.Ordinal) { ["child"] = Parse(child) },
    };

    private static DataIntegrityProof ModernOptions() => new()
    {
        Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
        Created = "2026-10-30T00:00:00Z",
        VerificationMethod = "did:example:issuer#key-1",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    public static TheoryData<bool, bool> NestedProofShapes() => new()
    {
        { true, false },
        { false, true },
        { true, true },
        { false, false },
    };

    [Theory, MemberData(nameof(NestedProofShapes))]
    public async Task ASignedNestedNodeCannotBePromotedToTheProof(bool modernOutside, bool modernInside)
    {
        var (pipeline, signer, publicKey) = BothEd25519Suites();
        var outer = modernOutside ? ModernOptions() : Options(Ed25519Signature2020Cryptosuite.ProofType);
        var secured = await pipeline.AddProofAsync(
            Inline(NestedProofTerms), WithChild(outer, modernInside ? NestedModernProof : NestedLegacyProof), signer);
        var asAssertion = new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod };
        var asAuthentication = new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.Authentication };
        pipeline.Verify(secured, publicKey, asAssertion).Verified.Should().BeTrue();
        pipeline.Verify(secured, publicKey, asAuthentication).Verified.Should().BeFalse();

        pipeline.Verify(PromoteChild(secured), publicKey, asAuthentication).Verified.Should().BeFalse();
    }

    // A proof this library no longer issues, so it is pinned here as another stack would have signed
    // it: two @type terms and statements under each type's vocabulary, with assertionMethod under one
    // and authentication under the other, then respelled with no key. Fx.SeedKey(0x21), Ed25519.
    private const string TwoTypesRespelled =
        """
        {"@context":{"type":"@type","otherType":"@type","DataIntegrityProof":"https://a.example/DataIntegrityProof",
        "Ed25519Signature2020":"https://b.example/Ed25519Signature2020","cryptosuite":"https://a.example/cryptosuite",
        "created":"https://b.example/created","verificationMethod":"https://b.example/verificationMethod",
        "proofPurpose":"https://b.example/proofPurpose","oldSuite":"https://a.example/cryptosuite",
        "oldCreated":"https://a.example/created","oldMethod":"https://a.example/verificationMethod",
        "oldPurpose":"https://a.example/proofPurpose","legacyCreated":"https://b.example/created",
        "legacyMethod":"https://b.example/verificationMethod","legacyPurpose":"https://b.example/proofPurpose",
        "claim":"https://example.org/claim"},"claim":"hello",
        "proof":{"type":"Ed25519Signature2020","created":"2026-10-30T00:00:00Z",
        "verificationMethod":"did:example:issuer#key-1","proofPurpose":"authentication",
        "proofValue":"z5NXfGsn2rzjdkQHvxUjT4cyqLF6QsveRbSrTWFVMRpkriVULN2X67Dp957YupHm6U5das8aECkdW2HiK9QbiWihc",
        "otherType":"https://a.example/DataIntegrityProof","oldCreated":"2026-10-30T00:00:00Z",
        "oldMethod":"did:example:issuer#key-1","oldPurpose":"assertionMethod","oldSuite":"eddsa-rdfc-2022"}}
        """;

    [Fact]
    public void ASecondSignedTypeCannotChooseTheVocabularyMembersAreReadFrom()
    {
        var (pipeline, _, publicKey) = BothEd25519Suites();

        pipeline.Verify(Parse(TwoTypesRespelled), publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.Authentication })
            .Verified.Should().BeFalse();
    }

    [Fact]
    public async Task AProofWithTwoTypesIsNotIssued()
    {
        var (pipeline, signer, _) = BothEd25519Suites();
        var options = ModernOptions() with
        {
            AdditionalProperties = new Dictionary<string, JsonElement>(StringComparer.Ordinal)
            {
                ["otherType"] = Parse("\"Ed25519Signature2020\""),
            },
        };

        var act = () => pipeline.AddProofAsync(Inline(BothProofTypes + ",\"otherType\":\"@type\""), options, signer);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*type*");
    }

    [Fact]
    public async Task ACustomPurposeHasOneSpelling()
    {
        const string iri = "https://example.org/approve";
        var (pipeline, signer, publicKey, type, _) = Setup(Ed25519Signature2020Cryptosuite.ProofType);
        var document = Inline(",\"approve\":\"" + iri + "\"");
        var secured = await pipeline.AddProofAsync(document, Options(type) with { ProofPurpose = "approve" }, signer);
        pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = "approve" }).Verified.Should().BeTrue();
        pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = iri }).Verified.Should().BeFalse();

        var respelled = Fx.Mutate(secured, node => ((JsonObject)node["proof"]!)["proofPurpose"] = iri);

        pipeline.Verify(respelled, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = iri }).Verified.Should().BeFalse();
        var act = () => pipeline.AddProofAsync(document, Options(type) with { ProofPurpose = iri }, signer);
        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*proofPurpose*");
    }

    [Fact]
    public async Task AnApplicationsOwnPurposeRoundTrips()
    {
        var (pipeline, signer, publicKey, type, _) = Setup(Ed25519Signature2020Cryptosuite.ProofType);
        var document = Inline(",\"capabilityRevocation\":\"urn:zcap-dotnet:revocation:v1#capabilityRevocation\"");

        var secured = await pipeline.AddProofAsync(document, Options(type) with { ProofPurpose = "capabilityRevocation" }, signer);

        pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = "capabilityRevocation" })
            .Verified.Should().BeTrue();
    }

    // A delegated capability embeds its parent, whose own proof has the same type. Under
    // @container: @graph that proof is in a named graph, and it is not the proof being verified.
    [Fact]
    public async Task AParentProofEmbeddedInANamedGraphDoesNotStopADelegation()
    {
        var (pipeline, signer, publicKey, type, _) = Setup(Ed25519Signature2020Cryptosuite.ProofType);
        var document = Inline(
            ",\"proof\":{\"@id\":\"" + Sec + "proof\",\"@type\":\"@id\",\"@container\":\"@graph\"}"
            + ",\"capabilityChain\":{\"@id\":\"" + Sec + "capabilityChain\",\"@type\":\"@id\",\"@container\":\"@list\"}");
        var parent = Parse(
            "{\"id\":\"urn:zcap:parent\",\"proof\":{\"type\":\"Ed25519Signature2020\",\"created\":\"2026-10-29T00:00:00Z\","
            + "\"verificationMethod\":\"did:example:parent#key-1\",\"proofPurpose\":\"assertionMethod\"}}");
        var options = Options(type) with
        {
            AdditionalProperties = new Dictionary<string, JsonElement>(StringComparer.Ordinal)
            {
                ["capabilityChain"] = Parse("[\"urn:zcap:root\"," + parent.GetRawText() + "]"),
            },
        };

        var secured = await pipeline.AddProofAsync(document, options, signer);

        pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();
    }
}
