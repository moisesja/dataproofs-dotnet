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

    // Adds "<member>": null to the proof under an escaped spelling of the member's name: its second character as a
    // JSON escape, built at run time so no tool decodes it before the parser sees it (lessons 2026-10-27).
    private static JsonElement WithEscapedNullMember(JsonElement secured, string member)
    {
        var escapedName = member[..1] + @"\u" + ((int)member[1]).ToString("X4") + member[2..];
        var text = secured.GetRawText();
        var at = text.IndexOf("\"proof\":{", StringComparison.Ordinal) + "\"proof\":{".Length;
        var escaped = Parse(text[..at] + "\"" + escapedName + "\":null," + text[at..]);
        escaped.GetProperty("proof").GetRawText().Should().Contain(escapedName);
        return escaped;
    }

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

        // The member name is compared unescaped.
        SingleProblem(Pipeline.Verify(WithEscapedNullMember(secured, member), publicKey)).Message.Should().Be(NullMember(member));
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

    private static Task<(Bbs2023Cryptosuite Suite, JsonElement Secured, PublicKeyMaterial PublicKey)> BbsBaseAsync(string? proofId = null)
        => BbsBaseAsync(Options(Bbs2023Cryptosuite.CryptosuiteName) with { Id = proofId });

    private static async Task<(Bbs2023Cryptosuite Suite, JsonElement Secured, PublicKeyMaterial PublicKey)> BbsBaseAsync(
        DataIntegrityProof options)
    {
        var (sk, hmac, publicKey) = BbsKeys();
        var suite = new Bbs2023Cryptosuite();
        var proof = await suite.CreateBaseProofAsync(Parse(Document), options, sk, hmac, ["/issuer"]);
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

    // Every modeled member but cryptosuite, which base-proof selection reads first (the test below).
    public static TheoryData<string> DerivationNullMembers() =>
    [
        "id", "type", "created", "expires", "verificationMethod", "proofPurpose", "challenge", "domain", "nonce",
        "previousProof", "@context", "proofValue",
    ];

    [BbsTheory]
    [MemberData(nameof(DerivationNullMembers))]
    public async Task Bbs2023_Derivation_RefusesABaseProofWithANullMember(string member)
    {
        string[] pointers = ["/credentialSubject/name"];
        string message = $"The base proof member '{member}' is null.";
        var (suite, secured, _) = await BbsBaseAsync();
        var (_, withId, _) = await BbsBaseAsync("urn:uuid:base-proof");

        // Over a base proof without an id and one with a signed id; for each, the null either replaces the member or
        // adds it.
        var added = () => suite.DeriveProof(WithProofMember(secured, member, null), pointers, new byte[4]);
        added.Should().Throw<ProofGenerationException>().WithMessage(message);
        var replaced = () => suite.DeriveProof(WithProofMember(withId, member, null), pointers, new byte[4]);
        replaced.Should().Throw<ProofGenerationException>().WithMessage(message);

        // DeriveProofById selects by id, so a null id fails selection first (the test below).
        if (member != "id")
        {
            var byId = () => suite.DeriveProofById(WithProofMember(withId, member, null), pointers, new byte[4], "urn:uuid:base-proof");
            byId.Should().Throw<ProofGenerationException>().WithMessage(message);
        }

        if (!secured.GetProperty("proof").TryGetProperty(member, out _))
        {
            var escaped = () => suite.DeriveProof(WithEscapedNullMember(secured, member), pointers, new byte[4]);
            escaped.Should().Throw<ProofGenerationException>().WithMessage(message);
        }

        // The base proof received in a proof set (issue #69).
        var inSet = Fx.Mutate(WithProofMember(secured, member, null), node => node["proof"] = new JsonArray(node["proof"]!.DeepClone()));
        var fromSet = () => suite.DeriveProof(inSet, pointers, new byte[4]);
        fromSet.Should().Throw<ProofGenerationException>().WithMessage(message);
    }

    // The optional members, each as a null added where the base proof lacks the member and as a null in place of a
    // signed value (PR #103 review 6403942598). Before, an added null derived and a replacing one failed with a BBS
    // header mismatch; both now report the null member, on both derivation entry points.
    public static TheoryData<string, bool> OptionalMembersAddedOrReplaced()
    {
        var data = new TheoryData<string, bool>();
        foreach (var member in new[] { "id", "created", "expires", "challenge", "domain", "nonce", "previousProof" })
        {
            data.Add(member, false);
            data.Add(member, true);
        }

        return data;
    }

    [BbsTheory]
    [MemberData(nameof(OptionalMembersAddedOrReplaced))]
    public async Task Bbs2023_Derivation_RefusesANullOptionalMember_AddedOrReplaced(string member, bool replaced)
    {
        const string ProofId = "urn:uuid:base-proof";
        string[] pointers = ["/credentialSubject/name"];
        var options = Options(Bbs2023Cryptosuite.CryptosuiteName) with { Id = ProofId, Created = null };
        options = (member, replaced) switch
        {
            ("id", false) => options with { Id = null },
            ("created", true) => options with { Created = "2026-12-17T00:00:00Z" },
            ("expires", true) => options with { Expires = "2099-01-01T00:00:00Z" },
            ("challenge", true) => options with { Challenge = "c1" },
            ("domain", true) => options with { Domain = "d.example" },
            ("nonce", true) => options with { Nonce = "n1" },
            ("previousProof", true) => options with { PreviousProof = PreviousProofReference.FromSingle("urn:uuid:earlier") },
            _ => options,
        };
        var (suite, secured, _) = await BbsBaseAsync(options);
        secured.GetProperty("proof").TryGetProperty(member, out _).Should().Be(replaced, "the base proof signed the member iff it is replaced");
        suite.DeriveProof(secured, pointers, new byte[4]).GetProperty("proof").TryGetProperty("proofValue", out _)
            .Should().BeTrue("the base proof derives before the null is set");

        var withNull = WithProofMember(secured, member, null);
        var derive = () => suite.DeriveProof(withNull, pointers, new byte[4]);
        derive.Should().Throw<ProofGenerationException>().WithMessage($"The base proof member '{member}' is null.");

        // DeriveProofById selects by id, so a null id fails selection first (the test below).
        if (member != "id")
        {
            var byId = () => suite.DeriveProofById(withNull, pointers, new byte[4], ProofId);
            byId.Should().Throw<ProofGenerationException>().WithMessage($"The base proof member '{member}' is null.");
        }
    }

    [BbsFact]
    public async Task Bbs2023_Derivation_ANullCryptosuiteOrSelectedId_FailsBaseProofSelectionFirst()
    {
        // Base-proof selection reads cryptosuite and, by id, the id; a null there matches no base proof, as before.
        const string NoMatch = "The secured base document carries no matching bbs-2023 base proof.";
        var (suite, secured, _) = await BbsBaseAsync();
        var (_, withId, _) = await BbsBaseAsync("urn:uuid:base-proof");
        suite.DeriveProofById(withId, ["/credentialSubject/name"], new byte[4], "urn:uuid:base-proof").GetProperty("proof")
            .TryGetProperty("proofValue", out _).Should().BeTrue("the control derives");

        var nullCryptosuite = () => suite.DeriveProof(WithProofMember(secured, "cryptosuite", null), ["/credentialSubject/name"], new byte[4]);
        nullCryptosuite.Should().Throw<ProofGenerationException>().WithMessage(NoMatch);

        var nullCryptosuiteById = () => suite.DeriveProofById(
            WithProofMember(withId, "cryptosuite", null), ["/credentialSubject/name"], new byte[4], "urn:uuid:base-proof");
        nullCryptosuiteById.Should().Throw<ProofGenerationException>().WithMessage(NoMatch);

        var nullId = () => suite.DeriveProofById(
            WithProofMember(withId, "id", null), ["/credentialSubject/name"], new byte[4], "urn:uuid:base-proof");
        nullId.Should().Throw<ProofGenerationException>().WithMessage(NoMatch);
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

        var (_, withId, _) = await BbsBaseAsync("urn:uuid:base-proof");
        var byId = () => suite.DeriveProofById(
            Fx.Mutate(withId, node => node["proof"]!.AsObject().Remove("type")), ["/credentialSubject/name"], new byte[4],
            "urn:uuid:base-proof");
        byId.Should().Throw<ProofGenerationException>().WithMessage("The base proof carries no type.");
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
