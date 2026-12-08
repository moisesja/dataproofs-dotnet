using System.Text;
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
/// A proof verifies only if the proof options the library reads are what the issuer signed. The
/// pipeline reads JSON members, the signature covers the RDF of the proof configuration, and
/// <c>@context</c> is unsigned, so a holder with no key can spell the same RDF with different JSON.
/// Each attack here keeps the signature valid. Each first shows the untouched proof verifying, so a
/// suite that refused everything would not pass.
/// </summary>
public class ProofOptionsBindingTests
{
    private const string V2 = "https://www.w3.org/ns/credentials/v2";
    private const string Sec = "https://w3id.org/security#";
    private const string XsdDateTime = "http://www.w3.org/2001/XMLSchema#dateTime";
    private const string Expiry = "2027-01-01T00:00:00Z";

    private static readonly DateTimeOffset BeforeExpiry = DateTimeOffset.Parse("2026-11-01T00:00:00Z");
    private static readonly DateTimeOffset AfterExpiry = DateTimeOffset.Parse("2028-01-01T00:00:00Z");
    private static readonly byte[] PresentationHeader = [0x11, 0x33];
    private static readonly DataIntegrityProofPipeline Pipeline = new(RdfcCryptosuiteRegistration.CreateWithRdfcSuites());
    private static readonly Bbs2023Cryptosuite Bbs = new();

    // The proof terms, written inline so that no protected context limits what a term can mean.
    private const string ProofTerms =
        "\"id\":\"@id\",\"type\":\"@type\",\"DataIntegrityProof\":\"" + Sec + "DataIntegrityProof\","
        + "\"cryptosuite\":{\"@id\":\"" + Sec + "cryptosuite\",\"@type\":\"" + Sec + "cryptosuiteString\"},"
        + "\"created\":{\"@id\":\"http://purl.org/dc/terms/created\",\"@type\":\"" + XsdDateTime + "\"},"
        + "\"verificationMethod\":{\"@id\":\"" + Sec + "verificationMethod\",\"@type\":\"@id\"},"
        + "\"proofPurpose\":{\"@id\":\"" + Sec + "proofPurpose\",\"@type\":\"@vocab\"},"
        + "\"assertionMethod\":{\"@id\":\"" + Sec + "assertionMethod\",\"@type\":\"@id\"}";

    public static TheoryData<string> RdfcSuites() => new()
    {
        EddsaRdfc2022Cryptosuite.CryptosuiteName,
        EcdsaRdfc2019Cryptosuite.CryptosuiteName,
    };

    private static JsonElement Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    private static JsonNode InlineContext(string extraTerms) => JsonNode.Parse("{" + ProofTerms + extraTerms + "}")!;

    private static JsonElement Credential() => Parse(
        "{\"@context\":\"" + V2 + "\",\"id\":\"urn:uuid:46464646-0000-4000-8000-000000000042\","
        + "\"type\":\"VerifiableCredential\",\"issuer\":\"did:example:issuer\","
        + "\"credentialSubject\":{\"id\":\"did:example:alice\",\"name\":\"Alice\",\"description\":\"d\"}}");

    private static (KeyPair Key, PublicKeyMaterial PublicKey) RdfcKey(string suite)
    {
        var type = suite == EddsaRdfc2022Cryptosuite.CryptosuiteName ? KeyType.Ed25519 : KeyType.P256;
        var key = Fx.KeyGen.FromPrivateKey(type, Enumerable.Repeat((byte)0x46, 32).ToArray());
        return (key, PublicKeyMaterial.FromRaw(type, key.PublicKey));
    }

    private static Task<JsonElement> SignRdfc(string suite, KeyPair key, string? expires = null, string? domain = null)
        => Pipeline.AddProofAsync(Credential(), new DataIntegrityProof
        {
            Cryptosuite = suite,
            Created = "2026-10-30T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = ProofPurposes.AssertionMethod,
            Expires = expires,
            Domain = domain,
        }, Fx.Signer(key));

    private static (byte[] PrivateKey, byte[] HmacKey, PublicKeyMaterial PublicKey) BbsKeys()
    {
        var material = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json");
        var privateKey = Convert.FromHexString(material.GetProperty("privateKeyHex").GetString()!);
        var hmacKey = Convert.FromHexString(material.GetProperty("hmacKeyString").GetString()!);
        var publicKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, privateKey).PublicKey);
        return (privateKey, hmacKey, publicKey);
    }

    private static DataIntegrityProof BbsOptions(string? expires = null, string? domain = null, JsonElement? context = null) => new()
    {
        Cryptosuite = Bbs2023Cryptosuite.CryptosuiteName,
        Created = "2026-10-30T00:00:00Z",
        VerificationMethod = "did:example:issuer#key-1",
        ProofPurpose = ProofPurposes.AssertionMethod,
        Expires = expires,
        Domain = domain,
        Context = context,
    };

    private static async Task<JsonElement> DeriveBbs(
        JsonElement document, DataIntegrityProof options, string[] mandatory, string[] selective)
    {
        var (privateKey, hmacKey, _) = BbsKeys();
        var proof = await Bbs.CreateBaseProofAsync(document, options, privateKey, hmacKey, mandatory);
        var secured = Fx.Mutate(document, node => node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        return Bbs.DeriveProof(secured, selective, PresentationHeader);
    }

    private static Task<JsonElement> DeriveBbs(string? expires = null, string? domain = null)
        => DeriveBbs(Credential(), BbsOptions(expires, domain), ["/issuer"], ["/credentialSubject/name"]);

    private static JsonElement OnProof(JsonElement secured, Action<JsonObject> attack)
        => Fx.Mutate(secured, node => attack((JsonObject)node["proof"]!));

    // expires, renamed under a term for the same predicate, so that the pipeline sees no expiry.
    private static void RenameExpires(JsonObject proof)
    {
        proof.Remove("expires");
        proof["renamed"] = Expiry;
        proof["@context"] = InlineContext(",\"renamed\":{\"@id\":\"" + Sec + "expiration\",\"@type\":\"" + XsdDateTime + "\"}");
    }

    // A challenge the issuer never signed: the member spells the proof's own type, already signed.
    private static void InjectChallenge(JsonObject proof)
    {
        proof["challenge"] = "abc";
        proof["@context"] = InlineContext(",\"challenge\":\"@type\",\"abc\":\"" + Sec + "DataIntegrityProof\"");
    }

    // The signed domain moves to another term; the member named domain then spells the proof's type.
    private static void SwapDomain(JsonObject proof)
    {
        proof.Remove("domain");
        proof["signedDomain"] = "a.example";
        proof["domain"] = "b.example";
        proof["@context"] = InlineContext(
            ",\"signedDomain\":\"" + Sec + "domain\",\"domain\":\"@type\",\"b.example\":\"" + Sec + "DataIntegrityProof\"");
    }

    // The name authentication now means the assertionMethod IRI that was signed.
    private static void SwapPurpose(JsonObject proof)
    {
        proof["proofPurpose"] = "authentication";
        proof["@context"] = InlineContext(",\"authentication\":{\"@id\":\"" + Sec + "assertionMethod\",\"@type\":\"@id\"}");
    }

    // No proof @context at all: one term appended to the document's, which the suites then borrow.
    private static JsonElement RenameExpiresThroughTheDocumentContext(JsonElement secured) => Fx.Mutate(secured, node =>
    {
        node["@context"] = JsonNode.Parse(
            "[\"" + V2 + "\",{\"renamed\":{\"@id\":\"" + Sec + "expiration\",\"@type\":\"" + XsdDateTime + "\"}}]");
        var proof = (JsonObject)node["proof"]!;
        proof.Remove("@context");
        proof.Remove("expires");
        proof["renamed"] = Expiry;
    });

    private static ProofVerificationOptions At(DateTimeOffset time) => new() { VerificationTime = time };

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_ExpiredProofStaysExpiredWhenExpiresIsRenamed(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await SignRdfc(suite, key, Expiry);
        Pipeline.Verify(secured, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();
        Pipeline.Verify(secured, publicKey, At(AfterExpiry)).Verified.Should().BeFalse();

        Pipeline.Verify(OnProof(secured, RenameExpires), publicKey, At(AfterExpiry)).Verified.Should().BeFalse();
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_ExpiredProofStaysExpiredWhenTheDocumentContextRenamesExpires(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await SignRdfc(suite, key, Expiry);
        Pipeline.Verify(secured, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();

        Pipeline.Verify(RenameExpiresThroughTheDocumentContext(secured), publicKey, At(AfterExpiry)).Verified.Should().BeFalse();
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_AChallengeTheIssuerNeverSignedIsRefused(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await SignRdfc(suite, key);
        Pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();

        Pipeline.Verify(OnProof(secured, InjectChallenge), publicKey, new ProofVerificationOptions { ExpectedChallenge = "abc" })
            .Verified.Should().BeFalse();
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_ADomainTheIssuerNeverSignedIsRefused(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await SignRdfc(suite, key, domain: "a.example");
        Pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedDomain = "a.example" }).Verified.Should().BeTrue();

        Pipeline.Verify(OnProof(secured, SwapDomain), publicKey, new ProofVerificationOptions { ExpectedDomain = "b.example" })
            .Verified.Should().BeFalse();
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_APurposeTheIssuerNeverSignedIsRefused(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await SignRdfc(suite, key);
        Pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod })
            .Verified.Should().BeTrue();

        Pipeline.Verify(OnProof(secured, SwapPurpose), publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.Authentication })
            .Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs_ExpiredProofStaysExpiredWhenExpiresIsRenamed()
    {
        var (_, _, publicKey) = BbsKeys();
        var reveal = await DeriveBbs(Expiry);
        Pipeline.Verify(reveal, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();
        Pipeline.Verify(reveal, publicKey, At(AfterExpiry)).Verified.Should().BeFalse();

        Pipeline.Verify(OnProof(reveal, RenameExpires), publicKey, At(AfterExpiry)).Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs_ExpiredProofStaysExpiredWhenTheDocumentContextRenamesExpires()
    {
        var (_, _, publicKey) = BbsKeys();
        var reveal = await DeriveBbs(Expiry);
        Pipeline.Verify(reveal, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();

        Pipeline.Verify(RenameExpiresThroughTheDocumentContext(reveal), publicKey, At(AfterExpiry)).Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs_ExpiredProofStaysExpiredOnADocumentWithNoContext()
    {
        var (_, _, publicKey) = BbsKeys();
        var document = Parse("{\"https://x.example/a\":\"1\",\"https://x.example/b\":\"2\",\"https://x.example/c\":\"3\"}");
        var reveal = await DeriveBbs(
            document, BbsOptions(Expiry, context: Parse("\"" + V2 + "\"")), ["/https:~1~1x.example~1a"], ["/https:~1~1x.example~1b"]);
        Pipeline.Verify(reveal, publicKey, At(BeforeExpiry)).Verified.Should().BeTrue();

        Pipeline.Verify(OnProof(reveal, RenameExpires), publicKey, At(AfterExpiry)).Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs_AChallengeTheIssuerNeverSignedIsRefused()
    {
        var (_, _, publicKey) = BbsKeys();
        var reveal = await DeriveBbs();
        Pipeline.Verify(reveal, publicKey).Verified.Should().BeTrue();

        Pipeline.Verify(OnProof(reveal, InjectChallenge), publicKey, new ProofVerificationOptions { ExpectedChallenge = "abc" })
            .Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs_ADomainTheIssuerNeverSignedIsRefused()
    {
        var (_, _, publicKey) = BbsKeys();
        var reveal = await DeriveBbs(domain: "a.example");
        Pipeline.Verify(reveal, publicKey, new ProofVerificationOptions { ExpectedDomain = "a.example" }).Verified.Should().BeTrue();

        Pipeline.Verify(OnProof(reveal, SwapDomain), publicKey, new ProofVerificationOptions { ExpectedDomain = "b.example" })
            .Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs_APurposeTheIssuerNeverSignedIsRefused()
    {
        var (_, _, publicKey) = BbsKeys();
        var reveal = await DeriveBbs();
        Pipeline.Verify(reveal, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod })
            .Verified.Should().BeTrue();

        Pipeline.Verify(OnProof(reveal, SwapPurpose), publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.Authentication })
            .Verified.Should().BeFalse();
    }

    // Quotes, control characters, a character past the BMP and a decomposed one: the signed form
    // of each is escaped or left as is, and must still read back as the member.
    private const string HostileValue = "a\"b\\c\nd\te\U0001F600e\u0301";

    public static TheoryData<string> Purposes() => new()
    {
        ProofPurposes.AssertionMethod,
        ProofPurposes.Authentication,
        ProofPurposes.CapabilityInvocation,
        ProofPurposes.CapabilityDelegation,
        ProofPurposes.KeyAgreement,
    };

    private static DataIntegrityProof EveryMember(string suite, string purpose) => new()
    {
        Id = "urn:uuid:46464646-0000-4000-8000-000000000043",
        Cryptosuite = suite,
        Created = "2026-10-30T00:00:00.123456Z",
        Expires = "2027-01-01T00:00:00+01:00",
        VerificationMethod = "did:example:issuer#key-1",
        ProofPurpose = purpose,
        Domain = "https://a.example/path?q=1",
        Challenge = HostileValue,
        Nonce = HostileValue,
    };

    private static ProofVerificationOptions ExpectingEveryMember(string purpose) => new()
    {
        VerificationTime = BeforeExpiry,
        ExpectedProofPurpose = purpose,
        ExpectedDomain = "https://a.example/path?q=1",
        ExpectedChallenge = HostileValue,
    };

    [Theory]
    [MemberData(nameof(Purposes))]
    public async Task Rdfc_EveryMemberAndPurposeRoundTrips(string purpose)
    {
        foreach (var suite in new[] { EddsaRdfc2022Cryptosuite.CryptosuiteName, EcdsaRdfc2019Cryptosuite.CryptosuiteName })
        {
            var (key, publicKey) = RdfcKey(suite);
            var secured = await Pipeline.AddProofAsync(Credential(), EveryMember(suite, purpose), Fx.Signer(key));

            Pipeline.Verify(secured, publicKey, ExpectingEveryMember(purpose)).Verified.Should().BeTrue();
        }
    }

    [BbsTheory]
    [MemberData(nameof(Purposes))]
    public async Task Bbs_EveryMemberAndPurposeRoundTrips(string purpose)
    {
        var (_, _, publicKey) = BbsKeys();
        var reveal = await DeriveBbs(
            Credential(), EveryMember(Bbs2023Cryptosuite.CryptosuiteName, purpose), ["/issuer"], ["/credentialSubject/name"]);

        Pipeline.Verify(reveal, publicKey, ExpectingEveryMember(purpose)).Verified.Should().BeTrue();
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Bbs_NoSelectiveDisclosure_EnforcesVerifierProofOptions(bool allMandatory)
    {
        const string purpose = ProofPurposes.AssertionMethod;
        var (_, _, publicKey) = BbsKeys();
        string[] mandatory = allMandatory ? [""] : ["/issuer"];
        var reveal = await DeriveBbs(
            Credential(), EveryMember(Bbs2023Cryptosuite.CryptosuiteName, purpose), mandatory, []);
        var expectations = ExpectingEveryMember(purpose);

        Pipeline.Verify(reveal, publicKey, expectations).Verified.Should().BeTrue();

        var mismatches = new (ProofVerificationOptions Options, string Code, string Message)[]
        {
            (expectations with { ExpectedProofPurpose = ProofPurposes.Authentication },
                ProofProblemCodes.ProofVerificationError,
                "The proofPurpose 'assertionMethod' does not match the expected 'authentication'."),
            (expectations with { ExpectedDomain = "https://b.example/" }, ProofProblemCodes.InvalidDomainError,
                "The proof's domain does not match the expected domain."),
            (expectations with { ExpectedChallenge = "different challenge" }, ProofProblemCodes.InvalidChallengeError,
                "The proof's challenge does not match the expected challenge."),
            (expectations with { VerificationTime = AfterExpiry }, ProofProblemCodes.ProofVerificationError,
                "The proof has expired."),
        };

        foreach (var (options, code, message) in mismatches)
        {
            var verified = Pipeline.Verify(reveal, publicKey, options);
            verified.Verified.Should().BeFalse();
            var problem = verified.ProofResults.Should().ContainSingle().Subject.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(code);
            problem.Message.Should().Be(message);
        }

        // A caller's canonicalizer can lose a statement even when the presentation is intact.
        var suite = new Bbs2023Cryptosuite(new CanonicalizerOmittingDomain());
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);
        var proof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var unsecured = Fx.Mutate(reveal, node => node.Remove("proof"));
        var direct = suite.VerifyProof(unsecured, proof, publicKey);
        var throughPipeline = new DataIntegrityProofPipeline(registry).Verify(reveal, publicKey, expectations);
        throughPipeline.Verified.Should().BeFalse();

        foreach (var result in new[] { direct, throughPipeline.ProofResults.Should().ContainSingle().Subject })
        {
            result.Verified.Should().BeFalse();
            var problem = result.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be("The proof's domain does not match its canonical form.");
        }
    }

    [BbsFact]
    public async Task Bbs_BaseVerificationReportsAnUnboundOptionAsAVerificationError()
    {
        // PR #89 review: FR-3 reports an option its canonical form does not bind as PROOF_VERIFICATION_ERROR naming
        // the member, on the holder's base check as on derived verification.
        var (privateKey, hmacKey, publicKey) = BbsKeys();
        var document = Credential();
        var proof = await Bbs.CreateBaseProofAsync(document, BbsOptions(domain: "a.example"), privateKey, hmacKey, ["/issuer"]);
        var secured = Fx.Mutate(document, node => node["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
        var resolver = new StaticVerificationMethodResolver([new ResolvedVerificationMethod
        {
            Id = proof.VerificationMethod!,
            Controller = "did:example:issuer",
            PublicKey = publicKey,
            Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
        }]);

        Bbs.VerifyBaseProof(secured, publicKey).Verified.Should().BeTrue();
        (await Bbs.VerifyBaseProofAsync(secured, resolver)).Verified.Should().BeTrue();

        var omitting = new Bbs2023Cryptosuite(new CanonicalizerOmittingDomain());
        foreach (var result in new[] { omitting.VerifyBaseProof(secured, publicKey), await omitting.VerifyBaseProofAsync(secured, resolver) })
        {
            result.Verified.Should().BeFalse();
            var problem = result.ProofResults.Should().ContainSingle().Subject.Problems.Should().ContainSingle().Subject;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be("The proof's domain does not match its canonical form.");
        }
    }

    private sealed class CanonicalizerOmittingDomain : IRdfCanonicalizer
    {
        private readonly RdfcDocumentCanonicalizer _inner = new();

        public byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm)
        {
            var canonical = _inner.CanonicalizeJsonLd(document, hashAlgorithm);
            const string domainPredicate = " <" + Sec + "domain> ";
            var remaining = Encoding.UTF8.GetString(canonical)
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Where(line => !line.Contains(domainPredicate, StringComparison.Ordinal));
            return Encoding.UTF8.GetBytes(string.Concat(remaining.Select(line => line + "\n")));
        }

        public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => _inner.CanonicalizeNQuads(nQuads, hashAlgorithm);

        public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(
            string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm)
            => _inner.CanonicalizeNQuadsToMap(nQuads, hashAlgorithm);
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_ANonceTheIssuerNeverSignedIsRefused(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await SignRdfc(suite, key);

        var attacked = OnProof(secured, proof =>
        {
            proof["nonce"] = "abc";
            proof["@context"] = InlineContext(",\"nonce\":\"@type\",\"abc\":\"" + Sec + "DataIntegrityProof\"");
        });

        Pipeline.Verify(attacked, publicKey).ProofResults.Should().ContainSingle()
            .Which.Problems.Should().ContainSingle(problem => problem.Message!.Contains("nonce"));
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_AVerificationMethodTheIssuerNeverSignedIsRefused(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await SignRdfc(suite, key);

        var attacked = OnProof(secured, proof =>
        {
            proof["signedMethod"] = proof["verificationMethod"]!.DeepClone();
            proof["verificationMethod"] = "abc";
            proof["@context"] = JsonNode.Parse(
                InlineContext(string.Empty).ToJsonString()[..^1].Replace(
                    "\"verificationMethod\":", "\"signedMethod\":", StringComparison.Ordinal)
                + ",\"verificationMethod\":\"@type\",\"abc\":\"" + Sec + "DataIntegrityProof\"}");
        });

        Pipeline.Verify(attacked, publicKey).ProofResults.Should().ContainSingle()
            .Which.Problems.Should().ContainSingle(problem => problem.Message!.Contains("verificationMethod"));
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_AProofIdRenamedAwayIsRefused(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var secured = await Pipeline.AddProofAsync(Credential(), new DataIntegrityProof
        {
            Id = "urn:uuid:46464646-0000-4000-8000-000000000044",
            Cryptosuite = suite,
            Created = "2026-10-30T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = ProofPurposes.AssertionMethod,
        }, Fx.Signer(key));
        Pipeline.Verify(secured, publicKey).Verified.Should().BeTrue();

        var attacked = OnProof(secured, proof =>
        {
            proof["signedId"] = proof["id"]!.DeepClone();
            proof.Remove("id");
            proof["@context"] = InlineContext(",\"signedId\":\"@id\"");
        });

        Pipeline.Verify(attacked, publicKey).ProofResults.Should().ContainSingle()
            .Which.Problems.Should().ContainSingle(problem => problem.Message!.Contains(" id "));
    }

    [Fact]
    public async Task AProofIsNotIssuedWhenItsMemberWouldNotBindAtVerification()
    {
        var (key, _) = RdfcKey(EddsaRdfc2022Cryptosuite.CryptosuiteName);
        var document = Parse("{\"@context\":{" + ProofTerms + ",\"domain\":\"https://example.org/elsewhere\",\"claim\":\"https://example.org/claim\"},\"claim\":\"value\"}");

        var act = () => Pipeline.AddProofAsync(document, new DataIntegrityProof
        {
            Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
            Created = "2026-10-30T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = ProofPurposes.AssertionMethod,
            Domain = "a.example",
        }, Fx.Signer(key));

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*domain*");
    }

    [BbsFact]
    public async Task Bbs_AProofIsNotIssuedWhenItsMemberWouldNotBindAtVerification()
    {
        var (privateKey, hmacKey, _) = BbsKeys();
        var document = Parse(
            "{\"@context\":{" + ProofTerms + ",\"domain\":\"https://example.org/elsewhere\",\"a\":\"https://example.org/a\","
            + "\"b\":\"https://example.org/b\"},\"a\":\"1\",\"b\":\"2\"}");

        var act = () => Bbs.CreateBaseProofAsync(document, BbsOptions(domain: "a.example"), privateKey, hmacKey, ["/a"]);

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*domain*");
    }

    private const string NestedProofTerms =
        ",\"authentication\":{\"@id\":\"" + Sec + "authenticationMethod\",\"@type\":\"@id\"}"
        + ",\"child\":\"https://example.org/child\",\"parent\":{\"@reverse\":\"https://example.org/child\"}"
        + ",\"a\":\"https://example.org/a\",\"b\":\"https://example.org/b\"";

    private static JsonElement DocumentWithNestedProofTerms() => Parse("{\"@context\":{" + ProofTerms + NestedProofTerms + "},\"a\":\"1\",\"b\":\"2\"}");

    private static IDictionary<string, JsonElement> NestedProof(string suite) => new Dictionary<string, JsonElement>(StringComparer.Ordinal)
    {
        ["child"] = Parse(
            "{\"type\":\"DataIntegrityProof\",\"cryptosuite\":\"" + suite + "\",\"created\":\"2026-10-30T00:00:00Z\","
            + "\"verificationMethod\":\"did:example:issuer#key-1\",\"proofPurpose\":\"authentication\"}"),
    };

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

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_ASignedNestedNodeCannotBePromotedToTheProof(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var options = new DataIntegrityProof
        {
            Cryptosuite = suite,
            Created = "2026-10-30T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = ProofPurposes.AssertionMethod,
            AdditionalProperties = NestedProof(suite),
        };
        var secured = await Pipeline.AddProofAsync(DocumentWithNestedProofTerms(), options, Fx.Signer(key));
        Pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod })
            .Verified.Should().BeTrue();

        Pipeline.Verify(PromoteChild(secured), publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.Authentication })
            .Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Bbs_ASignedNestedNodeCannotBePromotedToTheProof()
    {
        var (_, _, publicKey) = BbsKeys();
        var options = BbsOptions() with { AdditionalProperties = NestedProof(Bbs2023Cryptosuite.CryptosuiteName) };
        var reveal = await DeriveBbs(DocumentWithNestedProofTerms(), options, ["/a"], ["/b"]);
        Pipeline.Verify(reveal, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod })
            .Verified.Should().BeTrue();

        Pipeline.Verify(PromoteChild(reveal), publicKey, new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.Authentication })
            .Verified.Should().BeFalse();
    }

    private const string CustomPurposeIri = "https://example.org/approve";

    private static JsonElement DocumentWithCustomPurpose() => Parse(
        "{\"@context\":{" + ProofTerms + ",\"approve\":\"" + CustomPurposeIri + "\",\"a\":\"https://example.org/a\","
        + "\"b\":\"https://example.org/b\"},\"a\":\"1\",\"b\":\"2\"}");

    private static void ACustomPurposeHasOneSpelling(JsonElement secured, PublicKeyMaterial publicKey)
    {
        Pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = "approve" }).Verified.Should().BeTrue();
        Pipeline.Verify(secured, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = CustomPurposeIri }).Verified.Should().BeFalse();

        var respelled = OnProof(secured, proof => proof["proofPurpose"] = CustomPurposeIri);

        Pipeline.Verify(respelled, publicKey, new ProofVerificationOptions { ExpectedProofPurpose = CustomPurposeIri }).Verified.Should().BeFalse();
    }

    [Theory, MemberData(nameof(RdfcSuites))]
    public async Task Rdfc_ACustomPurposeHasOneSpelling(string suite)
    {
        var (key, publicKey) = RdfcKey(suite);
        var options = new DataIntegrityProof
        {
            Cryptosuite = suite,
            Created = "2026-10-30T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = "approve",
        };

        ACustomPurposeHasOneSpelling(await Pipeline.AddProofAsync(DocumentWithCustomPurpose(), options, Fx.Signer(key)), publicKey);

        var act = () => Pipeline.AddProofAsync(DocumentWithCustomPurpose(), options with { ProofPurpose = CustomPurposeIri }, Fx.Signer(key));
        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*proofPurpose*");
    }

    [BbsFact]
    public async Task Bbs_ACustomPurposeHasOneSpelling()
    {
        var (privateKey, hmacKey, publicKey) = BbsKeys();
        var options = BbsOptions() with { ProofPurpose = "approve" };

        ACustomPurposeHasOneSpelling(await DeriveBbs(DocumentWithCustomPurpose(), options, ["/a"], ["/b"]), publicKey);

        var act = () => Bbs.CreateBaseProofAsync(DocumentWithCustomPurpose(), options with { ProofPurpose = CustomPurposeIri }, privateKey, hmacKey, ["/a"]);
        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*proofPurpose*");
    }

    [Fact]
    public async Task AProofIsNotIssuedWhenItsTypeIsNotAnRdfType()
    {
        var (key, _) = RdfcKey(EddsaRdfc2022Cryptosuite.CryptosuiteName);
        var document = Parse("{\"@context\":{\"@vocab\":\"https://example.org/\"},\"claim\":\"value\"}");

        var act = () => Pipeline.AddProofAsync(document, new DataIntegrityProof
        {
            Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
            Created = "2026-10-30T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = ProofPurposes.AssertionMethod,
        }, Fx.Signer(key));

        (await act.Should().ThrowAsync<ProofGenerationException>()).WithMessage("*type*");
    }

    [BbsFact]
    public async Task KnownContextsStillRefusesTheContextOnItsOwn()
    {
        var (_, _, publicKey) = BbsKeys();
        var reveal = await DeriveBbs(Expiry);

        var result = Pipeline.Verify(
            OnProof(reveal, RenameExpires), publicKey, new ProofVerificationOptions { VerificationTime = AfterExpiry, KnownContexts = [V2] });

        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle(problem => problem.Message!.Contains("@context"));
    }
}
