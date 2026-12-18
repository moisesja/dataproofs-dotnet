using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using DataProofsDotnet.Core.Tests.TestSupport;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Internal;
using FluentAssertions;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>
/// Issue #100. The JCS suites hash the proof as the secured document carries it, with only <c>proofValue</c> removed
/// (VC DI EdDSA and ECDSA Cryptosuites v1.0, §3.3.2 step 2 and §3.3.5 steps 1 and 4), not a re-serialization of the
/// model, which writes no member whose value is null. And a proof whose modeled member is JSON <c>null</c> is a
/// malformed proof (VC DI 1.0 §2.1, §1.3), refused even when the signer included the <c>null</c> in what it signed.
/// </summary>
public class Issue100ReceivedProofTests
{
    private const string Created = "2026-12-15T00:00:00Z";
    private const string MethodId = "did:example:issuer#key-1";
    private const string WithContext = """{"@context":["https://www.w3.org/ns/credentials/v2"],"id":"urn:example:doc","claim":"hello"}""";
    private const string WithoutContext = """{"id":"urn:example:doc","claim":"hello"}""";

    private static readonly DataIntegrityProofPipeline Pipeline = new();

    private static string NullMember(string member) => $"The proof member '{member}' is null.";

    public static TheoryData<string, KeyType> Suites() => new()
    {
        { EddsaJcs2022Cryptosuite.CryptosuiteName, KeyType.Ed25519 },
        { EcdsaJcs2019Cryptosuite.CryptosuiteName, KeyType.P256 },
        { EcdsaJcs2019Cryptosuite.CryptosuiteName, KeyType.P384 },
    };

    // Every optional member a proof created here can lack: a null added for it verified before issue #100.
    private static readonly string[] AbsentMembers =
        ["id", "created", "expires", "challenge", "domain", "nonce", "previousProof", "@context"];

    public static TheoryData<string, KeyType, string> SuitesAndAbsentMembers()
    {
        var data = new TheoryData<string, KeyType, string>();
        foreach (var row in Suites())
        {
            foreach (var member in AbsentMembers)
            {
                data.Add((string)row[0], (KeyType)row[1], member);
            }
        }

        return data;
    }

    private static JsonElement Parse(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.Clone();
    }

    private static KeyPair Key(KeyType keyType) => Fx.SeedKey(0x31, keyType);

    private static PublicKeyMaterial PublicKey(KeyType keyType) => PublicKeyMaterial.FromRaw(keyType, Key(keyType).PublicKey);

    private static DataIntegrityProof Options(string suite, bool created = true) => new()
    {
        Cryptosuite = suite,
        VerificationMethod = MethodId,
        ProofPurpose = ProofPurposes.AssertionMethod,
        Created = created ? Created : null,
    };

    // The document each member's row uses: @context is only absent from a proof over a document without one, and
    // created only from options without it.
    private static Task<JsonElement> SecureAsync(string suite, KeyType keyType, string absentMember)
        => Pipeline.AddProofAsync(
            Parse(absentMember == "@context" ? WithoutContext : WithContext),
            Options(suite, created: absentMember != "created"),
            Fx.Signer(Key(keyType)));

    private static JsonElement WithProofMember(JsonElement secured, string member, JsonNode? value)
        => Fx.Mutate(secured, node => node["proof"]!.AsObject()[member] = value);

    private static ProofProblem SingleProblem(DocumentVerificationResult result)
    {
        result.Verified.Should().BeFalse();
        var proofResult = result.ProofResults.Should().ContainSingle().Subject;
        proofResult.Verified.Should().BeFalse();
        return proofResult.Problems.Should().ContainSingle().Subject;
    }

    // ------------------------------------------------------------------ the control

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task UnmodifiedProof_Verifies(string suite, KeyType keyType)
    {
        foreach (var document in new[] { WithContext, WithoutContext })
        {
            var secured = await Pipeline.AddProofAsync(Parse(document), Options(suite), Fx.Signer(Key(keyType)));

            Pipeline.Verify(secured, PublicKey(keyType)).Verified.Should().BeTrue();
        }
    }

    // ------------------------------------------------------------------ fix 2: a null proof member is malformed

    [Theory]
    [MemberData(nameof(SuitesAndAbsentMembers))]
    public async Task NullAddedForAnAbsentMember_IsRefusedAsMalformed(string suite, KeyType keyType, string member)
    {
        var secured = await SecureAsync(suite, keyType, member);
        secured.GetProperty("proof").TryGetProperty(member, out _).Should().BeFalse("the row adds a member the proof lacks");
        Pipeline.Verify(secured, PublicKey(keyType)).Verified.Should().BeTrue("the proof verifies before the null is added");

        var problem = SingleProblem(Pipeline.Verify(WithProofMember(secured, member, null), PublicKey(keyType)));

        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Message.Should().Be(NullMember(member));
        problem.Reason.Should().BeNull();
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task NullMember_InOneProofOfASet_FailsThatProofOnly(string suite, KeyType keyType)
    {
        var once = await Pipeline.AddProofAsync(Parse(WithContext), Options(suite), Fx.Signer(Key(keyType)));
        var set = await Pipeline.AddProofAsync(once, Options(suite) with { Nonce = "second" }, Fx.Signer(Key(keyType)));
        set.GetProperty("proof").GetArrayLength().Should().Be(2);
        Pipeline.Verify(set, PublicKey(keyType)).Verified.Should().BeTrue();

        var tampered = Fx.Mutate(set, node => node["proof"]![0]!.AsObject()["domain"] = null);
        var result = Pipeline.Verify(tampered, PublicKey(keyType));

        result.Verified.Should().BeFalse();
        result.ProofResults.Should().HaveCount(2);
        result.ProofResults[0].Problems.Should().ContainSingle().Which.Message.Should().Be(NullMember("domain"));
        result.ProofResults[1].Verified.Should().BeTrue();
    }

    [Theory]
    [MemberData(nameof(SuitesAndAbsentMembers))]
    public async Task NullAddedForAnAbsentMember_IsRefusedOnTheResolverPath_BeforeTheResolverIsCalled(
        string suite, KeyType keyType, string member)
    {
        var secured = await SecureAsync(suite, keyType, member);
        var resolver = new CountingResolver(Fx.Signer(Key(keyType)).MultibasePublicKey);

        var result = await Pipeline.VerifyAsync(
            WithProofMember(secured, member, null), resolver,
            new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.AssertionMethod });

        SingleProblem(result).Message.Should().Be(NullMember(member));
        resolver.Calls.Should().Be(0, "a malformed proof is refused before its verification method is resolved");

        (await Pipeline.VerifyAsync(secured, resolver)).Verified.Should().BeTrue("the resolver path verifies the unmodified proof");
    }

    // A null that replaces a signed value failed before issue #100. The checks that refused it first keep their codes
    // and messages; the ones that reached the suite now report the malformed member.
    public static TheoryData<string, string, string?> ReplacedMembers() => new()
    {
        { "created", NullMember("created"), null },
        { "@context", NullMember("@context"), null },
        { "proofValue", NullMember("proofValue"), null },
        { "type", "The proof must carry type, verificationMethod, and proofPurpose.", null },
        { "verificationMethod", "The proof must carry type, verificationMethod, and proofPurpose.", null },
        { "proofPurpose", "The proof must carry type, verificationMethod, and proofPurpose.", null },
        { "cryptosuite", "The proof type or cryptosuite is not supported.", ProofProblemCodes.UnsupportedProofSuite },
    };

    [Theory]
    [MemberData(nameof(ReplacedMembers))]
    public async Task NullReplacingASignedMember_IsRefused_AndEarlierChecksKeepTheirResults(
        string member, string message, string? reason)
    {
        foreach (var row in Suites())
        {
            var (suite, keyType) = ((string)row[0], (KeyType)row[1]);
            var secured = await Pipeline.AddProofAsync(Parse(WithContext), Options(suite), Fx.Signer(Key(keyType)));
            secured.GetProperty("proof").TryGetProperty(member, out _).Should().BeTrue();

            var problem = SingleProblem(Pipeline.Verify(WithProofMember(secured, member, null), PublicKey(keyType)));

            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Message.Should().Be(message);
            problem.Reason.Should().Be(reason);
        }
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task ExpectationChecksThatRefuseFirst_KeepTheirResults_ForAProofWithANullMember(string suite, KeyType keyType)
    {
        var secured = await Pipeline.AddProofAsync(
            Parse(WithContext), Options(suite) with { Expires = "2027-01-01T00:00:00Z" }, Fx.Signer(Key(keyType)));
        var key = PublicKey(keyType);

        var domain = SingleProblem(Pipeline.Verify(
            WithProofMember(secured, "domain", null), key, new ProofVerificationOptions { ExpectedDomain = "example.com" }));
        domain.Code.Should().Be(ProofProblemCodes.InvalidDomainError);

        var challenge = SingleProblem(Pipeline.Verify(
            WithProofMember(secured, "challenge", null), key, new ProofVerificationOptions { ExpectedChallenge = "abc" }));
        challenge.Code.Should().Be(ProofProblemCodes.InvalidChallengeError);

        var purpose = SingleProblem(Pipeline.Verify(
            WithProofMember(secured, "nonce", null), key,
            new ProofVerificationOptions { ExpectedProofPurpose = ProofPurposes.Authentication }));
        purpose.Message.Should().Be("The proofPurpose 'assertionMethod' does not match the expected 'authentication'.");

        var expired = SingleProblem(Pipeline.Verify(
            WithProofMember(secured, "nonce", null), key,
            new ProofVerificationOptions { VerificationTime = DateTimeOffset.Parse("2028-01-01T00:00:00Z") }));
        expired.Reason.Should().Be(ProofProblemCodes.ProofExpired);

        var malformed = SingleProblem(Pipeline.Verify(
            Fx.Mutate(WithProofMember(secured, "nonce", null), node => node["proof"]!["expires"] = "not a dateTimeStamp"), key));
        malformed.Message.Should().Be("The proof 'expires' is not a valid dateTimeStamp.");

        // Without an expectation they do not meet, the same proofs are refused as malformed. The proof expires, so the
        // verification time is fixed before that instant: the wall clock would reach it (PR #103 review 6398809444).
        var beforeExpiry = new ProofVerificationOptions { VerificationTime = DateTimeOffset.Parse("2026-12-16T00:00:00Z") };
        foreach (var member in new[] { "domain", "challenge", "nonce" })
        {
            SingleProblem(Pipeline.Verify(WithProofMember(secured, member, null), key, beforeExpiry))
                .Message.Should().Be(NullMember(member));
        }
    }

    [Theory]
    [MemberData(nameof(SuitesAndAbsentMembers))]
    public void NullTheSignerIncluded_IsRefusedAsMalformed(string suite, KeyType keyType, string member)
    {
        // A proof whose signed configuration carries the null: the signature covers the received proof exactly, so
        // fix 1 alone would verify it. VC DI 1.0 §2.1 gives no proof member a null value (fix 2).
        var secured = SignOverReceivedBytes(suite, keyType, member);
        secured.GetProperty("proof").GetProperty(member).ValueKind.Should().Be(JsonValueKind.Null);
        SpecVerify(secured, keyType).Should().BeTrue("the signature is valid over the proof as received");

        var problem = SingleProblem(Pipeline.Verify(secured, PublicKey(keyType)));

        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Message.Should().Be(NullMember(member));
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public void NullUnderAnEscapedName_IsRefusedAsMalformed(string suite, KeyType keyType)
    {
        // The name is compared unescaped, as JCS and the model read it. The escape is built at run time, so no tool
        // decodes it before it reaches the parser (lessons 2026-10-27).
        var escapedName = "exp" + @"\u" + "0069" + "res";
        var text = SignOverReceivedBytes(suite, keyType, "expires").GetRawText();
        text.Should().Contain("\"expires\":null");
        var secured = Parse(text.Replace("\"expires\":null", "\"" + escapedName + "\":null", StringComparison.Ordinal));
        secured.GetProperty("proof").GetRawText().Should().Contain(escapedName);
        SpecVerify(secured, keyType).Should().BeTrue("the signer signed the null, and JCS reads the escaped name as expires");

        SingleProblem(Pipeline.Verify(secured, PublicKey(keyType))).Message.Should().Be(NullMember("expires"));
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public void NullExtensionMembers_AreNotModeledMembers_AndVerify(string suite, KeyType keyType)
    {
        // Extension members may be null, including names that differ from a modeled one only in case. The signer
        // signed them, so they verify.
        var secured = SignOverReceivedBytes(suite, keyType, member: null, extra: proof =>
        {
            proof["note"] = null;
            proof["Expires"] = null;
            proof["ID"] = null;
            proof["AdditionalProperties"] = null; // the extension bag's own name in the model's metadata
        });

        Pipeline.Verify(secured, PublicKey(keyType)).Verified.Should().BeTrue();
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public void ExtensionNamedLikeProofValueInAnotherCase_IsHashed(string suite, KeyType keyType)
    {
        // Only the member named exactly proofValue is removed before hashing.
        var signed = SignOverReceivedBytes(suite, keyType, member: null, extra: proof => proof["ProofValue"] = "x");
        Pipeline.Verify(signed, PublicKey(keyType)).Verified.Should().BeTrue("the signer signed the extension");

        var plain = SignOverReceivedBytes(suite, keyType, member: null);
        var injected = Fx.Mutate(plain, node => node["proof"]!["PROOFVALUE"] = "x");
        SingleProblem(Pipeline.Verify(injected, PublicKey(keyType))).Reason
            .Should().Be(ProofProblemCodes.CryptographicVerificationFailed, "an extension added without the key is hashed");
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public void NullMember_IsRefusedBeforePreviousProofsAreMatched(string suite, KeyType keyType)
    {
        // The proof references a predecessor the document lacks; the malformed member is what is reported.
        var secured = SignOverReceivedBytes(suite, keyType, member: "nonce", extra: proof => proof["previousProof"] = "urn:uuid:absent");

        SingleProblem(Pipeline.Verify(secured, PublicKey(keyType))).Message.Should().Be(NullMember("nonce"));
        SingleProblem(Pipeline.Verify(Fx.Mutate(secured, node => node["proof"]!.AsObject().Remove("nonce")), PublicKey(keyType)))
            .Message.Should().Be("previousProof references 'urn:uuid:absent', which matches no proof id in the document.");
    }

    // ------------------------------------------------------------------ fix 1: the received proof is hashed

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task ReceivedProof_IsWhatTheSuiteHashes_NotTheModelReadFromIt(string suite, KeyType keyType)
    {
        var secured = await Pipeline.AddProofAsync(Parse(WithContext), Options(suite), Fx.Signer(Key(keyType)));
        var document = Fx.Mutate(secured, node => node.Remove("proof"));
        var received = secured.GetProperty("proof");
        var model = received.Deserialize(DataProofsJsonOptions.ProofTypeInfo)!;
        var verifier = (IReceivedProofVerifier)CryptosuiteRegistry.CreateDefault().GetByName(suite)!;

        verifier.VerifyReceivedProof(document, model, received, PublicKey(keyType)).Verified.Should().BeTrue();

        // Members the model does not carry: a null it reads as absent, and an extension member it never saw. Hashing
        // the model would verify both; the received proof differs from what was signed.
        foreach (var altered in new[]
        {
            Fx.Mutate(received, proof => proof["expires"] = null),
            Fx.Mutate(received, proof => proof["note"] = "added"),
        })
        {
            var result = verifier.VerifyReceivedProof(document, model, altered, PublicKey(keyType));

            result.Verified.Should().BeFalse();
            result.Problems.Should().ContainSingle().Which.Reason.Should().Be(ProofProblemCodes.CryptographicVerificationFailed);
        }
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task ReceivedProof_SpelledDifferently_StillVerifies_BecauseJcsNormalizesIt(string suite, KeyType keyType)
    {
        var secured = await Pipeline.AddProofAsync(Parse(WithContext), Options(suite), Fx.Signer(Key(keyType)));
        var proof = secured.GetProperty("proof");

        // Whitespace, member order and escapes that RFC 8785 normalizes away.
        var respelled = Parse($$"""
            {
              "proof" : {
                "proofValue" : "{{proof.GetProperty("proofValue").GetString()}}",
                "proofPurpose" : "\u0061ssertionMethod",
                "verificationMethod" : "{{MethodId}}",
                "created" : "2026-12-15T00:00:00\u005A",
                "cryptosuite" : "{{suite}}",
                "type" : "DataIntegrity\u0050roof",
                "@context" : [ "https://www.w3.org/ns/credentials/v2" ]
              },
              "claim" : "hello",
              "id" : "urn:example:doc",
              "@context" : [ "https://www.w3.org/ns/credentials/v2" ]
            }
            """);

        Pipeline.Verify(respelled, PublicKey(keyType)).Verified.Should().BeTrue();
    }

    [Fact]
    public async Task Pipeline_HandsTheSuiteTheProofObjectAsReceived()
    {
        var recorder = new RecordingSuite();
        var registry = new CryptosuiteRegistry();
        registry.Register(recorder);
        var pipeline = new DataIntegrityProofPipeline(registry);
        const string proofText = """{ "type" : "DataIntegrityProof", "cryptosuite" : "test-received", "verificationMethod" : "did:example:issuer#key-1", "proofPurpose" : "assertionMethod", "proofValue" : "z1" }""";

        var result = await pipeline.VerifyAsync(
            Parse($$"""{"id":"urn:example:doc","proof":{{proofText}}}"""),
            new CountingResolver(Fx.Signer(Key(KeyType.Ed25519)).MultibasePublicKey));

        result.Verified.Should().BeTrue();
        recorder.ModelCalls.Should().Be(0);
        recorder.Received.Should().ContainSingle().Which.Should().Be(proofText, "the suite is handed the received bytes");
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task DirectSuiteEntryPoint_HashesTheModelItIsGiven(string suite, KeyType keyType)
    {
        // ICryptosuite.VerifyProof takes a model: the model is the proof it receives, so its serialization is what it
        // hashes, as before. A caller that reads proofs from JSON verifies them through the pipeline.
        var secured = await Pipeline.AddProofAsync(Parse(WithContext), Options(suite), Fx.Signer(Key(keyType)));
        var model = secured.GetProperty("proof").Deserialize(DataProofsJsonOptions.ProofTypeInfo)!;
        var document = Fx.Mutate(secured, node => node.Remove("proof"));

        var direct = CryptosuiteRegistry.CreateDefault().GetByName(suite)!;
        direct.VerifyProof(document, model, PublicKey(keyType)).Verified.Should().BeTrue();

        // A member the model carries and the signed proof lacks is hashed, so the signature fails.
        var extended = model with
        {
            AdditionalProperties = new Dictionary<string, JsonElement>(StringComparer.Ordinal) { ["note"] = Parse("\"added\"") },
        };
        direct.VerifyProof(document, extended, PublicKey(keyType)).Problems.Should().ContainSingle()
            .Which.Reason.Should().Be(ProofProblemCodes.CryptographicVerificationFailed);
    }

    // ------------------------------------------------------------------ helpers

    // Signs over exactly the bytes the secured document will carry: the proof (minus proofValue) as given, with the
    // member set to JSON null when one is named, then JCS, as §3.3.1 and §3.3.4 do.
    private static JsonElement SignOverReceivedBytes(string suite, KeyType keyType, string? member, Action<JsonObject>? extra = null)
    {
        var withContext = member != "@context";
        var document = JsonNode.Parse(withContext ? WithContext : WithoutContext)!.AsObject();
        var proof = new JsonObject
        {
            ["type"] = DataIntegrityProof.DataIntegrityProofType,
            ["cryptosuite"] = suite,
            ["verificationMethod"] = MethodId,
            ["proofPurpose"] = ProofPurposes.AssertionMethod,
        };
        if (member != "created")
        {
            proof["created"] = Created;
        }

        if (withContext)
        {
            proof["@context"] = document["@context"]!.DeepClone();
        }

        if (member is not null)
        {
            proof[member] = null;
        }

        extra?.Invoke(proof);

        var hashData = HashData(Parse(proof.ToJsonString()), Parse(document.ToJsonString()), keyType);
        var signature = Fx.Crypto.Sign(keyType, Key(keyType).PrivateKey, hashData);
        if (keyType != KeyType.Ed25519)
        {
            EcdsaSignatureEncoding.TryNormalizeToP1363(signature, keyType == KeyType.P384 ? 48 : 32, out var p1363).Should().BeTrue();
            signature = p1363!;
        }

        proof["proofValue"] = Multibase.Encode(signature, MultibaseEncoding.Base58Btc);
        document["proof"] = proof;
        return Parse(document.ToJsonString());
    }

    // The JCS verification of §3.3.2 over the received bytes, for the fixtures' sanity.
    private static bool SpecVerify(JsonElement secured, KeyType keyType)
    {
        var proof = Fx.Mutate(secured.GetProperty("proof"), node => node.Remove("proofValue"));
        var document = Fx.Mutate(secured, node => node.Remove("proof"));
        var signature = Multibase.Decode(secured.GetProperty("proof").GetProperty("proofValue").GetString()!);
        var hashData = HashData(proof, document, keyType);
        return keyType == KeyType.Ed25519
            ? Fx.Crypto.Verify(keyType, Key(keyType).PublicKey, hashData, signature)
            : Fx.Crypto.Verify(keyType, Key(keyType).PublicKey, hashData, signature, EcdsaSignatureFormat.IeeeP1363);
    }

    private static byte[] HashData(JsonElement proofConfig, JsonElement document, KeyType keyType)
    {
        byte[] Hash(byte[] data) => keyType == KeyType.P384 ? NetCrypto.Hash.Sha384(data) : NetCrypto.Hash.Sha256(data);
        return [.. Hash(JcsCanonicalizer.Canonicalize(proofConfig)), .. Hash(JcsCanonicalizer.Canonicalize(document))];
    }

    private sealed class CountingResolver(string multibase) : IVerificationMethodResolver
    {
        public int Calls { get; private set; }

        public Task<ResolvedVerificationMethod?> ResolveAsync(string verificationMethodUrl, CancellationToken cancellationToken = default)
        {
            Calls++;
            return Task.FromResult<ResolvedVerificationMethod?>(new ResolvedVerificationMethod
            {
                Id = verificationMethodUrl,
                Controller = verificationMethodUrl.Split('#')[0],
                PublicKey = PublicKeyMaterial.FromMultikey(multibase),
                Relationships = new HashSet<string>(StringComparer.Ordinal) { ProofPurposes.AssertionMethod },
            });
        }
    }

    // A suite that verifies every proof and records how the pipeline called it.
    private sealed class RecordingSuite : ICryptosuite, IReceivedProofVerifier
    {
        public string Name => "test-received";

        public int ModelCalls { get; private set; }

        public List<string> Received { get; } = [];

        public Task<DataIntegrityProof> CreateProofAsync(
            JsonElement unsecuredDocument, DataIntegrityProof proofOptions, ISigner signer, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ProofVerificationResult VerifyProof(JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey)
        {
            ModelCalls++;
            return ProofVerificationResult.Success(proof);
        }

        public ProofVerificationResult VerifyReceivedProof(
            JsonElement unsecuredDocument, DataIntegrityProof proof, JsonElement receivedProof, PublicKeyMaterial publicKey)
        {
            Received.Add(receivedProof.GetRawText());
            return ProofVerificationResult.Success(proof);
        }
    }
}
