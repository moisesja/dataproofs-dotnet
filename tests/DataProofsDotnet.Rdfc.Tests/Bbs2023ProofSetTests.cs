using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

public sealed class Bbs2023ProofSetTests
{
    private const string EdProofId = "urn:uuid:c64302b6-feb1-41d5-8c9e-85e862d62e34";
    private const string FirstBaseId = "urn:uuid:dd171a6c-e44b-439f-9ca1-2db284cb3001";
    private const string SecondBaseId = "urn:uuid:dd171a6c-e44b-439f-9ca1-2db284cb3002";
    private const string VerificationMethod = "did:example:issuer#ed25519-key";
    private static readonly byte[] Header = Convert.FromHexString("113377aa");

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeriveProof_SelectsBbsBaseFromAnIndependentEdDsaProofSet(bool edFirst)
    {
        var secured = Vector("addSignedSDBase.json");
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddRdfcSuites().AddBbs2023());
        using var edKey = Fx.KeyGen.Generate(KeyType.Ed25519);
        var withBothProofs = await pipeline.AddProofAsync(secured, new DataIntegrityProof
        {
            Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
            Id = EdProofId,
            VerificationMethod = VerificationMethod,
            ProofPurpose = ProofPurposes.AssertionMethod,
        }, Fx.Signer(edKey));

        var set = withBothProofs.GetProperty("proof");
        var edProof = set[1].Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var unsecured = Fx.Mutate(secured, document => document.Remove("proof"));
        new EddsaRdfc2022Cryptosuite().VerifyProof(
            unsecured, edProof, PublicKeyMaterial.FromRaw(KeyType.Ed25519, edKey.PublicKey)).Verified.Should().BeTrue();

        var document = edFirst ? WithSet(secured, set[1], set[0]) : withBothProofs;
        var derived = suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        AssertDerived(derived, pipeline);
        var selectEdProof = () => suite.DeriveProofById(document, Pointers("windSelective.json"), Header, EdProofId);
        selectEdProof.Should().Throw<ProofGenerationException>()
            .WithMessage("The secured base document carries no matching bbs-2023 base proof.");
    }

    // PR #90 review: the holder APIs verify one proof object and refuse a set. The README's recipe for a holder that
    // received a set: verify a copy whose proof is the chosen BBS entry, then derive from that same copy.
    [BbsFact]
    public async Task HolderRecipe_VerifiesASingleProofCopyOfASetAndDerivesFromIt()
    {
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddRdfcSuites().AddBbs2023());
        using var edKey = Fx.KeyGen.Generate(KeyType.Ed25519);
        var set = await pipeline.AddProofAsync(Vector("addSignedSDBase.json"), new DataIntegrityProof
        {
            Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
            Id = EdProofId,
            VerificationMethod = VerificationMethod,
            ProofPurpose = ProofPurposes.AssertionMethod,
        }, Fx.Signer(edKey));
        var bbsEntry = set.GetProperty("proof").EnumerateArray()
            .Single(proof => proof.GetProperty("cryptosuite").GetString() == Bbs2023Cryptosuite.CryptosuiteName);
        var method = bbsEntry.GetProperty("verificationMethod").GetString()!;
        var key = PublicKeyMaterial.FromMultikey(Fx.MultikeyOf(method));
        var resolver = new StaticVerificationMethodResolver([new ResolvedVerificationMethod
        {
            Id = method,
            Controller = method.Split('#')[0],
            PublicKey = key,
            Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
        }]);

        foreach (var refused in new[] { suite.VerifyBaseProof(set, key), await suite.VerifyBaseProofAsync(set, resolver) })
        {
            refused.Verified.Should().BeFalse();
            refused.Problems.Should().ContainSingle().Which.Message
                .Should().Be("The secured base document must carry a single proof object.");
        }

        var copy = Fx.Mutate(set, node => node["proof"] = JsonNode.Parse(bbsEntry.GetRawText()));
        suite.VerifyBaseProof(copy, key).Verified.Should().BeTrue();
        (await suite.VerifyBaseProofAsync(copy, resolver)).Verified.Should().BeTrue();
        AssertDerived(suite.DeriveProof(copy, Pointers("windSelective.json"), Header), pipeline);
    }

    [BbsFact]
    public void DeriveProof_TreatsASingletonArrayLikeAProofObject()
    {
        var secured = Vector("addSignedSDBase.json");
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var original = suite.DeriveProof(secured, Pointers("windSelective.json"), Header);

        var fromArray = suite.DeriveProof(WithSet(secured, secured.GetProperty("proof")), Pointers("windSelective.json"), Header);

        AssertDerived(original, pipeline);
        AssertDerived(fromArray, pipeline);
        var disclosed = Fx.Mutate(fromArray, document => document.Remove("proof"));
        JsonElement.DeepEquals(disclosed, Fx.Mutate(original, document => document.Remove("proof"))).Should().BeTrue();
    }

    [BbsFact]
    public void DeriveProof_IgnoresAnIndependentDerivedBbsSibling()
    {
        var secured = Vector("addSignedSDBase.json");
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var fullReveal = suite.DeriveProof(secured, [""], Header);
        AssertDerived(fullReveal, pipeline);
        var document = WithSet(secured, fullReveal.GetProperty("proof"), secured.GetProperty("proof"));

        var derived = suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        AssertDerived(derived, pipeline);
    }

    [BbsFact]
    public async Task DeriveProof_RefusesMultipleBaseProofsWithoutAnId()
    {
        var suite = new Bbs2023Cryptosuite();
        var document = await WithTwoBaseProofsAsync(suite, SecondBaseId);

        var derive = () => suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        derive.Should().Throw<ProofGenerationException>().WithMessage(
            "The secured base document carries multiple matching bbs-2023 base proofs. Specify a unique proof id.");
    }

    [BbsTheory]
    [InlineData(FirstBaseId)]
    [InlineData(SecondBaseId)]
    public async Task DeriveProofById_SelectsTheExactRequestedBaseProof(string proofId)
    {
        var suite = new Bbs2023Cryptosuite();
        var document = await WithTwoBaseProofsAsync(suite, SecondBaseId);
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        var derived = suite.DeriveProofById(document, Pointers("windSelective.json"), Header, proofId);

        AssertDerived(derived, pipeline);
        derived.GetProperty("proof").GetProperty("id").GetString().Should().Be(proofId);
        var selectUnknownId = () => suite.DeriveProofById(document, Pointers("windSelective.json"), Header, proofId.ToUpperInvariant());
        selectUnknownId.Should().Throw<ProofGenerationException>()
            .WithMessage("The secured base document carries no matching bbs-2023 base proof.");
    }

    [BbsFact]
    public async Task DeriveProofById_RefusesADuplicateMatchingBaseProofId()
    {
        var suite = new Bbs2023Cryptosuite();
        var document = await WithTwoBaseProofsAsync(suite, FirstBaseId);

        var derive = () => suite.DeriveProofById(document, Pointers("windSelective.json"), Header, FirstBaseId);

        derive.Should().Throw<ProofGenerationException>().WithMessage(
            "The secured base document carries multiple matching bbs-2023 base proofs. Specify a unique proof id.");
    }

    [Fact]
    public void DeriveProofById_RefusesANullProofIdOrPointerList()
    {
        var suite = new Bbs2023Cryptosuite();
        var nullId = () => suite.DeriveProofById(Vector("addSignedSDBase.json"), Pointers("windSelective.json"), Header, null!);
        var nullPointers = () => suite.DeriveProofById(Vector("addSignedSDBase.json"), null!, Header, FirstBaseId);

        nullId.Should().Throw<ArgumentNullException>().WithParameterName("proofId");
        nullPointers.Should().Throw<ArgumentNullException>().WithParameterName("selectivePointers");
    }

    [BbsFact]
    public async Task DeriveProofById_PassesOverADerivedProofWithTheSameId()
    {
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var bases = await WithTwoBaseProofsAsync(suite, SecondBaseId);
        var firstBase = bases.GetProperty("proof")[0];
        var derivedFromFirst = suite.DeriveProof(WithSet(bases, firstBase), [""], Header).GetProperty("proof");
        derivedFromFirst.GetProperty("id").GetString().Should().Be(FirstBaseId);
        var document = WithSet(bases, derivedFromFirst, firstBase);

        var derived = suite.DeriveProofById(document, Pointers("windSelective.json"), Header, FirstBaseId);

        AssertDerived(derived, pipeline);
    }

    // A single entry that matches the suite and ID is parsed as a base proof, so a derived proof is refused rather
    // than passed over: the base-proof header only breaks ties between several matches.
    [BbsFact]
    public void DeriveProofById_RefusesASingleMatchThatIsADerivedProof()
    {
        var suite = new Bbs2023Cryptosuite();
        var reveal = suite.DeriveProof(Vector("addSignedSDBase.json"), [""], Header);
        var derivedEntry = Fx.Mutate(reveal, node => node["proof"]!["id"] = FirstBaseId).GetProperty("proof");
        var document = WithSet(Vector("addSignedSDBase.json"), derivedEntry, Vector("addSignedSDBase.json").GetProperty("proof"));

        var derive = () => suite.DeriveProofById(document, Pointers("windSelective.json"), Header, FirstBaseId);

        derive.Should().Throw<ProofGenerationException>().WithMessage("The base proofValue is not a valid bbs-2023 base proof.");
    }

    // PR #90 review: the created and expires checks that derivation runs on the base proof (issue #72, PR #89) run on
    // the proof that was selected from the set, after selection, whichever entry point selects it.
    [BbsTheory]
    [InlineData("created", false)]
    [InlineData("created", true)]
    [InlineData("expires", false)]
    [InlineData("expires", true)]
    public async Task Derive_RefusesAMalformedTimestampOnTheSelectedBaseProofInASet(string member, bool byId)
    {
        var suite = new Bbs2023Cryptosuite();
        var document = byId
            ? WithMember(await WithTwoBaseProofsAsync(suite, SecondBaseId), 1, member, "not-a-dateTimeStamp")
            : WithSet(Vector("addSignedSDBase.json"), EdSibling(), Fx.Mutate(Vector("addSignedSDBase.json"),
                node => node["proof"]![member] = "not-a-dateTimeStamp").GetProperty("proof"));

        var derive = () => byId
            ? suite.DeriveProofById(document, Pointers("windSelective.json"), Header, SecondBaseId)
            : suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        derive.Should().Throw<ProofGenerationException>()
            .WithMessage($"The base proof '{member}' is not a valid dateTimeStamp.");
    }

    // The boundary pair: a malformed timestamp on a proof that is not selected, placed first, does not stop derivation.
    [BbsTheory]
    [InlineData("created", false)]
    [InlineData("created", true)]
    [InlineData("expires", false)]
    [InlineData("expires", true)]
    public async Task Derive_IgnoresAMalformedTimestampOnAnUnselectedProof(string member, bool byId)
    {
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var document = byId
            ? WithMember(await WithTwoBaseProofsAsync(suite, SecondBaseId), 0, member, "not-a-dateTimeStamp")
            : WithSet(Vector("addSignedSDBase.json"), Fx.Mutate(EdSibling(), node => node[member] = "not-a-dateTimeStamp"),
                Vector("addSignedSDBase.json").GetProperty("proof"));

        var derived = byId
            ? suite.DeriveProofById(document, Pointers("windSelective.json"), Header, SecondBaseId)
            : suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        AssertDerived(derived, pipeline);
    }

    [Theory]
    [InlineData("[]", "The secured base document must carry a proof object or a nonempty proof array.")]
    [InlineData("[null]", "Each entry in the secured base document's proof array must be an object.")]
    public void DeriveProof_RefusesAnInvalidProofSetShape(string proof, string message)
    {
        var secured = Fx.Mutate(Vector("windDoc.json"), node => node["proof"] = JsonNode.Parse(proof));

        var derive = () => new Bbs2023Cryptosuite().DeriveProof(secured, Pointers("windSelective.json"), Header);

        derive.Should().Throw<ProofGenerationException>().WithMessage(message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DeriveProof_PreservesTheSingleProofParsingDiagnostic(bool useArray)
    {
        var document = Fx.Mutate(Vector("addSignedSDBase.json"), node => node["proof"]!["type"] = 1);
        if (useArray)
        {
            document = WithSet(document, document.GetProperty("proof"));
        }

        var derive = () => new Bbs2023Cryptosuite().DeriveProof(document, Pointers("windSelective.json"), Header);

        derive.Should().Throw<ProofGenerationException>().WithMessage("The base proof could not be parsed.");
    }

    private static async Task<JsonElement> WithTwoBaseProofsAsync(Bbs2023Cryptosuite suite, string secondId)
    {
        var document = Vector("windDoc.json");
        var options = Vector("addProofConfig.json").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var keys = Vector("BBSKeyMaterial.json");
        var secret = Convert.FromHexString(keys.GetProperty("privateKeyHex").GetString()!);
        var hmacKey = Convert.FromHexString(keys.GetProperty("hmacKeyString").GetString()!);
        var first = await suite.CreateBaseProofAsync(
            document, options with { Id = FirstBaseId }, secret, hmacKey, Pointers("windMandatory.json"));
        var second = await suite.CreateBaseProofAsync(
            document, options with { Id = secondId }, secret, hmacKey, ["/issuer"]);
        return WithSet(document, JsonSerializer.SerializeToElement(first, DataProofsJsonOptions.Default),
            JsonSerializer.SerializeToElement(second, DataProofsJsonOptions.Default));
    }

    private static void AssertDerived(JsonElement derived, DataIntegrityProofPipeline pipeline)
    {
        var proof = derived.GetProperty("proof");
        proof.ValueKind.Should().Be(JsonValueKind.Object);
        proof.GetProperty("cryptosuite").GetString().Should().Be(Bbs2023Cryptosuite.CryptosuiteName);
        Bbs2023Cryptosuite.TryGetProofMetadata(proof.GetProperty("proofValue").GetString(), out var metadata).Should().BeTrue();
        metadata!.Kind.Should().Be(Bbs2023ProofKind.Derived);
        var key = PublicKeyMaterial.FromMultikey(Fx.MultikeyOf(proof.GetProperty("verificationMethod").GetString()!));
        pipeline.Verify(derived, key).Verified.Should().BeTrue();
    }

    // An independent proof the BBS selector passes over: it reads only the cryptosuite of an entry it does not select.
    private static JsonElement EdSibling() => JsonSerializer.SerializeToElement(new DataIntegrityProof
    {
        Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
        Id = EdProofId,
        Created = "2026-01-02T00:00:00Z",
        VerificationMethod = VerificationMethod,
        ProofPurpose = ProofPurposes.AssertionMethod,
        ProofValue = "z3FXQjecWufY46yg5abdVZsXqLhxhueuSoZgNSARiKBk9czhSePTFehP8c3PGfb6a22gkfUKKHFi2rHT4aK8mhjKN",
    }, DataProofsJsonOptions.Default);

    private static JsonElement WithMember(JsonElement document, int index, string member, string value)
        => Fx.Mutate(document, node => node["proof"]![index]![member] = value);

    private static JsonElement WithSet(JsonElement document, params JsonElement[] proofs)
        => Fx.Mutate(document, node => node["proof"] = new JsonArray(proofs.Select(proof => JsonNode.Parse(proof.GetRawText())).ToArray()));

    private static JsonElement Vector(string name) => Fx.Json("w3c", "vc-di-bbs", "TestVectors", name);

    private static string[] Pointers(string name) => Vector(name).Deserialize<string[]>()!;
}
