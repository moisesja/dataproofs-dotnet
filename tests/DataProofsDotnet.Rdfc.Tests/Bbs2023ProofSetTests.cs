using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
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

        var nullPointersUnique = () => suite.DeriveProof(Vector("addSignedSDBase.json"), null!, Header);

        nullId.Should().Throw<ArgumentNullException>().WithParameterName("proofId");
        nullPointers.Should().Throw<ArgumentNullException>().WithParameterName("selectivePointers");
        nullPointersUnique.Should().Throw<ArgumentNullException>().WithParameterName("selectivePointers");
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

    [BbsFact]
    public void DeriveProof_RefusesASetWhoseOnlyBbsEntryIsADerivedProof()
    {
        var suite = new Bbs2023Cryptosuite();
        var reveal = suite.DeriveProof(Vector("addSignedSDBase.json"), [""], Header);
        var document = WithSet(Vector("addSignedSDBase.json"), EdSibling(), reveal.GetProperty("proof"));

        var derive = () => suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        derive.Should().Throw<ProofGenerationException>().WithMessage("The base proofValue is not a valid bbs-2023 base proof.");
    }

    // Adversarial pass, PR #90: the suite and ID checks apply to a single proof object too, not only to a set.
    // A cryptosuite of "-" stands for a proof without a cryptosuite member.
    [Theory]
    [InlineData(null, "eddsa-rdfc-2022", null)]
    [InlineData(null, "-", null)]
    [InlineData(null, null, FirstBaseId)]
    [InlineData(SecondBaseId, null, FirstBaseId)]
    public void Derive_RefusesASingleProofObjectThatDoesNotMatch(string? id, string? cryptosuite, string? requestedId)
    {
        var document = Fx.Mutate(Vector("addSignedSDBase.json"), node =>
        {
            if (id is not null)
            {
                node["proof"]!["id"] = id;
            }

            if (cryptosuite == "-")
            {
                node["proof"]!.AsObject().Remove("cryptosuite");
            }
            else if (cryptosuite is not null)
            {
                node["proof"]!["cryptosuite"] = cryptosuite;
            }
        });
        var suite = new Bbs2023Cryptosuite();

        var derive = () => requestedId is null
            ? suite.DeriveProof(document, Pointers("windSelective.json"), Header)
            : suite.DeriveProofById(document, Pointers("windSelective.json"), Header, requestedId);

        derive.Should().Throw<ProofGenerationException>()
            .WithMessage("The secured base document carries no matching bbs-2023 base proof.");
    }

    // PR #90 review 2: when several entries match, one counts as a base proof when its proofValue starts with the
    // base-proof header, before its payload is validated. A sibling holding only the header makes the set ambiguous.
    // The JSON spelling of the header does not matter: an escaped first character counts the same (review 2's
    // performance note keeps escaped spellings equivalent).
    [BbsTheory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public void Derive_CountsAHeaderOnlySiblingTowardAmbiguity(bool byId, bool escaped)
    {
        var secured = Vector("addSignedSDBase.json");
        var baseEntry = byId ? Fx.Mutate(secured.GetProperty("proof"), node => node["id"] = FirstBaseId) : secured.GetProperty("proof");
        var headerOnly = ProofWithRawValue(escaped ? "\\u00752V0C" : "u2V0C", byId ? FirstBaseId : null);
        var document = WithRawSet(secured, headerOnly, baseEntry);
        var suite = new Bbs2023Cryptosuite();

        var derive = () => byId
            ? suite.DeriveProofById(document, Pointers("windSelective.json"), Header, FirstBaseId)
            : suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        derive.Should().Throw<ProofGenerationException>().WithMessage(
            "The secured base document carries multiple matching bbs-2023 base proofs. Specify a unique proof id.");
    }

    // The boundary pair: a derived proof value whose first character is escaped still does not count as a base proof.
    [BbsFact]
    public void DeriveProof_PassesOverADerivedSiblingWhoseHeaderIsEscaped()
    {
        var secured = Vector("addSignedSDBase.json");
        var suite = new Bbs2023Cryptosuite();
        var reveal = suite.DeriveProof(secured, [""], Header);
        var derivedValue = reveal.GetProperty("proof").GetProperty("proofValue").GetString()!;
        derivedValue.Should().StartWith("u2V0D");
        var document = WithRawSet(secured, ProofWithRawValue("\\u0075" + derivedValue[1..], null), secured.GetProperty("proof"));

        var derived = suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        AssertDerived(derived, new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023()));
    }

    // PR #90 review 2 (performance): an unescaped proof value is classified from its raw UTF-8 prefix, so a competing
    // value is not copied to a string.
    [Fact]
    public void HasBaseHeader_ReadsAnUnescapedValueWithoutCopyingIt()
    {
        using var document = JsonDocument.Parse($"[\"u2V0C{new string('A', 1 << 20)}\", \"u2V0D{new string('A', 1 << 20)}\"]");
        var (based, derived) = (document.RootElement[0], document.RootElement[1]);
        Bbs2023ProofValue.HasBaseHeader(based).Should().BeTrue();

        var before = GC.GetAllocatedBytesForCurrentThread();
        var results = (Bbs2023ProofValue.HasBaseHeader(based), Bbs2023ProofValue.HasBaseHeader(derived));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        results.Should().Be((true, false));
        allocated.Should().BeLessThan(1024);
    }

    [Theory]
    [InlineData("\"u2V0C\"", true)]
    [InlineData("\"u2V0\"", false)]
    [InlineData("\"\"", false)]
    [InlineData("\"u2V0D\"", false)]
    [InlineData("\"\\u0075\\u0032\\u0056\\u0030\\u0043\"", true)]
    [InlineData("\"u2V0\\u0043AAAA\"", true)]
    [InlineData("\"u2V0\\u0044AAAA\"", false)]
    [InlineData("\"\\nu2V0C\"", false)]
    public void HasBaseHeader_TreatsEveryJsonSpellingAlike(string json, bool expected)
    {
        using var document = JsonDocument.Parse(json);

        Bbs2023ProofValue.HasBaseHeader(document.RootElement).Should().Be(expected);
    }

    // Adversarial pass 2, PR #90: an id is compared by its decoded value, so an escaped spelling in the document still
    // matches the plain proofId.
    [BbsFact]
    public async Task DeriveProofById_MatchesAnIdWrittenWithEscapes()
    {
        var suite = new Bbs2023Cryptosuite();
        var plain = (await WithTwoBaseProofsAsync(suite, SecondBaseId)).GetRawText();
        var escaped = plain.Replace($"\"id\":\"{FirstBaseId}\"", $"\"id\":\"\\u0075{FirstBaseId[1..]}\"");
        escaped.Should().NotBe(plain);
        using var document = JsonDocument.Parse(escaped);

        var derived = suite.DeriveProofById(document.RootElement, Pointers("windSelective.json"), Header, FirstBaseId);

        AssertDerived(derived, new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023()));
        derived.GetProperty("proof").GetProperty("id").GetString().Should().Be(FirstBaseId);
    }

    // Adversarial pass 2, PR #90: a competing bbs-2023 entry whose id is far longer than the requested one is passed
    // over without decoding its id, so it costs no more than a non-BBS sibling of the same size.
    [BbsFact]
    public async Task DeriveProofById_DoesNotDecodeACompetingIdThatCannotMatch()
    {
        var suite = new Bbs2023Cryptosuite();
        var firstBase = (await WithTwoBaseProofsAsync(suite, SecondBaseId)).GetProperty("proof")[0];
        var longId = "urn:" + new string('A', 8 << 20);

        long Allocated(string cryptosuite)
        {
            var sibling = JsonDocument.Parse(new JsonObject
            {
                ["type"] = "DataIntegrityProof",
                ["cryptosuite"] = cryptosuite,
                ["id"] = longId,
                ["proofValue"] = "u2V0D",
            }.ToJsonString()).RootElement;
            var document = WithSet(Vector("windDoc.json"), sibling, firstBase);
            suite.DeriveProofById(document, Pointers("windSelective.json"), Header, FirstBaseId);
            var before = GC.GetAllocatedBytesForCurrentThread();
            suite.DeriveProofById(document, Pointers("windSelective.json"), Header, FirstBaseId);
            return GC.GetAllocatedBytesForCurrentThread() - before;
        }

        (Allocated(Bbs2023Cryptosuite.CryptosuiteName) - Allocated(EddsaRdfc2022Cryptosuite.CryptosuiteName))
            .Should().BeLessThan(4 << 20);
    }

    // Adversarial pass 2, PR #90: a base proof without an id is selected by DeriveProof only when no other base proof
    // is in the set, and DeriveProofById cannot select it; a copy whose proof is that entry derives it.
    [BbsFact]
    public async Task AnIdLessBaseProofBesideAnotherBase_DerivesOnlyFromASingleProofCopy()
    {
        var suite = new Bbs2023Cryptosuite();
        var idLess = Vector("addSignedSDBase.json").GetProperty("proof");
        var withId = (await WithTwoBaseProofsAsync(suite, SecondBaseId)).GetProperty("proof")[0];
        var document = WithSet(Vector("windDoc.json"), idLess, withId);

        var derive = () => suite.DeriveProof(document, Pointers("windSelective.json"), Header);
        var deriveEmptyId = () => suite.DeriveProofById(document, Pointers("windSelective.json"), Header, "");

        derive.Should().Throw<ProofGenerationException>().WithMessage(
            "The secured base document carries multiple matching bbs-2023 base proofs. Specify a unique proof id.");
        deriveEmptyId.Should().Throw<ProofGenerationException>()
            .WithMessage("The secured base document carries no matching bbs-2023 base proof.");
        var copy = Fx.Mutate(document, node => node["proof"] = JsonNode.Parse(idLess.GetRawText()));
        AssertDerived(suite.DeriveProof(copy, Pointers("windSelective.json"), Header),
            new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023()));
    }

    // PR #90 review 2: every option of the selected proof, its id included, is copied into each derived proof (BBS
    // §3.3.3 step 3), so presentations derived from one base proof carry the same id.
    [BbsFact]
    public async Task DerivedProofs_FromOneBaseProofCarryItsId()
    {
        var suite = new Bbs2023Cryptosuite();
        var document = await WithTwoBaseProofsAsync(suite, SecondBaseId);

        var first = suite.DeriveProofById(document, Pointers("windSelective.json"), Header, FirstBaseId).GetProperty("proof");
        var second = suite.DeriveProofById(document, [], Header, FirstBaseId).GetProperty("proof");

        first.GetProperty("proofValue").GetString().Should().NotBe(second.GetProperty("proofValue").GetString());
        first.GetProperty("id").GetString().Should().Be(FirstBaseId).And.Be(second.GetProperty("id").GetString());
    }

    // Adversarial pass, PR #90: a base proof signed over the plain credential whose options name a previousProof derives
    // a reveal that carries no proof previousProof references, so the pipeline refuses it. This fixture is not a
    // genuine chain: a chained proof's signed input includes its predecessors, which derivation does not reconstruct
    // (PR #90 review 3).
    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeriveProof_FromABaseProofWithPreviousProof_GivesARevealThePipelineRefuses(bool inASet)
    {
        var suite = new Bbs2023Cryptosuite();
        var keys = Vector("BBSKeyMaterial.json");
        var options = Vector("addProofConfig.json").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)! with
        {
            Id = FirstBaseId,
            PreviousProof = PreviousProofReference.FromSingle(EdProofId),
        };
        var baseProof = await suite.CreateBaseProofAsync(Vector("windDoc.json"), options,
            Convert.FromHexString(keys.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keys.GetProperty("hmacKeyString").GetString()!), Pointers("windMandatory.json"));
        var baseEntry = JsonSerializer.SerializeToElement(baseProof, DataProofsJsonOptions.Default);
        var document = inASet
            ? WithSet(Vector("windDoc.json"), EdSibling(), baseEntry)
            : Fx.Mutate(Vector("windDoc.json"), node => node["proof"] = JsonNode.Parse(baseEntry.GetRawText()));

        var reveal = suite.DeriveProof(document, Pointers("windSelective.json"), Header);

        reveal.GetProperty("proof").GetProperty("previousProof").GetString().Should().Be(EdProofId);
        var key = PublicKeyMaterial.FromMultikey(Fx.MultikeyOf(baseProof.VerificationMethod!));
        var result = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023()).Verify(reveal, key);
        result.Verified.Should().BeFalse();
        // The suite's own verification checks the BBS proof, not proof chains (adversarial pass 2, PR #90).
        var unsecured = Fx.Mutate(reveal, node => node.Remove("proof"));
        var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        suite.VerifyProof(unsecured, derivedProof, key).Verified.Should().BeTrue();
        var problem = result.ProofResults.Should().ContainSingle().Which.Problems.Should().ContainSingle().Subject;
        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Message.Should().Be($"previousProof references '{EdProofId}', which matches no proof id in the document.");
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

    // "missing" stands for a document without a proof member.
    [Theory]
    [InlineData("[]", "The secured base document must carry a proof object or a nonempty proof array.")]
    [InlineData("[null]", "Each entry in the secured base document's proof array must be an object.")]
    [InlineData("null", "The secured base document must carry a proof object or a nonempty proof array.")]
    [InlineData("missing", "The secured base document must carry a proof object or a nonempty proof array.")]
    public void DeriveProof_RefusesAnInvalidProofSetShape(string proof, string message)
    {
        var secured = proof == "missing"
            ? Vector("windDoc.json")
            : Fx.Mutate(Vector("windDoc.json"), node => node["proof"] = JsonNode.Parse(proof));
        secured.TryGetProperty("proof", out _).Should().Be(proof != "missing");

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

    // A bbs-2023 proof whose proofValue is written exactly as rawValue between the quotes, so a JSON escape survives.
    private static JsonElement ProofWithRawValue(string rawValue, string? id)
    {
        var idMember = id is null ? "" : $"\"id\":\"{id}\",";
        using var proof = JsonDocument.Parse(
            $"{{\"type\":\"DataIntegrityProof\",{idMember}\"cryptosuite\":\"bbs-2023\",\"proofValue\":\"{rawValue}\"}}");
        return proof.RootElement.Clone();
    }

    // Like WithSet, but the entries keep their raw JSON text, so an escape in a proof value reaches the selector.
    private static JsonElement WithRawSet(JsonElement document, params JsonElement[] proofs)
    {
        var placeholder = Fx.Mutate(document, node => node["proof"] = "PROOF-SET-PLACEHOLDER").GetRawText();
        var raw = placeholder.Replace("\"PROOF-SET-PLACEHOLDER\"", $"[{string.Join(',', proofs.Select(proof => proof.GetRawText()))}]");
        using var parsed = JsonDocument.Parse(raw);
        return parsed.RootElement.Clone();
    }

    private static JsonElement WithMember(JsonElement document, int index, string member, string value)
        => Fx.Mutate(document, node => node["proof"]![index]![member] = value);

    private static JsonElement WithSet(JsonElement document, params JsonElement[] proofs)
        => Fx.Mutate(document, node => node["proof"] = new JsonArray(proofs.Select(proof => JsonNode.Parse(proof.GetRawText())).ToArray()));

    private static JsonElement Vector(string name) => Fx.Json("w3c", "vc-di-bbs", "TestVectors", name);

    private static string[] Pointers(string name) => Vector(name).Deserialize<string[]>()!;
}
