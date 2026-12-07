using System.Collections;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>
/// The pipeline's presentation-header policy, checked with a third-party suite that returns an authenticated header:
/// the hex of the proof's <c>nonce</c>, or none when the proof has no nonce. BBS coverage is in the Rdfc tests.
/// </summary>
public sealed class PresentationHeaderPipelineTests
{
    private const string V2 = "https://www.w3.org/ns/credentials/v2";
    private static readonly DataIntegrityProofPipeline Pipeline = new(CreateRegistry());
    private static readonly PublicKeyMaterial Key = CreateKey();

    [Fact]
    public void EachProofIsComparedWithTheExpectation_NotWithAnotherProofsHeader()
    {
        // Two proofs that carry different headers: each must match the expectation itself (PR #88 review, M29).
        var set = Document(Proof("010203"), Proof("0909"));

        var first = Pipeline.Verify(set, Key, new() { ExpectedPresentationHeader = [1, 2, 3] });
        first.Verified.Should().BeFalse();
        first.ProofResults.Select(r => r.Verified).Should().Equal(true, false);
        first.ProofResults[0].PresentationHeader.Should().Equal(1, 2, 3);
        first.ProofResults[1].Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);

        var second = Pipeline.Verify(set, Key, new() { ExpectedPresentationHeader = [9, 9] });
        second.Verified.Should().BeFalse();
        second.ProofResults.Select(r => r.Verified).Should().Equal(false, true);
        second.ProofResults[0].Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);

        var unchecked_ = Pipeline.Verify(set, Key);
        unchecked_.Verified.Should().BeTrue();
        unchecked_.ProofResults.Select(r => r.PresentationHeader).Should().BeEquivalentTo(
            new[] { new byte[] { 1, 2, 3 }, new byte[] { 9, 9 } }, o => o.WithStrictOrdering());
    }

    [Fact]
    public void ASetWhoseProofsAllCarryTheExpectedHeader_Verifies()
    {
        // The positive control for the set tests above: an expectation does not by itself fail a proof array
        // (PR #88 review 6230122884).
        var set = Document(Proof("010203"), Proof("010203"));

        var result = Pipeline.Verify(set, Key, new() { ExpectedPresentationHeader = [1, 2, 3] });

        result.Verified.Should().BeTrue();
        result.ProofResults.Should().HaveCount(2);
        result.ProofResults.Should().OnlyContain(r => r.Verified && r.Problems.Count == 0);
        result.ProofResults.Select(r => r.PresentationHeader).Should().BeEquivalentTo(
            new[] { new byte[] { 1, 2, 3 }, new byte[] { 1, 2, 3 } }, o => o.WithStrictOrdering());
    }

    [Fact]
    public void TheOptionsOwnTheirExpectation_SoCallerCodeDuringVerificationCannotChangeIt()
    {
        // KnownContexts is the caller's collection, and it changes the caller's array while the pipeline reads it.
        // The options copied the array when the property was set, so the expectation does not change. This shows the
        // options' ownership; it does not observe when the pipeline reads the option (PR #88 review 6230122884).
        byte[] expected = [1, 2, 3];
        var known = new HookCollection([V2], () => expected[0] = 0xff);

        var result = Pipeline.Verify(Document(Proof("010203")), Key,
            new() { ExpectedPresentationHeader = expected, KnownContexts = known });

        known.Reads.Should().BeGreaterThan(0);
        expected[0].Should().Be(0xff);
        result.Verified.Should().BeTrue();
        result.ProofResults.Single().PresentationHeader.Should().Equal(1, 2, 3);
    }

    [Fact]
    public void ANullArrayIsAnAbsentHeader_AndOnlyAnEmptyArrayIsAnEmptyOne()
    {
        // A null array assigned to either property leaves it unset, as the null literal does. Only an empty array is
        // an authenticated empty header on a result, or requires one on the options (PR #88 review 6230122884).
        byte[]? missing = null;
        new ProofVerificationResult { Verified = true, PresentationHeader = missing }.PresentationHeader.Should().BeNull();
        var unset = new ProofVerificationOptions { ExpectedPresentationHeader = missing };
        unset.ExpectedPresentationHeader.Should().BeNull();
        unset.Should().Be(new ProofVerificationOptions());
        Pipeline.Verify(Document(Proof("01")), Key, unset).Verified.Should().BeTrue();
        Pipeline.Verify(Document(Proof(null)), Key, unset).Verified.Should().BeTrue();
        Pipeline.Verify(Document(Proof(null)), Key).ProofResults.Single().PresentationHeader.Should().BeNull();

        new ProofVerificationResult { Verified = true, PresentationHeader = [] }.PresentationHeader.Should().BeEmpty();
        var empty = new ProofVerificationOptions { ExpectedPresentationHeader = [] };
        empty.ExpectedPresentationHeader.Should().BeEmpty();
        Pipeline.Verify(Document(Proof("")), Key, empty).Verified.Should().BeTrue();
        var nonEmpty = Pipeline.Verify(Document(Proof("01")), Key, empty);
        nonEmpty.Verified.Should().BeFalse();
        nonEmpty.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);
        var noHeader = Pipeline.Verify(Document(Proof(null)), Key, empty);
        noHeader.Verified.Should().BeFalse();
        noHeader.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);
    }

    [Fact]
    public void Results_CompareHeadersByContent()
    {
        // Two verifications of one proof each return their own header array; the results stay equal, as two
        // successful results were before the header existed (PR #88 review).
        var one = Pipeline.Verify(Document(Proof("0102")), Key).ProofResults.Single();
        var two = Pipeline.Verify(Document(Proof("0102")), Key).ProofResults.Single();
        one.PresentationHeader.Should().Equal(1, 2);
        (one.Proof == two.Proof).Should().BeTrue();
        (one == two).Should().BeTrue();
        one.GetHashCode().Should().Be(two.GetHashCode());

        ProofVerificationResult Result(byte[]? header) => new() { Verified = true, PresentationHeader = header };
        (Result([1, 2]) == Result([1, 2])).Should().BeTrue();
        Result([1, 2]).GetHashCode().Should().Be(Result([1, 2]).GetHashCode());
        (Result([1, 2]) == Result([1, 3])).Should().BeFalse();
        (Result([1, 2]) == Result([1, 2, 0])).Should().BeFalse();
        (Result([]) == Result(null)).Should().BeFalse();
        (Result(null) == Result([])).Should().BeFalse();
        (Result(null) == Result([1])).Should().BeFalse();
        (Result([]) == Result([])).Should().BeTrue();
        (Result(null) == Result(null)).Should().BeTrue();
        Result([7]).PresentationHeader.Should().Equal(7);
        Result(null).PresentationHeader.Should().BeNull();
    }

    [Fact]
    public void Options_CompareExpectedHeadersByContent()
    {
        ProofVerificationOptions Options(byte[]? header) => new() { ExpectedPresentationHeader = header };
        (Options([1, 2]) == Options([1, 2])).Should().BeTrue();
        Options([1, 2]).GetHashCode().Should().Be(Options([1, 2]).GetHashCode());
        (Options([1, 2]) == Options([2, 1])).Should().BeFalse();
        (Options([]) == Options(null)).Should().BeFalse();
        (Options(null) == Options([])).Should().BeFalse();
        (Options(null) == Options([1])).Should().BeFalse();
        (Options(null) == new ProofVerificationOptions()).Should().BeTrue();
        (Options([1]) with { ExpectedChallenge = "c" }).ExpectedPresentationHeader.Should().Equal(1);
    }

    [Fact]
    public void TheRecordsCopyTheHeaderInAndOut()
    {
        // The bytes are copied when the property is set and again each time it is read, so neither the caller's
        // array nor an array the getter returned can change a record, or move it within a hash set (PR #88 review).
        byte[] callerBytes = [1, 2, 3];
        var result = new ProofVerificationResult { Verified = true, PresentationHeader = callerBytes };
        var options = new ProofVerificationOptions { ExpectedPresentationHeader = callerBytes };
        var results = new HashSet<ProofVerificationResult> { result };
        var optionSet = new HashSet<ProofVerificationOptions> { options };

        callerBytes[0] = 9;
        result.PresentationHeader![1] = 9;
        options.ExpectedPresentationHeader![1] = 9;

        result.PresentationHeader.Should().Equal(1, 2, 3);
        options.ExpectedPresentationHeader.Should().Equal(1, 2, 3);
        result.PresentationHeader.Should().NotBeSameAs(result.PresentationHeader);
        results.Should().Contain(result);
        optionSet.Should().Contain(options);
        Pipeline.Verify(Document(Proof("010203")), Key, options).Verified.Should().BeTrue();
    }

    private static JsonObject Proof(string? nonceHex)
    {
        var proof = new JsonObject
        {
            ["type"] = DataIntegrityProof.DataIntegrityProofType,
            ["cryptosuite"] = HeaderSuite.SuiteName,
            ["verificationMethod"] = "https://example.org/issuer#key",
            ["proofPurpose"] = ProofPurposes.AssertionMethod,
            ["proofValue"] = "z1",
        };
        if (nonceHex is not null)
        {
            proof["nonce"] = nonceHex;
        }

        return proof;
    }

    private static JsonElement Document(params JsonObject[] proofs)
    {
        var document = new JsonObject
        {
            ["@context"] = new JsonArray(V2),
            ["id"] = "urn:uuid:7a6d7b8e-0f2c-4b65-9d1e-1f6a1c2b3d4e",
            ["proof"] = proofs.Length == 1 ? proofs[0] : new JsonArray([.. proofs]),
        };
        return JsonSerializer.SerializeToElement(document);
    }

    private static CryptosuiteRegistry CreateRegistry()
    {
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(new HeaderSuite());
        return registry;
    }

    private static PublicKeyMaterial CreateKey()
    {
        using var pair = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        return PublicKeyMaterial.FromRaw(KeyType.Ed25519, pair.PublicKey);
    }

    /// <summary>A third-party suite that verifies every proof and authenticates the hex of its nonce as the header.</summary>
    private sealed class HeaderSuite : ICryptosuite
    {
        public const string SuiteName = "header-test-2026";

        public string Name => SuiteName;

        public Task<DataIntegrityProof> CreateProofAsync(
            JsonElement unsecuredDocument, DataIntegrityProof proofOptions, ISigner signer,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ProofVerificationResult VerifyProof(
            JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey)
            => new()
            {
                Verified = true,
                Proof = proof,
                PresentationHeader = proof.Nonce is { } nonce ? Convert.FromHexString(nonce) : null,
            };
    }

    /// <summary>A caller's collection that runs code each time it is enumerated.</summary>
    private sealed class HookCollection(IReadOnlyCollection<string> values, Action onRead) : IReadOnlyCollection<string>
    {
        public int Reads { get; private set; }

        public int Count => values.Count;

        public IEnumerator<string> GetEnumerator()
        {
            Reads++;
            onRead();
            return values.GetEnumerator();
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
