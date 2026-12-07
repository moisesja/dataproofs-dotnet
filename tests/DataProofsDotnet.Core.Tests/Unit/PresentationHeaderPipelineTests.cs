using System.Buffers;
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

        var first = Pipeline.Verify(set, Key, new() { ExpectedPresentationHeader = new byte[] { 1, 2, 3 } });
        first.Verified.Should().BeFalse();
        first.ProofResults.Select(r => r.Verified).Should().Equal(true, false);
        first.ProofResults[0].PresentationHeader!.Value.ToArray().Should().Equal(1, 2, 3);
        first.ProofResults[1].Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);

        var second = Pipeline.Verify(set, Key, new() { ExpectedPresentationHeader = new byte[] { 9, 9 } });
        second.Verified.Should().BeFalse();
        second.ProofResults.Select(r => r.Verified).Should().Equal(false, true);
        second.ProofResults[0].Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);

        var unchecked_ = Pipeline.Verify(set, Key);
        unchecked_.Verified.Should().BeTrue();
        unchecked_.ProofResults.Select(r => r.PresentationHeader!.Value.ToArray()).Should().BeEquivalentTo(
            new[] { new byte[] { 1, 2, 3 }, new byte[] { 9, 9 } }, o => o.WithStrictOrdering());
    }

    [Fact]
    public void TheExpectationIsCopiedBeforeTheKnownContextsCollectionIsRead()
    {
        // KnownContexts is the caller's collection; a change it makes to the caller's buffer does not reach the
        // expectation, which the options copied when it was set and the pipeline copies again before this read.
        byte[] expected = [1, 2, 3];
        var known = new HookCollection([V2], () => expected[0] = 0xff);

        var result = Pipeline.Verify(Document(Proof("010203")), Key,
            new() { ExpectedPresentationHeader = expected, KnownContexts = known });

        known.Reads.Should().BeGreaterThan(0);
        expected[0].Should().Be(0xff);
        result.Verified.Should().BeTrue();
        result.ProofResults.Single().PresentationHeader!.Value.ToArray().Should().Equal(1, 2, 3);
    }

    [Fact]
    public void ANullArrayIsAnEmptyHeader_NotAnUnsetOne()
    {
        // byte[] converts implicitly to ReadOnlyMemory<byte>, a null array to an empty value. On the options that
        // requires an empty header, and on a result it reports one. Only a null property means unset (PR #88 review).
        byte[]? missing = null;
        var options = new ProofVerificationOptions { ExpectedPresentationHeader = missing };
        options.ExpectedPresentationHeader.Should().NotBeNull();
        options.ExpectedPresentationHeader!.Value.Length.Should().Be(0);
        var reported = new ProofVerificationResult { Verified = true, PresentationHeader = missing };
        reported.PresentationHeader.Should().NotBeNull();
        reported.PresentationHeader!.Value.Length.Should().Be(0);

        Pipeline.Verify(Document(Proof("")), Key, options).Verified.Should().BeTrue();
        var nonEmpty = Pipeline.Verify(Document(Proof("01")), Key, options);
        nonEmpty.Verified.Should().BeFalse();
        nonEmpty.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);
        var noHeader = Pipeline.Verify(Document(Proof(null)), Key, options);
        noHeader.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);

        Pipeline.Verify(Document(Proof("01")), Key, new() { ExpectedPresentationHeader = null }).Verified.Should().BeTrue();
        Pipeline.Verify(Document(Proof("01")), Key, new()).Verified.Should().BeTrue();
    }

    [Fact]
    public void Results_CompareHeadersByContent()
    {
        // Two verifications of one proof each return their own header array; the results stay equal, as two
        // successful results were before the header existed (PR #88 review, F3).
        var one = Pipeline.Verify(Document(Proof("0102")), Key).ProofResults.Single();
        var two = Pipeline.Verify(Document(Proof("0102")), Key).ProofResults.Single();
        one.PresentationHeader!.Value.ToArray().Should().Equal(1, 2);
        (one.Proof == two.Proof).Should().BeTrue();
        (one == two).Should().BeTrue();
        one.GetHashCode().Should().Be(two.GetHashCode());

        ProofVerificationResult Result(ReadOnlyMemory<byte>? header) => new() { Verified = true, PresentationHeader = header };
        (Result(new byte[] { 1, 2 }) == Result(new byte[] { 1, 2 })).Should().BeTrue();
        Result(new byte[] { 1, 2 }).GetHashCode().Should().Be(Result(new byte[] { 1, 2 }).GetHashCode());
        (Result(new byte[] { 1, 2 }) == Result(new byte[] { 1, 3 })).Should().BeFalse();
        (Result(new byte[] { 1, 2 }) == Result(new byte[] { 1, 2, 0 })).Should().BeFalse();
        (Result(ReadOnlyMemory<byte>.Empty) == Result(null)).Should().BeFalse();
        (Result(null) == Result(ReadOnlyMemory<byte>.Empty)).Should().BeFalse();
        (Result(null) == Result(new byte[] { 1 })).Should().BeFalse();
        (Result(ReadOnlyMemory<byte>.Empty) == Result(Array.Empty<byte>())).Should().BeTrue();
        (Result(null) == Result(null)).Should().BeTrue();
        Result(new byte[] { 7 }).PresentationHeader!.Value.ToArray().Should().Equal(7);
        Result(null).PresentationHeader.Should().BeNull();
    }

    [Fact]
    public void Options_CompareExpectedHeadersByContent()
    {
        ProofVerificationOptions Options(ReadOnlyMemory<byte>? header) => new() { ExpectedPresentationHeader = header };
        (Options(new byte[] { 1, 2 }) == Options(new byte[] { 1, 2 })).Should().BeTrue();
        Options(new byte[] { 1, 2 }).GetHashCode().Should().Be(Options(new byte[] { 1, 2 }).GetHashCode());
        (Options(new byte[] { 1, 2 }) == Options(new byte[] { 2, 1 })).Should().BeFalse();
        (Options(ReadOnlyMemory<byte>.Empty) == Options(null)).Should().BeFalse();
        (Options(null) == Options(ReadOnlyMemory<byte>.Empty)).Should().BeFalse();
        (Options(null) == Options(new byte[] { 1 })).Should().BeFalse();
        (Options(null) == new ProofVerificationOptions()).Should().BeTrue();
        (Options(new byte[] { 1 }) with { ExpectedChallenge = "c" }).ExpectedPresentationHeader!.Value.ToArray().Should().Equal(1);
    }

    [Fact]
    public void TheRecordsKeepTheirOwnCopyOfTheHeader()
    {
        // The bytes are copied when the property is set, so neither a later change to the caller's buffer nor equality
        // and hashing read it again: a record cannot move within a hash set, and a caller's memory manager runs only
        // when the property is set (PR #88 review).
        byte[] callerBytes = [1, 2, 3];
        var result = new ProofVerificationResult { Verified = true, PresentationHeader = callerBytes };
        var options = new ProofVerificationOptions { ExpectedPresentationHeader = callerBytes };
        var results = new HashSet<ProofVerificationResult> { result };
        var optionSet = new HashSet<ProofVerificationOptions> { options };

        callerBytes[0] = 9;

        result.PresentationHeader!.Value.ToArray().Should().Equal(1, 2, 3);
        options.ExpectedPresentationHeader!.Value.ToArray().Should().Equal(1, 2, 3);
        results.Should().Contain(result);
        optionSet.Should().Contain(options);
        Pipeline.Verify(Document(Proof("010203")), Key, options).Verified.Should().BeTrue();

        var manager = new CountingMemory([1, 2, 3]);
        var managed = new ProofVerificationResult { Verified = true, PresentationHeader = manager.Memory };
        var managedOptions = new ProofVerificationOptions { ExpectedPresentationHeader = manager.Memory };
        var reads = manager.Reads;
        (managed == (managed with { })).Should().BeTrue();
        (managedOptions == (managedOptions with { })).Should().BeTrue();
        _ = managed.GetHashCode() + managedOptions.GetHashCode();
        (managed == result).Should().BeTrue();
        manager.Reads.Should().Be(reads);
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
                // The cast makes no nonce a null header. Without it, `? array : null` is a byte[] and
                // `? memory : null` a ReadOnlyMemory<byte>, and either null converts to an empty header
                // (ANullArrayIsAnEmptyHeader_NotAnUnsetOne).
                PresentationHeader = proof.Nonce is { } nonce ? Convert.FromHexString(nonce) : (ReadOnlyMemory<byte>?)null,
            };
    }

    /// <summary>A caller's memory that counts how often its span is read.</summary>
    private sealed class CountingMemory(byte[] bytes) : MemoryManager<byte>
    {
        public int Reads { get; private set; }

        public override Span<byte> GetSpan()
        {
            Reads++;
            return bytes;
        }

        public override MemoryHandle Pin(int elementIndex = 0) => throw new NotSupportedException();

        public override void Unpin()
        {
        }

        protected override void Dispose(bool disposing)
        {
        }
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
