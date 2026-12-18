using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>
/// The pipeline's <see cref="ProofVerificationOptions.ExpectedPseudonymContext"/> policy and the pseudonym members of
/// <see cref="ProofVerificationResult"/> (issue #74), checked with a third-party suite that reports a pseudonym for the
/// context named by a proof's <c>nonce</c> ("ctx:&lt;context&gt;"), holder binding for <c>bound</c>, and fails a proof whose
/// <c>nonce</c> is <c>fail</c>, or one whose <c>nonce</c> contains <c>refused</c> while still reporting its pseudonym and
/// holder binding.
/// bbs-2023 coverage is in the Rdfc tests.
/// </summary>
public sealed class PseudonymPipelineTests
{
    private static readonly DataIntegrityProofPipeline Pipeline = new(CreateRegistry());
    private static readonly PublicKeyMaterial Key = CreateKey();
    private static readonly byte[] ContextA = "https://verifier-a.example/"u8.ToArray();
    private static readonly ProofVerificationOptions ExpectA = new() { ExpectedPseudonymContext = ContextA };

    [Fact]
    public void EveryProofMustCarryAPseudonymForTheExpectedContext()
    {
        var set = Document(Proof("ctx:https://verifier-a.example/"), Proof("ctx:https://verifier-b.example/"), Proof(null));

        var result = Pipeline.Verify(set, Key, ExpectA);

        result.Verified.Should().BeFalse();
        result.ProofResults.Select(r => r.Verified).Should().Equal(true, false, false);
        result.ProofResults[0].Pseudonym.Should().Equal(PseudonymOf(ContextA));
        result.ProofResults[0].PseudonymContext.Should().Equal(ContextA);
        foreach (var refused in result.ProofResults.Skip(1))
        {
            var problem = refused.Problems.Should().ContainSingle().Which;
            problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
            problem.Reason.Should().Be(ProofProblemCodes.PseudonymContextMismatch);
            problem.Message.Should().Be("The proof does not carry a pseudonym for the expected context.");
            refused.Proof.Should().NotBeNull();
            refused.Pseudonym.Should().BeNull("a refused result carries no pseudonym");
        }
    }

    [Fact]
    public async Task BothEntryPointsApplyThePolicy()
    {
        var single = Document(Proof("ctx:https://verifier-b.example/"));
        var resolver = new StaticVerificationMethodResolver(
        [
            new ResolvedVerificationMethod
            {
                Id = "https://example.org/issuer#key",
                Controller = "https://example.org/issuer",
                PublicKey = Key,
                Relationships = new HashSet<string> { ProofPurposes.AssertionMethod },
            },
        ]);

        var direct = Pipeline.Verify(single, Key, ExpectA);
        var resolved = await Pipeline.VerifyAsync(single, resolver, ExpectA);

        foreach (var result in new[] { direct, resolved })
        {
            result.Verified.Should().BeFalse();
            result.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PseudonymContextMismatch);
        }

        var unpoliced = await Pipeline.VerifyAsync(single, resolver);
        unpoliced.Verified.Should().BeTrue("the policy is off by default");
        unpoliced.ProofResults.Single().PseudonymContext.Should().Equal(Encoding.UTF8.GetBytes("https://verifier-b.example/"));
    }

    [Fact]
    public void AFailedProofKeepsItsOwnProblem()
    {
        var result = Pipeline.Verify(Document(Proof("fail")), Key, ExpectA);

        result.ProofResults.Single().Problems.Single().Message.Should().Be("The suite refused this proof.");
    }

    // PR #106 review 6411897819: the README's verifier guards. A suite can report a pseudonym or holder binding on a proof
    // it refuses; the document then fails with a single result that carries it, and only a guard's Verified clause
    // refuses it. A document that verifies can carry two proofs; only a guard's Count clause refuses it.
    [Fact]
    public void TheReadmeGuardsRefuseAFailedDocumentAndADocumentWithTwoProofs()
    {
        var refused = Pipeline.Verify(Document(Proof("refused ctx:https://verifier-a.example/")), Key, ExpectA);
        refused.Verified.Should().BeFalse();
        refused.ProofResults.Single().Pseudonym.Should().Equal(PseudonymOf(ContextA), "the suite reported it on the proof it refused");
        Presenter(refused).Should().BeNull();
        var two = Pipeline.Verify(Document(Proof("ctx:https://verifier-a.example/"), Proof("ctx:https://verifier-a.example/")), Key, ExpectA);
        two.Verified.Should().BeTrue();
        Presenter(two).Should().BeNull();
        Presenter(Pipeline.Verify(Document(Proof("ctx:https://verifier-a.example/")), Key, ExpectA)).Should().Equal(PseudonymOf(ContextA));

        var requireBinding = new ProofVerificationOptions { RequireHolderBinding = true };
        var refusedBound = Pipeline.Verify(Document(Proof("bound refused")), Key, requireBinding);
        refusedBound.Verified.Should().BeFalse();
        refusedBound.ProofResults.Single().HolderBindingProven.Should().BeTrue("the suite reported it on the proof it refused");
        BoundPresentation(refusedBound).Should().BeFalse();
        var twoBound = Pipeline.Verify(Document(Proof("bound"), Proof("bound")), Key, requireBinding);
        twoBound.Verified.Should().BeTrue();
        BoundPresentation(twoBound).Should().BeFalse();
        BoundPresentation(Pipeline.Verify(Document(Proof("bound")), Key, requireBinding)).Should().BeTrue();

        static byte[]? Presenter(DocumentVerificationResult result)
            => !result.Verified || result.ProofResults.Count != 1 || result.ProofResults[0].Pseudonym is not { Length: 48 } pseudonym
                ? null
                : pseudonym;

        static bool BoundPresentation(DocumentVerificationResult result)
            => !(!result.Verified || result.ProofResults.Count != 1 || !result.ProofResults[0].HolderBindingProven);
    }

    [Fact]
    public void APseudonymWithoutItsContextDoesNotSatisfyThePolicy()
    {
        var result = Pipeline.Verify(Document(Proof("nym-without-context")), Key, ExpectA);

        result.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PseudonymContextMismatch);
    }

    [Fact]
    public void AContextWithoutAPseudonymDoesNotSatisfyThePolicy()
    {
        var result = Pipeline.Verify(Document(Proof("nym-less ctx:https://verifier-a.example/")), Key, ExpectA);

        result.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PseudonymContextMismatch);
    }

    [Fact]
    public void AnEmptyExpectedContextMatchesNoProof()
    {
        // Also when a registered suite reports an empty context (adversarial claim audit).
        var result = Pipeline.Verify(
            Document(Proof("ctx:https://verifier-a.example/"), Proof("ctx:")), Key, new ProofVerificationOptions { ExpectedPseudonymContext = [] });

        result.ProofResults.Should().HaveCount(2);
        result.ProofResults.Should().OnlyContain(r => r.Problems.Single().Reason == ProofProblemCodes.PseudonymContextMismatch);
        Pipeline.Verify(Document(Proof("ctx:")), Key).ProofResults.Single().PseudonymContext.Should().BeEmpty("positive control: the suite reports an empty context");
    }

    [Fact]
    public void ThePolicyRunsAfterThePresentationHeaderAndHolderBindingPolicies()
    {
        var all = new ProofVerificationOptions
        {
            ExpectedPseudonymContext = ContextA,
            RequireHolderBinding = true,
            ExpectedPresentationHeader = [1, 2, 3],
        };

        var noHeader = Pipeline.Verify(Document(Proof("ctx:https://verifier-b.example/")), Key, all);
        noHeader.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.PresentationHeaderMismatch);

        var unbound = Pipeline.Verify(Document(Proof("ctx:https://verifier-b.example/")), Key, all with { ExpectedPresentationHeader = null });
        unbound.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.HolderBindingRequired);

        var bound = Pipeline.Verify(Document(Proof("bound ctx:https://verifier-a.example/")), Key, all with { ExpectedPresentationHeader = null });
        bound.Verified.Should().BeTrue();
    }

    [Fact]
    public void TheOptionAndResultCopyTheirBytes()
    {
        var context = "https://verifier-a.example/"u8.ToArray();
        var options = new ProofVerificationOptions { ExpectedPseudonymContext = context };
        context[0] ^= 1;
        options.ExpectedPseudonymContext.Should().Equal(ContextA);
        options.ExpectedPseudonymContext![0] ^= 1;
        options.ExpectedPseudonymContext.Should().Equal(ContextA);

        var pseudonym = PseudonymOf(ContextA);
        var result = new ProofVerificationResult { Verified = true, Pseudonym = pseudonym, PseudonymContext = ContextA.ToArray() };
        pseudonym[0] ^= 1;
        result.Pseudonym.Should().Equal(PseudonymOf(ContextA));
        result.Pseudonym![1] ^= 1;
        result.Pseudonym.Should().Equal(PseudonymOf(ContextA));
        result.PseudonymContext![0] ^= 1;
        result.PseudonymContext.Should().Equal(ContextA);
    }

    [Fact]
    public void TheRecordsCompareTheNewMembersByContent()
    {
        new ProofVerificationOptions { ExpectedPseudonymContext = ContextA }.Should().NotBe(new ProofVerificationOptions());
        new ProofVerificationOptions { ExpectedPseudonymContext = ContextA }
            .Should().Be(new ProofVerificationOptions { ExpectedPseudonymContext = ContextA.ToArray() });
        var verified = new ProofVerificationResult { Verified = true, Pseudonym = PseudonymOf(ContextA), PseudonymContext = ContextA };
        verified.Should().Be(verified with { Pseudonym = PseudonymOf(ContextA) });
        verified.Should().NotBe(verified with { PseudonymContext = [1] });
        verified.Should().NotBe(verified with { Pseudonym = null });
        ProofVerificationResult.Success().Pseudonym.Should().BeNull();
        ProofVerificationResult.Success().PseudonymContext.Should().BeNull();
    }

    // A stand-in pseudonym: 48 bytes that depend on the context.
    private static byte[] PseudonymOf(byte[] context)
        => [.. System.Security.Cryptography.SHA384.HashData(context)];

    private static JsonObject Proof(string? nonce)
    {
        var proof = new JsonObject
        {
            ["type"] = DataIntegrityProof.DataIntegrityProofType,
            ["cryptosuite"] = PseudonymSuite.SuiteName,
            ["verificationMethod"] = "https://example.org/issuer#key",
            ["proofPurpose"] = ProofPurposes.AssertionMethod,
            ["proofValue"] = "z1",
        };
        if (nonce is not null)
        {
            proof["nonce"] = nonce;
        }

        return proof;
    }

    private static JsonElement Document(params JsonObject[] proofs)
        => JsonSerializer.SerializeToElement(new JsonObject
        {
            ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2"),
            ["id"] = "urn:uuid:5b1e2c3d-4f5a-4b6c-8d7e-9f0a1b2c3d4e",
            ["proof"] = proofs.Length == 1 ? proofs[0] : new JsonArray([.. proofs]),
        });

    private static CryptosuiteRegistry CreateRegistry()
    {
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(new PseudonymSuite());
        return registry;
    }

    private static PublicKeyMaterial CreateKey()
    {
        using var pair = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        return PublicKeyMaterial.FromRaw(KeyType.Ed25519, pair.PublicKey);
    }

    private sealed class PseudonymSuite : ICryptosuite
    {
        public const string SuiteName = "pseudonym-test-2026";

        public string Name => SuiteName;

        public Task<DataIntegrityProof> CreateProofAsync(
            JsonElement unsecuredDocument, DataIntegrityProof proofOptions, ISigner signer,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ProofVerificationResult VerifyProof(
            JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey)
        {
            var nonce = proof.Nonce ?? string.Empty;
            if (nonce == "fail")
            {
                return ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError, "The suite refused this proof.", proof);
            }

            var at = nonce.IndexOf("ctx:", StringComparison.Ordinal);
            var context = at < 0 ? null : Encoding.UTF8.GetBytes(nonce[(at + 4)..]);
            return new()
            {
                Verified = !nonce.Contains("refused", StringComparison.Ordinal),
                Proof = proof,
                HolderBindingProven = nonce.StartsWith("bound", StringComparison.Ordinal),
                Pseudonym = context is not null && !nonce.StartsWith("nym-less", StringComparison.Ordinal) ? PseudonymOf(context) : nonce == "nym-without-context" ? new byte[48] : null,
                PseudonymContext = context,
            };
        }
    }
}
