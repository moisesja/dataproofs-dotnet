using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>
/// The pipeline's <see cref="ProofVerificationOptions.RequireHolderBinding"/> policy (issue #73), checked with a
/// third-party suite that reports holder binding for a proof whose <c>nonce</c> is <c>bound</c> and fails a proof whose
/// <c>nonce</c> is <c>fail</c>. bbs-2023 coverage is in the Rdfc tests.
/// </summary>
public sealed class HolderBindingPipelineTests
{
    private static readonly DataIntegrityProofPipeline Pipeline = new(CreateRegistry());
    private static readonly PublicKeyMaterial Key = CreateKey();
    private static readonly ProofVerificationOptions Required = new() { RequireHolderBinding = true };

    [Fact]
    public void EveryProofMustProveHolderBinding()
    {
        var set = Document(Proof("bound"), Proof(null));

        var result = Pipeline.Verify(set, Key, Required);

        result.Verified.Should().BeFalse();
        result.ProofResults.Select(r => r.Verified).Should().Equal(true, false);
        result.ProofResults[0].HolderBindingProven.Should().BeTrue();
        var problem = result.ProofResults[1].Problems.Should().ContainSingle().Which;
        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError);
        problem.Reason.Should().Be(ProofProblemCodes.HolderBindingRequired);
        problem.Message.Should().Be("The proof does not prove holder binding.");
        result.ProofResults[1].Proof.Should().NotBeNull();
    }

    [Fact]
    public async Task BothEntryPointsApplyThePolicy()
    {
        var single = Document(Proof(null));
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

        var direct = Pipeline.Verify(single, Key, Required);
        var resolved = await Pipeline.VerifyAsync(single, resolver, Required);

        foreach (var result in new[] { direct, resolved })
        {
            result.Verified.Should().BeFalse();
            result.ProofResults.Single().Problems.Single().Reason.Should().Be(ProofProblemCodes.HolderBindingRequired);
        }

        (await Pipeline.VerifyAsync(single, resolver)).Verified.Should().BeTrue("the policy is off by default");
    }

    [Fact]
    public void AFailedProofKeepsItsOwnProblem()
    {
        var result = Pipeline.Verify(Document(Proof("fail")), Key, Required);

        result.ProofResults.Single().Problems.Single().Message.Should().Be("The suite refused this proof.");
    }

    [Fact]
    public void AHolderBoundSetVerifies()
    {
        var result = Pipeline.Verify(Document(Proof("bound"), Proof("bound")), Key, Required);

        result.Verified.Should().BeTrue();
        result.ProofResults.Should().OnlyContain(r => r.Verified && r.HolderBindingProven);
    }

    [Fact]
    public void TheRecordsCompareTheNewMembers()
    {
        new ProofVerificationOptions { RequireHolderBinding = true }.Should().NotBe(new ProofVerificationOptions());
        new ProofVerificationOptions { RequireHolderBinding = true }.Should().Be(new ProofVerificationOptions { RequireHolderBinding = true });
        var proven = new ProofVerificationResult { Verified = true, HolderBindingProven = true };
        proven.Should().NotBe(proven with { HolderBindingProven = false });
        ProofVerificationResult.Success().HolderBindingProven.Should().BeFalse();
    }

    private static JsonObject Proof(string? nonce)
    {
        var proof = new JsonObject
        {
            ["type"] = DataIntegrityProof.DataIntegrityProofType,
            ["cryptosuite"] = BindingSuite.SuiteName,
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
        registry.Register(new BindingSuite());
        return registry;
    }

    private static PublicKeyMaterial CreateKey()
    {
        using var pair = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        return PublicKeyMaterial.FromRaw(KeyType.Ed25519, pair.PublicKey);
    }

    private sealed class BindingSuite : ICryptosuite
    {
        public const string SuiteName = "holder-binding-test-2026";

        public string Name => SuiteName;

        public Task<DataIntegrityProof> CreateProofAsync(
            JsonElement unsecuredDocument, DataIntegrityProof proofOptions, ISigner signer,
            CancellationToken cancellationToken = default)
            => throw new NotSupportedException();

        public ProofVerificationResult VerifyProof(
            JsonElement unsecuredDocument, DataIntegrityProof proof, PublicKeyMaterial publicKey)
            => proof.Nonce == "fail"
                ? ProofVerificationResult.Failure(ProofProblemCodes.ProofVerificationError, "The suite refused this proof.", proof)
                : new() { Verified = true, Proof = proof, HolderBindingProven = proof.Nonce == "bound" };
    }
}
