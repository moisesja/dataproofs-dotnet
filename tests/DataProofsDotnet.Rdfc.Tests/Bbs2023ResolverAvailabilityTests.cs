using System.Reflection;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using DataProofsDotnet.Tests.Shared;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

public sealed class Bbs2023ResolverAvailabilityTests
{
    [BbsFact]
    public async Task Resolver_DistinguishesUnavailableBlsValidationFromInvalidMultikey()
    {
        var (bbsAvailable, verified, code, message) = await VerifyW3cProof(invalidMultikey: false);
        Assert.True(bbsAvailable);
        Assert.True(verified);
        Assert.Null(code);
        Assert.Null(message);

        (bbsAvailable, verified, code, message) = await VerifyW3cProof(invalidMultikey: true);
        Assert.True(bbsAvailable);
        Assert.False(verified);
        Assert.Equal(ProofProblemCodes.ProofVerificationError, code);
        Assert.Equal("Verification method resolution failed (ArgumentException).", message);

        // The isolated host keeps the BBS proof provider and blocks only the blst point validator.
        using var context = new BlsImportLoadContext(new DllNotFoundException("blst is unavailable in this test."));
        var testType = context.LoadType(typeof(Bbs2023ResolverAvailabilityTests));
        var verify = testType.GetMethod(nameof(VerifyW3cProof), BindingFlags.NonPublic | BindingFlags.Static)!;
        var isolated = (Task<(bool, bool, string?, string?)>)verify.Invoke(null, [false])!;

        (bbsAvailable, verified, code, message) = await isolated;
        Assert.True(bbsAvailable);
        Assert.False(verified);
        Assert.Equal(ProofProblemCodes.ProofVerificationError, code);
        Assert.Equal("Verification method resolution failed (BlsPublicKeyValidationUnavailableException).", message);
    }

    private static async Task<(bool BbsAvailable, bool Verified, string? Code, string? Message)> VerifyW3cProof(bool invalidMultikey)
    {
        var reveal = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "derivedRevealDocument.json");
        var method = reveal.GetProperty("proof").GetProperty("verificationMethod").GetString()!;
        var controller = method[..method.IndexOf('#')];
        var multikey = invalidMultikey ? "z?" : controller["did:key:".Length..];
        var suite = new Bbs2023Cryptosuite();
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);
        var pipeline = new DataIntegrityProofPipeline(registry);

        var result = await pipeline.VerifyAsync(reveal, new MultikeyResolver(controller, multikey));
        var problem = Assert.Single(result.ProofResults).Problems.SingleOrDefault();
        return (suite.IsAvailable, result.Verified, problem?.Code, problem?.Message);
    }

    private sealed class MultikeyResolver(string controller, string multikey) : IVerificationMethodResolver
    {
        public Task<ResolvedVerificationMethod?> ResolveAsync(string verificationMethodUrl, CancellationToken cancellationToken = default)
            => Task.FromResult<ResolvedVerificationMethod?>(new ResolvedVerificationMethod
            {
                Id = verificationMethodUrl,
                Controller = controller,
                PublicKey = PublicKeyMaterial.FromMultikey(multikey),
                Relationships = new HashSet<string>(StringComparer.Ordinal) { ProofPurposes.AssertionMethod },
            });
    }
}
