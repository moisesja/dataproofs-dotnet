using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using FluentAssertions;
using NetCrypto;

namespace DataProofsDotnet.Rdfc.Tests.TestSupport;

internal static class BbsDisclosureAssertions
{
    public static void VerifyAndRejectMismatches(
        Bbs2023Cryptosuite suite, JsonElement reveal, PublicKeyMaterial issuerKey)
    {
        var proof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);
        var pipeline = new DataIntegrityProofPipeline(registry);
        using var alternateKey = Fx.KeyGen.Generate(KeyType.Bls12381G2);
        var unrelatedKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, alternateKey.PublicKey);
        reveal.GetProperty("credentialSubject").TryGetProperty("sailNumber", out _).Should().BeTrue();

        Check(reveal, issuerKey, true, "the original document and issuer key agree");
        const string verificationFailed = "The BBS derived proof did not verify.";
        Check(Fx.Mutate(reveal, node => node["issuer"] = "https://vc.example/another-issuer"),
            issuerKey, false, "the issuer value changed", verificationFailed);
        Check(Fx.Mutate(reveal, node => node["credentialSubject"]!.AsObject().Remove("sailNumber")),
            issuerKey, false, "the unchanged mandatory indexes exceed the shortened document",
            "The derived proof's mandatory indexes do not address the reveal document.");
        Check(reveal, unrelatedKey, false, "the presentation was issued under another key", verificationFailed);

        void Check(JsonElement document, PublicKeyMaterial key, bool expected, string because,
            string? expectedMessage = null)
        {
            var unsecured = Fx.Mutate(document, node => node.Remove("proof"));
            var direct = suite.VerifyProof(unsecured, proof, key);
            var throughPipeline = pipeline.Verify(document, key);
            direct.Verified.Should().Be(expected, because);
            throughPipeline.Verified.Should().Be(expected, because);
            if (!expected)
            {
                AssertProblem(direct);
                AssertProblem(throughPipeline.ProofResults.Should().ContainSingle().Subject);
            }

            void AssertProblem(ProofVerificationResult result)
            {
                var problem = result.Problems.Should().ContainSingle().Subject;
                problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError, because);
                if (expectedMessage is not null)
                {
                    problem.Message.Should().Be(expectedMessage, because);
                }
            }
        }
    }
}
