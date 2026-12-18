using System.Security.Cryptography;

namespace DataProofsDotnet.DataIntegrity;

/// <summary>
/// Applies <see cref="ProofVerificationOptions.ExpectedPseudonymContext"/> to one proof's result (issue #74): a verified
/// result passes only with a pseudonym verified for exactly the expected context. Compiled into Rdfc as well, for its
/// direct verifier.
/// </summary>
internal static class PseudonymContextVerification
{
    public static ProofVerificationResult Require(ProofVerificationResult result, byte[]? expected)
    {
        // An empty expectation matches no proof: a pseudonym context is at least one byte (draft-05 §4.1, as NetCrypto
        // enforces), whatever a registered suite reports.
        if (expected is null || !result.Verified
            || (expected.Length > 0 && result.Pseudonym is not null && result.PseudonymContext is { } context
                && CryptographicOperations.FixedTimeEquals(context, expected)))
        {
            return result;
        }

        return ProofVerificationResult.FailureWithReason(
            ProofProblemCodes.ProofVerificationError, "The proof does not carry a pseudonym for the expected context.",
            result.Proof, ProofProblemCodes.PseudonymContextMismatch);
    }
}
