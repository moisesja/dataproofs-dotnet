using System.Security.Cryptography;

namespace DataProofsDotnet.DataIntegrity;

/// <summary>Applies the same presentation header policy in Core and the direct BBS verifier.</summary>
internal static class PresentationHeaderVerification
{
    public static ProofVerificationResult Require(ProofVerificationResult result, byte[]? expected)
    {
        if (expected is null || !result.Verified
            || (result.PresentationHeader is { } header && CryptographicOperations.FixedTimeEquals(header.Span, expected)))
        {
            return result;
        }

        return ProofVerificationResult.FailureWithReason(
            ProofProblemCodes.ProofVerificationError, "The proof does not carry the expected presentation header.",
            result.Proof, ProofProblemCodes.PresentationHeaderMismatch);
    }
}
