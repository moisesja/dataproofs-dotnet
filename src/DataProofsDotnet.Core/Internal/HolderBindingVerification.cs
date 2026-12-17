namespace DataProofsDotnet.DataIntegrity;

/// <summary>Applies <see cref="ProofVerificationOptions.RequireHolderBinding"/> to one proof's result (issue #73).</summary>
internal static class HolderBindingVerification
{
    public static ProofVerificationResult Require(ProofVerificationResult result, bool required)
        => !required || !result.Verified || result.HolderBindingProven
            ? result
            : ProofVerificationResult.FailureWithReason(
                ProofProblemCodes.ProofVerificationError, "The proof does not prove holder binding.",
                result.Proof, ProofProblemCodes.HolderBindingRequired);
}
