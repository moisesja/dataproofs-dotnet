namespace DataProofsDotnet.DataIntegrity;

/// <summary>
/// Problem-detail codes aligned with the processing errors defined by VC Data Integrity
/// 1.0 (FR-3). Verification failures carry these codes in structured results; they are
/// never thrown. Verification reasons are values for <see cref="ProofProblem.Reason"/>.
/// </summary>
public static class ProofProblemCodes
{
    /// <summary>A proof could not be generated (surfaced via <see cref="ProofGenerationException"/>).</summary>
    public const string ProofGenerationError = "PROOF_GENERATION_ERROR";

    /// <summary>A proof failed verification (bad signature, malformed proof, mismatched purpose, expiry, ...).</summary>
    public const string ProofVerificationError = "PROOF_VERIFICATION_ERROR";

    /// <summary>The document or proof configuration could not be transformed (canonicalized).</summary>
    public const string ProofTransformationError = "PROOF_TRANSFORMATION_ERROR";

    /// <summary>
    /// The document or proof configuration cannot be transformed without losing data: a JSON-LD
    /// processor would drop part of it, such as a term its <c>@context</c> does not define, so a
    /// proof over the result would not secure that part (VC Data Integrity 1.0 §2.4.3).
    /// </summary>
    public const string DataLossDetectionError = "DATA_LOSS_DETECTION_ERROR";

    /// <summary>The proof's <c>domain</c> did not match the expected domain.</summary>
    public const string InvalidDomainError = "INVALID_DOMAIN_ERROR";

    /// <summary>The proof's <c>challenge</c> did not match the expected challenge.</summary>
    public const string InvalidChallengeError = "INVALID_CHALLENGE_ERROR";

    /// <summary>
    /// The verification method could not be resolved, is not controlled by its declared
    /// controller, or is not authorized (listed under the verification relationship
    /// matching the proof's <c>proofPurpose</c>) by the controller document. Distinct
    /// from a <c>proofPurpose</c>-field mismatch, which is
    /// <see cref="ProofVerificationError"/>.
    /// </summary>
    public const string InvalidVerificationMethod = "INVALID_VERIFICATION_METHOD";

    /// <summary>Reason for <see cref="ProofVerificationError"/> when the pipeline cannot dispatch the proof to a compatible registered suite.</summary>
    public const string UnsupportedProofSuite = "UNSUPPORTED_PROOF_SUITE";

    /// <summary>Reason for <see cref="ProofVerificationError"/> when the proof's expiry has been reached.</summary>
    public const string ProofExpired = "PROOF_EXPIRED";

    /// <summary>
    /// Reason for <see cref="ProofVerificationError"/> when a recognized BBS header identifies a proof kind
    /// the verification operation does not accept.
    /// </summary>
    public const string UnexpectedProofKind = "UNEXPECTED_PROOF_KIND";

    /// <summary>
    /// Reason for <see cref="ProofVerificationError"/> when a recognized BBS header identifies a feature that this host's
    /// BBS library does not provide: a <c>bbs-2023</c> holder-binding proof on a host without NetCrypto's holder-binding
    /// operations, or a pseudonym proof on a host without its pseudonym operations.
    /// </summary>
    public const string UnsupportedBbsFeature = "UNSUPPORTED_BBS_FEATURE";

    /// <summary>
    /// Reason for <see cref="ProofVerificationError"/> when a recognized BBS header identifies a supported feature that
    /// the verification operation does not accept, such as a holder-binding base proof given to the baseline base-proof
    /// verifier.
    /// </summary>
    public const string UnexpectedBbsFeature = "UNEXPECTED_BBS_FEATURE";

    /// <summary>
    /// Reason for <see cref="ProofVerificationError"/> when the cryptographic verifier rejects the proof.
    /// A cryptographic verifier can reject a proof for several reasons.
    /// </summary>
    public const string CryptographicVerificationFailed = "CRYPTOGRAPHIC_VERIFICATION_FAILED";

    /// <summary>
    /// Reason for <see cref="ProofVerificationError"/> when a proof verifies but its
    /// authenticated presentation header is missing or differs from the expected bytes.
    /// </summary>
    public const string PresentationHeaderMismatch = "PRESENTATION_HEADER_MISMATCH";

    /// <summary>
    /// Reason for <see cref="ProofVerificationError"/> when <see cref="ProofVerificationOptions.RequireHolderBinding"/>
    /// is set and a proof verifies without proving holder binding.
    /// </summary>
    public const string HolderBindingRequired = "HOLDER_BINDING_REQUIRED";

    /// <summary>
    /// Reason for <see cref="ProofVerificationError"/> when <see cref="ProofVerificationOptions.ExpectedPseudonymContext"/>
    /// is set and a proof verifies without a pseudonym verified for exactly that context.
    /// </summary>
    public const string PseudonymContextMismatch = "PSEUDONYM_CONTEXT_MISMATCH";
}
