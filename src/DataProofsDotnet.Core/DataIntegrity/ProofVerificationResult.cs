using DataProofsDotnet.Internal;

namespace DataProofsDotnet.DataIntegrity;

/// <summary>The verification outcome for a single proof (FR-3).</summary>
public sealed record ProofVerificationResult
{
    /// <summary><c>true</c> when the proof verified successfully.</summary>
    public required bool Verified { get; init; }

    /// <summary>The proof this result refers to, when it could be parsed.</summary>
    public DataIntegrityProof? Proof { get; init; }

    /// <summary>
    /// The authenticated presentation header supplied by the verifying cryptosuite.
    /// A verified <c>bbs-2023</c> derived proof can carry an empty header. Failed BBS results
    /// and results from suites that furnish no header have a <see langword="null"/> value.
    /// A null <c>byte[]</c> assigned here converts to an empty header, so a suite with no header leaves this unset.
    /// The result keeps its own copy of the bytes, taken when this property is set, and record equality compares them.
    /// </summary>
    public ReadOnlyMemory<byte>? PresentationHeader
    {
        get => _presentationHeader.Value;
        init => _presentationHeader = new(value);
    }

    private readonly ByteContent _presentationHeader;

    /// <summary>The problems that caused verification to fail; empty on success.</summary>
    public IReadOnlyList<ProofProblem> Problems { get; init; } = [];

    /// <summary>Creates a successful result.</summary>
    public static ProofVerificationResult Success(DataIntegrityProof? proof = null)
        => new() { Verified = true, Proof = proof };

    /// <summary>Creates a failed result carrying a single problem detail.</summary>
    public static ProofVerificationResult Failure(string code, string? message = null, DataIntegrityProof? proof = null)
        => FailureWithReason(code, message, proof, reason: null);

    /// <summary>Creates a failed result carrying a single problem detail with a machine-readable reason.</summary>
    public static ProofVerificationResult FailureWithReason(string code, string? message, DataIntegrityProof? proof, string? reason)
        => new()
        {
            Verified = false,
            Proof = proof,
            Problems = [new ProofProblem { Code = code, Message = message, Reason = reason }],
        };
}
