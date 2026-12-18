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
    /// A verified <c>bbs-2023</c> derived proof can carry an empty header, an empty array. Failed BBS results
    /// and results from suites that furnish no header have a <see langword="null"/> value, so a null array assigned
    /// here means that the suite authenticated no header. The result copies the bytes when this property is set and
    /// returns a new copy each time it is read; record equality compares them by content.
    /// </summary>
    public byte[]? PresentationHeader
    {
        get => _presentationHeader.Copy();
        init => _presentationHeader = new(value);
    }

    private readonly ByteContent _presentationHeader;

    /// <summary>
    /// <see langword="true"/> when the verifying cryptosuite established that the proof is bound to a holder secret.
    /// The built-in suites set it only for a verified <c>bbs-2023</c> derived proof with the anonymous holder binding
    /// feature, whose presenter proved knowledge of the secret the holder committed to at issuance, and for a
    /// holder-binding base proof that the holder verified with that secret; a registered third-party suite can set it
    /// too. It does not identify the holder, and a proof can be replayed unless the verifier also requires a fresh
    /// presentation header.
    /// </summary>
    public bool HolderBindingProven { get; init; }

    /// <summary>
    /// The pseudonym the verifying cryptosuite authenticated, or <see langword="null"/> when it authenticated none. The
    /// built-in suites set it only for a verified <c>bbs-2023</c> derived proof with a pseudonym feature: a 48-byte
    /// compressed BLS12-381 G1 point that is the same for every presentation the holder derives from one credential for
    /// one context and differs between contexts. Compare it only together with <see cref="PseudonymContext"/>: a
    /// pseudonym read without its context lets a holder present one made for another context. The result copies the
    /// bytes when this property is set and returns a new copy each time it is read; record equality compares them by
    /// content.
    /// </summary>
    public byte[]? Pseudonym
    {
        get => _pseudonym.Copy();
        init => _pseudonym = new(value);
    }

    private readonly ByteContent _pseudonym;

    /// <summary>
    /// The context (the <c>bbs-2023</c> <c>nym_domain</c>) for which <see cref="Pseudonym"/> was verified, or
    /// <see langword="null"/> when there is no pseudonym. Copied in and out as <see cref="Pseudonym"/> is.
    /// </summary>
    public byte[]? PseudonymContext
    {
        get => _pseudonymContext.Copy();
        init => _pseudonymContext = new(value);
    }

    private readonly ByteContent _pseudonymContext;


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
