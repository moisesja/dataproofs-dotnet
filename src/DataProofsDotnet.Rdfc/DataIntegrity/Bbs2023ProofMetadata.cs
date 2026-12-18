namespace DataProofsDotnet.Rdfc.DataIntegrity;

/// <summary>The kind of a <c>bbs-2023</c> proof.</summary>
public enum Bbs2023ProofKind
{
    /// <summary>The issuer's original proof over the complete document.</summary>
    Base,

    /// <summary>A holder's proof over a disclosed selection.</summary>
    Derived,
}

/// <summary>
/// The <c>bbs-2023</c> feature a proof value's header selects (the specification's <c>featureOption</c>, Data Integrity
/// BBS Cryptosuites §3.2.2 and §3.2.4). Later releases may add members for the other optional features.
/// </summary>
public enum Bbs2023Feature
{
    /// <summary>No optional feature (headers <c>0xd95d02</c> and <c>0xd95d03</c>).</summary>
    Baseline,

    /// <summary>
    /// Anonymous holder binding (headers <c>0xd95d04</c> and <c>0xd95d05</c>), on the Blind BBS draft-05 profile this
    /// library implements (see <see cref="Bbs2023Cryptosuite.DeriveHolderBindingProof"/>).
    /// </summary>
    HolderBinding,

    /// <summary>
    /// Credential-bound pseudonyms (headers <c>0xd95d06</c> and <c>0xd95d07</c>), on the BBS per-verifier linkability
    /// draft-05 profile this library implements (see <see cref="Bbs2023Cryptosuite.DerivePseudonymProof"/>).
    /// </summary>
    Pseudonym,

    /// <summary>
    /// Pseudonyms combined with anonymous holder binding (headers <c>0xd95d08</c> and <c>0xd95d09</c>), on the same
    /// profile with the holder secret as one hidden committed message.
    /// </summary>
    HolderBindingPseudonym,
}

/// <summary>Parsed information about a <c>bbs-2023</c> proof value.</summary>
public sealed class Bbs2023ProofMetadata
{
    internal Bbs2023ProofMetadata(Bbs2023ProofKind kind, Bbs2023Feature feature, IReadOnlyList<string> mandatoryPointers)
    {
        Kind = kind;
        Feature = feature;
        MandatoryPointers = Array.AsReadOnly(mandatoryPointers.ToArray());
    }

    /// <summary>Whether the proof value represents a base or derived proof.</summary>
    public Bbs2023ProofKind Kind { get; }

    /// <summary>The feature the proof value's header selects. Parsing verifies nothing.</summary>
    public Bbs2023Feature Feature { get; }

    /// <summary>
    /// The base proof's mandatory JSON Pointers, in the order the proof value lists them. Empty for a derived proof.
    /// The signature does not cover their spelling or order (see <see cref="Bbs2023Cryptosuite.TryGetProofMetadata"/>).
    /// </summary>
    public IReadOnlyList<string> MandatoryPointers { get; }
}
