namespace DataProofsDotnet.Rdfc.DataIntegrity;

/// <summary>The kind of a baseline <c>bbs-2023</c> proof.</summary>
public enum Bbs2023ProofKind
{
    /// <summary>The issuer's original proof over the complete document.</summary>
    Base,

    /// <summary>A holder's proof over a disclosed selection.</summary>
    Derived,
}

/// <summary>Parsed information about a baseline <c>bbs-2023</c> proof value.</summary>
public sealed class Bbs2023ProofMetadata
{
    internal Bbs2023ProofMetadata(Bbs2023ProofKind kind, IReadOnlyList<string> mandatoryPointers)
    {
        Kind = kind;
        MandatoryPointers = Array.AsReadOnly(mandatoryPointers.ToArray());
    }

    /// <summary>Whether the proof value represents a base or derived proof.</summary>
    public Bbs2023ProofKind Kind { get; }

    /// <summary>
    /// The base proof's mandatory JSON Pointers, in the order the proof value lists them. Empty for a derived proof.
    /// The signature does not cover their spelling or order (see <see cref="Bbs2023Cryptosuite.TryGetProofMetadata"/>).
    /// </summary>
    public IReadOnlyList<string> MandatoryPointers { get; }
}
