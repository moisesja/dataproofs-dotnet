namespace DataProofsDotnet.Cose;

/// <summary>
/// Options controlling COSE_Sign1 verification (<see cref="CoseSign1.Verify"/>).
/// Immutable after construction (init-only).
/// </summary>
public sealed class CoseSign1VerifyOptions
{
    /// <summary>
    /// Externally supplied authenticated data that was mixed into the Sig_structure at signing
    /// time (RFC 9052 §4.4). Must be byte-identical to the signer's value. Empty = none.
    /// Verification takes the algorithm (1) header only from the protected bucket, whatever this
    /// data contains (RFC 9052 §3.1 also allows authenticating it here, §4.3).
    /// </summary>
    public ReadOnlyMemory<byte> ExternalData { get; init; }

    /// <summary>
    /// The payload for a detached-payload message (message payload field is nil). When the message
    /// embeds a payload instead, verification fails, with
    /// <see cref="CoseVerificationErrorCode.PayloadMissing"/> once the header and algorithm checks
    /// pass, as when a detached message is verified without one. A <see langword="null"/>
    /// <c>byte[]</c> assigned here converts to an empty, non-null value, which counts as supplied.
    /// </summary>
    public ReadOnlyMemory<byte>? DetachedPayload { get; init; }
}
