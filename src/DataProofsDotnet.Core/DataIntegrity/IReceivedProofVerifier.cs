using System.Text.Json;

namespace DataProofsDotnet.DataIntegrity;

/// <summary>
/// A suite that verifies a proof as the secured document carries it, not as the model read from it writes it back
/// (issue #100). <see cref="DataIntegrityProofPipeline"/> calls this instead of
/// <see cref="ICryptosuite.VerifyProof"/> for a suite that implements it; the JCS suites do. Their Verify Proof
/// algorithms take the proof options as "a copy of securedDocument.proof with proofValue removed" (VC DI EdDSA and
/// ECDSA Cryptosuites v1.0, §3.3.2 step 2) and hash that copy's JCS form (§3.3.5 steps 1 and 4). The model cannot
/// reproduce it: it does not write back a member that was null in the JSON it was read from.
/// </summary>
internal interface IReceivedProofVerifier
{
    /// <summary>
    /// Verifies <paramref name="receivedProof"/> over <paramref name="unsecuredDocument"/>, as
    /// <see cref="ICryptosuite.VerifyProof"/> does for <paramref name="proof"/>.
    /// </summary>
    /// <param name="unsecuredDocument">As for <see cref="ICryptosuite.VerifyProof"/>.</param>
    /// <param name="proof">The model the pipeline read from <paramref name="receivedProof"/>.</param>
    /// <param name="receivedProof">The proof object as the secured document carries it. The pipeline passes an element
    /// of its own copy of the document, which the caller cannot reach.</param>
    /// <param name="publicKey">The verification key material.</param>
    ProofVerificationResult VerifyReceivedProof(
        JsonElement unsecuredDocument,
        DataIntegrityProof proof,
        JsonElement receivedProof,
        PublicKeyMaterial publicKey);
}
