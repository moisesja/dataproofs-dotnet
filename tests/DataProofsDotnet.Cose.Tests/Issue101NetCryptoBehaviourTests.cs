using DataProofsDotnet.Cose.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Cose.Tests;

/// <summary>
/// Issue #101: NetCrypto 2.0.0 behaviour that reaches the COSE API without a source change.
/// Each test fails on NetCrypto 1.9.1.
/// </summary>
public sealed class Issue101NetCryptoBehaviourTests
{
    private static readonly byte[] Payload = "issue 101"u8.ToArray();

    [Fact]
    public async Task SignAsync_WithAKeyPairSignerAndAnAlreadyCancelledToken_IsCancelled()
    {
        // CoseSign1 hands the caller's token to the signer; NetCrypto 2.0.0's KeyPairSigner
        // honours an already-cancelled one, where 1.9.1's signed anyway.
        using KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        var act = () => CoseSign1.SignAsync(
            Payload, signer, new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa }, new CancellationToken(canceled: true));

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public async Task Verify_RefusesASecp256k1KeyInSec1HybridEncoding()
    {
        // The documented input is a compressed or uncompressed SEC1 point. NetCrypto 1.9.1 also
        // verified under the hybrid encoding (0x06/0x07 ‖ X ‖ Y) of the same point; 2.0.0 does not.
        using KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Secp256k1);
        byte[] encoded = await CoseSign1.SignAsync(
            Payload, new KeyPairSigner(keyPair, TestCose.Crypto), new CoseSign1SignOptions { Algorithm = CoseAlgorithm.ES256K });
        byte[] uncompressed = KeyType.Secp256k1.ToUncompressed(keyPair.PublicKey);
        byte[] hybrid = [.. uncompressed];
        hybrid[0] = (byte)(0x06 | (uncompressed[^1] & 1));

        CoseSign1.Verify(encoded, KeyType.Secp256k1, keyPair.PublicKey).Verified.Should().BeTrue();
        CoseSign1.Verify(encoded, KeyType.Secp256k1, uncompressed).Verified.Should().BeTrue();
        CoseSign1VerificationResult result = CoseSign1.Verify(encoded, KeyType.Secp256k1, hybrid);
        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidSignature);
    }
}
