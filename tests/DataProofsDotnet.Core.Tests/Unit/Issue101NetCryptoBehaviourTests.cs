using System.Text.Json;
using DataProofsDotnet.Core.Tests.TestSupport;
using DataProofsDotnet.DataIntegrity;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>
/// Issue #101: NetCrypto 2.0.0 behaviour that reaches the Core API without a source change.
/// Each test fails on NetCrypto 1.9.1.
/// </summary>
public class Issue101NetCryptoBehaviourTests
{
    [Fact]
    public async Task AddProofAsync_WithAKeyPairSignerAndAnAlreadyCancelledToken_IsCancelled()
    {
        // The pipeline hands the caller's token to the signer. NetCrypto 2.0.0's KeyPairSigner
        // honours an already-cancelled token; 1.9.1's ignored it and the proof was returned.
        using var key = Fx.SeedKey(0x31, KeyType.Ed25519);
        var signer = new KeyPairSigner(key, Fx.Crypto);
        var options = new DataIntegrityProof
        {
            Cryptosuite = EddsaJcs2022Cryptosuite.CryptosuiteName,
            Created = "2026-01-02T00:00:00Z",
            VerificationMethod = "did:example:issuer#key-1",
            ProofPurpose = ProofPurposes.AssertionMethod,
        };
        var document = JsonSerializer.Deserialize<JsonElement>("""{"@context":["https://www.w3.org/ns/credentials/v2"],"id":"urn:example:101"}""");

        var act = () => new DataIntegrityProofPipeline().AddProofAsync(document, options, signer, new CancellationToken(canceled: true));

        await act.Should().ThrowAsync<OperationCanceledException>();
    }

    [Fact]
    public void FromRaw_NamesTheKeyType_WhenItIsOutsideTheEnum()
        // NetCrypto 2.0.0's IsValidKeyLength refuses a KeyType outside the enum, naming keyType;
        // 1.9.1 returned false and the length check named keyBytes.
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw((KeyType)99, new byte[32]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
}
