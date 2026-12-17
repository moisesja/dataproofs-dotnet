using System.Text.Json;
using DataProofsDotnet.Core.Tests.TestSupport;
using DataProofsDotnet.DataIntegrity;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>
/// Issue #101: NetCrypto 2.0.0 behaviour that reaches the Core API. Each test fails on main as it was
/// before the upgrade (NetCrypto 1.9.1). All but
/// <see cref="FromJsonWebKey_NamesPublicKeyJwk_ForAnUnreadableEd25519OrX25519Key"/> pin a change that
/// needs no source change here; that one pins this library's rewrap of NetCrypto 2.0.0's refusal, and
/// would pass on 1.9.1 only together with the rewrap.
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
    public void FromJsonWebKey_ReportsAnUnsupportedCurveWithoutRepeatingIt()
    {
        // NetCrypto 2.0.0 names its parameter and lists the supported curves; 1.9.1 named none
        // and repeated the JWK's curve text in the message.
        var jwk = new JsonWebKey { Kty = "OKP", Crv = "Ed448", X = Base64UrlEncoder.Encode(new byte[57]) };

        var thrown = FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk").Which;
        thrown.Message.Should().NotContain("Ed448");
    }

    public static TheoryData<string, string?> UnreadableOkpKeys() => new()
    {
        { "Ed25519", Base64UrlEncoder.Encode(new byte[31]) },
        { "X25519", Base64UrlEncoder.Encode(new byte[33]) },
        { "Ed25519", "" },
        { "X25519", null },
        { "Ed25519", "!!!!" },
    };

    [Theory]
    [MemberData(nameof(UnreadableOkpKeys))]
    public void FromJsonWebKey_NamesPublicKeyJwk_ForAnUnreadableEd25519OrX25519Key(string curve, string? x)
    {
        // NetCrypto 2.0.0 refuses these keys itself under its own parameter name, jwk. FromJsonWebKey
        // reports each against its own parameter (issue #94's contract), with NetCrypto's exception inside.
        var jwk = new JsonWebKey { Kty = "OKP", Crv = curve, X = x };

        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyJwk")
            .WithMessage($"The {curve} JWK is not a valid public key.*")
            .WithInnerExceptionExactly<ArgumentException>();
    }

    [Fact]
    public void FromRaw_NamesTheKeyType_WhenItIsOutsideTheEnum()
        // NetCrypto 2.0.0's IsValidKeyLength refuses a KeyType outside the enum, naming keyType;
        // 1.9.1 returned false and the length check named keyBytes.
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw((KeyType)99, new byte[32]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyType");
}
