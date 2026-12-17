using DataProofsDotnet.Jose.Signing;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Jose.Tests.Conformance;

/// <summary>
/// Issue #101: NetCrypto 2.0.0 behaviour that reaches the Jose API without a source change.
/// Each test fails on NetCrypto 1.9.1, except <see cref="AKeyStoreSigner_SignsAJwsThatVerifies"/>, which
/// uses the 2.0.0 key-store API and pins that a store signer of each encoding signs a JWS.
/// </summary>
public sealed class Issue101NetCryptoBehaviourTests
{
    [Fact]
    public async Task JoseCryptoProviderVerify_RefusesASecp256k1KeyInSec1HybridEncoding()
    {
        // The documented input is a compressed or uncompressed SEC1 point. NetCrypto 1.9.1 also
        // verified under the hybrid encoding (0x06/0x07 ‖ X ‖ Y) of the same point; 2.0.0 does not.
        using var keyPair = new DefaultKeyGenerator().Generate(KeyType.Secp256k1);
        var data = Encoding.ASCII.GetBytes("header.payload");
        var signature = await new KeyPairSigner(keyPair, new DefaultCryptoProvider()).SignAsync(data);
        var uncompressed = KeyType.Secp256k1.ToUncompressed(keyPair.PublicKey);
        byte[] hybrid = [.. uncompressed];
        hybrid[0] = (byte)(0x06 | (uncompressed[^1] & 1));
        var crypto = new JoseCryptoProvider();

        crypto.Verify(JoseAlgorithms.ES256K, keyPair.PublicKey, data, signature).Should().BeTrue();
        crypto.Verify(JoseAlgorithms.ES256K, uncompressed, data, signature).Should().BeTrue();
        crypto.Verify(JoseAlgorithms.ES256K, hybrid, data, signature).Should().BeFalse();
    }

    [Theory]
    [InlineData(KeyType.Ed25519, "ed25519")]
    [InlineData(KeyType.P256, "es256-der")]
    [InlineData(KeyType.P256, "es256-p1363")]
    [InlineData(KeyType.P384, "es384-der")]
    [InlineData(KeyType.P384, "es384-p1363")]
    [InlineData(KeyType.Secp256k1, "es256k")]
    public async Task AKeyStoreSigner_SignsAJwsThatVerifies(KeyType keyType, string algorithm)
    {
        // A key held in NetCrypto 2.0.0's request-based key store signs a JWS without leaving the
        // store, whichever signature encoding the store's algorithm returns.
        using var store = new CapableInMemoryKeyStore(new DefaultKeyGenerator(), new DefaultCryptoProvider());
        var info = (await store.GenerateAsync(
            new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString()), "jws-key", keyType))).Info;
        var signer = new JwsSigner(
            await store.CreateSignerAsync("jws-key", info.InstanceId, new KeyStoreAlgorithmId(algorithm)), "did:example:issuer#jws-key");
        var payload = Encoding.UTF8.GetBytes("""{"sub":"issue-101"}""");

        var compact = await JwsBuilder.BuildCompactAsync(payload, signer);
        var result = JwsParser.ParseCompact(
            compact, _ => JwkConversion.ToPublicJwk(keyType, info.PublicKey), new JoseCryptoProvider());

        result.PayloadBytes.Should().Equal(payload);
    }

    [Theory]
    [InlineData(KeyType.Ed25519, 31)]
    [InlineData(KeyType.X25519, 33)]
    [InlineData(KeyType.Bls12381G1, 47)]
    [InlineData(KeyType.Bls12381G2, 95)]
    public void ToPublicJwk_RefusesAWrongLengthKey(KeyType keyType, int length)
        // NetCrypto 1.9.1 returned a JWK for these; 2.0.0 refuses them. Wrong-length EC keys were
        // refused by both.
        => FluentActions.Invoking(() => JwkConversion.ToPublicJwk(keyType, new byte[length]))
            .Should().Throw<ArgumentException>();
}
