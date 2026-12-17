using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// Issue #101 (review 6392216063): a NetCrypto 2.0.0 store signer refuses data longer than the
/// <c>MaxInputBytes</c> of the Sign capability it was created with. The RDFC suites hand it the
/// proof-configuration hash followed by the document hash, 64 bytes under SHA-256 (Ed25519, P-256)
/// and 96 under SHA-384 (P-384), whatever the document's size: a signer bounded at that length signs a
/// much longer document, and one bounded a byte lower refuses it.
/// </summary>
public sealed class KeyStoreSignerInputBoundTests
{
    [Theory]
    [InlineData(EddsaRdfc2022Cryptosuite.CryptosuiteName, KeyType.Ed25519, "ed25519", 64)]
    [InlineData(EcdsaRdfc2019Cryptosuite.CryptosuiteName, KeyType.P256, "es256-p1363", 64)]
    [InlineData(EcdsaRdfc2019Cryptosuite.CryptosuiteName, KeyType.P384, "es384-p1363", 96)]
    public async Task TheRdfcSuitesSignExactlyAHashPair(string cryptosuite, KeyType keyType, string algorithm, int hashPairLength)
    {
        using var store = RecordingCapableKeyStore.WithBbs();
        using var keyPair = Fx.KeyGen.FromPrivateKey(keyType, Enumerable.Repeat((byte)0x65, keyType == KeyType.P384 ? 48 : 32).ToArray());
        var info = await store.ImportKeyAsync("signing-key", keyPair);
        var advertised = (await store.GetCapabilitiesAsync())
            .Find(keyType, KeyStoreOperation.Sign, new KeyStoreAlgorithmId(algorithm))!;
        var pipeline = new DataIntegrityProofPipeline(RdfcCryptosuiteRegistration.CreateWithRdfcSuites());
        var document = Fx.Mutate(
            Fx.Json("w3c", "vc-di-eddsa", "TestVectors", "unsigned.json"),
            node => node["name"] = new string('a', hashPairLength * 100));
        var options = new DataIntegrityProof
        {
            Cryptosuite = cryptosuite,
            Created = "2026-01-02T00:00:00Z",
            VerificationMethod = "did:example:store#signing-key",
            ProofPurpose = ProofPurposes.AssertionMethod,
        };

        var atBound = new KeyInstanceSigner(store, info, advertised with { MaxInputBytes = hashPairLength });
        var secured = await pipeline.AddProofAsync(document, options, atBound);
        pipeline.Verify(secured, PublicKeyMaterial.FromRaw(keyType, info.PublicKey)).Verified.Should().BeTrue();

        var belowBound = new KeyInstanceSigner(store, info, advertised with { MaxInputBytes = hashPairLength - 1 });
        var refused = () => pipeline.AddProofAsync(document, options, belowBound);
        (await refused.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
    }
}
