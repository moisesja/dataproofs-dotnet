using System.Text.Json;
using DataProofsDotnet;
using DataProofsDotnet.Core.Tests.TestSupport;
using DataProofsDotnet.DataIntegrity;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests;

/// <summary>
/// AC-8 groundwork (no-key-surrender): producing a Data Integrity proof through a
/// key-store-backed signer touches ONLY the signing members of
/// <see cref="ICapableKeyStore"/> (<c>SignAsync</c>/<c>CreateSignerAsync</c>/<c>GetInfoAsync</c>),
/// and no public signing entry point accepts raw private-key bytes.
/// </summary>
public class KeyStoreSigningTests
{
    private static readonly DataIntegrityProofPipeline Pipeline = new();

    private static JsonElement UnsignedDocument()
        => Fx.Json("constructed", "controller", "unsigned-credential.json");

    // The store's algorithm fixes the signature encoding: the -der ids give the DER that NetCrypto
    // 1.x's alias-only signer returned for NIST curves, the -p1363 ids give fixed-width r||s. The
    // ECDSA suites must take either from a store-backed signer.
    [Theory]
    [InlineData(EddsaJcs2022Cryptosuite.CryptosuiteName, KeyType.Ed25519, "ed25519")]
    [InlineData(EcdsaJcs2019Cryptosuite.CryptosuiteName, KeyType.P256, "es256-der")]
    [InlineData(EcdsaJcs2019Cryptosuite.CryptosuiteName, KeyType.P256, "es256-p1363")]
    [InlineData(EcdsaJcs2019Cryptosuite.CryptosuiteName, KeyType.P384, "es384-der")]
    [InlineData(EcdsaJcs2019Cryptosuite.CryptosuiteName, KeyType.P384, "es384-p1363")]
    public async Task ProducingAJcsProof_TouchesOnlySigningMembersOfTheKeyStore(string cryptosuite, KeyType keyType, string algorithm)
    {
        using var store = RecordingKeyStore.InMemory();

        // Setup phase: import only.
        var info = await store.ImportKeyAsync("signing-key", Fx.SeedKey(0x21, keyType));
        store.ClearCalls();

        // Production phase: key-store-backed signer -> proof -> verify.
        var signer = await store.CreateSignerAsync("signing-key", info.InstanceId, new KeyStoreAlgorithmId(algorithm));
        var secured = await Pipeline.AddProofAsync(
            UnsignedDocument(),
            new DataIntegrityProof
            {
                Cryptosuite = cryptosuite,
                Created = "2026-01-02T00:00:00Z",
                VerificationMethod = "did:example:store#signing-key",
                ProofPurpose = ProofPurposes.AssertionMethod,
            },
            signer);

        Pipeline.Verify(secured, PublicKeyMaterial.FromRaw(keyType, info.PublicKey)).Verified.Should().BeTrue();

        store.Calls.Should().NotBeEmpty();
        store.Calls.Should().OnlyContain(
            call => call == nameof(ICapableKeyStore.SignAsync)
                || call == nameof(ICapableKeyStore.CreateSignerAsync)
                || call == nameof(ICapableKeyStore.GetInfoAsync));
        store.Calls.Should().Contain(nameof(ICapableKeyStore.SignAsync));
    }

    [Fact]
    public void NoPublicSigningEntryPoint_AcceptsRawPrivateKeyBytes()
    {
        // Every public method that produces a signature must take a NetCrypto ISigner;
        // none may take key bytes (byte[], spans, or memory) anywhere in its signature.
        var assembly = typeof(DataIntegrityProofPipeline).Assembly;
        var signingMethods = assembly.GetExportedTypes()
            .SelectMany(t => t.GetMethods(System.Reflection.BindingFlags.Public
                | System.Reflection.BindingFlags.Instance
                | System.Reflection.BindingFlags.Static
                | System.Reflection.BindingFlags.DeclaredOnly))
            .Where(m => m.Name is "AddProofAsync" or "CreateProofAsync")
            .ToList();

        signingMethods.Should().NotBeEmpty();
        foreach (var method in signingMethods)
        {
            var parameterTypes = method.GetParameters().Select(p => p.ParameterType).ToList();
            parameterTypes.Should().Contain(typeof(ISigner),
                $"{method.DeclaringType!.Name}.{method.Name} must sign through NetCrypto ISigner");
            parameterTypes.Should().NotContain(
                t => t == typeof(byte[]) || t == typeof(ReadOnlyMemory<byte>) || t == typeof(Memory<byte>),
                $"{method.DeclaringType!.Name}.{method.Name} must never accept raw key bytes");
        }
    }
}
