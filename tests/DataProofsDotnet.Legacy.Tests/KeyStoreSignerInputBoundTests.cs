using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Legacy.DataIntegrity;
using DataProofsDotnet.Legacy.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Legacy.Tests;

/// <summary>
/// Issue #101: a NetCrypto 2.0.0 store signer refuses data longer than the
/// <see cref="KeyStoreCapability.MaxInputBytes"/> of the Sign capability it was created with, with
/// <see cref="ArgumentException"/> naming <c>data</c>. The legacy suites' JCS variant (the default)
/// signs <c>JCS(document-with-nested-proof)</c> itself, so the bound limits the document; their RDFC
/// variant signs a 64-byte pair of SHA-256 hashes. The signers here are created as for a store that
/// advertises a smaller bound than <see cref="CapableInMemoryKeyStore"/>'s 1 MiB.
/// </summary>
public sealed class KeyStoreSignerInputBoundTests
{
    // A store bound well under 1 MiB, the size of the raw messages some key services sign.
    private const int JcsBound = 4096;

    private const string Contexts = """
        "https://www.w3.org/ns/credentials/v2", "https://www.w3.org/ns/credentials/undefined-terms/v2"
        """;

    private const string Ed25519Contexts = """
        "https://www.w3.org/ns/credentials/v2", "https://w3id.org/security/suites/ed25519-2020/v1",
        "https://www.w3.org/ns/credentials/undefined-terms/v2"
        """;

    public static TheoryData<string, KeyType, string> Suites() => new()
    {
        { Ed25519Signature2020Cryptosuite.ProofType, KeyType.Ed25519, "ed25519" },
        { EcdsaSecp256r1Signature2019Cryptosuite.ProofType, KeyType.P256, "es256-p1363" },
    };

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task TheJcsVariant_IsRefusedByAStoreSignerOnceItsCanonicalDocumentPassesTheBound(
        string legacyType, KeyType keyType, string algorithm)
    {
        using var store = new CapableInMemoryKeyStore(Fx.KeyGen, Fx.Crypto);
        var info = await GenerateAsync(store, keyType);
        var suite = Suite(legacyType, LegacyCanonicalization.Jcs);
        var pipeline = Pipeline(suite);

        // A probe measures the signing input around the filler; JCS writes each filler character
        // as one byte, and the pipeline hands the suite the same input as a direct call.
        const int probeFiller = 16;
        var probe = new MeasuringSigner(await store.CreateSignerAsync(Alias, info.InstanceId, new KeyStoreAlgorithmId(algorithm)));
        await pipeline.AddProofAsync(Document(legacyType, probeFiller), Options(legacyType), probe);
        var viaPipeline = probe.LastInputLength;
        await suite.CreateProofAsync(Document(legacyType, probeFiller), Options(legacyType), probe);
        probe.LastInputLength.Should().Be(viaPipeline);
        var framing = viaPipeline - probeFiller;

        var signer = await BoundedSignerAsync(store, info, algorithm, JcsBound);

        // A document whose signing input is exactly the bound signs and verifies.
        var secured = await pipeline.AddProofAsync(Document(legacyType, JcsBound - framing), Options(legacyType), signer);
        pipeline.Verify(secured, PublicKeyMaterial.FromRaw(keyType, info.PublicKey)).Verified.Should().BeTrue();

        // One byte more: the signer's exception reaches the caller unchanged through both paths.
        var over = Document(legacyType, JcsBound - framing + 1);
        var throughPipeline = () => pipeline.AddProofAsync(over, Options(legacyType), signer);
        (await throughPipeline.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
        var throughSuite = () => suite.CreateProofAsync(over, Options(legacyType), signer);
        (await throughSuite.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task TheJcsVariant_WithCapableInMemoryKeyStoresBound_IsRefusedByTheJcsLimitFirst(
        string legacyType, KeyType keyType, string algorithm)
    {
        // CapableInMemoryKeyStore advertises 1 MiB, and NetCid refuses to JCS-canonicalize more than
        // 1 MiB, so a document too long for this store's signer fails before the signer is called.
        using var store = new CapableInMemoryKeyStore(Fx.KeyGen, Fx.Crypto);
        var info = await GenerateAsync(store, keyType);
        var algorithmId = new KeyStoreAlgorithmId(algorithm);
        var bound = (await store.GetCapabilitiesAsync()).Find(keyType, KeyStoreOperation.Sign, algorithmId)!.MaxInputBytes;
        bound.Should().Be(1_048_576);
        var signer = await store.CreateSignerAsync(Alias, info.InstanceId, algorithmId);

        var act = () => Pipeline(Suite(legacyType, LegacyCanonicalization.Jcs))
            .AddProofAsync(Document(legacyType, bound), Options(legacyType), signer);

        (await act.Should().ThrowExactlyAsync<ProofGenerationException>()).WithInnerException<NetCid.JcsFormatException>();
    }

    [Theory]
    [MemberData(nameof(Suites))]
    public async Task TheRdfcVariant_SignsExactly64BytesOfHashes(string legacyType, KeyType keyType, string algorithm)
    {
        // SHA-256 of the canonical proof options followed by SHA-256 of the canonical document.
        using var store = new CapableInMemoryKeyStore(Fx.KeyGen, Fx.Crypto);
        var info = await GenerateAsync(store, keyType);
        var pipeline = Pipeline(Suite(legacyType, LegacyCanonicalization.Rdfc));
        var document = Document(legacyType, JcsBound);

        var secured = await pipeline.AddProofAsync(
            document, Options(legacyType), await BoundedSignerAsync(store, info, algorithm, 64));
        pipeline.Verify(secured, PublicKeyMaterial.FromRaw(keyType, info.PublicKey)).Verified.Should().BeTrue();

        var oneShort = async () => await pipeline.AddProofAsync(
            document, Options(legacyType), await BoundedSignerAsync(store, info, algorithm, 63));
        (await oneShort.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
    }

    private const string Alias = "legacy-key";

    private static async Task<StoredKeyInfo> GenerateAsync(ICapableKeyStore store, KeyType keyType)
        => (await store.GenerateAsync(new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString()), Alias, keyType))).Info;

    // A store signer created as for a store that advertises maxInputBytes for the key's Sign capability.
    private static async Task<ISigner> BoundedSignerAsync(ICapableKeyStore store, StoredKeyInfo info, string algorithm, int maxInputBytes)
    {
        var advertised = (await store.GetCapabilitiesAsync()).Find(info.KeyType, KeyStoreOperation.Sign, new KeyStoreAlgorithmId(algorithm));
        advertised.Should().NotBeNull();
        return new KeyInstanceSigner(store, info, advertised! with { MaxInputBytes = maxInputBytes });
    }

    private static ICryptosuite Suite(string legacyType, LegacyCanonicalization variant)
        => legacyType == Ed25519Signature2020Cryptosuite.ProofType
            ? new Ed25519Signature2020Cryptosuite(variant)
            : new EcdsaSecp256r1Signature2019Cryptosuite(variant);

    private static DataIntegrityProofPipeline Pipeline(ICryptosuite suite)
    {
        var registry = CryptosuiteRegistry.CreateDefault();
        registry.Register(suite);
        return new DataIntegrityProofPipeline(registry);
    }

    private static DataIntegrityProof Options(string legacyType) => new()
    {
        Type = legacyType,
        Cryptosuite = legacyType,
        VerificationMethod = "did:example:issuer#legacy-key",
        ProofPurpose = ProofPurposes.AssertionMethod,
        Created = "2026-06-14T00:00:00.000000Z",
    };

    private static JsonElement Document(string legacyType, int fillerLength)
    {
        var document = JsonSerializer.Deserialize<JsonObject>($$"""
            {
              "@context": [{{(legacyType == Ed25519Signature2020Cryptosuite.ProofType ? Ed25519Contexts : Contexts)}}],
              "id": "urn:uuid:legacy-bound-subject",
              "type": ["VerifiableCredential", "ExampleCredential"],
              "issuer": "did:example:issuer",
              "credentialSubject": { "id": "did:example:subject" }
            }
            """)!;
        document["credentialSubject"]!["note"] = new string('a', fillerLength);
        return Fx.ToElement(document);
    }

    // Passes every call to the store signer and records the length of the data it was given.
    private sealed class MeasuringSigner(ISigner inner) : ISigner
    {
        public int LastInputLength { get; private set; }

        public KeyType KeyType => inner.KeyType;

        public ReadOnlyMemory<byte> PublicKey => inner.PublicKey;

        public string MultibasePublicKey => inner.MultibasePublicKey;

        public Task<byte[]> SignAsync(ReadOnlyMemory<byte> data, CancellationToken ct = default)
        {
            LastInputLength = data.Length;
            return inner.SignAsync(data, ct);
        }
    }
}
