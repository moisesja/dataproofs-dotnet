using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.Jose.Jwt;
using DataProofsDotnet.Jose.SdJwt;
using DataProofsDotnet.Jose.SdJwt.Vc;
using DataProofsDotnet.Jose.Signing;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Jose.Tests.Conformance;

/// <summary>
/// Issue #101: NetCrypto 2.0.0 behaviour that reaches the Jose API without a source change.
/// Each test fails on NetCrypto 1.9.1, with these exceptions. <see cref="AKeyStoreSigner_SignsAJwsThatVerifies"/>
/// and the signing-input bound tests use the 2.0.0 key-store API, so they do not compile against 1.9.1:
/// the first pins that a store signer of each encoding signs a JWS, the others pin the input bound a
/// 2.0.0 store signer enforces on every JWS-producing path. In
/// <see cref="ToPrivateJwk_RefusesAKeyPairWithAHalfOneByteShort"/>, the intact-pair rows and the
/// short EC public key rows also pass on 1.9.1.
/// </summary>
public sealed class Issue101NetCryptoBehaviourTests
{
    private static readonly DateTimeOffset KeyBindingIssuedAt = new(2026, 12, 17, 0, 0, 0, TimeSpan.Zero);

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

    // A NetCrypto 2.0.0 store signer refuses signing input longer than the MaxInputBytes its store
    // advertises for the key's Sign capability, with ArgumentException naming "data". For a JWS the
    // signing input is BASE64URL(header) "." BASE64URL(payload). Each JWS-producing path below signs
    // the longest signing input that fits and is refused one payload byte later, with the signer's
    // exception unchanged. NetCrypto 1.9.1's KeyStoreSigner over InMemoryKeyStore had no such bound.

    [Fact]
    public async Task CapableInMemoryKeyStore_AdvertisesAOneMebibyteEd25519SigningInputBound()
    {
        // The documented example: a property of this store, not of DataProofs.
        using var store = NewStore();
        var (_, _, bound) = await StoreSignerAsync(store, "jws-key");

        bound.Should().Be(1_048_576);
    }

    [Fact]
    public async Task BuildCompactAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicJwk, bound) = await StoreSignerAsync(store, "jws-key");

        await AssertSigningInputBoundAsync(
            bound, publicJwk, filler => JwsBuilder.BuildCompactAsync(Encoding.ASCII.GetBytes(Filler(filler)), signer));
    }

    [Fact]
    public async Task BuildJsonAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicJwk, bound) = await StoreSignerAsync(store, "jws-key");

        await AssertSigningInputBoundAsync(bound, publicJwk, async filler =>
        {
            // One signer gives the flattened form; its members in compact order are a compact JWS.
            var json = await JwsBuilder.BuildJsonAsync(Encoding.ASCII.GetBytes(Filler(filler)), [signer]);
            using var flattened = JsonDocument.Parse(json);
            var root = flattened.RootElement;
            return string.Join(
                '.',
                root.GetProperty("protected").GetString(),
                root.GetProperty("payload").GetString(),
                root.GetProperty("signature").GetString());
        });
    }

    [Fact]
    public async Task JwtHandlerSignAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicJwk, bound) = await StoreSignerAsync(store, "jwt-key");

        await AssertSigningInputBoundAsync(bound, publicJwk, filler => JwtHandler.SignAsync(
            new JwtClaims(
                issuer: "did:example:issuer",
                additionalClaims: new Dictionary<string, JsonNode?> { ["note"] = Filler(filler) }),
            signer));
    }

    [Fact]
    public async Task VcJoseEnvelopeCredentialAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicJwk, bound) = await StoreSignerAsync(store, "vc-key");

        await AssertSigningInputBoundAsync(bound, publicJwk, filler => VcJose.EnvelopeCredentialAsync(
            Encoding.UTF8.GetBytes(new JsonObject
            {
                ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2"),
                ["type"] = new JsonArray("VerifiableCredential"),
                ["issuer"] = "did:example:issuer",
                ["credentialSubject"] = new JsonObject { ["id"] = "did:example:subject", ["note"] = Filler(filler) },
            }.ToJsonString()),
            signer));
    }

    [Fact]
    public async Task SdJwtIssuerIssueAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicJwk, bound) = await StoreSignerAsync(store, "issuer-key");

        // The issuer JWT is the signed part of the issuance; the note stays in its payload.
        await AssertSigningInputBoundAsync(bound, publicJwk, async filler => (await SdJwtIssuer.IssueAsync(
            new JsonObject { ["iss"] = "did:example:issuer", ["given_name"] = "Alice", ["note"] = Filler(filler) },
            new DisclosureFrame().Disclose("given_name"),
            signer)).IssuerJwt);
    }

    [Fact]
    public async Task SdJwtHolderKeyBindingJwt_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (issuerSigner, _, _) = await StoreSignerAsync(store, "issuer-key");
        var (holderSigner, holderJwk, bound) = await StoreSignerAsync(store, "holder-key");
        var issued = await SdJwtIssuer.IssueAsync(
            new JsonObject { ["iss"] = "did:example:issuer", ["given_name"] = "Alice" },
            new DisclosureFrame().Disclose("given_name"),
            issuerSigner,
            new SdJwtIssuerOptions { HolderConfirmationKey = holderJwk });

        // The KB-JWT is the last component of the presentation. Its caller-sized members are aud and
        // nonce; the nonce carries the filler, and iat and sd_hash have a fixed size.
        await AssertSigningInputBoundAsync(bound, holderJwk, async filler =>
        {
            var presentation = await SdJwtHolder.CreatePresentationWithKeyBindingAsync(
                issued.Issuance,
                issued.Disclosures.Select(d => d.Encoded),
                holderSigner,
                "https://verifier.example.org",
                Filler(filler),
                KeyBindingIssuedAt);
            return presentation[(presentation.LastIndexOf('~') + 1)..];
        });
    }

    [Fact]
    public async Task KeyBindingJwtIssueAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (issuerSigner, _, _) = await StoreSignerAsync(store, "issuer-key");
        var (holderSigner, holderJwk, bound) = await StoreSignerAsync(store, "holder-key");
        var issued = await SdJwtIssuer.IssueAsync(
            new JsonObject { ["iss"] = "did:example:issuer", ["given_name"] = "Alice" },
            new DisclosureFrame().Disclose("given_name"),
            issuerSigner,
            new SdJwtIssuerOptions { HolderConfirmationKey = holderJwk });

        // The nonce carries the filler; iat and sd_hash have a fixed size.
        await AssertSigningInputBoundAsync(bound, holderJwk, filler => KeyBindingJwt.IssueAsync(
            issued.Issuance,
            SdHashAlgorithm.Sha256,
            Filler(filler),
            "https://verifier.example.org",
            KeyBindingIssuedAt,
            holderSigner));
    }

    [Fact]
    public async Task SdJwtVcIssuerIssueAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicJwk, bound) = await StoreSignerAsync(store, "issuer-key");

        await AssertSigningInputBoundAsync(bound, publicJwk, async filler => (await SdJwtVcIssuer.IssueAsync(
            SdJwtVcClaims(filler), new DisclosureFrame().Disclose("given_name"), signer)).IssuerJwt);
    }

    [Fact]
    public async Task SdJwtVcIssuerIssueWithTypeMetadataAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicJwk, bound) = await StoreSignerAsync(store, "issuer-key");
        var typeMetadata = new TypeMetadataProcessingOptions(new LocalCacheTypeMetadataDocumentResolver(
            new Dictionary<string, byte[]> { [SdJwtVcType] = Encoding.UTF8.GetBytes($$"""{"vct":"{{SdJwtVcType}}"}""") }));

        await AssertSigningInputBoundAsync(bound, publicJwk, async filler => (await SdJwtVcIssuer.IssueWithTypeMetadataAsync(
            SdJwtVcClaims(filler), new DisclosureFrame().Disclose("given_name"), signer, typeMetadata)).IssuerJwt);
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

    public static TheoryData<KeyType, string?> ToPrivateJwkCases()
    {
        var cases = new TheoryData<KeyType, string?>();
        KeyType[] keyTypes =
        [
            KeyType.Ed25519, KeyType.X25519, KeyType.P256, KeyType.P384, KeyType.P521, KeyType.Secp256k1,
            KeyType.Bls12381G1, KeyType.Bls12381G2,
        ];
        foreach (var keyType in keyTypes)
        {
            cases.Add(keyType, null);
            cases.Add(keyType, "privateKey");
            cases.Add(keyType, "publicKey");
        }

        return cases;
    }

    [Theory]
    [MemberData(nameof(ToPrivateJwkCases))]
    public void ToPrivateJwk_RefusesAKeyPairWithAHalfOneByteShort(KeyType keyType, string? shortHalf)
    {
        // NetCrypto 2.0.0 refuses a key pair whose private or public half is one byte short, naming
        // that half. NetCrypto 1.9.1 returned a JWK carrying the short private key as d for every key
        // type, and the short public key as x for Ed25519, X25519 and BLS12-381 G1 and G2; it refused a
        // short EC public key as 2.0.0 does. A null shortHalf is the intact pair, the control.
        using var generated = new DefaultKeyGenerator().Generate(keyType);
        var publicKey = generated.PublicKey;
        var privateKey = generated.PrivateKey;
        using var keyPair = new KeyPair
        {
            KeyType = keyType,
            PublicKey = shortHalf == "publicKey" ? publicKey[..^1] : publicKey,
            PrivateKey = shortHalf == "privateKey" ? privateKey[..^1] : privateKey,
        };
        var act = () => JwkConversion.ToPrivateJwk(keyPair);

        if (shortHalf is null)
        {
            Base64Url.Decode(act().D!).Should().Equal(privateKey);
        }
        else
        {
            act.Should().ThrowExactly<ArgumentException>().Which.ParamName.Should().Be(shortHalf);
        }
    }

    private static CapableInMemoryKeyStore NewStore() => new(new DefaultKeyGenerator(), new DefaultCryptoProvider());

    // An Ed25519 key generated in the store, its store signer as a JWS signer, its public JWK, and the
    // MaxInputBytes the store advertises for the key's Sign capability.
    private static async Task<(JwsSigner Signer, Jwk PublicJwk, int Bound)> StoreSignerAsync(ICapableKeyStore store, string alias)
    {
        var info = (await store.GenerateAsync(
            new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString()), alias, KeyType.Ed25519))).Info;
        var signer = await store.CreateSignerAsync(alias, info.InstanceId, KeyStoreAlgorithms.Ed25519);
        var capability = (await store.GetCapabilitiesAsync()).Find(KeyType.Ed25519, KeyStoreOperation.Sign, KeyStoreAlgorithms.Ed25519);
        capability.Should().NotBeNull();
        return (new JwsSigner(signer, $"did:example:{alias}#key"), JwkConversion.ToPublicJwk(KeyType.Ed25519, info.PublicKey), capability!.MaxInputBytes);
    }

    /// <summary>
    /// Drives one JWS-producing path at a store signer's input bound. <paramref name="signCompact"/>
    /// signs with a filler of the given length in the payload and returns the JWS in compact form.
    /// </summary>
    private static async Task AssertSigningInputBoundAsync(int bound, Jwk publicJwk, Func<int, Task<string>> signCompact)
    {
        // A probe measures the encoded header and the payload bytes around the filler; neither
        // depends on the filler's length, which adds one payload byte per character.
        const int probeFiller = 16;
        var probe = await signCompact(probeFiller);
        var headerLength = probe.IndexOf('.');
        var payloadAroundFiller = Base64Url.Decode(probe[(headerLength + 1)..probe.LastIndexOf('.')]).Length - probeFiller;

        // The most payload bytes whose base64url encoding fits after the header and the dot: the
        // signing input, everything before the last dot, is then the bound or one byte under it.
        var fittingPayload = (bound - headerLength - 1) * 3 / 4;
        var fitting = await signCompact(fittingPayload - payloadAroundFiller);
        fitting.LastIndexOf('.').Should().BeInRange(bound - 1, bound);
        JwsParser.ParseCompact(fitting, _ => publicJwk, new JoseCryptoProvider()).PayloadBytes.Should().HaveCount(fittingPayload);

        // One payload byte more: the payload alone is within the bound, its encoding is not.
        var overPayload = fittingPayload + 1;
        overPayload.Should().BeLessThan(bound);
        (headerLength + 1 + Base64UrlLength(overPayload)).Should().BeGreaterThan(bound);
        var act = () => signCompact(overPayload - payloadAroundFiller);
        (await act.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
    }

    // Unpadded base64url: four characters for every three bytes, two or three for a last one or two.
    private static int Base64UrlLength(int byteCount) => (byteCount * 4 + 2) / 3;

    private static string Filler(int length) => new('a', length);

    private const string SdJwtVcType = "https://example.com/vc/bound";

    // An SD-JWT VC claims set; the note stays in the issuer JWT's payload.
    private static JsonObject SdJwtVcClaims(int fillerLength) => new()
    {
        ["vct"] = SdJwtVcType,
        ["iss"] = "did:example:issuer",
        ["given_name"] = "Alice",
        ["note"] = Filler(fillerLength),
    };
}
