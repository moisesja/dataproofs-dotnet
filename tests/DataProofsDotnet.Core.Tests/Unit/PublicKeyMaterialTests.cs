using System.Security.Cryptography;
using DataProofsDotnet;
using DataProofsDotnet.Core.Tests.TestSupport;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>FR-8: Multikey and JWK intake, normalized to NetCrypto representations.</summary>
public class PublicKeyMaterialTests
{
    // The W3C fixture keys, decoded once.
    private static string EddsaFixtureMultikey()
        => Fx.Json("w3c", "vc-di-eddsa", "TestVectors", "keyPair.json")
            .GetProperty("publicKeyMultibase").GetString()!;

    private static string P256FixtureMultikey()
        => Fx.Json("w3c", "vc-di-ecdsa", "spec", "p256KeyPair.json")
            .GetProperty("publicKeyMultibase").GetString()!;

    private static string P384FixtureMultikey()
        => Fx.Json("w3c", "vc-di-ecdsa", "spec", "p384KeyPair.json")
            .GetProperty("publicKeyMultibase").GetString()!;

    [Fact]
    public void FromMultikey_DecodesW3cFixtureKeys()
    {
        var ed25519 = PublicKeyMaterial.FromMultikey(EddsaFixtureMultikey());
        var p256 = PublicKeyMaterial.FromMultikey(P256FixtureMultikey());
        var p384 = PublicKeyMaterial.FromMultikey(P384FixtureMultikey());

        ed25519.KeyType.Should().Be(KeyType.Ed25519);
        ed25519.KeyBytes.Length.Should().Be(32);
        p256.KeyType.Should().Be(KeyType.P256);
        p256.KeyBytes.Length.Should().Be(33, "SEC1 compressed");
        p384.KeyType.Should().Be(KeyType.P384);
        p384.KeyBytes.Length.Should().Be(49, "SEC1 compressed");
    }

    [Fact]
    public void ToMultikey_RoundTrips()
    {
        var multikey = EddsaFixtureMultikey();

        PublicKeyMaterial.FromMultikey(multikey).ToMultikey().Should().Be(multikey);
        PublicKeyMaterial.FromMultikey(P384FixtureMultikey()).ToMultikey().Should().Be(P384FixtureMultikey());
    }

    [Fact]
    public void FromRaw_AcceptsCanonicalLengths_AndMatchesMultikeyDecoding()
    {
        var decoded = PublicKeyMaterial.FromMultikey(EddsaFixtureMultikey());

        var raw = PublicKeyMaterial.FromRaw(KeyType.Ed25519, decoded.KeyBytes.Span);

        raw.KeyBytes.ToArray().Should().Equal(decoded.KeyBytes.ToArray());
        raw.ToMultikey().Should().Be(EddsaFixtureMultikey());
    }

    [Theory]
    [InlineData(KeyType.Ed25519, 31)]
    [InlineData(KeyType.P256, 32)]
    [InlineData(KeyType.Bls12381G2, 95)]
    public void FromRaw_RejectsInvalidLengths(KeyType keyType, int length)
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw(keyType, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyBytes");

    [Fact]
    public void FromRaw_RejectsOffCurveEcPoint()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw(KeyType.P256, OffCurveP256()))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyBytes");

    [Fact]
    public void FromMultikey_RejectsOffCurveEcPoint()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromMultikey(
                Multikey.Encode(KeyType.P256.GetMulticodec(), OffCurveP256())))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyMultibase");

    [Fact]
    public void FromJsonWebKey_RejectsOffCurveEcPoint()
    {
        var jwk = new JsonWebKey
        {
            Kty = "EC",
            Crv = "P-256",
            X = Base64UrlEncoder.Encode(OffCurveP256()[1..]),
            Y = Base64UrlEncoder.Encode(new byte[32]),
        };

        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(jwk))
            .Should().ThrowExactly<CryptographicException>();
    }

    [Fact]
    public void FromRaw_RejectsBlsIdentity()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, BlsG2Identity()))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyBytes");

    [Theory]
    [InlineData(95)]
    [InlineData(96)]
    public void FromMultikey_RejectsWrongLengthOrIdentityBlsKey(int length)
    {
        var keyBytes = BlsG2Identity()[..length];
        var multikey = Multibase.Encode(
            Multicodec.Prefix(Multicodec.Bls12381G2Pub, keyBytes), MultibaseEncoding.Base58Btc);

        FluentActions.Invoking(() => PublicKeyMaterial.FromMultikey(multikey))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyMultibase");
    }

    [Theory]
    [InlineData(95)]
    [InlineData(96)]
    public void FromJsonWebKey_RejectsWrongLengthOrIdentityBlsKey(int length)
    {
        var jwk = new JsonWebKey
        {
            Kty = "OKP",
            Crv = "BLS12381G2",
            X = Base64UrlEncoder.Encode(BlsG2Identity()[..length]),
        };

        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("jwk");
    }

    [Fact]
    public void AllFactories_KeepTheCanonicalG1FixtureKey()
    {
        var keyType = KeyType.Bls12381G1;
        var keyBytes = BlsFixtureKey(keyType);
        var multikey = Multikey.Encode(keyType.GetMulticodec(), keyBytes);

        AssertCanonicalBytes(keyType, keyBytes, multikey);
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.Bls12381G2)]
    public void AllFactories_KeepTheCanonicalW3cFixtureKey(KeyType keyType)
    {
        var multikey = keyType == KeyType.P256
            ? P256FixtureMultikey()
            : Fx.Json("w3c", "vc-di-bbs", "spec-examples", "bls12-381-g2-public-key-multikey.json")
                .GetProperty("publicKeyMultibase").GetString()!;
        Multikey.TryDecode(multikey, out _, out var keyBytes).Should().BeTrue();

        AssertCanonicalBytes(keyType, keyBytes!, multikey);
    }

    internal static byte[] BlsFixtureKey(KeyType keyType)
        => keyType == KeyType.Bls12381G1
            // BP1, the compressed G1 base point used by NetCrypto's BLS validation vectors.
            ? Convert.FromHexString("97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb")
            : Convert.FromHexString(Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json")
                .GetProperty("publicKeyHex").GetString()!);

    private static void AssertCanonicalBytes(KeyType keyType, byte[] keyBytes, string multikey)
    {
        var fromMultikey = PublicKeyMaterial.FromMultikey(multikey);
        var fromRaw = PublicKeyMaterial.FromRaw(keyType, keyBytes);
        var fromJwk = PublicKeyMaterial.FromJsonWebKey(JwkConverter.ToPublicJwk(keyType, keyBytes));

        foreach (var key in new[] { fromMultikey, fromRaw, fromJwk })
        {
            key.KeyType.Should().Be(keyType);
            key.KeyBytes.ToArray().Should().Equal(keyBytes);
            key.ToMultikey().Should().Be(multikey);
        }
    }

    private static byte[] OffCurveP256()
    {
        // There is no P-256 point with x = 1.
        var bytes = new byte[33];
        bytes[0] = 0x02;
        bytes[^1] = 0x01;
        return bytes;
    }

    private static byte[] BlsG2Identity()
    {
        var bytes = new byte[96];
        bytes[0] = 0xC0; // Compressed point at infinity.
        return bytes;
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-multibase")]
    [InlineData("zzzzzz")]
    [InlineData("uMTIz")] // base64url multibase, not base58-btc Multikey
    public void FromMultikey_RejectsMalformedValues(string value)
        => FluentActions.Invoking(() => PublicKeyMaterial.FromMultikey(value))
            .Should().Throw<ArgumentException>();

    [Theory]
    [InlineData(KeyType.Ed25519)]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    public void JsonWebKey_RoundTrips(KeyType keyType)
    {
        var original = PublicKeyMaterial.FromRaw(keyType, Fx.SeedKey(0x31, keyType).PublicKey);

        var roundTripped = PublicKeyMaterial.FromJsonWebKey(original.ToJsonWebKey());

        roundTripped.KeyType.Should().Be(keyType);
        roundTripped.KeyBytes.ToArray().Should().Equal(original.KeyBytes.ToArray());
    }

    [Fact]
    public void FromJsonWebKey_RejectsNullAndMalformed()
    {
        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(null!))
            .Should().Throw<ArgumentNullException>();
        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(new Microsoft.IdentityModel.Tokens.JsonWebKey()))
            .Should().Throw<ArgumentException>();
    }

    [Fact]
    public void KeyBytes_AreImmutableFromTheOutside()
    {
        var material = PublicKeyMaterial.FromRaw(KeyType.Ed25519, Fx.SeedKey(0x01).PublicKey);
        var before = material.KeyBytes.ToArray();

        // ReadOnlyMemory prevents direct mutation; mutating the source array used for
        // construction must not affect the stored copy either.
        var source = Fx.SeedKey(0x01).PublicKey;
        var fromSource = PublicKeyMaterial.FromRaw(KeyType.Ed25519, source);
        source[0] ^= 0xFF;

        fromSource.KeyBytes.ToArray().Should().Equal(before);
    }
}
