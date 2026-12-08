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
        // The length check runs before NetCrypto copies the buffer, so no NetCrypto error is wrapped.
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw(keyType, new byte[length]))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyBytes")
            .WithMessage($"Invalid public key length {length} for key type {keyType}.*")
            .Which.InnerException.Should().BeNull();

    // Each compressed x gives a quadratic nonresidue in the corresponding curve equation.
    public static TheoryData<KeyType, int, byte> OffCurveEcInputs => new()
    {
        { KeyType.P256, 33, 1 },
        { KeyType.P384, 49, 1 },
        { KeyType.P521, 67, 3 },
        { KeyType.Secp256k1, 33, 5 },
    };

    [Theory]
    [MemberData(nameof(OffCurveEcInputs))]
    public void FromRaw_RejectsOffCurveEcPoint(KeyType keyType, int length, byte x)
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw(keyType, CompressedPoint(length, 0x02, x)))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyBytes")
            .WithInnerExceptionExactly<ArgumentException>().WithMessage("*not a valid point on the curve*");

    [Theory]
    [MemberData(nameof(OffCurveEcInputs))]
    public void FromMultikey_RejectsOffCurveEcPoint(KeyType keyType, int length, byte x)
        => FluentActions.Invoking(() => PublicKeyMaterial.FromMultikey(
                Multikey.Encode(keyType.GetMulticodec(), CompressedPoint(length, 0x02, x))))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyMultibase")
            .WithInnerExceptionExactly<ArgumentException>().WithMessage("*not a valid point on the curve*");

    [Fact]
    public void FromJsonWebKey_RejectsOffCurveEcPoint()
    {
        var jwk = new JsonWebKey
        {
            Kty = "EC",
            Crv = "P-256",
            X = Base64UrlEncoder.Encode(CompressedPoint(33, 0x02, 1)[1..]),
            Y = Base64UrlEncoder.Encode(new byte[32]),
        };

        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(jwk))
            .Should().ThrowExactly<CryptographicException>();
    }

    // NetCrypto v1.9.1 BlsPublicKeyValidationTests independently checks the curve
    // and subgroup properties of the G1 x=1/x=4 and G2 x=(0,0)/(0,2) fixtures.
    public static TheoryData<KeyType, int, byte, byte, string> InvalidBlsPoints => new()
    {
        { KeyType.Bls12381G1, 48, 0xC0, 0, "it is the identity point" },
        { KeyType.Bls12381G1, 48, 0x80, 1, "not a point on the curve" },
        { KeyType.Bls12381G1, 48, 0x80, 4, "the point is not in the prime-order subgroup" },
        { KeyType.Bls12381G2, 96, 0xC0, 0, "it is the identity point" },
        { KeyType.Bls12381G2, 96, 0x80, 0, "not a point on the curve" },
        { KeyType.Bls12381G2, 96, 0x80, 2, "the point is not in the prime-order subgroup" },
    };

    [Theory]
    [MemberData(nameof(InvalidBlsPoints))]
    public void FromRaw_RejectsInvalidBlsPoint(KeyType keyType, int length, byte flags, byte x, string reason)
        => FluentActions.Invoking(() => PublicKeyMaterial.FromRaw(keyType, CompressedPoint(length, flags, x)))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("keyBytes")
            .WithInnerExceptionExactly<ArgumentException>().WithMessage($"*{reason}*");

    [Theory]
    [MemberData(nameof(InvalidBlsPoints))]
    public void FromMultikey_RejectsInvalidBlsPoint(KeyType keyType, int length, byte flags, byte x, string reason)
        => FluentActions.Invoking(() => PublicKeyMaterial.FromMultikey(
                Multikey.Encode(keyType.GetMulticodec(), CompressedPoint(length, flags, x))))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyMultibase")
            .WithInnerExceptionExactly<ArgumentException>().WithMessage($"*{reason}*");

    [Fact]
    public void FromMultikey_RejectsWrongLengthBlsKey()
    {
        var keyBytes = CompressedPoint(95, 0xC0, 0);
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
            X = Base64UrlEncoder.Encode(CompressedPoint(length, 0xC0, 0)),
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

    [Theory]
    [InlineData(KeyType.P521, 66)]
    [InlineData(KeyType.Secp256k1, 32)]
    [InlineData(KeyType.X25519, 32)]
    public void AllFactories_KeepCanonicalGeneratedKey(KeyType keyType, int scalarLength)
    {
        var scalar = new byte[scalarLength];
        scalar[^1] = 1;
        using var key = new DefaultKeyGenerator().FromPrivateKey(keyType, scalar);
        var bytes = key.PublicKey;
        AssertCanonicalBytes(keyType, bytes, Multikey.Encode(keyType.GetMulticodec(), bytes));
    }

    private static byte[] CompressedPoint(int length, byte flags, byte x)
    {
        var bytes = new byte[length];
        bytes[0] = flags;
        bytes[^1] = x;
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
