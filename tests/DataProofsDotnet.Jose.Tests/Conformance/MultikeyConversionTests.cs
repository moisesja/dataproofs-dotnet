using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Jose.Tests.Conformance;

public sealed class MultikeyConversionTests
{
    [Fact]
    public void FromMultikey_refuses_a_valid_bls_g1_key()
    {
        // Compressed BLS12-381 G1 base point BP1, also used by Core's validation tests.
        var publicKey = Convert.FromHexString(
            "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb");
        var multikey = Multikey.Encode(Multicodec.Bls12381G1Pub, publicKey);

        AssertBlsIsUnsupported(multikey);
    }

    [Fact]
    public void FromMultikey_refuses_a_valid_bls_g2_key()
    {
        using var fixture = Fixtures.LoadJson("w3c", "vc-di-bbs", "spec-examples", "bls12-381-g2-public-key-multikey.json");
        var multikey = fixture.RootElement.GetProperty("publicKeyMultibase").GetString()!;

        AssertBlsIsUnsupported(multikey);
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    public void FromMultikey_reports_wrong_width_ec_keys_as_malformed(KeyType keyType)
    {
        var publicKey = new DefaultKeyGenerator().Generate(keyType).PublicKey;
        var payload = Multicodec.Prefix(keyType.GetMulticodec(), publicKey.AsSpan()[..^1]);
        var multikey = Multibase.Encode(payload, MultibaseEncoding.Base58Btc, includePrefix: true);

        FluentActions.Invoking(() => JwkConversion.FromMultikey(multikey))
            .Should().ThrowExactly<MalformedJoseException>().WithMessage("*not a valid publicKeyMultibase*");
    }

    [Fact]
    public void Bls_multikeys_convert_to_a_jwk_through_core_as_documented()
    {
        using var fixture = Fixtures.LoadJson("w3c", "vc-di-bbs", "spec-examples", "bls12-381-g2-public-key-multikey.json");
        var g2 = fixture.RootElement.GetProperty("publicKeyMultibase").GetString()!;
        var g1 = Multikey.Encode(Multicodec.Bls12381G1Pub, Convert.FromHexString(
            "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"));

        foreach (var (multikey, curve) in new[] { (g1, "BLS12381G1"), (g2, "BLS12381G2") })
        {
            // The workaround the FromMultikey remarks, FR-15 and the changelog give.
            var key = PublicKeyMaterial.FromMultikey(multikey);
            var jwk = key.ToJsonWebKey();

            jwk.Kty.Should().Be("OKP");
            jwk.Crv.Should().Be(curve);
            Base64UrlEncoder.DecodeBytes(jwk.X).Should().Equal(key.KeyBytes.ToArray());
            PublicKeyMaterial.FromJsonWebKey(jwk).ToMultikey().Should().Be(multikey);
        }
    }

    [Fact]
    public void Jose_refuses_the_bls_jwks_core_returns()
    {
        using var fixture = Fixtures.LoadJson("w3c", "vc-di-bbs", "spec-examples", "bls12-381-g2-public-key-multikey.json");
        var g2 = fixture.RootElement.GetProperty("publicKeyMultibase").GetString()!;
        var g1 = Multikey.Encode(Multicodec.Bls12381G1Pub, Convert.FromHexString(
            "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb"));

        foreach (var multikey in new[] { g1, g2 })
        {
            var core = PublicKeyMaterial.FromMultikey(multikey).ToJsonWebKey();
            var jwk = new Jwk { Kty = core.Kty, Crv = core.Crv, X = core.X };

            FluentActions.Invoking(() => JwkConversion.ToMultikey(jwk)).Should().ThrowExactly<MalformedJoseException>();
            FluentActions.Invoking(() => JwkConversion.ExtractPublicKey(jwk)).Should().ThrowExactly<MalformedJoseException>();
        }
    }

    // Issue #93's table: each payload is framed correctly for its codec, and the key is invalid.
    [Theory]
    [InlineData(KeyType.P256, "02", 31, "01")]
    [InlineData(KeyType.P384, "02", 47, "01")]
    [InlineData(KeyType.P521, "02", 65, "03")]
    [InlineData(KeyType.Secp256k1, "02", 31, "05")]
    public void FromMultikey_reports_off_curve_ec_keys_as_malformed(KeyType keyType, string first, int zeros, string last)
    {
        var multikey = EncodeMultikey(keyType, Payload(first, zeros, last));
        Multikey.TryDecode(multikey, out _, out _).Should().BeTrue();

        FluentActions.Invoking(() => JwkConversion.FromMultikey(multikey))
            .Should().ThrowExactly<MalformedJoseException>().WithMessage("*invalid public key*")
            .Which.InnerException.Should().NotBeNull();
    }

    // ToMultikey, the reverse conversion: the point (1, 1) at full coordinate width is on none of these curves.
    [Theory]
    [InlineData("P-256", 32)]
    [InlineData("P-384", 48)]
    [InlineData("P-521", 66)]
    [InlineData("secp256k1", 32)]
    public void ToMultikey_reports_off_curve_ec_keys_as_malformed(string curve, int width)
    {
        var one = Base64UrlEncoder.Encode(Payload("", width - 1, "01"));
        var jwk = new Jwk { Kty = "EC", Crv = curve, X = one, Y = one };

        FluentActions.Invoking(() => JwkConversion.ToMultikey(jwk))
            .Should().ThrowExactly<MalformedJoseException>().WithMessage("JWK cannot be converted to Multikey*")
            .Which.InnerException.Should().NotBeNull();
    }

    [Theory]
    [InlineData("OKP", "Ed448")]
    [InlineData("EC", "P-999")]
    public void ToMultikey_reports_unsupported_jwks_as_malformed(string kty, string crv)
    {
        var coordinate = Base64UrlEncoder.Encode(new byte[32]);
        var jwk = new Jwk { Kty = kty, Crv = crv, X = coordinate, Y = kty == "EC" ? coordinate : null };

        FluentActions.Invoking(() => JwkConversion.ToMultikey(jwk))
            .Should().ThrowExactly<MalformedJoseException>().WithMessage("JWK cannot be converted to Multikey*")
            .Which.InnerException.Should().BeAssignableTo<ArgumentException>();
    }

    [Theory]
    [InlineData(KeyType.Bls12381G1, "c0", 47, "")] // G1 identity
    [InlineData(KeyType.Bls12381G2, "c0", 95, "")] // G2 identity
    [InlineData(KeyType.Bls12381G1, "80", 46, "04")] // on the curve, outside the subgroup
    [InlineData(KeyType.Bls12381G1, "80", 46, "01")] // off the curve
    public void FromMultikey_refuses_invalid_bls_keys(KeyType keyType, string first, int zeros, string last) =>
        AssertBlsIsUnsupported(EncodeMultikey(keyType, Payload(first, zeros, last)));

    [Fact]
    public void FromMultikey_preserves_argument_errors_for_missing_values()
    {
        FluentActions.Invoking(() => JwkConversion.FromMultikey(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("publicKeyMultibase");
        FluentActions.Invoking(() => JwkConversion.FromMultikey(string.Empty))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyMultibase");
    }

    private static byte[] Payload(string first, int zeros, string last) =>
        Convert.FromHexString(first + new string('0', zeros * 2) + last);

    private static string EncodeMultikey(KeyType keyType, byte[] publicKey) =>
        Multibase.Encode(Multicodec.Prefix(keyType.GetMulticodec(), publicKey), MultibaseEncoding.Base58Btc,
            includePrefix: true);

    private static void AssertBlsIsUnsupported(string multikey)
    {
        Multikey.TryDecode(multikey, out _, out _).Should().BeTrue();

        FluentActions.Invoking(() => JwkConversion.FromMultikey(multikey))
            .Should().ThrowExactly<MalformedJoseException>().WithMessage("*BLS12-381*PublicKeyMaterial*");
    }
}
