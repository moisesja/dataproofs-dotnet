using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

public class OkpJwkImportTests
{
    [Theory]
    [InlineData("Ed25519", 31)]
    [InlineData("Ed25519", 33)]
    [InlineData("Ed25519", 64)]
    [InlineData("X25519", 31)]
    [InlineData("X25519", 33)]
    [InlineData("X25519", 64)]
    public void FromJsonWebKey_RequiresTheCanonicalWidth(string curve, int length)
    {
        var jwk = new JsonWebKey
        {
            Kty = "OKP",
            Crv = curve,
            X = Base64UrlEncoder.Encode(new byte[length]),
        };

        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(jwk))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyJwk");
    }

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("X25519")]
    public void FromJsonWebKey_RejectsAnEmptyCoordinate(string curve)
    {
        var jwk = new JsonWebKey { Kty = "OKP", Crv = curve, X = "" };

        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(jwk))
            .Should().ThrowExactly<ArgumentException>();
    }

    [Theory]
    // RFC 8037 A.2 and A.6 public keys.
    [InlineData(KeyType.Ed25519, "Ed25519", "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")]
    [InlineData(KeyType.X25519, "X25519", "3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08")]
    public void FromJsonWebKey_PreservesTheCanonicalPublicKey(KeyType keyType, string curve, string x)
    {
        var jwk = new JsonWebKey { Kty = "OKP", Crv = curve, X = x };
        var expectedBytes = Base64UrlEncoder.DecodeBytes(x);

        var material = PublicKeyMaterial.FromJsonWebKey(jwk);

        material.KeyType.Should().Be(keyType);
        material.KeyBytes.ToArray().Should().Equal(expectedBytes);
        material.ToMultikey().Should().Be(PublicKeyMaterial.FromRaw(keyType, expectedBytes).ToMultikey());
        var exported = material.ToJsonWebKey();
        exported.Kty.Should().Be("OKP");
        exported.Crv.Should().Be(curve);
        exported.X.Should().Be(x);
    }
}
