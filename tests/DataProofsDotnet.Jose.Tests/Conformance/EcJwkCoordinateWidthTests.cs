using DataProofsDotnet.Jose.Signing;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Jose.Tests.Conformance;

/// <summary>
/// Issue #101: since NetCrypto 2.0.0, an EC JWK coordinate must be the curve's full width
/// (RFC 7518 §6.2.1.2–3: <c>x</c> and <c>y</c> "MUST be the full size of a coordinate for the
/// curve"). Every Jose JWK import goes through <see cref="JwkConversion.ExtractPublicKey"/>.
/// NetCrypto 1.9.1 read a coordinate written without its leading zero bytes as the same value;
/// these tests fail on 1.9.1 and pass on 2.0.0.
/// </summary>
public sealed class EcJwkCoordinateWidthTests
{
    // The P-256 key with private scalar 379; its JWK x starts with 0x00.
    private const string X = "AFVDiUrz0A7X10Cr29dclrBod7eH219w7qeLkKjXwAo";
    private const string Y = "u0yFo9jqKe-q-iRAaRLdhNWxTcMr9lbvbGvVil2UP5I";
    private const string Kid = "did:example:issuer#p256-leading-zero";

    private static Jwk FullWidth() => new() { Kty = "EC", Crv = "P-256", X = X, Y = Y, Kid = Kid };

    private static Jwk TrimmedX() => new() { Kty = "EC", Crv = "P-256", X = Base64Url.Encode(Base64Url.Decode(X)[1..]), Y = Y, Kid = Kid };

    private static KeyPair SigningKey()
    {
        var scalar = new byte[32];
        scalar[^2] = 0x01;
        scalar[^1] = 0x7B; // 379
        return new DefaultKeyGenerator().FromPrivateKey(KeyType.P256, scalar);
    }

    [Fact]
    public void TheFixture_IsTheSigningKeyWithALeadingZeroX()
    {
        using var key = SigningKey();
        var jwk = JwkConversion.ToPublicJwk(KeyType.P256, key.PublicKey);

        jwk.X.Should().Be(X);
        jwk.Y.Should().Be(Y);
        Base64Url.Decode(X)[0].Should().Be(0);
    }

    [Fact]
    public void ExtractPublicKey_TakesTheFullWidthJwk()
    {
        using var key = SigningKey();

        var (keyType, publicKey) = JwkConversion.ExtractPublicKey(FullWidth());

        keyType.Should().Be(KeyType.P256);
        publicKey.Should().Equal(key.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_RefusesAnXWithoutItsLeadingZeroByte()
        => FluentActions.Invoking(() => JwkConversion.ExtractPublicKey(TrimmedX()))
            .Should().Throw<ArgumentException>();

    [Fact]
    public void ToMultikey_RefusesAnXWithoutItsLeadingZeroByte()
        => FluentActions.Invoking(() => JwkConversion.ToMultikey(TrimmedX()))
            .Should().ThrowExactly<MalformedJoseException>();

    [Fact]
    public async Task AJws_VerifiesUnderTheFullWidthJwk_AndNotUnderTheTrimmedOne()
    {
        using var key = SigningKey();
        var signer = new JwsSigner(new KeyPairSigner(key, new DefaultCryptoProvider()), Kid);
        var compact = await JwsBuilder.BuildCompactAsync(Encoding.UTF8.GetBytes("""{"sub":"issue-101"}"""), signer);
        var crypto = new JoseCryptoProvider();

        JwsParser.ParseCompact(compact, _ => FullWidth(), crypto).SignatureAlgorithm.Should().Be(JoseAlgorithms.ES256);
        FluentActions.Invoking(() => JwsParser.ParseCompact(compact, _ => TrimmedX(), crypto))
            .Should().ThrowExactly<JoseCryptoException>();
    }
}
