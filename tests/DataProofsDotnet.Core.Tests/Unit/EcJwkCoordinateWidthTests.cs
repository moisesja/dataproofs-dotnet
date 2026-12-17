using System.Security.Cryptography;
using DataProofsDotnet;
using FluentAssertions;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

/// <summary>
/// Issue #101: NetCrypto 2.0.0 requires each EC JWK coordinate to be the curve's full width
/// (RFC 7518 §6.2.1.2–3: <c>x</c> and <c>y</c> "MUST be the full size of a coordinate for the
/// curve"). NetCrypto 1.9.1 read a coordinate written without its leading zero bytes, and a
/// <c>y</c> with an extra leading zero byte, as the same value, so such a JWK imported. The refusal
/// tests fail on 1.9.1 and pass on 2.0.0, except <see cref="AnXWithAnExtraLeadingZeroByte_IsRefused"/>,
/// which 1.9.1 refused too. The import tests and
/// <see cref="FullWidthCoordinatesOffTheCurve_AreStillACryptographicException"/> are controls that pass on
/// both.
/// </summary>
public class EcJwkCoordinateWidthTests
{
    // P-256 keys whose JWK coordinate starts with 0x00, from NetCrypto's ToPublicJwk for the
    // private scalars 379 (x) and 43 (y), and their compressed SEC1 public keys.
    private const string LeadingZeroX = "AFVDiUrz0A7X10Cr29dclrBod7eH219w7qeLkKjXwAo";
    private const string LeadingZeroXKeyY = "u0yFo9jqKe-q-iRAaRLdhNWxTcMr9lbvbGvVil2UP5I";
    private const string LeadingZeroXKeyCompressed = "02005543894AF3D00ED7D740ABDBD75C96B06877B787DB5F70EEA78B90A8D7C00A";
    private const string LeadingZeroYKeyX = "mGriUG8f8QTQQjCGHY9LSY9LxMbQCbMPdUTcEpuC0o0";
    private const string LeadingZeroY = "ADzMwKZGDgrjKKTZfTx7YdhvxiicGJ8lJREMRBuwfpc";
    private const string LeadingZeroYKeyCompressed = "03986AE2506F1FF104D04230861D8F4B498F4BC4C6D009B30F7544DC129B82D28D";

    private static JsonWebKey P256(string x, string y) => new() { Kty = "EC", Crv = "P-256", X = x, Y = y };

    // Re-encodes a base64url coordinate with its first byte removed (an encoder that drops
    // leading zero bytes) or with a zero byte added in front.
    private static string Trimmed(string coordinate) => Base64UrlEncoder.Encode(Base64UrlEncoder.DecodeBytes(coordinate)[1..]);

    private static string Padded(string coordinate) => Base64UrlEncoder.Encode([0, .. Base64UrlEncoder.DecodeBytes(coordinate)]);

    [Fact]
    public void TheFixtures_HaveALeadingZeroByte()
    {
        Base64UrlEncoder.DecodeBytes(LeadingZeroX).Should().HaveCount(32).And.StartWith([0]);
        Base64UrlEncoder.DecodeBytes(LeadingZeroY).Should().HaveCount(32).And.StartWith([0]);
        Base64UrlEncoder.DecodeBytes(Trimmed(LeadingZeroX)).Should().HaveCount(31);
    }

    [Theory]
    [InlineData(LeadingZeroX, LeadingZeroXKeyY, LeadingZeroXKeyCompressed)]
    [InlineData(LeadingZeroYKeyX, LeadingZeroY, LeadingZeroYKeyCompressed)]
    public void FullWidthCoordinates_Import(string x, string y, string compressedHex)
    {
        var material = PublicKeyMaterial.FromJsonWebKey(P256(x, y));

        material.KeyType.Should().Be(KeyType.P256);
        Convert.ToHexString(material.KeyBytes.Span).Should().Be(compressedHex);
    }

    [Fact]
    public void AnXWithoutItsLeadingZeroByte_IsRefused()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(P256(Trimmed(LeadingZeroX), LeadingZeroXKeyY)))
            .Should().ThrowExactly<ArgumentException>();

    [Fact]
    public void AYWithoutItsLeadingZeroByte_IsRefused()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(P256(LeadingZeroYKeyX, Trimmed(LeadingZeroY))))
            .Should().ThrowExactly<ArgumentException>();

    [Fact]
    public void AYWithAnExtraLeadingZeroByte_IsRefused()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(P256(LeadingZeroYKeyX, Padded(LeadingZeroY))))
            .Should().ThrowExactly<ArgumentException>();

    [Fact]
    public void AnXWithAnExtraLeadingZeroByte_IsRefused()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(P256(Padded(LeadingZeroYKeyX), LeadingZeroY)))
            .Should().ThrowExactly<ArgumentException>();

    [Fact]
    public void AnEmptyCoordinate_IsRefused()
        => FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(P256("", LeadingZeroY)))
            .Should().ThrowExactly<ArgumentException>();

    [Fact]
    public void FullWidthCoordinatesOffTheCurve_AreStillACryptographicException()
    {
        // The width check runs first; a full-width point that is not on the curve keeps its type.
        var notOnCurve = Base64UrlEncoder.Encode(new byte[32]);

        FluentActions.Invoking(() => PublicKeyMaterial.FromJsonWebKey(P256(LeadingZeroYKeyX, notOnCurve)))
            .Should().ThrowExactly<CryptographicException>();
    }
}
