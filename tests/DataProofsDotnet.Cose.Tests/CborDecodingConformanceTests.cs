using System.Formats.Cbor;
using DataProofsDotnet.Cose.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Cose.Tests;

public sealed class CborDecodingConformanceTests
{
    private static readonly KeyPair PublicKeyFixture = TestCose.KeyGenerator.Generate(KeyType.Ed25519);

    // The CBOR item has its advertised length. The UTF-8 scalar inside it lacks its final byte.
    private static readonly byte[] IncompleteUtf8Text = [0x61, 0xC2];

    public static TheoryData<string, byte[]> InvalidHeaderText => new()
    {
        { "protected content type", BuildWithHeaderEntry(true, writer =>
            {
                writer.WriteInt64(3);
                writer.WriteEncodedValue(IncompleteUtf8Text);
            }) },
        { "protected text label", BuildWithHeaderEntry(true, WriteIncompleteTextLabel) },
        { "unprotected text label", BuildWithHeaderEntry(false, WriteIncompleteTextLabel) },
        { "ignored text inside an extension array", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteInt64(42);
                writer.WriteStartArray(1);
                writer.WriteEncodedValue(IncompleteUtf8Text);
                writer.WriteEndArray();
            }) },
    };

    [Theory]
    [MemberData(nameof(InvalidHeaderText))]
    public void HeaderTextMustBeValidUtf8(string field, byte[] encoded)
    {
        CoseSign1VerificationResult result = CoseSign1.Verify(encoded, KeyType.Ed25519, PublicKeyFixture.PublicKey);

        result.Verified.Should().BeFalse(field);
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedMessage, field);
        Action decode = () => CoseSign1.Decode(encoded);
        decode.Should().Throw<CoseException>(field);
    }

    [Theory]
    [InlineData(1)] // iss
    [InlineData(2)] // sub
    [InlineData(3)] // aud
    public void RegisteredCwtTextClaimsMustBeValidUtf8(byte claimKey)
    {
        byte[] claims = ClaimsWithIncompleteText(claimKey);

        Action decode = () => Cwt.DecodeClaims(claims);

        decode.Should().Throw<CoseException>().WithMessage("Malformed CWT claims set:*");
    }

    [Theory]
    [InlineData(1)] // iss
    [InlineData(2)] // sub
    [InlineData(3)] // aud
    public async Task SignedCwtWithInvalidUtf8TextClaimIsMalformedClaims(byte claimKey)
    {
        // The signature is valid, so verification reaches the claims reader.
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] encoded = await CoseSign1.SignAsync(
            ClaimsWithIncompleteText(claimKey), signer, new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa });

        CwtVerificationResult result = Cwt.Verify(encoded, KeyType.Ed25519, keyPair.PublicKey);

        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedClaims);
    }

    private static byte[] ClaimsWithIncompleteText(byte claimKey) => [0xA1, claimKey, .. IncompleteUtf8Text];

    [Fact]
    public void CwtRejectsDuplicateEncodedMapKeys()
    {
        var claims = new CborWriter(CborConformanceMode.Lax);
        claims.WriteStartMap(2);
        claims.WriteInt64(42);
        claims.WriteNull();
        claims.WriteInt64(42);
        claims.WriteNull();
        claims.WriteEndMap();

        Action decode = () => Cwt.DecodeClaims(claims.Encode());

        decode.Should().Throw<CoseException>().WithMessage("Malformed CWT claims set:*");
    }

    [Fact]
    public void CwtAcceptsValidNoncanonicalMapWithRichUtf8()
    {
        string subject = $"Grüße {(char)0xFFFD} 東京";
        var claims = new CborWriter(CborConformanceMode.Lax);
        claims.WriteStartMap(null);
        claims.WriteInt64(2);
        claims.WriteTextString(subject);
        claims.WriteEncodedValue([0x18, 0x01]); // issuer key in a non-shortest integer representation
        claims.WriteTextString("https://issuer.example");
        claims.WriteEndMap();

        CwtClaims decoded = Cwt.DecodeClaims(claims.Encode());

        decoded.Subject.Should().Be(subject);
        decoded.Issuer.Should().Be("https://issuer.example");
    }

    [Fact]
    public void CoseAcceptsValidNoncanonicalHeadersAndOpaquePayload()
    {
        byte[] opaquePayload = [0xC2];
        byte[] encoded = TestCose.BuildSign1(
            writer =>
            {
                writer.WriteStartMap(null);
                writer.WriteInt64(3);
                writer.WriteTextString("application/octet-stream");
                writer.WriteEncodedValue([0x18, 0x01]); // alg label in a non-shortest integer representation
                writer.WriteInt64(-8);
                writer.WriteEndMap();
            },
            writer =>
            {
                writer.WriteStartMap(null);
                writer.WriteInt64(4);
                writer.WriteByteString("fixture-key"u8);
                writer.WriteEndMap();
            },
            opaquePayload,
            []);

        CoseSign1Message decoded = CoseSign1.Decode(encoded);

        decoded.IsTagged.Should().BeTrue();
        decoded.Algorithm.Should().Be(CoseAlgorithm.EdDsa);
        decoded.ContentType.Should().Be("application/octet-stream");
        decoded.KeyId!.Value.ToArray().Should().Equal("fixture-key"u8.ToArray());
        decoded.Payload!.Value.ToArray().Should().Equal(opaquePayload);
    }

    private static void WriteIncompleteTextLabel(CborWriter writer)
    {
        writer.WriteEncodedValue(IncompleteUtf8Text);
        writer.WriteNull();
    }

    private static byte[] BuildWithHeaderEntry(bool isProtected, Action<CborWriter> writeEntry)
    {
        void WriteMapEntry(CborWriter writer)
        {
            writer.WriteStartMap(isProtected ? 2 : 1);
            if (isProtected)
            {
                writer.WriteInt64(1);
                writer.WriteInt64(-8);
            }

            writeEntry(writer);
            writer.WriteEndMap();
        }

        return TestCose.BuildSign1(
            isProtected ? WriteMapEntry : TestCose.ProtectedAlg(-8),
            isProtected ? null : WriteMapEntry,
            [],
            []);
    }
}
