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

    // RFC 8949 §3.2.3: the UTF-8 bytes of one scalar value cannot be spread between chunks.
    // Joined, C3 A9 would be "é"; split across two chunks, each chunk is invalid.
    private static readonly byte[] SplitScalarChunks = [0x7F, 0x61, 0xC3, 0x61, 0xA9, 0xFF];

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
                WriteIncompleteTextArray(writer);
            }) },
        { "protected ignored text inside an extension array", BuildWithHeaderEntry(true, writer =>
            {
                writer.WriteInt64(42);
                WriteIncompleteTextArray(writer);
            }) },
        { "ignored value of a text label", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteTextString("x");
                writer.WriteEncodedValue(IncompleteUtf8Text);
            }) },
        { "protected ignored value of a text label", BuildWithHeaderEntry(true, writer =>
            {
                writer.WriteTextString("x");
                writer.WriteEncodedValue(IncompleteUtf8Text);
            }) },
        { "text label split inside a scalar across chunks", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteEncodedValue(SplitScalarChunks);
                writer.WriteNull();
            }) },
        { "typ split inside a scalar across chunks", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteInt64(16);
                writer.WriteEncodedValue(SplitScalarChunks);
            }) },
        { "text label inside crit", BuildWithHeaderEntry(true, writer =>
            {
                writer.WriteInt64(2);
                WriteIncompleteTextArray(writer);
            }) },
        { "alg text", BuildWithProtectedAlg(writer => writer.WriteEncodedValue(IncompleteUtf8Text)) },
        { "alg with an array value", BuildWithProtectedAlg(WriteIncompleteTextArray) },
        { "typ text", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteInt64(16);
                writer.WriteEncodedValue(IncompleteUtf8Text);
            }) },
        { "content type with an array value", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteInt64(3);
                WriteIncompleteTextArray(writer);
            }) },
        { "kid with an array value", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteInt64(4);
                WriteIncompleteTextArray(writer);
            }) },
        { "typ with an array value", BuildWithHeaderEntry(false, writer =>
            {
                writer.WriteInt64(16);
                WriteIncompleteTextArray(writer);
            }) },
    };

    [Theory]
    [MemberData(nameof(InvalidHeaderText))]
    public void HeaderTextMustBeValidUtf8(string field, byte[] encoded)
    {
        CoseSign1VerificationResult result = CoseSign1.Verify(encoded, KeyType.Ed25519, PublicKeyFixture.PublicKey);

        result.Verified.Should().BeFalse(field);
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedMessage, field);
        Cwt.Verify(encoded, KeyType.Ed25519, PublicKeyFixture.PublicKey)
            .Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedMessage, field);
        VcCose.Verify(encoded, KeyType.Ed25519, PublicKeyFixture.PublicKey)
            .Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedMessage, field);
        Action decode = () => CoseSign1.Decode(encoded);
        decode.Should().Throw<CoseException>(field);
    }

    public static TheoryData<string, byte[]> InvalidClaimsCbor => new()
    {
        { "iss", [0xA1, 0x01, .. IncompleteUtf8Text] },
        { "sub", [0xA1, 0x02, .. IncompleteUtf8Text] },
        { "aud", [0xA1, 0x03, .. IncompleteUtf8Text] },
        { "iss split inside a scalar across indefinite-length chunks", [0xA1, 0x01, .. SplitScalarChunks] },
        { "text claim key split inside a scalar across chunks", [0xA1, .. SplitScalarChunks, 0xF6] },
        { "ignored unregistered integer claim value", [0xA1, 0x18, 0x2A, .. IncompleteUtf8Text] },
        { "ignored text claim key", [0xA1, .. IncompleteUtf8Text, 0xF6] },
        { "ignored value of a text claim key", [0xA1, 0x61, 0x78, .. IncompleteUtf8Text] },
        // RFC 8949 §3.3: 0xF8 followed by a byte below 0x20 is not well-formed.
        { "simple value 0 in the two-byte encoding", [0xA1, 0x18, 0x2A, 0xF8, 0x00] },
    };

    [Theory]
    [MemberData(nameof(InvalidClaimsCbor))]
    public void CwtClaimsMustBeValidCbor(string field, byte[] claims)
    {
        Action decode = () => Cwt.DecodeClaims(claims);

        decode.Should().Throw<CoseException>(field).WithMessage("Malformed CWT claims set:*");
    }

    [Theory]
    [MemberData(nameof(InvalidClaimsCbor))]
    public async Task SignedCwtWithInvalidClaimsCborIsMalformedClaims(string field, byte[] claims)
    {
        // The signature is valid, so verification reaches the claims reader.
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        byte[] encoded = await SignClaimsAsync(claims, keyPair);

        CwtVerificationResult result = Cwt.Verify(encoded, KeyType.Ed25519, keyPair.PublicKey);

        result.Verified.Should().BeFalse(field);
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedClaims, field);
    }

    [Fact]
    public async Task CwtChecksTheSignatureBeforeDecodingClaims()
    {
        KeyPair signingKey = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        KeyPair otherKey = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        byte[] encoded = await SignClaimsAsync([0xA1, 0x01, .. IncompleteUtf8Text], signingKey);

        CwtVerificationResult result = Cwt.Verify(encoded, KeyType.Ed25519, otherKey.PublicKey);

        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidSignature);
    }

    [Theory]
    // RFC 8949 §3.3: 0xF8 followed by a byte below 0x20 is not well-formed.
    [InlineData("simple value 0 in the two-byte encoding", false, new byte[] { 0xF8, 0x00 })]
    [InlineData("simple value 0 in the two-byte encoding", true, new byte[] { 0xF8, 0x00 })]
    // {0: null, 0: null} inside an ignored extension header.
    [InlineData("duplicate encoded keys in a nested map", false, new byte[] { 0xA2, 0x00, 0xF6, 0x00, 0xF6 })]
    [InlineData("duplicate encoded keys in a nested map", true, new byte[] { 0xA2, 0x00, 0xF6, 0x00, 0xF6 })]
    public void IgnoredHeaderValuesMustBeStrictCbor(string field, bool isProtected, byte[] value)
    {
        byte[] encoded = BuildWithHeaderEntry(isProtected, writer =>
        {
            writer.WriteInt64(42);
            writer.WriteEncodedValue(value);
        });

        CoseSign1.Verify(encoded, KeyType.Ed25519, PublicKeyFixture.PublicKey)
            .Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedMessage, field);
        Action decode = () => CoseSign1.Decode(encoded);
        decode.Should().Throw<CoseException>(field);
    }

    private static Task<byte[]> SignClaimsAsync(byte[] claims, KeyPair keyPair) =>
        CoseSign1.SignAsync(
            claims, new KeyPairSigner(keyPair, TestCose.Crypto), new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa });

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
        WriteChunkedText(claims, "x-", "claim"); // ignored text claim key in valid chunks
        claims.WriteNull();
        claims.WriteEncodedValue([0x18, 0x01]); // issuer key in a non-shortest integer representation
        claims.WriteStartIndefiniteLengthTextString(); // valid chunks split at a scalar boundary
        claims.WriteTextString("https://issuer.");
        claims.WriteTextString("example");
        claims.WriteEndIndefiniteLengthTextString();
        claims.WriteEndMap();

        CwtClaims decoded = Cwt.DecodeClaims(claims.Encode());

        decoded.Subject.Should().Be(subject);
        decoded.Issuer.Should().Be("https://issuer.example");
    }

    [Fact]
    public void CoseAcceptsValidNoncanonicalHeadersWithRichUtf8AndOpaquePayload()
    {
        string contentType = $"application/x-grüße-{(char)0xFFFD}";
        string type = "application/東京+cose";
        byte[] opaquePayload = [0xC2];
        byte[] encoded = TestCose.BuildSign1(
            writer =>
            {
                writer.WriteStartMap(null);
                writer.WriteInt64(3);
                writer.WriteTextString(contentType);
                writer.WriteEncodedValue([0x18, 0x01]); // alg label in a non-shortest integer representation
                writer.WriteInt64(-8);
                writer.WriteEndMap();
            },
            writer =>
            {
                writer.WriteStartMap(null);
                writer.WriteInt64(4);
                writer.WriteByteString("fixture-key"u8);
                writer.WriteInt64(16);
                writer.WriteTextString(type);
                writer.WriteEndMap();
            },
            opaquePayload,
            []);

        CoseSign1Message decoded = CoseSign1.Decode(encoded);

        decoded.IsTagged.Should().BeTrue();
        decoded.Algorithm.Should().Be(CoseAlgorithm.EdDsa);
        decoded.ContentType.Should().Be(contentType);
        decoded.Type.Should().Be(type);
        decoded.KeyId!.Value.ToArray().Should().Equal("fixture-key"u8.ToArray());
        decoded.Payload!.Value.ToArray().Should().Equal(opaquePayload);
    }

    [Fact]
    public void CoseAcceptsChunkedTextAndByteStringsInHeaders()
    {
        byte[] encoded = TestCose.BuildSign1(
            writer =>
            {
                writer.WriteStartMap(3);
                writer.WriteInt64(1);
                writer.WriteInt64(-8);
                writer.WriteInt64(3);
                WriteChunkedText(writer, "application/", "cbor");
                WriteChunkedText(writer, "x-", "protected"); // ignored text label
                writer.WriteNull();
                writer.WriteEndMap();
            },
            writer =>
            {
                writer.WriteStartMap(3);
                writer.WriteInt64(4);
                writer.WriteStartIndefiniteLengthByteString();
                writer.WriteByteString("fixture-"u8);
                writer.WriteByteString("key"u8);
                writer.WriteEndIndefiniteLengthByteString();
                writer.WriteInt64(16);
                WriteChunkedText(writer, "application/", "cose");
                WriteChunkedText(writer, "x-", "unprotected"); // ignored text label
                writer.WriteNull();
                writer.WriteEndMap();
            },
            [0x01],
            []);

        CoseSign1Message decoded = CoseSign1.Decode(encoded);

        decoded.ContentType.Should().Be("application/cbor");
        decoded.Type.Should().Be("application/cose");
        decoded.KeyId!.Value.ToArray().Should().Equal("fixture-key"u8.ToArray());
    }

    [Fact]
    public async Task VcCoseVerifiesChunkedTypAndContentType()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        byte[] encoded = await TestCose.SignSign1Async(
            new KeyPairSigner(keyPair, TestCose.Crypto),
            writer =>
            {
                writer.WriteStartMap(3);
                writer.WriteInt64(1);
                writer.WriteInt64(-8);
                writer.WriteInt64(3);
                WriteChunkedText(writer, "application/", "vc");
                writer.WriteInt64(16);
                WriteChunkedText(writer, "application/", "vc+cose");
                writer.WriteEndMap();
            },
            null,
            "{}"u8.ToArray());

        VcCose.Verify(encoded, KeyType.Ed25519, keyPair.PublicKey).Verified.Should().BeTrue();
    }

    public static TheoryData<string, Action<CborWriter, Action<CborWriter>>> TextPositions => new()
    {
        { "alg text", (writer, writeText) =>
            {
                writer.WriteStartMap(1);
                writer.WriteInt64(1);
                writeText(writer);
                writer.WriteEndMap();
            } },
        { "crit text label", (writer, writeText) =>
            {
                writer.WriteStartMap(3);
                writer.WriteInt64(1);
                writer.WriteInt64(-8);
                writer.WriteInt64(2);
                writer.WriteStartArray(1);
                writeText(writer);
                writer.WriteEndArray();
                writeText(writer);
                writer.WriteNull();
                writer.WriteEndMap();
            } },
    };

    [Theory]
    [MemberData(nameof(TextPositions))]
    public void ChunkedHeaderTextIsReadLikeDefiniteText(string position, Action<CborWriter, Action<CborWriter>> writeProtectedMap)
    {
        byte[] definite = TestCose.BuildSign1(writer => writeProtectedMap(writer, w => w.WriteTextString("x-text")), null, [], []);
        byte[] chunked = TestCose.BuildSign1(writer => writeProtectedMap(writer, w => WriteChunkedText(w, "x-", "text")), null, [], []);

        CoseVerificationFailure expected = CoseSign1.Verify(definite, KeyType.Ed25519, PublicKeyFixture.PublicKey).Failure!;
        CoseVerificationFailure actual = CoseSign1.Verify(chunked, KeyType.Ed25519, PublicKeyFixture.PublicKey).Failure!;

        actual.Code.Should().Be(expected.Code, position);
        actual.Message.Should().Be(expected.Message, position);
    }

    private static void WriteChunkedText(CborWriter writer, string first, string second)
    {
        writer.WriteStartIndefiniteLengthTextString();
        writer.WriteTextString(first);
        writer.WriteTextString(second);
        writer.WriteEndIndefiniteLengthTextString();
    }

    private static void WriteIncompleteTextLabel(CborWriter writer)
    {
        writer.WriteEncodedValue(IncompleteUtf8Text);
        writer.WriteNull();
    }

    private static void WriteIncompleteTextArray(CborWriter writer)
    {
        writer.WriteStartArray(1);
        writer.WriteEncodedValue(IncompleteUtf8Text);
        writer.WriteEndArray();
    }

    // The protected header holds only alg, so no other entry can fail first.
    private static byte[] BuildWithProtectedAlg(Action<CborWriter> writeAlgValue) => TestCose.BuildSign1(
        writer =>
        {
            writer.WriteStartMap(1);
            writer.WriteInt64(1);
            writeAlgValue(writer);
            writer.WriteEndMap();
        },
        null,
        [],
        []);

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
