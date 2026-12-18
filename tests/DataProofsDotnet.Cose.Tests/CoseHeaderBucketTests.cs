using System.Formats.Cbor;
using DataProofsDotnet.Cose.Internal;
using DataProofsDotnet.Cose.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Cose.Tests;

/// <summary>
/// FR-19: header parameters whose bucket verification checks. The algorithm (alg, label 1) is
/// taken only from the protected header bucket (RFC 9052 §3.1: "This header parameter MUST be
/// authenticated where the ability to do so exists"), and typ (label 16) is refused in the
/// unprotected bucket (RFC 9596 §2: "The 'typ' parameter MUST NOT be present in unprotected
/// headers"). Every message here carries a valid signature over its own Sig_structure (RFC 9052
/// §4.4), so a failure can only come from header processing. The main refused shapes have a
/// control that carries the same other headers, key and payload with alg in the protected bucket,
/// and verifies. All three verify entry points are covered: <see cref="CoseSign1.Verify"/>,
/// <see cref="Cwt.Verify"/> and <see cref="VcCose.Verify"/>.
/// </summary>
public sealed class CoseHeaderBucketTests
{
    public enum EntryPoint
    {
        CoseSign1,
        Cwt,
        VcCose,
    }

    /// <summary>The CBOR tags around the COSE_Sign1 structure.</summary>
    public enum TagForm
    {
        /// <summary>COSE_Sign1 tag 18; a CWT also gets the CWT tag 61 around it.</summary>
        Tagged,

        /// <summary>COSE_Sign1 tag 18 only (for a CWT, without the CWT tag).</summary>
        Sign1TagOnly,

        /// <summary>No tag (RFC 9052 §2, RFC 8392 §6 allow an untagged message).</summary>
        Untagged,
    }

    /// <summary>The protected bucket a message carries besides alg.</summary>
    public enum ProtectedShape
    {
        /// <summary>No other protected parameter; empty, it is encoded as a zero-length byte string <c>h''</c>.</summary>
        EmptyZeroLength,

        /// <summary>No other protected parameter; empty, it is encoded as an empty map in a byte string, <c>h'a0'</c>.</summary>
        EmptyMap,

        /// <summary>Other protected parameters: the entry point's content type and typ headers.</summary>
        OtherParameters,
    }

    private const long AlgLabel = 1;
    private const long ContentTypeLabel = 3;
    private const long KidLabel = 4;
    private const long TypLabel = 16;

    private static readonly byte[] KeyId = "11"u8.ToArray();

    private static readonly KeyPair EdKey = TestCose.KeyGenerator.Generate(KeyType.Ed25519);

    // ----- alg only in the unprotected bucket -----

    public static TheoryData<EntryPoint, ProtectedShape, CoseVerificationErrorCode> UnprotectedAlgorithmCases => new()
    {
        { EntryPoint.CoseSign1, ProtectedShape.EmptyZeroLength, CoseVerificationErrorCode.MissingAlgorithm },
        { EntryPoint.CoseSign1, ProtectedShape.EmptyMap, CoseVerificationErrorCode.MissingAlgorithm },
        { EntryPoint.CoseSign1, ProtectedShape.OtherParameters, CoseVerificationErrorCode.MissingAlgorithm },
        { EntryPoint.Cwt, ProtectedShape.EmptyZeroLength, CoseVerificationErrorCode.MissingAlgorithm },
        { EntryPoint.Cwt, ProtectedShape.EmptyMap, CoseVerificationErrorCode.MissingAlgorithm },
        { EntryPoint.Cwt, ProtectedShape.OtherParameters, CoseVerificationErrorCode.MissingAlgorithm },

        // VC-JOSE-COSE checks the protected typ and content type first, so an empty protected
        // bucket fails there; with both present, the unprotected alg is what fails.
        { EntryPoint.VcCose, ProtectedShape.EmptyZeroLength, CoseVerificationErrorCode.InvalidType },
        { EntryPoint.VcCose, ProtectedShape.EmptyMap, CoseVerificationErrorCode.InvalidType },
        { EntryPoint.VcCose, ProtectedShape.OtherParameters, CoseVerificationErrorCode.MissingAlgorithm },
    };

    [Theory]
    [MemberData(nameof(UnprotectedAlgorithmCases))]
    public async Task AlgorithmOnlyInUnprotectedBucketFailsVerification(
        EntryPoint entryPoint,
        ProtectedShape shape,
        CoseVerificationErrorCode expected)
    {
        byte[] protectedBytes = EncodeProtected(entryPoint, shape, algorithm: null);
        byte[] message = await SignAsync(entryPoint, EdKey, protectedBytes, UnprotectedAlgAndKid((long)CoseAlgorithm.EdDsa));

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeFalse();
        failure!.Code.Should().Be(expected);
        if (expected == CoseVerificationErrorCode.MissingAlgorithm)
        {
            failure.Message.Should().Contain("unprotected bucket").And.Contain("RFC 9052 §3.1");
        }
    }

    public static TheoryData<EntryPoint, TagForm> TagForms => new()
    {
        { EntryPoint.CoseSign1, TagForm.Untagged },
        { EntryPoint.Cwt, TagForm.Sign1TagOnly },
        { EntryPoint.Cwt, TagForm.Untagged },
        { EntryPoint.VcCose, TagForm.Untagged },
    };

    /// <summary>The rule holds for every tag form each entry point accepts, with a verifying control.</summary>
    [Theory]
    [MemberData(nameof(TagForms))]
    public async Task AlgorithmOnlyInUnprotectedBucketFailsVerificationInEveryTagForm(EntryPoint entryPoint, TagForm tagForm)
    {
        byte[] refusedProtected = EncodeProtected(entryPoint, ProtectedShape.OtherParameters, algorithm: null);
        byte[] controlProtected = EncodeProtected(entryPoint, ProtectedShape.OtherParameters, (long)CoseAlgorithm.EdDsa);
        byte[] refused = await SignAsync(entryPoint, EdKey, refusedProtected, UnprotectedAlgAndKid((long)CoseAlgorithm.EdDsa), tagForm: tagForm);
        byte[] control = await SignAsync(entryPoint, EdKey, controlProtected, KidOnly(), tagForm: tagForm);

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, refused, KeyType.Ed25519, EdKey.PublicKey);
        verified.Should().BeFalse();
        failure!.Code.Should().Be(CoseVerificationErrorCode.MissingAlgorithm);
        (bool controlVerified, CoseVerificationFailure? controlFailure) = Verify(entryPoint, control, KeyType.Ed25519, EdKey.PublicKey);
        controlVerified.Should().BeTrue(controlFailure?.Message);
    }

    /// <summary>
    /// A detached payload (nil in the message, supplied through
    /// <see cref="CoseSign1VerifyOptions.DetachedPayload"/>) does not change the rule.
    /// </summary>
    [Fact]
    public async Task UnprotectedAlgorithmIsRefusedWithADetachedPayload()
    {
        var options = new CoseSign1VerifyOptions { DetachedPayload = Payload(EntryPoint.CoseSign1) };
        byte[] refused = await SignAsync(EntryPoint.CoseSign1, EdKey, [], UnprotectedAlgAndKid((long)CoseAlgorithm.EdDsa), detachedPayload: true);
        byte[] control = await SignAsync(EntryPoint.CoseSign1, EdKey, ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa)), KidOnly(), detachedPayload: true);

        CoseSign1VerificationResult result = CoseSign1.Verify(refused, KeyType.Ed25519, EdKey.PublicKey, options);
        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MissingAlgorithm);
        CoseSign1VerificationResult controlResult = CoseSign1.Verify(control, KeyType.Ed25519, EdKey.PublicKey, options);
        controlResult.Verified.Should().BeTrue(controlResult.Failure?.Message);
    }

    public static TheoryData<EntryPoint, ProtectedShape> ProtectedAlgorithmControls => new()
    {
        { EntryPoint.CoseSign1, ProtectedShape.EmptyZeroLength },
        { EntryPoint.CoseSign1, ProtectedShape.OtherParameters },
        { EntryPoint.Cwt, ProtectedShape.EmptyZeroLength },
        { EntryPoint.Cwt, ProtectedShape.OtherParameters },
        { EntryPoint.VcCose, ProtectedShape.OtherParameters },
    };

    /// <summary>
    /// The controls for the main refused shapes: the same other headers, key and payload, with alg
    /// moved into the protected bucket (an otherwise empty bucket becomes <c>{1: alg}</c>).
    /// </summary>
    [Theory]
    [MemberData(nameof(ProtectedAlgorithmControls))]
    public async Task AlgorithmInProtectedBucketVerifies(EntryPoint entryPoint, ProtectedShape shape)
    {
        byte[] protectedBytes = EncodeProtected(entryPoint, shape, (long)CoseAlgorithm.EdDsa);
        byte[] message = await SignAsync(entryPoint, EdKey, protectedBytes, KidOnly());

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeTrue(failure?.Message);
    }

    public static TheoryData<CoseAlgorithm, KeyType> Algorithms => new()
    {
        { CoseAlgorithm.EdDsa, KeyType.Ed25519 },
        { CoseAlgorithm.ES256, KeyType.P256 },
        { CoseAlgorithm.ES384, KeyType.P384 },
        { CoseAlgorithm.ES256K, KeyType.Secp256k1 },
    };

    /// <summary>The rule does not depend on the algorithm: each supported one, unprotected, is refused; protected, it verifies.</summary>
    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task EverySupportedAlgorithmIsTakenOnlyFromTheProtectedBucket(CoseAlgorithm algorithm, KeyType keyType)
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(keyType);

        byte[] unprotectedAlg = await SignAsync(EntryPoint.CoseSign1, keyPair, [], UnprotectedAlgAndKid((long)algorithm));
        byte[] protectedAlg = await SignAsync(EntryPoint.CoseSign1, keyPair, ProtectedMap((AlgLabel, (long)algorithm)), KidOnly());

        CoseSign1VerificationResult refused = CoseSign1.Verify(unprotectedAlg, keyType, keyPair.PublicKey);
        refused.Verified.Should().BeFalse();
        refused.Failure!.Code.Should().Be(CoseVerificationErrorCode.MissingAlgorithm);
        CoseSign1VerificationResult control = CoseSign1.Verify(protectedAlg, keyType, keyPair.PublicKey);
        control.Verified.Should().BeTrue(control.Failure?.Message);
    }

    /// <summary>
    /// Where alg is carried is checked before what it says: an unprotected alg that decodes is
    /// refused as missing whatever its value, including values that would otherwise be unsupported.
    /// </summary>
    [Theory]
    [InlineData("unsigned integer")]
    [InlineData("unregistered integer")]
    [InlineData("text string")]
    [InlineData("floating-point value")]
    public async Task UnprotectedAlgorithmIsRefusedWhateverItsValue(string valueKind)
    {
        Action<CborWriter> writeValue = valueKind switch
        {
            "unsigned integer" => writer => writer.WriteInt64(1),
            "unregistered integer" => writer => writer.WriteInt64(-999),
            "text string" => writer => writer.WriteTextString("EdDSA"),
            _ => writer => writer.WriteDouble(1.5),
        };

        byte[] message = await SignAsync(EntryPoint.CoseSign1, EdKey, [], writer =>
        {
            writer.WriteStartMap(1);
            writer.WriteInt64(AlgLabel);
            writeValue(writer);
            writer.WriteEndMap();
        });

        CoseSign1VerificationResult result = CoseSign1.Verify(message, KeyType.Ed25519, EdKey.PublicKey);
        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MissingAlgorithm);
    }

    /// <summary>
    /// An empty protected bucket, in either encoding RFC 9052 §3 allows, holds no alg, so the
    /// message fails with MissingAlgorithm whether the unprotected bucket is empty or holds a kid.
    /// </summary>
    [Theory]
    [InlineData(EntryPoint.CoseSign1, ProtectedShape.EmptyZeroLength, false)]
    [InlineData(EntryPoint.CoseSign1, ProtectedShape.EmptyMap, false)]
    [InlineData(EntryPoint.CoseSign1, ProtectedShape.EmptyZeroLength, true)]
    [InlineData(EntryPoint.CoseSign1, ProtectedShape.EmptyMap, true)]
    [InlineData(EntryPoint.Cwt, ProtectedShape.EmptyZeroLength, false)]
    [InlineData(EntryPoint.Cwt, ProtectedShape.EmptyMap, false)]
    [InlineData(EntryPoint.Cwt, ProtectedShape.EmptyZeroLength, true)]
    [InlineData(EntryPoint.Cwt, ProtectedShape.EmptyMap, true)]
    public async Task EmptyProtectedBucketWithoutAlgorithmFailsVerification(EntryPoint entryPoint, ProtectedShape shape, bool withKid)
    {
        byte[] protectedBytes = EncodeProtected(entryPoint, shape, algorithm: null);
        byte[] message = await SignAsync(entryPoint, EdKey, protectedBytes, withKid ? KidOnly() : EmptyMap());

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeFalse();
        failure!.Code.Should().Be(CoseVerificationErrorCode.MissingAlgorithm);
    }

    /// <summary>
    /// RFC 9052 §3.1 lets an application authenticate alg through externally supplied data
    /// (§4.3). This library cannot tell what the external data covers, so an unprotected alg is
    /// refused even when the external data carries it; the same message with alg protected
    /// verifies with the same external data.
    /// </summary>
    [Fact]
    public async Task UnprotectedAlgorithmIsRefusedEvenWithExternalData()
    {
        byte[] externalData = ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa)); // h'a10127', {1: -8}
        var options = new CoseSign1VerifyOptions { ExternalData = externalData };
        byte[] unprotectedAlg = await SignAsync(EntryPoint.CoseSign1, EdKey, [], UnprotectedAlgAndKid((long)CoseAlgorithm.EdDsa), externalData);
        byte[] protectedAlg = await SignAsync(EntryPoint.CoseSign1, EdKey, ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa)), KidOnly(), externalData);

        CoseSign1VerificationResult refused = CoseSign1.Verify(unprotectedAlg, KeyType.Ed25519, EdKey.PublicKey, options);
        refused.Verified.Should().BeFalse();
        refused.Failure!.Code.Should().Be(CoseVerificationErrorCode.MissingAlgorithm);
        CoseSign1VerificationResult control = CoseSign1.Verify(protectedAlg, KeyType.Ed25519, EdKey.PublicKey, options);
        control.Verified.Should().BeTrue(control.Failure?.Message);
    }

    /// <summary>
    /// VC-JOSE-COSE checks the protected typ, then the protected content type, before the bucket
    /// check on alg: with typ protected and no content type, the content type failure is reported.
    /// </summary>
    [Fact]
    public async Task VcCoseChecksTheContentTypeBeforeTheAlgorithmBucket()
    {
        byte[] protectedBytes = ProtectedMap((TypLabel, VcCose.EnvelopeType));
        byte[] message = await SignAsync(EntryPoint.VcCose, EdKey, protectedBytes, UnprotectedAlgAndKid((long)CoseAlgorithm.EdDsa));

        CoseSign1VerificationResult result = VcCose.Verify(message, KeyType.Ed25519, EdKey.PublicKey);

        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidContentType);
    }

    // ----- check order: the crit (2) checks come first -----

    public static TheoryData<EntryPoint, string, CoseVerificationErrorCode> CriticalHeaderCases => new()
    {
        { EntryPoint.CoseSign1, "crit lists alg, which is not protected", CoseVerificationErrorCode.MalformedMessage },
        { EntryPoint.CoseSign1, "crit lists an unknown label", CoseVerificationErrorCode.UnknownCriticalHeader },
        { EntryPoint.Cwt, "crit lists alg, which is not protected", CoseVerificationErrorCode.MalformedMessage },
        { EntryPoint.Cwt, "crit lists an unknown label", CoseVerificationErrorCode.UnknownCriticalHeader },
        { EntryPoint.VcCose, "crit lists alg, which is not protected", CoseVerificationErrorCode.MalformedMessage },
        { EntryPoint.VcCose, "crit lists an unknown label", CoseVerificationErrorCode.UnknownCriticalHeader },
    };

    /// <summary>
    /// The crit (2) checks of RFC 9052 §3.1 run before the bucket check on alg, so a message that
    /// fails both reports the crit failure, at every entry point.
    /// </summary>
    [Theory]
    [MemberData(nameof(CriticalHeaderCases))]
    public async Task CriticalHeaderChecksPrecedeTheAlgorithmBucketCheck(EntryPoint entryPoint, string critCase, CoseVerificationErrorCode expected)
    {
        long critLabel = critCase.Contains("unknown", StringComparison.Ordinal) ? 99 : AlgLabel;
        (long Label, object Value)[] others = OtherProtectedParameters(entryPoint);
        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(1 + others.Length + (critLabel == AlgLabel ? 0 : 1));
        writer.WriteInt64(2); // crit
        writer.WriteStartArray(1);
        writer.WriteInt64(critLabel);
        writer.WriteEndArray();
        if (critLabel != AlgLabel)
        {
            writer.WriteInt64(critLabel); // the listed label is present in the protected bucket
            writer.WriteInt64(0);
        }

        foreach ((long label, object value) in others)
        {
            writer.WriteInt64(label);
            writer.WriteTextString((string)value);
        }

        writer.WriteEndMap();
        byte[] message = await SignAsync(entryPoint, EdKey, writer.Encode(), UnprotectedAlgAndKid((long)CoseAlgorithm.EdDsa));

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeFalse();
        failure!.Code.Should().Be(expected, critCase);
    }

    // ----- alg in both buckets (RFC 9052 §3: a label must not repeat) -----

    public static TheoryData<EntryPoint, long> BothBucketsCases => new()
    {
        { EntryPoint.CoseSign1, (long)CoseAlgorithm.EdDsa },
        { EntryPoint.CoseSign1, (long)CoseAlgorithm.ES256 },
        { EntryPoint.Cwt, (long)CoseAlgorithm.EdDsa },
        { EntryPoint.Cwt, (long)CoseAlgorithm.ES256 },
        { EntryPoint.VcCose, (long)CoseAlgorithm.EdDsa },
        { EntryPoint.VcCose, (long)CoseAlgorithm.ES256 },
    };

    [Theory]
    [MemberData(nameof(BothBucketsCases))]
    public async Task AlgorithmInBothBucketsIsMalformed(EntryPoint entryPoint, long unprotectedAlgorithm)
    {
        byte[] protectedBytes = EncodeProtected(entryPoint, ProtectedShape.OtherParameters, (long)CoseAlgorithm.EdDsa);
        byte[] message = await SignAsync(entryPoint, EdKey, protectedBytes, UnprotectedAlgAndKid(unprotectedAlgorithm));

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeFalse();
        failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedMessage);
    }

    // ----- decoding is unchanged -----

    /// <summary>
    /// <see cref="CoseSign1.Decode"/> verifies nothing; it still reports an alg found in the
    /// unprotected bucket, and verification of the same bytes refuses it.
    /// </summary>
    [Fact]
    public async Task DecodeStillReportsAnUnprotectedAlgorithm()
    {
        byte[] message = await SignAsync(EntryPoint.CoseSign1, EdKey, [], UnprotectedAlgAndKid((long)CoseAlgorithm.EdDsa));

        CoseSign1Message decoded = CoseSign1.Decode(message);

        decoded.Algorithm.Should().Be(CoseAlgorithm.EdDsa);
        decoded.EncodedProtectedHeaders.Length.Should().Be(0);
        CoseSign1VerificationResult result = CoseSign1.Verify(message, KeyType.Ed25519, EdKey.PublicKey);
        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MissingAlgorithm);
    }

    // ----- typ (16) in the unprotected bucket (RFC 9596 §2) -----

    public static TheoryData<EntryPoint, TagForm, string> UnprotectedTypeCases => new()
    {
        { EntryPoint.CoseSign1, TagForm.Tagged, "text" },
        { EntryPoint.CoseSign1, TagForm.Tagged, "unsigned integer" },
        { EntryPoint.CoseSign1, TagForm.Untagged, "text" },
        { EntryPoint.Cwt, TagForm.Tagged, "text" },
        { EntryPoint.Cwt, TagForm.Sign1TagOnly, "unsigned integer" },
        { EntryPoint.Cwt, TagForm.Untagged, "text" },

        // VC-JOSE-COSE already refused an unprotected typ with InvalidType; pinned here so the
        // three entry points keep one code for it, and its message names the bucket for any value.
        { EntryPoint.VcCose, TagForm.Tagged, "text" },
        { EntryPoint.VcCose, TagForm.Tagged, "unsigned integer" },
    };

    /// <summary>
    /// typ in the unprotected bucket fails with InvalidType at every verify entry point, for both
    /// value forms RFC 9596 §2 defines (a text media type or a CoAP content-format integer). The
    /// control carries the same typ in the protected bucket and verifies (except an integer typ
    /// under VC-JOSE-COSE, which requires the text value). Other value types are
    /// covered by <see cref="TypeInUnprotectedBucketFailsWhateverItsValue"/>.
    /// </summary>
    [Theory]
    [MemberData(nameof(UnprotectedTypeCases))]
    public async Task TypeInUnprotectedBucketFailsVerification(EntryPoint entryPoint, TagForm tagForm, string valueKind)
    {
        object typ = TypeValue(entryPoint, valueKind);
        byte[] refused = await SignAsync(entryPoint, EdKey, ProtectedWithoutType(entryPoint), UnprotectedTypeAndKid(typ), tagForm: tagForm);
        byte[] control = await SignAsync(entryPoint, EdKey, ProtectedWithType(entryPoint, typ), KidOnly(), tagForm: tagForm);

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, refused, KeyType.Ed25519, EdKey.PublicKey);
        verified.Should().BeFalse();
        failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidType);
        failure.Message.Should().Contain("unprotected bucket");
        if (entryPoint == EntryPoint.VcCose && typ is long)
        {
            return; // VcCose.Verify's profile requires the text value application/vc+cose, so no integer typ verifies there.
        }

        (bool controlVerified, CoseVerificationFailure? controlFailure) = Verify(entryPoint, control, KeyType.Ed25519, EdKey.PublicKey);
        controlVerified.Should().BeTrue(controlFailure?.Message);
    }

    /// <summary>
    /// The typ bucket check does not depend on the value: values RFC 9596 does not define, and a
    /// non-preferred encoding of label 16, are refused in the unprotected bucket all the same.
    /// </summary>
    public static TheoryData<EntryPoint, string> TypeValueKinds
    {
        get
        {
            var data = new TheoryData<EntryPoint, string>();
            foreach (EntryPoint entryPoint in new[] { EntryPoint.CoseSign1, EntryPoint.Cwt })
            {
                foreach (string kind in new[] { "byte string", "negative integer", "null", "map", "floating-point value", "chunked text", "label encoded as 0x18 0x10" })
                {
                    data.Add(entryPoint, kind);
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(TypeValueKinds))]
    public async Task TypeInUnprotectedBucketFailsWhateverItsValue(EntryPoint entryPoint, string valueKind)
    {
        byte[] message = await SignAsync(entryPoint, EdKey, ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa)), writer =>
        {
            writer.WriteStartMap(1);
            if (valueKind.StartsWith("label", StringComparison.Ordinal))
            {
                writer.WriteEncodedValue(new byte[] { 0x18, 0x10 }); // 16, not in preferred form
                writer.WriteTextString("application/example+cose");
            }
            else
            {
                writer.WriteInt64(TypLabel);
                switch (valueKind)
                {
                    case "byte string": writer.WriteByteString([0x01]); break;
                    case "negative integer": writer.WriteInt64(-1); break;
                    case "null": writer.WriteNull(); break;
                    case "map": writer.WriteStartMap(0); writer.WriteEndMap(); break;
                    case "floating-point value": writer.WriteDouble(1.5); break;
                    default:
                        writer.WriteStartIndefiniteLengthTextString();
                        writer.WriteTextString("application/");
                        writer.WriteTextString("example+cose");
                        writer.WriteEndIndefiniteLengthTextString();
                        break;
                }
            }

            writer.WriteEndMap();
        });

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeFalse(valueKind);
        failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidType, valueKind);
    }

    /// <summary>
    /// Check order for <see cref="CoseSign1.Verify"/> and <see cref="Cwt.Verify"/>: the crit (2)
    /// checks and the check that alg is in the protected bucket (absent or unprotected both fail
    /// it) come before the typ bucket check, and the typ bucket check comes before the alg value
    /// check. <see cref="VcCose.Verify"/> checks typ first.
    /// </summary>
    public static TheoryData<EntryPoint, string, CoseVerificationErrorCode> TypeOrderCases
    {
        get
        {
            var data = new TheoryData<EntryPoint, string, CoseVerificationErrorCode>();
            foreach (EntryPoint entryPoint in new[] { EntryPoint.CoseSign1, EntryPoint.Cwt })
            {
                data.Add(entryPoint, "crit lists an unknown label", CoseVerificationErrorCode.UnknownCriticalHeader);
                data.Add(entryPoint, "alg also unprotected", CoseVerificationErrorCode.MissingAlgorithm);
                data.Add(entryPoint, "protected bucket empty (h'')", CoseVerificationErrorCode.MissingAlgorithm);
                data.Add(entryPoint, "protected bucket empty (h'a0')", CoseVerificationErrorCode.MissingAlgorithm);
                data.Add(entryPoint, "protected alg unsupported", CoseVerificationErrorCode.InvalidType);
                data.Add(entryPoint, "protected alg is text", CoseVerificationErrorCode.InvalidType);
            }

            // VC-JOSE-COSE checks typ first, before the crit and alg checks.
            data.Add(EntryPoint.VcCose, "crit lists an unknown label", CoseVerificationErrorCode.InvalidType);
            data.Add(EntryPoint.VcCose, "alg also unprotected", CoseVerificationErrorCode.InvalidType);
            return data;
        }
    }

    [Theory]
    [MemberData(nameof(TypeOrderCases))]
    public async Task TypeBucketCheckOrder(EntryPoint entryPoint, string otherDefect, CoseVerificationErrorCode expected)
    {
        var writer = new CborWriter(CborConformanceMode.Lax);
        byte[]? emptyProtected = otherDefect switch
        {
            "protected bucket empty (h'')" => [],
            "protected bucket empty (h'a0')" => [0xA0],
            _ => null,
        };
        switch (otherDefect)
        {
            case "crit lists an unknown label":
                writer.WriteStartMap(3);
                writer.WriteInt64(AlgLabel);
                writer.WriteInt64((long)CoseAlgorithm.EdDsa);
                writer.WriteInt64(2); // crit [99], with 99 present
                writer.WriteStartArray(1);
                writer.WriteInt64(99);
                writer.WriteEndArray();
                writer.WriteInt64(99);
                writer.WriteInt64(0);
                break;
            case "alg also unprotected":
                writer.WriteStartMap(1);
                writer.WriteInt64(ContentTypeLabel);
                writer.WriteTextString("text/plain");
                break;
            case "protected alg is text":
                writer.WriteStartMap(1);
                writer.WriteInt64(AlgLabel);
                writer.WriteTextString("EdDSA");
                break;
            default:
                writer.WriteStartMap(1);
                writer.WriteInt64(AlgLabel);
                writer.WriteInt64(-999);
                break;
        }

        writer.WriteEndMap();
        Action<CborWriter> unprotected = otherDefect == "alg also unprotected"
            ? w =>
            {
                w.WriteStartMap(2);
                w.WriteInt64(AlgLabel);
                w.WriteInt64((long)CoseAlgorithm.EdDsa);
                w.WriteInt64(TypLabel);
                w.WriteTextString("application/example+cose");
                w.WriteEndMap();
            }
            : UnprotectedTypeAndKid("application/example+cose");
        byte[] message = await SignAsync(entryPoint, EdKey, emptyProtected ?? writer.Encode(), unprotected);

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeFalse();
        failure!.Code.Should().Be(expected, otherDefect);
    }

    [Fact]
    public async Task TypeInBothBucketsIsMalformed()
    {
        byte[] protectedBytes = ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa), (TypLabel, "application/example+cose"));
        byte[] message = await SignAsync(EntryPoint.CoseSign1, EdKey, protectedBytes, UnprotectedTypeAndKid("application/example+cose"));

        CoseSign1VerificationResult result = CoseSign1.Verify(message, KeyType.Ed25519, EdKey.PublicKey);

        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedMessage);
    }

    /// <summary>
    /// <see cref="CoseSign1.Decode"/> verifies nothing; it still reports a text typ found in the
    /// unprotected bucket, and verification of the same bytes refuses it.
    /// </summary>
    [Fact]
    public async Task DecodeStillReportsAnUnprotectedType()
    {
        byte[] message = await SignAsync(EntryPoint.CoseSign1, EdKey, ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa)), UnprotectedTypeAndKid("application/example+cose"));

        CoseSign1.Decode(message).Type.Should().Be("application/example+cose");
        CoseSign1.Verify(message, KeyType.Ed25519, EdKey.PublicKey).Verified.Should().BeFalse();
    }

    /// <summary>
    /// Content type (3) may be carried in either bucket (RFC 9052 §3.1), so verification accepts
    /// it unprotected and reports it; only the typ bucket is checked.
    /// </summary>
    [Theory]
    [InlineData(EntryPoint.CoseSign1)]
    [InlineData(EntryPoint.Cwt)]
    public async Task ContentTypeInUnprotectedBucketStillVerifies(EntryPoint entryPoint)
    {
        byte[] message = await SignAsync(entryPoint, EdKey, ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa)), writer =>
        {
            writer.WriteStartMap(2);
            writer.WriteInt64(ContentTypeLabel);
            writer.WriteTextString("text/plain");
            writer.WriteInt64(KidLabel);
            writer.WriteByteString(KeyId);
            writer.WriteEndMap();
        });

        (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);

        verified.Should().BeTrue(failure?.Message);
        CoseSign1.Decode(StripCwtTag(message)).ContentType.Should().Be("text/plain");
    }

    /// <summary>
    /// The content type's bucket is checked only where a profile requires it: the same signed
    /// envelope, with alg and typ protected and content type unprotected, verifies through
    /// <see cref="CoseSign1.Verify"/> and fails <see cref="VcCose.Verify"/> with InvalidContentType;
    /// with content type protected, both verify.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnlyVcCoseRequiresAProtectedContentType(bool contentTypeProtected)
    {
        byte[] protectedBytes = contentTypeProtected
            ? ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa), (ContentTypeLabel, VcCose.CredentialContentType), (TypLabel, VcCose.EnvelopeType))
            : ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa), (TypLabel, VcCose.EnvelopeType));
        byte[] message = await SignAsync(EntryPoint.VcCose, EdKey, protectedBytes, contentTypeProtected ? KidOnly() : writer =>
        {
            writer.WriteStartMap(2);
            writer.WriteInt64(ContentTypeLabel);
            writer.WriteTextString(VcCose.CredentialContentType);
            writer.WriteInt64(KidLabel);
            writer.WriteByteString(KeyId);
            writer.WriteEndMap();
        });

        CoseSign1VerificationResult sign1 = CoseSign1.Verify(message, KeyType.Ed25519, EdKey.PublicKey);
        CoseSign1VerificationResult vc = VcCose.Verify(message, KeyType.Ed25519, EdKey.PublicKey);

        sign1.Verified.Should().BeTrue(sign1.Failure?.Message);
        if (contentTypeProtected)
        {
            vc.Verified.Should().BeTrue(vc.Failure?.Message);
        }
        else
        {
            vc.Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidContentType);
        }
    }

    // ----- this library's own output -----

    [Fact]
    public async Task OwnSignersPutTheAlgorithmInTheProtectedBucket()
    {
        var signer = new KeyPairSigner(EdKey, TestCose.Crypto);
        byte[] sign1 = await CoseSign1.SignAsync("payload"u8.ToArray(), signer, new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa, KeyId = KeyId });
        byte[] cwt = await Cwt.SignAsync(new CwtClaims { Issuer = "issuer" }, signer, new CwtSignOptions { Algorithm = CoseAlgorithm.EdDsa, KeyId = KeyId, IncludeCwtTag = true });
        byte[] vc = await VcCose.EnvelopeCredentialAsync(CredentialJson, signer, CoseAlgorithm.EdDsa, KeyId);

        foreach ((EntryPoint entryPoint, byte[] message) in new[] { (EntryPoint.CoseSign1, sign1), (EntryPoint.Cwt, cwt), (EntryPoint.VcCose, vc) })
        {
            ProtectedLabels(message).Should().Contain(AlgLabel, entryPoint.ToString());
            UnprotectedLabels(message).Should().NotContain(AlgLabel, entryPoint.ToString());
            (bool verified, CoseVerificationFailure? failure) = Verify(entryPoint, message, KeyType.Ed25519, EdKey.PublicKey);
            verified.Should().BeTrue($"{entryPoint}: {failure?.Message}");
        }
    }

    // ----- helpers -----

    private static readonly byte[] CredentialJson =
        """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"https://university.example/issuers/565049","credentialSubject":{"id":"did:example:ebfeb1f712ebc6f1c276e12ec21"}}"""u8.ToArray();

    private static object TypeValue(EntryPoint entryPoint, string valueKind) => valueKind switch
    {
        "unsigned integer" => 61L, // CoAP content format 61, application/cwt (RFC 8392 §9.3.1)
        _ => entryPoint switch
        {
            EntryPoint.Cwt => "application/cwt",
            EntryPoint.VcCose => VcCose.EnvelopeType,
            _ => "application/example+cose",
        },
    };

    /// <summary>The entry point's protected bucket with alg and, for VC-JOSE-COSE, the content type; no typ.</summary>
    private static byte[] ProtectedWithoutType(EntryPoint entryPoint) => entryPoint == EntryPoint.VcCose
        ? ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa), (ContentTypeLabel, VcCose.CredentialContentType))
        : ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa));

    private static byte[] ProtectedWithType(EntryPoint entryPoint, object typ) => entryPoint == EntryPoint.VcCose
        ? ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa), (ContentTypeLabel, VcCose.CredentialContentType), (TypLabel, typ))
        : ProtectedMap((AlgLabel, (long)CoseAlgorithm.EdDsa), (TypLabel, typ));

    private static Action<CborWriter> UnprotectedTypeAndKid(object typ) => writer =>
    {
        writer.WriteStartMap(2);
        writer.WriteInt64(TypLabel);
        if (typ is long number)
        {
            writer.WriteInt64(number);
        }
        else
        {
            writer.WriteTextString((string)typ);
        }

        writer.WriteInt64(KidLabel);
        writer.WriteByteString(KeyId);
        writer.WriteEndMap();
    };

    private static (bool Verified, CoseVerificationFailure? Failure) Verify(EntryPoint entryPoint, byte[] message, KeyType keyType, byte[] publicKey)
    {
        switch (entryPoint)
        {
            case EntryPoint.CoseSign1:
                CoseSign1VerificationResult sign1 = CoseSign1.Verify(message, keyType, publicKey);
                return (sign1.Verified, sign1.Failure);
            case EntryPoint.Cwt:
                CwtVerificationResult cwt = Cwt.Verify(message, keyType, publicKey);
                return (cwt.Verified, cwt.Failure);
            default:
                CoseSign1VerificationResult vc = VcCose.Verify(message, keyType, publicKey);
                return (vc.Verified, vc.Failure);
        }
    }

    private static byte[] Payload(EntryPoint entryPoint) => entryPoint switch
    {
        EntryPoint.CoseSign1 => "payload"u8.ToArray(),
        EntryPoint.Cwt => ProtectedMap((1, "issuer"), (2, "subject")), // a CWT claims set {iss, sub}
        _ => CredentialJson,
    };

    /// <summary>The entry point's other protected parameters, the <see cref="ProtectedShape.OtherParameters"/> shape.</summary>
    private static (long Label, object Value)[] OtherProtectedParameters(EntryPoint entryPoint) => entryPoint switch
    {
        EntryPoint.CoseSign1 => [(ContentTypeLabel, "text/plain")],
        EntryPoint.Cwt => [(TypLabel, "application/cwt")],
        _ => [(ContentTypeLabel, VcCose.CredentialContentType), (TypLabel, VcCose.EnvelopeType)],
    };

    private static byte[] EncodeProtected(EntryPoint entryPoint, ProtectedShape shape, long? algorithm)
    {
        List<(long Label, object Value)> entries = [];
        if (algorithm is { } alg)
        {
            entries.Add((AlgLabel, alg));
        }

        if (shape == ProtectedShape.OtherParameters)
        {
            entries.AddRange(OtherProtectedParameters(entryPoint));
        }

        if (entries.Count == 0)
        {
            return shape == ProtectedShape.EmptyMap ? [0xA0] : [];
        }

        return ProtectedMap([.. entries]);
    }

    private static byte[] ProtectedMap(params (long Label, object Value)[] entries)
    {
        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(entries.Length);
        foreach ((long label, object value) in entries)
        {
            writer.WriteInt64(label);
            switch (value)
            {
                case long number:
                    writer.WriteInt64(number);
                    break;
                case string text:
                    writer.WriteTextString(text);
                    break;
                default:
                    throw new ArgumentException($"Unsupported header value {value}.", nameof(entries));
            }
        }

        writer.WriteEndMap();
        return writer.Encode();
    }

    private static Action<CborWriter> UnprotectedAlgAndKid(long algorithm) => writer =>
    {
        writer.WriteStartMap(2);
        writer.WriteInt64(AlgLabel);
        writer.WriteInt64(algorithm);
        writer.WriteInt64(KidLabel);
        writer.WriteByteString(KeyId);
        writer.WriteEndMap();
    };

    private static Action<CborWriter> EmptyMap() => writer =>
    {
        writer.WriteStartMap(0);
        writer.WriteEndMap();
    };

    private static Action<CborWriter> KidOnly() => writer =>
    {
        writer.WriteStartMap(1);
        writer.WriteInt64(KidLabel);
        writer.WriteByteString(KeyId);
        writer.WriteEndMap();
    };

    /// <summary>
    /// Signs <c>["Signature1", protected, external_aad, payload]</c> (RFC 9052 §4.4; the external
    /// data defaults to <c>h''</c>) and assembles the
    /// message in the requested tag form (by default tagged; a CWT gets the CWT tag 61 around the
    /// COSE_Sign1 tag), with the payload embedded or detached (nil). An empty protected
    /// map encoded as <c>h'a0'</c> is signed as the zero-length byte string (RFC 9052 §3).
    /// </summary>
    private static async Task<byte[]> SignAsync(
        EntryPoint entryPoint,
        KeyPair keyPair,
        byte[] protectedBytes,
        Action<CborWriter> writeUnprotected,
        byte[]? externalData = null,
        TagForm tagForm = TagForm.Tagged,
        bool detachedPayload = false)
    {
        byte[] payload = Payload(entryPoint);
        var sigStructure = new CborWriter(CborConformanceMode.Canonical);
        sigStructure.WriteStartArray(4);
        sigStructure.WriteTextString("Signature1");
        sigStructure.WriteByteString(protectedBytes is [0xA0] ? [] : protectedBytes);
        sigStructure.WriteByteString(externalData ?? []);
        sigStructure.WriteByteString(payload);
        sigStructure.WriteEndArray();

        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] signature = await signer.SignAsync(sigStructure.Encode());
        signature = keyPair.KeyType switch
        {
            KeyType.P256 => EcdsaDerSignature.NormalizeToIeeeP1363(signature, 32),
            KeyType.P384 => EcdsaDerSignature.NormalizeToIeeeP1363(signature, 48),
            _ => signature,
        };

        // BuildSign1 wraps what the callback writes in the protected byte string; null leaves it zero-length.
        Action<CborWriter>? writeProtected = protectedBytes.Length == 0 ? null : writer => writer.WriteEncodedValue(protectedBytes);
        byte[] sign1 = TestCose.BuildSign1(
            writeProtected,
            writeUnprotected,
            detachedPayload ? null : payload,
            signature,
            tagForm == TagForm.Untagged ? null : 18);
        return entryPoint == EntryPoint.Cwt && tagForm == TagForm.Tagged ? TestCose.PrependTag(61, sign1) : sign1;
    }

    private static List<long> ProtectedLabels(byte[] message)
    {
        CoseSign1Message decoded = CoseSign1.Decode(StripCwtTag(message));
        return IntegerLabels(new CborReader(decoded.EncodedProtectedHeaders, CborConformanceMode.Lax));
    }

    private static List<long> UnprotectedLabels(byte[] message)
    {
        var reader = new CborReader(StripCwtTag(message), CborConformanceMode.Lax);
        if (reader.PeekState() == CborReaderState.Tag)
        {
            reader.ReadTag(); // COSE_Sign1 (18)
        }

        reader.ReadStartArray();
        reader.SkipValue(); // protected
        return IntegerLabels(reader);
    }

    private static byte[] StripCwtTag(byte[] message)
    {
        var reader = new CborReader(message, CborConformanceMode.Lax);
        return reader.PeekTag() == (CborTag)61 ? TestCose.StripLeadingTag(message) : message;
    }

    private static List<long> IntegerLabels(CborReader reader)
    {
        List<long> labels = [];
        int? count = reader.ReadStartMap();
        for (int i = 0; i < count; i++)
        {
            labels.Add(reader.ReadInt64());
            reader.SkipValue();
        }

        return labels;
    }
}
