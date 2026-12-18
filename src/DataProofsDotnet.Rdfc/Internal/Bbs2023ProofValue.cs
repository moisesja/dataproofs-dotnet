using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Formats.Cbor;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using NetCid;

namespace DataProofsDotnet.Rdfc.Internal;

/// <summary>
/// CBOR serialization of the <c>bbs-2023</c> multi-component <c>proofValue</c> (FR-12,
/// spec §3.2.1–3.2.4). Internal only: no CBOR type appears in any public signature (AC-7).
/// </summary>
/// <remarks>
/// <para>
/// A <c>bbs-2023</c> base or derived proof packs several byte/array components into one
/// <c>proofValue</c>. The wire form is <c>"u"</c> (multibase base64url-no-pad) followed by a
/// three-byte header (<c>0xd9 0x5d 0x02</c> base / <c>0xd9 0x5d 0x03</c> derived; <c>0x04</c> / <c>0x05</c> with
/// anonymous holder binding, issue #73; <c>0x06</c> / <c>0x07</c> with pseudonyms and <c>0x08</c> / <c>0x09</c> with
/// pseudonyms and holder binding, issue #74) and a definite-length CBOR array of the components, with no CBOR tags on
/// the components themselves (spec §3.2.1). The header is carried as raw bytes — it is not a CBOR tag —
/// so encoding writes only the array after the literal header bytes. A holder-binding base proof has the baseline's
/// five components (§3.2.1 step 3); a holder-binding derived proof adds <c>lengthBBSMessages</c> as a sixth (§3.2.3
/// step 2.2), and its <c>bbsProof</c> is a Blind BBS draft-05 proof, framed by an 8-byte length. A pseudonym base proof
/// adds <c>signer_nym_entropy</c> as a sixth component (§3.2.1 steps 4–5); a pseudonym derived proof carries
/// <c>nym_domain</c>, <c>pseudonym</c> and <c>lengthBBSMessages</c> after the baseline's five (§3.2.3 steps 2.3–2.4),
/// and its <c>bbsProof</c> is a BBS per-verifier linkability draft-05 proof, framed the same way. Every header goes
/// through the same decode and the same per-kind array reader.
/// </para>
/// <para>
/// The components are written in CBOR's core deterministic encoding (RFC 8949 §4.2.1), and a parsed value must be in
/// that same encoding: every parse goes through <see cref="ReadComponents"/>, which refuses any other encoding of the
/// components as a malformed proof value.
/// </para>
/// <para>Stateless; each call uses a fresh writer/reader.</para>
/// </remarks>
internal static class Bbs2023ProofValue
{
    // Three-byte proofValue headers. These are literal prefix bytes that happen to read as a CBOR tag
    // (0xd95d02 / 0xd95d03 baseline, 0xd95d04 / 0xd95d05 anonymous holder binding) but are written/parsed as raw bytes.
    private static readonly byte[] BaseHeader = [0xd9, 0x5d, 0x02];
    private static readonly byte[] DerivedHeader = [0xd9, 0x5d, 0x03];
    private static readonly byte[] HolderBindingBaseHeader = [0xd9, 0x5d, 0x04];
    private static readonly byte[] HolderBindingDerivedHeader = [0xd9, 0x5d, 0x05];
    private static readonly byte[] PseudonymBaseHeader = [0xd9, 0x5d, 0x06];
    private static readonly byte[] PseudonymDerivedHeader = [0xd9, 0x5d, 0x07];
    private static readonly byte[] HolderBindingPseudonymBaseHeader = [0xd9, 0x5d, 0x08];
    private static readonly byte[] HolderBindingPseudonymDerivedHeader = [0xd9, 0x5d, 0x09];

    private static readonly Bbs2023Feature[] Features =
        [Bbs2023Feature.Baseline, Bbs2023Feature.HolderBinding, Bbs2023Feature.Pseudonym, Bbs2023Feature.HolderBindingPseudonym];

    // The multibase text of each feature's base header, as a string and as its ASCII bytes.
    private static readonly (string Text, byte[] Utf8)[] EncodedBaseHeaders = Features
        .Select(feature => Multibase.Encode(BaseHeaderOf(feature), MultibaseEncoding.Base64Url))
        .Select(text => (text, Encoding.ASCII.GetBytes(text)))
        .ToArray();

    private static byte[] BaseHeaderOf(Bbs2023Feature feature) => feature switch
    {
        Bbs2023Feature.HolderBinding => HolderBindingBaseHeader,
        Bbs2023Feature.Pseudonym => PseudonymBaseHeader,
        Bbs2023Feature.HolderBindingPseudonym => HolderBindingPseudonymBaseHeader,
        _ => BaseHeader,
    };

    private static byte[] DerivedHeaderOf(Bbs2023Feature feature) => feature switch
    {
        Bbs2023Feature.HolderBinding => HolderBindingDerivedHeader,
        Bbs2023Feature.Pseudonym => PseudonymDerivedHeader,
        Bbs2023Feature.HolderBindingPseudonym => HolderBindingPseudonymDerivedHeader,
        _ => DerivedHeader,
    };

    /// <summary>Whether the feature carries a pseudonym (headers <c>0x06</c>–<c>0x09</c>).</summary>
    internal static bool IsPseudonymFeature(Bbs2023Feature feature)
        => feature is Bbs2023Feature.Pseudonym or Bbs2023Feature.HolderBindingPseudonym;

    // Three header bytes form a complete base64url group, so a base proof value starts with these five characters.
    // An unescaped prefix is compared in the raw UTF-8 token without copying the value (PR #90 review 2). A prefix
    // holding an escape is compared in the decoded string, which copies the whole value, so every JSON spelling of a
    // value compares the same (PR #90 review 3). A matching candidate still goes through the bounded decoder and the
    // base parser. The element must be a JSON string.
    internal static bool HasBaseHeader(JsonElement proofValue, Bbs2023Feature feature = Bbs2023Feature.Baseline)
    {
        var (encoded, encodedUtf8) = EncodedBaseHeaders[Array.IndexOf(Features, feature)];

        // The raw token of a string includes its quotes. Before the first escape, the decoded characters are the
        // raw bytes, so an escape-free prefix that differs from the header's ASCII bytes cannot decode to it.
        var token = JsonMarshal.GetRawUtf8Value(proofValue);
        var prefix = token[1..Math.Min(token.Length, encodedUtf8.Length + 1)];
        return prefix.IndexOf((byte)'\\') < 0
            ? prefix.SequenceEqual(encodedUtf8)
            : proofValue.GetString()!.StartsWith(encoded, StringComparison.Ordinal);
    }

    /// <summary>The decoded components of a <c>bbs-2023</c> base proof.</summary>
    internal readonly record struct BaseProofComponents(
        byte[] BbsSignature,
        byte[] BbsHeader,
        byte[] PublicKey,
        byte[] HmacKey,
        IReadOnlyList<string> MandatoryPointers,
        Bbs2023Feature Feature = Bbs2023Feature.Baseline,
        byte[]? SignerNymEntropy = null);

    /// <summary>The decoded components of a <c>bbs-2023</c> derived proof.</summary>
    /// <remarks><see cref="LengthBbsMessages"/> is carried by every optional feature's derived proof; zero for a
    /// baseline proof, which does not carry it. <see cref="NymDomain"/> and <see cref="Pseudonym"/> are carried by the
    /// pseudonym features only.</remarks>
    internal readonly record struct DerivedProofComponents(
        byte[] BbsProof,
        IReadOnlyDictionary<string, string> LabelMap,
        IReadOnlyList<int> MandatoryIndexes,
        IReadOnlyList<int> SelectiveIndexes,
        byte[] PresentationHeader,
        Bbs2023Feature Feature = Bbs2023Feature.Baseline,
        int LengthBbsMessages = 0,
        byte[]? NymDomain = null,
        byte[]? Pseudonym = null)
    {
        // The issuer's undisclosed BBS messages: an optional feature's proof also hides the prover's blind and the
        // holder secret or nym secret, which are not issuer messages, and NetCrypto counts issuer messages against its
        // limit.
        internal int UndisclosedMessageCount => (BbsProof.Length - ProofBaseLength(Feature)) / BbsProofScalarLength;
    }

    /// <summary>Serializes a base proof to its <c>u2V0C…</c> (holder binding <c>u2V0E…</c>, pseudonym <c>u2V0G…</c>,
    /// holder-binding pseudonym <c>u2V0I…</c>) multibase <c>proofValue</c> (§3.2.1). A pseudonym base proof carries
    /// <paramref name="signerNymEntropy"/> as its sixth component.</summary>
    public static string SerializeBaseProof(
        ReadOnlySpan<byte> bbsSignature,
        ReadOnlySpan<byte> bbsHeader,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        Bbs2023Feature feature = Bbs2023Feature.Baseline,
        ReadOnlySpan<byte> signerNymEntropy = default)
    {
        ArgumentNullException.ThrowIfNull(mandatoryPointers);
        return Encode(
            BaseHeaderOf(feature),
            EncodeBaseComponents(bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers, feature, signerNymEntropy));
    }

    // The base proof's components array (§3.2.1 steps 2-6), for the serializer and for the reader's comparison
    // (ReadComponents): five components, and signer_nym_entropy as a sixth with pseudonyms.
    private static byte[] EncodeBaseComponents(
        ReadOnlySpan<byte> bbsSignature,
        ReadOnlySpan<byte> bbsHeader,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers,
        Bbs2023Feature feature,
        ReadOnlySpan<byte> signerNymEntropy)
    {
        var pseudonym = IsPseudonymFeature(feature);
        var writer = new CborWriter();
        writer.WriteStartArray(pseudonym ? 6 : 5);
        writer.WriteByteString(bbsSignature);
        writer.WriteByteString(bbsHeader);
        writer.WriteByteString(publicKey);
        writer.WriteByteString(hmacKey);
        writer.WriteStartArray(mandatoryPointers.Count);
        foreach (var pointer in mandatoryPointers)
        {
            writer.WriteTextString(pointer);
        }

        writer.WriteEndArray();
        if (pseudonym)
        {
            writer.WriteByteString(signerNymEntropy);
        }

        writer.WriteEndArray();
        return writer.Encode();
    }

    public const int BbsSignatureLength = 80;

    /// <summary>
    /// Refuses, before anything is signed, a base proof whose <c>proofValue</c> would exceed
    /// <see cref="MaxProofValueLength"/>. Its size depends only on inputs known before signing: the signature and the
    /// public key have fixed widths, and a pseudonym base proof's <c>signer_nym_entropy</c> is an input (issue #74), so
    /// serializing with placeholders of those widths gives the exact length, through the same encoder and the same refusal
    /// as the real proof (PR #104 review 6404327216).
    /// </summary>
    internal static void RequireBaseProofFits(
        ReadOnlySpan<byte> bbsHeader, ReadOnlySpan<byte> hmacKey, IReadOnlyList<string> mandatoryPointers, Bbs2023Feature feature,
        ReadOnlySpan<byte> signerNymEntropy = default)
        => _ = SerializeBaseProof(
            new byte[BbsSignatureLength], bbsHeader, new byte[BbsPublicKeyLength], hmacKey, mandatoryPointers, feature,
            signerNymEntropy);

    public const int BbsPublicKeyLength = 96;

    private const int BbsHeaderLength = 64;

    public const int HmacKeyLength = 32;

    // This is the wire-size limit for base and derived proofs. The default NetCrypto BBS provider
    // separately limits the combined count of revealed and undisclosed messages during verification.
    public const int MaxProofValueLength = 1024 * 1024;

    // A BBS proof for BLS12-381-SHA-256 is three G1 points and four scalars (272 bytes) plus one
    // 32-byte scalar per undisclosed message.
    private const int BbsProofBaseLength = 272;

    private const int BbsProofScalarLength = 32;

    // A Blind BBS draft-05 holder-binding proof (§5.5.3): an 8-byte big-endian length of the core proof, then the core
    // proof, which also hides the prover's blind and the holder secret (two more scalars), and no commitments.
    private const int HolderBindingFrameLength = 8;
    private const int HolderBindingProofBaseLength = HolderBindingFrameLength + BbsProofBaseLength + 2 * BbsProofScalarLength;

    // A BBS per-verifier linkability draft-05 proof with one nym secret (§7.2, Blind BBS §5.5.3 framing) hides the
    // prover's blind and the nym secret, and with holder binding the holder secret too; it carries no commitments.
    private const int PseudonymProofBaseLength = HolderBindingFrameLength + BbsProofBaseLength + 2 * BbsProofScalarLength;
    private const int HolderBindingPseudonymProofBaseLength =
        HolderBindingFrameLength + BbsProofBaseLength + 3 * BbsProofScalarLength;

    // The core proof length of each feature's proof with no undisclosed issuer message.
    private static int ProofBaseLength(Bbs2023Feature feature) => feature switch
    {
        Bbs2023Feature.HolderBinding => HolderBindingProofBaseLength,
        Bbs2023Feature.Pseudonym => PseudonymProofBaseLength,
        Bbs2023Feature.HolderBindingPseudonym => HolderBindingPseudonymProofBaseLength,
        _ => BbsProofBaseLength,
    };

    /// <summary>The size of a draft-05 holder-binding <c>commitment_with_proof</c> for one committed message: a G1
    /// point and three scalars (Blind BBS draft-05 §5.5.1).</summary>
    public const int HolderCommitmentLength = 144;

    /// <summary>The size of a per-verifier linkability draft-05 <c>commitment_with_proof</c> for one nym secret: a G1
    /// point and three scalars; with holder binding, one scalar more for the holder secret.</summary>
    public static int PseudonymCommitmentLength(Bbs2023Feature feature)
        => feature == Bbs2023Feature.HolderBindingPseudonym ? HolderCommitmentLength + BbsProofScalarLength : HolderCommitmentLength;

    /// <summary>The size of <c>signer_nym_entropy</c>, one BLS12-381 scalar.</summary>
    public const int SignerNymEntropyLength = 32;

    /// <summary>The size of a pseudonym, one compressed BLS12-381 G1 point (draft-05 §4.3).</summary>
    public const int PseudonymLength = 48;

    // The BLS12-381 scalar group order r, big-endian.
    private static ReadOnlySpan<byte> GroupOrder =>
    [
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8, 0x05,
        0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    ];

    /// <summary>Whether <paramref name="scalar"/> is a 32-byte big-endian scalar in [1, r), as NetCrypto 2.0.0 requires of
    /// <c>signer_nym_entropy</c>.</summary>
    internal static bool IsCanonicalNonzeroScalar(ReadOnlySpan<byte> scalar)
        => scalar.Length == SignerNymEntropyLength && scalar.SequenceCompareTo(GroupOrder) < 0 && scalar.ContainsAnyExcept((byte)0);

    /// <summary>Parses a base proof <c>proofValue</c> of the given feature (§3.2.2).</summary>
    public static BaseProofComponents ParseBaseProof(string proofValue, Bbs2023Feature feature = Bbs2023Feature.Baseline)
        => ReadBaseProof(DecodeHeadered(proofValue, BaseHeaderOf(feature), "base"), feature);

    /// <summary>The feature of a base proof value whose header is a supported base header, else null.</summary>
    internal static Bbs2023Feature? BaseHeaderFeature(string? proofValue)
    {
        try
        {
            var bytes = string.IsNullOrEmpty(proofValue) ? [] : Decode(proofValue);
            foreach (var feature in Features)
            {
                if (bytes.AsSpan().StartsWith(BaseHeaderOf(feature)))
                {
                    return feature;
                }
            }

            return null;
        }
        catch (Exception ex) when (IsProofValueError(ex))
        {
            return null;
        }
    }

    private static BaseProofComponents ReadBaseProof(ReadOnlyMemory<byte> payload, Bbs2023Feature feature)
        => ReadComponents(
            payload,
            reader => ReadBaseComponents(reader, feature),
            components => EncodeBaseComponents(
                components.BbsSignature, components.BbsHeader, components.PublicKey, components.HmacKey, components.MandatoryPointers,
                components.Feature, components.SignerNymEntropy));

    // The whole value must be the one CBOR array, at derivation as at verification (PR #89 review).
    private static BaseProofComponents ReadBaseComponents(CborReader reader, Bbs2023Feature feature)
    {
        var pseudonym = IsPseudonymFeature(feature);
        var count = reader.ReadStartArray();
        if (count != (pseudonym ? 6 : 5))
        {
            throw new FormatException(pseudonym
                ? "A bbs-2023 pseudonym base proofValue must encode a six-element array."
                : "A bbs-2023 base proofValue must encode a five-element array.");
        }

        var bbsSignature = reader.ReadByteString();
        var bbsHeader = reader.ReadByteString();
        var publicKey = reader.ReadByteString();
        var hmacKey = reader.ReadByteString();
        var mandatoryPointers = ReadStringArray(reader);
        var signerNymEntropy = pseudonym ? reader.ReadByteString() : null;
        reader.ReadEndArray();
        RequireCompleteValue(reader);

        // The issuer's entropy is one scalar the holder adds to its nym secret (draft-05 §7.1.3 step 7); NetCrypto 2.0.0
        // refuses to sign with a value outside [1, r), so such a value is a malformed proof value, not a failed signature.
        if (signerNymEntropy is not null && !IsCanonicalNonzeroScalar(signerNymEntropy))
        {
            throw new FormatException("A bbs-2023 pseudonym base proofValue must carry a 32-byte nonzero signer_nym_entropy scalar.");
        }

        // BLS12-381-SHA-256 fixes both sizes: a signature is a G1 point and a scalar (80 bytes), a
        // public key a compressed G2 point (96 bytes). Checked here so a wrong size from the
        // issuer's document fails as a malformed proofValue, not deep inside the BBS provider.
        if (bbsSignature.Length != BbsSignatureLength || publicKey.Length != BbsPublicKeyLength)
        {
            throw new FormatException("A bbs-2023 base proofValue must carry an 80-byte BBS signature and a 96-byte public key.");
        }

        // The header is two SHA-256 hashes and the HMAC key is 32 bytes (the reference rejects other
        // lengths); an empty or short one would otherwise derive a proof that can never verify.
        if (bbsHeader.Length != BbsHeaderLength || hmacKey.Length != HmacKeyLength)
        {
            throw new FormatException("A bbs-2023 base proofValue must carry a 64-byte BBS header and a 32-byte HMAC key.");
        }

        return new BaseProofComponents(bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers, feature, signerNymEntropy);
    }

    /// <summary>Serializes a derived proof to its <c>u2V0D…</c> (holder binding <c>u2V0F…</c>, pseudonym <c>u2V0H…</c>,
    /// holder-binding pseudonym <c>u2V0J…</c>) multibase <c>proofValue</c> (§3.2.3). An optional feature's proof carries
    /// <paramref name="lengthBbsMessages"/>, the issuer's BBS message count, last; a pseudonym proof carries
    /// <paramref name="nymDomain"/> and <paramref name="pseudonym"/> before it.</summary>
    public static string SerializeDerivedProof(
        ReadOnlySpan<byte> bbsProof,
        IReadOnlyDictionary<string, string> labelMap,
        IReadOnlyList<int> mandatoryIndexes,
        IReadOnlyList<int> selectiveIndexes,
        ReadOnlySpan<byte> presentationHeader,
        Bbs2023Feature feature = Bbs2023Feature.Baseline,
        int lengthBbsMessages = 0,
        ReadOnlySpan<byte> nymDomain = default,
        ReadOnlySpan<byte> pseudonym = default)
    {
        ArgumentNullException.ThrowIfNull(labelMap);
        ArgumentNullException.ThrowIfNull(mandatoryIndexes);
        ArgumentNullException.ThrowIfNull(selectiveIndexes);

        return Encode(
            DerivedHeaderOf(feature),
            EncodeDerivedComponents(
                bbsProof, labelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, feature, lengthBbsMessages, nymDomain, pseudonym));
    }

    // The derived proof's components array (§3.2.3 steps 2-3), for the serializer and for the reader's comparison
    // (ReadComponents): five components; lengthBBSMessages as a sixth with holder binding; nym_domain, pseudonym and
    // lengthBBSMessages as the sixth to eighth with pseudonyms.
    private static byte[] EncodeDerivedComponents(
        ReadOnlySpan<byte> bbsProof,
        IReadOnlyDictionary<string, string> labelMap,
        IReadOnlyList<int> mandatoryIndexes,
        IReadOnlyList<int> selectiveIndexes,
        ReadOnlySpan<byte> presentationHeader,
        Bbs2023Feature feature,
        int lengthBbsMessages,
        ReadOnlySpan<byte> nymDomain,
        ReadOnlySpan<byte> pseudonym)
    {
        var writer = new CborWriter();
        writer.WriteStartArray(DerivedComponentCount(feature));
        writer.WriteByteString(bbsProof);
        WriteCompressedLabelMap(writer, labelMap);
        WriteIntArray(writer, mandatoryIndexes);
        WriteIntArray(writer, selectiveIndexes);
        writer.WriteByteString(presentationHeader);
        if (IsPseudonymFeature(feature))
        {
            writer.WriteByteString(nymDomain);
            writer.WriteByteString(pseudonym);
        }

        if (feature != Bbs2023Feature.Baseline)
        {
            writer.WriteInt32(lengthBbsMessages);
        }

        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>Parses a <c>u2V0D…</c> derived proof <c>proofValue</c> (§3.2.4).</summary>
    public static DerivedProofComponents ParseDerivedProof(string proofValue)
        => ReadDerivedProof(DecodeHeadered(proofValue, DerivedHeader, "derived"), Bbs2023Feature.Baseline);

    // A base proof of the expected feature. A recognized incompatible header explains a kind or feature mismatch
    // without inspecting its payload.
    internal static bool TryParseBaseProof(
        string proofValue, Bbs2023Feature feature, out BaseProofComponents components, out string? reason)
    {
        components = default;
        reason = null;

        try
        {
            var bytes = Decode(proofValue);
            var header = BaseHeaderOf(feature);
            if (!bytes.AsSpan().StartsWith(header))
            {
                reason = IncompatibleHeaderReason(bytes, expectBase: true, feature);
                return false;
            }

            components = ReadHolderBaseProof(bytes.AsMemory(header.Length), feature);
            return true;
        }
        catch (Exception ex) when (IsProofValueError(ex))
        {
            return false;
        }
    }

    // A derived proof of any supported feature; the components say which.
    internal static bool TryParseDerivedProof(
        string proofValue, out DerivedProofComponents components, out string? reason)
    {
        components = default;
        reason = null;

        try
        {
            var bytes = Decode(proofValue);
            if (DerivedFeatureOf(bytes) is not { } feature)
            {
                reason = IncompatibleHeaderReason(bytes, expectBase: false, expectedFeature: null);
                return false;
            }

            components = ReadDerivedProof(bytes.AsMemory(DerivedHeader.Length), feature);
            return true;
        }
        catch (Exception ex) when (IsProofValueError(ex))
        {
            return false;
        }
    }

    private static Bbs2023Feature? DerivedFeatureOf(ReadOnlySpan<byte> bytes)
    {
        foreach (var feature in Features)
        {
            if (bytes.StartsWith(DerivedHeaderOf(feature)))
            {
                return feature;
            }
        }

        return null;
    }

    private static int DerivedComponentCount(Bbs2023Feature feature) => feature switch
    {
        Bbs2023Feature.Baseline => 5,
        Bbs2023Feature.HolderBinding => 6,
        _ => 8,
    };

    // The reason for a header the operation does not accept: the other kind (base or derived) or another supported
    // feature. A header alone, with no payload, and an unrecognized header have no reason (issue #73 Decision 8). Every
    // optional feature the specification defines is implemented since issue #74, so no header maps to
    // UNSUPPORTED_BBS_FEATURE; that reason now stands only for a host whose BBS library lacks a feature's operations.
    private static string? IncompatibleHeaderReason(ReadOnlySpan<byte> bytes, bool expectBase, Bbs2023Feature? expectedFeature)
    {
        if (bytes.Length <= BaseHeader.Length || bytes[0] != BaseHeader[0] || bytes[1] != BaseHeader[1])
        {
            return null;
        }

        (bool IsBase, Bbs2023Feature Feature)? header = bytes[2] switch
        {
            0x02 => (true, Bbs2023Feature.Baseline),
            0x03 => (false, Bbs2023Feature.Baseline),
            0x04 => (true, Bbs2023Feature.HolderBinding),
            0x05 => (false, Bbs2023Feature.HolderBinding),
            0x06 => (true, Bbs2023Feature.Pseudonym),
            0x07 => (false, Bbs2023Feature.Pseudonym),
            0x08 => (true, Bbs2023Feature.HolderBindingPseudonym),
            0x09 => (false, Bbs2023Feature.HolderBindingPseudonym),
            _ => null,
        };

        if (header is not { } recognized)
        {
            return null;
        }

        if (recognized.IsBase != expectBase)
        {
            return ProofProblemCodes.UnexpectedProofKind;
        }

        return expectedFeature is { } feature && feature != recognized.Feature ? ProofProblemCodes.UnexpectedBbsFeature : null;
    }

    internal static bool TryReadMetadata(string? proofValue, [NotNullWhen(true)] out Bbs2023ProofMetadata? metadata)
    {
        metadata = null;
        if (string.IsNullOrEmpty(proofValue))
        {
            return false;
        }

        try
        {
            var bytes = Decode(proofValue);
            foreach (var feature in Features)
            {
                if (bytes.AsSpan().StartsWith(BaseHeaderOf(feature)))
                {
                    var components = ReadHolderBaseProof(bytes.AsMemory(BaseHeader.Length), feature);
                    metadata = new Bbs2023ProofMetadata(Bbs2023ProofKind.Base, feature, components.MandatoryPointers);
                }
            }

            if (DerivedFeatureOf(bytes) is { } derived)
            {
                _ = ReadDerivedProof(bytes.AsMemory(DerivedHeader.Length), derived);
                metadata = new Bbs2023ProofMetadata(Bbs2023ProofKind.Derived, derived, []);
            }

            return metadata is not null;
        }
        catch (Exception ex) when (IsProofValueError(ex))
        {
            return false;
        }
    }

    // A base proof as the holder APIs read it: verification and metadata refuse a proof value whose mandatory pointers
    // RFC 6901 does not allow, as the same malformed proof value (PR #89 review).
    private static BaseProofComponents ReadHolderBaseProof(ReadOnlyMemory<byte> payload, Bbs2023Feature feature)
    {
        var components = ReadBaseProof(payload, feature);
        foreach (var pointer in components.MandatoryPointers)
        {
            _ = JsonPointer.Parse(pointer);
        }

        return components;
    }

    // The one place a proof value's CBOR payload is read, for every header, base or derived: the layout's reader reads the
    // components, and the serializer's encoder for that layout must write them back as exactly the bytes received. That
    // encoder writes CBOR's core deterministic encoding (RFC 8949 §4.2.1: shortest-form integers and lengths, definite
    // lengths only, label-map keys in ascending order, which for unsigned integers is the bytewise order) and no tags, so
    // a value has one encoding. Any other, such as a longer argument, an indefinite-length string or array, label-map keys
    // out of order, a tag or a byte after the array, is a malformed proof value, and so is a value the encoder cannot
    // write (a label above int.MaxValue). RFC 8949 §4.2 leaves such a check to the protocol; the W3C text (§3.2.1 step 6,
    // §3.2.3 step 3) forbids tags on the components and says nothing about a deterministic encoding. A new header's
    // layout passes its reader and its encoder here.
    private static T ReadComponents<T>(ReadOnlyMemory<byte> payload, Func<CborReader, T> read, Func<T, byte[]> encode)
    {
        var components = read(new CborReader(payload));
        if (!payload.Span.SequenceEqual(encode(components)))
        {
            throw new FormatException("A bbs-2023 proofValue must use CBOR's deterministic encoding (RFC 8949 §4.2.1).");
        }

        return components;
    }

    // Every proofValue read, base or derived, is one CBOR array with nothing after it, so verification and the
    // metadata API agree on what a proof value is (PR #89 review).
    private static void RequireCompleteValue(CborReader reader)
    {
        if (reader.BytesRemaining != 0)
        {
            throw new FormatException("A bbs-2023 proofValue must contain exactly one CBOR array.");
        }
    }

    private static bool IsProofValueError(Exception exception)
        => exception is FormatException or ArgumentException or InvalidOperationException
            or OverflowException or CborContentException;

    private static DerivedProofComponents ReadDerivedProof(ReadOnlyMemory<byte> payload, Bbs2023Feature feature)
        => ReadComponents(
            payload,
            reader => ReadDerivedComponents(reader, feature),
            components => EncodeDerivedComponents(
                components.BbsProof, components.LabelMap, components.MandatoryIndexes, components.SelectiveIndexes,
                components.PresentationHeader, components.Feature, components.LengthBbsMessages, components.NymDomain,
                components.Pseudonym));

    private static DerivedProofComponents ReadDerivedComponents(CborReader reader, Bbs2023Feature feature)
    {
        var pseudonymFeature = IsPseudonymFeature(feature);

        var count = reader.ReadStartArray();
        if (count != DerivedComponentCount(feature))
        {
            throw new FormatException(feature switch
            {
                Bbs2023Feature.Baseline => "A bbs-2023 derived proofValue must encode a five-element array.",
                Bbs2023Feature.HolderBinding => "A bbs-2023 holder-binding derived proofValue must encode a six-element array.",
                _ => "A bbs-2023 pseudonym derived proofValue must encode an eight-element array.",
            });
        }

        var bbsProof = reader.ReadByteString();
        var labelMap = ReadCompressedLabelMap(reader);
        var mandatoryIndexes = ReadIntArray(reader);
        var selectiveIndexes = ReadIntArray(reader);
        var presentationHeader = reader.ReadByteString();
        var nymDomain = pseudonymFeature ? reader.ReadByteString() : null;
        var pseudonym = pseudonymFeature ? reader.ReadByteString() : null;
        var lengthBbsMessages = feature == Bbs2023Feature.Baseline ? 0 : ReadCount(reader);
        reader.ReadEndArray();
        RequireCompleteValue(reader);

        // A proof of another length cannot be a BBS proof; checked here so it fails as a malformed
        // proofValue rather than inside the native library.
        if (feature == Bbs2023Feature.Baseline)
        {
            if (bbsProof.Length < BbsProofBaseLength || (bbsProof.Length - BbsProofBaseLength) % BbsProofScalarLength != 0)
            {
                throw new FormatException("A bbs-2023 derived proofValue must carry a BBS proof of 272 + 32·n bytes.");
            }
        }
        else
        {
            RequireFramedProof(bbsProof, selectiveIndexes, lengthBbsMessages, feature);
        }

        // A context is an octet string of at least one byte (draft-05 §4.1; NetCrypto refuses an empty one), and a
        // pseudonym is one compressed G1 point (§4.3); the 1 MiB proofValue limit bounds the context.
        if (pseudonymFeature && (nymDomain!.Length == 0 || pseudonym!.Length != PseudonymLength))
        {
            throw new FormatException(
                "A bbs-2023 pseudonym derived proofValue must carry a nonempty nym_domain and a 48-byte pseudonym.");
        }

        return new DerivedProofComponents(
            bbsProof, labelMap, mandatoryIndexes, selectiveIndexes, presentationHeader, feature, lengthBbsMessages,
            nymDomain, pseudonym);
    }

    // A draft-05 holder-binding or pseudonym proof is framed by the 8-byte big-endian length of the core proof that
    // follows (Blind BBS §5.5.3) and hides the prover's blind and the holder or nym secret (both, with holder binding and
    // pseudonyms) besides the undisclosed issuer messages. The verifier does not pass lengthBBSMessages to NetCrypto,
    // which derives the issuer-message count from the proof: so the component must equal that count, or it would be an
    // unauthenticated field that a holder could change without the proof failing (issue #73 Decision 3, applied to every
    // optional feature by issue #74). Every selective index must address an issuer message.
    private static void RequireFramedProof(
        byte[] bbsProof, IReadOnlyList<int> selectiveIndexes, int lengthBbsMessages, Bbs2023Feature feature)
    {
        var baseLength = ProofBaseLength(feature);
        if (bbsProof.Length < baseLength
            || (bbsProof.Length - baseLength) % BbsProofScalarLength != 0
            || BinaryPrimitives.ReadUInt64BigEndian(bbsProof) != (ulong)(bbsProof.Length - HolderBindingFrameLength))
        {
            throw new FormatException(feature switch
            {
                Bbs2023Feature.HolderBinding =>
                    "A bbs-2023 holder-binding derived proofValue must carry a framed Blind BBS proof of 8 + 336 + 32·n bytes.",
                Bbs2023Feature.Pseudonym =>
                    "A bbs-2023 pseudonym derived proofValue must carry a framed pseudonym proof of 8 + 336 + 32·n bytes.",
                _ => "A bbs-2023 holder-binding pseudonym derived proofValue must carry a framed pseudonym proof of 8 + 368 + 32·n bytes.",
            });
        }

        var undisclosed = (bbsProof.Length - baseLength) / BbsProofScalarLength;
        if ((long)selectiveIndexes.Count + undisclosed != lengthBbsMessages
            || selectiveIndexes.Any(index => index < 0 || index >= lengthBbsMessages))
        {
            throw new FormatException(feature == Bbs2023Feature.HolderBinding
                ? "A bbs-2023 holder-binding derived proofValue's lengthBBSMessages must equal the message count its BBS proof covers."
                : "A bbs-2023 pseudonym derived proofValue's lengthBBSMessages must equal the message count its BBS proof covers.");
        }
    }

    private static int ReadCount(CborReader reader)
    {
        if (reader.PeekState() != CborReaderState.UnsignedInteger)
        {
            throw new FormatException("A bbs-2023 lengthBBSMessages must be an unsigned integer.");
        }

        var value = reader.ReadUInt64();
        return value <= int.MaxValue
            ? (int)value
            : throw new FormatException("A bbs-2023 lengthBBSMessages is out of range.");
    }

    // --- compression helpers (VC Data Integrity 1.1 §4.7.6 / §4.7.7) ---

    // compressLabelMap (§4.7.6): the map from the reveal document's canonical labels ("c14n<int>")
    // to the HMAC-shuffled labels ("b<int>") becomes a CBOR map of the integer suffixes.
    private static void WriteCompressedLabelMap(CborWriter writer, IReadOnlyDictionary<string, string> labelMap)
    {
        var compressed = new SortedDictionary<int, int>();
        foreach (var (key, value) in labelMap)
        {
            compressed[StripLabel(key, "c14n")] = StripLabel(value, "b");
        }

        writer.WriteStartMap(compressed.Count);
        foreach (var (key, value) in compressed)
        {
            writer.WriteUInt32((uint)key);
            writer.WriteUInt32((uint)value);
        }

        writer.WriteEndMap();
    }

    // decompressLabelMap (§4.7.7): keys are the reveal document's canonical labels ("c14n<int>"),
    // values the HMAC-shuffled labels ("b<int>"), as the reference writes and reads them.
    private static IReadOnlyDictionary<string, string> ReadCompressedLabelMap(CborReader reader)
    {
        var count = reader.ReadStartMap();
        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        for (var i = 0; i < count; i++)
        {
            var key = reader.ReadUInt32();
            var value = reader.ReadUInt32();
            map["c14n" + key.ToString(CultureInfo.InvariantCulture)] = "b" + value.ToString(CultureInfo.InvariantCulture);
        }

        reader.ReadEndMap();
        return map;
    }

    private static void WriteIntArray(CborWriter writer, IReadOnlyList<int> values)
    {
        writer.WriteStartArray(values.Count);
        foreach (var value in values)
        {
            writer.WriteInt32(value);
        }

        writer.WriteEndArray();
    }

    private static IReadOnlyList<int> ReadIntArray(CborReader reader)
    {
        var count = reader.ReadStartArray();
        var values = new List<int>(count ?? 0);
        while (reader.PeekState() != CborReaderState.EndArray)
        {
            values.Add(reader.ReadInt32());
        }

        reader.ReadEndArray();
        return values;
    }

    private static IReadOnlyList<string> ReadStringArray(CborReader reader)
    {
        var count = reader.ReadStartArray();
        var values = new List<string>(count ?? 0);
        while (reader.PeekState() != CborReaderState.EndArray)
        {
            values.Add(reader.ReadTextString());
        }

        reader.ReadEndArray();
        return values;
    }

    // Strips the expected label prefix and parses the integer suffix.
    private static int StripLabel(string label, string prefix)
    {
        if (!label.StartsWith(prefix, StringComparison.Ordinal)
            || !int.TryParse(label.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var value))
        {
            throw new FormatException($"Label '{label}' is not of the form '{prefix}<integer>'.");
        }

        return value;
    }

    private static string Encode(byte[] header, byte[] cbor)
    {
        var buffer = new byte[header.Length + cbor.Length];
        header.CopyTo(buffer, 0);
        cbor.CopyTo(buffer, header.Length);
        var encoded = Multibase.Encode(buffer, MultibaseEncoding.Base64Url);

        // The parser refuses anything longer, so a suite must never hand one out.
        if (encoded.Length > MaxProofValueLength)
        {
            throw new ProofGenerationException($"The bbs-2023 proofValue would exceed {MaxProofValueLength} characters.");
        }

        return encoded;
    }

    private static ReadOnlyMemory<byte> DecodeHeadered(string proofValue, byte[] header, string kind)
    {
        var bytes = Decode(proofValue);
        if (!bytes.AsSpan().StartsWith(header))
        {
            throw new FormatException($"The proofValue header does not match the bbs-2023 {kind} proof header.");
        }

        return bytes.AsMemory(header.Length);
    }

    private static byte[] Decode(string proofValue)
    {
        ArgumentException.ThrowIfNullOrEmpty(proofValue);
        if (proofValue[0] != 'u')
        {
            throw new FormatException("A bbs-2023 proofValue must be multibase base64url-no-pad ('u' prefix).");
        }

        if (!Multibase.TryDecode(proofValue, out var bytes, out var encoding, MaxProofValueLength) || encoding != MultibaseEncoding.Base64Url)
        {
            throw new FormatException("The bbs-2023 proofValue is not valid multibase base64url-no-pad.");
        }

        return bytes;
    }
}
