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
/// three-byte header (<c>0xd9 0x5d 0x02</c> base / <c>0xd9 0x5d 0x03</c> derived) and a
/// definite-length CBOR array of the components, with no CBOR tags on the components
/// themselves (spec §3.2.1). The header is carried as raw bytes — it is not a CBOR tag —
/// so encoding writes only the array after the literal header bytes.
/// </para>
/// <para>Stateless; each call uses a fresh writer/reader.</para>
/// </remarks>
internal static class Bbs2023ProofValue
{
    // Three-byte proofValue headers (baseline feature). These are literal prefix bytes that
    // happen to read as a CBOR tag (0xd95d02 / 0xd95d03) but are written/parsed as raw bytes.
    private static readonly byte[] BaseHeader = [0xd9, 0x5d, 0x02];
    private static readonly byte[] DerivedHeader = [0xd9, 0x5d, 0x03];
    private static readonly string EncodedBaseHeader = Multibase.Encode(BaseHeader, MultibaseEncoding.Base64Url);
    private static readonly byte[] EncodedBaseHeaderUtf8 = Encoding.ASCII.GetBytes(EncodedBaseHeader);

    // Three header bytes form a complete base64url group, so a base proof value starts with these five characters.
    // Filtering a proof set reads only that prefix. When the prefix is written without an escape, it is compared in
    // the raw UTF-8 token, so a competing proof value is not copied (PR #90 review 2). A prefix holding an escape is
    // unescaped through GetString, so every JSON spelling of a value compares the same. A matching candidate still
    // goes through the bounded decoder and the base parser. The element must be a JSON string.
    internal static bool HasBaseHeader(JsonElement proofValue)
    {
        // The raw token of a string includes its quotes. Before the first escape, the decoded characters are the
        // raw bytes, so an escape-free prefix that differs from the header's ASCII bytes cannot decode to it.
        var token = JsonMarshal.GetRawUtf8Value(proofValue);
        var prefix = token[1..Math.Min(token.Length, EncodedBaseHeaderUtf8.Length + 1)];
        return prefix.IndexOf((byte)'\\') < 0
            ? prefix.SequenceEqual(EncodedBaseHeaderUtf8)
            : proofValue.GetString()!.StartsWith(EncodedBaseHeader, StringComparison.Ordinal);
    }

    /// <summary>The decoded components of a <c>bbs-2023</c> base proof.</summary>
    internal readonly record struct BaseProofComponents(
        byte[] BbsSignature,
        byte[] BbsHeader,
        byte[] PublicKey,
        byte[] HmacKey,
        IReadOnlyList<string> MandatoryPointers);

    /// <summary>The decoded components of a <c>bbs-2023</c> derived proof.</summary>
    internal readonly record struct DerivedProofComponents(
        byte[] BbsProof,
        IReadOnlyDictionary<string, string> LabelMap,
        IReadOnlyList<int> MandatoryIndexes,
        IReadOnlyList<int> SelectiveIndexes,
        byte[] PresentationHeader)
    {
        internal int UndisclosedMessageCount => (BbsProof.Length - BbsProofBaseLength) / BbsProofScalarLength;
    }

    /// <summary>Serializes a base proof to its <c>u2V0C…</c> multibase <c>proofValue</c> (§3.2.1).</summary>
    public static string SerializeBaseProof(
        ReadOnlySpan<byte> bbsSignature,
        ReadOnlySpan<byte> bbsHeader,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> hmacKey,
        IReadOnlyList<string> mandatoryPointers)
    {
        ArgumentNullException.ThrowIfNull(mandatoryPointers);

        var writer = new CborWriter();
        writer.WriteStartArray(5);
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
        writer.WriteEndArray();

        return Encode(BaseHeader, writer.Encode());
    }

    public const int BbsSignatureLength = 80;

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

    /// <summary>Parses a <c>u2V0C…</c> base proof <c>proofValue</c> (§3.2.2).</summary>
    public static BaseProofComponents ParseBaseProof(string proofValue)
        => ReadBaseProof(DecodeHeadered(proofValue, BaseHeader, "base"));

    // The whole value must be the one CBOR array, at derivation as at verification (PR #89 review).
    private static BaseProofComponents ReadBaseProof(ReadOnlyMemory<byte> payload)
    {
        var reader = new CborReader(payload);

        var count = reader.ReadStartArray();
        if (count != 5)
        {
            throw new FormatException("A bbs-2023 base proofValue must encode a five-element array.");
        }

        var bbsSignature = reader.ReadByteString();
        var bbsHeader = reader.ReadByteString();
        var publicKey = reader.ReadByteString();
        var hmacKey = reader.ReadByteString();
        var mandatoryPointers = ReadStringArray(reader);
        reader.ReadEndArray();
        RequireCompleteValue(reader);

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

        return new BaseProofComponents(bbsSignature, bbsHeader, publicKey, hmacKey, mandatoryPointers);
    }

    /// <summary>Serializes a derived proof to its <c>u2V0D…</c> multibase <c>proofValue</c> (§3.2.3).</summary>
    public static string SerializeDerivedProof(
        ReadOnlySpan<byte> bbsProof,
        IReadOnlyDictionary<string, string> labelMap,
        IReadOnlyList<int> mandatoryIndexes,
        IReadOnlyList<int> selectiveIndexes,
        ReadOnlySpan<byte> presentationHeader)
    {
        ArgumentNullException.ThrowIfNull(labelMap);
        ArgumentNullException.ThrowIfNull(mandatoryIndexes);
        ArgumentNullException.ThrowIfNull(selectiveIndexes);

        var writer = new CborWriter();
        writer.WriteStartArray(5);
        writer.WriteByteString(bbsProof);
        WriteCompressedLabelMap(writer, labelMap);
        WriteIntArray(writer, mandatoryIndexes);
        WriteIntArray(writer, selectiveIndexes);
        writer.WriteByteString(presentationHeader);
        writer.WriteEndArray();

        return Encode(DerivedHeader, writer.Encode());
    }

    /// <summary>Parses a <c>u2V0D…</c> derived proof <c>proofValue</c> (§3.2.4).</summary>
    public static DerivedProofComponents ParseDerivedProof(string proofValue)
        => ReadDerivedProof(DecodeHeadered(proofValue, DerivedHeader, "derived"));

    // A recognized incompatible header explains a kind or feature mismatch without
    // inspecting its unsupported payload.
    internal static bool TryParseBaseProof(
        string proofValue, out BaseProofComponents components, out string? reason)
        => TryParseProof(proofValue, BaseHeader, DerivedHeader[2],
            static payload => ReadHolderBaseProof(payload), out components, out reason);

    internal static bool TryParseDerivedProof(
        string proofValue, out DerivedProofComponents components, out string? reason)
        => TryParseProof(proofValue, DerivedHeader, BaseHeader[2],
            static payload => ReadDerivedProof(payload), out components, out reason);

    private static bool TryParseProof<T>(
        string proofValue, byte[] header, byte otherKind, Func<ReadOnlyMemory<byte>, T> readProof,
        out T components, out string? reason) where T : struct
    {
        components = default;
        reason = null;

        try
        {
            var bytes = Decode(proofValue);
            if (!bytes.AsSpan().StartsWith(header))
            {
                reason = IncompatibleHeaderReason(bytes, header, otherKind);
                return false;
            }

            components = readProof(bytes.AsMemory(header.Length));
            return true;
        }
        catch (Exception ex) when (IsProofValueError(ex))
        {
            return false;
        }
    }

    private static string? IncompatibleHeaderReason(ReadOnlySpan<byte> bytes, byte[] header, byte otherKind)
    {
        if (bytes.Length <= header.Length || bytes[0] != header[0] || bytes[1] != header[1])
        {
            return null;
        }

        return bytes[2] switch
        {
            var kind when kind == otherKind => ProofProblemCodes.UnexpectedProofKind,
            >= 0x04 and <= 0x09 => ProofProblemCodes.UnsupportedBbsFeature,
            _ => null,
        };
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
            if (bytes.AsSpan().StartsWith(BaseHeader))
            {
                var components = ReadHolderBaseProof(bytes.AsMemory(BaseHeader.Length));
                metadata = new Bbs2023ProofMetadata(Bbs2023ProofKind.Base, components.MandatoryPointers);
            }
            else if (bytes.AsSpan().StartsWith(DerivedHeader))
            {
                _ = ReadDerivedProof(bytes.AsMemory(DerivedHeader.Length));
                metadata = new Bbs2023ProofMetadata(Bbs2023ProofKind.Derived, []);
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
    private static BaseProofComponents ReadHolderBaseProof(ReadOnlyMemory<byte> payload)
    {
        var components = ReadBaseProof(payload);
        foreach (var pointer in components.MandatoryPointers)
        {
            _ = JsonPointer.Parse(pointer);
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

    private static DerivedProofComponents ReadDerivedProof(ReadOnlyMemory<byte> payload)
    {
        var reader = new CborReader(payload);

        var count = reader.ReadStartArray();
        if (count != 5)
        {
            throw new FormatException("A bbs-2023 derived proofValue must encode a five-element array.");
        }

        var bbsProof = reader.ReadByteString();
        var labelMap = ReadCompressedLabelMap(reader);
        var mandatoryIndexes = ReadIntArray(reader);
        var selectiveIndexes = ReadIntArray(reader);
        var presentationHeader = reader.ReadByteString();
        reader.ReadEndArray();
        RequireCompleteValue(reader);

        // A proof of another length cannot be a BBS proof; checked here so it fails as a malformed
        // proofValue rather than inside the native library.
        if (bbsProof.Length < BbsProofBaseLength || (bbsProof.Length - BbsProofBaseLength) % BbsProofScalarLength != 0)
        {
            throw new FormatException("A bbs-2023 derived proofValue must carry a BBS proof of 272 + 32·n bytes.");
        }

        return new DerivedProofComponents(bbsProof, labelMap, mandatoryIndexes, selectiveIndexes, presentationHeader);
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
