using System.Formats.Cbor;
using NetCrypto;

namespace DataProofsDotnet.Cose.Tests.TestSupport;

/// <summary>
/// Test-side helpers: NetCrypto signer construction from raw keys and adversarial COSE_Sign1
/// CBOR construction (System.Formats.Cbor is test tooling here; the AC-7 ban applies to the
/// public API of src/ packages).
/// </summary>
internal static class TestCose
{
    internal static readonly DefaultCryptoProvider Crypto = new();
    internal static readonly DefaultKeyGenerator KeyGenerator = new();

    internal static ISigner SignerFor(KeyType keyType, byte[] privateKey) =>
        new KeyPairSigner(KeyGenerator.FromPrivateKey(keyType, privateKey), Crypto);

    /// <summary>Builds a COSE_Sign1 message with full control over every field (Lax conformance).</summary>
    internal static byte[] BuildSign1(
        Action<CborWriter>? writeProtectedMap,
        Action<CborWriter>? writeUnprotectedMap,
        byte[]? payload,
        byte[] signature,
        ulong? tag = 18)
    {
        byte[] protectedBytes = [];
        if (writeProtectedMap is not null)
        {
            var protectedWriter = new CborWriter(CborConformanceMode.Lax);
            writeProtectedMap(protectedWriter);
            protectedBytes = protectedWriter.Encode();
        }

        var writer = new CborWriter(CborConformanceMode.Lax);
        if (tag is { } t)
        {
            writer.WriteTag((CborTag)t);
        }

        writer.WriteStartArray(4);
        writer.WriteByteString(protectedBytes);
        if (writeUnprotectedMap is not null)
        {
            writeUnprotectedMap(writer);
        }
        else
        {
            writer.WriteStartMap(0);
            writer.WriteEndMap();
        }

        if (payload is null)
        {
            writer.WriteNull();
        }
        else
        {
            writer.WriteByteString(payload);
        }

        writer.WriteByteString(signature);
        writer.WriteEndArray();
        return writer.Encode();
    }

    /// <summary>
    /// Builds a tagged COSE_Sign1 with caller-controlled header maps and a valid signature over
    /// them, so a verification failure can only come from header processing, not from a bad
    /// signature.
    /// </summary>
    internal static async Task<byte[]> SignSign1Async(
        ISigner signer,
        Action<CborWriter> writeProtectedMap,
        Action<CborWriter>? writeUnprotectedMap,
        byte[] payload)
    {
        var protectedWriter = new CborWriter(CborConformanceMode.Lax);
        writeProtectedMap(protectedWriter);
        byte[] protectedBytes = protectedWriter.Encode();

        // Sig_structure = ["Signature1", protected, external_aad (empty), payload] (RFC 9052 §4.4).
        var sigInput = new CborWriter(CborConformanceMode.Canonical);
        sigInput.WriteStartArray(4);
        sigInput.WriteTextString("Signature1");
        sigInput.WriteByteString(protectedBytes);
        sigInput.WriteByteString([]);
        sigInput.WriteByteString(payload);
        sigInput.WriteEndArray();
        byte[] signature = await signer.SignAsync(sigInput.Encode());

        return BuildSign1(writer => writer.WriteEncodedValue(protectedBytes), writeUnprotectedMap, payload, signature);
    }

    /// <summary>Writes <c>{1: alg}</c> — the minimal protected header map.</summary>
    internal static Action<CborWriter> ProtectedAlg(long algorithmId) => writer =>
    {
        writer.WriteStartMap(1);
        writer.WriteInt64(1);
        writer.WriteInt64(algorithmId);
        writer.WriteEndMap();
    };

    /// <summary>Prefixes <paramref name="encoded"/> with an extra CBOR tag.</summary>
    internal static byte[] PrependTag(ulong tag, byte[] encoded)
    {
        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteTag((CborTag)tag);
        writer.WriteEncodedValue(encoded);
        return writer.Encode();
    }

    /// <summary>Removes the leading CBOR tag from <paramref name="encoded"/>.</summary>
    internal static byte[] StripLeadingTag(byte[] encoded)
    {
        var reader = new CborReader(encoded, CborConformanceMode.Lax);
        reader.ReadTag();
        return reader.ReadEncodedValue().ToArray();
    }

    /// <summary>Returns a copy of <paramref name="bytes"/> with the byte at <paramref name="index"/> XOR-flipped.</summary>
    internal static byte[] FlipByte(byte[] bytes, Index index)
    {
        byte[] copy = (byte[])bytes.Clone();
        copy[index] ^= 0x01;
        return copy;
    }
}
