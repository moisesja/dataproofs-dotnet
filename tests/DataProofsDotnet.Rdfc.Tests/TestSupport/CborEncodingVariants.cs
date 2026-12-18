using System.Collections.Immutable;
using System.Numerics;
using System.Text.Json;
using NetCid;

namespace DataProofsDotnet.Rdfc.Tests.TestSupport;

/// <summary>
/// A CBOR data item with its encoding choices kept: the width of its argument, an indefinite length (a string in one or
/// two chunks) and a tag. A test-side model, written independently of the library's reader and writer, so that one item
/// of a proof value can be rewritten in another encoding of the same value (RFC 8949 §4.1, §4.2.1).
/// </summary>
/// <remarks>Major types 0 to 6 only; floating-point and simple values do not occur in a bbs-2023 proof value.</remarks>
internal sealed record CborItem(int Major, ulong Value, byte[]? Bytes, ImmutableArray<CborItem> Items)
{
    /// <summary>The argument's width in bytes (1, 2, 4 or 8), or 0 for the preferred (shortest) form.</summary>
    public int Width { get; init; }

    public bool Indefinite { get; init; }

    /// <summary>For an indefinite-length string, two chunks instead of one.</summary>
    public bool TwoChunks { get; init; }

    public ulong? Tag { get; init; }

    /// <summary>The integer, the string's length, the array's item count or the map's entry count.</summary>
    public ulong Argument => Major switch
    {
        0 or 1 => Value,
        2 or 3 => (ulong)Bytes!.Length,
        4 => (ulong)Items.Length,
        _ => (ulong)Items.Length / 2,
    };

    /// <summary>The width of the shortest form of an argument (RFC 8949 §4.2.1): 0 when it fits the initial byte.</summary>
    public static int PreferredWidth(ulong value)
        => value < 24 ? 0 : value <= byte.MaxValue ? 1 : value <= ushort.MaxValue ? 2 : value <= uint.MaxValue ? 4 : 8;

    public byte[] Encode()
    {
        var output = new List<byte>();
        Write(output);
        return [.. output];
    }

    private void Write(List<byte> output)
    {
        if (Tag is { } tag)
        {
            WriteHead(output, 6, tag, 0);
        }

        if (Major is 0 or 1)
        {
            WriteHead(output, Major, Value, Width);
            return;
        }

        if (Major is 2 or 3)
        {
            if (!Indefinite)
            {
                WriteHead(output, Major, (ulong)Bytes!.Length, Width);
                output.AddRange(Bytes);
                return;
            }

            output.Add((byte)((Major << 5) | 31));
            var split = Bytes!.Length / 2;
            byte[][] chunks = TwoChunks ? [Bytes[..split], Bytes[split..]] : [Bytes];
            foreach (var chunk in chunks)
            {
                WriteHead(output, Major, (ulong)chunk.Length, 0);
                output.AddRange(chunk);
            }

            output.Add(0xff);
            return;
        }

        if (Indefinite)
        {
            output.Add((byte)((Major << 5) | 31));
        }
        else
        {
            WriteHead(output, Major, Argument, Width);
        }

        foreach (var item in Items)
        {
            item.Write(output);
        }

        if (Indefinite)
        {
            output.Add(0xff);
        }
    }

    private static void WriteHead(List<byte> output, int major, ulong value, int width)
    {
        width = width == 0 ? PreferredWidth(value) : width;
        if (width == 0)
        {
            output.Add((byte)((major << 5) | (int)value));
            return;
        }

        output.Add((byte)((major << 5) | (24 + BitOperations.Log2((uint)width))));
        for (var shift = (width - 1) * 8; shift >= 0; shift -= 8)
        {
            output.Add((byte)(value >> shift));
        }
    }

    /// <summary>Reads one item and its encoding choices: <c>Decode(x).Encode()</c> equals <c>x</c> for anything
    /// <see cref="Encode"/> writes.</summary>
    public static CborItem Decode(ReadOnlySpan<byte> data, out int consumed)
    {
        var offset = 0;
        var item = Read(data, ref offset);
        consumed = offset;
        return item;
    }

    private static CborItem Read(ReadOnlySpan<byte> data, ref int offset)
    {
        var (major, value, width, indefinite) = ReadHead(data, ref offset);
        switch (major)
        {
            case 6:
                return Read(data, ref offset) with { Tag = value };
            case 0 or 1:
                return new CborItem(major, value, null, []) { Width = width };
            case 2 or 3 when indefinite:
            {
                var bytes = new List<byte>();
                var chunks = 0;
                while (data[offset] != 0xff)
                {
                    var (_, length, _, _) = ReadHead(data, ref offset);
                    bytes.AddRange(data.Slice(offset, (int)length));
                    offset += (int)length;
                    chunks++;
                }

                offset++;
                return new CborItem(major, 0, [.. bytes], []) { Indefinite = true, TwoChunks = chunks > 1 };
            }

            case 2 or 3:
            {
                var bytes = data.Slice(offset, (int)value).ToArray();
                offset += (int)value;
                return new CborItem(major, 0, bytes, []) { Width = width };
            }

            case 4 or 5:
            {
                var items = ImmutableArray.CreateBuilder<CborItem>();
                if (indefinite)
                {
                    while (data[offset] != 0xff)
                    {
                        items.Add(Read(data, ref offset));
                    }

                    offset++;
                }
                else
                {
                    for (ulong i = 0; i < (major == 5 ? value * 2 : value); i++)
                    {
                        items.Add(Read(data, ref offset));
                    }
                }

                return new CborItem(major, 0, null, items.ToImmutable()) { Width = width, Indefinite = indefinite };
            }

            default:
                throw new FormatException($"CBOR major type {major} is not modelled.");
        }
    }

    private static (int Major, ulong Value, int Width, bool Indefinite) ReadHead(ReadOnlySpan<byte> data, ref int offset)
    {
        var initial = data[offset++];
        var major = initial >> 5;
        var info = initial & 31;
        if (info < 24)
        {
            return (major, (ulong)info, 0, false);
        }

        if (info == 31)
        {
            return (major, 0, 0, true);
        }

        var width = 1 << (info - 24);
        ulong value = 0;
        for (var i = 0; i < width; i++)
        {
            value = (value << 8) | data[offset++];
        }

        return (major, value, width == PreferredWidth(value) ? 0 : width, false);
    }

    /// <summary>The same value with every encoding choice reset and map entries in key order, so two encodings of one
    /// value (RFC 8949 §2) normalize alike. The self-described CBOR tag 55799 (§3.4.6), which leaves the value as it
    /// is, is dropped; any other tag is kept.</summary>
    public CborItem Normalize()
    {
        var items = Items.Select(item => item.Normalize()).ToImmutableArray();
        if (Major == 5)
        {
            items = [.. Enumerable.Range(0, items.Length / 2)
                .Select(i => (Key: items[2 * i], Value: items[(2 * i) + 1]))
                .OrderBy(entry => Convert.ToHexString(entry.Key.Encode()), StringComparer.Ordinal)
                .SelectMany(entry => new[] { entry.Key, entry.Value })];
        }

        return this with { Items = items, Width = 0, Indefinite = false, TwoChunks = false, Tag = Tag == 55799 ? null : Tag };
    }

    public bool SameValueAs(CborItem other) => Normalize().Encode().AsSpan().SequenceEqual(other.Normalize().Encode());

    /// <summary>RFC 8949 §4.2.1 core deterministic encoding, with no tag anywhere.</summary>
    public bool IsDeterministic()
    {
        if (Width != 0 || Indefinite || Tag is not null || !Items.All(item => item.IsDeterministic()))
        {
            return false;
        }

        for (var i = 2; Major == 5 && i < Items.Length; i += 2)
        {
            if (string.CompareOrdinal(Convert.ToHexString(Items[i - 2].Encode()), Convert.ToHexString(Items[i].Encode())) >= 0)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>True when <paramref name="data"/> is one item in the core deterministic encoding and nothing else.</summary>
    public static bool IsDeterministic(ReadOnlySpan<byte> data)
        => Decode(data, out var consumed) is var item && consumed == data.Length && item.IsDeterministic();

    public CborItem Replace(ReadOnlySpan<int> path, Func<CborItem, CborItem> change)
        => path.IsEmpty ? change(this) : this with { Items = Items.SetItem(path[0], Items[path[0]].Replace(path[1..], change)) };

    public IEnumerable<(int[] Path, CborItem Item)> Walk(int[]? path = null)
    {
        path ??= [];
        yield return (path, this);
        for (var i = 0; i < Items.Length; i++)
        {
            foreach (var nested in Items[i].Walk([.. path, i]))
            {
                yield return nested;
            }
        }
    }
}

/// <summary>One rewrite of a bbs-2023 proof value: the form, the component it applies to, the item, and the proof value.
/// <see cref="SameValue"/> is true when the payload is another encoding of the original value.</summary>
internal sealed record CborEncodingVariant(string Form, string Component, string Item, string ProofValue, byte[] Payload, bool SameValue)
{
    public override string ToString() => $"{Form} on {Item}";
}

/// <summary>
/// Every single-item rewrite of a bbs-2023 proof value's CBOR payload: each item's argument in each longer width,
/// each string and container with an indefinite length, a tag on each item, the label map's keys out of order or
/// repeated, a label above what the serializer writes, trailing bytes, and an extra or repeated component.
/// </summary>
internal static class CborEncodingVariants
{
    public const string ComponentsArray = "components array";
    public const string AfterTheArray = "after the array";

    private static readonly string[] BaseComponents = ["bbsSignature", "bbsHeader", "publicKey", "hmacKey", "mandatoryPointers"];

    private static readonly string[] DerivedComponents =
        ["bbsProof", "compressedLabelMap", "mandatoryIndexes", "selectiveIndexes", "presentationHeader", "lengthBBSMessages"];

    // The pseudonym layouts (issue #74): the base adds signer_nym_entropy; the derived value carries nym_domain and the
    // pseudonym before lengthBBSMessages.
    private static readonly string[] PseudonymBaseComponents = [.. BaseComponents, "signer_nym_entropy"];

    private static readonly string[] PseudonymDerivedComponents =
        ["bbsProof", "compressedLabelMap", "mandatoryIndexes", "selectiveIndexes", "presentationHeader", "nym_domain", "pseudonym", "lengthBBSMessages"];

    /// <summary>The bytes of a proof value, header included, decoded up to the library's 1 MiB proof value limit.</summary>
    public static byte[] Decode(string proofValue)
        => Multibase.TryDecode(proofValue, out var bytes, out var encoding, 1024 * 1024) && encoding == MultibaseEncoding.Base64Url
            ? bytes
            : throw new FormatException("Not a multibase base64url-no-pad value.");

    public static IReadOnlyList<string> ComponentsOf(string proofValue) => Decode(proofValue)[2] switch
    {
        0x02 or 0x04 => BaseComponents,
        0x06 or 0x08 => PseudonymBaseComponents,
        0x07 or 0x09 => PseudonymDerivedComponents,
        _ => DerivedComponents,
    };

    public static CborItem Payload(string proofValue)
    {
        var payload = Decode(proofValue).AsSpan(3);
        var root = CborItem.Decode(payload, out var consumed);
        if (consumed != payload.Length || !root.Encode().AsSpan().SequenceEqual(payload))
        {
            throw new InvalidOperationException("The fixture's payload does not round-trip through the test model.");
        }

        return root;
    }

    public static IEnumerable<CborEncodingVariant> Of(string proofValue)
    {
        var header = Decode(proofValue)[..3];
        var names = ComponentsOf(proofValue);
        var root = Payload(proofValue);

        CborEncodingVariant Variant(string form, string component, string item, byte[] payload, bool sameValue)
            => new(form, component, item, Multibase.Encode([.. header, .. payload], MultibaseEncoding.Base64Url), payload, sameValue);

        foreach (var (path, item) in root.Walk())
        {
            var component = path.Length == 0 ? ComponentsArray : names[path[0]];
            var where = path.Length switch
            {
                0 => ComponentsArray,
                1 => component,
                _ when component == "compressedLabelMap" => $"{component} {(path[1] % 2 == 0 ? "key" : "value")} {path[1] / 2}",
                _ => $"{component}[{path[1]}]",
            };

            byte[] With(Func<CborItem, CborItem> change) => root.Replace(path, change).Encode();

            foreach (var width in (int[])[1, 2, 4, 8])
            {
                if (width > CborItem.PreferredWidth(item.Argument))
                {
                    yield return Variant($"argument in {width} byte{(width > 1 ? "s" : "")}", component, where,
                        With(i => i with { Width = width }), true);
                }
            }

            if (item.Major is 2 or 3)
            {
                yield return Variant("indefinite length, one chunk", component, where, With(i => i with { Indefinite = true }), true);
                if (item.Bytes!.Length >= 2)
                {
                    yield return Variant("indefinite length, two chunks", component, where,
                        With(i => i with { Indefinite = true, TwoChunks = true }), true);
                }
            }
            else if (item.Major is 4 or 5)
            {
                yield return Variant("indefinite length", component, where, With(i => i with { Indefinite = true }), true);
            }

            yield return Variant("tag 55799", component, where, With(i => i with { Tag = 55799 }), true);
            if (item.Major == 2)
            {
                // Tag 64 (RFC 8746, uint8 typed array) is what some encoders put on a byte array.
                yield return Variant("tag 64", component, where, With(i => i with { Tag = 64 }), false);
            }

            if (item.Major == 5 && item.Items.Length >= 2)
            {
                // Deterministically encoded, but above the int labels the serializer writes: the last key, so the keys
                // stay in order, and the first value.
                yield return Variant("label above int.MaxValue", component, where,
                    With(i => i with { Items = i.Items.SetItem(i.Items.Length - 2, i.Items[^2] with { Value = 1UL << 31 }) }), false);
                yield return Variant("label above int.MaxValue", component, where,
                    With(i => i with { Items = i.Items.SetItem(1, i.Items[1] with { Value = 1UL << 31 }) }), false);
            }

            if (item.Major == 5 && item.Items.Length >= 4)
            {
                var swapped = item.Items.SetItem(0, item.Items[2]).SetItem(1, item.Items[3]).SetItem(2, item.Items[0]).SetItem(3, item.Items[1]);
                yield return Variant("map keys out of order", component, where, With(i => i with { Items = swapped }), true);
                yield return Variant("map key repeated", component, where,
                    With(i => i with { Items = i.Items.Insert(2, i.Items[1]).Insert(2, i.Items[0]) }), false);
            }
        }

        var payload = root.Encode();
        yield return Variant("trailing byte", AfterTheArray, AfterTheArray, [.. payload, 0x00], false);
        yield return Variant("trailing item", AfterTheArray, AfterTheArray, [.. payload, 0x80], false);
        yield return Variant("extra component", ComponentsArray, ComponentsArray,
            (root with { Items = root.Items.Add(new CborItem(0, 0, null, [])) }).Encode(), false);
        for (var i = 0; i < root.Items.Length; i++)
        {
            yield return Variant("repeated component", names[i], names[i],
                (root with { Items = root.Items.Insert(i, root.Items[i]) }).Encode(), false);
        }
    }

    /// <summary>The proof value of a secured document.</summary>
    public static string ProofValueOf(JsonElement secured) => secured.GetProperty("proof").GetProperty("proofValue").GetString()!;

    /// <summary>The secured document with its proof value replaced.</summary>
    public static JsonElement WithProofValue(JsonElement secured, string proofValue)
        => Fx.Mutate(secured, document => document["proof"]!["proofValue"] = proofValue);
}
