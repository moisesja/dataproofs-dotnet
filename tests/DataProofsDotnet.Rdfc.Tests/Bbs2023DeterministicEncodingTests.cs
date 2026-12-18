using System.Formats.Cbor;
using System.Text.Json;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCid;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// A bbs-2023 proof value must be in CBOR's core deterministic encoding (RFC 8949 §4.2.1), the one encoding this
/// library's serializer writes: shortest-form integers and lengths, definite lengths, label-map keys in order, no tags and
/// nothing after the components array. Each variant rewrites one item of a published proof value
/// (<see cref="CborEncodingVariants"/>); every reader refuses each as a malformed proof value, with the result it gives
/// any malformed proof value. The holder-binding entry points are tested in <see cref="Bbs2023HolderBindingTests"/>.
/// </summary>
public sealed class Bbs2023DeterministicEncodingTests
{
    private static readonly byte[] PresentationHeader = Convert.FromHexString("113377aa");

    // One published proof value per header: the W3C baseline vectors, the W3C holder-binding base and the pinned Grotto
    // holder-binding reveal (fixture PROVENANCE.md).
    private static readonly Dictionary<string, string> Fixtures = new(StringComparer.Ordinal)
    {
        ["0x02"] = CborEncodingVariants.ProofValueOf(Vector("addSignedSDBase.json")),
        ["0x03"] = CborEncodingVariants.ProofValueOf(Vector("derivedRevealDocument.json")),
        ["0x04"] = CborEncodingVariants.ProofValueOf(Vector("HolderBinding", "addSignedSDBase.json")),
        ["0x05"] = CborEncodingVariants.ProofValueOf(Fx.Json("generated", "bbs-2023-holder-binding", "grotto-derived-reveal.json")),
    };

    public static TheoryData<string, string, string> Forms()
    {
        var data = new TheoryData<string, string, string>();
        foreach (var (header, proofValue) in Fixtures)
        {
            foreach (var (form, component) in CborEncodingVariants.Of(proofValue).Select(v => (v.Form, v.Component)).Distinct())
            {
                data.Add(header, form, component);
            }
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Forms))]
    public void TheReaderRefusesEveryEncodingButTheDeterministicOne(string header, string form, string component)
    {
        var proofValue = Fixtures[header];
        var original = CborEncodingVariants.Payload(proofValue);
        var variants = CborEncodingVariants.Of(proofValue).Where(v => v.Form == form && v.Component == component).ToList();

        // Positive control: the published value is deterministic and reads.
        original.IsDeterministic().Should().BeTrue();
        Parses(proofValue).Should().BeTrue();

        variants.Should().NotBeEmpty();
        foreach (var variant in variants)
        {
            if (variant.SameValue)
            {
                CborItem.Decode(variant.Payload, out _).SameValueAs(original).Should().BeTrue($"{variant} re-encodes the same value");
            }

            Parses(variant.ProofValue).Should().BeFalse($"{variant} is not the deterministic encoding");
        }
    }

    [Fact]
    public void EveryFormIsAppliedToEveryComponentOfEveryHeader()
    {
        // Each component is rewritten at least by a longer argument, a tag, and a repeat of itself; each string and each
        // array or map also with an indefinite length; the label map's keys out of order.
        foreach (var (header, proofValue) in Fixtures)
        {
            var variants = CborEncodingVariants.Of(proofValue).ToList();
            foreach (var component in CborEncodingVariants.ComponentsOf(proofValue).Take(CborEncodingVariants.Payload(proofValue).Items.Length))
            {
                var forms = variants.Where(v => v.Component == component).Select(v => v.Form).ToHashSet();
                forms.Should().Contain(["argument in 8 bytes", "tag 55799", "repeated component"], $"{header} {component}");
                if (component is not "lengthBBSMessages")
                {
                    forms.Should().Contain(f => f.StartsWith("indefinite length", StringComparison.Ordinal), $"{header} {component}");
                }
            }

            variants.Select(v => v.Form).Should().Contain(["trailing byte", "trailing item", "extra component"]);
            variants.Where(v => v.Item == CborEncodingVariants.ComponentsArray).Select(v => v.Form)
                .Should().Contain(["argument in 1 byte", "indefinite length", "tag 55799"], header);
            if (header is "0x03" or "0x05")
            {
                variants.Select(v => v.Form).Should().Contain(["map keys out of order", "map key repeated", "label above int.MaxValue"]);
            }
        }
    }

    [Theory]
    [InlineData(true, 2147483647L, true)]
    [InlineData(true, 2147483648L, false)]
    [InlineData(false, 2147483647L, true)]
    [InlineData(false, 2147483648L, false)]
    public void ALabelTheSerializerCannotWriteIsRefused(bool key, long label, bool parses)
    {
        // The serializer writes labels as int, so a label-map key or value above int.MaxValue, although deterministically
        // encoded, is not a value it writes, and no document within the limits has that many blank nodes. The last key
        // changes, so the keys stay in order.
        var proofValue = Fixtures["0x03"];
        var root = CborEncodingVariants.Payload(proofValue);
        var map = root.Items[1];
        var changed = root.Replace([1, key ? map.Items.Length - 2 : 1], item => item with { Value = (ulong)label });
        var value = Multibase.Encode([.. CborEncodingVariants.Decode(proofValue)[..3], .. changed.Encode()], MultibaseEncoding.Base64Url);

        changed.IsDeterministic().Should().BeTrue();
        Parses(value).Should().Be(parses);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LabelMapKeysAreReadInIntegerOrderOnly(bool integerOrder)
    {
        // Twelve labels: in integer order 2 comes before 10, in the order of their "c14n<k>" strings after it.
        var proofValue = Fixtures["0x03"];
        var root = CborEncodingVariants.Payload(proofValue);
        var keys = Enumerable.Range(0, 12).ToList();
        if (!integerOrder)
        {
            keys.Sort((a, b) => string.CompareOrdinal(a.ToString(System.Globalization.CultureInfo.InvariantCulture),
                b.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }

        System.Collections.Immutable.ImmutableArray<CborItem> entries =
            [.. keys.SelectMany(k => new[] { new CborItem(0, (ulong)k, null, []), new CborItem(0, (ulong)(11 - k), null, []) })];
        var changed = root with { Items = root.Items.SetItem(1, root.Items[1] with { Items = entries }) };
        var value = Multibase.Encode([.. CborEncodingVariants.Decode(proofValue)[..3], .. changed.Encode()], MultibaseEncoding.Base64Url);

        changed.IsDeterministic().Should().Be(integerOrder);
        Parses(value).Should().Be(integerOrder);
    }

    [Theory]
    [InlineData("0x02", 4)]
    [InlineData("0x03", 1)]
    [InlineData("0x03", 2)]
    [InlineData("0x03", 3)]
    [InlineData("0x03", 4)]
    public void AnEmptyComponentReadsInItsDefiniteFormOnly(string header, int component)
    {
        // An empty string, array or map: its definite form (0x40, 0x80, 0xa0) reads, its indefinite form (0x5f 0xff,
        // 0x9f 0xff, 0xbf 0xff) does not.
        var proofValue = Fixtures[header];
        var root = CborEncodingVariants.Payload(proofValue);
        var major = root.Items[component].Major;
        foreach (var indefinite in (bool[])[false, true])
        {
            var empty = new CborItem(major, 0, major == 2 ? [] : null, []) { Indefinite = indefinite };
            var changed = root with { Items = root.Items.SetItem(component, empty) };
            var value = Multibase.Encode([.. CborEncodingVariants.Decode(proofValue)[..3], .. changed.Encode()], MultibaseEncoding.Base64Url);

            Parses(value).Should().Be(!indefinite, $"{header} component {component}, indefinite: {indefinite}");
        }
    }

    [Fact]
    public void ThePublishedProofValuesForTheseHeadersAreInTheDeterministicEncoding()
    {
        // Every vendored W3C and Grotto proof value with a header this library reads. Each is read, except the W3C
        // holder-binding derived proof, a draft-02 proof, which is refused for its missing 8-byte frame (#73).
        var files = Directory.GetFiles(Fx.PathOf("w3c", "vc-di-bbs"), "*.json", SearchOption.AllDirectories)
            .Concat(Directory.GetFiles(Fx.PathOf("generated", "bbs-2023-holder-binding"), "*.json"));
        var checkedValues = 0;
        foreach (var file in files)
        {
            var document = JsonDocument.Parse(File.ReadAllText(file)).RootElement;
            if (document.ValueKind != JsonValueKind.Object || !document.TryGetProperty("proof", out var proof)
                || proof.ValueKind != JsonValueKind.Object || !proof.TryGetProperty("proofValue", out var value)
                || value.GetString() is not { } proofValue || !proofValue.StartsWith("u2V0", StringComparison.Ordinal)
                || CborEncodingVariants.Decode(proofValue)[2] is < 0x02 or > 0x05)
            {
                continue;
            }

            checkedValues++;
            CborItem.IsDeterministic(CborEncodingVariants.Decode(proofValue).AsSpan(3)).Should().BeTrue(file);
            var draft02 = file.EndsWith(Path.Combine("HolderBinding", "derivedRevealDocument.json"), StringComparison.Ordinal);
            Parses(proofValue).Should().Be(!draft02, file);
        }

        checkedValues.Should().Be(7);
    }

    // ------------------------------------------------------------------ every entry point, baseline headers

    [BbsFact]
    public async Task TheBaseVerifiersRefuseEveryVariantOfABaseProof()
    {
        var document = Vector("addSignedSDBase.json");
        var (key, resolver) = KeysOf(document);
        var suite = new Bbs2023Cryptosuite();

        suite.VerifyBaseProof(document, key).Verified.Should().BeTrue();
        (await suite.VerifyBaseProofAsync(document, resolver)).Verified.Should().BeTrue();

        foreach (var variant in CborEncodingVariants.Of(CborEncodingVariants.ProofValueOf(document)))
        {
            var changed = CborEncodingVariants.WithProofValue(document, variant.ProofValue);
            AssertMalformed(suite.VerifyBaseProof(changed, key), BaseMessage, variant);
            AssertMalformed(await suite.VerifyBaseProofAsync(changed, resolver), BaseMessage, variant);
        }
    }

    [BbsFact]
    public async Task DerivationRefusesEveryVariantOfABaseProof()
    {
        // The W3C base for DeriveProof; a base issued here with the W3C key and a proof id for DeriveProofById.
        var published = Vector("addSignedSDBase.json");
        var issued = await IssueWithIdAsync();
        var suite = new Bbs2023Cryptosuite();
        var selective = Pointers("windSelective.json");

        suite.DeriveProof(published, selective, PresentationHeader).ValueKind.Should().Be(JsonValueKind.Object);
        suite.DeriveProofById(issued, selective, PresentationHeader, ProofId).ValueKind.Should().Be(JsonValueKind.Object);

        foreach (var variant in CborEncodingVariants.Of(CborEncodingVariants.ProofValueOf(published)))
        {
            var changed = CborEncodingVariants.WithProofValue(published, variant.ProofValue);
            FluentActions.Invoking(() => suite.DeriveProof(changed, selective, PresentationHeader))
                .Should().Throw<ProofGenerationException>(variant.ToString()).WithMessage(DeriveMessage);
        }

        foreach (var variant in CborEncodingVariants.Of(CborEncodingVariants.ProofValueOf(issued)))
        {
            var changed = CborEncodingVariants.WithProofValue(issued, variant.ProofValue);
            FluentActions.Invoking(() => suite.DeriveProofById(changed, selective, PresentationHeader, ProofId))
                .Should().Throw<ProofGenerationException>(variant.ToString()).WithMessage(DeriveMessage);
        }
    }

    [BbsFact]
    public async Task TheDerivedVerifiersRefuseEveryVariantOfADerivedProof()
    {
        var document = Vector("derivedRevealDocument.json");
        var (key, resolver) = KeysOf(document);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());
        var (proof, unsecured) = Split(document);

        suite.VerifyProof(unsecured, proof, key).Verified.Should().BeTrue();
        suite.VerifyProofWithPresentationHeader(unsecured, proof, key, PresentationHeader).Verified.Should().BeTrue();
        pipeline.Verify(document, key).Verified.Should().BeTrue();
        (await pipeline.VerifyAsync(document, resolver)).Verified.Should().BeTrue();

        foreach (var variant in CborEncodingVariants.Of(proof.ProofValue!))
        {
            var changed = proof with { ProofValue = variant.ProofValue };
            var changedDocument = CborEncodingVariants.WithProofValue(document, variant.ProofValue);
            AssertMalformed(suite.VerifyProof(unsecured, changed, key), DerivedMessage, variant);
            AssertMalformed(suite.VerifyProofWithPresentationHeader(unsecured, changed, key, PresentationHeader), DerivedMessage, variant);
            AssertMalformed(pipeline.Verify(changedDocument, key), DerivedMessage, variant);
            AssertMalformed(await pipeline.VerifyAsync(changedDocument, resolver), DerivedMessage, variant);
        }
    }

    // ------------------------------------------------------------------ what this library writes

    public static TheoryData<int> Sizes => new() { 0, 1, 23, 24, 255, 256, 300, 65535, 65536 };

    [Theory]
    [MemberData(nameof(Sizes))]
    public void TheSerializerWritesTheDeterministicEncodingForEveryHeader(int size)
    {
        // Integers, lengths and counts on both sides of the 24, 256 and 65536 boundaries of the preferred width (no
        // value within the 1 MiB proof value limit needs an 8-byte argument), and label-map keys whose encodings change
        // width (23, 24, 255, 256, 65535, 65536) or whose decimal labels sort differently (2, 9, 10), inserted in
        // descending order, so their order must be the bytewise order RFC 8949 §4.2.1 asks for.
        var bytes = Enumerable.Range(0, size).Select(i => (byte)i).ToArray();
        int[] boundaries = [0, 1, 2, 9, 10, 23, 24, 255, 256, 65535, 65536];
        var indexes = boundaries.Where(b => b <= size).ToArray();
        var pointers = indexes.Select(i => "/" + new string('é', i % 300)).ToArray();
        var labelMap = indexes.Reverse().ToDictionary(i => "c14n" + i, i => "b" + (size - i));
        var undisclosed = Math.Min(size, 300);
        var holderLength = indexes.Length + undisclosed;
        var holderIndexes = Enumerable.Range(0, indexes.Length).ToArray();
        byte[] bbsProof = [.. Enumerable.Repeat((byte)1, 272 + (32 * undisclosed))];
        var framed = new byte[8 + 336 + (32 * undisclosed)];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(framed, (ulong)(framed.Length - 8));

        var values = new[]
        {
            Bbs2023ProofValue.SerializeBaseProof(new byte[80], new byte[64], new byte[96], new byte[32], pointers),
            Bbs2023ProofValue.SerializeBaseProof(new byte[80], new byte[64], new byte[96], new byte[32], pointers, Bbs2023Feature.HolderBinding),
            Bbs2023ProofValue.SerializeDerivedProof(bbsProof, labelMap, indexes, indexes, bytes),
            Bbs2023ProofValue.SerializeDerivedProof(framed, labelMap, indexes, holderIndexes, bytes, Bbs2023Feature.HolderBinding, holderLength),
        };

        foreach (var value in values)
        {
            var payload = CborEncodingVariants.Decode(value).AsMemory(3);

            // Two checks written apart from the library's writer: the test model's RFC 8949 §4.2.1 check, and
            // System.Formats.Cbor's Ctap2Canonical reader, which refuses tags, indefinite lengths, longer arguments and
            // unsorted keys (keys here are all unsigned integers, where its order and §4.2.1's agree).
            CborItem.IsDeterministic(payload.Span).Should().BeTrue(value);
            var reader = new CborReader(payload, CborConformanceMode.Ctap2Canonical);
            reader.SkipValue();
            reader.BytesRemaining.Should().Be(0);

            Parses(value).Should().BeTrue(value);
            Bbs2023Cryptosuite.TryGetProofMetadata(value, out _).Should().BeTrue();
        }

        Bbs2023ProofValue.ParseBaseProof(values[0]).MandatoryPointers.Should().Equal(pointers);
        var derived = Bbs2023ProofValue.ParseDerivedProof(values[2]);
        derived.LabelMap.Should().BeEquivalentTo(labelMap);
        derived.SelectiveIndexes.Should().Equal(indexes);
        derived.PresentationHeader.Should().Equal(bytes);
    }

    [BbsFact]
    public async Task TheProofsThisLibraryMakesAreDeterministic()
    {
        var issued = await IssueWithIdAsync();
        var reveal = new Bbs2023Cryptosuite().DeriveProof(issued, Pointers("windSelective.json"), PresentationHeader);

        foreach (var proofValue in new[] { CborEncodingVariants.ProofValueOf(issued), CborEncodingVariants.ProofValueOf(reveal) })
        {
            CborItem.IsDeterministic(CborEncodingVariants.Decode(proofValue).AsSpan(3)).Should().BeTrue();
            Parses(proofValue).Should().BeTrue();
        }

        var (key, _) = KeysOf(reveal);
        var (proof, unsecured) = Split(reveal);
        new Bbs2023Cryptosuite().VerifyProof(unsecured, proof, key).Verified.Should().BeTrue();
    }

    // ------------------------------------------------------------------ helpers

    private const string ProofId = "urn:uuid:7a3d9c1e-5b2f-4e8a-9d6c-1f0e2b3a4c5d";

    internal const string BaseMessage = "The proofValue is not a valid bbs-2023 base proof.";

    internal const string DerivedMessage = "The proofValue is not a valid bbs-2023 derived proof.";

    internal const string DeriveMessage = "The base proofValue is not a valid bbs-2023 base proof.";

    private static JsonElement Vector(params string[] path) => Fx.Json(["w3c", "vc-di-bbs", "TestVectors", .. path]);

    private static string[] Pointers(string name)
        => Vector(name).EnumerateArray().Select(pointer => pointer.GetString()!).ToArray();

    // The verifiers' reader for the header (base proofs of its feature, derived proofs of either) and the metadata
    // reader. A refusal must be a malformed value, with no header reason.
    private static bool Parses(string proofValue)
    {
        bool parsed;
        string? reason;
        if (CborEncodingVariants.Decode(proofValue)[2] is 0x02 or 0x04)
        {
            var feature = CborEncodingVariants.Decode(proofValue)[2] == 0x02 ? Bbs2023Feature.Baseline : Bbs2023Feature.HolderBinding;
            parsed = Bbs2023ProofValue.TryParseBaseProof(proofValue, feature, out _, out reason);
        }
        else
        {
            parsed = Bbs2023ProofValue.TryParseDerivedProof(proofValue, out _, out reason);
        }

        reason.Should().BeNull();
        Bbs2023Cryptosuite.TryGetProofMetadata(proofValue, out _).Should().Be(parsed, "the metadata and verification readers agree");
        return parsed;
    }

    internal static void AssertMalformed(DocumentVerificationResult result, string message, CborEncodingVariant variant)
    {
        result.Verified.Should().BeFalse(variant.ToString());
        AssertMalformed(result.ProofResults.Should().ContainSingle(variant.ToString()).Which, message, variant);
    }

    internal static void AssertMalformed(ProofVerificationResult result, string message, CborEncodingVariant variant)
    {
        result.Verified.Should().BeFalse(variant.ToString());
        var problem = result.Problems.Should().ContainSingle(variant.ToString()).Which;
        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError, variant.ToString());
        problem.Message.Should().Be(message, variant.ToString());
        problem.Reason.Should().BeNull(variant.ToString());
    }

    private static (PublicKeyMaterial Key, StaticVerificationMethodResolver Resolver) KeysOf(JsonElement secured)
    {
        var method = secured.GetProperty("proof").GetProperty("verificationMethod").GetString()!;
        return (PublicKeyMaterial.FromMultikey(Fx.MultikeyOf(method)), Fx.SingleMethodResolver(method, Fx.MultikeyOf(method)));
    }

    private static (DataIntegrityProof Proof, JsonElement Unsecured) Split(JsonElement secured)
        => (secured.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!,
            Fx.Mutate(secured, document => document.Remove("proof")));

    private static async Task<JsonElement> IssueWithIdAsync()
    {
        var keyMaterial = Vector("BBSKeyMaterial.json");
        var sk = Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!);
        var hmacKey = Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!);
        var options = Vector("addSignedSDBase.json").GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!
            with { ProofValue = null, Id = ProofId };
        var proof = await new Bbs2023Cryptosuite().CreateBaseProofAsync(Vector("windDoc.json"), options, sk, hmacKey, Pointers("windMandatory.json"));
        return Fx.Mutate(Vector("windDoc.json"), document => document["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
    }
}
