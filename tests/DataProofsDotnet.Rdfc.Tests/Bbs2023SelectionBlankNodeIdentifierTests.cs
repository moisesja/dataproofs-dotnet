using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// <c>bbs-2023</c> selection copies only non-blank node identifiers onto the nodes along a JSON Pointer's path, the root
/// included (VC Data Integrity 1.1 §4.7.14 createInitialSelection step 2: "If source has an id that is not a blank node
/// identifier, set selection.id to its value"). A value selected whole keeps its members (§4.7.15). An identifier that
/// the selection uses in more than one place is kept: without it, one node would become two and the reveal would no
/// longer match the signed statements. So is the identifier of a root whose selection has no type: JSON-LD 1.1 API
/// §9.1 expand() step 8.1 reads a top-level object that holds only <c>@graph</c> as the default graph.
/// </summary>
public sealed class Bbs2023SelectionBlankNodeIdentifierTests
{
    private const string Context = """["https://www.w3.org/ns/credentials/v2",{"@vocab":"https://e.example/vocab#","identifier":"@id","kind":"@type"}]""";
    private static readonly byte[] Header = Convert.FromHexString("113377aa");
    private static readonly byte[] PseudonymContext = "https://verifier.example/"u8.ToArray();
    private static readonly DefaultBbsCryptoProvider Provider = new(BbsCiphersuite.Bls12381Sha256);

    // ------------------------------------------------------------------ the selection, without BBS

    public static TheoryData<string, string, string[], string> CompactSelections() => new()
    {
        // name, document, pointers, expected selection
        { "subject id", """{"credentialSubject":{"id":"_:s","name":"A","age":3}}""", ["/credentialSubject/name"],
            """{"credentialSubject":{"name":"A"}}""" },
        { "subject @id", """{"credentialSubject":{"@id":"_:s","name":"A","age":3}}""", ["/credentialSubject/name"],
            """{"credentialSubject":{"name":"A"}}""" },
        { "nested ids", """{"credentialSubject":{"id":"_:s","address":{"id":"_:a","city":"K","zip":"9"}}}""", ["/credentialSubject/address/city"],
            """{"credentialSubject":{"address":{"city":"K"}}}""" },
        { "root id", """{"id":"_:r","type":"T","name":"A","age":3}""", ["/name"], """{"type":"T","name":"A"}""" },
        { "root with a type and @graph", """{"id":"_:g","type":"T","@graph":[{"id":"urn:x","n":1,"m":2}]}""", ["/@graph/0/n"],
            """{"type":"T","@graph":[{"id":"urn:x","n":1}]}""" },
        { "a root without a type that holds @graph keeps its identifier", """{"id":"_:g","@graph":[{"id":"urn:x","n":1,"m":2}]}""", ["/@graph/0/n"],
            """{"id":"_:g","@graph":[{"id":"urn:x","n":1}]}""" },
        { "a root whose type is empty keeps its identifier", """{"id":"_:g","type":[],"@graph":[{"id":"urn:x","n":1,"m":2}]}""", ["/@graph/0/n"],
            """{"id":"_:g","type":[],"@graph":[{"id":"urn:x","n":1}]}""" },
        { "a root without a type keeps its identifier", """{"@id":"_:r","name":"A","age":3}""", ["/name"], """{"@id":"_:r","name":"A"}""" },
        { "root @id", """{"@id":"_:r","@type":"T","name":"A","age":3}""", ["/name"], """{"@type":"T","name":"A"}""" },
        { "types are kept", """{"type":"T","credentialSubject":{"id":"_:s","type":["P","Q"],"name":"A"}}""", ["/credentialSubject/name"],
            """{"type":"T","credentialSubject":{"type":["P","Q"],"name":"A"}}""" },
        { "a blank node type is copied as a type", """{"credentialSubject":{"id":"_:s","type":"_:t","name":"A","age":3}}""", ["/credentialSubject/name"],
            """{"credentialSubject":{"type":"_:t","name":"A"}}""" },
        { "non-blank identifiers are kept", """{"id":"urn:r","credentialSubject":{"id":"did:example:s","name":"A","age":3}}""", ["/credentialSubject/name"],
            """{"id":"urn:r","credentialSubject":{"id":"did:example:s","name":"A"}}""" },
        { "an identifier that only starts with an underscore is kept", """{"credentialSubject":{"id":"_s","name":"A","age":3}}""", ["/credentialSubject/name"],
            """{"credentialSubject":{"id":"_s","name":"A"}}""" },
        // Without an expanded layout an id beside @id is an ordinary member, as the compact skolemizer reads it
        // (PR #109 review 6416200686): it is copied as before and never left out.
        { "an id beside @id is copied and kept", """{"detail":{"@id":"urn:x","id":"_:s","name":"A","age":3}}""", ["/detail/name"],
            """{"detail":{"@id":"urn:x","id":"_:s","name":"A"}}""" },
        { "a blank @id beside an id is left out, and the id kept", """{"detail":{"@id":"_:d","id":"_:s","name":"A","age":3}}""", ["/detail/name"],
            """{"detail":{"id":"_:s","name":"A"}}""" },
        { "skolem identifiers are kept", """{"credentialSubject":{"id":"urn:bnid:_:s","name":"A","age":3}}""", ["/credentialSubject/name"],
            """{"credentialSubject":{"id":"urn:bnid:_:s","name":"A"}}""" },
        { "a blank and a non-blank identifier", """{"credentialSubject":{"id":"did:example:s","address":{"id":"_:a","city":"K","zip":"9"}}}""", ["/credentialSubject/address/city"],
            """{"credentialSubject":{"id":"did:example:s","address":{"city":"K"}}}""" },
        { "inside an array element", """{"items":[{"id":"_:i0","n":0,"m":0},{"id":"_:i1","n":1,"m":1}]}""", ["/items/1/n", "/items/0/m"],
            """{"items":[{"m":0},{"n":1}]}""" },

        // §4.7.15: a value selected whole is a deep copy, and a pointer to the identifier selects it as a literal.
        { "a value selected whole keeps its identifiers", """{"credentialSubject":{"id":"_:s","address":{"id":"_:a","city":"K"}}}""", ["/credentialSubject/address"],
            """{"credentialSubject":{"address":{"id":"_:a","city":"K"}}}""" },
        { "a pointer to the identifier selects it", """{"credentialSubject":{"id":"_:s","name":"A","age":3}}""", ["/credentialSubject/name", "/credentialSubject/id"],
            """{"credentialSubject":{"id":"_:s","name":"A"}}""" },
        { "a pointer to the identifier selects it, listed first", """{"credentialSubject":{"id":"_:s","name":"A","age":3}}""", ["/credentialSubject/id", "/credentialSubject/name"],
            """{"credentialSubject":{"id":"_:s","name":"A"}}""" },
        { "the whole document after a path", """{"id":"_:r","credentialSubject":{"id":"_:s","name":"A"}}""", ["/credentialSubject/name", ""],
            """{"id":"_:r","credentialSubject":{"id":"_:s","name":"A"}}""" },
        { "a path after the same value selected whole", """{"credentialSubject":{"id":"_:s","name":"A","age":3}}""", ["/credentialSubject", "/credentialSubject/name"],
            """{"credentialSubject":{"id":"_:s","name":"A","age":3}}""" },
        { "a value selected whole after a path through it", """{"credentialSubject":{"id":"_:s","name":"A","age":3}}""", ["/credentialSubject/name", "/credentialSubject"],
            """{"credentialSubject":{"id":"_:s","name":"A","age":3}}""" },

        // The selection names the same blank node in two places: the identifier is what keeps it one node.
        { "two path nodes name one blank node", """{"a":{"id":"_:x","n":1,"o":1},"b":{"id":"_:x","m":2,"o":2}}""", ["/a/n", "/b/m"],
            """{"a":{"id":"_:x","n":1},"b":{"id":"_:x","m":2}}""" },
        { "a path node and a value selected whole", """{"a":{"id":"_:x","n":1,"o":1},"b":{"id":"_:x"}}""", ["/a/n", "/b"],
            """{"a":{"id":"_:x","n":1},"b":{"id":"_:x"}}""" },
        { "a path node and a nested whole value", """{"a":{"id":"_:x","n":1,"o":1},"b":{"c":{"id":"_:x"},"d":4}}""", ["/a/n", "/b/c"],
            """{"a":{"id":"_:x","n":1},"b":{"c":{"id":"_:x"}}}""" },
        { "@id and id name one blank node", """{"a":{"@id":"_:x","n":1,"o":1},"b":{"id":"_:x","m":2,"o":2}}""", ["/a/n", "/b/m"],
            """{"a":{"@id":"_:x","n":1},"b":{"id":"_:x","m":2}}""" },
        { "only one of two references selected", """{"a":{"id":"_:x","n":1,"o":1},"b":{"id":"_:x","m":2}}""", ["/a/n"],
            """{"a":{"n":1}}""" },
        { "one shared and one unshared identifier", """{"a":{"id":"_:x","n":1},"b":[{"id":"_:x","m":2,"o":2},{"id":"_:y","k":3,"o":3}]}""", ["/a/n", "/b/0/m", "/b/1/k"],
            """{"a":{"id":"_:x","n":1},"b":[{"id":"_:x","m":2},{"k":3}]}""" },
        { "the label as a selected string value", """{"a":{"id":"_:x","n":"_:x","o":1}}""", ["/a/n"],
            """{"a":{"id":"_:x","n":"_:x"}}""" },
        { "the label as a selected member name", """{"a":{"id":"_:x","n":1,"o":1},"m":{"_:x":{"k":1}}}""", ["/a/n", "/m"],
            """{"a":{"id":"_:x","n":1},"m":{"_:x":{"k":1}}}""" },
    };

    [Theory]
    [MemberData(nameof(CompactSelections))]
    public void Selection_CopiesOnlyNonBlankNodeIdentifiersOntoPathNodes(string name, string document, string[] pointers, string expected)
    {
        using var parsed = JsonDocument.Parse(document);

        var selection = JsonPointer.SelectJsonLd(parsed.RootElement, pointers);

        JsonNode.DeepEquals(selection, JsonNode.Parse(expected)).Should().BeTrue($"{name}: {selection!.ToJsonString()}");
    }

    [Fact]
    public void ExpandedLayout_LeavesOutABlankIdentifierUnderAnAliasAndKeepsTheSkolemizedOnes()
    {
        // The expanded path resolves keyword roles: "identifier" is @id and "kind" is @type in this context.
        using var parsed = JsonDocument.Parse(Vc("", "\"identifier\":\"_:s\",\"kind\":\"P\",\"name\":\"A\",\"address\":{\"identifier\":\"_:a\",\"city\":\"K\",\"zip\":\"9\"}"));
        var canonicalizer = new RdfcDocumentCanonicalizer();
        var layout = canonicalizer.SkolemizeJsonLd(parsed.RootElement, canonicalizer.CreateContextCache());
        string[] pointers = ["/credentialSubject/address/city"];

        var reveal = (JsonObject)JsonPointer.SelectJsonLd(parsed.RootElement, pointers, layout)!;
        reveal.Remove("@context");
        JsonNode.DeepEquals(reveal, JsonNode.Parse("""
            {"type":["VerifiableCredential"],"credentialSubject":{"kind":"P","address":{"city":"K"}}}
            """)).Should().BeTrue(reveal.ToJsonString());

        // The skolemized selection, which the group partition canonicalizes, still names every node.
        var skolemized = JsonSerializer.SerializeToElement(layout.Document, RdfcJson.JsonObjectTypeInfo);
        var selection = (JsonObject)JsonPointer.SelectJsonLd(skolemized, pointers, layout)!;
        var subject = selection["credentialSubject"]!.AsObject();
        subject["identifier"]!.GetValue<string>().Should().Be(JsonLdSkolemizer.UrnPrefix + "_:s");
        subject["address"]!["identifier"]!.GetValue<string>().Should().Be(JsonLdSkolemizer.UrnPrefix + "_:a");
        selection["@id"]!.GetValue<string>().Should().StartWith(JsonLdSkolemizer.UrnPrefix, "the root's added skolem id is kept");
    }

    [Theory]
    [InlineData("""{"@context":{"@vocab":"https://e.example/v#","identifier":"@id","kind":"@type"},"identifier":"_:r","kind":"T","name":"A","age":3}""",
        """{"kind":"T","name":"A"}""")]
    [InlineData("""{"@context":{"@vocab":"https://e.example/v#","identifier":"@id","kind":"@type"},"identifier":"_:r","name":"A","age":3}""",
        """{"identifier":"_:r","name":"A"}""")]
    public void ExpandedLayout_ResolvesTheRootsTypeThroughAnAlias(string document, string expected)
    {
        using var parsed = JsonDocument.Parse(document);
        var canonicalizer = new RdfcDocumentCanonicalizer();
        var layout = canonicalizer.SkolemizeJsonLd(parsed.RootElement, canonicalizer.CreateContextCache());

        var selection = (JsonObject)JsonPointer.SelectJsonLd(parsed.RootElement, ["/name"], layout)!;
        selection.Remove("@context");

        JsonNode.DeepEquals(selection, JsonNode.Parse(expected)).Should().BeTrue(selection.ToJsonString());
    }

    // ------------------------------------------------------------------ derivation, through each entry point

    public enum Derivation { DeriveProof, DeriveProofById, DeriveHolderBindingProof, DerivePseudonymProof, DerivePseudonymProofWithHolderBinding }

    // name, document, mandatory, selective, expected reveal, and the reveal derived before this change (proof and @context
    // removed): what 749876e derived through the first three derive methods and 5119a51 through all five
    private static readonly (string Name, string Document, string[] Mandatory, string[] Selective, string Expected, string Earlier)[] Shapes =
    [
        ("subject and nested id",
            Vc("", "\"id\":\"_:holder-42\",\"name\":\"Alice\",\"address\":{\"id\":\"_:addr-7\",\"city\":\"Kihei\",\"zip\":\"96753\"}"),
            ["/issuer"], ["/credentialSubject/address/city"],
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"address":{"city":"Kihei"}}}""",
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"id":"_:holder-42","address":{"id":"_:addr-7","city":"Kihei"}}}"""),
        ("subject and nested @id",
            Vc("", "\"@id\":\"_:holder-42\",\"name\":\"Alice\",\"address\":{\"@id\":\"_:addr-7\",\"city\":\"Kihei\",\"zip\":\"96753\"}"),
            ["/issuer"], ["/credentialSubject/address/city"],
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"address":{"city":"Kihei"}}}""",
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"@id":"_:holder-42","address":{"@id":"_:addr-7","city":"Kihei"}}}"""),
        ("an alias of @id",
            Vc("", "\"identifier\":\"_:holder-42\",\"name\":\"Alice\",\"address\":{\"identifier\":\"_:addr-7\",\"city\":\"Kihei\",\"zip\":\"96753\"}"),
            ["/issuer"], ["/credentialSubject/address/city"],
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"address":{"city":"Kihei"}}}""",
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"identifier":"_:holder-42","address":{"identifier":"_:addr-7","city":"Kihei"}}}"""),
        ("root id",
            Vc("\"id\":\"_:cred-1\",", "\"id\":\"_:holder-42\",\"name\":\"Alice\",\"age\":30"),
            ["/issuer"], ["/credentialSubject/name"],
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"name":"Alice"}}""",
            """{"id":"_:cred-1","type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"id":"_:holder-42","name":"Alice"}}"""),
        ("mandatory only",
            Vc("", "\"id\":\"_:holder-42\",\"name\":\"Alice\",\"age\":30"),
            ["/issuer", "/credentialSubject/name"], [],
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"name":"Alice"}}""",
            """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"id":"_:holder-42","name":"Alice"}}"""),
    ];

    public static TheoryData<Derivation, int> DerivationsAndShapes()
    {
        var data = new TheoryData<Derivation, int>();
        foreach (var derivation in Enum.GetValues<Derivation>())
        {
            for (var shape = 0; shape < Shapes.Length; shape++)
            {
                data.Add(derivation, shape);
            }
        }

        return data;
    }

    [BbsTheory]
    [MemberData(nameof(DerivationsAndShapes))]
    public async Task Reveal_LeavesOutBlankNodeIdentifiersOnPathNodes(Derivation derivation, int shape)
    {
        var (name, document, mandatory, selective, expected, earlier) = Shapes[shape];

        var (reveal, proof, _) = await DeriveAsync(derivation, document, mandatory, selective);

        JsonNode.DeepEquals(WithoutContext(reveal), JsonNode.Parse(expected)).Should().BeTrue($"{name}: {reveal.GetRawText()}");
        Verifies(reveal, proof).Should().BeTrue(name);

        // The earlier reveal differs only in blank node labels: the same dataset, and the same proof verifies it.
        var previous = WithContext(earlier, document);
        Canonical(previous).Should().Be(Canonical(reveal), name);
        Verifies(previous, proof).Should().BeTrue(name);
    }

    public static TheoryData<Derivation, string, string[], string[], string> SharedBlankNodes()
    {
        var data = new TheoryData<Derivation, string, string[], string[], string>();
        foreach (var derivation in Enum.GetValues<Derivation>())
        {
            data.Add(derivation, Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"relatedTo\":{\"id\":\"_:x\",\"age\":30}"),
                ["/issuer"], ["/credentialSubject/name", "/relatedTo/age"],
                """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"id":"_:x","name":"Alice"},"relatedTo":{"id":"_:x","age":30}}""");
            data.Add(derivation, Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"relatedTo\":{\"id\":\"_:x\"}"),
                ["/issuer"], ["/credentialSubject/name", "/relatedTo"],
                """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"id":"_:x","name":"Alice"},"relatedTo":{"id":"_:x"}}""");
            data.Add(derivation, Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"relatedTo\":{\"id\":\"_:x\",\"age\":30}"),
                ["/issuer", "/credentialSubject/name", "/relatedTo/age"], [],
                """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"id":"_:x","name":"Alice"},"relatedTo":{"id":"_:x","age":30}}""");
            data.Add(derivation, Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"evidence\":[{\"id\":\"_:x\",\"age\":30},{\"id\":\"_:y\",\"note\":\"n\",\"size\":2}]"),
                ["/issuer"], ["/credentialSubject/name", "/evidence/0/age", "/evidence/1/note"],
                """{"type":["VerifiableCredential"],"issuer":"https://vc.example/issuer","credentialSubject":{"id":"_:x","name":"Alice"},"evidence":[{"id":"_:x","age":30},{"note":"n"}]}""");
        }

        return data;
    }

    [BbsTheory]
    [MemberData(nameof(SharedBlankNodes))]
    public async Task Reveal_KeepsABlankNodeIdentifierItNamesInMoreThanOnePlace(
        Derivation derivation, string document, string[] mandatory, string[] selective, string expected)
    {
        var (reveal, proof, _) = await DeriveAsync(derivation, document, mandatory, selective);

        JsonNode.DeepEquals(WithoutContext(reveal), JsonNode.Parse(expected)).Should().BeTrue(reveal.GetRawText());
        Verifies(reveal, proof).Should().BeTrue();

        // Without the shared identifier the two places are two nodes, and the reveal no longer matches what was signed.
        var split = Fx.Mutate(reveal, revealed => RemoveIdentifier(revealed, "_:x"));
        Verifies(split, proof).Should().BeFalse("leaving the shared identifier out splits one node into two");
    }

    // A root with a blank identifier that names the graph it holds. Without a type, the root's selection would hold only
    // @graph (literal or aliased), which JSON-LD reads as the default graph, so the root keeps its identifier.
    private static readonly (string Name, string Document, string[] Mandatory, string[] Selective, string Expected)[] GraphRoots =
    [
        ("@graph",
            """{"@context":{"@vocab":"https://e.example/v#","id":"@id","type":"@type"},"id":"_:g","@graph":[{"id":"urn:x","name":"Alice","age":3}]}""",
            ["/@graph/0/name"], ["/@graph/0/age"],
            """{"id":"_:g","@graph":[{"id":"urn:x","name":"Alice","age":3}]}"""),
        ("an alias of @graph",
            """{"@context":{"@vocab":"https://e.example/v#","id":"@id","type":"@type","items":"@graph"},"id":"_:g","items":[{"id":"urn:x","name":"Alice","age":3}]}""",
            ["/items/0/name"], ["/items/0/age"],
            """{"id":"_:g","items":[{"id":"urn:x","name":"Alice","age":3}]}"""),
        ("@graph under a typed root",
            """{"@context":{"@vocab":"https://e.example/v#","id":"@id","type":"@type"},"id":"_:g","type":"T","@graph":[{"id":"urn:x","name":"Alice","age":3}]}""",
            ["/@graph/0/name"], ["/@graph/0/age"],
            """{"type":"T","@graph":[{"id":"urn:x","name":"Alice","age":3}]}"""),
    ];

    public static TheoryData<Derivation, bool, int> DerivationsCanonicalizersAndGraphRoots()
    {
        var data = new TheoryData<Derivation, bool, int>();
        foreach (var derivation in Enum.GetValues<Derivation>())
        {
            foreach (var callersCanonicalizer in new[] { false, true })
            {
                for (var shape = 0; shape < GraphRoots.Length; shape++)
                {
                    data.Add(derivation, callersCanonicalizer, shape);
                }
            }
        }

        return data;
    }

    [BbsTheory]
    [MemberData(nameof(DerivationsCanonicalizersAndGraphRoots))]
    public async Task Reveal_KeepsTheIdentifierOfARootWithoutATypeThatNamesItsGraph(Derivation derivation, bool callersCanonicalizer, int shape)
    {
        var (name, document, mandatory, selective, expected) = GraphRoots[shape];
        // A canonicalizer of the caller's takes the compact path, which does not resolve keyword aliases.
        IRdfCanonicalizer? canonicalizer = callersCanonicalizer ? new DuringCanonicalizer(() => { }) : null;

        var (reveal, proof, baseVerified) = await DeriveAsync(derivation, document, mandatory, selective, canonicalizer);

        baseVerified.Should().BeTrue(name);
        JsonNode.DeepEquals(WithoutContext(reveal), JsonNode.Parse(expected)).Should().BeTrue($"{name}: {reveal.GetRawText()}");
        Verifies(reveal, proof).Should().BeTrue(name);
    }

    // ------------------------------------------------------------------ helpers

    private static string Vc(string root, string subject, string extra = "")
        => "{\"@context\":" + Context + "," + root + "\"type\":[\"VerifiableCredential\"],\"issuer\":\"https://vc.example/issuer\","
            + "\"credentialSubject\":{" + subject + "}" + extra + "}";

    private static (byte[] Sk, byte[] HmacKey) KeyMaterial()
    {
        var keyMaterial = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json");
        return (Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!));
    }

    private static DataIntegrityProof Options() => new()
    {
        Id = "urn:uuid:5a6f6e65-0000-4000-8000-000000000001",
        Type = DataIntegrityProof.DataIntegrityProofType,
        Cryptosuite = Bbs2023Cryptosuite.CryptosuiteName,
        Created = "2026-12-18T00:00:00Z",
        VerificationMethod = "did:example:issuer#bbs",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    // The reveal and its proof, and whether the base proof verifies.
    private static async Task<(JsonElement Reveal, DataIntegrityProof Proof, bool BaseVerified)> DeriveAsync(
        Derivation derivation, string json, string[] mandatory, string[] selective, IRdfCanonicalizer? canonicalizer = null)
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite(canonicalizer);
        var document = JsonDocument.Parse(json).RootElement.Clone();
        JsonElement secured;
        JsonElement derived;
        bool baseVerified;
        if (derivation is Derivation.DerivePseudonymProof or Derivation.DerivePseudonymProofWithHolderBinding)
        {
            var holderBinding = derivation == Derivation.DerivePseudonymProofWithHolderBinding;
            using var nym = Provider.CreatePseudonymSecret();
            using var holderSecret = holderBinding ? Provider.CreateHolderBindingSecret() : null;
            using var state = Provider.CreatePseudonymCommitment(nym, holderSecret);
            var baseProof = holderBinding
                ? await suite.CreateHolderBindingPseudonymBaseProofAsync(document, Options(), sk, hmacKey, mandatory, state.CommitmentWithProof, Entropy())
                : await suite.CreatePseudonymBaseProofAsync(document, Options(), sk, hmacKey, mandatory, state.CommitmentWithProof, Entropy());
            secured = Fx.Mutate(document, d => d["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
            derived = suite.DerivePseudonymProof(secured, selective, Header, state, PseudonymContext);
            baseVerified = suite.VerifyPseudonymBaseProof(secured, IssuerKey(), state).Verified;
        }
        else if (derivation == Derivation.DeriveHolderBindingProof)
        {
            using var secret = Provider.CreateHolderBindingSecret();
            using var holder = Provider.CreateHolderBindingCommitment(secret);
            var baseProof = await suite.CreateHolderBindingBaseProofAsync(document, Options(), sk, hmacKey, mandatory, holder.CommitmentWithProof);
            secured = Fx.Mutate(document, d => d["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
            derived = suite.DeriveHolderBindingProof(secured, selective, Header, holder);
            baseVerified = suite.VerifyHolderBindingBaseProof(secured, IssuerKey(), holder).Verified;
        }
        else
        {
            var baseProof = await suite.CreateBaseProofAsync(document, Options(), sk, hmacKey, mandatory);
            secured = Fx.Mutate(document, d => d["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default));
            derived = derivation == Derivation.DeriveProofById
                ? suite.DeriveProofById(secured, selective, Header, Options().Id!)
                : suite.DeriveProof(secured, selective, Header);
            baseVerified = suite.VerifyBaseProof(secured, IssuerKey()).Verified;
        }

        var proof = derived.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        return (Fx.Mutate(derived, d => d.Remove("proof")), proof, baseVerified);
    }

    // A fresh signer nym entropy: 32 bytes, a scalar above zero and below the group order.
    private static byte[] Entropy()
    {
        var scalar = RandomNumberGenerator.GetBytes(32);
        scalar[0] &= 0x3f;
        scalar[31] |= 1;
        return scalar;
    }

    private static PublicKeyMaterial IssuerKey()
    {
        var (sk, _) = KeyMaterial();
        return PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
    }

    private static bool Verifies(JsonElement reveal, DataIntegrityProof proof)
        => new Bbs2023Cryptosuite().VerifyProof(reveal, proof, IssuerKey()).Verified;

    private static string Canonical(JsonElement document)
        => Encoding.UTF8.GetString(new RdfcDocumentCanonicalizer().CanonicalizeJsonLd(document));

    private static JsonNode WithoutContext(JsonElement reveal)
    {
        var copy = JsonNode.Parse(reveal.GetRawText())!.AsObject();
        copy.Remove("@context");
        return copy;
    }

    private static JsonElement WithContext(string reveal, string document)
    {
        var copy = JsonNode.Parse(reveal)!.AsObject();
        copy["@context"] = JsonNode.Parse(document)!["@context"]!.DeepClone();
        return JsonSerializer.SerializeToElement(copy, RdfcJson.JsonObjectTypeInfo);
    }

    private static void RemoveIdentifier(JsonNode node, string label)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var (key, value) in obj.ToArray())
                {
                    if (key is "id" && value is JsonValue v && v.TryGetValue<string>(out var s) && s == label)
                    {
                        obj.Remove(key);
                    }
                    else if (value is not null)
                    {
                        RemoveIdentifier(value, label);
                    }
                }

                break;
            case JsonArray array:
                foreach (var item in array)
                {
                    if (item is not null)
                    {
                        RemoveIdentifier(item, label);
                    }
                }

                break;
        }
    }
}
