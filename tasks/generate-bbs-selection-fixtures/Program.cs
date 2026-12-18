// Issues a bbs-2023 base proof for each document below, with the built-in RDFC canonicalizer and with a caller's
// canonicalizer (which takes the compact selection path), derives one reveal from it and records the reveal's canonical
// N-Quads. The output pins what a given build issues, so that a later build can be checked against it: see README.md.
//
// Usage: <fixtures-dir> <output.json> <label>
//        verify <fixtures-dir> <bases.json> <output.json> <label>
//   fixtures-dir  tests/fixtures (for w3c/vc-di-bbs/TestVectors/BBSKeyMaterial.json)
//   label         recorded as "issuedBy" or "verifiedBy": the commit or package version the program was built against
//   verify        records, for each base proof in bases.json, whether this build verifies it and derives from it, and
//                 the canonical N-Quads of the reveal it derives
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc;
using DataProofsDotnet.Rdfc.DataIntegrity;
using NetCrypto;

var verifying = args.Length == 5 && args[0] == "verify";
if (args.Length != 3 && !verifying)
{
    Console.Error.WriteLine("Usage: <fixtures-dir> <output.json> <label> | verify <fixtures-dir> <bases.json> <output.json> <label>");
    return 2;
}

var keyMaterial = JsonDocument.Parse(File.ReadAllText(
    Path.Combine(args[verifying ? 1 : 0], "w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json"))).RootElement;
var sk = Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!);
var hmacKey = Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!);
var publicKey = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, new DefaultKeyGenerator().FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
var presentationHeader = Convert.FromHexString("113377aa");

if (verifying)
{
#if DATAPROOFS_210
    // The 2.1.0 packages have no VerifyBaseProof; that build only issues (README.md).
    Console.Error.WriteLine("verify needs a build against a checkout, not the 2.1.0 packages.");
    return 2;
#else
    var verdicts = new JsonArray();
    foreach (var baseEntry in JsonNode.Parse(File.ReadAllText(args[2]))!["entries"]!.AsArray())
    {
        var verdict = new JsonObject { ["name"] = baseEntry!["name"]!.GetValue<string>(), ["canonicalizer"] = baseEntry["canonicalizer"]!.GetValue<string>() };
        verdicts.Add(verdict);
        if (baseEntry["securedBase"] is not { } securedBase)
        {
            continue;
        }

        var verifier = new Bbs2023Cryptosuite(baseEntry["canonicalizer"]!.GetValue<string>() == "caller" ? new CallersCanonicalizer() : null);
        var securedElement = JsonSerializer.SerializeToElement(securedBase);
        verdict["baseVerified"] = verifier.VerifyBaseProof(securedElement, publicKey).Verified;
        try
        {
            var pointers = baseEntry["selective"]!.AsArray().Select(pointer => pointer!.GetValue<string>()).ToArray();
            var reveal = verifier.DeriveProof(securedElement, pointers, presentationHeader);
            var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
            var unsecured = JsonNode.Parse(reveal.GetRawText())!.AsObject();
            unsecured.Remove("proof");
            var unsecuredElement = JsonSerializer.SerializeToElement(unsecured);
            verdict["revealVerified"] = verifier.VerifyProof(unsecuredElement, derivedProof, publicKey).Verified;
            verdict["revealNQuads"] = Encoding.UTF8.GetString(new RdfcDocumentCanonicalizer().CanonicalizeJsonLd(unsecuredElement));
        }
        catch (ProofGenerationException ex)
        {
            verdict["derivationRefused"] = ex.Message;
        }
    }

    File.WriteAllText(args[3], new JsonObject { ["basesFrom"] = Path.GetFileName(args[2]), ["verifiedBy"] = args[4], ["verdicts"] = verdicts }
        .ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
    Console.WriteLine($"{verdicts.Count} verdicts written to {args[3]}.");
    return 0;
#endif
}

var entries = new JsonArray();
foreach (var (name, json, mandatory, selective) in Cases.All)
{
    foreach (var callersCanonicalizer in new[] { false, true })
    {
        var suite = new Bbs2023Cryptosuite(callersCanonicalizer ? new CallersCanonicalizer() : null);
        var document = JsonDocument.Parse(json).RootElement.Clone();
        var entry = new JsonObject
        {
            ["name"] = name,
            ["canonicalizer"] = callersCanonicalizer ? "caller" : "built-in",
            ["document"] = JsonNode.Parse(json),
            ["mandatory"] = new JsonArray(mandatory.Select(pointer => (JsonNode)pointer).ToArray()),
            ["selective"] = new JsonArray(selective.Select(pointer => (JsonNode)pointer).ToArray()),
        };
        entries.Add(entry);

        JsonElement secured;
        try
        {
            var proof = await suite.CreateBaseProofAsync(document, Options(), sk, hmacKey, mandatory);
            var withProof = JsonNode.Parse(json)!.AsObject();
            withProof["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default);
            secured = JsonSerializer.SerializeToElement(withProof);
            entry["securedBase"] = withProof;
        }
        catch (ProofGenerationException ex)
        {
            entry["issuanceRefused"] = ex.Message;
            continue;
        }

        try
        {
            var reveal = suite.DeriveProof(secured, selective, presentationHeader);
            var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
            var unsecured = JsonNode.Parse(reveal.GetRawText())!.AsObject();
            unsecured.Remove("proof");
            var unsecuredElement = JsonSerializer.SerializeToElement(unsecured);
            if (!suite.VerifyProof(unsecuredElement, derivedProof, publicKey).Verified)
            {
                throw new InvalidOperationException($"{name}: the reveal this build derived does not verify on it.");
            }

            entry["revealNQuads"] = Encoding.UTF8.GetString(new RdfcDocumentCanonicalizer().CanonicalizeJsonLd(unsecuredElement));
        }
        catch (ProofGenerationException ex)
        {
            entry["derivationRefused"] = ex.Message;
        }
    }
}

var output = new JsonObject { ["issuedBy"] = args[2], ["entries"] = entries };
File.WriteAllText(args[1], output.ToJsonString(new JsonSerializerOptions { WriteIndented = true }) + "\n");
Console.WriteLine($"{entries.Count} entries written to {args[1]}.");
return 0;

static DataIntegrityProof Options() => new()
{
    Type = DataIntegrityProof.DataIntegrityProofType,
    Cryptosuite = Bbs2023Cryptosuite.CryptosuiteName,
    Created = "2026-12-18T00:00:00Z",
    VerificationMethod = "did:example:issuer#bbs",
    ProofPurpose = ProofPurposes.AssertionMethod,
};

// A canonicalizer of the caller's: the RDFC one behind the interface, so the suite takes the compact selection path.
internal sealed class CallersCanonicalizer : IRdfCanonicalizer
{
    private readonly RdfcDocumentCanonicalizer _inner = new();

    public byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
        => _inner.CanonicalizeJsonLd(document, hashAlgorithm);

    public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
        => _inner.CanonicalizeNQuads(nQuads, hashAlgorithm);

    public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
        => _inner.CanonicalizeNQuadsToMap(nQuads, hashAlgorithm);
}

internal static class Cases
{
    private const string Ctx = """["https://www.w3.org/ns/credentials/v2",{"@vocab":"https://windsurf.grotto-networking.com/selective#","identifier":"@id"}]""";
    private const string Local = """{"@vocab":"https://e.example/v#","id":"@id","type":"@type"}""";

    private static string Vc(string root, string subject, string extra = "")
        => "{\"@context\":" + Ctx + "," + root + "\"type\":[\"VerifiableCredential\"],\"issuer\":\"https://vc.example/issuer\",\"credentialSubject\":{" + subject + "}" + extra + "}";

    private const string Subject = "\"id\":\"_:holder-42\",\"name\":\"Alice\",\"address\":{\"id\":\"_:addr-7\",\"city\":\"Kihei\",\"zip\":\"96753\"}";

    // A scoped context makes id an ordinary property inside detail; the node is named by @id.
    private const string ScopedId = """{"@vocab":"https://e.example/v#","id":"@id","type":"@type","detail":{"@id":"urn:detail","@context":{"id":"urn:literal"}}}""";
    private const string ScopedType = """{"@vocab":"https://e.example/v#","id":"@id","type":"@type","detail":{"@id":"urn:detail","@context":{"type":"urn:kind"}}}""";

    public static readonly (string Name, string Json, string[] Mandatory, string[] Selective)[] All =
    [
        ("subject id, select a subject claim", Vc("", Subject), ["/issuer"], ["/credentialSubject/name"]),
        ("subject and nested id, select a nested claim", Vc("", Subject), ["/issuer"], ["/credentialSubject/address/city"]),
        ("subject and nested id, select the nested node whole", Vc("", Subject), ["/issuer"], ["/credentialSubject/address"]),
        ("subject id, mandatory only", Vc("", Subject), ["/issuer", "/credentialSubject/name"], []),
        ("subject and nested @id", Vc("", "\"@id\":\"_:holder-42\",\"name\":\"Alice\",\"address\":{\"@id\":\"_:addr-7\",\"city\":\"Kihei\"}"), ["/issuer"], ["/credentialSubject/address/city"]),
        ("an alias of @id", Vc("", "\"identifier\":\"_:holder-42\",\"name\":\"Alice\",\"address\":{\"identifier\":\"_:addr-7\",\"city\":\"Kihei\"}"), ["/issuer"], ["/credentialSubject/address/city"]),
        ("root id", Vc("\"id\":\"_:cred-1\",", "\"id\":\"_:holder-42\",\"name\":\"Alice\""), ["/issuer"], ["/credentialSubject/name"]),
        ("root @id", Vc("\"@id\":\"_:cred-1\",", "\"id\":\"_:holder-42\",\"name\":\"Alice\""), ["/issuer"], ["/credentialSubject/name"]),
        ("one blank node on two path nodes", Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"relatedTo\":{\"id\":\"_:x\",\"age\":30}"), ["/issuer"], ["/credentialSubject/name", "/relatedTo/age"]),
        ("one blank node on a path node and in a value selected whole", Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"relatedTo\":{\"id\":\"_:x\"}"), ["/issuer"], ["/credentialSubject/name", "/relatedTo"]),
        ("one blank node on two mandatory path nodes", Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"relatedTo\":{\"id\":\"_:x\",\"age\":30}"), ["/issuer", "/credentialSubject/name", "/relatedTo/age"], []),
        ("one blank node, one of its two nodes selected", Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"relatedTo\":{\"id\":\"_:x\",\"age\":30}"), ["/issuer"], ["/credentialSubject/name"]),
        ("a blank node label as a string value", Vc("", "\"id\":\"_:holder-42\",\"name\":\"Alice\",\"note\":\"_:holder-42\""), ["/issuer"], ["/credentialSubject/name", "/credentialSubject/note"]),
        ("one blank node in array elements", Vc("", "\"id\":\"_:x\",\"name\":\"Alice\"", ",\"evidence\":[{\"id\":\"_:x\",\"age\":30},{\"id\":\"_:y\",\"kind\":\"k\"}]"), ["/issuer"], ["/credentialSubject/name", "/evidence/0/age", "/evidence/1/kind"]),
        ("a root without a type that holds @graph", "{\"@context\":" + Local + ",\"id\":\"_:g\",\"@graph\":[{\"id\":\"urn:x\",\"name\":\"Alice\",\"age\":3}]}", ["/@graph/0/name"], ["/@graph/0/age"]),
        ("a root without a type that holds an alias of @graph", """{"@context":{"@vocab":"https://e.example/v#","id":"@id","type":"@type","items":"@graph"},"id":"_:g","items":[{"id":"urn:x","name":"Alice","age":3}]}""", ["/items/0/name"], ["/items/0/age"]),
        ("a typed root that holds @graph", "{\"@context\":" + Local + ",\"id\":\"_:g\",\"type\":\"T\",\"@graph\":[{\"id\":\"urn:x\",\"name\":\"Alice\",\"age\":3}]}", ["/@graph/0/name"], ["/@graph/0/age"]),
        ("a nested graph object with a blank id", "{\"@context\":" + Local + ",\"type\":\"T\",\"claims\":{\"id\":\"_:g\",\"@graph\":[{\"id\":\"urn:x\",\"name\":\"Alice\",\"age\":3}]}}", ["/claims/@graph/0/name"], ["/claims/@graph/0/age"]),
        ("a scoped id that is an ordinary property beside @id", "{\"@context\":" + ScopedId + ",\"@id\":\"urn:root\",\"detail\":{\"@id\":\"urn:x\",\"id\":\"_:s\",\"name\":\"Alice\",\"age\":3}}", ["/detail/name"], ["/detail/age"]),
        ("a scoped id that is an ordinary property beside @id, nothing mandatory", "{\"@context\":" + ScopedId + ",\"@id\":\"urn:root\",\"detail\":{\"@id\":\"urn:x\",\"id\":\"_:s\",\"name\":\"Alice\",\"age\":3}}", [], ["/detail/name"]),
        ("a scoped id beside a blank @id, and a blank id elsewhere", "{\"@context\":" + ScopedId + ",\"@id\":\"urn:root\",\"detail\":{\"@id\":\"_:d\",\"id\":\"_:s\",\"name\":\"Alice\",\"age\":3},\"other\":{\"id\":\"_:o\",\"n\":1,\"m\":2}}", ["/detail/name"], ["/detail/age", "/other/n"]),
        ("a scoped id without @id", "{\"@context\":" + ScopedId + ",\"@id\":\"urn:root\",\"detail\":{\"id\":\"_:s\",\"name\":\"Alice\",\"age\":3}}", ["/detail/name"], ["/detail/age"]),
        ("a scoped type that is an ordinary property beside a blank @id", "{\"@context\":" + ScopedType + ",\"@id\":\"urn:root\",\"detail\":{\"@id\":\"_:d\",\"type\":\"lit\",\"name\":\"Alice\",\"age\":3}}", ["/detail/name"], ["/detail/age"]),
        ("a root whose type is an alias of @graph", """{"@context":{"@vocab":"https://e.example/v#","id":"@id","type":"@graph"},"id":"_:g","type":[{"id":"urn:x","name":"Alice","age":3}]}""", ["/type/0/name"], ["/type/0/age"]),
    ];
}
