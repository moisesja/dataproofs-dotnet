using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// Leaving blank node identifiers out of a selection must not change what is signed or revealed. Base proofs issued
/// before that change, at <c>5119a51</c> and by the 2.1.0 packages, through the built-in canonicalizer and through a
/// caller's (the compact path), are pinned in <c>tests/fixtures/generated/bbs-2023-selection/</c> (see its
/// PROVENANCE.md). Here they must verify and derive as they did at <c>5119a51</c>, and the reveal must have the same
/// canonical N-Quads. A base proof issued here must be byte-identical to <c>5119a51</c>'s, and a shape refused there is
/// refused here (PR #109 review 6416200686: a scoped <c>id</c> that is an ordinary property beside <c>@id</c>).
/// </summary>
public sealed class Bbs2023SelectionCompatibilityTests
{
    private static readonly byte[] Header = Convert.FromHexString("113377aa");

    public static TheoryData<int> BasesFrom5119a51() => Indexes(Entries("bases-5119a51.json"));

    public static TheoryData<int> BasesFrom210() => Indexes(Entries("bases-2.1.0.json"));

    [BbsTheory]
    [MemberData(nameof(BasesFrom5119a51))]
    public async Task ABaseIssuedAt5119a51IsIssuedAgainByteForByteAndDerivesTheSameStatements(int index)
    {
        var entry = Entries("bases-5119a51.json")[index]!;
        var name = Name(entry);
        var (sk, hmacKey) = KeyMaterial();
        var suite = Suite(entry);

        var issue = () => suite.CreateBaseProofAsync(Element(entry["document"]), Options(), sk, hmacKey, Pointers(entry["mandatory"]));
        if (entry["issuanceRefused"] is not null)
        {
            await issue.Should().ThrowAsync<ProofGenerationException>(name);
            return;
        }

        (await issue()).ProofValue.Should().Be(entry["securedBase"]!["proof"]!["proofValue"]!.GetValue<string>(), name);
        var secured = Element(entry["securedBase"]);
        suite.VerifyBaseProof(secured, IssuerKey()).Verified.Should().BeTrue(name);
        DeriveAndCanonicalize(suite, secured, Pointers(entry["selective"]), name)
            .Should().Be(entry["revealNQuads"]!.GetValue<string>(), name);
    }

    [BbsTheory]
    [MemberData(nameof(BasesFrom210))]
    public void ABaseIssuedBy210VerifiesAndDerivesAsAt5119a51(int index)
    {
        var entry = Entries("bases-2.1.0.json")[index]!;
        var at5119a51 = Entries("verdicts-5119a51-on-2.1.0.json", "verdicts")[index]!;
        var name = Name(entry);
        Name(at5119a51).Should().Be(name, "the verdicts are recorded in the order of the bases");
        if (entry["securedBase"] is null)
        {
            return;
        }

        var suite = Suite(entry);
        var secured = Element(entry["securedBase"]);
        suite.VerifyBaseProof(secured, IssuerKey()).Verified.Should().Be(at5119a51["baseVerified"]!.GetValue<bool>(), name);

        var derive = () => DeriveAndCanonicalize(suite, secured, Pointers(entry["selective"]), name);
        if (at5119a51["derivationRefused"] is not null)
        {
            derive.Should().Throw<ProofGenerationException>(name);
            return;
        }

        derive().Should().Be(at5119a51["revealNQuads"]!.GetValue<string>(), name);
    }

    [BbsTheory]
    [InlineData(false)]
    [InlineData(true)]
    public void ARevealFromABaseIssuedAt5119a51KeepsAScopedIdAndLeavesOutTheBlankIdentifiers(bool callersCanonicalizer)
    {
        // detail is named by a blank @id and holds a scoped id, an ordinary property whose value looks like a blank
        // node label; other is named by a blank id. Only the identifiers are left out.
        var entry = Entries("bases-5119a51.json").Single(candidate =>
            candidate!["name"]!.GetValue<string>() == "a scoped id beside a blank @id, and a blank id elsewhere"
            && candidate["canonicalizer"]!.GetValue<string>() == (callersCanonicalizer ? "caller" : "built-in"))!;
        var suite = Suite(entry);

        var reveal = suite.DeriveProof(Element(entry["securedBase"]), Pointers(entry["selective"]), Header);

        var detail = reveal.GetProperty("detail");
        detail.TryGetProperty("@id", out _).Should().BeFalse();
        reveal.GetProperty("other").TryGetProperty("id", out _).Should().BeFalse();
        if (callersCanonicalizer)
        {
            // The compact path copies the id member onto the node on the path, as it did before.
            detail.GetProperty("id").GetString().Should().Be("_:s");
        }
        else
        {
            // The built-in canonicalizer resolves it as an ordinary property and copies only what a pointer selects.
            detail.TryGetProperty("id", out _).Should().BeFalse();
        }
    }

    private static string DeriveAndCanonicalize(Bbs2023Cryptosuite suite, JsonElement secured, string[] selective, string name)
    {
        var reveal = suite.DeriveProof(secured, selective, Header);
        var proof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var unsecured = Fx.Mutate(reveal, document => document.Remove("proof"));
        suite.VerifyProof(unsecured, proof, IssuerKey()).Verified.Should().BeTrue(name);
        return Encoding.UTF8.GetString(new RdfcDocumentCanonicalizer().CanonicalizeJsonLd(unsecured));
    }

    private static JsonArray Entries(string file, string member = "entries")
        => JsonNode.Parse(File.ReadAllText(Fx.PathOf("generated", "bbs-2023-selection", file)))![member]!.AsArray();

    private static TheoryData<int> Indexes(JsonArray entries)
    {
        var data = new TheoryData<int>();
        for (var i = 0; i < entries.Count; i++)
        {
            data.Add(i);
        }

        return data;
    }

    private static string Name(JsonNode entry) => entry["name"]!.GetValue<string>() + " (" + entry["canonicalizer"]!.GetValue<string>() + ")";

    // A canonicalizer of the caller's takes the compact selection path, as the generator's did.
    private static Bbs2023Cryptosuite Suite(JsonNode entry)
        => new(entry["canonicalizer"]!.GetValue<string>() == "caller" ? new DuringCanonicalizer(() => { }) : null);

    private static JsonElement Element(JsonNode? node) => JsonDocument.Parse(node!.ToJsonString()).RootElement.Clone();

    private static string[] Pointers(JsonNode? pointers) => [.. pointers!.AsArray().Select(pointer => pointer!.GetValue<string>())];

    private static (byte[] Sk, byte[] HmacKey) KeyMaterial()
    {
        var keyMaterial = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json");
        return (Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!));
    }

    private static PublicKeyMaterial IssuerKey()
    {
        var (sk, _) = KeyMaterial();
        return PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
    }

    // The generator's options (tasks/generate-bbs-selection-fixtures).
    private static DataIntegrityProof Options() => new()
    {
        Type = DataIntegrityProof.DataIntegrityProofType,
        Cryptosuite = Bbs2023Cryptosuite.CryptosuiteName,
        Created = "2026-12-18T00:00:00Z",
        VerificationMethod = "did:example:issuer#bbs",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };
}
