using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Internal;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// A derived bbs-2023 proof value's index lists are in ascending order and its label map has exactly the reveal
/// document's canonical blank-node labels as keys, as VC Data Integrity 1.1 §4.4.3 CreateDisclosureData builds them. The
/// derived verifiers refuse another order or another set of labels (<see cref="DerivedComponentVariants"/>) with
/// <c>PROOF_VERIFICATION_ERROR</c>. The holder-binding headers are tested in <see cref="Bbs2023HolderBindingTests"/>.
/// </summary>
public sealed class Bbs2023DerivedComponentsTests
{
    private static readonly byte[] PresentationHeader = Convert.FromHexString("113377aa");

    public static TheoryData<string> Reveals => new() { "published", "derived here", "all mandatory", "two of each" };

    [BbsTheory]
    [MemberData(nameof(Reveals))]
    public async Task TheDerivedVerifiersRefuseIndexesOutOfOrderAndUnusedLabels(string reveal)
    {
        var document = reveal switch
        {
            "published" => Vector("derivedRevealDocument.json"),
            "derived here" => await DeriveWindAsync(),
            "all mandatory" => new Bbs2023Cryptosuite().DeriveProof(await IssueAsync(Vector("windDoc.json"), [""]), [], PresentationHeader),
            _ => new Bbs2023Cryptosuite().DeriveProof(
                await IssueAsync(Vector("windDoc.json"), ["/issuer"]), ["/credentialSubject/sailNumber"], PresentationHeader),
        };
        var (proof, unsecured) = Split(document);
        var (key, resolver) = KeysOf(document);
        var suite = new Bbs2023Cryptosuite();
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023());

        suite.VerifyProof(unsecured, proof, key).Verified.Should().BeTrue();
        suite.VerifyProofWithPresentationHeader(unsecured, proof, key, PresentationHeader).Verified.Should().BeTrue();
        pipeline.Verify(document, key).Verified.Should().BeTrue();
        (await pipeline.VerifyAsync(document, resolver)).Verified.Should().BeTrue();

        var variants = DerivedComponentVariants.Of(proof.ProofValue!).ToList();
        variants.Select(v => v.Message).Distinct().Should().BeEquivalentTo(DerivedComponentVariants.MessagesFor(proof.ProofValue!));
        var lengths = Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!);
        if (reveal == "all mandatory")
        {
            lengths.SelectiveIndexes.Should().BeEmpty();
        }
        else if (reveal == "two of each")
        {
            lengths.MandatoryIndexes.Should().HaveCount(2);
            lengths.SelectiveIndexes.Should().HaveCount(2);
        }
        foreach (var (name, proofValue, message) in variants)
        {
            var changed = proof with { ProofValue = proofValue };
            var changedDocument = CborEncodingVariants.WithProofValue(document, proofValue);

            // The value is read: the arrangement is refused by the verifier, not by the reader.
            Bbs2023Cryptosuite.TryGetProofMetadata(proofValue, out _).Should().BeTrue(name);
            AssertRefused(suite.VerifyProof(unsecured, changed, key), message, name);
            AssertRefused(suite.VerifyProofWithPresentationHeader(unsecured, changed, key, PresentationHeader), message, name);
            AssertRefused(pipeline.Verify(changedDocument, key).ProofResults.Should().ContainSingle(name).Which, message, name);
            AssertRefused((await pipeline.VerifyAsync(changedDocument, resolver)).ProofResults.Should().ContainSingle(name).Which, message, name);
        }
    }

    [BbsFact]
    public void TheEarlierChecksKeepTheirMessages()
    {
        // Each check that runs before the order and label checks keeps its own result, on its own and with indexes out of
        // order and an unused label added as well.
        var document = Vector("derivedRevealDocument.json");
        var (proof, unsecured) = Split(document);
        var (key, _) = KeysOf(document);
        var components = Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!);
        var mandatory = components.MandatoryIndexes.ToList();
        var selective = components.SelectiveIndexes.ToList();
        var missing = components.LabelMap.ToDictionary(StringComparer.Ordinal);
        missing.Remove(missing.Keys.Max(StringComparer.Ordinal)!);

        var cases = new (string Message, IReadOnlyDictionary<string, string> Labels, List<int> Mandatory, List<int> Selective)[]
        {
            ("The derived proof's label map does not cover the reveal document.", missing, mandatory, selective),
            ("The derived proof's mandatory indexes do not address the reveal document.", components.LabelMap, [mandatory[0], .. mandatory], selective),
            ("The derived proof's selective indexes are not distinct non-negative positions.", components.LabelMap, mandatory, [selective[0], .. selective]),
            ("The number of disclosed non-mandatory statements does not equal the number of selective indexes.",
                components.LabelMap, mandatory, selective[1..]),
        };

        foreach (var (message, labels, mandatoryIndexes, selectiveIndexes) in cases)
        {
            var withUnusedLabel = labels.Append(new KeyValuePair<string, string>("c14n999", "b999")).ToDictionary(StringComparer.Ordinal);
            foreach (var (name, labelMap, order) in new (string, IReadOnlyDictionary<string, string>, List<int>)[]
            {
                ("alone", labels, mandatoryIndexes),
                ("with indexes out of order and an unused label", withUnusedLabel, Enumerable.Reverse(mandatoryIndexes).ToList()),
            })
            {
                var proofValue = Bbs2023ProofValue.SerializeDerivedProof(
                    components.BbsProof, labelMap, order, selectiveIndexes, components.PresentationHeader);
                AssertRefused(new Bbs2023Cryptosuite().VerifyProof(unsecured, proof with { ProofValue = proofValue }, key), message, $"{message} ({name})");
            }
        }
    }

    [BbsFact]
    public async Task ARevealWithIndistinguishableBlankNodesVerifies()
    {
        // Two sails with the same statements are two blank nodes the canonicalization cannot tell apart; the label map
        // still has exactly one entry for each blank node of the reveal.
        var document = Fx.Mutate(Vector("windDoc.json"), d => d["credentialSubject"]!["sails"] = JsonNode.Parse(
            """[{"size":5.5,"sailName":"Same","year":2023},{"size":5.5,"sailName":"Same","year":2023},{"size":6.1,"sailName":"Other","year":2021}]"""));
        var secured = await IssueAsync(document, ["/issuer"]);
        var reveal = new Bbs2023Cryptosuite().DeriveProof(
            secured, ["/credentialSubject/sails/0", "/credentialSubject/sails/1", "/credentialSubject/sails/2"], PresentationHeader);
        var (proof, unsecured) = Split(reveal);
        var (key, _) = KeysOf(reveal);

        Bbs2023ProofValue.ParseDerivedProof(proof.ProofValue!).LabelMap.Should().HaveCount(5);
        new Bbs2023Cryptosuite().VerifyProof(unsecured, proof, key).Verified.Should().BeTrue();
    }

    // ------------------------------------------------------------------ helpers

    private static JsonElement Vector(string name) => Fx.Json("w3c", "vc-di-bbs", "TestVectors", name);

    private static string[] Pointers(string name) => Vector(name).EnumerateArray().Select(p => p.GetString()!).ToArray();

    private static void AssertRefused(ProofVerificationResult result, string message, string because)
    {
        result.Verified.Should().BeFalse(because);
        var problem = result.Problems.Should().ContainSingle(because).Which;
        problem.Code.Should().Be(ProofProblemCodes.ProofVerificationError, because);
        problem.Message.Should().Be(message, because);
        problem.Reason.Should().BeNull(because);
    }

    private static (DataIntegrityProof Proof, JsonElement Unsecured) Split(JsonElement secured)
        => (secured.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!,
            Fx.Mutate(secured, document => document.Remove("proof")));

    private static (PublicKeyMaterial Key, StaticVerificationMethodResolver Resolver) KeysOf(JsonElement secured)
    {
        var method = secured.GetProperty("proof").GetProperty("verificationMethod").GetString()!;
        return (PublicKeyMaterial.FromMultikey(Fx.MultikeyOf(method)), Fx.SingleMethodResolver(method, Fx.MultikeyOf(method)));
    }

    private static async Task<JsonElement> IssueAsync(JsonElement document, IReadOnlyList<string> mandatoryPointers)
    {
        var keyMaterial = Vector("BBSKeyMaterial.json");
        var sk = Convert.FromHexString(keyMaterial.GetProperty("privateKeyHex").GetString()!);
        var hmacKey = Convert.FromHexString(keyMaterial.GetProperty("hmacKeyString").GetString()!);
        var options = Vector("addSignedSDBase.json").GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!
            with { ProofValue = null };
        var proof = await new Bbs2023Cryptosuite().CreateBaseProofAsync(document, options, sk, hmacKey, mandatoryPointers);
        return Fx.Mutate(document, d => d["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default));
    }

    private static async Task<JsonElement> DeriveWindAsync()
        => new Bbs2023Cryptosuite().DeriveProof(
            await IssueAsync(Vector("windDoc.json"), Pointers("windMandatory.json")), Pointers("windSelective.json"), PresentationHeader);
}
