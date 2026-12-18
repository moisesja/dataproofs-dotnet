// The .NET peer of tasks/check-bbs-interop/holder-binding.mjs (issue #73) and pseudonym.mjs (issue #74).
//   issue-and-derive <repoRoot> <outDir>   issue a holder-binding credential to a fresh NetCrypto holder and derive
//                                          two reveals; writes public artifacts only
//   verify <repoRoot> <reveal.json>...     verify reveals through the pipeline with RequireHolderBinding; one JSON
//                                          line per file
//   pseudonym-issue-and-derive <repoRoot> <outDir>
//                                          issue a pseudonym and a holder-binding pseudonym credential, each to a fresh
//                                          NetCrypto holder with fresh issuer entropy, and derive two reveals of each for
//                                          the W3C verifierId; writes public artifacts only
//   pseudonym-verify <repoRoot> <context> <requireHolderBinding> <reveal.json>...
//                                          verify reveals through the pipeline with ExpectedPseudonymContext = the
//                                          context's UTF-8 bytes; one JSON line per file
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc;
using DataProofsDotnet.Rdfc.DataIntegrity;
using NetCrypto;

var (command, root) = (args[0], args[1]);
var vectors = Path.Combine(root, "tests", "fixtures", "w3c", "vc-di-bbs", "TestVectors");
JsonElement Json(params string[] path) => JsonDocument.Parse(File.ReadAllText(Path.Combine([vectors, .. path]))).RootElement.Clone();
var loader = new FixtureLoader(Path.Combine(root, "tests", "fixtures", "w3c-ccg", "vdl-vocab"));
var suite = new Bbs2023Cryptosuite(new RdfcDocumentCanonicalizer(loader));
var publishedBase = Json(command.StartsWith("pseudonym-", StringComparison.Ordinal) ? "Pseudonym" : "HolderBinding", "addSignedSDBase.json");
var options = publishedBase.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)! with { ProofValue = null };
var verificationMethod = options.VerificationMethod!;
var issuerKey = PublicKeyMaterial.FromMultikey(verificationMethod["did:key:".Length..verificationMethod.IndexOf('#')]);
string[] Pointers(string name) => Json("FeatureInputs", name).EnumerateArray().Select(p => p.GetString()!).ToArray();

switch (command)
{
    case "issue-and-derive":
    {
        var keys = Json("BBSKeyMaterial.json");
        IBbsHolderBindingProvider holderBinding = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
        using var secret = holderBinding.CreateHolderBindingSecret();
        using var issuance = holderBinding.CreateHolderBindingCommitment(secret);
        var license = Json("FeatureInputs", "license.json");
        var proof = await suite.CreateHolderBindingBaseProofAsync(license, options,
            Convert.FromHexString(keys.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keys.GetProperty("hmacKeyString").GetString()!),
            Pointers("licenseMandatory.json"), issuance.CommitmentWithProof);
        var secured = JsonObject.Create(license)!;
        secured["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default);
        var securedElement = JsonSerializer.SerializeToElement(secured);
        if (!suite.VerifyHolderBindingBaseProof(securedElement, issuerKey, issuance).Verified)
        {
            throw new InvalidOperationException("The holder could not verify its own base proof.");
        }

        var reveals = new JsonArray(
            JsonSerializer.SerializeToNode(suite.DeriveHolderBindingProof(securedElement, Pointers("licenseSelective.json"),
                Convert.FromHexString("113377aa"), issuance)),
            JsonSerializer.SerializeToNode(suite.DeriveHolderBindingProof(securedElement, [], ReadOnlyMemory<byte>.Empty, issuance)));
        File.WriteAllText(Path.Combine(args[2], "dotnet-reveals.json"), new JsonObject
        {
            ["publicKeyHex"] = Convert.ToHexStringLower(issuerKey.KeyBytes.Span),
            ["reveals"] = reveals,
        }.ToJsonString());
        Console.WriteLine("issued a holder-binding credential to a fresh NetCrypto holder and derived 2 reveals");
        break;
    }

    case "verify":
    {
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023(new RdfcDocumentCanonicalizer(loader)));
        foreach (var path in args[2..])
        {
            var reveal = JsonDocument.Parse(File.ReadAllText(path)).RootElement.Clone();
            var result = pipeline.Verify(reveal, issuerKey, new ProofVerificationOptions { RequireHolderBinding = true });
            var single = result.ProofResults.SingleOrDefault();
            Console.WriteLine(new JsonObject
            {
                ["file"] = Path.GetFileName(path),
                ["verified"] = result.Verified,
                ["holderBindingProven"] = single?.HolderBindingProven ?? false,
                ["reason"] = single?.Problems.FirstOrDefault()?.Reason,
            }.ToJsonString());
        }

        break;
    }

    case "pseudonym-issue-and-derive":
    {
        var keys = Json("BBSKeyMaterial.json");
        var provider = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
        var context = Encoding.UTF8.GetBytes(Json("FeatureInputs", "verifierInfo.json").GetProperty("verifierId").GetString()!);
        var reveals = new JsonArray();
        foreach (var holderBound in new[] { false, true })
        {
            using var secret = provider.CreatePseudonymSecret();
            using var holderSecret = holderBound ? provider.CreateHolderBindingSecret() : null;
            using var issuance = provider.CreatePseudonymCommitment(secret, holderSecret);
            var license = Json("FeatureInputs", "license.json");
            var (sk, hmac) = (Convert.FromHexString(keys.GetProperty("privateKeyHex").GetString()!),
                Convert.FromHexString(keys.GetProperty("hmacKeyString").GetString()!));
            var proof = holderBound
                ? await suite.CreateHolderBindingPseudonymBaseProofAsync(license, options, sk, hmac, Pointers("licenseMandatory.json"),
                    issuance.CommitmentWithProof, provider.CreatePseudonymIssuerEntropy())
                : await suite.CreatePseudonymBaseProofAsync(license, options, sk, hmac, Pointers("licenseMandatory.json"),
                    issuance.CommitmentWithProof, provider.CreatePseudonymIssuerEntropy());
            var secured = JsonObject.Create(license)!;
            secured["proof"] = JsonSerializer.SerializeToNode(proof, DataProofsJsonOptions.Default);
            var securedElement = JsonSerializer.SerializeToElement(secured);
            if (!suite.VerifyPseudonymBaseProof(securedElement, issuerKey, issuance).Verified)
            {
                throw new InvalidOperationException("The holder could not verify its own base proof.");
            }

            var feature = holderBound ? "holderBindingPseudonym" : "pseudonym";
            reveals.Add(new JsonObject
            {
                ["feature"] = feature,
                ["kind"] = "selective",
                ["document"] = JsonSerializer.SerializeToNode(suite.DerivePseudonymProof(securedElement,
                    Pointers("licenseSelective.json"), Convert.FromHexString("113377aa"), issuance, context)),
            });
            reveals.Add(new JsonObject
            {
                ["feature"] = feature,
                ["kind"] = "mandatory-only",
                ["document"] = JsonSerializer.SerializeToNode(suite.DerivePseudonymProof(securedElement, [],
                    ReadOnlyMemory<byte>.Empty, issuance, context)),
            });
        }

        File.WriteAllText(Path.Combine(args[2], "dotnet-pseudonym-reveals.json"), new JsonObject
        {
            ["publicKeyHex"] = Convert.ToHexStringLower(issuerKey.KeyBytes.Span),
            ["reveals"] = reveals,
        }.ToJsonString());
        Console.WriteLine("issued a pseudonym and a holder-binding pseudonym credential to fresh NetCrypto holders and derived 4 reveals");
        break;
    }

    case "pseudonym-verify":
    {
        var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault().AddBbs2023(new RdfcDocumentCanonicalizer(loader)));
        var expected = new ProofVerificationOptions
        {
            ExpectedPseudonymContext = Encoding.UTF8.GetBytes(args[2]),
            RequireHolderBinding = bool.Parse(args[3]),
        };
        foreach (var path in args[4..])
        {
            var reveal = JsonDocument.Parse(File.ReadAllText(path)).RootElement.Clone();
            var result = pipeline.Verify(reveal, issuerKey, expected);
            var single = result.ProofResults.SingleOrDefault();
            Console.WriteLine(new JsonObject
            {
                ["file"] = Path.GetFileName(path),
                ["verified"] = result.Verified,
                ["holderBindingProven"] = single?.HolderBindingProven ?? false,
                ["pseudonymHex"] = single?.Pseudonym is { } pseudonym ? Convert.ToHexStringLower(pseudonym) : null,
                ["pseudonymContext"] = single?.PseudonymContext is { } verifiedContext ? Encoding.UTF8.GetString(verifiedContext) : null,
                ["reason"] = single?.Problems.FirstOrDefault()?.Reason,
            }.ToJsonString());
        }

        break;
    }

    default:
        throw new ArgumentException($"Unknown command '{command}'.");
}

// The offline contexts plus the two vocabulary contexts the W3C license credential names.
sealed class FixtureLoader(string vdlDirectory) : IDocumentLoader
{
    public LoadedContextDocument Load(Uri url) => url.AbsoluteUri switch
    {
        "https://w3id.org/vdl/v1" => new(url, File.ReadAllText(Path.Combine(vdlDirectory, "vdl-v1.jsonld"))),
        "https://w3id.org/vdl/aamva/v1" => new(url, File.ReadAllText(Path.Combine(vdlDirectory, "vdl-aamva-v1.jsonld"))),
        _ => OfflineDocumentLoader.Instance.Load(url),
    };
}
