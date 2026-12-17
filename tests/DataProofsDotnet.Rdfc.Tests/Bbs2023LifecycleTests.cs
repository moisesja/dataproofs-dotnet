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
/// AC-1 (step 4): the <c>bbs-2023</c> selective-disclosure lifecycle (FR-12) against the
/// vendored W3C <c>vc-di-bbs</c> fixtures (CRD 2026-09-10).
/// </summary>
/// <remarks>
/// The mandatory group is bound conformantly through the BBS signature <c>header</c>
/// (<c>bbsHeader = SHA-256(proofConfig) ‖ SHA-256(mandatory N-Quads)</c>, NetCrypto ≥
/// 1.0.0), recomputed at verify from the revealed mandatory messages (see
/// <see cref="Bbs2023Cryptosuite"/> remarks and
/// <see cref="Verify_MandatoryStatementReclassifiedAsSelective_FailsClosed"/>).
/// These tests exercise base issuance, derivation, and verification. The separate conformance tests
/// compare the deterministic base proof against the published bytes and derive a fresh randomized
/// proof from the published signed base.
/// The BBS native library is present on CI/dev here, so the live tests run. Without it the live
/// tests skip and the capability-behavior test covers registration and use.
/// </remarks>
public sealed class Bbs2023LifecycleTests
{
    private static (byte[] Sk, byte[] HmacKey) KeyMaterial()
    {
        var keyMat = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json");
        return (
            Convert.FromHexString(keyMat.GetProperty("privateKeyHex").GetString()!),
            Convert.FromHexString(keyMat.GetProperty("hmacKeyString").GetString()!));
    }

    private static JsonElement WindDoc() => Fx.Json("w3c", "vc-di-bbs", "TestVectors", "windDoc.json");

    private static string[] WindMandatory()
        => JsonSerializer.Deserialize<string[]>(Fx.Text("w3c", "vc-di-bbs", "TestVectors", "windMandatory.json"))!;

    private static DataIntegrityProof BaseOptions() => new()
    {
        Type = DataIntegrityProof.DataIntegrityProofType,
        Cryptosuite = Bbs2023Cryptosuite.CryptosuiteName,
        Created = "2023-08-15T23:36:38Z",
        VerificationMethod = "did:key:zUC7Derd#zUC7Derd",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    private static async Task<JsonElement> CreateSecuredBaseAsync(
        Bbs2023Cryptosuite suite, byte[] sk, byte[] hmacKey, string[] mandatory)
    {
        var baseProof = await suite.CreateBaseProofAsync(WindDoc(), BaseOptions(), sk, hmacKey, mandatory);
        var secured = JsonObject.Create(WindDoc())!;
        secured["proof"] = JsonSerializer.SerializeToNode(baseProof, DataProofsJsonOptions.Default);
        return JsonSerializer.SerializeToElement(secured, DataProofsJsonOptions.Default);
    }

    private static ProofVerificationResult VerifyReveal(Bbs2023Cryptosuite suite, JsonElement reveal, PublicKeyMaterial pk)
    {
        var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var unsecured = JsonObject.Create(reveal)!;
        unsecured.Remove("proof");
        return suite.VerifyProof(JsonSerializer.SerializeToElement(unsecured, DataProofsJsonOptions.Default), derivedProof, pk);
    }

    // The fixture's selective set plus additional baseline-feature selective subsets.
    // Bbs2023ConformanceTests separately verifies a mandatory-only disclosure.
    public static TheoryData<string[]> SelectivePointerSets()
    {
        var data = new TheoryData<string[]>();
        data.Add(JsonSerializer.Deserialize<string[]>(Fx.Text("w3c", "vc-di-bbs", "TestVectors", "windSelective.json"))!);
        data.Add(new[] { "/credentialSubject/sails/0" });
        data.Add(new[] { "/credentialSubject/boards/1", "/credentialSubject/sails/0" });
        data.Add(new[] { "/credentialSubject/sails/1", "/credentialSubject/boards/1/boardName" }); // a mandatory pointer beside a selective one
        return data;
    }

    [BbsTheory]
    [MemberData(nameof(SelectivePointerSets))]
    public async Task Derive_FromOwnBaseProof_VerifiesForEachSelectiveSet(string[] selective)
    {
        var (sk, hmacKey) = KeyMaterial();
        var mandatory = WindMandatory();
        var suite = new Bbs2023Cryptosuite();

        var secured = await CreateSecuredBaseAsync(suite, sk, hmacKey, mandatory);

        // Base proof is the W3C base-proof wire form (multibase 'u', CBOR base header u2V0C).
        secured.GetProperty("proof").GetProperty("proofValue").GetString().Should().StartWith("u2V0C");

        var reveal = suite.DeriveProof(secured, selective, Convert.FromHexString("113377aa"));

        // Derived proof carries the W3C derived-proof wire form (CBOR derived header u2V0D).
        reveal.GetProperty("proof").GetProperty("proofValue").GetString().Should().StartWith("u2V0D");

        // Every mandatory value remains present in the reveal document.
        reveal.GetProperty("issuer").GetString().Should().Be("https://vc.example/windsurf/racecommittee");
        reveal.GetProperty("credentialSubject").GetProperty("sailNumber").GetString().Should().Be("Earth101");

        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);
        VerifyReveal(suite, reveal, pk).Verified.Should().BeTrue();
    }

    [BbsFact]
    public async Task Derive_PassesAscendingIndexes_WhateverThePointerOrder()
    {
        // NetCrypto 2.0.0's BBS DeriveProof refuses revealed indexes that are not strictly
        // ascending (issue #101). The holder's pointer order, a repeated pointer included, must not
        // reach it: the same selection in reverse order with a duplicate derives and verifies too.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await CreateSecuredBaseAsync(suite, sk, hmacKey, WindMandatory());
        string[] forward = ["/credentialSubject/sails/0", "/credentialSubject/sails/3", "/credentialSubject/boards/0", "/credentialSubject/boards/1"];
        string[] reversed = [.. forward.Reverse(), forward[^1]];
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);

        var fromForward = suite.DeriveProof(secured, forward, Convert.FromHexString("113377aa"));
        var fromReversed = suite.DeriveProof(secured, reversed, Convert.FromHexString("113377aa"));

        VerifyReveal(suite, fromForward, pk).Verified.Should().BeTrue();
        VerifyReveal(suite, fromReversed, pk).Verified.Should().BeTrue();
        fromReversed.GetProperty("credentialSubject").GetRawText()
            .Should().Be(fromForward.GetProperty("credentialSubject").GetRawText());
    }

    [BbsFact]
    public async Task Derive_TamperedDisclosedValue_FailsClosed()
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await CreateSecuredBaseAsync(suite, sk, hmacKey, WindMandatory());

        var reveal = suite.DeriveProof(secured, ["/credentialSubject/sails/0"], Convert.FromHexString("113377aa"));
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);

        // Tamper a mandatory statement (issuer) — must fail, not throw.
        var tampered = Fx.Mutate(reveal, o => o["issuer"] = "https://evil.example/");
        var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var tamperedUnsecured = Fx.Mutate(tampered, o => o.Remove("proof"));

        var result = suite.VerifyProof(tamperedUnsecured, derivedProof, pk);
        result.Verified.Should().BeFalse();
        result.Problems.Should().Contain(p => p.Code == ProofProblemCodes.ProofVerificationError);
    }

    [BbsFact]
    public async Task Verify_MandatoryStatementReclassifiedAsSelective_FailsClosed()
    {
        // Regression for the adversarial-review Critical finding (NetCrypto#2): a malicious holder
        // must not be able to shrink the issuer-designated mandatory group. The fix binds
        // bbsHeader = SHA-256(proofConfig) ‖ SHA-256(mandatory N-Quads) into the BBS signature and
        // RECOMPUTES it at verify from the revealed mandatory messages.
        //
        // This isolates that binding: starting from an honest derived proof, we re-pack the derived
        // proofValue demoting one mandatory index (relative to the revealed N-Quads) and growing the
        // selective index set (relative to the non-mandatory messages) by one, so the counts the
        // verifier checks still agree. The revealed statements are UNCHANGED; only the recomputed
        // mandatory header differs. Before the header binding this verified true (the mandatory
        // partition was unenforced); now the recomputed header no longer matches the one the proof
        // commits to, so verification fails.
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await CreateSecuredBaseAsync(suite, sk, hmacKey, WindMandatory());
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);

        var reveal = suite.DeriveProof(secured, ["/credentialSubject/sails/0"], Convert.FromHexString("113377aa"));
        var honestProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;
        var unsecured = Fx.Mutate(reveal, o => o.Remove("proof"));

        // Sanity: the honest derived proof verifies (guards against a vacuous negative).
        suite.VerifyProof(unsecured, honestProof, pk).Verified.Should().BeTrue();

        // Malicious re-pack: demote the first mandatory index to the selective set.
        var components = Bbs2023ProofValue.ParseDerivedProof(honestProof.ProofValue!);
        components.MandatoryIndexes.Should().NotBeEmpty();
        var shrunkMandatory = components.MandatoryIndexes.Skip(1).ToList();
        var unusedSelective = Enumerable.Range(0, int.MaxValue).First(i => !components.SelectiveIndexes.Contains(i));
        var grownSelective = components.SelectiveIndexes.Append(unusedSelective).OrderBy(x => x).ToList();

        var forgedValue = Bbs2023ProofValue.SerializeDerivedProof(
            components.BbsProof, components.LabelMap, shrunkMandatory, grownSelective, components.PresentationHeader);
        var forgedProof = honestProof with { ProofValue = forgedValue };

        var result = suite.VerifyProof(unsecured, forgedProof, pk);
        result.Verified.Should().BeFalse();
        result.Problems.Should().Contain(p => p.Code == ProofProblemCodes.ProofVerificationError);
    }

    [BbsFact]
    public async Task Derive_WrongVerificationKey_FailsClosed()
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await CreateSecuredBaseAsync(suite, sk, hmacKey, WindMandatory());
        var reveal = suite.DeriveProof(secured, ["/credentialSubject/sails/0"], Convert.FromHexString("113377aa"));

        var wrongPk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.Generate(KeyType.Bls12381G2).PublicKey);
        VerifyReveal(suite, reveal, wrongPk).Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Derive_CorruptedBbsProofBytes_FailsClosed()
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var secured = await CreateSecuredBaseAsync(suite, sk, hmacKey, WindMandatory());
        var reveal = suite.DeriveProof(secured, ["/credentialSubject/sails/0"], Convert.FromHexString("113377aa"));
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);

        var unsecured = Fx.Mutate(reveal, o => o.Remove("proof"));
        var derivedProof = reveal.GetProperty("proof").Deserialize<DataIntegrityProof>(DataProofsJsonOptions.Default)!;

        // Sanity: the intact proof verifies (guards against a vacuous negative).
        suite.VerifyProof(unsecured, derivedProof, pk).Verified.Should().BeTrue();

        // Flip a byte inside the decoded derived proofValue (the bbsProof component sits right
        // after the 3-byte header + CBOR byte-string prefix) — verification must fail, not throw.
        var bytes = NetCid.Multibase.Decode(derivedProof.ProofValue!, out _);
        bytes[10] ^= 0xff;
        var corruptedValue = NetCid.Multibase.Encode(bytes, NetCid.MultibaseEncoding.Base64Url);
        var corrupted = derivedProof with { ProofValue = corruptedValue };

        var result = suite.VerifyProof(unsecured, corrupted, pk);
        result.Verified.Should().BeFalse();
    }

    [BbsFact]
    public async Task Verify_RejectsBaseProofPresentedForVerification()
    {
        var (sk, hmacKey) = KeyMaterial();
        var suite = new Bbs2023Cryptosuite();
        var baseProof = await suite.CreateBaseProofAsync(WindDoc(), BaseOptions(), sk, hmacKey, WindMandatory());
        var pk = PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, Fx.KeyGen.FromPrivateKey(KeyType.Bls12381G2, sk).PublicKey);

        // A base proof (u2V0C) is not a derived proof; verification must fail, not throw.
        var result = suite.VerifyProof(WindDoc(), baseProof, pk);
        result.Verified.Should().BeFalse();
    }

    [Fact]
    public void CreateProofAsync_ViaGenericSigner_IsNotSupported()
    {
        var suite = new Bbs2023Cryptosuite();
        var signer = Fx.Signer(Fx.KeyGen.Generate(KeyType.Ed25519));
        var act = () => suite.CreateProofAsync(WindDoc(), BaseOptions(), signer);
        act.Should().ThrowAsync<NotSupportedException>();
    }

    // ---- fixture intermediate / wire-format structural checks (run regardless of BBS) ----

    [Fact]
    public void FixtureBaseProofValue_HasBbsBaseHeaderAndFiveComponents()
    {
        var signed = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "addSignedSDBase.json");
        var proofValue = signed.GetProperty("proof").GetProperty("proofValue").GetString()!;

        proofValue.Should().StartWith("u2V0C");
        DecodeCbor(proofValue, header: [0xd9, 0x5d, 0x02]).Should().Be(5);
    }

    [Fact]
    public void FixtureDerivedProofValue_HasBbsDerivedHeaderAndFiveComponents()
    {
        var derived = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "derivedRevealDocument.json");
        var proofValue = derived.GetProperty("proof").GetProperty("proofValue").GetString()!;

        proofValue.Should().StartWith("u2V0D");
        DecodeCbor(proofValue, header: [0xd9, 0x5d, 0x03]).Should().Be(5);
    }

    // Test-side CBOR inspection (System.Formats.Cbor is allowed in test tooling, not in src).
    private static int DecodeCbor(string proofValue, byte[] header)
    {
        var bytes = NetCid.Multibase.Decode(proofValue, out var encoding);
        encoding.Should().Be(NetCid.MultibaseEncoding.Base64Url);
        bytes.AsSpan(0, 3).ToArray().Should().Equal(header);
        var reader = new System.Formats.Cbor.CborReader(bytes.AsMemory(3).ToArray());
        return reader.ReadStartArray()!.Value;
    }
}
