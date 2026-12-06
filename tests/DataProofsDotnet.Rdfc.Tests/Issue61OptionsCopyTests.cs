using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using DataProofsDotnet.Tests.Shared;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

public abstract class Issue61RdfcOptionsCopyTestsBase : Issue61OptionsCopyTestsBase
{
    protected abstract ICryptosuite CreateSuite(Action during);

    [Theory]
    [MemberData(nameof(PreviousProofForms))]
    public Task ThroughThePipeline_ACallerThatTriesToRewriteItsPreviousProof_GetsTheProofItAskedFor(string form)
        => AssertPreviousProofSnapshotAsync(form);

    [Theory]
    [MemberData(nameof(RewritingProofCases))]
    public Task VerifyProof_IsAboutTheDocumentAsGiven_WhateverTheCallersCanonicalizerDoes(bool documentHasContext, bool tampered)
        => AssertVerifyProofSnapshotsDocumentAsync(CreateSuite, documentHasContext, tampered);
}

/// <summary>Issue #61: the shared options-copy matrix through <c>eddsa-rdfc-2022</c>. bbs-2023 has its own (issue #44).</summary>
public sealed class Issue61EddsaRdfcOptionsCopyTests : Issue61RdfcOptionsCopyTestsBase
{
    protected override ICryptosuite Suite { get; } = new EddsaRdfc2022Cryptosuite();

    protected override ICryptosuite CreateSuite(Action during) => new EddsaRdfc2022Cryptosuite(new DuringCanonicalizer(during));

    protected override ISigner Signer { get; } =
        Fx.Signer(Fx.KeyGen.FromPrivateKey(KeyType.Ed25519, Enumerable.Repeat((byte)0x21, 32).ToArray()));

    protected override DataIntegrityProof Options() => new()
    {
        Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
        Created = "2026-01-02T00:00:00Z",
        VerificationMethod = "did:example:x#k",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    [Fact]
    public void OwnedCopy_SnapshotsOptionsWithoutContextOrExtensions()
        => AssertOptionsWithoutJsonAreCopied(Internal.JsonInputCheck.OwnedCopy);
}

/// <summary>Issue #61: the shared options-copy matrix through <c>ecdsa-rdfc-2019</c>.</summary>
public sealed class Issue61EcdsaRdfcOptionsCopyTests : Issue61RdfcOptionsCopyTestsBase
{
    protected override ICryptosuite Suite { get; } = new EcdsaRdfc2019Cryptosuite();

    protected override ICryptosuite CreateSuite(Action during) => new EcdsaRdfc2019Cryptosuite(new DuringCanonicalizer(during));

    protected override ISigner Signer { get; } =
        Fx.Signer(Fx.KeyGen.FromPrivateKey(KeyType.P256, Enumerable.Repeat((byte)0x21, 32).ToArray()));

    protected override DataIntegrityProof Options() => new()
    {
        Cryptosuite = EcdsaRdfc2019Cryptosuite.CryptosuiteName,
        Created = "2026-01-02T00:00:00Z",
        VerificationMethod = "did:example:x#k",
        ProofPurpose = ProofPurposes.AssertionMethod,
    };

    private static readonly ISigner P384Signer =
        Fx.Signer(Fx.KeyGen.FromPrivateKey(KeyType.P384, Enumerable.Repeat((byte)0x21, 48).ToArray()));

    // (the signer's key type on its first read, through the pipeline). The signer reports the other curve after that.
    public static TheoryData<KeyType, bool> FirstKeyTypes() => new()
    {
        { KeyType.P256, false }, { KeyType.P256, true }, { KeyType.P384, false }, { KeyType.P384, true },
    };

    [Theory]
    [MemberData(nameof(FirstKeyTypes))]
    public async Task ASignerWhoseKeyTypeChangesAfterItsFirstRead_StillGetsTheProofItAskedFor(KeyType firstKeyType, bool throughThePipeline)
    {
        // This fixture canonicalizes identically with either hash, so record which input each call
        // canonicalizes and with which hash. Both directions are needed: a suite that always used
        // SHA-256 would pass the P-256 rows alone.
        var signer = firstKeyType == KeyType.P384 ? P384Signer : Signer;
        var expected = firstKeyType == KeyType.P384 ? RdfCanonicalizationHashAlgorithm.Sha384 : RdfCanonicalizationHashAlgorithm.Sha256;
        var calls = new List<(string Input, RdfCanonicalizationHashAlgorithm Hash)>();
        var canonicalizer = new DuringCanonicalizer(() => { }, (input, hash) =>
            calls.Add((input.TryGetProperty("cryptosuite", out _) ? "proof configuration" : "document", hash)));
        int? signingCalls = null;
        await AssertSigningKeyTypeSnapshotAsync(
            throughThePipeline, new EcdsaRdfc2019Cryptosuite(canonicalizer), signer, beforeVerify: () => signingCalls = calls.Count);

        // Signing canonicalizes the proof configuration and the document, each with the key's hash. Only the pipeline
        // verifies through this suite, and the count taken just before it does separates signing from verification.
        var signing = throughThePipeline ? calls.Take(signingCalls!.Value).ToList() : calls;
        signing.Should().Contain(("proof configuration", expected)).And.Contain(("document", expected));

        if (throughThePipeline)
        {
            // Verification uses the public key. Both inputs must reach the recorder again with the key's hash;
            // otherwise the signing calls alone would satisfy the check below.
            calls.Skip(signingCalls!.Value).Should().Contain(("proof configuration", expected)).And.Contain(("document", expected));
        }

        calls.Should().OnlyContain(call => call.Hash == expected);
    }
}

/// <summary>
/// A canonicalizer of the caller's: the RDFC one, after running <paramref name="during"/> on every call, and
/// <paramref name="onJsonLd"/>, if given, with each JSON-LD input and the hash it is canonicalized with.
/// </summary>
internal sealed class DuringCanonicalizer(Action during, Action<System.Text.Json.JsonElement, RdfCanonicalizationHashAlgorithm>? onJsonLd = null) : IRdfCanonicalizer
{
    private readonly RdfcDocumentCanonicalizer _inner = new();

    public byte[] CanonicalizeJsonLd(System.Text.Json.JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
    {
        during();
        onJsonLd?.Invoke(document, hashAlgorithm);
        return _inner.CanonicalizeJsonLd(document, hashAlgorithm);
    }

    public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
    {
        during();
        return _inner.CanonicalizeNQuads(nQuads, hashAlgorithm);
    }

    public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
    {
        during();
        return _inner.CanonicalizeNQuadsToMap(nQuads, hashAlgorithm);
    }
}
