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

    [Theory]
    [MemberData(nameof(DirectAndThroughThePipeline))]
    public async Task ASignerWhoseKeyTypeChangesAfterItsFirstRead_StillGetsTheProofItAskedFor(bool throughThePipeline)
    {
        // This fixture canonicalizes identically with either hash. Record the actual arguments for
        // proof configuration and document canonicalization before any pipeline verification.
        var hashes = new List<RdfCanonicalizationHashAlgorithm>();
        var canonicalizer = new DuringCanonicalizer(() => { }, hashes.Add);
        await AssertSigningKeyTypeSnapshotAsync(throughThePipeline, new EcdsaRdfc2019Cryptosuite(canonicalizer));

        hashes.Take(2).Should().Equal(RdfCanonicalizationHashAlgorithm.Sha256, RdfCanonicalizationHashAlgorithm.Sha256);
    }
}

/// <summary>A canonicalizer of the caller's: the RDFC one, after running <paramref name="during"/> on every call.</summary>
internal sealed class DuringCanonicalizer(Action during, Action<RdfCanonicalizationHashAlgorithm>? onHash = null) : IRdfCanonicalizer
{
    private readonly RdfcDocumentCanonicalizer _inner = new();

    public byte[] CanonicalizeJsonLd(System.Text.Json.JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
    {
        during();
        onHash?.Invoke(hashAlgorithm);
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
