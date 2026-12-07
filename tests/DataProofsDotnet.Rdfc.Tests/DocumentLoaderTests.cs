using System.Net;
using System.Net.Http;
using System.Text.Json;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Rdfc.DataIntegrity;
using DataProofsDotnet.Rdfc.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// FR-10 document-loader posture: the offline-default loader serves the version-pinned bundled
/// contexts and FAILS CLOSED on anything outside that set (no network), and the caching network
/// loader is never the default — it must be explicitly constructed to opt into retrieval.
/// </summary>
public sealed class DocumentLoaderTests
{
    [Theory]
    [InlineData("https://www.w3.org/ns/credentials/v2")]
    [InlineData("https://w3id.org/security/multikey/v1")]
    [InlineData("https://w3id.org/security/bbs/v1")]
    [InlineData("https://w3id.org/security/data-integrity/v2")]
    public void OfflineLoader_ServesBundledContext(string url)
    {
        var loaded = OfflineDocumentLoader.Instance.Load(new Uri(url));

        loaded.DocumentUrl.AbsoluteUri.Should().Be(url);
        // The served bytes are valid JSON-LD with an @context member.
        using var document = JsonDocument.Parse(loaded.Content);
        document.RootElement.TryGetProperty("@context", out _).Should().BeTrue();
    }

    [Fact]
    public void OfflineLoader_BundledContextUrls_AreAllServable()
    {
        foreach (var url in OfflineDocumentLoader.BundledContextUrls)
        {
            var act = () => OfflineDocumentLoader.Instance.Load(new Uri(url));
            act.Should().NotThrow($"bundled URL {url} must be servable");
        }
    }

    [Fact]
    public void OfflineLoader_FailsClosed_OnUnknownContext()
    {
        var act = () => OfflineDocumentLoader.Instance.Load(new Uri("https://example.com/not-bundled/v1"));

        act.Should().Throw<RdfCanonicalizationException>()
            .WithMessage("*not among the offline document loader's bundled contexts*");
    }

    [Fact]
    public void OfflineLoader_FailsClosed_WithinCanonicalization_OnUnknownContext()
    {
        // The fail-closed posture surfaces as RdfCanonicalizationException through the public
        // canonicalizer too (no silent network reach for an unbundled @context).
        var canonicalizer = new RdfcDocumentCanonicalizer();
        var document = JsonDocument.Parse("""{"@context":"https://example.com/unbundled/v1","name":"x"}""").RootElement;

        var act = () => canonicalizer.CanonicalizeJsonLd(document);

        act.Should().Throw<RdfCanonicalizationException>();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CallerCancellationPropagatesThroughJsonLdOperations(bool skolemize)
    {
        var fault = new OperationCanceledException("context loader canceled");
        var canonicalizer = new RdfcDocumentCanonicalizer(new CancelingDocumentLoader(fault));
        using var document = JsonDocument.Parse("""{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}""");

        var thrown = Record.Exception(() =>
        {
            if (skolemize)
            {
                _ = canonicalizer.SkolemizeJsonLd(document.RootElement, canonicalizer.CreateContextCache());
            }
            else
            {
                _ = canonicalizer.CanonicalizeJsonLd(document.RootElement);
            }
        });

        Assert.Same(fault, thrown);
        Assert.Contains($"{nameof(CancelingDocumentLoader)}.{nameof(CancelingDocumentLoader.Load)}", thrown!.StackTrace);
    }

    /// <summary>
    /// Loader exceptions that are failures to load the context, though a cancellation or a canonicalization
    /// failure is among their causes or, for HttpClient's timeout, the cancellation's cause is a timeout.
    /// </summary>
    public static TheoryData<string> LoaderFailureShapes() => new()
    {
        "a timeout caused by a cancellation",
        "HttpClient's timeout",
        "an aggregate of a cancellation",
        "a timeout caused by data loss",
    };

    internal static Exception LoaderFailure(string shape) => shape switch
    {
        "a timeout caused by a cancellation" => new TimeoutException("context retrieval timed out", new OperationCanceledException("internal")),
        "HttpClient's timeout" => new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout.", new TimeoutException()),
        "an aggregate of a cancellation" => new AggregateException(new OperationCanceledException("internal")),
        "a timeout caused by data loss" => new TimeoutException("context retrieval timed out", new JsonLdDataLossException("inner canonicalization")),
        _ => throw new ArgumentOutOfRangeException(nameof(shape)),
    };

    public static TheoryData<string, bool> LoaderFailuresThroughBothOperations()
    {
        var rows = new TheoryData<string, bool>();
        foreach (var shape in LoaderFailureShapes())
        {
            rows.Add(shape, false);
            rows.Add(shape, true);
        }

        return rows;
    }

    [Theory]
    [MemberData(nameof(LoaderFailuresThroughBothOperations))]
    public void ALoadersOwnFailure_IsACanonicalizationFailure_WhateverItsCauses(string shape, bool skolemize)
    {
        // PR #86 review: the loader's exception is classified by its own type, and its causes are never read as
        // the canonicalizer's. Only a cancellation the loader throws itself is the caller's, and HttpClient's
        // timeout, a cancellation caused by a TimeoutException, is a failure to load.
        var fault = LoaderFailure(shape);
        var canonicalizer = new RdfcDocumentCanonicalizer(new ThrowingDocumentLoader(fault));
        using var document = JsonDocument.Parse("""{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}""");

        var thrown = Record.Exception(() =>
        {
            if (skolemize)
            {
                _ = canonicalizer.SkolemizeJsonLd(document.RootElement, canonicalizer.CreateContextCache());
            }
            else
            {
                _ = canonicalizer.CanonicalizeJsonLd(document.RootElement);
            }
        });

        var failure = Assert.IsType<RdfCanonicalizationException>(thrown);
        Assert.Contains(fault, Causes(failure));
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void ALoadersOwnCanonicalizationFailure_SurfacesAsItself(bool dataLoss, bool skolemize)
    {
        RdfCanonicalizationException fault = dataLoss
            ? new JsonLdDataLossException("context loader")
            : new RdfCanonicalizationException("context loader");
        var canonicalizer = new RdfcDocumentCanonicalizer(new ThrowingDocumentLoader(fault));
        using var document = JsonDocument.Parse("""{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}""");

        var thrown = Record.Exception(() =>
        {
            if (skolemize)
            {
                _ = canonicalizer.SkolemizeJsonLd(document.RootElement, canonicalizer.CreateContextCache());
            }
            else
            {
                _ = canonicalizer.CanonicalizeJsonLd(document.RootElement);
            }
        });

        Assert.Same(fault, thrown);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ACancellationWrappingHttpClientsTimeout_Propagates(bool skolemize)
    {
        // The boundary of the HttpClient rule: only the cancellation's own InnerException is read. A loader that
        // rethrows HttpClient's timeout inside a cancellation of its own has chosen cancellation.
        var fault = new OperationCanceledException("context fetch canceled", LoaderFailure("HttpClient's timeout"));
        var canonicalizer = new RdfcDocumentCanonicalizer(new ThrowingDocumentLoader(fault));
        using var document = JsonDocument.Parse("""{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}""");

        var thrown = Record.Exception(() =>
        {
            if (skolemize)
            {
                _ = canonicalizer.SkolemizeJsonLd(document.RootElement, canonicalizer.CreateContextCache());
            }
            else
            {
                _ = canonicalizer.CanonicalizeJsonLd(document.RootElement);
            }
        });

        Assert.Same(fault, thrown);
    }

    [Fact]
    public void AContextThatIsNotJson_KeepsItsOwnFailure()
    {
        // The canonicalizer's own failure, raised while dotNetRDF loads the context, surfaces as itself.
        var canonicalizer = new RdfcDocumentCanonicalizer(new ContentDocumentLoader("not JSON"));
        using var document = JsonDocument.Parse("""{"@context":"https://example.com/broken/v1","name":"x"}""");

        var thrown = Record.Exception(() => canonicalizer.CanonicalizeJsonLd(document.RootElement));

        Assert.IsType<RdfCanonicalizationException>(thrown).Message
            .Should().Be("The context 'https://example.com/broken/v1' did not contain valid JSON.");
    }

    [Fact]
    public void AnHttpClientTimeoutInACallersLoader_IsACanonicalizationFailure()
    {
        // The shape the rows above stand in for, from a real HttpClient.
        using var client = new HttpClient(new NeverAnsweringHandler()) { Timeout = TimeSpan.FromMilliseconds(50) };
        var canonicalizer = new RdfcDocumentCanonicalizer(new HttpDocumentLoader(client));
        using var document = JsonDocument.Parse("""{"@context":"https://example.com/slow/v1","name":"x"}""");

        var thrown = Record.Exception(() => canonicalizer.CanonicalizeJsonLd(document.RootElement));

        var failure = Assert.IsType<RdfCanonicalizationException>(thrown);
        Causes(failure).OfType<TaskCanceledException>().Should().ContainSingle(timeout => timeout.InnerException is TimeoutException);
    }

    [Theory]
    [MemberData(nameof(LoaderFailureShapes))]
    public async Task RdfcVerification_OfALoadersOwnFailure_IsAFailedResult(string shape)
    {
        using var keyPair = Fx.KeyGen.FromPrivateKey(KeyType.Ed25519, Enumerable.Repeat((byte)0x21, 32).ToArray());
        using var document = JsonDocument.Parse("""{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}""");
        var proof = await new EddsaRdfc2022Cryptosuite().CreateProofAsync(document.RootElement, new DataIntegrityProof
        {
            Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
            Created = "2026-01-02T00:00:00Z",
            VerificationMethod = "did:example:x#k",
            ProofPurpose = ProofPurposes.AssertionMethod,
        }, Fx.Signer(keyPair));
        var verifier = new EddsaRdfc2022Cryptosuite(new RdfcDocumentCanonicalizer(new ThrowingDocumentLoader(LoaderFailure(shape))));

        var result = verifier.VerifyProof(document.RootElement, proof, PublicKeyMaterial.FromRaw(KeyType.Ed25519, keyPair.PublicKey));

        result.Verified.Should().BeFalse();
        result.Problems.Should().ContainSingle().Which.Code.Should().Be(ProofProblemCodes.ProofTransformationError);
    }

    [Fact]
    public async Task RdfcCreation_PropagatesALoadersOwnCancellation()
    {
        var fault = new OperationCanceledException("context loader canceled");
        var suite = new EddsaRdfc2022Cryptosuite(new RdfcDocumentCanonicalizer(new CancelingDocumentLoader(fault)));
        using var document = JsonDocument.Parse("""{"@context":"https://www.w3.org/ns/credentials/v2","type":"VerifiableCredential"}""");

        var thrown = await Record.ExceptionAsync(() => suite.CreateProofAsync(document.RootElement, new DataIntegrityProof
        {
            Cryptosuite = EddsaRdfc2022Cryptosuite.CryptosuiteName,
            Created = "2026-01-02T00:00:00Z",
            VerificationMethod = "did:example:x#k",
            ProofPurpose = ProofPurposes.AssertionMethod,
        }, Fx.Signer(Fx.KeyGen.FromPrivateKey(KeyType.Ed25519, Enumerable.Repeat((byte)0x21, 32).ToArray()))));

        Assert.Same(fault, thrown);
    }

    private static IEnumerable<Exception> Causes(Exception exception)
    {
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            yield return current;
        }
    }

    [Fact]
    public void CachingNetworkLoader_IsNotTheDefault()
    {
        // The canonicalizer's default loader is the offline loader; the caching loader is never
        // wired automatically. Proven by: the default canonicalizer fails closed on an unbundled
        // context (it would otherwise have fetched it).
        var canonicalizer = new RdfcDocumentCanonicalizer();
        var document = JsonDocument.Parse("""{"@context":"https://example.com/unbundled/v1","name":"x"}""").RootElement;

        canonicalizer.Invoking(c => c.CanonicalizeJsonLd(document))
            .Should().Throw<RdfCanonicalizationException>();
    }

    [Fact]
    public void CachingNetworkLoader_ServesBundledContextsOffline_WithoutNetwork()
    {
        // Even the opt-in caching loader serves the bundled set offline (no HTTP). A client that
        // refuses every request proves no network is reached for bundled contexts.
        using var httpClient = new HttpClient(new RefusingHandler());
        using var loader = new CachingNetworkDocumentLoader(httpClient);

        var loaded = loader.Load(new Uri("https://www.w3.org/ns/credentials/v2"));

        loaded.Content.Should().Contain("@context");
    }

    [Fact]
    public void CachingNetworkLoader_MustBeExplicitlyConstructed_ToReachNetwork()
    {
        // An unbundled context goes to the network ONLY because the caller deliberately built a
        // CachingNetworkDocumentLoader. The refusing handler turns the attempted fetch into an
        // RdfCanonicalizationException — demonstrating the network path is exercised here but
        // never by the default offline loader.
        using var httpClient = new HttpClient(new RefusingHandler());
        using var loader = new CachingNetworkDocumentLoader(httpClient);

        var act = () => loader.Load(new Uri("https://example.com/unbundled/v1"));

        act.Should().Throw<RdfCanonicalizationException>()
            .WithMessage("*Failed to retrieve context*");
    }

    // An HttpMessageHandler that refuses every request, proving no real network call is made.
    // The loader uses the synchronous Send path, so both overloads must refuse.
    private sealed class RefusingHandler : HttpMessageHandler
    {
        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new HttpRequestException("network access refused by test handler");

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => throw new HttpRequestException("network access refused by test handler");
    }
}

internal sealed class CancelingDocumentLoader(OperationCanceledException fault) : IDocumentLoader
{
    public LoadedContextDocument Load(Uri url) => throw fault;
}

internal sealed class ThrowingDocumentLoader(Exception fault) : IDocumentLoader
{
    public LoadedContextDocument Load(Uri url) => throw fault;
}

internal sealed class ContentDocumentLoader(string content) : IDocumentLoader
{
    public LoadedContextDocument Load(Uri url) => new(url, content);
}

// A caller's loader that fetches every context with HttpClient and does not map its exceptions.
internal sealed class HttpDocumentLoader(HttpClient client) : IDocumentLoader
{
    public LoadedContextDocument Load(Uri url) => new(url, client.GetStringAsync(url).GetAwaiter().GetResult());
}

internal sealed class NeverAnsweringHandler : HttpMessageHandler
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        await Task.Delay(Timeout.Infinite, cancellationToken);
        throw new InvalidOperationException("unreachable");
    }
}
