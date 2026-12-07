using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using DataProofsDotnet.Rdfc.Internal;
using VDS.RDF;
using VDS.RDF.JsonLd;
using VDS.RDF.Parsing;

namespace DataProofsDotnet.Rdfc;

/// <summary>
/// The dotNetRDF-backed implementation of <see cref="IRdfCanonicalizer"/> (FR-9): JSON-LD
/// 1.1 expansion via <see cref="JsonLdParser"/> and RDF Dataset Canonicalization via
/// a local copy of dotNetRDF's canonicalizer with its RDFC-1.0 defects fixed (see the remarks), with
/// context loading delegated to a pluggable
/// <see cref="IDocumentLoader"/> (offline-only by default, FR-10).
/// </summary>
/// <remarks>
/// All <c>dotNetRDF</c> and <c>Newtonsoft</c> coupling is contained here (this is the sole
/// dotNetRDF reference in the stack, PRD §2.2): nothing of those libraries leaks across the
/// <see cref="IRdfCanonicalizer"/> boundary. Documents enter as <c>System.Text.Json</c>
/// values, are handed to dotNetRDF as serialized JSON strings, and leave as canonical
/// N-Quads. A cancellation the caller's loader throws itself propagates unchanged. Canonicalization
/// failures surface as <see cref="RdfCanonicalizationException"/>, including a loader exception that
/// only carries a cancellation as its cause. Immutable
/// and thread-safe after construction (NFR-4).
/// <para>
/// Canonicalization <b>fails closed on data loss</b> (issue #36, VC Data Integrity 1.0 §2.4.3).
/// dotNetRDF on its own drops what it cannot turn into RDF, silently or with a warning, and
/// normalizes IRIs when it prints them. Whatever is dropped or respelled would not be signed.
/// So a JSON-LD input is rejected with <see cref="JsonLdDataLossException"/> when it uses a term
/// its <c>@context</c> does not define, has an IRI that is not a well-formed absolute IRI in any
/// position (subject, type, property, value, named graph, list member, datatype), has a
/// malformed language tag, uses a blank node as a property, uses <c>@index</c> (including one that
/// expansion drops silently, as from a set object or a null value, through any alias in scope), uses
/// <c>@direction</c> on a value that is not a string, or has an IRI the canonical N-Quads would spell differently (dot segments,
/// percent-encoded unreserved or non-ASCII characters, upper-case scheme or host, a default
/// port), resolves a relative IRI against <c>@base</c> (dotNetRDF resolves with <see cref="Uri"/>,
/// which respells it before any check could compare), or has two distinct terms the store would
/// merge (dotNetRDF's node equality compares parsed URI components, so <c>https://e.example</c> and
/// <c>https://e.example/</c> would be one subject, datatype or graph). A <c>@base</c> counts in the
/// input and in a scoped context a loaded context defines. A language tag must be ASCII letters,
/// digits and hyphens, and a number must fit a double. JSON whose meaning RFC 8259 leaves
/// unpredictable (an unpaired-surrogate escape, a duplicate member name, invalid UTF-8, nesting past
/// 64) is refused with <see cref="RdfCanonicalizationException"/>, as the suites already do. Every IRI in the
/// output is spelled as in the input. N-Quads input with an IRI that would be respelled, terms the
/// store would merge, or an unpaired surrogate is rejected too. JSON-LD constructs that produce no RDF by definition (a <c>null</c> value, a
/// top-level value or node that carries nothing but an <c>@id</c>) are not data loss here, and
/// numbers are signed in their canonical XSD form, so <c>1</c> and <c>1.0</c> sign the same.
/// </para>
/// <para>
/// A string's base direction is <b>carried</b> (issue #40). The processor runs with JSON-LD 1.1
/// <c>rdfDirection: i18n-datatype</c>, so <c>{"@value":"x","@language":"ar","@direction":"rtl"}</c>
/// is signed as <c>"x"^^&lt;https://www.w3.org/ns/i18n#ar_rtl&gt;</c> (the language lowercased, as
/// that algorithm requires; <c>#_rtl</c> when there is no language), and flipping the direction
/// breaks the proof. This is the representation the reference Data Integrity implementations
/// (jsonld-signatures and the eddsa-rdfc-2022, ecdsa-rdfc-2019 and selective-disclosure cryptosuites
/// built on it) sign with; the Data Integrity specifications name none. A verifier whose JSON-LD
/// processor drops direction, the JSON-LD default, does not verify these proofs, as it does not verify
/// theirs. Checked against jsonld.js 9.0.0: byte-identical for directional value objects; jsonld.js
/// loses a context-level default <c>@direction</c> under a scoped context, where this implementation
/// follows JSON-LD 1.1 API §5.3.2. 1.5.0 refused such documents and earlier versions signed them
/// with the direction dropped, so carrying it changes no accepted input's bytes. A value object with an explicit
/// <c>https://www.w3.org/ns/i18n#…</c> datatype is the same RDF literal as the directional string it
/// spells out, as <c>1</c> is <c>1.0</c>.
/// A boolean or a number with a <c>@direction</c> is refused: dotNetRDF (like jsonld.js) types it as
/// an XSD literal and drops the direction, where JSON-LD 1.1 API §8.2.2 would apply the i18n datatype
/// to its lexical form. A context's or term's default direction reaches plain strings only, as
/// JSON-LD 1.1 expansion defines (API §5.3.2): a typed value, a number or a boolean takes none, so
/// there is nothing to carry or refuse.
/// </para>
/// <para>
/// <b>RDFC-1.0 runs on a local copy of dotNetRDF's canonicalizer</b>, <c>Rdfc10Canonicalizer</c>, with
/// its defects fixed (dotnetrdf/dotnetrdf#917). dotNetRDF's own class labels tied blank nodes in the
/// wrong order, so its canonical form differs from the specification's for ordinary documents, such as
/// two unnamed objects sharing a nested value, and proofs over those documents did not verify across
/// implementations in either direction. Output here is byte-identical to <c>rdf-canonize</c> on the
/// committed differential corpus. Unicode code-point ordering follows RDFC-1.0, including
/// first-degree hashing; <c>rdf-canonize</c> 5.0.0 instead uses UTF-16 ordering, so affected
/// character pairs produce different bytes. Replace the copy only when an upstream release
/// passes the deviation, differential, Unicode-order and resource-limit tests.
/// </para>
/// </remarks>
public sealed class RdfcDocumentCanonicalizer : IRdfCanonicalizer
{
    private readonly IDocumentLoader _documentLoader;

    /// <summary>
    /// Creates a canonicalizer over <paramref name="documentLoader"/>, or over the offline-default
    /// loader (FR-10) when it is omitted or <see langword="null"/>.
    /// </summary>
    /// <remarks>
    /// One public constructor with a defaulted parameter, so <c>ActivatorUtilities</c> and
    /// Microsoft DI have a single candidate (PR #39 found that two public constructors make
    /// <c>CreateFactory</c> and <c>CreateInstance</c> throw "Multiple constructors…").
    /// </remarks>
    public RdfcDocumentCanonicalizer(IDocumentLoader? documentLoader = null)
    {
        _documentLoader = documentLoader ?? OfflineDocumentLoader.Instance;
    }

    /// <inheritdoc />
    public byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
        => CanonicalizeJsonLd(document, hashAlgorithm, new JsonLdContextCache(_documentLoader));

    internal byte[] CanonicalizeJsonLd(JsonElement document, RdfCanonicalizationHashAlgorithm hashAlgorithm,
        JsonLdContextCache contexts)
    {
        if (document.ValueKind != JsonValueKind.Object && document.ValueKind != JsonValueKind.Array)
        {
            throw new RdfCanonicalizationException("A JSON-LD document must be a JSON object or array.");
        }

        // The JSON whose meaning RFC 8259 leaves unpredictable, which the JSON-LD processor would resolve
        // silently: an unpaired-surrogate escape (read as U+FFFD), a duplicate member name (the last one
        // wins), invalid UTF-8, or nesting past 64. The suites check before calling, but this is public
        // API (adversarial review, F4; the issue #33 check, which also strips comments and trailing commas).
        if (!JsonInputCheck.TryAccept(document, out var accepted, out var problem))
        {
            throw new RdfCanonicalizationException($"The JSON-LD input {problem}.");
        }

        var json = accepted.GetRawText();
        var store = ParseJsonLd(json, contexts);
        return Encoding.UTF8.GetBytes(Canonicalize(store, hashAlgorithm).SerializedNQuads);
    }

    /// <inheritdoc />
    public string CanonicalizeNQuads(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
    {
        ArgumentNullException.ThrowIfNull(nQuads);
        var store = ParseNQuads(nQuads);
        return Canonicalize(store, hashAlgorithm).SerializedNQuads;
    }

    /// <inheritdoc />
    public IReadOnlyDictionary<string, string> CanonicalizeNQuadsToMap(string nQuads, RdfCanonicalizationHashAlgorithm hashAlgorithm = RdfCanonicalizationHashAlgorithm.Sha256)
    {
        ArgumentNullException.ThrowIfNull(nQuads);
        var store = ParseNQuads(nQuads);
        var result = Canonicalize(store, hashAlgorithm);

        var map = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in result.IssuedIdentifiersMap)
        {
            // Strip the "_:" blank-node prefix on both sides so the map matches the W3C
            // map fixtures' shape ({ "e0": "c14n0" }).
            map[StripBlankNodePrefix(pair.Key)] = StripBlankNodePrefix(pair.Value);
        }

        return map;
    }

    internal JsonLdContextCache CreateContextCache() => new(_documentLoader);

    // Use the same offline or caller-supplied loader and audit as canonicalization.
    internal ExpandedSkolemization SkolemizeJsonLd(JsonElement document, JsonLdContextCache contexts)
    {
        try
        {
            var json = document.GetRawText();
            var source = (JsonObject)JsonNode.Parse(json)!;
            if (JsonLdLossAudit.FindLoss(json, contexts, out var expanded,
                token => ExpandedSkolemization.AnnotateSource(token, source)) is { } loss)
            {
                throw new JsonLdDataLossException(DataLossMessage(loss));
            }

            return ExpandedSkolemization.Project(expanded!, source, json, contexts);
        }
        catch (JsonLdProcessorException ex)
        {
            if (RecoverJsonLdException(ex) is { } recovered)
            {
                ExceptionDispatchInfo.Throw(recovered);
            }

            throw new RdfCanonicalizationException("JSON-LD processing failed while preparing identifiers.", ex);
        }
    }

    private static TripleStore ParseJsonLd(string json, JsonLdContextCache contexts)
    {
        // The audit and the parse expand the input separately, so they must see the same contexts.
        var store = new TripleStore();
        string? loss;
        try
        {
            loss = JsonLdLossAudit.FindLoss(json, contexts);
            if (loss is null)
            {
                // The audit only decides whether to refuse; this parse produces the dataset. Its
                // warnings back up the audit, and the handler catches respellings.
                var handler = new ExactIriStoreHandler(store);
                var parser = new JsonLdParser(contexts.Options());
                var warned = false;
                parser.Warning += _ => warned = true;
                parser.Load(handler, new StringReader(json), store.UriFactory);
                loss = warned ? JsonLdLossAudit.IgnoredContent
                    : handler.RespelledIri ? JsonLdLossAudit.RespelledIri
                    : handler.UnpairedSurrogate ? JsonLdLossAudit.UnpairedSurrogate
                    : handler.MergedStatements ? JsonLdLossAudit.MergedTerms
                    : null;
            }
        }
        catch (Exception ex)
        {
            // dotNetRDF can wrap a loader's typed failure or cancellation.
            if (RecoverJsonLdException(ex) is { } recovered)
            {
                ExceptionDispatchInfo.Throw(recovered);
            }

            throw new RdfCanonicalizationException("JSON-LD expansion failed.", ex);
        }

        if (loss is not null)
        {
            throw new JsonLdDataLossException(DataLossMessage(loss));
        }

        return store;
    }

    private static TripleStore ParseNQuads(string nQuads)
    {
        var store = new TripleStore();
        var handler = new ExactIriStoreHandler(store);
        try
        {
            var parser = new NQuadsParser();
            parser.Load(handler, new StringReader(nQuads), store.UriFactory);
        }
        catch (Exception ex)
        {
            throw new RdfCanonicalizationException("The N-Quads input could not be parsed.", ex);
        }

        var problem = handler.RespelledIri ? JsonLdLossAudit.RespelledIri
            : handler.UnpairedSurrogate ? JsonLdLossAudit.UnpairedSurrogate
            : handler.MergedStatements ? JsonLdLossAudit.MergedTerms
            : null;
        if (problem is not null)
        {
            throw new RdfCanonicalizationException($"The N-Quads input cannot be canonicalized as written: it {problem}.");
        }

        return store;
    }

    private static Rdfc10Canonicalizer.CanonicalizedRdfDataset Canonicalize(
        ITripleStore store, RdfCanonicalizationHashAlgorithm hashAlgorithm)
    {
        if (hashAlgorithm is not (RdfCanonicalizationHashAlgorithm.Sha256 or RdfCanonicalizationHashAlgorithm.Sha384))
        {
            throw new RdfCanonicalizationException($"Unsupported RDFC-1.0 hash algorithm '{hashAlgorithm}'.");
        }

        try
        {
            // Not dotNetRDF's own RdfCanonicalizer, which deviates from RDFC-1.0 (dotnetrdf/dotnetrdf#917).
            return new Rdfc10Canonicalizer(hashAlgorithm).Canonicalize(store);
        }
        catch (Exception ex)
        {
            // RDFC-1.0 negative/poison cases (e.g. the clique graph) surface here.
            throw new RdfCanonicalizationException("RDF Dataset Canonicalization (RDFC-1.0) failed.", ex);
        }
    }

    private static string DataLossMessage(string loss)
        => $"The JSON-LD input cannot be canonicalized without losing data: it {loss}.";

    private static string StripBlankNodePrefix(string label)
        => label.StartsWith("_:", StringComparison.Ordinal) ? label[2..] : label;

    // Recover a canonicalization failure, or a cancellation the caller's loader threw itself, from
    // dotNetRDF wrappers. A cancellation nested in another loader exception stays that loader's failure.
    internal static Exception? RecoverJsonLdException(Exception ex)
    {
        for (Exception? current = ex; current is not null; current = current.InnerException)
        {
            switch (current)
            {
                case RdfCanonicalizationException failure:
                    return failure;
                case JsonLdContextCache.LoaderCancellation loader:
                    return loader.Canceled;
            }
        }

        return null;
    }
}
