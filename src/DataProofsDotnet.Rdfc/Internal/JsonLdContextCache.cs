using Newtonsoft.Json.Linq;
using VDS.RDF.JsonLd;
using VDS.RDF.JsonLd.Syntax;

namespace DataProofsDotnet.Rdfc.Internal;

/// <summary>
/// The contexts one canonicalization loads, each read once from the caller's
/// <see cref="IDocumentLoader"/>, so that every expansion of the input sees the same ones (issue #36).
/// </summary>
/// <remarks>
/// <para>
/// The data-loss audit and the parse expand the input separately. A loader that answered
/// differently the second time could otherwise get past the audit input that the parse then drops.
/// Each expansion gets a fresh token, so none sees another's state.
/// </para>
/// <para>
/// The audit's probes expand the input again with every context rewritten the way the input is
/// (<see cref="Options"/> with a <c>serve</c> function), so the processor resolves the rewritten
/// terms in its own active context. The cache records what triggers them: whether a loaded context
/// sets <c>@base</c> (dotNetRDF ignores a remote context's own <c>@base</c>, but honors one in a
/// property- or type-scoped context the remote context defines, because it processes scoped
/// contexts as local ones; adversarial review, F1), and whether one names <c>@index</c>.
/// </para>
/// </remarks>
internal sealed class JsonLdContextCache(IDocumentLoader documentLoader)
{
    private readonly Dictionary<string, LoadedContextDocument> _loaded = new(StringComparer.Ordinal);

    // The exception the caller's loader threw last. Recover stops there, so the loader's own causes are not read
    // as the canonicalizer's (PR #86 review).
    private Exception? _loaderFault;

    /// <summary>Whether any context loaded so far holds a non-null <c>@base</c> member.</summary>
    public bool AnySetsBase { get; private set; }

    /// <summary>Whether any context loaded so far defines a term as <c>@index</c>.</summary>
    public bool AnyNamesIndex { get; private set; }

    /// <summary>
    /// Processor options that load contexts through this cache, each served through
    /// <paramref name="serve"/> when one is given.
    /// </summary>
    public JsonLdProcessorOptions Options(Func<JToken, JToken>? serve = null) => new()
    {
        DocumentLoader = (uri, _) => Load(uri, serve),
        // Reports what expansion drops (undefined terms, malformed language tags) as warnings
        // instead of discarding it silently (issue #36).
        SafeMode = true,
        // Carries a string's base direction in its datatype IRI (https://www.w3.org/ns/i18n#<language>_<direction>,
        // JSON-LD 1.1 API §8.2.2), the representation the reference Data Integrity implementations sign
        // with. Without it dotNetRDF drops @direction silently, so "ltr" and "rtl" signed the same
        // bytes (issue #40). Expansion ignores it, so the audit's probes are unaffected.
        RdfDirection = JsonLdRdfDirectionMode.I18NDatatype,
    };

    // These are candidate source spellings only. The expansion probe decides
    // which aliases apply in the location's active context.
    internal HashSet<string> PossibleAliases(JToken? localContext, string keyword)
    {
        var mappings = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        CollectMappings(localContext, mappings);
        foreach (var context in _loaded.Values)
        {
            if (JToken.Parse(context.Content) is JObject remote)
            {
                CollectMappings(remote["@context"], mappings);
            }
        }

        var aliases = new HashSet<string>(StringComparer.Ordinal) { keyword };
        var pending = new Queue<string>();
        pending.Enqueue(keyword);
        while (pending.TryDequeue(out var name))
        {
            if (!mappings.TryGetValue(name, out var terms))
            {
                continue;
            }

            foreach (var term in terms)
            {
                if (aliases.Add(term))
                {
                    pending.Enqueue(term);
                }
            }
        }

        return aliases;
    }

    private static void CollectMappings(JToken? context, Dictionary<string, List<string>> mappings)
    {
        if (context is JArray array)
        {
            foreach (var entry in array)
            {
                CollectMappings(entry, mappings);
            }
        }
        else if (context is JObject definitions)
        {
            foreach (var term in definitions.Properties().Where(p => !p.Name.StartsWith('@')))
            {
                var definition = term.Value as JObject;
                var id = definition?["@id"] ?? term.Value;
                if (id.Type == JTokenType.String)
                {
                    var value = (string)id!;
                    if (!mappings.TryGetValue(value, out var terms))
                    {
                        terms = [];
                        mappings.Add(value, terms);
                    }

                    terms.Add(term.Name);
                }

                CollectMappings(definition?["@context"], mappings);
            }
        }
    }

    // Bridges the public IDocumentLoader to dotNetRDF's JSON-LD document-loader callback.
    // Newtonsoft's JToken lives only on this side of the boundary.
    private RemoteDocument Load(Uri uri, Func<JToken, JToken>? serve)
    {
        if (!_loaded.TryGetValue(uri.AbsoluteUri, out var loaded))
        {
            try
            {
                loaded = documentLoader.Load(uri);
            }
            catch (Exception ex)
            {
                // dotNetRDF wraps what the loader throws, so Recover needs to know where the loader's exception is.
                _loaderFault = ex;
                throw;
            }

            _loaded.Add(uri.AbsoluteUri, loaded);
        }

        JToken token;
        try
        {
            token = JToken.Parse(loaded.Content);
        }
        catch (Exception ex)
        {
            throw new RdfCanonicalizationException($"The context '{uri.AbsoluteUri}' did not contain valid JSON.", ex);
        }

        AnySetsBase |= JsonLdLossAudit.HasBase(token);
        AnyNamesIndex |= JsonLdLossAudit.NamesIndex(token);

        return new RemoteDocument
        {
            Document = serve is null ? token : serve(token),
            DocumentUrl = loaded.DocumentUrl,
        };
    }

    /// <summary>
    /// Finds, inside dotNetRDF's wrappers, the exception that an expansion through these contexts should surface
    /// as itself: an <see cref="RdfCanonicalizationException"/>, or a cancellation the caller's loader threw. Null
    /// means the expansion failed for another reason.
    /// </summary>
    /// <remarks>
    /// The search stops at the exception the loader threw. A loader's own exception of any other type is a failure
    /// to load the context, whatever its causes. HttpClient reports its timeout as a cancellation whose
    /// <see cref="Exception.InnerException"/> is a <see cref="TimeoutException"/>, so that shape is a failure to
    /// load too, not the caller's cancellation.
    /// </remarks>
    internal Exception? Recover(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (ReferenceEquals(current, _loaderFault))
            {
                return current is RdfCanonicalizationException
                    or OperationCanceledException { InnerException: not TimeoutException }
                    ? current
                    : null;
            }

            if (current is RdfCanonicalizationException failure)
            {
                return failure;
            }
        }

        return null;
    }
}
