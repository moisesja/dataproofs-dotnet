using System.Globalization;
using System.Text.Json.Nodes;
using Newtonsoft.Json.Linq;
using VDS.RDF.JsonLd;

namespace DataProofsDotnet.Rdfc.Internal;

/// <summary>Projects expanded JSON-LD identifiers onto the source's JSON Pointer layout.</summary>
internal sealed class ExpandedSkolemization(JsonObject document)
{
    public JsonObject Document { get; } = document;
    public HashSet<JsonNode> WholeValues { get; } = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<JsonNode> _ordinaryMembers = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<JsonObject, List<NodeKeyword>> _nodeKeywords = new(ReferenceEqualityComparer.Instance);

    /// <summary>The identity and type members of <paramref name="source"/>, each with its resolved role.</summary>
    public IEnumerable<NodeKeyword> KeywordsAt(JsonObject source)
        => _nodeKeywords.TryGetValue(source, out var keywords) ? keywords : [];

    private readonly string _run = Guid.NewGuid().ToString("N");
    private readonly Dictionary<string, string?> _ids = new(StringComparer.Ordinal);
    private readonly Dictionary<JsonObject, JsonNode?> _valueSources = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<JsonObject> _qualifiedWrappers = new(ReferenceEqualityComparer.Instance);

    public static ExpandedSkolemization Project(
        JArray expanded, JsonObject source, string sourceJson, JsonLdContextCache contexts)
    {
        var projection = new ExpandedSkolemization(source);
        projection.Skolemize(expanded);
        projection.MarkAliasedValueWrappers(sourceJson, contexts);
        projection.ResolveNodeKeywords(sourceJson, contexts);
        var context = source["@context"] is { } original
            ? JToken.Parse(original.ToJsonString()) : new JObject();
        var compacted = JsonLdProcessor.Compact(expanded, context, contexts.Options());
        var layout = JsonNode.Parse(compacted.ToString(Newtonsoft.Json.Formatting.None))!;
        projection.Align(source, layout);
        return projection;
    }

    // Annotate the exact source objects and arrays before JSON-LD expansion. The
    // processor carries JSON value tokens opaquely into expanded @value objects.
    public static void AnnotateSource(JToken token, JsonNode source)
    {
        token.AddAnnotation(source);
        switch (token, source)
        {
            case (JObject input, JsonObject original):
                foreach (var member in input.Properties())
                {
                    if (member.Name != "@context" && original[member.Name] is { } child)
                    {
                        AnnotateSource(member.Value, child);
                    }
                }

                break;
            case (JArray input, JsonArray original):
                for (var i = 0; i < input.Count; i++)
                {
                    if (original[i] is { } child)
                    {
                        AnnotateSource(input[i], child);
                    }
                }

                break;
        }
    }

    private void Skolemize(JToken token)
    {
        if (token is JArray entries)
        {
            foreach (var entry in entries)
            {
                Skolemize(entry);
            }

            return;
        }

        if (token is not JObject node)
        {
            return;
        }

        if (node.TryGetValue("@value", out var value))
        {
            var original = value.Annotation<JsonNode>();
            if (original is not null)
            {
                RecordOrdinaryMember(original);
                TrackValueSource(node, original);
            }

            if ((string?)node["@type"] == "@json" && value is JContainer)
            {
                WholeValues.Add(original ?? throw new RdfCanonicalizationException(
                    "An expanded JSON literal could not be linked to its source."));

                // dotNetRDF compacts some keyword-shaped keys inside an opaque
                // literal. The identifier-only hint needs none of its content.
                node["@value"] = new JObject();
            }

            // dotNetRDF 3.5.1 throws while compacting a direction-only value. This
            // copy contributes identifiers only. The source keeps its direction.
            if (!node.ContainsKey("@language"))
            {
                node.Remove("@direction");
            }

            return;
        }

        foreach (var member in node.Properties().ToArray())
        {
            if (member.Name == "@reverse" && member.Value is JObject reverse)
            {
                foreach (var entry in reverse.Properties())
                {
                    Skolemize(entry.Value);
                }
            }
            else if (member.Name != "@id")
            {
                Skolemize(member.Value);
            }
        }

        // A list wrapper and an unnamed graph wrapper are not node objects.
        if (node.ContainsKey("@list") || node.ContainsKey("@set")
            || (node.Count == 1 && node.ContainsKey("@graph")))
        {
            return;
        }

        var id = (string?)node["@id"];
        if (id is null || id.StartsWith("_:", StringComparison.Ordinal))
        {
            var skolem = JsonLdSkolemizer.UrnPrefix + (id ?? $"_:b{_ids.Count.ToString(CultureInfo.InvariantCulture)}x{_run}");
            _ids.TryAdd(skolem, id);
            node["@id"] = skolem;
        }
    }

    private void TrackValueSource(JObject expanded, JsonNode original)
    {
        if (original.Parent is not JsonObject { Count: > 1 } wrapper)
        {
            return;
        }

        // An explicit value wrapper has one payload. Two different source fields
        // that expand to values identify a node or a map instead of a value wrapper.
        if (_valueSources.TryGetValue(wrapper, out var prior) && !ReferenceEquals(prior, original))
        {
            _valueSources[wrapper] = null;
        }
        else
        {
            _valueSources.TryAdd(wrapper, original);
        }

        if (!expanded.ContainsKey("@language") && !expanded.ContainsKey("@direction") && !expanded.ContainsKey("@type"))
        {
            return;
        }

        if (ReferenceEquals(wrapper["@value"], original))
        {
            WholeValues.Add(wrapper);
        }
        else
        {
            _qualifiedWrappers.Add(wrapper);
        }
    }

    private void MarkAliasedValueWrappers(string sourceJson, JsonLdContextCache contexts)
    {
        if (!_qualifiedWrappers.Any(wrapper => _valueSources[wrapper] is not null))
        {
            return;
        }

        // @index is legal on a value object and stays on the expanded object. Probe
        // a separate source copy after the loss audit has ruled out actual indexes.
        // A marker on an RDF node or inside a language map does not identify a value
        // wrapper. Use the same context cache and verify the payload's source too.
        var probe = (JObject)JsonLdLossAudit.ReadJson(sourceJson);
        var aliases = contexts.PossibleAliases(probe["@context"], "@value");
        AnnotateSource(probe, Document);
        var hasMarks = false;
        foreach (var obj in probe.DescendantsAndSelf().OfType<JObject>().ToArray())
        {
            if (obj.Annotation<JsonNode>() is JsonObject wrapper
                && _qualifiedWrappers.Contains(wrapper) && _valueSources[wrapper] is { } payload
                && aliases.Contains(payload.GetPropertyName()))
            {
                var mark = new JValue("value-boundary");
                mark.AddAnnotation(new WrapperProbe(wrapper, payload));
                obj.Add("@index", mark);
                hasMarks = true;
            }
        }

        if (!hasMarks)
        {
            return;
        }

        var options = contexts.Options();
        // A test marker can be read as a map key. This copy is used only to
        // identify value wrappers, after validating the unmodified document.
        options.SafeMode = false;
        var expandedProbe = JsonLdProcessor.Expand(probe, options, []);
        foreach (var value in expandedProbe.Descendants().OfType<JObject>())
        {
            if (value["@index"]?.Annotation<WrapperProbe>() is { } origin
                && ReferenceEquals(value["@value"]?.Annotation<JsonNode>(), origin.Payload))
            {
                WholeValues.Add(origin.Wrapper);
            }
        }
    }

    private sealed record WrapperProbe(JsonObject Wrapper, JsonNode Payload);

    private void RecordOrdinaryMember(JsonNode literal)
    {
        while (literal.Parent is JsonArray values)
        {
            literal = values;
        }

        // Expanded literals are data, including entries such as "id" in
        // language maps and fields with similarly spelled scoped terms.
        _ordinaryMembers.Add(literal);
    }

    /// <summary>A member that names a node (<paramref name="Identity"/>, an alias of <c>@id</c>) or types it.</summary>
    internal sealed record NodeKeyword(string Name, bool Identity);
    private sealed record KeywordMarker(string Iri, NodeKeyword Keyword);
    internal sealed record KeywordProbeOwner(JsonObject Source);

    private void ResolveNodeKeywords(string sourceJson, JsonLdContextCache contexts)
    {
        var probe = (JObject)JsonLdLossAudit.ReadJson(sourceJson);
        var identityAliases = contexts.PossibleAliases(probe["@context"], "@id");
        var typeAliases = contexts.PossibleAliases(probe["@context"], "@type");
        AnnotateSource(probe, Document);

        var markerNamespace = $"https://example.invalid/bbs-keyword/{_run}/";
        var ownerProperty = markerNamespace + "owner";
        var markersByOwner = new Dictionary<KeywordProbeOwner, List<KeywordMarker>>(ReferenceEqualityComparer.Instance);
        var ordinal = 0;
        foreach (var obj in probe.DescendantsAndSelf().OfType<JObject>().ToArray())
        {
            if (obj.Annotation<JsonNode>() is not JsonObject source
                || obj.AncestorsAndSelf().Any(node => node.Annotation<JsonNode>() is { } original && WholeValues.Contains(original)))
            {
                continue;
            }

            var markers = new List<KeywordMarker>();
            foreach (var member in obj.Properties().ToArray())
            {
                if (source[member.Name] is not { } original || _ordinaryMembers.Contains(original))
                {
                    continue;
                }

                var isIdentity = identityAliases.Contains(member.Name) && member.Value.Type == JTokenType.String;
                var isType = typeAliases.Contains(member.Name)
                    && (member.Value.Type == JTokenType.String
                        || member.Value is JArray { Count: > 0 } entries && entries.All(item => item.Type == JTokenType.String));
                if (!isIdentity && !isType)
                {
                    continue;
                }

                if (isIdentity && isType)
                {
                    throw new RdfCanonicalizationException("A JSON-LD member has unresolved identity or type metadata.");
                }

                var keyword = new NodeKeyword(member.Name, isIdentity);
                if (member.Name is "@id" or "@type")
                {
                    AddKeyword(source, keyword);
                    continue;
                }

                var iri = markerNamespace + (ordinal++).ToString(CultureInfo.InvariantCulture);
                markers.Add(new KeywordMarker(iri, keyword));
                if (isIdentity)
                {
                    member.Value = iri;
                }
                else
                {
                    // Preserve every existing type, including the type terms
                    // that activate scoped contexts for descendant properties.
                    var types = member.Value as JArray ?? new JArray(member.Value);
                    types.Add(iri);
                    member.Value = types;
                }
            }

            if (markers.Count > 0)
            {
                var owner = new KeywordProbeOwner(source);
                markersByOwner.Add(owner, markers);
                var tag = new JValue("selection-keywords");
                tag.AddAnnotation(owner);
                // The processor merges @nest members into the parent result.
                // An ordinary property can carry the separate owner tags there.
                obj.Add(ownerProperty, new JObject { ["@value"] = tag });
            }
        }

        if (markersByOwner.Count == 0)
        {
            return;
        }

        // The markers exist only in this scratch expansion. An ordinary IRI
        // can expand to an @id on a separate reference. Require the private
        // annotation and the keyword marker on the same expanded node.
        var warnings = new List<JsonLdProcessorWarning>();
        var expanded = JsonLdProcessor.Expand(probe, contexts.Options(), warnings);
        var owners = MatchKeywordProbeOwners(expanded, ownerProperty, markersByOwner.Keys, warnings.Count > 0);
        foreach (var (owner, node) in owners)
        {
            foreach (var marker in markersByOwner[owner])
            {
                var matches = marker.Keyword.Identity
                    ? (string?)node["@id"] == marker.Iri
                    : node["@type"] is JArray types && types.Any(type => (string?)type == marker.Iri);
                if (matches)
                {
                    AddKeyword(owner.Source, marker.Keyword);
                }
            }
        }
    }

    // Resolve all provenance before recording any inferred keyword. Keep the
    // same expanded node for each source owner merged via @nest.
    internal static Dictionary<KeywordProbeOwner, JObject> MatchKeywordProbeOwners(
        JArray expanded, string ownerProperty, IEnumerable<KeywordProbeOwner> expectedOwners, bool hasWarnings)
    {
        if (hasWarnings)
        {
            throw new RdfCanonicalizationException("The scratch expansion reported warnings while resolving JSON-LD identity and type metadata.");
        }

        const string invalid = "The scratch expansion returned invalid JSON-LD identity or type provenance.";
        var unresolved = new HashSet<KeywordProbeOwner>(expectedOwners, ReferenceEqualityComparer.Instance);
        var owners = new Dictionary<KeywordProbeOwner, JObject>(ReferenceEqualityComparer.Instance);
        foreach (var node in expanded.Descendants().OfType<JObject>())
        {
            if (!node.TryGetValue(ownerProperty, out var metadata))
            {
                continue;
            }

            if (metadata is not JArray { Count: > 0 } tags)
            {
                throw new RdfCanonicalizationException(invalid);
            }

            foreach (var tag in tags)
            {
                if (tag is not JObject value || value["@value"]?.Annotation<KeywordProbeOwner>() is not { } owner
                    || !unresolved.Remove(owner))
                {
                    throw new RdfCanonicalizationException(invalid);
                }

                owners.Add(owner, node);
            }
        }

        if (unresolved.Count > 0)
        {
            throw new RdfCanonicalizationException("The scratch expansion lost JSON-LD identity or type provenance.");
        }

        return owners;
    }

    private void AddKeyword(JsonObject source, NodeKeyword keyword)
    {
        if (!_nodeKeywords.TryGetValue(source, out var keywords))
        {
            keywords = [];
            _nodeKeywords.Add(source, keywords);
        }

        keywords.Add(keyword);
    }

    private void Align(JsonNode source, JsonNode compacted)
    {
        if (WholeValues.Contains(source))
        {
            return;
        }

        if (source is JsonArray array)
        {
            if (compacted is JsonArray normalized && normalized.Count == array.Count)
            {
                for (var i = 0; i < array.Count; i++)
                {
                    if (array[i] is { } original && normalized[i] is { } entry)
                    {
                        Align(original, entry);
                    }
                }
            }
            else if (array.Count == 1 && array[0] is { } only && compacted is not JsonArray)
            {
                Align(only, compacted);
            }

            return;
        }

        if (source is not JsonObject originalObject || compacted is not JsonObject compactedObject)
        {
            return;
        }

        if (originalObject["@none"] is { } unkeyed)
        {
            AlignUnkeyedIdMapEntries(unkeyed, compactedObject);
        }

        foreach (var (key, normalizedValue) in compactedObject)
        {
            if (key == "@context")
            {
                continue;
            }

            if (normalizedValue is JsonValue value && value.TryGetValue<string>(out var id)
                && _ids.TryGetValue(id, out var explicitLabel))
            {
                if (explicitLabel is null)
                {
                    // The random identifier can only have been introduced here.
                    // Its compact alias can differ from the source vocabulary.
                    originalObject["@id"] = id;
                }
                else if (_nodeKeywords.TryGetValue(originalObject, out var keywords))
                {
                    foreach (var keyword in keywords.Where(keyword => keyword.Identity))
                    {
                        if (originalObject[keyword.Name] is JsonValue given
                            && given.TryGetValue<string>(out var label) && label == explicitLabel)
                        {
                            originalObject[keyword.Name] = id;
                        }
                    }
                }
            }
            else if (normalizedValue is not null && originalObject[key] is { } originalValue)
            {
                Align(originalValue, normalizedValue);
            }
        }
    }
    // An ID map puts a skolemized @none entry under its new identifier in the
    // compacted hint. Put that identity into the original anonymous entry instead.
    private void AlignUnkeyedIdMapEntries(JsonNode unkeyed, JsonObject compacted)
    {
        var entries = compacted.Where(entry => _ids.TryGetValue(entry.Key, out var label)
            && label is null && entry.Value is JsonObject).ToArray();
        if (unkeyed is JsonObject single && entries.Length == 1)
        {
            single["@id"] = entries[0].Key;
            Align(single, entries[0].Value!);
        }
        else if (unkeyed is JsonArray array && array.Count == entries.Length)
        {
            for (var i = 0; i < array.Count; i++)
            {
                if (array[i] is JsonObject original)
                {
                    original["@id"] = entries[i].Key;
                    Align(original, entries[i].Value!);
                }
            }
        }
    }

}
