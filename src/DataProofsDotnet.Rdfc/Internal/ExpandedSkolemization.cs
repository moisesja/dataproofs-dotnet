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
    public HashSet<JsonNode> OrdinaryMembers { get; } = new(ReferenceEqualityComparer.Instance);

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

        // A language map can have an ordinary entry named "id" (Indonesian).
        // Expanded value provenance distinguishes it from an identity keyword.
        if (literal.Parent is JsonObject parent
            && (ReferenceEquals(parent["id"], literal) || ReferenceEquals(parent["type"], literal)))
        {
            OrdinaryMembers.Add(literal);
        }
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
                else if (key is "@id" or "id" && originalObject[key] is JsonValue given
                    && given.TryGetValue<string>(out var label) && label == explicitLabel)
                {
                    originalObject[key] = id;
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
