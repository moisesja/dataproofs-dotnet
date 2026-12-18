using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace DataProofsDotnet.Rdfc.Internal;

/// <summary>
/// RFC 6901 JSON Pointer evaluation and JSON-LD sub-document selection for the
/// <c>bbs-2023</c> selective-disclosure lifecycle (FR-12).
/// </summary>
/// <remarks>
/// <para>
/// <c>bbs-2023</c> partitions a document into mandatory and selectively-disclosed groups
/// addressed by arrays of JSON Pointers. <see cref="SelectJsonLd"/> implements the spec's
/// <c>selectJsonLd</c> primitive (shared with <c>ecdsa-sd-2023</c>): it builds the minimal
/// sub-document containing every value addressed by a pointer, preserving the document's
/// <c>@context</c> and the identifier and type members on the path so the result is still JSON-LD
/// processable.
/// </para>
/// <para>Pure functions; no shared mutable state.</para>
/// </remarks>
internal static class JsonPointer
{
    // The node keywords the compact path copies, when no expanded layout has resolved them.
    private static readonly ExpandedSkolemization.NodeKeyword[] CompactKeywords =
        [new("@id", Identity: true), new("id", Identity: true), new("@type", Identity: false), new("type", Identity: false)];

    /// <summary>
    /// Parses an RFC 6901 JSON Pointer into its reference tokens (with <c>~1</c>→<c>/</c>
    /// and <c>~0</c>→<c>~</c> unescaping). The empty pointer yields no tokens. A <c>~</c> that does not begin
    /// one of those two escapes is refused, as RFC 6901 §3 allows no other (PR #89 review).
    /// </summary>
    public static IReadOnlyList<string> Parse(string pointer)
    {
        ArgumentNullException.ThrowIfNull(pointer);
        if (pointer.Length == 0)
        {
            return [];
        }

        if (pointer[0] != '/')
        {
            throw new ArgumentException($"JSON Pointer '{pointer}' must start with '/'.", nameof(pointer));
        }

        for (var i = pointer.IndexOf('~', StringComparison.Ordinal); i >= 0; i = pointer.IndexOf('~', i + 1))
        {
            if (i + 1 == pointer.Length || pointer[i + 1] is not ('0' or '1'))
            {
                throw new ArgumentException($"JSON Pointer '{pointer}' has a '~' that is not '~0' or '~1'.", nameof(pointer));
            }
        }

        var rawTokens = pointer.Split('/');
        var tokens = new string[rawTokens.Length - 1];
        for (var i = 1; i < rawTokens.Length; i++)
        {
            tokens[i - 1] = rawTokens[i].Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal);
        }

        return tokens;
    }

    /// <summary>Whether <paramref name="pointer"/> addresses a value in <paramref name="document"/>.</summary>
    public static bool Resolves(JsonNode document, string pointer)
        => Parse(pointer).Aggregate((JsonNode?)document, Step) is not null;

    /// <summary>
    /// Whether <paramref name="pointer"/> ends inside a value object that holds more than its
    /// <c>@value</c>. Alone, its <c>@language</c> or <c>@direction</c> is no statement, so selecting it
    /// selects nothing, and nothing shows that it did. Alone, its <c>@value</c> is another literal,
    /// which a statement beside it can match. Only the whole object selects the value.
    /// </summary>
    public static bool SelectsPartOfAValue(JsonNode document, string pointer, IReadOnlySet<JsonNode>? wholeValues = null)
    {
        JsonNode? cursor = document;
        foreach (var token in Parse(pointer))
        {
            if ((cursor is not null && wholeValues?.Contains(cursor) == true)
                || cursor is JsonObject { Count: > 1 } value && value.ContainsKey("@value"))
            {
                return true;
            }

            cursor = Step(cursor, token);
        }

        return false;
    }

    /// <summary>
    /// Builds the JSON-LD sub-document containing only the values addressed by
    /// <paramref name="pointers"/>, copying the document's <c>@context</c> and the identifier and type members of
    /// each node along each addressed path (the spec's <c>selectJsonLd</c> algorithm). An identifier is copied onto
    /// such a node only when it is not a blank node identifier (VC Data Integrity 1.1 §4.7.14 step 2), when its string
    /// occurs elsewhere in the selection, or, on the root, when the root's selection has no type. A value selected whole
    /// is copied with all its members.
    /// Returns <c>null</c> when no pointer selects anything.
    /// </summary>
    public static JsonNode? SelectJsonLd(JsonElement document, IReadOnlyList<string> pointers,
        ExpandedSkolemization? layout = null)
    {
        ArgumentNullException.ThrowIfNull(pointers);
        if (document.ValueKind != JsonValueKind.Object)
        {
            throw new ArgumentException("selectJsonLd requires a JSON object document.", nameof(document));
        }

        if (pointers.Count == 0)
        {
            return null;
        }

        var source = JsonNode.Parse(document.GetRawText())!;
        JsonNode? selection = null;
        // Only arrays built while walking pointers contain selection holes. Deep-copied arrays
        // (notably inside @json literals) contain actual data, including meaningful nulls.
        var sparseArrays = new Dictionary<JsonArray, HashSet<int>>(ReferenceEqualityComparer.Instance);
        // The blank node identifiers copied onto nodes along a path, by the selected object holding them.
        var blankIdentifiers = new Dictionary<JsonObject, List<string>>(ReferenceEqualityComparer.Instance);

        // A pointer listed again selects nothing new, and each selection copies what it addresses, so each distinct
        // pointer is selected once: a stored base can repeat one as often as its proofValue allows (PR #89 review).
        foreach (var pointer in pointers.Distinct(StringComparer.Ordinal))
        {
            var tokens = Parse(pointer);
            if (tokens.Count == 0)
            {
                // The empty pointer addresses the whole document (RFC 6901; the spec's selectJsonLd).
                return JsonNode.Parse(document.GetRawText());
            }

            selection = SelectPath(source, tokens, selection, sparseArrays, layout, blankIdentifiers);
        }

        if (selection is JsonObject selectionObject)
        {
            // Carry @context verbatim so the selection re-expands under the same vocabulary.
            if (document.TryGetProperty("@context", out var context))
            {
                selectionObject["@context"] = JsonNode.Parse(context.GetRawText());
            }
        }

        // Densify only the tracked sparse arrays (selectJsonLd step 6), preserving every explicitly populated slot in
        // order.
        foreach (var (array, populated) in sparseArrays)
        {
            CompactInOnePass(array, populated);
        }

        // JSON-LD 1.1 API §9.1 expand() step 8.1 reads a top-level object that holds only @graph as the default graph.
        // A root with a type stays a node without its identifier. One without a type could be left holding only @graph,
        // under a spelling the compact path cannot resolve, so it keeps its identifier.
        if (selection is JsonObject root && !HasType(root, layout is null ? CompactKeywords : layout.KeywordsAt(layout.Document)))
        {
            blankIdentifiers.Remove(root);
        }

        OmitUnsharedBlankNodeIdentifiers(selection, blankIdentifiers);
        return selection;
    }

    // An empty type array is no type: a JSON-LD processor may drop it and leave the root holding only @graph.
    private static bool HasType(JsonObject selected, IEnumerable<ExpandedSkolemization.NodeKeyword> keywords)
        => keywords.Any(keyword => !keyword.Identity && selected[keyword.Name] is JsonValue or JsonArray { Count: > 0 });

    /// <summary>
    /// VC Data Integrity 1.1 §4.7.14 (createInitialSelection) step 2 copies a node's identifier onto its selection only
    /// when it is not a blank node identifier. Each one copied onto a node along a path is removed here, once every
    /// pointer is selected, unless the same string occurs elsewhere in the selection: there the identifier can be what
    /// makes the places one node, and without it the selection would canonicalize to other statements. Counting every
    /// string in the selection, member names included, can only keep more of them.
    /// </summary>
    private static void OmitUnsharedBlankNodeIdentifiers(JsonNode? selection, Dictionary<JsonObject, List<string>> blankIdentifiers)
    {
        if (selection is null || blankIdentifiers.Count == 0)
        {
            return;
        }

        var occurrences = new Dictionary<string, int>(StringComparer.Ordinal);
        CountStrings(selection, occurrences);
        foreach (var (selected, keys) in blankIdentifiers)
        {
            foreach (var key in keys)
            {
                if (selected[key] is JsonValue value && value.TryGetValue<string>(out var label)
                    && occurrences.GetValueOrDefault(label) <= 1)
                {
                    selected.Remove(key);
                }
            }
        }
    }

    private static void CountStrings(JsonNode node, Dictionary<string, int> occurrences)
    {
        switch (node)
        {
            case JsonObject obj:
                foreach (var (name, value) in obj)
                {
                    occurrences[name] = occurrences.GetValueOrDefault(name) + 1;
                    if (value is not null)
                    {
                        CountStrings(value, occurrences);
                    }
                }

                break;
            case JsonArray array:
                foreach (var item in array)
                {
                    if (item is not null)
                    {
                        CountStrings(item, occurrences);
                    }
                }

                break;
            case JsonValue value when value.TryGetValue<string>(out var text):
                occurrences[text] = occurrences.GetValueOrDefault(text) + 1;
                break;
        }
    }

    /// <summary>
    /// Keeps the items at <paramref name="kept"/>, in order, and drops the rest. The list is read once and rebuilt
    /// once: removing one item at a time shifts every later item, which made selecting many elements of a large array
    /// quadratic in its length (PR #89 review).
    /// </summary>
    internal static void CompactInOnePass<T>(IList<T> list, IReadOnlySet<int> kept)
    {
        var items = new List<T>(kept.Count);
        for (var i = 0; i < list.Count; i++)
        {
            if (kept.Contains(i))
            {
                items.Add(list[i]);
            }
        }

        list.Clear();
        foreach (var item in items)
        {
            list.Add(item);
        }
    }

    /// <summary>
    /// The selection algorithm assumes only a root context. Check syntactically, conservatively
    /// including literal data, without guessing which objects a JSON-LD processor treats as literals.
    /// Context definitions themselves may contain scoped contexts and are left to the processor.
    /// </summary>
    public static bool HasNestedContext(JsonElement document, bool root = true)
    {
        switch (document.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in document.EnumerateObject())
                {
                    if (property.NameEquals("@context"))
                    {
                        if (!root) return true;
                    }
                    else if (HasNestedContext(property.Value, false)) return true;
                }
                break;
            case JsonValueKind.Array:
                foreach (var element in document.EnumerateArray())
                {
                    if (HasNestedContext(element, false)) return true;
                }
                break;
        }
        return false;
    }

    // Walks one pointer path against the source, materializing the addressed value into the
    // accumulating selection (creating intermediate containers and copying identifier and type members).
    private static JsonNode? SelectPath(JsonNode source, IReadOnlyList<string> tokens, JsonNode? selection,
        Dictionary<JsonArray, HashSet<int>> sparseArrays, ExpandedSkolemization? layout,
        Dictionary<JsonObject, List<string>> blankIdentifiers)
    {
        var sourceCursor = source;

        // The path's value must exist in the source. A pointer addressing nothing is an error, as in
        // the spec's selectJsonLd: silently skipping it let an issuer's mandatory pointer, or a
        // holder's selective one, select nothing without anyone noticing (PR #42 review).
        foreach (var token in tokens)
        {
            sourceCursor = Step(sourceCursor, token);
            if (sourceCursor is null)
            {
                throw new ArgumentException("A JSON pointer does not match the document.", nameof(tokens));
            }
        }

        // Re-walk, mirroring the structure into the selection and copying type members.
        selection ??= NewContainerLike(source, sparseArrays);
        var selCursor = selection;
        var srcCursor = source;
        JsonNode? layoutCursor = layout?.Document;

        for (var i = 0; i < tokens.Count; i++)
        {
            var token = tokens[i];
            CopyNodeKeywords(srcCursor as JsonObject, selCursor, layoutCursor as JsonObject, layout, blankIdentifiers);
            srcCursor = Step(srcCursor, token)!;
            layoutCursor = Step(layoutCursor, token);

            var last = i == tokens.Count - 1;
            if (last)
            {
                Assign(selCursor, token, DeepClone(srcCursor), sparseArrays);

                // A pointer that addresses the identifier itself selects it, as any other value (§4.7.15).
                if (selCursor is JsonObject assigned && blankIdentifiers.TryGetValue(assigned, out var copied))
                {
                    copied.Remove(token);
                }
            }
            else
            {
                var next = GetOrCreateChild(selCursor, token, srcCursor, sparseArrays);
                selCursor = next;
            }
        }

        return selection;
    }

    private static void CopyNodeKeywords(JsonObject? sourceObject, JsonNode selectionCursor,
        JsonObject? sourceLayout, ExpandedSkolemization? layout, Dictionary<JsonObject, List<string>> blankIdentifiers)
    {
        if (sourceObject is null || selectionCursor is not JsonObject selected)
        {
            return;
        }

        IEnumerable<ExpandedSkolemization.NodeKeyword> keywords = layout is null
            ? CompactKeywords
            : sourceLayout is null ? [] : layout.KeywordsAt(sourceLayout);
        foreach (var keyword in keywords)
        {
            if (sourceObject[keyword.Name] is { } value && !selected.ContainsKey(keyword.Name))
            {
                selected[keyword.Name] = DeepClone(value);
                if (keyword.Identity && NamesTheNode(sourceObject, keyword.Name)
                    && value is JsonValue identifier && identifier.TryGetValue<string>(out var label)
                    && label.StartsWith("_:", StringComparison.Ordinal))
                {
                    if (!blankIdentifiers.TryGetValue(selected, out var copied))
                    {
                        blankIdentifiers.Add(selected, copied = []);
                    }

                    copied.Add(keyword.Name);
                }
            }
        }

        // The checked projection or its fallback may add an identifier
        // which the source did not contain. Keep it on intermediate nodes.
        if (layout is not null && sourceObject["@id"] is JsonValue skolem
            && skolem.TryGetValue<string>(out var id)
            && id.StartsWith(JsonLdSkolemizer.UrnPrefix, StringComparison.Ordinal))
        {
            selected["@id"] ??= DeepClone(skolem);
        }
    }

    // A node is named by its @id when it has one, as the compact skolemizer (JsonLdSkolemizer) reads it. Without an
    // expanded layout, which resolves each member's role, an id beside @id is an ordinary member there: it is copied as
    // before and never left out (PR #109 review 6416200686). With a layout an alias of @id cannot stand beside @id, since
    // JSON-LD refuses colliding keywords, so the rule changes nothing there.
    private static bool NamesTheNode(JsonObject source, string name)
        => name == "@id" || !source.ContainsKey("@id");

    private static JsonNode? Step(JsonNode? node, string token) => node switch
    {
        JsonObject obj => obj.TryGetPropertyValue(token, out var value) ? value : null,
        JsonArray array when TryParseArrayIndex(token, out var index) && index < array.Count => array[index],
        _ => null,
    };

    private static bool TryParseArrayIndex(string token, out int index)
    {
        index = 0;

        // RFC 6901 §4 permits a single zero or ASCII digits with a nonzero first digit.
        if (token.Length == 0 || (token.Length > 1 && token[0] == '0')
            || token.AsSpan().ContainsAnyExceptInRange('0', '9'))
        {
            return false;
        }

        return int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out index);
    }

    private static JsonNode GetOrCreateChild(JsonNode selectionCursor, string token, JsonNode sourceChild,
        Dictionary<JsonArray, HashSet<int>> sparseArrays)
    {
        switch (selectionCursor)
        {
            case JsonObject obj:
                if (obj.TryGetPropertyValue(token, out var existing) && existing is not null)
                {
                    return existing;
                }

                var created = NewContainerLike(sourceChild, sparseArrays);
                obj[token] = created;
                return created;

            case JsonArray array:
                var index = int.Parse(token, NumberStyles.None, CultureInfo.InvariantCulture);
                if (sparseArrays.TryGetValue(array, out var populated)) populated.Add(index);
                while (array.Count <= index)
                {
                    array.Add(null);
                }

                if (array[index] is { } slot)
                {
                    return slot;
                }

                var newChild = NewContainerLike(sourceChild, sparseArrays);
                array[index] = newChild;
                return newChild;

            default:
                throw new InvalidOperationException("Cannot descend into a scalar selection node.");
        }
    }

    private static void Assign(JsonNode selectionCursor, string token, JsonNode? value,
        Dictionary<JsonArray, HashSet<int>> sparseArrays)
    {
        switch (selectionCursor)
        {
            case JsonObject obj:
                obj[token] = value;
                break;
            case JsonArray array:
                var index = int.Parse(token, NumberStyles.None, CultureInfo.InvariantCulture);
                if (sparseArrays.TryGetValue(array, out var populated)) populated.Add(index);
                while (array.Count <= index)
                {
                    array.Add(null);
                }

                array[index] = value;
                break;
            default:
                throw new InvalidOperationException("Cannot assign into a scalar selection node.");
        }
    }

    private static JsonNode NewContainerLike(JsonNode source, Dictionary<JsonArray, HashSet<int>> sparseArrays)
    {
        if (source is not JsonArray) return new JsonObject();
        var array = new JsonArray();
        sparseArrays.Add(array, []);
        return array;
    }

    private static JsonNode? DeepClone(JsonNode? node)
        => node is null ? null : JsonNode.Parse(node.ToJsonString());
}
