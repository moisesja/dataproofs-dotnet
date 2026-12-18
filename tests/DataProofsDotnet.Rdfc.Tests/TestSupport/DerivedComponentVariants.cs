using System.Collections.Immutable;
using NetCid;

namespace DataProofsDotnet.Rdfc.Tests.TestSupport;

/// <summary>
/// Rewrites of a derived <c>bbs-2023</c> proof value's components that its writers never produce: index lists out of
/// ascending order, and a label map with a label the reveal document does not use. Each stays in CBOR's deterministic
/// encoding, so the reader accepts it and the verifier's component checks are what refuse it.
/// </summary>
internal static class DerivedComponentVariants
{
    public const string MandatoryOrder = "The derived proof's mandatory indexes are not in ascending order.";

    public const string SelectiveOrder = "The derived proof's selective indexes are not in ascending order.";

    public const string UnusedLabel = "The derived proof's label map has a label the reveal document does not use.";

    /// <summary>Each rewrite, with the message the verifier reports for it.</summary>
    public static IEnumerable<(string Name, string ProofValue, string Message)> Of(string proofValue)
    {
        var header = CborEncodingVariants.Decode(proofValue)[..3];
        var root = CborEncodingVariants.Payload(proofValue);
        var map = root.Items[1].Items;
        var mandatory = root.Items[2].Items;
        var selective = root.Items[3].Items;
        var labels = Enumerable.Range(0, map.Length / 2).ToList();
        var nextKey = labels.Max(i => map[2 * i].Value) + 1;
        var nextValue = labels.Max(i => map[(2 * i) + 1].Value) + 1;

        string Value(int component, ImmutableArray<CborItem> items)
        {
            var changed = root with { Items = root.Items.SetItem(component, root.Items[component] with { Items = items }) };
            return Multibase.Encode([.. header, .. changed.Encode()], MultibaseEncoding.Base64Url);
        }

        static CborItem Integer(ulong value) => new(0, value, null, []);

        // A key above every other keeps the map's keys in order.
        yield return ("label map with an unused label and a new value",
            Value(1, map.Add(Integer(nextKey)).Add(Integer(nextValue))), UnusedLabel);
        yield return ("label map with an unused label and a used value",
            Value(1, map.Add(Integer(nextKey)).Add(map[1])), UnusedLabel);

        if (mandatory.Length >= 2)
        {
            yield return ("mandatory indexes reversed", Value(2, [.. mandatory.Reverse()]), MandatoryOrder);
            yield return ("mandatory indexes, first two swapped",
                Value(2, mandatory.SetItem(0, mandatory[1]).SetItem(1, mandatory[0])), MandatoryOrder);
        }

        if (selective.Length >= 2)
        {
            yield return ("selective indexes reversed", Value(3, [.. selective.Reverse()]), SelectiveOrder);
            yield return ("selective indexes, first two swapped",
                Value(3, selective.SetItem(0, selective[1]).SetItem(1, selective[0])), SelectiveOrder);
        }
    }
}
