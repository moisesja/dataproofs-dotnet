using System.Collections;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet.Rdfc.Internal;
using FluentAssertions;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

/// <summary>
/// Selecting part of an array keeps the selected elements in array order and drops the rest. The compaction used to
/// remove one hole at a time, so selecting many elements of a large array took time quadratic in its length (PR #89
/// review). These tests are deterministic: the output, and the list operations the compaction performs.
/// </summary>
public sealed class SelectJsonLdCompactionTests
{
    [Fact]
    public void SelectJsonLd_KeepsTheSelectedElementsInArrayOrder()
    {
        // Holes at the start, middle and end, one of them a null; pointers out of order; a partly selected element.
        using var document = JsonDocument.Parse(
            """{"a":["v0","v1","v2",null,"v4",{"x":5,"y":5},"v6","v7"],"b":"unselected"}""");

        var selection = JsonPointer.SelectJsonLd(document.RootElement, ["/a/6", "/a/1", "/a/5/x", "/a/2"]);

        JsonNode.DeepEquals(selection, JsonNode.Parse("""{"a":["v1","v2",{"x":5},"v6"]}""")).Should()
            .BeTrue(selection!.ToJsonString());
    }

    [Fact]
    public void SelectJsonLd_KeepsEveryElementOfAFullySelectedArray()
    {
        using var document = JsonDocument.Parse("""{"a":["v0","v1","v2"]}""");

        var selection = JsonPointer.SelectJsonLd(document.RootElement, ["/a/2", "/a/0", "/a/1"]);

        JsonNode.DeepEquals(selection, JsonNode.Parse("""{"a":["v0","v1","v2"]}""")).Should()
            .BeTrue(selection!.ToJsonString());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(500)]
    [InlineData(1_000)]
    public void CompactInOnePass_ReadsTheListOnceAndRebuildsItOnce(int keptCount)
    {
        // The first keptCount odd indexes of 1,000 items are kept, or every index when all 1,000 are. Removing items
        // one at a time would call RemoveAt per hole, each shifting the rest of the list; the compaction removes none
        // and inserts none.
        var list = new CountingList<int>(Enumerable.Range(0, 1_000));
        var kept = new HashSet<int>(Enumerable.Range(0, 1_000).Where(i => keptCount == 1_000 || i % 2 == 1).Take(keptCount));

        JsonPointer.CompactInOnePass(list, kept);

        list.Items.Should().Equal(kept.Order());
        list.RemoveAtCalls.Should().Be(0);
        list.RemoveCalls.Should().Be(0);
        list.InsertCalls.Should().Be(0);
        list.IndexerWrites.Should().Be(0);
        list.ClearCalls.Should().Be(1);
        list.AddCalls.Should().Be(keptCount);
        list.IndexerReads.Should().Be(keptCount);
    }

    // A list that counts the operations made on it.
    private sealed class CountingList<T>(IEnumerable<T> items) : IList<T>
    {
        private readonly List<T> _items = [.. items];

        public IReadOnlyList<T> Items => _items;

        public int RemoveAtCalls { get; private set; }

        public int RemoveCalls { get; private set; }

        public int InsertCalls { get; private set; }

        public int IndexerReads { get; private set; }

        public int IndexerWrites { get; private set; }

        public int ClearCalls { get; private set; }

        public int AddCalls { get; private set; }

        public int Count => _items.Count;

        public bool IsReadOnly => false;

        public T this[int index]
        {
            get
            {
                IndexerReads++;
                return _items[index];
            }

            set
            {
                IndexerWrites++;
                _items[index] = value;
            }
        }

        public void Add(T item)
        {
            AddCalls++;
            _items.Add(item);
        }

        public void Clear()
        {
            ClearCalls++;
            _items.Clear();
        }

        public bool Contains(T item) => _items.Contains(item);

        public void CopyTo(T[] array, int arrayIndex) => _items.CopyTo(array, arrayIndex);

        public IEnumerator<T> GetEnumerator() => _items.GetEnumerator();

        public int IndexOf(T item) => _items.IndexOf(item);

        public void Insert(int index, T item)
        {
            InsertCalls++;
            _items.Insert(index, item);
        }

        public bool Remove(T item)
        {
            RemoveCalls++;
            return _items.Remove(item);
        }

        public void RemoveAt(int index)
        {
            RemoveAtCalls++;
            _items.RemoveAt(index);
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }
}
