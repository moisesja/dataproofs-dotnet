using System.Diagnostics;
using System.Text.Json;
using DataProofsDotnet.Rdfc.Internal;
using FluentAssertions;
using Xunit;

namespace DataProofsDotnet.Rdfc.Tests;

// Timing tests run alone, after the parallel ones, so other test classes do not compete for the CPU while they measure.
[CollectionDefinition(nameof(SelectJsonLdScalingTests), DisableParallelization = true)]
public sealed class SelectJsonLdScalingCollection;

/// <summary>
/// Selecting many elements of a large array removed its unselected slots one at a time, and each removal shifted every
/// later element, so the time grew with the square of the array's length (PR #89 review). An absolute time bound
/// depends on the machine, and a loaded CI runner was six times slower than a workstation. So this compares two lengths
/// four times apart in the same run: linear work grows about fourfold, quadratic work about sixteenfold.
/// </summary>
[Collection(nameof(SelectJsonLdScalingTests))]
public sealed class SelectJsonLdScalingTests
{
    private const int ShortLength = 50_000;
    private const int LongLength = 4 * ShortLength;

    [Fact]
    public void SelectJsonLd_CompactsAPartlySelectedArrayInLinearTime()
    {
        using var shortArray = TailHalf(ShortLength, out var shortPointers);
        using var longArray = TailHalf(LongLength, out var longPointers);

        // The two lengths alternate, so a change in the machine's load reaches both, and each keeps its fastest run.
        var shortest = TimeSpan.MaxValue;
        var longest = TimeSpan.MaxValue;
        for (var run = 0; run < 3; run++)
        {
            shortest = Min(shortest, Time(shortArray, shortPointers, ShortLength / 2));
            longest = Min(longest, Time(longArray, longPointers, LongLength / 2));
        }

        (longest / shortest).Should().BeLessThan(8, $"{LongLength} elements took {longest}, {ShortLength} took {shortest}");
    }

    // An array of the given length, and pointers to its second half.
    private static JsonDocument TailHalf(int length, out string[] pointers)
    {
        pointers = [.. Enumerable.Range(length / 2, length / 2).Select(i => $"/a/{i}")];
        return JsonDocument.Parse("{\"a\":[" + string.Join(",", Enumerable.Repeat("0", length)) + "]}");
    }

    private static TimeSpan Time(JsonDocument document, string[] pointers, int selected)
    {
        var stopwatch = Stopwatch.StartNew();
        var selection = JsonPointer.SelectJsonLd(document.RootElement, pointers);
        stopwatch.Stop();
        selection!["a"]!.AsArray().Count.Should().Be(selected);
        return stopwatch.Elapsed;
    }

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;
}
