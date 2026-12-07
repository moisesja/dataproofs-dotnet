namespace DataProofsDotnet.Internal;

/// <summary>
/// An owned copy of optional bytes that compares by content. A record's synthesized equality compares its fields,
/// and <see cref="ReadOnlyMemory{T}"/> compares the memory it refers to, so a record that keeps header bytes in this
/// field instead stays equal to another record with the same bytes. The bytes are copied once, here, so equality and
/// hashing never read the caller's buffer, and a later change to that buffer changes nothing (PR #88 review).
/// </summary>
internal readonly struct ByteContent(ReadOnlyMemory<byte>? value) : IEquatable<ByteContent>
{
    // The cast keeps null as null: without it the conditional is a ReadOnlyMemory<byte>, and null converts to empty.
    public ReadOnlyMemory<byte>? Value { get; } = value is { } bytes ? bytes.ToArray() : (ReadOnlyMemory<byte>?)null;

    public bool Equals(ByteContent other)
        => Value is { } bytes ? other.Value is { } others && bytes.Span.SequenceEqual(others.Span) : other.Value is null;

    public override bool Equals(object? obj) => obj is ByteContent other && Equals(other);

    public override int GetHashCode()
    {
        if (Value is not { } bytes)
        {
            return 0;
        }

        var hash = new HashCode();
        hash.AddBytes(bytes.Span);
        return hash.ToHashCode();
    }
}
