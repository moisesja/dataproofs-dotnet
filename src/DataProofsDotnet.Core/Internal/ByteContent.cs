namespace DataProofsDotnet.Internal;

/// <summary>
/// An owned copy of optional bytes that compares by content. A null array stays null, so an absent value is never an
/// empty one. The bytes are copied in and copied out, so no caller can change them after the property is set, and a
/// record's synthesized equality, which compares its fields, compares them by content (PR #88 review).
/// </summary>
internal readonly struct ByteContent(byte[]? value) : IEquatable<ByteContent>
{
    private readonly byte[]? _bytes = value is null ? null : value.AsSpan().ToArray();

    /// <summary>A new copy of the bytes, or <see langword="null"/> when there are none.</summary>
    public byte[]? Copy() => _bytes is null ? null : _bytes.AsSpan().ToArray();

    public bool Equals(ByteContent other)
        => _bytes is null ? other._bytes is null : other._bytes is not null && _bytes.AsSpan().SequenceEqual(other._bytes);

    public override bool Equals(object? obj) => obj is ByteContent other && Equals(other);

    public override int GetHashCode()
    {
        if (_bytes is null)
        {
            return 0;
        }

        var hash = new HashCode();
        hash.AddBytes(_bytes);
        return hash.ToHashCode();
    }
}
