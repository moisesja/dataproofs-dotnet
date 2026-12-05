using System.Globalization;
using System.Text.RegularExpressions;

namespace DataProofsDotnet.Internal;

/// <summary>
/// The library's XML Schema 1.1 <c>dateTimeStamp</c> profile for Data Integrity
/// <c>created</c>/<c>expires</c>. A four-digit ASCII year and an explicit timezone are required.
/// The timestamp must parse as a <see cref="DateTimeOffset"/>.
/// </summary>
internal static partial class XmlDateTimeStamp
{
    [GeneratedRegex(@"^[0-9]{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})\z")]
    private static partial Regex LexicalForm();

    /// <summary>
    /// Parses <paramref name="value"/> using the library's timestamp profile.
    /// </summary>
    public static bool TryParse(string? value, out DateTimeOffset result)
    {
        result = default;
        return value is not null
            && LexicalForm().IsMatch(value)
            && DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.None, out result);
    }
}
