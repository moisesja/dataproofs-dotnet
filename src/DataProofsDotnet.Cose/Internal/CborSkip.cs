using System.Formats.Cbor;
using System.Text.Unicode;

namespace DataProofsDotnet.Cose.Internal;

/// <summary>
/// Skips a data item the decoders do not model, such as an unknown header value or an unregistered
/// claim, and validates its CBOR: every text string, chunk by chunk, must be valid UTF-8
/// (RFC 8949 §§3.1, 3.2.3), and a simple value below 32 must use its one-byte form (§3.3). The item
/// is read without the reader's map-key tracking, so duplicate keys inside an ignored value are
/// ignored with the rest of it.
/// </summary>
internal static class CborSkip
{
    internal static void SkipValidated(CborReader reader)
    {
        ReadOnlyMemory<byte> item = reader.ReadEncodedValue(disableConformanceModeChecks: true);
        Validate(new CborReader(item, CborConformanceMode.Lax));
    }

    // Recursion is bounded by the reader's maximum nesting depth.
    private static void Validate(CborReader reader)
    {
        switch (reader.PeekState())
        {
            case CborReaderState.TextString:
                RequireUtf8(reader.ReadDefiniteLengthTextStringBytes().Span);
                break;

            case CborReaderState.StartIndefiniteLengthTextString:
                reader.ReadStartIndefiniteLengthTextString();
                while (reader.PeekState() != CborReaderState.EndIndefiniteLengthTextString)
                {
                    RequireUtf8(reader.ReadDefiniteLengthTextStringBytes().Span);
                }

                reader.ReadEndIndefiniteLengthTextString();
                break;

            case CborReaderState.StartArray:
                reader.ReadStartArray();
                while (reader.PeekState() != CborReaderState.EndArray)
                {
                    Validate(reader);
                }

                reader.ReadEndArray();
                break;

            case CborReaderState.StartMap:
                reader.ReadStartMap();
                while (reader.PeekState() != CborReaderState.EndMap)
                {
                    Validate(reader); // key
                    Validate(reader); // value
                }

                reader.ReadEndMap();
                break;

            case CborReaderState.Tag:
                reader.ReadTag();
                Validate(reader);
                break;

            case CborReaderState.SimpleValue: // two-byte forms (F8 xx) all report this state, even false and null
                ReadOnlySpan<byte> encoded = reader.ReadEncodedValue().Span;
                if (encoded.Length == 2 && encoded[1] < 0x20)
                {
                    throw new CborContentException("A simple value below 32 must use the one-byte encoding (RFC 8949 §3.3).");
                }

                break;

            default:
                reader.SkipValue(); // integers, byte strings and floats carry no text
                break;
        }
    }

    private static void RequireUtf8(ReadOnlySpan<byte> text)
    {
        if (!Utf8.IsValid(text))
        {
            throw new CborContentException("A CBOR text string is not valid UTF-8 (RFC 8949 §3.1).");
        }
    }
}
