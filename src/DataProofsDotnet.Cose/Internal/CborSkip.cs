using System.Formats.Cbor;
using System.Text.Unicode;

namespace DataProofsDotnet.Cose.Internal;

/// <summary>
/// Skips a data item the decoders do not model, such as an unknown header value or an unregistered
/// claim, and validates its CBOR: every text string, chunk by chunk, must be valid UTF-8
/// (RFC 8949 §§3.1, 3.2.3), and a two-byte simple value (0xF8 xx) must be 32 or more (§3.3). The
/// item is read without the reader's map-key tracking, so duplicate keys inside an ignored value are
/// ignored with the rest of it.
/// </summary>
internal static class CborSkip
{
    internal static void SkipValidated(CborReader reader)
    {
        switch (reader.PeekState())
        {
            // Scalars that carry no text and no simple value: skip them in place, without a second reader.
            case CborReaderState.UnsignedInteger:
            case CborReaderState.NegativeInteger:
            case CborReaderState.ByteString:
            case CborReaderState.Null:
            case CborReaderState.Boolean:
            case CborReaderState.Undefined:
            case CborReaderState.HalfPrecisionFloat:
            case CborReaderState.SinglePrecisionFloat:
            case CborReaderState.DoublePrecisionFloat:
                reader.SkipValue();
                return;
        }

        ReadOnlyMemory<byte> item = reader.ReadEncodedValue(disableConformanceModeChecks: true);
        var walker = new CborReader(item, CborConformanceMode.Lax);

        // One flat pass over the item's tokens. The reader keeps the nesting, so neither tags nor
        // containers grow the call stack, whatever depth limit the host configures.
        while (true)
        {
            switch (walker.PeekState())
            {
                case CborReaderState.Finished:
                    return;

                case CborReaderState.TextString: // a definite-length string or one chunk of an indefinite one
                    RequireUtf8(walker.ReadDefiniteLengthTextStringBytes().Span);
                    break;

                case CborReaderState.StartIndefiniteLengthTextString:
                    walker.ReadStartIndefiniteLengthTextString();
                    break;

                case CborReaderState.EndIndefiniteLengthTextString:
                    walker.ReadEndIndefiniteLengthTextString();
                    break;

                case CborReaderState.StartArray:
                    walker.ReadStartArray();
                    break;

                case CborReaderState.EndArray:
                    walker.ReadEndArray();
                    break;

                case CborReaderState.StartMap:
                    walker.ReadStartMap();
                    break;

                case CborReaderState.EndMap:
                    walker.ReadEndMap();
                    break;

                case CborReaderState.Tag:
                    walker.ReadTag();
                    break;

                case CborReaderState.SimpleValue: // two-byte forms (F8 xx) all report this state, even false and null
                    ReadOnlySpan<byte> encoded = walker.ReadEncodedValue().Span;
                    if (encoded.Length == 2 && encoded[1] < 0x20)
                    {
                        throw new CborContentException("A two-byte simple value must be 32 or more (RFC 8949 §3.3).");
                    }

                    break;

                default:
                    walker.SkipValue(); // integers, byte strings (whole, even if chunked) and floats carry no text
                    break;
            }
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
