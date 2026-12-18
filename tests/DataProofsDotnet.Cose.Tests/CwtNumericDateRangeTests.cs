using System.Formats.Cbor;
using DataProofsDotnet.Cose.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Cose.Tests;

/// <summary>
/// FR-19: CWT NumericDates (RFC 8392 §2, RFC 7519 §2: seconds since the epoch, integer or
/// floating point) are supported from -62135596800 to 253402300799 seconds (0001-01-01T00:00:00Z
/// to 9999-12-31T23:59:59Z), the range of <see cref="DateTimeOffset"/> in whole seconds.
/// <see cref="Cwt.DecodeClaims"/> refuses a date outside it with <see cref="CoseException"/> and
/// <see cref="Cwt.Verify"/> with <see cref="CoseVerificationErrorCode.MalformedClaims"/>, each its
/// documented contract. The exp and nbf clock-skew comparisons hold at the ends of the range.
/// </summary>
public sealed class CwtNumericDateRangeTests
{
    private const long MaxSeconds = 253402300799;  // 9999-12-31T23:59:59Z
    private const long MinSeconds = -62135596800;  // 0001-01-01T00:00:00Z

    private const long ExpKey = 4;
    private const long NbfKey = 5;
    private const long IatKey = 6;

    private static readonly KeyPair EdKey = TestCose.KeyGenerator.Generate(KeyType.Ed25519);

    public static TheoryData<long, string> OutOfRangeDates
    {
        get
        {
            var data = new TheoryData<long, string>();
            foreach (long claimKey in new[] { ExpKey, NbfKey, IatKey })
            {
                foreach (string value in new[]
                {
                    "integer max + 1", "integer min - 1", "int64 max", "int64 min", "uint64 max",
                    "float max + 1", "float min - 1", "float max + 0.5", "float min - 0.5",
                    "float min - 0.0005", "float min - 1 ulp", "float max + 1 ulp",
                    "float 1e20", "float -1e20", "double max", "double min", "NaN", "+Infinity", "-Infinity",
                })
                {
                    data.Add(claimKey, value);
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(OutOfRangeDates))]
    public void DecodeClaimsRefusesADateOutsideTheRangeWithCoseException(long claimKey, string value)
    {
        byte[] claimsSet = ClaimsSet(claimKey, value);

        Action act = () => Cwt.DecodeClaims(claimsSet);

        act.Should().ThrowExactly<CoseException>(value);
    }

    [Theory]
    [MemberData(nameof(OutOfRangeDates))]
    public async Task VerifyRefusesADateOutsideTheRangeAsMalformedClaims(long claimKey, string value)
    {
        byte[] cwt = await SignAsync(ClaimsSet(claimKey, value));

        CwtVerificationResult? result = null;
        Action act = () => result = Cwt.Verify(cwt, KeyType.Ed25519, EdKey.PublicKey, new CwtValidationOptions { ClockSkew = TimeSpan.FromMinutes(1) });

        act.Should().NotThrow(value);
        result!.Verified.Should().BeFalse(value);
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.MalformedClaims, value);
    }

    public static TheoryData<long, string, long> InRangeDates
    {
        get
        {
            // claim key, value kind, expected milliseconds since the epoch
            var data = new TheoryData<long, string, long>();
            foreach (long claimKey in new[] { ExpKey, NbfKey, IatKey })
            {
                data.Add(claimKey, "integer max", MaxSeconds * 1000);
                data.Add(claimKey, "integer min", MinSeconds * 1000);
                data.Add(claimKey, "float max", MaxSeconds * 1000);
                data.Add(claimKey, "float min", MinSeconds * 1000);
                data.Add(claimKey, "float max - 0.5", (MaxSeconds * 1000) - 500);
                data.Add(claimKey, "float min + 0.5", (MinSeconds * 1000) + 500);

                // 1/512 s is 1.953125 ms, exactly representable: truncation toward zero gives ±1 ms,
                // where rounding would give ±2 ms.
                data.Add(claimKey, "float +1/512", 1);
                data.Add(claimKey, "float -1/512", -1);
            }

            return data;
        }
    }

    /// <summary>
    /// The last accepted value at each end, in both encodings, decodes to the exact instant, and a
    /// fraction of a millisecond is truncated toward zero.
    /// </summary>
    [Theory]
    [MemberData(nameof(InRangeDates))]
    public void DecodeClaimsAcceptsTheEndsOfTheRange(long claimKey, string value, long expectedMilliseconds)
    {
        CwtClaims claims = Cwt.DecodeClaims(ClaimsSet(claimKey, value));

        DateTimeOffset? date = claimKey switch
        {
            ExpKey => claims.ExpirationTime,
            NbfKey => claims.NotBefore,
            _ => claims.IssuedAt,
        };
        date.Should().Be(DateTimeOffset.FromUnixTimeMilliseconds(expectedMilliseconds), value);
    }

    // ----- exp / nbf with clock skew at the ends of the range -----

    public static TheoryData<string, long, string, long, long, bool, CoseVerificationErrorCode?> SkewAtTheEnds
    {
        get
        {
            long maxSkew = TimeSpan.MaxValue.Ticks;
            long minute = TimeSpan.FromMinutes(1).Ticks;

            // description, claim key, validation time ("now", "MaxValue", "MinValue"), date (Unix s), skew (ticks), verified, code
            return new()
            {
                // exp at 9999-12-31T23:59:59Z: not expired now, whatever the skew.
                { "exp at the maximum, now, no skew", ExpKey, "now", MaxSeconds, 0, true, null },
                { "exp at the maximum, now, 1 min skew", ExpKey, "now", MaxSeconds, minute, true, null },
                { "exp at the maximum, now, maximum skew", ExpKey, "now", MaxSeconds, maxSkew, true, null },

                // Validation time DateTimeOffset.MaxValue (23:59:59.9999999): at or after exp without skew, inside the skew with it.
                { "exp at the maximum, time MaxValue, no skew", ExpKey, "MaxValue", MaxSeconds, 0, false, CoseVerificationErrorCode.Expired },
                { "exp at the maximum, time MaxValue, 1 min skew", ExpKey, "MaxValue", MaxSeconds, minute, true, null },

                // nbf at 0001-01-01T00:00:00Z: valid now, whatever the skew.
                { "nbf at the minimum, now, no skew", NbfKey, "now", MinSeconds, 0, true, null },
                { "nbf at the minimum, now, 1 min skew", NbfKey, "now", MinSeconds, minute, true, null },
                { "nbf at the minimum, now, maximum skew", NbfKey, "now", MinSeconds, maxSkew, true, null },

                // Validation time DateTimeOffset.MinValue: nbf is inclusive; one second later needs the skew.
                { "nbf at the minimum, time MinValue, no skew", NbfKey, "MinValue", MinSeconds, 0, true, null },
                { "nbf one second after the minimum, time MinValue, no skew", NbfKey, "MinValue", MinSeconds + 1, 0, false, CoseVerificationErrorCode.NotYetValid },
                { "nbf one second after the minimum, time MinValue, 1 min skew", NbfKey, "MinValue", MinSeconds + 1, minute, true, null },

                // The opposite ends: exp at the minimum is expired and nbf at the maximum not yet valid with a 1 min
                // skew; a skew of TimeSpan.MaxValue (about 29,000 years) covers the whole range, so both verify.
                { "exp at the minimum, now, 1 min skew", ExpKey, "now", MinSeconds, minute, false, CoseVerificationErrorCode.Expired },
                { "exp at the minimum, now, maximum skew", ExpKey, "now", MinSeconds, maxSkew, true, null },
                { "nbf at the maximum, now, 1 min skew", NbfKey, "now", MaxSeconds, minute, false, CoseVerificationErrorCode.NotYetValid },
                { "nbf at the maximum, now, maximum skew", NbfKey, "now", MaxSeconds, maxSkew, true, null },
            };
        }
    }

    [Theory]
    [MemberData(nameof(SkewAtTheEnds))]
    public async Task ClockSkewComparisonsHoldAtTheEndsOfTheRange(
        string description, long claimKey, string validationTime, long date, long skewTicks, bool expectVerified, CoseVerificationErrorCode? expectedCode)
    {
        byte[] cwt = await SignAsync(ClaimsSet(claimKey, date));
        DateTimeOffset time = validationTime switch
        {
            "MaxValue" => DateTimeOffset.MaxValue,
            "MinValue" => DateTimeOffset.MinValue,
            _ => DateTimeOffset.UtcNow,
        };

        CwtVerificationResult? result = null;
        Action act = () => result = Cwt.Verify(
            cwt,
            KeyType.Ed25519,
            EdKey.PublicKey,
            new CwtValidationOptions { ValidationTime = time, ClockSkew = TimeSpan.FromTicks(skewTicks) });

        act.Should().NotThrow(description);
        result!.Verified.Should().Be(expectVerified, description);
        if (expectedCode is { } code)
        {
            result.Failure!.Code.Should().Be(code, description);
        }
    }

    /// <summary>
    /// This library's signer writes any <see cref="DateTimeOffset"/> as whole seconds inside the
    /// range, so its own tokens at the ends of the range verify, with and without skew.
    /// </summary>
    [Theory]
    [InlineData(0L)]
    [InlineData(600000000L)] // one minute
    public async Task OwnSignerDatesAtTheEndsVerify(long skewTicks)
    {
        var signer = new KeyPairSigner(EdKey, TestCose.Crypto);
        byte[] cwt = await Cwt.SignAsync(
            new CwtClaims { ExpirationTime = DateTimeOffset.MaxValue, NotBefore = DateTimeOffset.MinValue, IssuedAt = DateTimeOffset.MinValue },
            signer,
            new CwtSignOptions { Algorithm = CoseAlgorithm.EdDsa, IncludeCwtTag = true });

        CwtVerificationResult result = Cwt.Verify(cwt, KeyType.Ed25519, EdKey.PublicKey, new CwtValidationOptions { ClockSkew = TimeSpan.FromTicks(skewTicks) });

        result.Verified.Should().BeTrue(result.Failure?.Message);
        result.Claims!.ExpirationTime.Should().Be(DateTimeOffset.FromUnixTimeSeconds(MaxSeconds));
        result.Claims.NotBefore.Should().Be(DateTimeOffset.FromUnixTimeSeconds(MinSeconds));
    }

    // ----- helpers -----

    private static byte[] ClaimsSet(long claimKey, long seconds) => ClaimsSet(claimKey, writer => writer.WriteInt64(seconds));

    private static byte[] ClaimsSet(long claimKey, string value) => ClaimsSet(claimKey, value switch
    {
        "integer max" => writer => writer.WriteInt64(MaxSeconds),
        "integer min" => writer => writer.WriteInt64(MinSeconds),
        "integer max + 1" => writer => writer.WriteInt64(MaxSeconds + 1),
        "integer min - 1" => writer => writer.WriteInt64(MinSeconds - 1),
        "int64 max" => writer => writer.WriteInt64(long.MaxValue),
        "int64 min" => writer => writer.WriteInt64(long.MinValue),
        "uint64 max" => writer => writer.WriteUInt64(ulong.MaxValue),
        "float max" => writer => writer.WriteDouble(MaxSeconds),
        "float min" => writer => writer.WriteDouble(MinSeconds),
        "float max - 0.5" => writer => writer.WriteDouble(MaxSeconds - 0.5),
        "float min + 0.5" => writer => writer.WriteDouble(MinSeconds + 0.5),
        "float +1/512" => writer => writer.WriteDouble(1.0 / 512),
        "float -1/512" => writer => writer.WriteDouble(-1.0 / 512),
        "float max + 1" => writer => writer.WriteDouble(MaxSeconds + 1),
        "float min - 1" => writer => writer.WriteDouble(MinSeconds - 1),
        "float max + 0.5" => writer => writer.WriteDouble(MaxSeconds + 0.5),
        "float min - 0.5" => writer => writer.WriteDouble(MinSeconds - 0.5),

        // Less than a millisecond outside the range: refused like any other value outside it, though a
        // conversion that truncates toward zero would land on the end itself.
        "float min - 0.0005" => writer => writer.WriteDouble(MinSeconds - 0.0005),
        "float min - 1 ulp" => writer => writer.WriteDouble(Math.BitDecrement((double)MinSeconds)),
        "float max + 1 ulp" => writer => writer.WriteDouble(Math.BitIncrement((double)MaxSeconds)),
        "float 1e20" => writer => writer.WriteDouble(1e20),
        "float -1e20" => writer => writer.WriteDouble(-1e20),
        "double max" => writer => writer.WriteDouble(double.MaxValue),
        "double min" => writer => writer.WriteDouble(double.MinValue),
        "NaN" => writer => writer.WriteDouble(double.NaN),
        "+Infinity" => writer => writer.WriteDouble(double.PositiveInfinity),
        "-Infinity" => writer => writer.WriteDouble(double.NegativeInfinity),
        _ => throw new ArgumentException($"Unknown value kind {value}.", nameof(value)),
    });

    /// <summary>A claims set <c>{1: "issuer", key: value}</c>.</summary>
    private static byte[] ClaimsSet(long claimKey, Action<CborWriter> writeValue)
    {
        var writer = new CborWriter(CborConformanceMode.Lax);
        writer.WriteStartMap(2);
        writer.WriteInt64(1);
        writer.WriteTextString("issuer");
        writer.WriteInt64(claimKey);
        writeValue(writer);
        writer.WriteEndMap();
        return writer.Encode();
    }

    /// <summary>Signs the claims set as a tagged COSE_Sign1 (a CWT without the CWT tag, RFC 8392 §6).</summary>
    private static Task<byte[]> SignAsync(byte[] claimsSet) =>
        CoseSign1.SignAsync(claimsSet, new KeyPairSigner(EdKey, TestCose.Crypto), new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa });
}
