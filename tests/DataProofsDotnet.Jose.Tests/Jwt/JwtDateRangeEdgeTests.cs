using DataProofsDotnet.Jose.Jwt;
using DataProofsDotnet.Jose.Tests.Envelopes;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Jose.Tests.Jwt;

/// <summary>
/// FR-15: <see cref="JwtHandler.Verify"/> judges <c>exp</c>, <c>nbf</c> and <c>iat</c> with the clock
/// skew at the ends of the supported NumericDate range (0001-01-01T00:00:00Z to 9999-12-31T23:59:59Z)
/// exactly as it does elsewhere, and returns a result instead of throwing. Each expected outcome is
/// the documented comparison worked out in 128-bit ticks, so it cannot overflow: EXPIRED when
/// now − exp &gt; skew, NOT_YET_VALID when nbf − now &gt; skew, ISSUED_IN_FUTURE when iat − now &gt; skew.
/// </summary>
public sealed class JwtDateRangeEdgeTests
{
    private const long MaxSeconds = 253402300799;  // 9999-12-31T23:59:59Z
    private const long MinSeconds = -62135596800;  // 0001-01-01T00:00:00Z

    private static readonly DateTimeOffset Now = new(2026, 12, 18, 12, 0, 0, TimeSpan.Zero);

    private static readonly TestKeyMaterial Key = TestKeyMaterial.Generate(KeyType.Ed25519, "did:example:iss#jwt-1");

    public static TheoryData<string, long, string, string> Edges
    {
        get
        {
            var data = new TheoryData<string, long, string, string>();
            foreach (string claim in new[] { "exp", "nbf", "iat" })
            {
                // The ends, and dates inside the default 60 s skew of each end.
                foreach (long date in new[] { MaxSeconds, MaxSeconds - 30, MinSeconds, MinSeconds + 30 })
                {
                    foreach (string now in new[] { "2026", "MaxValue", "MinValue", "MaxValue at +14:00", "MinValue at +14:00" })
                    {
                        foreach (string skew in new[] { "0", "60 s (default)", "-1 day", "TimeSpan.MaxValue", "TimeSpan.MinValue" })
                        {
                            data.Add(claim, date, now, skew);
                        }
                    }
                }
            }

            return data;
        }
    }

    [Theory]
    [MemberData(nameof(Edges))]
    public async Task TimeClaimsAtTheEndsOfTheRangeGiveTheDocumentedResult(string claim, long date, string now, string skew)
    {
        DateTimeOffset claimDate = DateTimeOffset.FromUnixTimeSeconds(date);
        string jwt = await JwtHandler.SignAsync(claim switch
        {
            "exp" => new JwtClaims(expiresAt: claimDate),
            "nbf" => new JwtClaims(notBefore: claimDate),
            _ => new JwtClaims(issuedAt: claimDate),
        }, Key.Signer);
        DateTimeOffset currentTime = now switch
        {
            "MaxValue" => DateTimeOffset.MaxValue,
            "MinValue" => DateTimeOffset.MinValue,
            "MaxValue at +14:00" => new DateTimeOffset(DateTime.MaxValue, TimeSpan.FromHours(14)), // 14 h before the end
            "MinValue at +14:00" => DateTimeOffset.MinValue.ToOffset(TimeSpan.FromHours(14)),      // the same instant as MinValue
            _ => Now,
        };
        TimeSpan clockSkew = skew switch
        {
            "0" => TimeSpan.Zero,
            "-1 day" => TimeSpan.FromDays(-1),
            "TimeSpan.MaxValue" => TimeSpan.MaxValue,
            "TimeSpan.MinValue" => TimeSpan.MinValue,
            _ => new JwtValidationOptions().ClockSkew,
        };

        JwtVerificationResult? result = null;
        Action act = () => result = JwtHandler.Verify(
            jwt, _ => Key.PublicJwk, new JwtValidationOptions { CurrentTime = currentTime, ClockSkew = clockSkew });

        string description = $"{claim}={date}, now={now}, skew={skew}";
        act.Should().NotThrow(description);
        string? expectedCode = Fails(claim, claimDate, currentTime, clockSkew)
            ? claim switch { "exp" => "EXPIRED", "nbf" => "NOT_YET_VALID", _ => "ISSUED_IN_FUTURE" }
            : null;
        if (expectedCode is null)
        {
            result!.IsValid.Should().BeTrue($"{description}: {string.Join("; ", result.Errors)}");
        }
        else
        {
            result!.Errors.Should().ContainSingle(description).Which.Should().StartWith(expectedCode + ":", description);
        }
    }

    /// <summary>
    /// The boundaries are unchanged, also at the end of the range: exp fails only when now is
    /// strictly after exp + skew, and nbf and iat only when now is strictly before them minus the skew.
    /// </summary>
    [Theory]
    [InlineData("exp", 0, null)]
    [InlineData("exp", 1, "EXPIRED")]
    [InlineData("nbf", 0, null)]
    [InlineData("nbf", -1, "NOT_YET_VALID")]
    [InlineData("iat", 0, null)]
    [InlineData("iat", -1, "ISSUED_IN_FUTURE")]
    public async Task BoundariesAreUnchangedAtTheEndOfTheRange(string claim, long ticksFromBoundary, string? expectedCode)
    {
        TimeSpan skew = TimeSpan.FromSeconds(60);
        DateTimeOffset date = DateTimeOffset.FromUnixTimeSeconds(claim == "exp" ? MaxSeconds - 60 : MaxSeconds);
        string jwt = await JwtHandler.SignAsync(claim switch
        {
            "exp" => new JwtClaims(expiresAt: date),
            "nbf" => new JwtClaims(notBefore: date),
            _ => new JwtClaims(issuedAt: date),
        }, Key.Signer);
        DateTimeOffset boundary = claim == "exp" ? date + skew : date - skew;
        DateTimeOffset now = boundary + TimeSpan.FromTicks(ticksFromBoundary);

        JwtVerificationResult result = JwtHandler.Verify(
            jwt, _ => Key.PublicJwk, new JwtValidationOptions { CurrentTime = now, ClockSkew = skew });

        string description = $"{claim}, {ticksFromBoundary} ticks from the boundary";
        if (expectedCode is null)
        {
            result.IsValid.Should().BeTrue(description);
        }
        else
        {
            result.Errors.Should().ContainSingle(description).Which.Should().StartWith(expectedCode + ":", description);
        }
    }

    /// <summary>
    /// A current time in another offset is compared as an instant, not as clock time: at
    /// 12:00+05:30 (06:30Z), an exp of 07:00Z is not yet reached, while an nbf or iat of 07:00Z is
    /// 30 minutes ahead, beyond the 60 s skew; a claim of 06:00Z is past for all three.
    /// </summary>
    [Theory]
    [InlineData("exp", 7, null)]
    [InlineData("exp", 6, "EXPIRED")]
    [InlineData("nbf", 7, "NOT_YET_VALID")]
    [InlineData("nbf", 6, null)]
    [InlineData("iat", 7, "ISSUED_IN_FUTURE")]
    [InlineData("iat", 6, null)]
    public async Task CurrentTimeInAnotherOffsetIsComparedAsAnInstant(string claim, int claimHourUtc, string? expectedCode)
    {
        DateTimeOffset date = new(2026, 12, 18, claimHourUtc, 0, 0, TimeSpan.Zero);
        string jwt = await JwtHandler.SignAsync(claim switch
        {
            "exp" => new JwtClaims(expiresAt: date),
            "nbf" => new JwtClaims(notBefore: date),
            _ => new JwtClaims(issuedAt: date),
        }, Key.Signer);
        DateTimeOffset now = new(2026, 12, 18, 12, 0, 0, new TimeSpan(5, 30, 0));

        JwtVerificationResult result = JwtHandler.Verify(
            jwt, _ => Key.PublicJwk, new JwtValidationOptions { CurrentTime = now, ClockSkew = TimeSpan.FromSeconds(60) });

        string description = $"{claim} at {claimHourUtc}:00Z, now 12:00+05:30";
        if (expectedCode is null)
        {
            result.IsValid.Should().BeTrue($"{description}: {string.Join("; ", result.Errors)}");
        }
        else
        {
            result.Errors.Should().ContainSingle(description).Which.Should().StartWith(expectedCode + ":", description);
        }
    }

    /// <summary>The documented comparison in 128-bit ticks, which cannot overflow.</summary>
    private static bool Fails(string claim, DateTimeOffset date, DateTimeOffset now, TimeSpan skew) => claim == "exp"
        ? (Int128)now.UtcTicks - date.UtcTicks > skew.Ticks
        : (Int128)date.UtcTicks - now.UtcTicks > skew.Ticks;
}
