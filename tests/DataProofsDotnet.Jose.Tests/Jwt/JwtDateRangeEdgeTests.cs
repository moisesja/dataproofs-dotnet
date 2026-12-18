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
                    foreach (string now in new[] { "2026", "MaxValue", "MinValue" })
                    {
                        foreach (string skew in new[] { "0", "60 s (default)", "-1 day", "TimeSpan.MaxValue" })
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
            _ => Now,
        };
        TimeSpan clockSkew = skew switch
        {
            "0" => TimeSpan.Zero,
            "-1 day" => TimeSpan.FromDays(-1),
            "TimeSpan.MaxValue" => TimeSpan.MaxValue,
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
    /// The boundary is unchanged: <c>exp</c> fails only when now is strictly after exp + skew, so a
    /// token whose exp plus the skew equals the current time is valid, also at the end of the range.
    /// </summary>
    [Theory]
    [InlineData("now equals exp + skew", 0, true)]
    [InlineData("now one tick after exp + skew", 1, false)]
    public async Task ExpBoundaryIsUnchangedAtTheEndOfTheRange(string description, long ticksAfter, bool expectValid)
    {
        DateTimeOffset exp = DateTimeOffset.FromUnixTimeSeconds(MaxSeconds - 60);
        string jwt = await JwtHandler.SignAsync(new JwtClaims(expiresAt: exp), Key.Signer);
        DateTimeOffset now = exp + TimeSpan.FromSeconds(60) + TimeSpan.FromTicks(ticksAfter);

        JwtVerificationResult result = JwtHandler.Verify(
            jwt, _ => Key.PublicJwk, new JwtValidationOptions { CurrentTime = now, ClockSkew = TimeSpan.FromSeconds(60) });

        result.IsValid.Should().Be(expectValid, description);
    }

    /// <summary>The documented comparison in 128-bit ticks, which cannot overflow.</summary>
    private static bool Fails(string claim, DateTimeOffset date, DateTimeOffset now, TimeSpan skew) => claim == "exp"
        ? (Int128)now.UtcTicks - date.UtcTicks > skew.Ticks
        : (Int128)date.UtcTicks - now.UtcTicks > skew.Ticks;
}
