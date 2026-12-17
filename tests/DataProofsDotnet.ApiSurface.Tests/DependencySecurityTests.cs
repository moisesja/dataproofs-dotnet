using System.Formats.Cbor;
using System.Reflection;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.ApiSurface.Tests;

public sealed class DependencySecurityTests
{
    [Fact]
    public void NetCrypto_RuntimeAssemblyMeetsSecurityFloor()
    {
        // 2.0.0 (issue #101): requires Microsoft.Bcl.Cryptography >= 10.0.16 (GHSA-jhxf-6qff-p2jg,
        // CVE-2026-128145) and refuses EC JWK coordinates that are not full width. 1.9.1 (issue
        // #77) was the floor before.
        var minimumVersion = new Version(2, 0, 0, 0);
        var loadedVersion = typeof(ISigner).Assembly.GetName().Version;

        Assert.True(loadedVersion >= minimumVersion,
            $"Expected NetCrypto {minimumVersion} or later for the dependency security fixes. Loaded {loadedVersion}.");
    }

    [Fact]
    public void SystemFormatsCbor_RuntimeAssemblyMeetsSecurityFloor()
    {
        // GHSA-jhxf-6qff-p2jg (CVE-2026-128145, issue #101) covers 10.0.0-10.0.15 and 11.0.0. The
        // assembly version of every 11.0.x package is 11.0.0.0, so read the package version from
        // the informational version ("11.0.1+<commit>").
        var minimumVersion = new Version(11, 0, 1);
        var informational = typeof(CborReader).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()!.InformationalVersion;
        var loadedVersion = Version.Parse(informational.Split('+', '-')[0]);

        Assert.True(loadedVersion >= minimumVersion,
            $"Expected System.Formats.Cbor {minimumVersion} or later (GHSA-jhxf-6qff-p2jg). Loaded {informational}.");
    }
}
