using NetCrypto;
using Xunit;

namespace DataProofsDotnet.ApiSurface.Tests;

public sealed class DependencySecurityTests
{
    [Fact]
    public void NetCrypto_RuntimeAssemblyMeetsSecurityFloor()
    {
        var minimumVersion = new Version(1, 9, 1, 0);
        var loadedVersion = typeof(ISigner).Assembly.GetName().Version;

        Assert.True(loadedVersion >= minimumVersion,
            $"Expected NetCrypto {minimumVersion} or later for the dependency security fixes. Loaded {loadedVersion}.");
    }
}
