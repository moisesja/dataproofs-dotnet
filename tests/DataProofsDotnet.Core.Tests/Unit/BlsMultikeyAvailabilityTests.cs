using System.Reflection;
using System.Runtime.Loader;
using DataProofsDotnet.Core.Tests.TestSupport;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

public sealed class BlsMultikeyAvailabilityTests
{
    [Fact]
    public void FromMultikey_ReportsUnavailableNativeBlsValidatorAsArgumentException()
    {
        var fixture = Fx.Json("w3c", "vc-di-bbs", "spec-examples", "bls12-381-g2-public-key-multikey.json");
        var multikey = fixture.GetProperty("publicKeyMultibase").GetString()!;

        // Keep the failed type initializer in a separate, collectible load context.
        var context = new MissingBlsLoadContext();
        try
        {
            var assembly = context.LoadFromAssemblyPath(typeof(PublicKeyMaterial).Assembly.Location);
            var type = assembly.GetType(typeof(PublicKeyMaterial).FullName!, throwOnError: true)!;
            var import = type.GetMethod(nameof(PublicKeyMaterial.FromMultikey), [typeof(string)])!;

            var invocation = Assert.Throws<TargetInvocationException>(() => import.Invoke(null, [multikey]));
            var failure = Assert.IsType<ArgumentException>(invocation.InnerException);
            Assert.Equal("publicKeyMultibase", failure.ParamName);
            Assert.Contains("native BLS public-key validator could not load", failure.Message);
            Assert.IsType<DllNotFoundException>(failure.GetBaseException());
        }
        finally
        {
            context.Unload();
        }
    }

    private sealed class MissingBlsLoadContext() : AssemblyLoadContext(isCollectible: true)
    {
        protected override Assembly? Load(AssemblyName assemblyName)
            => assemblyName.Name is "NetCrypto" or "Nethermind.Crypto.Bls"
                ? LoadFromAssemblyPath(Path.Combine(AppContext.BaseDirectory, $"{assemblyName.Name}.dll"))
                : null;

        protected override nint LoadUnmanagedDll(string unmanagedDllName)
            => throw new DllNotFoundException($"Native library '{unmanagedDllName}' is unavailable in this test.");
    }
}
