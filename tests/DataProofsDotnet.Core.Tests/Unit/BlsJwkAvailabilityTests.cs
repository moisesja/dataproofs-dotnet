using System.Reflection;
using System.Runtime.Loader;
using DataProofsDotnet.Core.Tests.TestSupport;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

public sealed class BlsJwkAvailabilityTests
{
    [Theory]
    [InlineData(typeof(DllNotFoundException))]
    [InlineData(typeof(EntryPointNotFoundException))]
    [InlineData(typeof(BadImageFormatException))]
    [InlineData(typeof(PlatformNotSupportedException))]
    public void FromJsonWebKey_ReportsUnavailableNativeBlsValidatorAsArgumentException(Type causeType)
    {
        var fixture = Fx.Json("w3c", "vc-di-bbs", "TestVectors", "BBSKeyMaterial.json");
        var jwk = new JsonWebKey
        {
            Kty = "OKP",
            Crv = "BLS12381G2",
            X = Base64UrlEncoder.Encode(
                Convert.FromHexString(fixture.GetProperty("publicKeyHex").GetString()!)),
        };

        // Load separate copies of the importing assemblies so the failed type initializer
        // stays in this test's collectible context.
        var loadFailure = (Exception)Activator.CreateInstance(causeType, "Native BLS loading failed.")!;
        var context = new MissingBlsLoadContext(loadFailure);
        try
        {
            var assembly = context.LoadFromAssemblyPath(typeof(PublicKeyMaterial).Assembly.Location);
            var type = assembly.GetType(typeof(PublicKeyMaterial).FullName!, throwOnError: true)!;
            var import = type.GetMethod(nameof(PublicKeyMaterial.FromJsonWebKey), [typeof(JsonWebKey)])!;

            var invocation = Assert.Throws<TargetInvocationException>(() => import.Invoke(null, [jwk]));
            var failure = Assert.IsType<ArgumentException>(invocation.InnerException);
            Assert.Equal("publicKeyJwk", failure.ParamName);
            Assert.Contains("native BLS public-key validator could not load", failure.Message);
            Assert.Same(loadFailure, failure.GetBaseException());
        }
        finally
        {
            context.Unload();
        }
    }

    private sealed class MissingBlsLoadContext(Exception loadFailure) : AssemblyLoadContext(isCollectible: true)
    {
        protected override Assembly? Load(AssemblyName assemblyName)
            => assemblyName.Name is "NetCrypto" or "Nethermind.Crypto.Bls"
                ? LoadFromAssemblyPath(Path.Combine(AppContext.BaseDirectory, $"{assemblyName.Name}.dll"))
                : null;

        protected override nint LoadUnmanagedDll(string unmanagedDllName)
            => throw loadFailure;
    }
}
