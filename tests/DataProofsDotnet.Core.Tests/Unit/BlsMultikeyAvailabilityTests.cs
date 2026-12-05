using System.Reflection;
using DataProofsDotnet.Tests.Shared;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

public sealed class BlsMultikeyAvailabilityTests
{
    [Theory]
    [InlineData(typeof(DllNotFoundException), KeyType.Bls12381G1)]
    [InlineData(typeof(DllNotFoundException), KeyType.Bls12381G2)]
    [InlineData(typeof(EntryPointNotFoundException), KeyType.Bls12381G2)]
    [InlineData(typeof(BadImageFormatException), KeyType.Bls12381G2)]
    [InlineData(typeof(PlatformNotSupportedException), KeyType.Bls12381G2)]
    public void FromRawAndFromMultikey_ReportUnavailableNativeBlsValidatorAsHostFailure(Type causeType, KeyType keyType)
    {
        var loadFailure = (Exception)Activator.CreateInstance(causeType, "Native BLS loading failed.")!;
        using var context = new BlsImportLoadContext(loadFailure);
        var keyBytes = PublicKeyMaterialTests.BlsFixtureKey(keyType);

        Assert.Same(loadFailure, AssertUnavailableRaw(context, keyType, keyBytes).GetBaseException());
        Assert.Same(loadFailure, AssertUnavailableMultikey(context, keyType, keyBytes).GetBaseException());
    }

    [Theory]
    [InlineData(KeyType.Bls12381G1)]
    [InlineData(KeyType.Bls12381G2)]
    public void FromRawAndFromMultikey_ReportADuplicateBindingResolverAsNativeUnavailability(KeyType keyType)
    {
        using var context = new BlsImportLoadContext();
        context.RegisterHostResolver();
        var keyBytes = PublicKeyMaterialTests.BlsFixtureKey(keyType);

        Assert.IsType<InvalidOperationException>(AssertUnavailableRaw(context, keyType, keyBytes).GetBaseException());
        Assert.IsType<InvalidOperationException>(AssertUnavailableMultikey(context, keyType, keyBytes).GetBaseException());
    }

    private static Exception AssertUnavailableRaw(BlsImportLoadContext context, KeyType keyType, byte[] keyBytes)
    {
        // MethodInfo.Invoke cannot box ReadOnlySpan<byte>. Load this byte[] shim into
        // the same context so the actual FromRaw call uses the isolated provider.
        var testType = context.LoadType(typeof(BlsMultikeyAvailabilityTests));
        var import = testType.GetMethod(nameof(ImportRaw), BindingFlags.NonPublic | BindingFlags.Static)!;
        return AssertUnavailable(context, import, (int)keyType, keyBytes);
    }

    private static Exception AssertUnavailableMultikey(BlsImportLoadContext context, KeyType keyType, byte[] keyBytes)
    {
        var multikey = Multikey.Encode(keyType.GetMulticodec(), keyBytes);
        var type = context.LoadType(typeof(PublicKeyMaterial));
        var import = type.GetMethod(nameof(PublicKeyMaterial.FromMultikey), [typeof(string)])!;
        return AssertUnavailable(context, import, multikey);
    }

    private static Exception AssertUnavailable(BlsImportLoadContext context, MethodInfo import, params object[] arguments)
    {
        var invocation = Assert.Throws<TargetInvocationException>(() => import.Invoke(null, arguments));

        var failure = Assert.IsAssignableFrom<Exception>(invocation.InnerException);
        Assert.Equal(context.LoadType(typeof(BlsPublicKeyValidationUnavailableException)), failure.GetType());
        Assert.Contains("native BLS public-key validator could not load", failure.Message);
        return failure;
    }

    private static PublicKeyMaterial ImportRaw(int keyType, byte[] keyBytes)
        => PublicKeyMaterial.FromRaw((KeyType)keyType, keyBytes);
}
