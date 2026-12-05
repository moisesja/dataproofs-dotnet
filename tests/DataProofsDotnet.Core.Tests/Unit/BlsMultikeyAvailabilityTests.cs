using System.Reflection;
using DataProofsDotnet.Tests.Shared;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

public sealed class BlsMultikeyAvailabilityTests
{
    [Theory]
    [InlineData(typeof(DllNotFoundException))]
    [InlineData(typeof(EntryPointNotFoundException))]
    [InlineData(typeof(BadImageFormatException))]
    [InlineData(typeof(PlatformNotSupportedException))]
    public void FromRawAndFromMultikey_ReportUnavailableNativeBlsValidatorAsHostFailure(Type causeType)
    {
        var loadFailure = (Exception)Activator.CreateInstance(causeType, "Native BLS loading failed.")!;
        using var context = new BlsImportLoadContext(loadFailure);
        var keyBytes = PublicKeyMaterialTests.BlsFixtureKey(KeyType.Bls12381G2);

        Assert.Same(loadFailure, AssertUnavailableRaw(context, keyBytes).GetBaseException());
        Assert.Same(loadFailure, AssertUnavailableMultikey(context, keyBytes).GetBaseException());
    }

    [Fact]
    public void FromRawAndFromMultikey_ReportADuplicateBindingResolverAsNativeUnavailability()
    {
        using var context = new BlsImportLoadContext();
        context.RegisterHostResolver();
        var keyBytes = PublicKeyMaterialTests.BlsFixtureKey(KeyType.Bls12381G2);

        Assert.IsType<InvalidOperationException>(AssertUnavailableRaw(context, keyBytes).GetBaseException());
        Assert.IsType<InvalidOperationException>(AssertUnavailableMultikey(context, keyBytes).GetBaseException());
    }

    private static Exception AssertUnavailableRaw(BlsImportLoadContext context, byte[] keyBytes)
    {
        // MethodInfo.Invoke cannot box ReadOnlySpan<byte>. Load this byte[] shim into
        // the same context so the actual FromRaw call uses the isolated provider.
        var testType = context.LoadType(typeof(BlsMultikeyAvailabilityTests));
        var import = testType.GetMethod(nameof(ImportRaw), BindingFlags.NonPublic | BindingFlags.Static)!;
        return AssertUnavailable(context, import, keyBytes);
    }

    private static Exception AssertUnavailableMultikey(BlsImportLoadContext context, byte[] keyBytes)
    {
        var multikey = Multikey.Encode(KeyType.Bls12381G2.GetMulticodec(), keyBytes);
        var type = context.LoadType(typeof(PublicKeyMaterial));
        var import = type.GetMethod(nameof(PublicKeyMaterial.FromMultikey), [typeof(string)])!;
        return AssertUnavailable(context, import, multikey);
    }

    private static Exception AssertUnavailable(BlsImportLoadContext context, MethodInfo import, object input)
    {
        var invocation = Assert.Throws<TargetInvocationException>(() => import.Invoke(null, [input]));

        var failure = Assert.IsAssignableFrom<Exception>(invocation.InnerException);
        Assert.Equal(context.LoadType(typeof(BlsPublicKeyValidationUnavailableException)), failure.GetType());
        Assert.Contains("native BLS public-key validator could not load", failure.Message);
        return failure;
    }

    private static PublicKeyMaterial ImportRaw(byte[] keyBytes)
        => PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, keyBytes);
}
