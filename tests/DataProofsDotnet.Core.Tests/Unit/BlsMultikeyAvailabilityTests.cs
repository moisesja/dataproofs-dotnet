using System.Reflection;
using DataProofsDotnet.Core.Tests.TestSupport;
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
    public void FromRawAndFromMultikey_ReportUnavailableNativeBlsValidatorAsArgumentException(Type causeType)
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

    private static ArgumentException AssertUnavailableRaw(BlsImportLoadContext context, byte[] keyBytes)
    {
        // MethodInfo.Invoke cannot box ReadOnlySpan<byte>. Load this byte[] shim into
        // the same context so the actual FromRaw call uses the isolated provider.
        var testType = context.LoadType(typeof(BlsMultikeyAvailabilityTests));
        var import = testType.GetMethod(nameof(ImportRaw), BindingFlags.NonPublic | BindingFlags.Static)!;
        return AssertUnavailable(import, keyBytes, "keyBytes");
    }

    private static ArgumentException AssertUnavailableMultikey(BlsImportLoadContext context, byte[] keyBytes)
    {
        var multikey = Multikey.Encode(KeyType.Bls12381G2.GetMulticodec(), keyBytes);
        var type = context.LoadType(typeof(PublicKeyMaterial));
        var import = type.GetMethod(nameof(PublicKeyMaterial.FromMultikey), [typeof(string)])!;
        return AssertUnavailable(import, multikey, "publicKeyMultibase");
    }

    private static ArgumentException AssertUnavailable(MethodInfo import, object input, string parameterName)
    {
        var invocation = Assert.Throws<TargetInvocationException>(() => import.Invoke(null, [input]));

        var failure = Assert.IsType<ArgumentException>(invocation.InnerException);
        Assert.Equal(parameterName, failure.ParamName);
        Assert.Contains("native BLS public-key validator could not load", failure.Message);
        return failure;
    }

    private static PublicKeyMaterial ImportRaw(byte[] keyBytes)
        => PublicKeyMaterial.FromRaw(KeyType.Bls12381G2, keyBytes);
}
