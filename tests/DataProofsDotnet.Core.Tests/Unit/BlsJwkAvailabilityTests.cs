using System.Reflection;
using DataProofsDotnet.Core.Tests.TestSupport;
using DataProofsDotnet.Tests.Shared;
using Microsoft.IdentityModel.Tokens;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Core.Tests.Unit;

public sealed class BlsJwkAvailabilityTests
{
    [Theory]
    [InlineData(typeof(DllNotFoundException), KeyType.Bls12381G1)]
    [InlineData(typeof(DllNotFoundException), KeyType.Bls12381G2)]
    [InlineData(typeof(EntryPointNotFoundException), KeyType.Bls12381G2)]
    [InlineData(typeof(BadImageFormatException), KeyType.Bls12381G2)]
    [InlineData(typeof(PlatformNotSupportedException), KeyType.Bls12381G2)]
    public void FromJsonWebKey_ReportsUnavailableNativeBlsValidatorAsHostFailure(Type causeType, KeyType keyType)
    {
        var loadFailure = (Exception)Activator.CreateInstance(causeType, "Native BLS loading failed.")!;
        using var context = new BlsImportLoadContext(loadFailure);
        var failure = AssertUnavailableBlsValidator(context, ValidBlsJwk(keyType));
        Assert.Same(loadFailure, failure.GetBaseException());
    }

    [Fact]
    public void FromJsonWebKey_ReportsADuplicateBindingResolverAsNativeUnavailability()
    {
        using var context = new BlsImportLoadContext();
        context.RegisterHostResolver();

        var failure = AssertUnavailableBlsValidator(context, ValidBlsJwk(KeyType.Bls12381G2));

        Assert.IsType<InvalidOperationException>(failure.GetBaseException());
    }

    [Fact]
    public void FromJsonWebKey_ImportsEd25519WhenNativeBlsCannotLoad()
    {
        var expected = Fx.SeedKey(0x31, KeyType.Ed25519).PublicKey;
        var jwk = JwkConverter.ToPublicJwk(KeyType.Ed25519, expected);
        using var context = new BlsImportLoadContext(new DllNotFoundException());
        var type = context.LoadType(typeof(PublicKeyMaterial));
        var import = type.GetMethod(nameof(PublicKeyMaterial.FromJsonWebKey), [typeof(JsonWebKey)])!;

        var material = import.Invoke(null, [jwk]);
        var keyBytes = (ReadOnlyMemory<byte>)type.GetProperty(nameof(PublicKeyMaterial.KeyBytes))!.GetValue(material)!;

        Assert.Equal(expected, keyBytes.ToArray());
    }

    [Fact]
    public void NativeAvailabilityPredicate_MatchesDirectLinkageFailureAndRejectsUnrelatedFaults()
    {
        // The import paths normally reach this classifier through the binding's type initializer.
        // Check the direct form here without changing the native binding.
        var predicate = NativeAvailabilityPredicate();

        Assert.True(predicate(new EntryPointNotFoundException()));
        Assert.False(predicate(new InvalidOperationException()));
        Assert.False(predicate(new TypeInitializationException("Nethermind.Crypto.Bls", new ArgumentException())));
    }

    [Theory]
    [InlineData("P1Affine", "Nethermind.Crypto.Bls")]
    [InlineData("", "")]
    public void NativeAvailabilityPredicate_MatchesWrappedResolverFailureWithOrWithoutTypeNames(
        string outerTypeName, string innerTypeName)
    {
        var failure = new TypeInitializationException(outerTypeName,
            new TypeInitializationException(innerTypeName, new InvalidOperationException()));

        Assert.True(NativeAvailabilityPredicate()(failure));
    }

    private static Func<Exception, bool> NativeAvailabilityPredicate()
    {
        var classify = typeof(PublicKeyMaterial)
            .GetMethod("IsBlsValidatorUnavailable", BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(classify);
        return classify.CreateDelegate<Func<Exception, bool>>();
    }

    private static JsonWebKey ValidBlsJwk(KeyType keyType)
        => JwkConverter.ToPublicJwk(keyType, PublicKeyMaterialTests.BlsFixtureKey(keyType));

    private static Exception AssertUnavailableBlsValidator(BlsImportLoadContext context, JsonWebKey jwk)
    {
        var type = context.LoadType(typeof(PublicKeyMaterial));
        var import = type.GetMethod(nameof(PublicKeyMaterial.FromJsonWebKey), [typeof(JsonWebKey)])!;
        var invocation = Assert.Throws<TargetInvocationException>(() => import.Invoke(null, [jwk]));

        var failure = Assert.IsAssignableFrom<Exception>(invocation.InnerException);
        Assert.Equal(context.LoadType(typeof(BlsPublicKeyValidationUnavailableException)), failure.GetType());
        Assert.Contains("native BLS public-key validator could not load", failure.Message);
        return failure;
    }
}
