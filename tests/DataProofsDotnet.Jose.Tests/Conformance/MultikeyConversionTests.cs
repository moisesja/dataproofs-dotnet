using FluentAssertions;
using NetCid;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Jose.Tests.Conformance;

public sealed class MultikeyConversionTests
{
    [Fact]
    public void FromMultikey_refuses_a_valid_bls_g1_key()
    {
        // Compressed BLS12-381 G1 base point BP1, also used by Core's validation tests.
        var publicKey = Convert.FromHexString(
            "97f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb");
        var multikey = Multikey.Encode(Multicodec.Bls12381G1Pub, publicKey);

        AssertBlsIsUnsupported(multikey);
    }

    [Fact]
    public void FromMultikey_refuses_a_valid_bls_g2_key()
    {
        using var fixture = Fixtures.LoadJson("w3c", "vc-di-bbs", "spec-examples", "bls12-381-g2-public-key-multikey.json");
        var multikey = fixture.RootElement.GetProperty("publicKeyMultibase").GetString()!;

        AssertBlsIsUnsupported(multikey);
    }

    [Theory]
    [InlineData(KeyType.P256)]
    [InlineData(KeyType.P384)]
    [InlineData(KeyType.P521)]
    [InlineData(KeyType.Secp256k1)]
    public void FromMultikey_reports_wrong_width_ec_keys_as_malformed(KeyType keyType)
    {
        var publicKey = new DefaultKeyGenerator().Generate(keyType).PublicKey;
        var payload = Multicodec.Prefix(keyType.GetMulticodec(), publicKey.AsSpan()[..^1]);
        var multikey = Multibase.Encode(payload, MultibaseEncoding.Base58Btc, includePrefix: true);

        FluentActions.Invoking(() => JwkConversion.FromMultikey(multikey))
            .Should().ThrowExactly<MalformedJoseException>().WithMessage("*not a valid publicKeyMultibase*");
    }

    [Fact]
    public void FromMultikey_preserves_argument_errors_for_missing_values()
    {
        FluentActions.Invoking(() => JwkConversion.FromMultikey(null!))
            .Should().ThrowExactly<ArgumentNullException>().WithParameterName("publicKeyMultibase");
        FluentActions.Invoking(() => JwkConversion.FromMultikey(string.Empty))
            .Should().ThrowExactly<ArgumentException>().WithParameterName("publicKeyMultibase");
    }

    private static void AssertBlsIsUnsupported(string multikey)
    {
        Multikey.TryDecode(multikey, out _, out _).Should().BeTrue();

        FluentActions.Invoking(() => JwkConversion.FromMultikey(multikey))
            .Should().ThrowExactly<MalformedJoseException>().WithMessage("*BLS12-381*PublicKeyMaterial*");
    }
}
