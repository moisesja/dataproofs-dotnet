using DataProofsDotnet.Cose.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Cose.Tests;

/// <summary>
/// AC-4 creation round-trips for every v1 algorithm (FR-19: EdDSA -8, ES256 -7, ES384 -35,
/// ES256K -47), including the ES256K coverage that the cose-wg corpus cannot provide (the
/// upstream repository carries no secp256k1 vectors at the pinned commit — see PROVENANCE.md).
/// Also exercises detached payloads, external AAD, tag emission control, key-store-backed
/// signing (the AC-8 posture), and Ed25519 output determinism (NFR-5).
/// </summary>
public sealed class CoseSign1RoundTripTests
{
    private static readonly byte[] Payload = "Round-trip payload."u8.ToArray();

    public static TheoryData<CoseAlgorithm, KeyType> Algorithms => new()
    {
        { CoseAlgorithm.EdDsa, KeyType.Ed25519 },
        { CoseAlgorithm.ES256, KeyType.P256 },
        { CoseAlgorithm.ES384, KeyType.P384 },
        { CoseAlgorithm.ES256K, KeyType.Secp256k1 },
    };

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task SignThenVerifyRoundTrips(CoseAlgorithm algorithm, KeyType keyType)
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(keyType);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        byte[] encoded = await CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = algorithm, KeyId = "key-1"u8.ToArray() });

        CoseSign1VerificationResult result = CoseSign1.Verify(encoded, keyType, keyPair.PublicKey);

        result.Verified.Should().BeTrue(result.Failure?.Message);
        result.Message!.Algorithm.Should().Be(algorithm);
        result.Message.IsTagged.Should().BeTrue("tag 18 is emitted by default");
        result.Message.KeyId!.Value.ToArray().Should().Equal("key-1"u8.ToArray());
        result.Message.Payload!.Value.ToArray().Should().Equal(Payload);
        result.Message.Signature.Length.Should().Be(
            algorithm == CoseAlgorithm.ES384 ? 96 : 64,
            "COSE signatures are fixed-width R‖S (RFC 9053)");
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task TamperedPayloadFailsVerification(CoseAlgorithm algorithm, KeyType keyType)
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(keyType);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] encoded = await CoseSign1.SignAsync(Payload, signer, new CoseSign1SignOptions { Algorithm = algorithm });

        // The signature byte string closes the message: 0x58 <len> <sig>. The byte immediately
        // before that framing is the last payload byte — flip it.
        int signatureLength = algorithm == CoseAlgorithm.ES384 ? 96 : 64;
        byte[] tampered = TestCose.FlipByte(encoded, encoded.Length - signatureLength - 2 - 1);

        CoseSign1VerificationResult result = CoseSign1.Verify(tampered, keyType, keyPair.PublicKey);
        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidSignature);
    }

    [Theory]
    [MemberData(nameof(Algorithms))]
    public async Task WrongKeyFailsVerification(CoseAlgorithm algorithm, KeyType keyType)
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(keyType);
        KeyPair otherKeyPair = TestCose.KeyGenerator.Generate(keyType);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] encoded = await CoseSign1.SignAsync(Payload, signer, new CoseSign1SignOptions { Algorithm = algorithm });

        CoseSign1VerificationResult result = CoseSign1.Verify(encoded, keyType, otherKeyPair.PublicKey);

        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidSignature);
    }

    [Theory]
    [InlineData("es256-der")]
    [InlineData("es256-p1363")]
    public async Task KeyStoreBackedSignerSuffices(string algorithm)
    {
        // FR-19/AC-8 posture: a signer backed by a non-exporting ICapableKeyStore must be
        // sufficient for the NIST curves, whether the store's algorithm returns DER (transcoded)
        // or fixed-width r||s (passed through).
        using var store = new CapableInMemoryKeyStore(TestCose.KeyGenerator, TestCose.Crypto);
        KeyMutationResult generated = await store.GenerateAsync(
            new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString()), "cose-key", KeyType.P256));
        StoredKeyInfo info = generated.Info;
        ISigner signer = await store.CreateSignerAsync("cose-key", info.InstanceId, new KeyStoreAlgorithmId(algorithm));

        byte[] encoded = await CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = CoseAlgorithm.ES256 });

        CoseSign1.Verify(encoded, KeyType.P256, info.PublicKey).Verified.Should().BeTrue();
    }

    [Fact]
    public async Task Ed25519OutputIsDeterministic()
    {
        // NFR-5: identical inputs + key + suite ⇒ byte-identical envelope (Ed25519 signing is
        // deterministic; ECDSA is inherently randomized and covered by round-trips instead).
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        var options = new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa, ContentType = "text/plain" };

        byte[] first = await CoseSign1.SignAsync(Payload, signer, options);
        byte[] second = await CoseSign1.SignAsync(Payload, signer, options);

        second.Should().Equal(first);
    }

    [Fact]
    public async Task UntaggedEmissionRoundTrips()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        byte[] encoded = await CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa, IncludeCoseSign1Tag = false });

        encoded[0].Should().Be(0x84, "an untagged COSE_Sign1 starts with the 4-element array header");
        CoseSign1VerificationResult result = CoseSign1.Verify(encoded, KeyType.Ed25519, keyPair.PublicKey);
        result.Verified.Should().BeTrue();
        result.Message!.IsTagged.Should().BeFalse();
        result.Message.KeyId.Should().BeNull("no kid was emitted — absence must surface as null, not empty");
    }

    // ----- detached payload (RFC 9052 §4.1: nil payload, supplied at verification) -----

    [Fact]
    public async Task DetachedPayloadRoundTrips()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.P256);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        byte[] encoded = await CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = CoseAlgorithm.ES256, DetachedPayload = true });

        CoseSign1.Decode(encoded).Payload.Should().BeNull("the payload travels detached");

        CoseSign1VerificationResult result = CoseSign1.Verify(
            encoded,
            KeyType.P256,
            keyPair.PublicKey,
            new CoseSign1VerifyOptions { DetachedPayload = Payload });
        result.Verified.Should().BeTrue();
    }

    [Fact]
    public async Task DetachedPayloadMissingAtVerificationFails()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.P256);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] encoded = await CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = CoseAlgorithm.ES256, DetachedPayload = true });

        CoseSign1VerificationResult result = CoseSign1.Verify(encoded, KeyType.P256, keyPair.PublicKey);

        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.PayloadMissing);
    }

    [Fact]
    public async Task WrongDetachedPayloadFails()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.P256);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] encoded = await CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = CoseAlgorithm.ES256, DetachedPayload = true });

        CoseSign1VerificationResult result = CoseSign1.Verify(
            encoded,
            KeyType.P256,
            keyPair.PublicKey,
            new CoseSign1VerifyOptions { DetachedPayload = "Different payload."u8.ToArray() });

        result.Verified.Should().BeFalse();
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidSignature);
    }

    /// <summary>
    /// The sender decides whether the payload is embedded, so a message that embeds one while the
    /// caller supplies a detached payload is input, not misconfiguration: verification returns a
    /// result (the same code as the opposite mismatch) and never verifies the embedded payload in
    /// place of the caller's, even when the two are byte-identical.
    /// </summary>
    /// <remarks>
    /// A <see langword="null"/> <c>byte[]</c> assigned to the option converts to an empty, non-null
    /// value (the implicit conversion to <see cref="ReadOnlyMemory{T}"/>), which counts as supplied.
    /// </remarks>
    [Theory]
    [InlineData("same bytes as the embedded payload")]
    [InlineData("different bytes")]
    [InlineData("a null byte array")]
    public async Task SupplyingDetachedPayloadForEmbeddedMessageFailsVerification(string detached)
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.P256);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] encoded = await CoseSign1.SignAsync(Payload, signer, new CoseSign1SignOptions { Algorithm = CoseAlgorithm.ES256 });
        byte[]? detachedPayload = detached switch
        {
            "same bytes as the embedded payload" => Payload,
            "different bytes" => "Different payload."u8.ToArray(),
            _ => null,
        };

        CoseSign1VerificationResult result = CoseSign1.Verify(
            encoded,
            KeyType.P256,
            keyPair.PublicKey,
            new CoseSign1VerifyOptions { DetachedPayload = detachedPayload });

        result.Verified.Should().BeFalse(detached);
        result.Failure!.Code.Should().Be(CoseVerificationErrorCode.PayloadMissing, detached);
        result.Failure.Message.Should().Contain("embedded");
        result.Message.Should().NotBeNull();
    }

    // ----- external AAD (RFC 9052 §4.4) -----

    [Fact]
    public async Task ExternalDataRoundTripsAndMismatchFails()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);
        byte[] aad = "external-authenticated-data"u8.ToArray();

        byte[] encoded = await CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa, ExternalData = aad });

        CoseSign1.Verify(encoded, KeyType.Ed25519, keyPair.PublicKey, new CoseSign1VerifyOptions { ExternalData = aad })
            .Verified.Should().BeTrue();

        CoseSign1.Verify(encoded, KeyType.Ed25519, keyPair.PublicKey)
            .Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidSignature, "omitting the AAD must fail");

        CoseSign1.Verify(
                encoded,
                KeyType.Ed25519,
                keyPair.PublicKey,
                new CoseSign1VerifyOptions { ExternalData = "different-aad"u8.ToArray() })
            .Failure!.Code.Should().Be(CoseVerificationErrorCode.InvalidSignature, "a different AAD must fail");
    }

    // ----- signing misconfiguration: exceptions, not results (FR-23) -----

    [Fact]
    public async Task AlgorithmKeyTypeMismatchAtSigningThrows()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        Func<Task> act = () => CoseSign1.SignAsync(Payload, signer, new CoseSign1SignOptions { Algorithm = CoseAlgorithm.ES256 });

        await act.Should().ThrowAsync<CoseException>();
    }

    [Fact]
    public async Task UndefinedAlgorithmValueThrows()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        Func<Task> act = () => CoseSign1.SignAsync(Payload, signer, new CoseSign1SignOptions { Algorithm = (CoseAlgorithm)(-999) });

        await act.Should().ThrowAsync<CoseException>();
    }

    [Fact]
    public async Task ContentTypeAndContentFormatAreMutuallyExclusive()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        Func<Task> act = () => CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions
            {
                Algorithm = CoseAlgorithm.EdDsa,
                ContentType = "application/json",
                ContentFormat = 50,
            });

        await act.Should().ThrowAsync<CoseException>();
    }

    [Fact]
    public async Task NegativeContentFormatThrows()
    {
        KeyPair keyPair = TestCose.KeyGenerator.Generate(KeyType.Ed25519);
        var signer = new KeyPairSigner(keyPair, TestCose.Crypto);

        Func<Task> act = () => CoseSign1.SignAsync(
            Payload,
            signer,
            new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa, ContentFormat = -1 });

        await act.Should().ThrowAsync<CoseException>();
    }
}
