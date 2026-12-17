using System.Formats.Cbor;
using System.Text;
using System.Text.Json.Nodes;
using DataProofsDotnet.Cose.Tests.TestSupport;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Cose.Tests;

/// <summary>
/// Issue #101: a NetCrypto 2.0.0 store signer refuses signing input longer than the
/// <see cref="KeyStoreCapability.MaxInputBytes"/> its store advertises for the key's Sign capability,
/// with <see cref="ArgumentException"/> naming <c>data</c>. For COSE_Sign1 the signing input is the
/// Sig_structure (RFC 9052 §4.4): the protected header, the external AAD and the payload, with their
/// CBOR framing. Each test below signs a Sig_structure of exactly the bound and is refused one payload
/// (or external AAD) byte later, with the signer's exception unchanged. NetCrypto 1.9.1's <c>KeyStoreSigner</c> over <c>InMemoryKeyStore</c> had no
/// such bound; these tests use the 2.0.0 key-store API and do not compile against 1.9.1.
/// </summary>
public sealed class KeyStoreSignerInputBoundTests
{
    [Fact]
    public async Task CoseSign1SignAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicKey, bound) = await StoreSignerAsync(store, "cose-key");
        var options = new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa };

        await AssertSigStructureBoundAsync(bound, publicKey, filler => CoseSign1.SignAsync(Filler(filler), signer, options));

        // The framing counts: a payload of exactly the bound is refused.
        var exact = () => CoseSign1.SignAsync(new byte[bound], signer, options);
        (await exact.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
    }

    [Fact]
    public async Task CoseSign1SignAsync_CountsTheExternalAadAgainstAStoreSignersInputBound()
    {
        // The external AAD is in the Sig_structure, so a 10-byte payload reaches the bound when the
        // external AAD is long enough.
        using var store = NewStore();
        var (signer, publicKey, bound) = await StoreSignerAsync(store, "cose-key");
        byte[] payload = Filler(10);
        Task<byte[]> SignWithAad(int aadLength) => CoseSign1.SignAsync(
            payload, signer, new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa, ExternalData = Filler(aadLength) });

        // A probe measures the framing; above 65,535 bytes the AAD's CBOR length header is 5 bytes.
        const int probeAad = 70_000;
        int framing = SigStructureLength(CoseSign1.Decode(await SignWithAad(probeAad)), Filler(probeAad)) - probeAad;

        byte[] fitting = await SignWithAad(bound - framing);
        SigStructureLength(CoseSign1.Decode(fitting), Filler(bound - framing)).Should().Be(bound);
        CoseSign1.Verify(
            fitting, KeyType.Ed25519, publicKey, new CoseSign1VerifyOptions { ExternalData = Filler(bound - framing) })
            .Verified.Should().BeTrue();

        var act = () => SignWithAad(bound - framing + 1);
        (await act.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
    }

    [Fact]
    public async Task CwtSignAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicKey, bound) = await StoreSignerAsync(store, "cwt-key");

        // The claims set is the payload; the subject carries the filler.
        await AssertSigStructureBoundAsync(bound, publicKey, filler => Cwt.SignAsync(
            new CwtClaims { Issuer = "did:example:issuer", Subject = Encoding.ASCII.GetString(Filler(filler)) },
            signer,
            new CwtSignOptions { Algorithm = CoseAlgorithm.EdDsa }));
    }

    [Fact]
    public async Task VcCoseEnvelopeCredentialAsync_IsRefusedByAStoreSignerOverItsInputBound()
    {
        using var store = NewStore();
        var (signer, publicKey, bound) = await StoreSignerAsync(store, "vc-key");

        await AssertSigStructureBoundAsync(bound, publicKey, filler => VcCose.EnvelopeCredentialAsync(
            Encoding.UTF8.GetBytes(new JsonObject
            {
                ["@context"] = new JsonArray("https://www.w3.org/ns/credentials/v2"),
                ["type"] = new JsonArray("VerifiableCredential"),
                ["issuer"] = "did:example:issuer",
                ["credentialSubject"] = new JsonObject
                {
                    ["id"] = "did:example:subject",
                    ["note"] = Encoding.ASCII.GetString(Filler(filler)),
                },
            }.ToJsonString()),
            signer,
            CoseAlgorithm.EdDsa));
    }

    private static CapableInMemoryKeyStore NewStore() => new(TestCose.KeyGenerator, TestCose.Crypto);

    // An Ed25519 key generated in the store, its store signer, its public key, and the MaxInputBytes
    // the store advertises for the key's Sign capability.
    private static async Task<(ISigner Signer, byte[] PublicKey, int Bound)> StoreSignerAsync(ICapableKeyStore store, string alias)
    {
        StoredKeyInfo info = (await store.GenerateAsync(
            new KeyGenerateRequest(new KeyOperationId(Guid.NewGuid().ToString()), alias, KeyType.Ed25519))).Info;
        ISigner signer = await store.CreateSignerAsync(alias, info.InstanceId, KeyStoreAlgorithms.Ed25519);
        KeyStoreCapability? capability = (await store.GetCapabilitiesAsync())
            .Find(KeyType.Ed25519, KeyStoreOperation.Sign, KeyStoreAlgorithms.Ed25519);
        capability.Should().NotBeNull();
        return (signer, info.PublicKey, capability!.MaxInputBytes);
    }

    /// <summary>
    /// Drives one COSE_Sign1-producing API at a store signer's input bound. <paramref name="sign"/>
    /// signs with a filler of the given length in the payload and returns the encoded message.
    /// </summary>
    private static async Task AssertSigStructureBoundAsync(int bound, byte[] publicKey, Func<int, Task<byte[]>> sign)
    {
        // A probe measures the Sig_structure bytes around the filler. Above 65,535 bytes the payload's
        // CBOR length header (and a text string's inside it) is 5 bytes up to 2^32, so near the bound
        // every filler character adds exactly one Sig_structure byte.
        const int probeFiller = 70_000;
        int framing = SigStructureLength(CoseSign1.Decode(await sign(probeFiller))) - probeFiller;

        byte[] fitting = await sign(bound - framing);
        SigStructureLength(CoseSign1.Decode(fitting)).Should().Be(bound);
        CoseSign1.Verify(fitting, KeyType.Ed25519, publicKey).Verified.Should().BeTrue();

        var act = () => sign(bound - framing + 1);
        (await act.Should().ThrowExactlyAsync<ArgumentException>()).Which.ParamName.Should().Be("data");
    }

    // RFC 9052 §4.4: Sig_structure = ["Signature1", body_protected, external_aad, payload].
    private static int SigStructureLength(CoseSign1Message message, byte[]? externalAad = null)
    {
        var writer = new CborWriter();
        writer.WriteStartArray(4);
        writer.WriteTextString("Signature1");
        writer.WriteByteString(message.EncodedProtectedHeaders.Span);
        writer.WriteByteString(externalAad ?? []);
        writer.WriteByteString(message.Payload!.Value.Span);
        writer.WriteEndArray();
        return writer.BytesWritten;
    }

    private static byte[] Filler(int length) => Enumerable.Repeat((byte)'a', length).ToArray();
}
