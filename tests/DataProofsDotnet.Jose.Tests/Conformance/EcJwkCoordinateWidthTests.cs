using System.Text.Json.Nodes;
using DataProofsDotnet.Jose.Encryption;
using DataProofsDotnet.Jose.Jwt;
using DataProofsDotnet.Jose.SdJwt;
using DataProofsDotnet.Jose.Signing;
using FluentAssertions;
using NetCrypto;
using Xunit;

namespace DataProofsDotnet.Jose.Tests.Conformance;

/// <summary>
/// Issue #101: since NetCrypto 2.0.0, an EC JWK coordinate must be the curve's full width
/// (RFC 7518 §6.2.1.2–3: <c>x</c> and <c>y</c> "MUST be the full size of a coordinate for the
/// curve"). Jose converts a public JWK to key bytes only through
/// <see cref="JwkConversion.ExtractPublicKey"/>, so each consumer path below refuses the key under its
/// own error contract. NetCrypto 1.9.1 read a coordinate written without its leading zero bytes as
/// the same value: the refusals fail on 1.9.1 and pass on 2.0.0; the full-width cases are positive
/// controls.
/// </summary>
public sealed class EcJwkCoordinateWidthTests
{
    // The P-256 key with private scalar 379; its JWK x starts with 0x00.
    private const string X = "AFVDiUrz0A7X10Cr29dclrBod7eH219w7qeLkKjXwAo";
    private const string Y = "u0yFo9jqKe-q-iRAaRLdhNWxTcMr9lbvbGvVil2UP5I";
    private const string Kid = "did:example:issuer#p256-leading-zero";

    private static Jwk FullWidth() => new() { Kty = "EC", Crv = "P-256", X = X, Y = Y, Kid = Kid };

    private static Jwk TrimmedX() => new() { Kty = "EC", Crv = "P-256", X = Base64Url.Encode(Base64Url.Decode(X)[1..]), Y = Y, Kid = Kid };

    private static JwsSigner Signer(KeyPair key) => new(new KeyPairSigner(key, new DefaultCryptoProvider()), Kid);

    private static KeyPair SigningKey()
    {
        var scalar = new byte[32];
        scalar[^2] = 0x01;
        scalar[^1] = 0x7B; // 379
        return new DefaultKeyGenerator().FromPrivateKey(KeyType.P256, scalar);
    }

    [Fact]
    public void TheFixture_IsTheSigningKeyWithALeadingZeroX()
    {
        using var key = SigningKey();
        var jwk = JwkConversion.ToPublicJwk(KeyType.P256, key.PublicKey);

        jwk.X.Should().Be(X);
        jwk.Y.Should().Be(Y);
        Base64Url.Decode(X)[0].Should().Be(0);
    }

    [Fact]
    public void ExtractPublicKey_TakesTheFullWidthJwk()
    {
        using var key = SigningKey();

        var (keyType, publicKey) = JwkConversion.ExtractPublicKey(FullWidth());

        keyType.Should().Be(KeyType.P256);
        publicKey.Should().Equal(key.PublicKey);
    }

    [Fact]
    public void ExtractPublicKey_RefusesAnXWithoutItsLeadingZeroByte()
        => FluentActions.Invoking(() => JwkConversion.ExtractPublicKey(TrimmedX()))
            .Should().Throw<ArgumentException>();

    [Fact]
    public void ToMultikey_RefusesAnXWithoutItsLeadingZeroByte()
        => FluentActions.Invoking(() => JwkConversion.ToMultikey(TrimmedX()))
            .Should().ThrowExactly<MalformedJoseException>();

    [Fact]
    public async Task AJws_VerifiesUnderTheFullWidthJwk_AndNotUnderTheTrimmedOne()
    {
        using var key = SigningKey();
        var signer = new JwsSigner(new KeyPairSigner(key, new DefaultCryptoProvider()), Kid);
        var compact = await JwsBuilder.BuildCompactAsync(Encoding.UTF8.GetBytes("""{"sub":"issue-101"}"""), signer);
        var crypto = new JoseCryptoProvider();

        JwsParser.ParseCompact(compact, _ => FullWidth(), crypto).SignatureAlgorithm.Should().Be(JoseAlgorithms.ES256);
        FluentActions.Invoking(() => JwsParser.ParseCompact(compact, _ => TrimmedX(), crypto))
            .Should().ThrowExactly<JoseCryptoException>();
    }

    [Fact]
    public async Task AJwt_DoesNotVerifyUnderTheTrimmedJwk()
    {
        using var key = SigningKey();
        var jwt = await JwtHandler.SignAsync(new JwtClaims(issuer: "did:example:issuer"), Signer(key));

        JwtHandler.Verify(jwt, _ => FullWidth()).IsValid.Should().BeTrue();
        var result = JwtHandler.Verify(jwt, _ => TrimmedX());
        result.IsValid.Should().BeFalse();
        result.Errors.Should().ContainSingle().Which.Should().StartWith("SIGNATURE_INVALID");
    }

    [Fact]
    public async Task AVcJoseCredential_DoesNotVerifyUnderTheTrimmedJwk()
    {
        using var key = SigningKey();
        var envelope = await VcJose.EnvelopeCredentialAsync(Encoding.UTF8.GetBytes(
            """{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"issuer":"did:example:issuer","credentialSubject":{"id":"did:example:subject"}}"""),
            Signer(key));

        VcJose.VerifyCredential(envelope, _ => FullWidth()).Should().NotBeEmpty();
        FluentActions.Invoking(() => VcJose.VerifyCredential(envelope, _ => TrimmedX()))
            .Should().ThrowExactly<JoseCryptoException>();
    }

    [Fact]
    public async Task AnSdJwt_ReportsTheTrimmedIssuerKeyAsInvalid()
    {
        using var key = SigningKey();
        var issued = await SdJwtIssuer.IssueAsync(
            new JsonObject { ["iss"] = "did:example:issuer", ["given_name"] = "Alice" },
            new DisclosureFrame().Disclose("given_name"), Signer(key));

        SdJwtVerifier.Verify(issued.Issuance, _ => FullWidth()).IsValid.Should().BeTrue();
        var result = SdJwtVerifier.Verify(issued.Issuance, _ => TrimmedX());
        result.IsValid.Should().BeFalse();
        result.Errors.Should().Contain(e => e.StartsWith("ISSUER_KEY_INVALID"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnSdJwtKeyBinding_ReportsATrimmedConfirmationKeyAsInvalid(bool trimmed)
    {
        using var holder = SigningKey();
        using var issuerKey = new DefaultKeyGenerator().Generate(KeyType.Ed25519);
        var issuerJwk = JwkConversion.ToPublicJwk(KeyType.Ed25519, issuerKey.PublicKey);
        var issued = await SdJwtIssuer.IssueAsync(
            new JsonObject { ["iss"] = "did:example:issuer", ["given_name"] = "Alice" },
            new DisclosureFrame().Disclose("given_name"),
            new JwsSigner(new KeyPairSigner(issuerKey, new DefaultCryptoProvider()), "did:example:issuer#ed"),
            new SdJwtIssuerOptions { HolderConfirmationKey = trimmed ? TrimmedX() : FullWidth() });
        var presentation = await SdJwtHolder.CreatePresentationWithKeyBindingAsync(
            issued.Issuance, issued.Disclosures.Select(d => d.Encoded), Signer(holder), "https://verifier.example", "n-101");

        var result = SdJwtVerifier.Verify(presentation, _ => issuerJwk, new SdJwtVerificationOptions
        {
            RequireKeyBinding = true,
            ExpectedAudience = "https://verifier.example",
            ExpectedNonce = "n-101",
        });

        result.KeyBindingVerified.Should().Be(!trimmed);
        if (trimmed)
        {
            result.Errors.Should().Contain(e => e.StartsWith("KB_JWT_CNF_INVALID"));
        }
    }

    [Theory]
    [InlineData("ecdh-es")]
    [InlineData("ecdh-es-compact")]
    [InlineData("ecdh-1pu")]
    [InlineData("ecdh-1pu-async")]
    public async Task JweBuilder_RefusesATrimmedRecipientJwk(string builder)
    {
        var plaintext = Encoding.UTF8.GetBytes("issue 101");
        var crypto = new JoseCryptoProvider();
        using var sender = new DefaultKeyGenerator().Generate(KeyType.P256);
        var senderPrivate = JwkConversion.ToPrivateJwk(sender, "did:example:sender#p256");

        Task<string> Build(Jwk recipient) => builder switch
        {
            "ecdh-es" => Task.FromResult(JweBuilder.BuildEcdhEsA256Kw(plaintext, [recipient], "A256GCM", crypto)),
            "ecdh-es-compact" => Task.FromResult(JweBuilder.BuildCompactEcdhEsA256Kw(plaintext, recipient, "A256GCM", crypto)),
            "ecdh-1pu" => Task.FromResult(JweBuilder.BuildEcdh1PuA256Kw(
                plaintext, [recipient], senderPrivate, senderPrivate.Kid!, "A256CBC-HS512", crypto)),
            _ => JweBuilder.BuildEcdh1PuA256KwAsync(
                plaintext, [recipient], new RawEcdhKey("P-256", sender.PrivateKey, crypto), senderPrivate.Kid!,
                "A256CBC-HS512", crypto),
        };

        (await Build(FullWidth())).Should().NotBeNullOrEmpty();
        await FluentActions.Awaiting(() => Build(TrimmedX())).Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public void AnAuthcryptJwe_DoesNotDecryptUnderATrimmedSenderJwk()
    {
        using var sender = SigningKey();
        using var recipient = new DefaultKeyGenerator().Generate(KeyType.P256);
        var recipientPrivate = JwkConversion.ToPrivateJwk(recipient, "did:example:recipient#p256");
        var recipientPublic = JwkConversion.ToPublicJwk(KeyType.P256, recipient.PublicKey, "did:example:recipient#p256");
        var crypto = new JoseCryptoProvider();
        var packed = JweBuilder.BuildEcdh1PuA256Kw(
            Encoding.UTF8.GetBytes("issue 101"), [recipientPublic], JwkConversion.ToPrivateJwk(sender, Kid), Kid,
            "A256CBC-HS512", crypto);

        JweParser.Parse(packed, new OneRecipient(recipientPrivate), new OneSender(FullWidth()), crypto)
            .IsAuthenticated.Should().BeTrue();
        FluentActions.Invoking(() => JweParser.Parse(packed, new OneRecipient(recipientPrivate), new OneSender(TrimmedX()), crypto))
            .Should().ThrowExactly<JoseCryptoException>();
    }

    [Fact]
    public void AJwe_WhoseEpkIsTrimmed_IsRefusedAsMalformed()
    {
        // The epk is fresh per message, so an encoder that drops leading zero bytes trips this on
        // some messages, not on a fixed key. The JWE is assembled by hand (ECDH-ES+A256KW, A256GCM)
        // with the fixture key as the ephemeral key, so its epk x starts with 0x00 by construction.
        using var ephemeral = SigningKey();
        using var recipient = new DefaultKeyGenerator().Generate(KeyType.P256);
        var recipientPrivate = JwkConversion.ToPrivateJwk(recipient, "did:example:recipient#p256");
        var plaintext = Encoding.UTF8.GetBytes("issue 101 epk");
        var crypto = new JoseCryptoProvider();

        Encoding.UTF8.GetString(JweParser.ParseCompact(Assemble(X), recipientPrivate, null, crypto).Plaintext.ToArray())
            .Should().Be("issue 101 epk");
        var refused = FluentActions.Invoking(() => JweParser.ParseCompact(
                Assemble(Base64Url.Encode(Base64Url.Decode(X)[1..])), recipientPrivate, null, crypto))
            .Should().ThrowExactly<JoseCryptoException>().Which;
        refused.Message.Should().Be("JWE 'epk' JWK is malformed.");
        refused.InnerException.Should().BeOfType<ArgumentException>();

        string Assemble(string epkX)
        {
            var header = new JsonObject
            {
                ["alg"] = "ECDH-ES+A256KW",
                ["enc"] = "A256GCM",
                ["kid"] = recipientPrivate.Kid,
                ["epk"] = new JsonObject { ["kty"] = "EC", ["crv"] = "P-256", ["x"] = epkX, ["y"] = Y },
            };
            var protectedHeader = Base64Url.Encode(Encoding.UTF8.GetBytes(header.ToJsonString()));
            var z = new DefaultCryptoProvider().DeriveSharedSecret(KeyType.P256, ephemeral.PrivateKey, recipient.PublicKey);
            var kek = ConcatKdf.DeriveKey(z, Encoding.ASCII.GetBytes("ECDH-ES+A256KW"), [], [], [0, 0, 1, 0], [], 32);
            var cek = RandomNumberGenerator.GetBytes(32);
            var iv = RandomNumberGenerator.GetBytes(12);
            var (ciphertext, tag) = AesGcmCipher.Encrypt(cek, iv, plaintext, Encoding.ASCII.GetBytes(protectedHeader));
            return string.Join('.', protectedHeader, Base64Url.Encode(AesKeyWrap.Wrap(kek, cek)),
                Base64Url.Encode(iv), Base64Url.Encode(ciphertext), Base64Url.Encode(tag));
        }
    }

    private sealed class OneRecipient(Jwk key) : IJweRecipientKeyResolver
    {
        public Jwk? TryGet(string kid) => kid == key.Kid ? key : null;

        public IReadOnlyList<string> FindPresent(IEnumerable<string> kids) => kids.Where(k => k == key.Kid).ToList();
    }

    private sealed class OneSender(Jwk key) : IJweSenderKeyResolver
    {
        public Jwk? TryGet(string skid) => skid == key.Kid ? key : null;
    }
}
