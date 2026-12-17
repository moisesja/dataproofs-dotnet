using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using DataProofsDotnet;
using DataProofsDotnet.Cose;
using DataProofsDotnet.DataIntegrity;
using DataProofsDotnet.Jose;
using DataProofsDotnet.Jose.SdJwt;
using DataProofsDotnet.Jose.Signing;
using NetCrypto;

// ============================================================
// DataProofsDotnet Samples — KeyStore signing (no key surrender)
// ============================================================
// AC-8: a signer backed by a NON-EXPORTING key store is sufficient for EVERY signature-bearing
// artifact this library produces, within the signing-input bound its store advertises (step 0
// below). NetCrypto's ICapableKeyStore has no key-export method: its
// key-using operations take a request that names the key instance (SignAsync(KeySignRequest),
// CreateSignerAsync(alias, instanceId, algorithm), …), and the ISigner it hands back surfaces only
// the public key and SignAsync. So "no key surrender" is structural: there is nothing to export.
// (NetCrypto 2.0.0 removed the alias-only IKeyStore / InMemoryKeyStore layer this sample used
// before; CapableInMemoryKeyStore is its in-memory store, for tests and development.)
// This sample drives all four families from ONE store-backed signer, and the SD-JWT's Key Binding
// JWT from a second store key (the holder's):
//   * a Data Integrity proof (eddsa-jcs-2022),
//   * a compact JWS,
//   * an SD-JWT with a Key Binding JWT, and
//   * a COSE_Sign1.
//
// Constructed by hand (no DI package).

// The store holds the private key; we only ever ask it to sign or to mint an ISigner.
var keyGen = new DefaultKeyGenerator();
var crypto = new DefaultCryptoProvider();
using var keyStore = new CapableInMemoryKeyStore(keyGen, crypto);
ICapableKeyStore store = keyStore;

// Generating is a mutation. Mint one operation id for it and keep it: to retry this generation,
// send the same request under the same id, and the store returns the original result (Replayed is
// true) instead of creating a second key. A new id would be a new mutation, not a retry. The
// result's Info carries the key instance id that every later request names.
const string alias = "issuer-key";
var generateIssuerKey = new KeyOperationId(Guid.NewGuid().ToString());
var generateIssuerKeyRequest = new KeyGenerateRequest(generateIssuerKey, alias, KeyType.Ed25519);
KeyMutationResult generated = await store.GenerateAsync(generateIssuerKeyRequest);
StoredKeyInfo info = generated.Info;
ISigner signer = await store.CreateSignerAsync(alias, info.InstanceId, KeyStoreAlgorithms.Ed25519);

// ----------------------------------------------------------- 0. The signer's input bound
// A store signer refuses signing input longer than the MaxInputBytes its store advertises for the
// key's Sign capability, with ArgumentException (ParamName "data"). The JWS, JWT, SD-JWT (issuer JWT
// and KB-JWT), SD-JWT VC, VC-JOSE, COSE_Sign1, CWT and VC-COSE signing APIs let it reach the caller
// unchanged. The bound is the store's (CapableInMemoryKeyStore advertises 1 MiB; another store can
// advertise another), and it applies to the encoded signing input: for a JWS, BASE64URL(header) "."
// BASE64URL(payload), about 4/3 of the payload plus the header; for a COSE_Sign1, the Sig_structure,
// the protected header, external AAD and payload with their CBOR framing. The 2022/2019 Data
// Integrity suites, used in step 1, and the legacy suites' RDFC variant sign a fixed-size pair of
// hashes, so the document's size does not count against it; the legacy suites' JCS variant signs
// the canonical document, so it does.
KeyStoreCapability signCapability = (await store.GetCapabilitiesAsync())
    .Find(info.KeyType, KeyStoreOperation.Sign, KeyStoreAlgorithms.Ed25519)
    ?? throw new InvalidOperationException("The store does not advertise Ed25519 signing.");
int maxSigningInput = signCapability.MaxInputBytes;

Console.WriteLine("=== KeyStore-backed signing (one non-exporting signer, four artifact families) ===");
Console.WriteLine($"  stored key: alias={info.Alias}, type={info.KeyType}, public={info.MultibasePublicKey[..16]}...");
Console.WriteLine($"  the ICapableKeyStore interface exposes no key-export method");
Console.WriteLine($"  the ISigner surfaces only the public key ({signer.PublicKey.Length} bytes) + SignAsync");
Console.WriteLine($"  [0] signing-input bound   {maxSigningInput} bytes (this store's {signCapability.Algorithm} Sign capability)");
Console.WriteLine();

string multibase = info.MultibasePublicKey;
string vm = $"did:key:{multibase}#{multibase}";

// ----------------------------------------------------------- 1. Data Integrity proof
var pipeline = new DataIntegrityProofPipeline(CryptosuiteRegistry.CreateDefault());
JsonElement credential = JsonSerializer.Deserialize<JsonElement>(
    """
    {
      "@context": ["https://www.w3.org/ns/credentials/v2"],
      "type": ["VerifiableCredential"],
      "issuer": "did:example:issuer",
      "credentialSubject": { "id": "did:example:subject", "name": "Alice Example" }
    }
    """);

JsonElement secured = await pipeline.AddProofAsync(
    credential,
    new DataIntegrityProof
    {
        Cryptosuite = EddsaJcs2022Cryptosuite.CryptosuiteName,
        Created = "2026-01-02T00:00:00Z",
        VerificationMethod = vm,
        ProofPurpose = ProofPurposes.AssertionMethod,
    },
    signer);
PublicKeyMaterial diKey = PublicKeyMaterial.FromRaw(KeyType.Ed25519, info.PublicKey);
Console.WriteLine($"  [1] Data Integrity proof  verified: {pipeline.Verify(secured, diKey).Verified}");
Check(pipeline.Verify(secured, diKey).Verified, "store-signed Data Integrity proof verifies");

// ----------------------------------------------------------- 2. Compact JWS
// JwsSigner wraps the store-backed ISigner (plus a kid); the JWS layer never sees private bytes.
var jwsSigner = new JwsSigner(signer, vm);
var joseCrypto = new JoseCryptoProvider();
Jwk publicJwk = JwkConversion.ToPublicJwk(info.KeyType, info.PublicKey, vm);

byte[] jwsPayload = Encoding.UTF8.GetBytes("""{"hello":"jws"}""");
string compactJws = await JwsBuilder.BuildCompactAsync(jwsPayload, jwsSigner);
JwsParseResult jwsResult = JwsParser.ParseCompact(compactJws, _ => publicJwk, joseCrypto);
Console.WriteLine($"  [2] Compact JWS           verified: alg={jwsResult.SignatureAlgorithm}, kid={jwsResult.SignerKid[..16]}...");
Check(jwsResult.SignatureAlgorithm == JoseAlgorithms.EdDSA, "store-signed JWS reports EdDSA");
Check(jwsResult.PayloadBytes.AsSpan().SequenceEqual(jwsPayload), "store-signed JWS round-trips the payload");

// A payload of 3/4 of the bound is itself within it, but its base64url encoding alone fills the
// bound, so with the header the signing input is over it, and the signer refuses it.
byte[] oversizePayload = new byte[maxSigningInput / 4 * 3];
bool refused = false;
try
{
    await JwsBuilder.BuildCompactAsync(oversizePayload, jwsSigner);
}
catch (ArgumentException ex) when (ex.ParamName == "data")
{
    refused = true;
}
Console.WriteLine($"  [2] a {oversizePayload.Length}-byte JWS payload refused by the signer: {refused}");
Check(refused, "a JWS whose signing input is over the signer's bound is refused with ArgumentException naming data");

// ----------------------------------------------------------- 3. SD-JWT with Key Binding
// Both the issuer JWT and the holder's KB-JWT are signed through store-backed signers.
var generateHolderKey = new KeyOperationId(Guid.NewGuid().ToString());
StoredKeyInfo holderInfo = (await store.GenerateAsync(
    new KeyGenerateRequest(generateHolderKey, "holder-key", KeyType.Ed25519))).Info;
ISigner holderSigner = await store.CreateSignerAsync("holder-key", holderInfo.InstanceId, KeyStoreAlgorithms.Ed25519);
var holderJwsSigner = new JwsSigner(holderSigner, "did:example:holder#kb");
Jwk holderPublicJwk = JwkConversion.ToPublicJwk(KeyType.Ed25519, holderInfo.PublicKey, "did:example:holder#kb");

var claims = new JsonObject
{
    ["iss"] = "did:example:issuer",
    ["given_name"] = "Alice",
    ["family_name"] = "Example",
};
var frame = new DisclosureFrame().Disclose("given_name").Disclose("family_name");
var issuerOptions = new SdJwtIssuerOptions { HolderConfirmationKey = holderPublicJwk };
SdJwtIssuer.Result issued = await SdJwtIssuer.IssueAsync(claims, frame, jwsSigner, issuerOptions);

const string audience = "https://verifier.example.org";
const string nonce = "n-keystore-1";
string presentation = await SdJwtHolder.CreatePresentationWithKeyBindingAsync(
    issued.Issuance, issued.Disclosures.Select(d => d.Encoded), holderJwsSigner, audience, nonce);

SdJwtVerificationResult sdResult = SdJwtVerifier.Verify(
    presentation, _ => publicJwk,
    new SdJwtVerificationOptions { RequireKeyBinding = true, ExpectedAudience = audience, ExpectedNonce = nonce });
Console.WriteLine($"  [3] SD-JWT + KB-JWT       verified: {sdResult.IsValid}, keyBinding={sdResult.KeyBindingVerified}");
Check(sdResult.IsValid && sdResult.KeyBindingVerified, "store-signed SD-JWT + KB-JWT verifies");

// ----------------------------------------------------------- 4. COSE_Sign1
byte[] cosePayload = Encoding.UTF8.GetBytes("""{"hello":"cose"}""");
byte[] coseEncoded = await CoseSign1.SignAsync(
    cosePayload, signer, new CoseSign1SignOptions { Algorithm = CoseAlgorithm.EdDsa, KeyId = Encoding.UTF8.GetBytes(alias) });
CoseSign1VerificationResult coseResult = CoseSign1.Verify(coseEncoded, KeyType.Ed25519, info.PublicKey);
Console.WriteLine($"  [4] COSE_Sign1            verified: {coseResult.Verified}, alg={coseResult.Message!.Algorithm}");
Check(coseResult.Verified, "store-signed COSE_Sign1 verifies");

Console.WriteLine();
Console.WriteLine("All four artifacts were produced WITHOUT the private key ever leaving the key store.");
Console.WriteLine("Done! KeyStore-signing example completed successfully.");
return 0;

static void Check(bool condition, string what)
{
    if (condition) return;
    Console.WriteLine($"  FAILED: {what}");
    Environment.Exit(1);
}
