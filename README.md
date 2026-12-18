# dataproofs-dotnet

Securing mechanisms for documents and credentials in .NET — the single home for both proof
families defined by the W3C and IETF securing-mechanism landscape.

| Package | What it gives you |
|---|---|
| `DataProofsDotnet.Core` | W3C VC Data Integrity 1.0: proof model, add/verify pipeline, cryptosuite registry, JCS suites (`eddsa-jcs-2022`, `ecdsa-jcs-2019`), verification-method resolver abstraction |
| `DataProofsDotnet.Jose` | JWS, JWE, JWT, JWK; `x5c` certificate chains (parsed; the caller validates them); SD-JWT (RFC 9901) with Key Binding; SD-JWT VC; VC-JOSE-COSE (JOSE half) |
| `DataProofsDotnet.Cose` | COSE_Sign1 (RFC 9052), CWT (RFC 8392), VC-JOSE-COSE (COSE half) |
| `DataProofsDotnet.Rdfc` | JSON-LD / RDFC-1.0 canonicalization, offline-default document loader, RDFC suites (`eddsa-rdfc-2022`, `ecdsa-rdfc-2019`), `bbs-2023` selective disclosure |
| `DataProofsDotnet.Legacy` | Pre–Data-Integrity Linked-Data-Signature suites (`Ed25519Signature2020`, `EcdsaSecp256r1Signature2019`), JCS + RDFC variants — **opt-in, for interop with existing corpora only** |
| `DataProofsDotnet.Extensions.DependencyInjection` | `AddDataProofs(...)` composition |

All cryptography routes through [NetCrypto](https://github.com/OpaqAI/crypto-dotnet); all
multiformats (multibase, multicodec, `Multikey`) and JCS through
[NetCid](https://github.com/OpaqAI/net-cid). Keys held in a NetCrypto key store (`ICapableKeyStore`)
are never exported: signing accepts an `ISigner`, such as one the store creates, and JWE ECDH key agreement with a
store-held key goes through an opaque `IEcdhKey` (`JweBuilder.BuildEcdh1PuA256KwAsync`, `JweParser.ParseAsync`,
`JweParser.ParseCompactAsync`). `bbs-2023`, whose multi-message signature no `ISigner` can produce, issues through a
NetCrypto `ICapableKeyStore` (a `Bbs2023Cryptosuite.CreateBaseProofAsync` overload, and a
`CreateHolderBindingBaseProofAsync`, `CreatePseudonymBaseProofAsync` and `CreateHolderBindingPseudonymBaseProofAsync`
overload for the experimental optional features). The public members whose operation requires an asymmetric private
key as a value are:

- the other overloads of those four `Bbs2023Cryptosuite` methods, for a key held as bytes;
- `RawEcdhKey` and `IJoseCryptoProvider.DeriveSharedSecret` (with its `JoseCryptoProvider` implementation), for an ECDH
  private key as bytes;
- `JweBuilder.BuildEcdh1PuA256Kw` (the sender's private JWK), `JweParser.ParseCompact` (the recipient's private ECDH
  JWK) and `JweParser.Parse` (whose `IJweRecipientKeyResolver` returns the recipient's private ECDH JWKs), whose JWKs
  carry the private key in `d`;
- `JwkConversion.ToPrivateJwk`, which writes a NetCrypto `KeyPair`'s private key into a JWK.

A JWK passed to other members can also carry the private key in `d`: `JwkConversion.ToJsonWebKey` copies it into the
`JsonWebKey` it returns.

Symmetric keys are taken as values too: `A256KW` key-encryption JWKs (`JweBuilder.BuildA256Kw`,
`JweBuilder.BuildCompactA256Kw`, `JweParser.ParseCompact`, `JweParser.Parse`) and the keys of the `IJoseCryptoProvider`
primitives. *(Corrected 2026-12-18: this paragraph
called the `bbs-2023` raw-key overload "the one entry point" taking raw private key material, which overlooked the JOSE
key-agreement APIs; a second correction the same day added the JWK paths and `JwkConversion.ToPrivateJwk`.)*

## Getting started

```bash
git clone https://github.com/moisesja/dataproofs-dotnet.git
cd dataproofs-dotnet
dotnet build DataProofsDotnet.sln
dotnet test DataProofsDotnet.sln
```

Runnable, narrated examples for every feature live under [samples/](samples/) — each doubles as
a CI smoke test. Start with `samples/README.md`.

Building needs the .NET SDK 10.0.405 or later (`global.json`). The packages target `net10.0`; run
them on .NET runtime 10.0.16 or later. Advisory
[GHSA-jhxf-6qff-p2jg](https://github.com/advisories/GHSA-jhxf-6qff-p2jg) (CVE-2026-128145, denial of
service when validating crafted JSON or CBOR) covers the .NET 10.0.0–10.0.15 runtimes as well as
the `System.Text.Json` and `System.Formats.Cbor` packages. This library uses the `System.Text.Json` that ships in the runtime (no package in its
dependency graph provides one), so that half is fixed by updating the runtime. Self-contained and
native-AOT applications take the runtime, by default, from the SDK that publishes them, so publish them
with an SDK that bundles runtime 10.0.16 or later: 10.0.116 or later in the 10.0.1xx band, 10.0.405 or
later in the 10.0.4xx band.

## RDFC canonicalization fails closed on data loss

JSON-LD processing drops what it cannot turn into RDF, and whatever it drops is not signed. So the
RDFC suites (`eddsa-rdfc-2022`, `ecdsa-rdfc-2019`, `bbs-2023`, and the Legacy RDFC variant) refuse
such input instead of signing less than the document says (VC Data Integrity 1.0 §2.4.3):

- Creating a proof throws `ProofGenerationException` with an inner `JsonLdDataLossException`.
- Verification fails with `DATA_LOSS_DETECTION_ERROR`. A Legacy suite reports that code only when
  constructed with `LegacyVariantVerification.ConstructedVariantOnly`. By default it also tries the
  JCS variant, and it reports `PROOF_VERIFICATION_ERROR` or `PROOF_TRANSFORMATION_ERROR`.

Legacy RDFC verification uses the document's context when present. An explicit proof context
must match it as JSON. A proof without a context inherits the document's. The pipeline refuses a
proof whose `@context` is JSON null, as it refuses any modeled proof member that is null (issue #100). When the
document has no `@context` member, the proof can supply its own.

Typical causes:

- **A term no `@context` defines.** credentials/v2 has no `@vocab`. Define your terms, or list
  `https://www.w3.org/ns/credentials/undefined-terms/v2` last, as VCDM 2.0 §5.2 requires. The offline
  loader bundles that context.
- **Proof terms no `@context` defines.** A credentials/v1 document also needs
  `https://w3id.org/security/data-integrity/v2`. The Legacy RDFC variant needs
  `https://w3id.org/security/suites/ed25519-2020/v1`. Both are bundled.
- **An IRI that is not well formed.** Examples: `?filter[id]=1`, a second `#`, a space, a relative IRI.
- **An IRI the canonical form would respell.** Examples: `/a/../b`, `%41`, `HTTPS://HOST`, `:443`.
  Relative IRIs resolved against an `@base` are respelled too, so they are refused.
- **Distinct IRIs dotNetRDF treats as one.** Example: `https://host` next to `https://host/`. Their
  statements would merge.
- **A boolean or number with `@direction`.** dotNetRDF types it as an XSD literal and drops the direction.

A string's base direction is carried, not refused. `{"@value":"x","@language":"ar","@direction":"rtl"}`
is signed as `"x"^^<https://www.w3.org/ns/i18n#ar_rtl>`, the JSON-LD 1.1 `rdfDirection: i18n-datatype`
representation that the reference Data Integrity implementations (jsonld-signatures and the cryptosuites
built on it) sign with; the Data Integrity specifications name none. Flipping the direction breaks the
proof. A verifier whose JSON-LD processor drops direction, the JSON-LD default, does not verify these
proofs, as it does not verify theirs. The canonical form is byte-identical with jsonld.js for the VCDM
2.0 value-object shapes. The CHANGELOG lists the three differences on its side; the one to know is that
jsonld.js drops a context-level default `@direction` from a `credentials/v2` credential, so write the
direction on the value object.

RDFC uses a local corrected copy of dotNetRDF's canonicalizer for tied blank nodes
(dotnetrdf/dotnetrdf#917), with work/depth guards and Unicode code-point ordering. The committed
1,870-case corpus matches `rdf-canonize` 5.0.0; that implementation's UTF-16 ordering nevertheless
differs from the standard when supplementary characters compete with U+E000–U+FFFF characters.
This library follows the standard in that case, so those proofs do not cross-verify with that version.
The CHANGELOG explains the affected old proofs and issuer-driven reissuance requirements.

An RDFC or bbs-2023 proof verifies only if the proof options the library reads (`expires`, `domain`,
`challenge`, `proofPurpose`, …) are what the issuer signed, whatever `@context` says. That does not
reach what the library does not read: `@context` is not signed, so an application acting on a document
claim or an unmodeled proof member must pin its contexts.

`ProofVerificationOptions.KnownContexts` is a URI allowlist, not content authentication. Use it with
approved immutable offline contexts or a loader that checks approved hashes of context content and
its dependencies. Validate any stricter context-order/nesting profile separately. See the
[BBS service admission example](samples/DataProofsDotnet.Samples.BbsSelectiveDisclosure/README.md)
for concrete request/shape/proof/concurrency limits; the library's canonicalizer work budget does not
cover JSON-LD expansion or native BBS verification.

### Verify a BBS base credential

A holder can call `Bbs2023Cryptosuite.VerifyBaseProofAsync` with a trusted verification-method
resolver before deriving a disclosure. This checks the issuer's signature, controller authorization,
and proof options such as expiry and purpose. Use `VerifyBaseProof` when the holder already trusts
the verification-method key. Both refuse a malformed `created` or `expires`, as derivation does.
Both also refuse a document whose `proof` is not a single object. Neither checks that the credential's
`issuer` controls the verification method: the resolver, or the trusted key, decides which
methods are trusted. A holder whose resolver serves several issuers should pin each issuer to its
methods, as the BBS sample does.

`TryGetProofMetadata` returns the proof kind and the base proof's mandatory JSON Pointers, in the
order the proof value lists them. It verifies nothing. After base verification succeeds, those
pointers select, in the verified document, exactly the mandatory statements the issuer signed. The
signature covers those statements, not the pointer list, so a different list that selects the same
statements, such as the same pointers in another order, also verifies. Rely on what the pointers
select, not on their spelling or order.

For an independent proof set, `DeriveProof` selects the unique BBS base proof and returns a
reveal document that carries only its derived proof. Call `DeriveProofById` with the exact proof
`id` when the set contains several BBS base proofs. `DeriveProof` selects a base proof without an
`id` only when no other base proof is in the set, and `DeriveProofById` cannot select it. To derive
from such a proof, or from one of several that share an `id`, use a copy whose `proof` is the chosen
entry, as described below.

The derived proof keeps every signed option of the base proof, including its `id`. Verifiers can
therefore link the presentations derived from a base proof that has an `id`, even when they reveal
different claims ([BBS §6.2.4](https://www.w3.org/TR/vc-di-bbs/#linkage-via-proof-options-and-mandatory-reveal)).
An issuer can avoid this `id`-based linkage by issuing the base proof without an `id`, which
`DeriveProof` still selects when no other BBS base proof is in the set. Other proof options, such as
`created`, can link presentations too; §6.2.4 lists them.

BBS derivation does not support base proofs whose signed input depends on predecessor proof graphs.
An independently signed base proof that names a `previousProof` can derive a reveal, which the Data
Integrity pipeline refuses for the missing predecessor. `Bbs2023Cryptosuite.VerifyProof` checks the
BBS proof alone, not proof chains.

To verify a base proof that arrived in a proof set, copy the document, set the copy's `proof` to
that one entry, and pass the copy to `VerifyBaseProofAsync` or `VerifyBaseProof`. Then call
`DeriveProof` on the same copy, so the disclosure comes from exactly what was verified.

### Set the BBS proof-message limit

For network-facing `bbs-2023` verification, set the limit to the maximum count of non-mandatory
N-Quads in an issued credential in your profile. Those N-Quads are the BBS messages, including
the messages a presentation reveals and those it withholds. The default suite uses a limit of
4,096. The budget applies to native verification of each derived proof. Bound the number of
proofs separately when accepting proof sets. Zero permits only proofs covering zero BBS messages.
Use `int.MaxValue` to disable the message-count budget. The experimental holder-binding profile keeps NetCrypto's
cap of 4,096 whatever the limit (see the next section). The 1 MiB `proofValue` character limit
still applies, along with any separate canonicalization and application admission limits.

```csharp
var registry = RdfcCryptosuiteRegistration.CreateWithRdfcSuites();
registry.Register(Bbs2023Cryptosuite.CreateWithProofMessageLimit(maxProofMessageCount: 64));
var pipeline = new DataIntegrityProofPipeline(registry);
```

The last registration for a cryptosuite name wins. Register the configured suite after any default
registration for `bbs-2023`. In a dependency-injection setup, call `builder.Registry.Register(...)`
after any `builder.AddBbs2023()`.

With an available BBS provider, the suite refuses an over-limit proof before calling the proof
verifier. The `PROOF_VERIFICATION_ERROR` message gives the count computed from the submitted proof
and the configured limit before the proof's authenticity is checked. If a proof reaches this
stage with an unavailable provider, `BbsUnavailableException` propagates. For request and document
processing limits, see the
[BBS service admission example](samples/DataProofsDotnet.Samples.BbsSelectiveDisclosure/README.md).

### Bind a BBS credential to its holder

**Experimental (diagnostic `DPD0001`).** `bbs-2023` anonymous holder binding binds a credential to a secret only the
holder knows, so only a holder who knows that secret can derive a proof that verifies
([BBS §4.1](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#anonymous-holder-binding)). The W3C specification
marks its optional features **at risk**, and the IETF drafts they rest on are still changing, so this API and its
wire profile can change in a minor release ([RELEASING.md](RELEASING.md)). Suppress `DPD0001` to use it.

**Profile.** Blind BBS
[draft-irtf-cfrg-bbs-blind-signatures-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-blind-signatures-05.html)
with BLS12-381-SHA-256, interface identifier `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_BLIND_H2G_HM2S_`, and the holder
secret as one hashed committed message that every presentation keeps hidden, as NetCrypto 2.0.0 implements it. The
proof values use the W3C headers, `0xd95d04` for the base proof and `0xd95d05` for a derived proof, whose sixth
component, `lengthBBSMessages`, must equal the number of non-mandatory statements its BBS proof covers. The W3C
Candidate Recommendation Draft of 10 September 2026 cites draft-02, whose derived proofs differ (draft-05 frames the
proof with its 8-byte length and computes another challenge), so the published W3C HolderBinding derived proof does
not verify here; its base proof is reproduced byte for byte. Drafts -06 and -07 changed the proof format again.

```csharp
// Holder: a long-lived secret and one commitment per issuance, kept in NetCrypto handles
// (or in BbsHolderStateCustody, to survive restarts).
IBbsHolderBindingProvider bbs = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
using var secret = bbs.CreateHolderBindingSecret();
using var issuance = bbs.CreateHolderBindingCommitment(secret);
// send issuance.CommitmentWithProof (144 bytes) to the issuer

// Issuer: as CreateBaseProofAsync, plus the commitment; a key-store overload keeps the key in the store.
var proof = await suite.CreateHolderBindingBaseProofAsync(document, options, issuerKey, hmacKey, mandatory,
    issuance.CommitmentWithProof);

// Holder: check the received credential with its own state; present only a credential that verifies.
var check = suite.VerifyHolderBindingBaseProof(credential, trustedIssuerKey, issuance);
if (!check.Verified)
{
    throw new InvalidOperationException("The credential does not verify with the trusted issuer key and this holder state.");
}

var reveal = suite.DeriveHolderBindingProof(credential, selective, challenge, issuance);

// Verifier: require holder binding and a fresh presentation header, and accept the document only if it verified, with
// exactly the one holder-bound proof it expects.
var result = pipeline.Verify(reveal, trustedIssuerKey,
    new ProofVerificationOptions { RequireHolderBinding = true, ExpectedPresentationHeader = challenge });
if (!result.Verified || result.ProofResults.Count != 1 || !result.ProofResults[0].HolderBindingProven)
{
    throw new InvalidOperationException("Expected one verified holder-bound BBS presentation.");
}
```

`ProofVerificationResult.HolderBindingProven` reports a verified holder-binding proof. With `RequireHolderBinding`,
the pipeline refuses any other proof that verifies, a baseline `bbs-2023` proof included, with the reason
`HOLDER_BINDING_REQUIRED`; a proof that fails keeps its own result. Holder binding proves knowledge of the secret bound at issuance. It does not identify the
holder, and a presentation can be replayed unless the verifier also requires a fresh presentation header. The holder
secret stays hidden, but an identifier that is not a blank node identifier on the path to a disclosed claim, the
credential's own included, does not: see "What a pseudonym does not hide" below, which applies to holder-bound
presentations too.

Limitations of NetCrypto 2.0.0 that callers see:

- **The issuer cannot check a blind signature.** NetCrypto 2.0.0 verifies one only with the holder's secret and
  blinding factor and exposes no check against the commitment the issuer holds. The key-store overload therefore checks
  the length of the signature the store returns, not its validity, and the holder must
  verify the credential on receipt with `VerifyHolderBindingBaseProof` or `VerifyHolderBindingBaseProofAsync`.
- **Checking a commitment needs a signing key.** The key-store overload checks the holder's commitment before calling
  the store by signing nothing under a throwaway key, which took about 3 ms on the development host (osx-arm64).
- **Holder state is a NetCrypto handle,** created by NetCrypto or reopened from its custody records through
  `BbsHolderStateCustody`; NetCrypto 2.0.0 has no method that takes a secret and blinding factor as bytes. Keep the
  handle undisposed until each call returns.
- **4,096 non-mandatory statements at most**, at issuance, derivation and verification, whatever
  `CreateWithProofMessageLimit` allows. Derived-proof verification checks a holder-binding proof against the lower of
  that cap and the configured limit, which count the same issuer statements, and reports the one that applies.
- **A BBS library may lack holder binding.** Where the library is present without NetCrypto's holder-binding
  operations (`IsAvailable` true, `IsHolderBindingAvailable` false), derived-proof verification reports a well-formed
  holder-binding proof with the reason `UNSUPPORTED_BBS_FEATURE`, and the holder-binding methods throw
  `BbsUnavailableException` when they reach a BBS operation. Without any BBS library, verification throws, as for every
  `bbs-2023` proof. NetCrypto 2.0.0's own native libraries include holder binding.
- **Draft-05 only.**

Derivation verifies the base signature with the holder's state first, so another holder's state or another
issuance's state is a `ProofGenerationException`, and no proof is produced. `DeriveHolderBindingProof` takes an
optional proof `id` and selects among holder-binding base proofs only; `DeriveProof` and `VerifyBaseProof` refuse a
holder-binding base proof, the latter with the reason `UNEXPECTED_BBS_FEATURE`. `TryGetProofMetadata` reports the
feature. The pinned cross-check in `tasks/check-bbs-interop` verifies .NET presentations with an independent Blind
BBS draft-05 implementation, and a presentation from that implementation here.

### Pseudonymous BBS presentations

**Experimental (diagnostic `DPD0001`).** `bbs-2023` credential-bound pseudonyms let a holder present a pseudonym that is
the same every time it presents one credential to one context, such as one verifier, and unlinkable across contexts
([BBS §4.2](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#credential-bound-pseudonyms)); the second feature
combines them with anonymous holder binding ([§4.3](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/#holder-binding-and-pseudonyms)).
The W3C specification marks these optional features **at risk**, and the IETF drafts they rest on are still
changing, so this API and its wire profile can change in a minor release ([RELEASING.md](RELEASING.md)). Suppress
`DPD0001` to use it.

**Profile.** BBS per-verifier linkability
[draft-irtf-cfrg-bbs-per-verifier-linkability-05](https://www.ietf.org/archive/id/draft-irtf-cfrg-bbs-per-verifier-linkability-05.html)
with BLS12-381-SHA-256, interface identifier `BBS_BLS12381G1_XMD:SHA-256_SSWU_RO_H2G_HM2S_PSEUDONYM_`, one nym secret
and, with holder binding, the holder secret as one hashed committed message that every presentation keeps hidden, as
NetCrypto 2.0.0 implements it. The proof values follow the layouts of the W3C Candidate Recommendation Draft of
10 September 2026 (§3.2): base proofs `0xd95d06` (pseudonym) and `0xd95d08` (with holder binding) carry the issuer's
`signer_nym_entropy` as a sixth component; derived proofs `0xd95d07` and `0xd95d09` carry the context (`nym_domain`),
the 48-byte pseudonym and `lengthBBSMessages` after the baseline's five components. That draft cites an earlier
individual draft, and its published pseudonym test vectors use another layout (one header pair for both features, no
`nym_domain`, w3c/vc-di-bbs#216 and #217; and a CBOR tag on the entropy) and older cryptography, so they do not verify
here; the pseudonym those vectors publish for their verifier id is reproduced. Drafts -06 and -07 changed the proof
format again.

```csharp
// Holder: a long-lived nym secret and one commitment per issuance (add a holder-binding secret for the
// holder-binding feature), kept in NetCrypto handles or in BbsHolderStateCustody.
IBbsPseudonymProvider nym = new DefaultBbsCryptoProvider(BbsCiphersuite.Bls12381Sha256);
using var nymSecret = nym.CreatePseudonymSecret();
using var request = nym.CreatePseudonymCommitment(nymSecret);
// send request.CommitmentWithProof (144 bytes; 176 with a holder-binding secret) to the issuer

// Issuer: fresh entropy for every issuance; it travels to the holder inside the base proof.
var entropy = nym.CreatePseudonymIssuerEntropy();
var proof = await suite.CreatePseudonymBaseProofAsync(document, options, issuerKey, hmacKey, mandatory,
    request.CommitmentWithProof, entropy);
// the issuer sends the document with this proof (credential) to the holder

// Holder: check the received credential with its own state; present only a credential that verifies.
var check = suite.VerifyPseudonymBaseProof(credential, trustedIssuerKey, request);
if (!check.Verified)
{
    throw new InvalidOperationException("The credential does not verify with the trusted issuer key and this holder state.");
}

// Holder: present to verifier A, for its context.
var context = "https://verifier-a.example/"u8.ToArray();
var reveal = suite.DerivePseudonymProof(credential, selective, challenge, request, context);

// Verifier A: require its own context and a fresh presentation header; use the pseudonym only if the whole document
// verified, with exactly one proof.
var result = pipeline.Verify(reveal, trustedIssuerKey,
    new ProofVerificationOptions { ExpectedPseudonymContext = context, ExpectedPresentationHeader = challenge });
if (!result.Verified || result.ProofResults.Count != 1 ||
    result.ProofResults[0].Pseudonym is not { Length: 48 } pseudonym)
{
    throw new InvalidOperationException("Expected one verified BBS pseudonym presentation.");
}
```

**Check the document, not one proof.** A document verifies only if it has at least one proof and every proof
verifies. A document that fails can still list the results of its proofs that verified, with their pseudonyms, and a
document that verifies can carry several proofs, each with its own pseudonym, another credential's included. So read
`Pseudonym`, `PseudonymContext` or `HolderBindingProven` only from a document whose `Verified` is true, and require
exactly the one proof the presentation should carry; from `VerifyProofWithPseudonymContext`, read them only from a
result whose `Verified` is true.

**The context.** It is bytes, chosen by the verifier and told to the holder, or chosen by the holder (§4.2); pass a
text identifier as its UTF-8 encoding. It is carried in the derived proof, which is verified against it. A verified
result carries `Pseudonym` and `PseudonymContext`. With `ExpectedPseudonymContext`, both pipeline entry points refuse
a proof that verifies without a pseudonym for exactly that context, with the reason `PSEUDONYM_CONTEXT_MISMATCH`;
`VerifyProofWithPseudonymContext` does the same for a single proof, without checking the presentation header: compare
the result's `PresentationHeader` with your challenge yourself, or use the pipeline. Read a pseudonym only together
with its context:
a verifier that does not require its own context can be shown a pseudonym made for another one. After verification, a
verifier may key a presenter on the issuer's verification key and the pair (`PseudonymContext`, `Pseudonym`); a
pseudonym identifies the presenter, not a presentation (see "Identify a BBS presentation" below). A pseudonym identifies
a presenter within a context; it does not prove freshness, so require a fresh presentation header too.
`RequireHolderBinding` refuses a pseudonym proof without holder binding (`HOLDER_BINDING_REQUIRED`).

**What a pseudonym does not hide.** A pseudonym replaces an identifier; it does not hide what else a presentation
discloses. Every presentation of one credential shows each verifier the same values for the claims it discloses, the
mandatory statements, the proof options the issuer signed (`id`, `created`, `expires` and the others; BBS §6.2.4), and
the type, and any identifier that is not a blank node identifier, of every node on the path to a disclosed claim.
Selection keeps those identifiers (VC Data Integrity 1.1 §4.7.14: "All non-blank node identifiers in the path of any
JSON Pointer MUST be included in the selection, this includes any root document identifier"), so a credential `id`
that is not a blank node identifier is in every presentation, and if the credential subject has such an `id`,
disclosing any claim about the subject discloses that `id` too, whatever the mandatory pointers say. A blank node
identifier is kept in four cases: its string occurs elsewhere in the reveal, as when the reveal names that node in
another place; it names a root without a type; it is inside a value selected whole; or a pointer addresses it. The
derived proof also carries the number of non-mandatory statements the issuer signed (`lengthBBSMessages`; with the
revealed indexes it fixes the BBS proof's length), the indexes of the revealed statements and the label map.
Presentations of one credential that disclose the same claims carry the same values,
presentations that disclose overlapping claims share the labels of the nodes they both disclose, the root's included,
and the more nested objects a credential has, the closer these values come to identifying it (BBS §6.1,
§6.2.1–6.2.2). An identifier links presentations at different verifiers whatever their pseudonyms, and these values
can too. To limit linkage, issue pseudonym credentials without a credential or
subject `id` or another unique value, without a proof `id`, with coarse proof options and with few nested objects, and
disclose as little as the verifier needs (BBS §6.2.2–6.2.5). The BBS sample follows the advice on identifiers and proof
options.

**The entropy.** `signerNymEntropy` is required, 32 bytes, a scalar above zero and below the group order. Create a
fresh value for every issuance; reuse one only to reissue to the same holder with the same pseudonymous identity, as
the specification allows (§3.3.2).

Limitations of NetCrypto 2.0.0 that callers see:

- **The issuer cannot check a pseudonym signature.** NetCrypto 2.0.0 verifies one only with the holder's nym secret
  and blinding factor, so the key-store overloads check the length of the signature the store returns, and the holder
  must verify the credential on receipt with `VerifyPseudonymBaseProof` or `VerifyPseudonymBaseProofAsync`.
- **Checking a commitment needs a signing key.** The key-store overloads check the holder's commitment and the entropy
  before calling the store by signing nothing under a throwaway key, which took about 3 ms on the development host
  (osx-arm64).
- **Holder state is a NetCrypto handle** whose profile selects the feature; keep it, and with holder binding its
  holder-binding secret, undisposed until each call returns.
- **No published draft-05 proof fits.** Every proof vector of draft-05 §13.1.6 carries five blind messages, which
  NetCrypto 2.0.0's two profiles (none, or one hidden holder secret) cannot express; this library's tests pin the
  draft's §13.1.5.3 signature and §13.1.6.4 pseudonym instead.
- **The context is 1 byte through 1 MiB**, and a derived `proofValue` is limited to 1 MiB characters.
- **4,096 non-mandatory statements at most**, as for holder binding.
- **A BBS library may lack pseudonyms.** Where the library is present without them (`IsPseudonymAvailable` false),
  derived-proof verification reports a well-formed pseudonym proof with the reason `UNSUPPORTED_BBS_FEATURE`, and the
  pseudonym methods throw `BbsUnavailableException`. NetCrypto 2.0.0's own native libraries include pseudonyms.
- **Draft-05 only.**

Derivation verifies the base signature with the holder's state first, so another holder's state, another issuance's
state or the wrong holder secret is a `ProofGenerationException`, and no proof is produced. `DerivePseudonymProof`
takes an optional proof `id` and selects among base proofs of its handle's feature; `DeriveProof` and the other base
verifiers refuse a pseudonym base proof, the verifiers with the reason `UNEXPECTED_BBS_FEATURE`. `TryGetProofMetadata`
reports the feature. The pinned cross-check in `tasks/check-bbs-interop` verifies .NET presentations of both features
with an independent draft-05 implementation, and presentations from that implementation here.

### Identify a BBS presentation

Two separate questions, as for COSE messages below:

- **Recognizing a presentation.** Neither a derived proof's `proofValue` nor the reveal document's bytes identify a
  presentation. The reveal document is verified through its RDF canonical form (RDFC-1.0), so many JSON serializations of
  one reveal are equivalent; a derived proof's components are not determined uniquely by the reveal in every case; and
  each derivation generates a fresh BBS proof. To recognize a presentation again, or to detect a repeated one, have the
  verifier choose the presentation header, a fresh nonce for each request, and require it
  (`ProofVerificationOptions.ExpectedPresentationHeader` in the pipeline, or `VerifyProofWithPresentationHeader`). After
  the proof has verified, use that header and the verified content, not the proof value or the document bytes.
- **Reusing a verification result.** A result applies only to exactly the same inputs: the same reveal document, proof
  and key, and the same verification options, including the expected presentation header, the expected pseudonym context
  and the verification time, against which the pipeline checks the proof's `expires`. It also needs an unchanged
  verifier configuration: the same suite, including its proof-message limit
  (`Bbs2023Cryptosuite.CreateWithProofMessageLimit`) and its canonicalizer and document loader, and, through the
  pipeline, the same registered suites. Raw-key verification (`DataIntegrityProofPipeline.Verify` and the suite's own
  methods) depends on the key passed. Verification through a verification-method resolver (such as
  `DataIntegrityProofPipeline.VerifyAsync`) also depends on the resolver's current answer for the verification method,
  such as its relationships, so its result applies only while that answer is unchanged. Otherwise verify again rather
  than reuse a result.

## COSE message identity

Two separate questions:

- **Deduplication.** After a COSE_Sign1 message, a CWT or a VC-COSE envelope has verified, identify it by the
  verification key and its decoded signed values (the payload, carried or detached, and the protected header values; for
  `CoseSign1.Verify`, also the external AAD it was verified with, or deduplicate only within one external AAD), not by
  its bytes. A message's bytes are not unique to its content: for example, RFC 9052 §9 restricts the encoding of the
  signed structure (the Sig_structure of RFC 9052 §4.4) only, so the rest of a message (its tags, the outer array, the
  unprotected header and the length and chunking of its byte strings) has more than one encoding. For a CWT, the issuer
  and `cti` (RFC 8392 §3.1.7) serve as an identifier only when the token carries both and its profile makes `cti` unique
  for the issuer, since RFC 8392 §3.1 makes no registered claim mandatory; otherwise use another signed identifier that
  the profile defines, or do not deduplicate.
- **Reusing a verification result.** A result applies only to exactly the same verification inputs: the same encoded
  message (its signature included), the same key type and key, for `CoseSign1.Verify` the same external AAD and detached
  payload, and for `Cwt.Verify` the same clock skew. A CWT's `exp` and `nbf`, with the clock skew, must be checked again
  against the current time on each use. Otherwise verify again rather than reuse a result.

## Native AOT and trimming

All six packages declare `IsAotCompatible`: they build with zero trim, single-file and AOT analyzer
warnings, and every System.Text.Json (de)serialization uses source-generated metadata, so they work in
trimmed and native-AOT applications and in .NET 10 file-based apps. CI job `ac-12` runs
[`tasks/aot-smoke`](tasks/aot-smoke/README.md), which exercises every package, under JIT, with
reflection-based serialization disabled, as a file-based app and as a native-AOT binary, and requires
byte-identical output from all four. As a consumer:

- `DataProofsJsonOptions.Default` serializes the library's own types through source-generated metadata
  in every host. For *your* types it falls back to reflection only where the host enables it. In a
  trimmed or AOT application, or any project with `PublishAot`, register them in your own
  `JsonSerializerContext`.
- `DataIntegrityProof` can be listed in your own context directly
  (`[JsonSerializable(typeof(DataIntegrityProof))]`); its `previousProof` converter is public for that
  reason.
- Publishing `Rdfc`, `Legacy` or the DI package with native AOT surfaces warnings from Newtonsoft.Json,
  dotNetRdf.Core's dependency, for `dynamic` support the RDFC path never reaches (`IL2104`/`IL3053`).
  Under `TreatWarningsAsErrors` they fail the publish; to keep them visible but not fatal, add
  `<WarningsNotAsErrors>$(WarningsNotAsErrors);IL2104;IL3053</WarningsNotAsErrors>`. That makes **every**
  dependency's collapsed trim/AOT warnings non-fatal, not only Newtonsoft.Json's, so check that each
  `IL2104`/`IL3053` in your publish log names `Newtonsoft.Json` and nothing else. Core, Jose and Cose
  produce no IL warnings.

## Design documents

- [`dataproofs-concept.md`](dataproofs-concept.md) — vision and decisions log (binding)
- [`dataproofs-prd.md`](dataproofs-prd.md) — requirements; the main source of truth
- [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md) · [`CHANGELOG.md`](CHANGELOG.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
