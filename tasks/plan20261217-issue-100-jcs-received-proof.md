# Plan — issue #100: the JCS suites verify the proof as received, and a proof member that is JSON null is refused

Branch `fix/issue-100-jcs-received-proof`, base `origin/main` at `379ab61` (it carries the merged dependency refresh,
PR #102). Milestone 2.2.0, second in the queue (#101 merged → #100 → #73 → #74).

## Owner's intent

- Issue #100, "Suggested fix": (1) in `JcsCryptosuite.VerifyProof`, canonicalize the received proof JSON with only
  `proofValue` removed, not a re-serialization of the model; (2) refuse JSON `null` for modeled members when a proof
  is read, as a malformed proof, even when the signer included the `null` in what it signed.
- Issue #100, "Tests to add": each modeled member null-injected for both JCS suites; the unmodified control; a
  signer-included `null` refused as malformed; a class regression (a `null`, a whitespace difference that JCS
  normalizes and that must still verify, an extension member); the W3C `eddsa-jcs-2022` and `ecdsa-jcs-2019`
  vectors still pass.
- Milestone plan (owner-approved 2026-12-16): for this PR the review is the gate; version 2.2.0; no public member
  removed or changed.

## Evidence (origin/main `379ab61`)

- **Reproduced.** A scratch program wired to the worktree's Core project
  (`scratchpad/i100/repro/repro.cs`) signs with `AddProofAsync`, adds `"<member>": null` to the received proof and
  verifies with `DataIntegrityProofPipeline.Verify` and with a spec computation over the received bytes
  (SHA-256/384 of JCS(proof minus `proofValue`) ‖ of JCS(document minus `proof`)). For `eddsa-jcs-2022` (Ed25519)
  and `ecdsa-jcs-2019` (P-256 and P-384), with and without a document `@context`: a null `id`, `expires`,
  `challenge`, `domain`, `nonce`, `previousProof`, and `@context` when the proof has none, give pipeline
  `Verified=True` and spec `False`. Nulls that replace a signed value (`created`, `@context`, `proofValue`, `type`,
  `cryptosuite`, `verificationMethod`, `proofPurpose`) already fail.
- **Affected versions.** The construction `proof with { ProofValue = null }` → `SerializeToElement` → JCS is in
  `JcsCryptosuite.VerifyProof` at every tag from `v0.1.0-preview.1` to `v2.1.0` (checked with `git show` per tag),
  and the 12 `WhenWritingNull` members are in `DataIntegrityProof` at each. The issue's program run against the
  published packages `DataProofsDotnet.Core` 1.0.0 and 2.1.0 (`scratchpad/i100/published/`): `Verified=True` for
  the control and for each of the seven injected nulls, both suites.
- **Spec text.**
  - VC DI EdDSA Cryptosuites v1.0 §3.3.2 *Verify Proof (eddsa-jcs-2022)* step 2: "Let proofOptions be the result of a
    copy of securedDocument.proof with proofValue removed." Step 6 passes `proofOptions` to §3.3.5 *Proof
    Configuration (eddsa-jcs-2022)*: step 1 "Let proofConfig be a clone of the options object."; step 4 "Let
    canonicalProofConfig be the result of applying the JSON Canonicalization Scheme [RFC8785] to the proofConfig."
  - VC DI ECDSA Cryptosuites v1.0 §3.3.2 *Verify Proof (ecdsa-jcs-2019)* step 2 and §3.3.5 *Proof Configuration
    (ecdsa-jcs-2019)* steps 1 and 4: the same text.
  - Both §3.3.2 step 4: "If proofOptions.@context exists: 4.1 Check that the securedDocument.@context starts with all
    values contained in the proofOptions.@context in the same order. Otherwise, set verified to false and skip to
    the last step."
  - VC DI 1.0 §2.1 *Proofs*: `id` "MUST be a URL"; `type` and `proofPurpose` "MUST be specified as a string";
    `verificationMethod` "If included, the value MUST be a string"; `cryptosuite` "If specified, its value MUST be a
    string."; `created` and `expires` "MUST be specified as an [XMLSCHEMA11-2] dateTimeStamp string" / "If present,
    it MUST be an [XMLSCHEMA11-2] dateTimeStamp string"; `domain` "If specified, the associated value MUST be either
    a string, or an unordered set of strings."; `previousProof` "If present, it MUST be a string value or an unordered
    list of string values."; `challenge` "A string value"; `nonce` "An OPTIONAL string value"; `proofValue` "A string
    value". §1.3: "Conforming processors MUST produce errors when non-conforming documents are consumed."
  - VC DI 1.0 §4.4 *Verify Proof* step 4: "If one or more of proof.type, proof.verificationMethod, and
    proof.proofPurpose does not exist, an error MUST be raised and SHOULD convey an error type of
    PROOF_VERIFICATION_ERROR." §4.7 *Processing Errors* defines PROOF_GENERATION_ERROR, PROOF_VERIFICATION_ERROR,
    PROOF_TRANSFORMATION_ERROR, INVALID_DOMAIN_ERROR and INVALID_CHALLENGE_ERROR; there is no malformed-proof type.
  - JSON-LD 1.1 Processing Algorithms and API, Expansion Algorithm step 13.4.3.1: "If value is not a string, an
    invalid @id value error has been detected and processing is aborted."
- **Cause.** `DataIntegrityProofPipeline.VerifySingleProofAsync` deserializes each received proof into the model;
  `JcsCryptosuite.VerifyProof` re-serializes the model; the model writes no member whose value is null, so a JSON
  `null` in the received proof is not hashed.
- **Same-class sweep** (read-only sub-agent, programs under `scratchpad/i100/sweep/`, each run):
  - RDFC suites, `bbs-2023` (base and derived verification) and the legacy RDFC variant hash the model too. A null
    `id` is the one observable case there: the pipeline accepts `"id": null`, while JSON-LD expansion of the received
    proof (this library's canonicalizer) refuses it, per step 13.4.3.1 above. Other nulls do not change what those
    suites hash.
  - The legacy JCS variant strips null object members before signing, by design (zcap-dotnet's convention,
    `JcsNullMemberByteIdentityTests`); zcap-dotnet never emits a JSON null for a modeled proof member and calls the
    suites directly, not the pipeline. Not this defect.
  - `bbs-2023` derivation (`SplitProof`) reads the issuer's base proof through the model: it accepts a base proof
    whose modeled member is `null`, and one without `type` (the model defaults it).
  - Creation: every suite returns the configuration it signed plus `proofValue`, through the same serializer, and
    the pipeline emits that. One gap: the legacy JCS variant emits `"@context": null` when the caller's options
    carry a `Context` holding a JSON null element (it strips nulls when signing, so the proof is self-consistent);
    once verification refuses a null member, the library would emit a proof its own pipeline refuses.
  - Proof sets and chains embed predecessor proofs as received bytes on both paths; no model round-trip.

## Decisions

0. **Version: 2.2.0, a minor; `DataProofsVersion` is not touched (release prep does it).** Strike if wrong. No public
   member is added, removed or changed (`PublicAPI.Unshipped.txt` unchanged). The verify accept-set narrows: proofs
   carrying a JSON `null` modeled member, which no suite in this library emits through the pipeline (Decision 4
   closes the one direct-legacy case), are refused. CHANGELOG `[Unreleased]`, under *Security*.
1. **The JCS suites hash the received proof minus `proofValue` (fix 1).** `JcsCryptosuite` gets one verification
   path taking the model and an optional received proof element; the proof configuration it canonicalizes is that
   element with the `proofValue` member removed. The pipeline passes each proof's received element through an
   internal interface (`IReceivedProofVerifier`, Core-internal) that `EddsaJcs2022Cryptosuite` and
   `EcdsaJcs2019Cryptosuite` implement explicitly. `ICryptosuite.VerifyProof(document, proof, key)` hashes the
   model's serialization, as before: for that entry point the model is the proof received. Field checks (`type`,
   `cryptosuite`, `created`, `expires`, `@context`, `proofValue`) still read the model, which the pipeline built
   from the same element.
   - Lost: a public overload or default interface member on `ICryptosuite` (new public API, which this run reserves
     for #73/#74; for the RDF suites it buys only the `id` case, which Decision 2 closes); a hidden received-bytes
     field on the model (a record `with` copies it and equality compares it, so a modified copy would carry stale
     bytes and split what is checked from what is hashed); a round-trip probe that refuses when JCS(received) differs
     from JCS(model) (it detects instead of hashing what §3.3.2 hashes).
2. **A proof whose modeled member is JSON `null` is malformed (fix 2).** One shared helper in `JsonInputCheck`
   (vendored to Rdfc and Legacy, `VendoredSourceTests`) names the first modeled member whose value is JSON `null`;
   names come from the package's source-generated metadata (`!IsExtensionData`), as `SerializeChecked` already
   does. Extension members keep their `null`s. The pipeline applies it to every proof it reads, for every suite:
   `PROOF_VERIFICATION_ERROR`, no reason, a message naming the member (a fixed name from the model, never sender
   text, FR-23).
   - Error type: §4.7 has no malformed-proof type; §4.4 step 4 raises PROOF_VERIFICATION_ERROR for a missing
     required member, and the pipeline already reports an unparseable proof that way.
   - Placement: after the type/method/purpose presence check, the purpose, domain, challenge and expiry checks and
     suite dispatch, before previous-proof matching and key resolution. Inputs those steps already refuse keep their
     documented codes (lessons 2026-12-06); a malformed proof never reaches the resolver.
   - Lost: JCS-only (leaves the RDF suites' `"id": null`, which expansion refuses, accepted); refusing during
     deserialization in the type info (changes `JsonSerializer.Deserialize` of `DataIntegrityProof` for every consumer
     and for proof options); a new `ProofProblemCodes` reason (public API).
3. **`bbs-2023` derivation refuses what verification refuses (sweep).** `SplitProof` applies the same helper and
   the pipeline's `type`-on-the-wire check to the issuer's base proof: `ProofGenerationException`. Small, the same
   read through the model.
4. **No creation path emits a JSON-null proof member (sweep).** The legacy suites' JCS variant refuses a
   configuration whose serialization has one (only a `Context` holding a JSON null element can produce it), with
   `ProofGenerationException`, before signing. The JCS suites already refuse a null document `@context`; the RDFC
   suites, `bbs-2023` and the legacy RDFC variant replace the options' `@context` with the document's when it has
   one. Lost: the same check inside `SerializeChecked` (the pipeline checks raw options there, which the JCS and RDFC
   suites rewrite, so it would refuse options those suites accept when called directly).

## Out of scope / follow-ups (each reported to the parent with a proposed home; not folded in)

- Chain embedding order: the pipeline embeds matching predecessors in `previousProof` reference order, keeping
  duplicates; §4.3 steps 4–5 and §4.5 step 3.2 ("add each element from allProofs with an id attribute that matches
  an element of that array") read as `allProofs` order, once each. Self-consistent here; an interop question under
  JCS. Needs a reference-implementation check.
- The RDFC suites' verifier prefers a proof's own `@context` to the document's; their Proof Configuration step 4
  sets it to the document's. Unobservable for proofs this library creates.
- `domain` as a set of strings (§2.1, §4.4 step 6) does not parse into the model (`string? Domain`).

## Checklist

- [ ] Plan committed on the branch.
- [ ] Tests first (Core, Rdfc, Legacy), failing on `379ab61` for the stated reason.
- [ ] Fix 1 + fix 2 (commit 1); sweep: bbs derive, legacy JCS creation (commit 2); docs (commit 3).
- [ ] `test-proof`: revert proof on base; mutants per guard.
- [ ] `dataproofs-verify`: full local gate.
- [ ] `adversarial-review` ×2; fix what is confirmed.
- [ ] Docs: CHANGELOG, PRD FR-3/FR-5, XML docs (suites, pipeline remarks, `ICryptosuite.VerifyProof`), comments.
- [ ] `claim-audit` over every added sentence and the PR body.
- [ ] Push, PR (`Closes #100`), hosted CI green.

## Verification

(filled in as it runs)

## Adversarial review

(filled in as it runs)

## Review

(one sub-heading per PR review round)
