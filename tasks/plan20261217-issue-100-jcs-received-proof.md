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
    proof (this library's canonicalizer) refuses it, per step 13.4.3.1 above. Other null proof members did not change
    those suites' results.
  - The legacy JCS variant strips null object members before signing, by design (zcap-dotnet's convention,
    `JcsNullMemberByteIdentityTests`); zcap-dotnet never emits a JSON null for a modeled proof member and calls the
    suites directly, not the pipeline. Not this defect.
  - `bbs-2023` derivation (`SplitProof`) reads the issuer's base proof through the model: it accepts a base proof
    whose modeled member is `null`, and one without `type` (the model defaults it).
  - Creation: every suite returns the configuration it signed plus `proofValue`, through the same serializer, and
    the pipeline emits that. One gap: the legacy JCS variant emits `"@context": null` when the caller's options
    carry a `Context` whose value is JSON `null` (it strips nulls when signing, so the proof is self-consistent);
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
   does. Extension members keep their `null`s. The pipeline applies it to every proof it reads, for every suite
   (owner decided 2026-12-17: yes, every suite, not only JCS):
   `PROOF_VERIFICATION_ERROR`, no reason, a message naming the member (a fixed name from the model, never sender
   text, FR-23).
   - Error type: §4.7 has no malformed-proof type; §4.4 step 4 raises PROOF_VERIFICATION_ERROR for a missing
     required member, and the pipeline already reports an unparseable proof that way.
   - Placement: after the type/method/purpose presence check, the purpose, domain, challenge and expiry checks and
     suite dispatch, before previous-proof matching and key resolution. Inputs those steps already refuse keep their
     documented codes (lessons 2026-12-06); a malformed proof never reaches the resolver.
   - `@context`: §2.1 does not define a proof's `@context` (adversarial pass 1). A null one is refused with the
     others because the model reads it as absent, where the JCS suites' Verify Proof step 4 reads it as present. A
     JCS verifier following step 4 alone accepts a signer-signed `"@context":null` over a document whose own
     `@context` is null; base refused that proof too (the signature did not verify), and JCS creation refuses such a
     document (PR #62). For the RDFC suites a null proof `@context` is replaced by their Proof Configuration step 4.
     Owner decided 2026-12-17: yes, `@context` stays in the rule (the uniform rule, as recommended).
   - Lost: JCS-only (leaves the RDF suites' `"id": null`, which expansion refuses, accepted); refusing during
     deserialization in the type info (changes `JsonSerializer.Deserialize` of `DataIntegrityProof` for every consumer
     and for proof options); a new `ProofProblemCodes` reason (public API).
3. **`bbs-2023` derivation refuses what verification refuses (sweep).** `SplitProof` applies the same helper and
   the pipeline's `type`-on-the-wire check to the issuer's base proof: `ProofGenerationException`. Small, the same
   read through the model.
4. **No creation path emits a JSON-null proof member (sweep).** The legacy suites' JCS variant refuses a
   configuration whose serialization has one (only a `Context` whose value is JSON `null` can produce it), with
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
- `domain` as a set of strings (§2.1, §4.4 step 6) does not parse into the model (`string? Domain`); such a proof
  fails with "The proof could not be parsed." (reported by both adversarial passes, head and base).
- The JCS suites' Verify Proof step 4.1 check compares `@context` values with `JsonElement.DeepEquals`, so a number
  inside an inline context respelled to the same double (JCS-identical) is refused (adversarial pass 2, head and
  base; 4 of 15,000 generated cases).
- `AddProofAsync` chains onto, or adds to a set with, a predecessor that carries a null modeled member, which
  verification then refuses (adversarial pass 2). Creation has never validated predecessors; optional hardening.

## Checklist

- [x] Plan committed on the branch (`717b2dc`).
- [x] Tests first (Core, Rdfc, Legacy), failing on `379ab61` for the stated reason.
- [x] Fix 1 + fix 2 (`4d9545a`); sweep: bbs derive, legacy JCS creation (`8cbbca9`); docs (`8fc30db`).
- [x] `test-proof`: revert proof on base; mutants per guard.
- [x] `dataproofs-verify`: full local gate (re-run on the final head, below).
- [x] `adversarial-review` ×2; fixed what was confirmed (`3bf799d`, `bb1b82d`).
- [x] Docs: CHANGELOG, PRD FR-3/FR-4/FR-5, README, XML docs, comments, bbs sample comment.
- [x] `claim-audit` over every added sentence (table below); PR body audited before opening.
- [x] Push, PR (`Closes #100`), hosted CI green: PR #103, 12/12 on `45a2578` (run 50137307470).

## Verification

- **Reproduction on `379ab61`** (`scratchpad/i100/repro/repro.cs`, my run): pipeline `Verified=True`, spec
  computation `False`, for a null `id`, `expires`, `challenge`, `domain`, `nonce`, `previousProof` and absent-`@context`
  added to proofs of `eddsa-jcs-2022` (Ed25519) and `ecdsa-jcs-2019` (P-256, P-384), with and without a document
  `@context`. Published packages (`scratchpad/i100/published/`, my run): 1.0.0 and 2.1.0, both suites, the control
  and all seven injected nulls `Verified=True`.
- **Revert proof** (new tests on `379ab61`'s `src`): Core 84 fail / 19 pass; the 19 are exactly the guards (unmodified
  control ×3, null extension members ×3, direct entry point ×3, respelled proof ×3, the four replaced-member rows
  refused by earlier checks, case-variant `ProofValue` extension ×3). Every `NullAddedForAnAbsentMember` row fails with
  "Expected result.Verified to be False, but found True" on both `Verify` (24) and `VerifyAsync` (24), `created`
  included. The two tests on the internal interface (`ReceivedProof_IsWhatTheSuiteHashes_NotTheModelReadFromIt`,
  `Pipeline_HandsTheSuiteTheProofObjectAsReceived`) cannot compile on base; mutants M1/M2 prove them. With the tests
  at `86de769`: Rdfc 17 fail / 2 pass (the JSON-LD expansion characterization, the base-proof selection guard); Legacy
  7 fail / 4 pass (the RDFC-variant creation controls, the JCS null-stripping controls).
  Failure reasons checked: `Verified` true where false was expected; no exception where one was expected.
- **Mutants** (`scratchpad/i100/tools/mutants.py`, each killed):

  | Mutant | Killed by |
  |---|---|
  | M1 JCS hashes the model although handed the received proof | `ReceivedProof_IsWhatTheSuiteHashes_NotTheModelReadFromIt` (3) |
  | M2 pipeline never hands the received proof | `Pipeline_HandsTheSuiteTheProofObjectAsReceived` |
  | M3 pipeline null check off | Core 78, Rdfc 14, Legacy 5 |
  | M4 any null member refused (extensions too) | Core 72 |
  | M5 names compared ignoring case | `NullExtensionMembers_AreNotModeledMembers_AndVerify` (3) |
  | M6 null check before the presence/expectation checks | `NullReplacingASignedMember…` (4), `ExpectationChecksThatRefuseFirst…` (3) |
  | M7 null check after key resolution | Core 24 (resolver-path rows) |
  | M8 received proof keeps `proofValue` | Core 71 (controls and W3C vectors) |
  | M9 received proof drops null members | `ReceivedProof_IsWhatTheSuiteHashes…` (3), `NullExtensionMembers…` (3) |
  | M10 bbs derivation null check off | `Bbs2023_Derivation_RefusesABaseProofWithANullMember` |
  | M11 bbs derivation `type` check off | `Bbs2023_Derivation_RefusesABaseProofWithoutType_AsVerificationDoes` |
  | M12 legacy creation check off | `JcsVariant_RefusesToEmitANullContext` (2) |
  | M13 legacy checks the options, not the emitted proof | `RdfcVariant_ReplacesANullContextWithTheDocuments_AsBefore` (2) |
  | M15 names compared as raw bytes (adversarial pass 1) | `NullUnderAnEscapedName…` (3), `RdfcSuites_RefuseANullProofMember` (12) |
  | M17 `proofValue` removed ignoring case (pass 2) | `ExtensionNamedLikeProofValueInAnotherCase_IsHashed` (3) |
  | M18 extension-data guard dropped (pass 2) | `NullExtensionMembers…` (3) |
  | M19 null check after previous-proof matching (pass 2) | `NullMember_IsRefusedBeforePreviousProofsAreMatched` (3) |

- **Masking census** (M14: the null check throws): Core 78, Rdfc 14, Legacy 5 failures, all in the new tests except
  `ConstructedVariantOnlyTests.Rdfc_JsonNullProofContext_IsRefused_DirectlyAndThroughThePipeline`, whose pipeline
  half asserted the old behaviour ("reads a JSON null proof context as absent") and was updated deliberately. No other
  existing test reaches the new check.
- **Creation sweep** (`scratchpad/i100/createnull/createnull.cs`, my run): for documents without `@context`, with a
  null `@context` and with one, and options `Context` absent or JSON `null`, only the legacy JCS variant emitted
  `"@context": null` before the fix; the JCS suites refuse, the RDFC suites, `bbs-2023` and legacy RDFC refuse with a
  data-loss error or replace the options' `@context` with the document's.
- **Local gate** on `8cbbca9`: Release build `/warnaserror` 0 warnings, 0 errors; tests ApiSurface 9, DI 11, Cose 228,
  Jose 2,156, Legacy 631, Rdfc 1,603, Core 926, all passed, 0 skipped; ac-6, ac-7, ac-9 (653 members, 650 covered,
  3 allowlisted) exit 0; 16 samples exit 0; whitespace clean.
- **Local gate on `9bfd1cc`** (the head the PR opens with): Release build `/warnaserror` 0 warnings, 0 errors; tests
  ApiSurface 9, DI 11, Cose 228, Jose 2,156, Legacy 633, Rdfc 1,605, Core 935: 5,577 passed, 0 failed, 0 skipped;
  ac-6, ac-7, ac-9 exit 0; 16 samples exit 0; whitespace clean. ac-12 local mirror (osx-arm64 instead of linux-x64):
  JIT, no-reflection, file-based and native-AOT emits 56 checks each, 29 deterministic values identical across the 4
  reports, 4 cross-verifies 34 checks each, IL scan self-test and scan OK. ac-1 BBS interop: 4 .NET disclosures
  verify in the pinned JavaScript stack.

## Adversarial review

Two passes, each an independent sub-agent with a brief that excluded my conclusions, each in its own detached
worktree. Pass 1 at `8fc30db`, pass 2 at `3bf799d`. Neither found a P1 or P2.

| # | Finding | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 1.1 | A null member under an escaped name was untested; a raw-byte name comparison survived | P3 | test gap | tests added (`3bf799d`); mutant M15 killed |
| 1.2 | "any proof member" / "refuses them all" broader than the code (extension members) | P3 | yes (docs) | narrowed (`3bf799d`) |
| 1.3 | §2.1 does not define a proof's `@context` | P3 | yes (docs) | justified separately; owner decided 2026-12-17 to keep it (Decision 2) |
| 1.4 | bbs derivation message differs for a null `cryptosuite` / selected `id` | P3 | yes (docs) | CHANGELOG says so; test added |
| 1.5 | RDFC narrowing covers more than a null `id` | P3 | yes (docs) | CHANGELOG states it |
| 1.6 | The direct-path test could not tell model hashing apart | P3 | test gap | extended (`3bf799d`) |
| 2.1 | Case-insensitive `proofValue` removal survived | P3 | test gap | test added (`bb1b82d`); M17 killed |
| 2.2 | Extension-data guard unpinned | P3 | test gap | test added (`bb1b82d`); M18 killed |
| 2.3 | Placement before previous-proof matching unpinned | P3 | test gap | test added (`bb1b82d`); M19 killed |
| 2.4 | The bbs sample verifies through the direct path; narrowing sentence unscoped | P3 | no (sample) / yes (docs) | sample comment; CHANGELOG scoped to the pipeline |
| 2.5 | "`Context` holding a JSON null element" reads as `[null]` | P3 | yes (docs) | reworded; long lines rewrapped |
| 2.6 | `@context` prefix check compares numbers by spelling | P3 | no | follow-up (above) |
| 2.7 | Array-valued `domain` refused | P3 | no | follow-up (above) |
| 2.8 | `AddProofAsync` builds on a malformed predecessor | P3 | no | follow-up (above) |

Pass 2 also ran a 15,000-case generated differential against its own §3.3.2/§3.3.5 verifier: no case where head
accepts and the spec rejects (base: 12 in one seed); and verified at head every proof base creates (42, every suite).
These are the sub-agents' results, reported.

## Claim audit

| Claim | Where | Kind | Evidence | Verdict |
|---|---|---|---|---|
| JCS hashed a re-serialized model; null `id`…`@context` added without the key verified through `Verify` and `VerifyAsync` | CHANGELOG Security | behaviour | revert proof: 24 + 24 rows `Verified` true on base | holds |
| A conforming verifier rejects it | CHANGELOG Security | behaviour | repro spec computation `False` per member | holds |
| 1.0.0 through 2.1.0 affected, 0.1.0 previews too | CHANGELOG Security | scope | published 1.0.0 / 2.1.0 runs; `git show` at every tag | holds |
| JCS now hash the received proof minus `proofValue`; direct `VerifyProof` hashes the model | CHANGELOG, PRD FR-5, XML | behaviour | M1, M2, `DirectSuiteEntryPoint…` | holds |
| Null modeled member refused, every suite, `Verify`/`VerifyAsync`/`VerifyBaseProof`/`VerifyBaseProofAsync` | CHANGELOG, PRD FR-3, XML | behaviour, per entry point | Core (3 keys, both paths), Rdfc (2 suites both paths, bbs base both, derived), Legacy (4 combinations) | holds |
| Even when the signer signed the null | CHANGELOG, PRD | behaviour | `NullTheSignerIncluded…` (24 rows) | holds |
| Verification method not resolved | CHANGELOG, XML | behaviour | `…BeforeTheResolverIsCalled` (24 rows), M7 | holds |
| Earlier checks keep their results (presence, expectations, `expires`, unsupported suite) | CHANGELOG, PRD, XML | behaviour | `NullReplacingASignedMember…`, `ExpectationChecks…` | holds |
| Extension members may still be null | CHANGELOG, PRD, XML | behaviour | `NullExtensionMembers…`, M4, M5, M18 | holds |
| §2.1 / §1.3 / §4.4 step 4 / §3.3.2 / §3.3.5 / JSON-LD step 13.4.3.1 | all | citation | read at the W3C TRs (`scratchpad/i100/specs`) | holds |
| RDFC suites, bbs, legacy RDFC verified a null `id`; RDFC verified null `expires`…`previousProof` | CHANGELOG | behaviour | revert proof (Rdfc, Legacy rows) | narrowed to what was run |
| Legacy JCS still accepts null extension and document members | CHANGELOG | behaviour | `JcsVariant_ThroughThePipeline_StillStripsNullExtensionAndDocumentMembers` | test added |
| No suite creates a proof with a null modeled member except legacy JCS | CHANGELOG | absolute | `createnull.cs` matrix; `WhenWritingNull` for every other member | narrowed ("modeled") |
| Legacy JCS variant now refuses those options; RDFC variant replaces them | CHANGELOG | behaviour | `JcsVariant_RefusesToEmitANullContext`, `RdfcVariant_Replaces…` | narrowed (JCS variant) |
| bbs derivation (`DeriveProof`, `DeriveProofById`) refuses a null modeled member / missing `type`; selection first for `cryptosuite` / selected `id` | CHANGELOG, PRD | behaviour, per entry point | `Bbs2023_Derivation_…`, `Bbs2023_DerivationById_…`, selection test | test added (ById) |
| The pipeline refuses a null proof `@context` (issue #65 text corrected) | CHANGELOG, README, PRD FR-4 | behaviour | `Rdfc_JsonNullProofContext_IsRefused…`, Legacy rows | holds (unreleased text) |

## Review

### PR #103 review, round 1 (review 6398809444 on `45a2578`, 2026-12-17T19:40:07Z)

One thorough review; no PR or inline comments. No production blocker found.

**Findings.**
- **[P2] A test that fails from 2027-01-01.** `ExpectationChecksThatRefuseFirst_KeepTheirResults_ForAProofWithANullMember`
  signs `expires` 2027-01-01 and its final loop verified without a `VerificationTime`; the pipeline checks expiry
  against `UtcNow` before the null check. Valid.
- **[P3] The bbs-2023 derivation entry overstated prior behaviour.** It implied any null modeled member had derived
  a proof; a null `proofValue` already threw ("The base proof carries no proofValue."). Valid.

**Reproduction on `45a2578`.**
- Clock mutant (the pipeline's `UtcNow` replaced by a fixed instant, `scratchpad/i100/tools/clock.py`), whole Core,
  Rdfc and Legacy test projects: at 2027-01-01T00:00Z and at 2099-01-01, Core 3 failures, exactly the three rows of
  that test, each "…to be "The proof member 'domain' is null." … but "The proof has expired."". Rdfc 1,605 and
  Legacy 633 pass. At 2000-01-01 everything passes. The pipeline's expiry check is the only clock the Data Integrity
  code reads (`grep UtcNow src`), so no other test of this PR, and no other test in those projects, depends on it.
- Prior behaviour at `379ab61`, every claim per entry point (`scratchpad/i100/priorprobe/probe.cs`,
  `scratchpad/i100/legcs/probe.cs`, both my runs):
  - bbs-2023 derivation, both `DeriveProof` and `DeriveProofById`: a null `expires`, `challenge`, `domain`, `nonce`,
    `previousProof` or `@context`, or no `type`, derived a proof that verifies and carries `type` and no null; a null
    `type` (data loss), `created`, `verificationMethod`, `proofPurpose` (header mismatch), `proofValue` ("carries no
    proofValue") or a null replacing a signed `id` (header mismatch) threw; a null `cryptosuite`, and a null `id` under
    `DeriveProofById`, failed selection. A null `id` added to a base proof without one derived (`DeriveProof`, the
    base run of the test). *Correction (2026-12-18, round 2):* the fixture signed `created` and lacked `expires`,
    `challenge`, `domain`, `nonce` and `previousProof`, so this measured an added null for those five and a replaced
    one for `created`. Both timestamps, and every optional member, behaved by form: an added null derived, a null in
    place of a signed value failed with a BBS header mismatch (round 2 below).
  - bbs-2023 base verification (`VerifyBaseProof`, `VerifyBaseProofAsync`) and derived verification (`Verify`,
    `VerifyAsync`): a null `expires`, `challenge`, `domain`, `nonce`, `previousProof` added, or one replacing
    `@context`, verified.
  - RDFC suites (`Verify`, `VerifyAsync`, both suites): a null `id`, `expires`, `challenge`, `domain`, `nonce`,
    `previousProof` added, or one replacing `@context`, verified; a null replacing `created` did not.
  - Legacy, both variants: a null `id`, `cryptosuite` (both suites), `expires`, `challenge`, `domain`, `nonce`,
    `previousProof` or `@context` added verified; the JCS variant emitted a caller's JSON-null `Context` as
    `"@context":null` and the pipeline verified it; the RDFC variant substituted the document's `@context`.

**Fix.**
- `f4da55d`: the loop verifies at a fixed instant before the expiry (2026-12-16); the 2028 expiry check stays.
  At `a0e9c60` the clock mutant at 2027-01-01, 2099-01-01 and 2000-01-01 passes every Core, Rdfc and Legacy test.
- `e317dc3`: the CHANGELOG bbs entry states the prior behaviour above; the derivation test is a theory over every
  modeled member but `cryptosuite`, on both entry points, over a base proof with and without a signed `id` (base:
  12 of 12 rows fail, 7 with "no exception was thrown" and 5 with the old message). The narrowing bullet names what
  was added and verified. The model docs say a null member reads as unset, as an absent one does, apart from `type`.
- `a0e9c60`: from the adversarial pass over the delta (below).

**Adversarial pass over the delta** (independent sub-agent at `e317dc3`, brief without my conclusions; no P1/P2):

| # | Finding | Severity | Disposition |
|---|---|---|---|
| r1.1 | "The legacy JCS variant verified a null modeled member" broader than base | P3 | narrowed to the added members base verified (`a0e9c60`) |
| r1.2 | Undisclosed narrowings: a null replacing `@context` on RDFC/bbs; an added null `cryptosuite` on legacy proofs | P3 | reproduced at base (my runs); CHANGELOG lists both; legacy `cryptosuite` row added |
| r1.3 | "hashed without it" false for the JCS suites, which hash the received null | P3 | scoped to the suites that hash the model (`JsonInputCheck` ×3, PRD FR-3) |
| r1.4 | No test of a null member inside a proof set; mutants M15/M16 survived | P3 | tests added: JCS set fails that proof only, bbs derivation from a set; M15 killed by the derivation theory (12), M16 by `NullMember_InOneProofOfASet_FailsThatProofOnly` (3); base: the set test fails with `Verified` true |
| r1.5 | The derivation theory's comment misdescribed most rows | P3 | reworded |

The pass also reported: no other clock dependence (three fixed clocks, and tr_TR/th_TH cultures at UTC+14/−11),
every clause of the bbs entry matching base and head, and its mutant table (all killed but M15/M16, now killed).

**Gate at `a0e9c60`.** Release build `/warnaserror` 0 warnings, 0 errors; tests ApiSurface 9, DI 11, Cose 228, Jose
2,156, Legacy 633, Rdfc 1,615, Core 938: 5,590 passed, 0 failed, 0 skipped; ac-6, ac-7, ac-9 exit 0; 16 samples exit
0; whitespace clean.

**Not folded in (owner's call).** The two owner decisions in the PR body stay open (null refusal for every suite;
`@context` in the rule). The reviewer did not rule on them. *(Decided 2026-12-17 by the owner: yes to both; see
Decision 2.)*

### PR #103 review, round 2 (review 6403942598 on `f1ef6e7`, 2026-12-18T02:52:06Z)

One thorough review, "Ready to merge", with one non-blocking P3 the owner asked to fix in this PR; no PR or inline
comments. The reviewer confirmed the round-1 P2 fixed (clock at 2027-01-01 in isolated copies: three rows fail on
`45a2578`, pass on `f1ef6e7`; the 2028 expiry assertion kept).

**Finding.** [P3] The CHANGELOG bbs-2023 entry described `created` and `expires` by member, but the fixture signs
`created` and lacks `expires`: the old behaviour depends on whether the null is added or replaces a signed value.
Valid.

**Reproduction on `379ab61`** (`scratchpad/i100/matrix/probe.cs`, my run; every modeled member, added where the proof
lacked it and in place of a signed value, on every entry point the docs make prior-behaviour claims about):
- The reviewer's table holds on both derivation APIs: a null `created` or `expires` added derived a proof that
  verifies; one in place of a signed value threw "The base proof's BBS header does not match …".
- The same split holds for every optional member (`id`, `created`, `expires`, `challenge`, `domain`, `nonce`,
  `previousProof`): on the RDFC suites (`Verify`, `VerifyAsync`), bbs-2023 base verification (sync, async), derived
  verification (sync, async) and derivation (both APIs), and the legacy suites (both variants, `Verify`,
  `VerifyAsync`), an added null verified or derived, a replacing one was refused. Exceptions: a null in place of the
  proof's `@context` verified or derived on the RDFC suites, bbs-2023 and legacy RDFC; a null `@context` or
  `cryptosuite` added to a legacy JCS proof, and a null `cryptosuite` added to a legacy RDFC proof, verified; a null
  `type`, `verificationMethod`, `proofPurpose` or `proofValue` was always refused, and a null `cryptosuite` on a Data
  Integrity proof failed dispatch.
- Same imprecision found in the round-1 narrowing bullet: it omitted an added null `created` on the RDF suites and
  legacy, which base verified.

**Fix** (docs and tests only, no production change).
- CHANGELOG: the bbs-2023 entry and the narrowing bullet state the old behaviour by form (added versus in place of a
  signed value), member by member, as measured; the round-1 plan text above carries a dated correction.
- Test: `Bbs2023_Derivation_RefusesANullOptionalMember_AddedOrReplaced`, a theory over the seven optional members ×
  added/replaced, on `DeriveProof` and `DeriveProofById` (not for `id`, which `DeriveProofById` selects by), with a
  positive control that the base proof derives before the null is set. On `379ab61`'s `src`: 14 of 14 fail, the 7
  added rows with "no exception was thrown", the 7 replaced rows with the header-mismatch message.

**Gate.** Release build `/warnaserror` 0 warnings, 0 errors; tests ApiSurface 9, DI 11, Cose 228, Jose 2,156, Legacy
633, Rdfc 1,629, Core 938: 5,604 passed, 0 failed, 0 skipped; ac-6, ac-7, ac-9 exit 0; whitespace clean. The new rows
read no clock (derivation does not check `expires` against the time). Claim audit: each changed sentence matches a
matrix line, per member, form and entry point. No adversarial pass: a docs-and-tests delta (owner's instruction).
