# Plan for issue #65

## Owner intent

Keep legacy RDFC verification from accepting a proof while reporting an explicit
`@context` that the verification path ignored. The milestone target is 2.2.0.
This branch stacks on PR #84 at `60f47dd4596e1800e0a49494146e7ddc78096f74`.

## Evidence

`LegacyCryptosuiteBase.TryVerifyVariant` replaces a proof's context with the
unsecured document's only for RDFC, and `VerifyProof` returns the original proof
copy on success. The pipeline delegates its per-proof result to the suite.

The W3C EdDSA 1.1 specification §A.2.1.5 step 4 selects the unsecured document's
context for the Ed25519Signature2020 proof configuration. The vendored signed
Ed25519Signature2020 vector omits `@context` on the proof. The separate
`jsonld-signatures` generic implementation lets a supplied proof context override
its default. This repository needs a clear admission rule for its legacy profile.
[EdDSA 1.1 §A.2.1.5](https://www.w3.org/TR/vc-di-eddsa-1.1/#proof-configuration-ed25519signature2020)
[Digital Bazaar proof canonicalization](https://github.com/digitalbazaar/jsonld-signatures/blob/main/lib/suites/LinkedDataSignature.js#L218-L236)

## Decisions

0. Target the approved 2.2.0 milestone. Keep version, tags and publishing in the
   separate release procedure.
1. Check an explicit proof context against the document context in the RDFC
   attempt, using structural JSON equality. A conflicting explicit context
   makes that variant fail verification before canonicalization. An absent
   context continues to inherit the document context. With no document context,
   the proof context remains the context used to canonicalize the proof. The
   direct API can supply an explicit JSON-null element and compares it as such.
   The pipeline's nullable property reads a wire null as absence.
   **Amended 2026-12-06 (PR #85 review round 1, owner's decision):** the check now
   runs after canonicalization and before the signature check, so data loss keeps
   its own result code.
2. Keep the same context source for hashing and the same emitted proofs. Using
   an explicit mismatch as the proof configuration would change the document
   context rule. Normalizing the result would change the parsed-proof snapshot.
   Keep the JCS attempt independent, including when it follows a rejected RDFC
   attempt. A context conflict surfaces as an ordinary verification failure.
3. Test both algorithms through the suite and registered pipeline. Cover matching
   and absent proof contexts, the vendored contextless proof, a different explicit
   context, and independently successful JCS fallback. Keep the existing proof
   binding regression tests focused on their own mechanisms.

## Checklist

- [x] Verify issue scope, source paths, fixture shape and predecessor.
- [x] Add defensive tests and prove the mismatching-context case fails before the fix.
- [x] Add the shared RDFC guard and update the proof-contract docs.
- [x] Run the relevant focused and full verification gates.
- [x] Independently review the change and audit documentation claims.
- [ ] Open the stacked pull request and hand off external review.

## Review

In the existing legacy proof-options binding tests, cases that change only the
document context now reject earlier. Nested proof and context-consistent cases
still exercise binding, and `ProofOptionsBindingComparisonTests` continues to
exercise the shared comparison directly.

**Correction (2026-12-06, PR #85 review round 1):** treating those earlier rejections as acceptable
was wrong. Five binding rows no longer reached the comparison they exist to test, and they stayed
green with it disabled. They now respell the proof's context with the document's; see the round
record below.

| Check | Evidence |
| --- | --- |
| Predecessor test control | Five new rows fail on `60f47dd4596e1800e0a49494146e7ddc78096f74`, and 26 controls pass without skips. The failures are both algorithms through both entry points and the direct explicit-JSON-null case. |
| Over-rejection control | A disposable RDFC variant that rejects every document context fails five positive rows while six other controls pass. |
| Normal verification | Release build has zero warnings and errors. All 4,882 tests pass with zero skips. Project counts are API surface 7, DI 11, COSE 129, JOSE 2,071, Core 745, Legacy 604 and RDFC 1,315. |
| Dependency and API gates | Dependency hygiene, API surface, sample coverage and all 16 samples pass. |
| JavaScript interop | Pinned verifier accepts the normal and mandatory disclosure fixtures and rejects the changed-value controls. |
| Native AOT parity | All four macOS arm64 reports matched 29 deterministic values. Cross-verification passed in each direction, and the IL scanner found only known warnings. |
| Hosted CI | Runs when the stacked PR targets `main`. |

| Static-review finding | Disposition |
| --- | --- |
| A direct JSON-null element would be returned as a supplied context despite being ignored. | The RDFC guard compares it when the document supplies a context. Pipeline null deserialization retains the pre-existing absent-value behavior. The boundary test fails on the predecessor. |
| Some existing renamed-context fixtures take an earlier rejection path. | Recorded above. Dedicated binding checks continue to exercise context-consistent cases. **Corrected 2026-12-06:** that disposition left five binding rows vacuous; fixed in PR #85 review round 1. |
| Repair review | Second independent defensive static review found no blockers. |

| Claim | Evidence |
| --- | --- |
| Explicit context equality and inherited context | `ConstructedVariantOnlyTests` exercises the direct and registered pipeline paths for both legacy suites. |
| Proof-only context and supported earlier artifacts | Contextless-document rows and the vendored W3C `signedEdSig.json` pass. The existing legacy round-trip suite also passes. |
| Independent JCS behavior | Valid JCS proofs with their own context verify through the RDFC-first fallback. |
| Specification citation | §A.2.1.5 step 4 sets the proof configuration context from the unsecured document. |

### Main merged in after PR #84 landed (2026-12-06)

PR #84 merged into main as 131453a, and main CI passed on it. This branch took main by merge as
96f4adf; there were no conflicts. Against main, the PR still changes the same seven files with the
same line counts. GitHub had already retargeted PR #85 to `main`.

Verification at 96f4adf:

- The Release `/warnaserror --no-incremental` build had zero warnings and zero errors.
- 4,992 tests passed, with zero failed or skipped: API surface 8, dependency injection 11, COSE 129,
  JOSE 2,071, Core 789, Legacy 604 and RDFC 1,380.
- ac-6, ac-7 and the ac-9 coverage gate exited 0, and all 16 samples exited 0.
- `git diff --check` was clean on the branch against origin/main and on the tree.
- Not rerun locally: ac-1 interop and ac-12 AOT parity, which passed at 182d4a5, and ac-10. PR CI
  runs all three on this head; the branch never had PR CI before, because its base was not main.

### PR #85 review, round 1 (review 6212218514 on 2c53024, 2026-12-06T17:57Z)

The only review or comment on the PR. It made two requests and found that the production check is
correctly scoped to the RDFC attempt and keeps the JCS fallback.

**Findings**

1. Four binding rows (three expiry, one challenge) change the document context but keep the proof
   context copied at issuance. The new check refuses them before the binding comparison matters,
   so they stay green if the binding regresses.
2. The CHANGELOG said external proofs now "require a proof … from the issuer". Removing the
   conflicting proof context keeps the signing input and the `proofValue`.

**Reproduction.** A scratch copy of 2c53024 with mutants switched by environment variable. Whole
Legacy project, 604 tests:

| Mutant | Failures |
| --- | --- |
| none | 0 |
| binding comparison off | 5 |
| binding comparison and context check off | 15 |

Of the 10 extra failures, 5 are the context check's own rows. The other 5 are binding rows that the
check masked: the four the review named, and `ADataIntegrityProofCannotBePresentedAsALegacyOne`.
That row's eddsa-rdfc-2022 proof keeps its issued `@context` while the attack edits the document's
context in place.

**Fix**

- 790d230: a `Recontext` helper respells both the document's and the proof's `@context`.
  - Each of the five tests first verifies the respelled document, then edits only proof members.
  - The existing `Verified == false` assertions are unchanged.
- ba2c55e: the CHANGELOG now names the presentations the verifier accepts.
  - `Rdfc_RequiresAnExplicitProofContextToMatchTheDocument` asserts that the refused proof verifies
    with the same `proofValue` once its `@context` is removed or set to the document's.
  - That covers both suites and both entry points.
- b578fd6, fa8ddf7, 3ed9bb6 and 294843c: from the adversarial passes, below.

**Mutants at fa8ddf7.** Whole Legacy project, 608 tests:

| Mutant | Failures |
| --- | --- |
| none | 0 |
| binding comparison off | 10: the five restored rows and the five that already failed on 2c53024 |
| context check off | 5: the context check's own rows |
| `Recontext` no longer copies the context into the proof (run at 790d230) | 4 |

In that last run, the respelled-document assertions fail in the four tests that start from a legacy
proof. The fifth starts from an eddsa-rdfc-2022 proof, which canonicalizes under its own context.
For that row the evidence is the binding-off run.

**Adversarial pass 1 (independent sub-agent on ba2c55e).** No P1 findings. Each finding below was
re-run on head and on main before acting.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | The `Recontext` comment said each test shows the respelled document verifies. In the DI-to-legacy test, that verification runs the eddsa-rdfc-2022 suite. | P3 | repair | Reworded (fa8ddf7). |
| 2 | The CHANGELOG sentence on removing the context also covered a proof signed under its own context. Such a proof never verified: main and head both refuse it, with or without its context. | P3 | repair | Narrowed to proofs that verified before this change (fa8ddf7). |
| 3 | The plan's Review notes were stale. | P3 | repair | Dated corrections above. |
| 4 | The check ran before canonicalization. So a `ConstructedVariantOnly` suite, given an issued proof over a document whose context edit loses data, reported `PROOF_VERIFICATION_ERROR` instead of the `DATA_LOSS_DETECTION_ERROR` that main and the README give. | P2 (regression of a documented code; the agent rated it P3) | PR #85 (2c53024), not main | Owner chose to move the check after canonicalization (b578fd6). `Rdfc_DataLoss_IsReportedWhenTheProofKeepsItsIssuedContext` runs both suites and both entry points. Its 4 rows fail on 2c53024 and pass on main and on fa8ddf7. |
| 5 | Direct `VerifyProof` with `Context = default(JsonElement)`: main verifies it. The head fails closed with "Verification failed unexpectedly (InvalidOperationException)", from `DeepEquals` on an undefined element. | P3 | PR #85, not main | No change. It fails closed, issuance refuses the same value ("has a member with no JSON value"), and the pipeline never produces it. |

**Adversarial pass 2 (independent sub-agent on e176f02, the content of fa8ddf7).** No P1 or P2
findings.
- Across 376 probe rows and 96 rows with a throwing canonicalizer, nothing verifies that ba2c55e
  refused.
- Every result that changed from ba2c55e matches main again.
- A conflicting-context verification costs 2.94 ms, against 3.09 ms on main.
- A custom canonicalizer that throws `OperationCanceledException` propagates it, as on main.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | "Equals the document's as JSON" had no test. A mutant comparing raw text passed all 608 tests. | P3 | PR #85 | `Rdfc_ComparesTheProofContextAsJson` (3ed9bb6) presents the document's members in another order. It covers both suites and both entry points, and the raw-text mutant fails all 4 rows. |
| 2 | Chains. In a P-256 chain whose first proof carries a conflicting context and whose second proof was issued over it, removing or replacing the first proof's context fails the second. Main verifies the chain as issued. Ed25519 is unaffected, because its protected context overrides the nested term. | P3 | PR #85 | Reproduced on head and on main. The CHANGELOG remedy now excludes a context a later chain proof signed (294843c). |
| 3 | A document whose `@context` is `null` has the member, so the proof's own context is not used. DATA_LOSS on head and main. | P3 | no | "No `@context` member" in CHANGELOG, README and PRD (294843c). |
| 4 | The check's comment named only data loss; every canonicalization failure keeps its result. | P3 | b578fd6 | Comment corrected (3ed9bb6). |
| 5 | e176f02's message said a proof signed under its own context never verified. That is false when its context gives the same RDF. | P3 | unpushed commit | Message amended before push (fa8ddf7). |

No third pass: each fix above is small and backed by a mutant or a probe that fails without it.

**Verification at 294843c**

- The Release `/warnaserror` build had zero warnings and zero errors.
- 5,000 tests passed, with zero failed or skipped: API surface 8, DI 11, COSE 129, JOSE 2,071,
  Core 789, Legacy 612 and RDFC 1,380.
- ac-6, ac-7 and ac-9 exited 0, and all 16 samples exited 0. Whitespace was clean on the branch.
- Not run locally: ac-1, ac-10 and ac-12. The change reorders a verification-only check and edits
  tests and docs, with no serialization, packaging or RDFC output change. PR CI runs all three.

**Claim audit**

| Claim | File | Evidence | Verdict |
| --- | --- | --- | --- |
| A proof whose explicit `@context` differs from the document's is refused. | CHANGELOG | `Rdfc_RequiresAnExplicitProofContextToMatchTheDocument`: both suites, direct and pipeline | holds |
| A proof with no `@context` or one equal as JSON is accepted. | CHANGELOG | `Rdfc_UsesTheDocumentContextWhenTheProofOmitsIt`, the W3C vector, the set-to-document rows and `Rdfc_ComparesTheProofContextAsJson` | holds (test added, pass 2 #1) |
| With no document `@context` member, the proof's own is used. | CHANGELOG, README, PRD | `Rdfc_UsesTheProofContextWhenTheDocumentOmitsItsOwn`: both suites, both entry points | narrowed: "member" (pass 2 #3) |
| The signing input already took the document's context. | CHANGELOG | `WithDocumentContext` on the verification path at main and on this head | holds |
| A proof that verified before and is refused now verifies once its `@context` is removed or set to the document's, unless a later chain proof signed it. | CHANGELOG | The new rows: both suites, both entry points. The proofs of the form refused here verified on main (60f47dd). | narrowed (pass 1 #2, pass 2 #2) |
| Issued proofs carry the document's `@context` when it has one and verify as issued. | CHANGELOG | Issuance emits `WithDocumentContext(…)`. `Verify(strict, issued)` direct and pipeline; pipeline `AddProofAsync` round trips. | narrowed: "when it has one" |
| Data loss is reported as `DATA_LOSS_DETECTION_ERROR` under `ConstructedVariantOnly`. | README, unchanged | `Rdfc_DataLoss_IsReportedAsDataLossDetectionError` and the new issued-context rows | holds again after b578fd6 |

**Not folded in (owner's call):** none from this round.
