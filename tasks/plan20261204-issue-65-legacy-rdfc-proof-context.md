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
| Some existing renamed-context fixtures take an earlier rejection path. | Recorded above. Dedicated binding checks continue to exercise context-consistent cases. |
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
