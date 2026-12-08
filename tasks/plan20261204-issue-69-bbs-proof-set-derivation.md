# Plan for issue #69

Branch `feat/issue-69-bbs-proof-set-derivation` starts at
`7a84b7c5b6543d149de99eadc1faebc4af4ee40c` from PR #89. The milestone
workflow is approved.

The owner wants a holder to derive from an independent BBS base proof in a
Data Integrity proof set, optionally selecting its ID, and to receive only
the derived proof. A one-element proof set should work like a proof object.

## Evidence

The predecessor's `SplitProof` requires an object and cannot select from
an array. The BBS Candidate Recommendation Draft of 10 September 2026
§3.3.3 takes a single base proof. In steps 3–6 it copies that proof, replaces
its proof value, and sets the reveal's proof member. VC Data Integrity 1.0
§2.1.1 defines a proof set as unordered. Its §4.3 separates the unsecured
document from its independent proofs and re-embeds only the matching proof
graphs when constructing a chain.

## Decisions

0. Target the 2.2.0 milestone (strike if wrong). Versioning and publication
   follow the separate release procedure.
1. *(Superseded in review round 1: the ID selector is `DeriveProofById` with a
   non-null `proofId`, so `DeriveProof` keeps one overload.)* Keep the three-parameter
   public method and add a four-parameter overload
   accepting a nullable proof ID with an ordinal comparison. Changing the
   existing signature would break compiled callers. Choosing the first
   match would make an unordered set depend on its serialization order.
2. Filter by BBS cryptosuite and optional ID, using the baseline base header
   to distinguish competing BBS proofs. Fully parse and check the selected
   proof at the existing validation boundary. Preserve the single-entry
   parsing diagnostics. A proof header alone does not establish validity.
3. Document that selective disclosure supports independent proof sets.
   BBS derivation does not reconstruct a chain whose validity depends on
   preceding proof graphs. Keep signed proof options, including existing
   standalone handling of previousProof, rather than emitting altered
   proof options that would invalidate their issuer binding.
4. Keep the existing independent BBS issuance and EdDSA pipeline paths.
   Adding BBS issuance to the single-message pipeline requires a separate
   signing contract that this issue does not request.

## Checklist

- [x] Prove ordinary proof-set rows fail on the predecessor.
- [x] Implement selection, optional ID, exceptions and usage documentation.
- [x] Run focused controls, complete local gates and review the diff.
- [ ] Open the stacked PR and hand off external review.

## Review

- On predecessor `7a84b7c`, the original five rows all failed at the
  existing single-object requirement. The genuine EdDSA sibling verified
  independently before derivation reached that boundary.
- The first complete Release candidate built without warnings or errors and
  passed 4,930 tests with no skips. Pinned JavaScript verified four
  disclosures, including the exact-ID array derivation.
- The first independent static pass found no blocking issue. The API remarks
  document how a base header contributes to ambiguity before payload validation.

- Ordinary negative controls on a detached candidate checkout proved the
  new tests detect three lost behaviors.

  | Removed behavior | Expected failures | Other tests passing |
  | --- | ---: | ---: |
  | Exact proof ID filtering | 4 | 8 |
  | Base and derived header distinction | 1 | 11 |
  | Refusal to choose the first ambiguous base proof | 2 | 10 |

- The second independent static pass found no blocking issue. It verified
  the precise legacy XML reference, the proof-set AOT smoke path and the
  RDFC proof-set documentation.
- Release results included ApiSurface 7, Core 745, Cose 129, DI 11, Jose
  2,071, Legacy 609 and Rdfc 1,358. The dependency, API and coverage
  gates passed. The coverage report shows 652 public members, 650 covered,
  two allowlisted and zero uncovered on the full stack. All 16 samples
  exited successfully. The four macOS arm64 JIT/AOT legs, deterministic
  comparison, artifact cross-verification and the IL warning scan passed.
- Hosted CI and external review follow stacked PR creation.

### PR #90 review, round 1 (review 6241526753 on 9cb490b, 2026-12-08T13:28:59Z)

Findings, each confirmed on `9cb490b` or on the merge with `main` (`f7909a5`):

1. A second public `DeriveProof` overload broke `var derive = suite.DeriveProof;` (CS8917) and
   `GetMethod("DeriveProof")` (`AmbiguousMatchException`) for 2.1.0 callers.
2. The merge conflict at `SplitProof` could drop main's `created`/`expires` checks on the base proof.
3. Main's holder docs, README, PRD, CHANGELOG and one conformance test said derivation refuses a proof
   array. On the merged tree, `dotnet test` on Rdfc gave 1,536 passed, 3 failed, 0 skipped: the three rows of
   `BaseDocumentWithAProofArray_IsRefusedAsDerivationRefusesIt`.

Owner decisions (2026-12-08): merge `main` by merge; name the ID selector `DeriveProofById` with a non-null
`proofId`; keep the holder APIs refusing arrays and document "verify a single-proof copy, derive that copy".

Commits:
- `73f43ec`: merge of `main`. It keeps the selector and runs main's timestamp checks on the selected proof.
  It is red on finding 3 by design.
- `727321c` (finding 1): adds `DeriveProofById` and a `DeriveProof` method-group and name-lookup test. Before
  the rename that test failed to compile (CS8917). With the method-group line removed, it failed with
  `AmbiguousMatchException`.
- `7744d15` (finding 2): proof-set timestamp tests through both entry points, with unselected-sibling
  controls.
- `bf260d9` (finding 3): splits the conformance test (the holder assertions are unchanged), corrects the
  docs, and adds a recipe test over a real EdDSA sibling.
- `1b3df70` (claim audit): narrows the PRD selection claim, and adds tests for null pointers, a derived proof
  that shares the ID, and a lone derived match.

Mutants, all killed (proof-set and array tests):

| Mutant | Tests failing |
| --- | ---: |
| Drop the `created` check | 2 |
| Drop the `expires` check | 2 |
| Drop both (the PR side of the conflict) | 4 |
| Check `proof[0]` instead of the selected proof | 10 |
| Check every entry in the set | 5 |
| Holder APIs accept arrays | 4 |
| Derivation refuses arrays again | 20 |
| No header filter between several matches | 2 |

Verify on `bf260d9`:
- Release build: 0 warnings, 0 errors (`--no-incremental`).
- Tests: ApiSurface 8, DI 11, Cose 129, Jose 2,071, Core 796, Legacy 617, Rdfc 1,553; 0 failed, 0 skipped.
- ac-6 and ac-7 clean. ac-9: 653 members, 650 covered, 3 allowlisted.
- All 16 samples exit 0. `git diff --check` clean on the branch.
- Interop: 4 disclosures verify in the pinned JavaScript stack.
- ac-12 osx-arm64: four emits, `bls-resolver-conflict` on JIT and native, compare (29 values identical), four
  cross-verifies, and the IL scan with self-test.

`1b3df70` changes tests, the PRD and one comment. Its 24 proof-set tests passed locally, and hosted CI covers
the rest.

Adversarial pass over the repair: started on `bf260d9` before the push and finished after it (the owner said "push
now"). Its findings and their dispositions are in round 2.

Not folded in (owner's call):
- Proof-set selection in `VerifyBaseProof`/`VerifyBaseProofAsync`. The review asked to keep the refusal, and
  the README recipe covers the need.
- Syncing #91, #95 and #96 onto this head. They stay on hold.

### PR #90 review, round 2 (review 6242294643 on 654393f, 2026-12-08T14:14:58Z)

The review confirms the three round-1 findings are resolved. It asks for:
- a note that a proof `id` lets verifiers link presentations (BBS §6.2.4);
- a test that a header-only sibling counts toward ambiguity, through both entry points;
- optionally, no `GetString()` copy of competing proof values.

The owner said to do all three in this PR, together with the confirmed results of the adversarial pass.

Adversarial pass 1 (over `bf260d9`). I reproduced each finding on `654393f`, and on `f7909a5` where it says so:

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| F1 | `DeriveProofById` with a `proofId` of 715,827,882 characters or more throws OutOfMemory/Overflow (`ValueEquals`) | P2 (needs a 1.4 GB argument) | Yes, the ID API | Fixed in `be86f90` (length guard + ordinal compare); probe now gets `ProofGenerationException` at all three lengths |
| F2 | Suite and ID checks on a single proof object untested (mutants M8, M9 survived) | P3 | Yes | Tests added in `be86f90`; both mutants killed |
| F3 | Lone-derived-match diagnostic not pinned (M7) | P3 | Yes | Already killed by `1b3df70` (the agent tested `bf260d9`); `DeriveProof` variant added in `be86f90` |
| F4 | `DeriveProof` remark said inputs are copied before caller code can change them; the header's `GetSpan` runs before the pointers are copied | P3 | Yes (`9cb490b` wording) | Main's sentence restored in `f474369` |
| F5 | Tie-break copies whole competing proof values (50 MB sibling: about 148 MB allocated vs about 48 MB control) | P3 | Yes | Raw UTF-8 prefix in `be86f90`; now about 48 MB; allocation test added |
| F6 | A base proof naming `previousProof` derives into a reveal the pipeline refuses | P3 | No: on main for a single object; this PR extends it to sets | Documented in `f474369`; test in `be86f90`. Refusing at selection is not folded in (owner's call) |
| F7 | Wording: "returns only the derived proof"; ambiguity rule only on `DeriveProofById`; no guidance for ID-less or shared-ID sets; PRD "base proof kind"; plan Decision 1 stale | P3 | Yes | Fixed in `f474369` (PRD already in `1b3df70`) |

Not caused by this PR: `DeriveProof` sits in `PublicAPI.Unshipped.txt` although it shipped in 2.1.0. The v2.1.0
tag has the same entry. That is a release-procedure question.

Commits:
- `be86f90`: selector hardening (F1, F5) and tests (review item 2, F2, F3, and the evidence for F6 and the ID-linkage
  claims).
- `f474369`: docs (review item 1, F4, F6, F7). The sample now checks that both presentations carry the base
  proof's `id`; a negative control makes that check fail.

Mutants, all killed:

| Mutant | Tests failing |
| --- | ---: |
| `HasBaseHeader` always copies the value | 1 (allocation test) |
| No escape fallback | 4 |
| Escaped prefixes always count | 3 |
| Header filter on a single match | 2 |
| Single object ignores the ID | 2 |
| Single object unchecked | 3 |

At first the escaped derivation tests did not bite: `WithSet` re-serializes the JSON and drops the escape.
`WithRawSet` keeps the raw text, and the mutant now fails them.

Verify on `f474369`:
- Release build (`--no-incremental`): 0 errors under `/warnaserror`.
- Tests: ApiSurface 8, DI 11, Cose 129, Jose 2,071, Core 796, Legacy 617, Rdfc 1,576; 0 failed, 0 skipped.
- ac-6 and ac-7 clean; ac-9: 653 members, 650 covered, 3 allowlisted. All 16 samples exit 0. Branch whitespace
  check clean.
- Interop: 4 disclosures verify in the pinned JavaScript stack, and tampering is rejected.
- ac-12 osx-arm64: four emits (56 checks each), compare (29 values identical), four cross-verifies, and the IL
  scan with self-test.

Adversarial pass 2 over the fixes (`f474369`) finished after the push. It found no P1 or P2. I reproduced F1, F3
and F5 on `4f06f94`; F2 is caught by the new test.

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| F1 | `IdEquals` decoded every competing bbs-2023 `id`: a 20 MiB one cost 83,868,176 B against 41,925,104 B for an EdDSA sibling. The pass also reports that a 1 GiB `id` moved the `OverflowException` into `GetString`; that is not re-run here | P3 | Yes, `be86f90` | Fixed in `44fc374`: an `id` whose raw content is more than six times `proofId` is not decoded; both cases now 41,925,104 B |
| F2 | No test selected an escaped document `id` (a raw-byte comparison survived) | P3 | Yes | `DeriveProofById_MatchesAnIdWrittenWithEscapes` |
| F3 | An ID-less base proof beside another base proof is reachable only through a copy; docs left this case out | P3 | No (behaviour on `654393f`; sentences new) | Docs and a test in `44fc374` |
| F4 | "Avoid this linkage by omitting the `id`" overstated: other options such as `created` link too (§6.2.4) | P3 | Yes | Narrowed to `id`-based linkage |
| F5 | The pipeline refuses a dangling `previousProof`, but the suite's `VerifyProof` returns verified | P3 | No | Documented; asserted in the `previousProof` test |
| F6 | "Every option": null-valued members are dropped | P3 | Yes | "Every signed option" |

Mutants for `44fc374`, each killed: no upper bound on the `id` decode (allocation test fails), and raw-byte `id`
comparison (escaped-`id` test fails). No third pass: both fixes are small and each is backed by a mutant that fails
without it.

Verify on `44fc374`:
- Release build (`--no-incremental`): 0 warnings, 0 errors.
- Tests: Rdfc 1,579; the other projects as above; 0 failed, 0 skipped.
- ac-6, ac-7 and ac-9 pass, as do all 16 samples and the whitespace check.
- Interop: 4 disclosures verify.
- ac-12 osx-arm64: all legs pass, and compare finds 29 values identical.

Not folded in (owner's call):
- Refusing a selected base proof that names `previousProof` (F6). That would change `DeriveProof` for a single
  proof object as on main and 2.1.0. The docs now state the behaviour.

### PR #90 review, round 3 (review 6243867900 on 795dd76, 2026-12-08T15:36:11Z)

The review asks to narrow two claims before merge. I checked both against the code on `795dd76`:

1. **Copy avoidance.**
   - `HasBaseHeader` sends an escaped prefix through `GetString()`, which copies the whole value. Its comment
     said filtering reads only the prefix.
   - `IdEquals` decodes in full any ID within its size bounds. Its comment said a competing ID is not copied in
     full.
   - The PR body overstated both.
2. **`previousProof`.**
   - `DataIntegrityProofPipeline` signs a chained proof over the document with the matching predecessor proofs
     re-embedded.
   - Derivation recomputes the BBS header from the document with every proof removed, so a genuine chain base
     fails the header check.
   - The test's fixture names a predecessor but is signed over the plain credential.
   - So "a base proof that names a `previousProof` still derives" was broader than the test.

Fix in `dac8a0c` (wording only):
- The two code comments now state exactly when a copy is avoided.
- The XML remarks, README, PRD and the test comment use the reviewer's narrowing: derivation does not support
  bases whose signed input depends on predecessor proof graphs. An independently signed base naming a predecessor
  can derive a reveal, which the pipeline refuses.
- The PR body is updated to match.

Verify on `dac8a0c`: Release build with `/warnaserror` succeeds; Rdfc 1,579 passed, 0 skipped; `git diff --check`
clean. No code paths changed, so the earlier full gate on `44fc374` stands for everything else, and CI runs it all
again.

After three review rounds, a whole-PR pass against `main` comes before I call this ready (lessons, PR #62).

### Whole-PR pass (after three review rounds), `f7909a5...1b95c78`

An independent agent reviewed the whole diff against `main`. It found no P1 or P2. I checked each finding below
against the code on `1b95c78` (and `f7909a5` for messages):

| # | Finding | Severity | Introduced? | Disposition |
| --- | --- | --- | --- | --- |
| 1 | The sample comment said omitting the proof `id` avoids linkage; its presentations also share `created` and the mandatory `credentialSubject.id` | P3 | Yes | Comment and sample README corrected |
| 2 | "A malformed entry with that header makes the set ambiguous" holds only beside another base proof | P3 | Yes | "beside a base proof" |
| 3 | Single-proof refusal messages changed: missing or non-object `proof`; `cryptosuite` missing or not `bbs-2023` | P3 | Yes | CHANGELOG states it; test rows for a missing proof, a null proof and a missing `cryptosuite` |
| 4 | `DeriveProof` XML docs omit `ArgumentNullException` | P3 | No (on base too) | Documented; asserted in the null test |
| nit | PRD "It has its own name" had no clear antecedent; PR body said the PRD documents omitting the `id` | P3 | Yes | PRD names `DeriveProofById`; PR body corrected |

The pass also reported: 2.1.0 single-object successes are byte-identical; 11 of its own mutants were killed; native
AOT on osx-arm64 passed; every spec citation checked out.

Verify on the fix commit:
- Release build with `/warnaserror`: succeeds.
- Rdfc: 1,582 passed, 0 skipped.
- `git diff --check`: clean.
