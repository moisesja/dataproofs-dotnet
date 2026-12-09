# PR #90 review response, round 1

Owner's request (2026-12-08): "address these findings", review 6241526753 on `9cb490b`. This lifts the
2026-12-08 hold on PR #90 only. It does not lift the hold on the stacked PRs #91, #95 and #96.

Branch `feat/issue-69-bbs-proof-set-derivation`, worktree `/private/tmp/dataproofs-issue69-20261204-7a84b7c`.
The branch is at `9cb490b` (one commit on #89's early head `7a84b7c`). It conflicts with `main` (`f7909a5`) in
four files: `Bbs2023Cryptosuite.cs`, `dataproofs-prd.md`, the BBS sample README and the samples-coverage report.

## Findings, checked on 9cb490b

1. **Second public `DeriveProof` overload.** Confirmed. `Bbs2023Cryptosuite.cs:652` adds
   `DeriveProof(..., string? proofId)` next to the 2.1.0 three-parameter method. That breaks
   `var derive = suite.DeriveProof;` (CS8917) and `GetMethod("DeriveProof")` (`AmbiguousMatchException`). PR #88
   fixed the same problem for `VerifyProof`, and `Bbs2023SourceCompatibilityTests` on main pins it.
2. **Timestamp checks lost in the conflict.** Confirmed. On main, `DeriveProof` checks the selected proof's
   `created` and `expires` right after `SplitProof(securedBaseDocument)`. The PR rewrites that line to
   `SplitProof(securedBaseDocument, proofId)`. Taking the PR side drops both checks.
3. **Holder contract, docs and tests contradict proof-set derivation.** Confirmed on main's side. Main's
   `VerifyBaseProof`/`VerifyBaseProofAsync` XML docs (`:525`, `:547`), the comment at `:571`, README L96-110,
   the PRD FR-12 holder paragraph and the CHANGELOG #68 entry all say derivation refuses a proof that is not a
   single object. `Bbs2023ConformanceTests.BaseDocumentWithAProofArray_IsRefusedAsDerivationRefusesIt` asserts
   it for derivation too. After the merge, derivation accepts a singleton array, refuses two copies as
   ambiguous, and refuses a scalar with the new shape message.

## Decisions

0. Version: unchanged, unreleased 2.2.0. The overload being renamed has never shipped. The 2.1.0
   three-parameter `DeriveProof` keeps its signature and behaviour for a single proof object.
1. **Rename the ID overload to `DeriveProofById`. Its `proofId` becomes a non-null `string`, and null throws
   `ArgumentNullException`.** With its own name, a null "select the unique proof" would only repeat
   `DeriveProof`. Ordinal ID comparison is unchanged. With a single `DeriveProof`, the `<see cref="DeriveProof"/>`
   references compile again (CS0419 goes away).
2. **Holder APIs keep refusing a proof array** (review finding 3: "keep the existing assertions for
   `VerifyBaseProof` and `VerifyBaseProofAsync`"). This closes the question left open on 2026-12-07. Instead of
   adding proof-set selection to the holder APIs, the docs give a recipe: copy the document with `proof` set to
   the chosen BBS entry, verify that copy, and derive from that same copy. The holder then derives from exactly
   what it verified. The recipe gets a test, so the README sentence has evidence.
3. Sync main **by merge**, not rebase. Pushed history is not rewritten.

## Steps

- [ ] Merge `origin/main` into the branch. Resolve:
  - `Bbs2023Cryptosuite.cs`: keep the selector, and put main's `created`/`expires` checks immediately after
    selection. Keep main's `selectivePointers` doc (empty list) on both entry points.
  - PRD: main's FR-12 holder paragraph, rewritten for finding 3, plus the proof-set paragraph, in one section.
  - Sample README: main's text plus the proof-set paragraph, without the contradiction.
  - Samples-coverage report: regenerate, don't hand-merge.
  - Build and run the full suite after the merge to record the three expected conformance failures as the
    baseline.
- [ ] Finding 1, tests first:
  - Add `DeriveProof_MethodGroupAndNameLookup_StillBindAsIn210` to `Bbs2023SourceCompatibilityTests`. It fails
    to compile (CS8917) on the merged tree before the rename.
  - Rename to `DeriveProofById` with a null guard. Update PublicAPI.Unshipped, the sample, the AOT smoke path,
    `Bbs2023ProofSetTests`, CHANGELOG, README, PRD and the sample README.
  - Add a null-`proofId` test.
- [ ] Finding 2, tests first:
  - Proof-set tests, through both `DeriveProof` and `DeriveProofById`, where the selected BBS base proof has a
    malformed `created`, then a malformed `expires`. Each asserts its own diagnostic.
  - Over-rejection control: a sibling proof with a malformed timestamp does not stop derivation from a valid
    selected proof.
  - Mutants: drop each check after selection. Move the checks before selection (they must apply to the selected
    proof, not to `proof[0]`).
- [ ] Finding 3:
  - Split the conformance test. The holder assertions stay as they are for 1, 2 and 0. The derivation
    expectations move to their own test: a singleton derives, two copies refuse as ambiguous, a scalar refuses
    with the shape message.
  - Fix the XML docs at `:525`/`:547` and the comment at `:571`. Fix README L96-110, PRD FR-12 and the
    CHANGELOG #68 entry ("Like derivation, …").
  - Add the holder recipe to README (and the sample README, if it belongs there).
  - Add a test for the recipe: a set of [EdDSA, BBS base]. `VerifyBaseProof` refuses the set. The single-proof
    copy verifies, and `DeriveProof` on that copy succeeds.
- [ ] `dataproofs-verify` (build, full tests, gates, samples, interop, local AOT legs).
- [ ] `adversarial-review` over the repair (merge resolution, rename, timestamp placement).
- [ ] `claim-audit` on every new or edited sentence, including the PR body and the reply.
- [ ] Push. Reply on the PR naming review 6241526753, with the commit and test for each finding. Rewrite the PR
  body. Record the round in `tasks/plan20261204-issue-69-bbs-proof-set-derivation.md`. Arm a watcher.

## Not folded in (owner's call)

- Proof-set selection in `VerifyBaseProof`/`VerifyBaseProofAsync`, with ID overloads (my 2026-12-07
  recommendation). The review asks to keep the refusal. The recipe above covers the need without new API.
- Syncing #91, #95 and #96 onto the new #90 head. They will need the rename and the merge. They stay on hold.

## Review

- Rounds 1-3, both adversarial passes and the whole-PR pass are recorded in
  `tasks/plan20261204-issue-69-bbs-proof-set-derivation.md` (merged with the PR).
- Review 6247208927 on `9862d96` (2026-12-08T18:48:06Z): ready to merge. One nonblocking request was to qualify
  the plan's "single-object successes are byte-identical". The finding holds: the pass compared reveals with
  `proofValue` removed, against base `f7909a5`.
- The owner merged #90 at 18:50:47Z as `95c3272` (tree identical to `9862d96`). Main CI run 48135072935 succeeded,
  and #69 is closed.
- My plan correction, commit `1e9b079`, was pushed after the merge. The push recreated the deleted head branch, and
  I deleted it again; no CI ran. `1e9b079` is only on the local branch `feat/issue-69-bbs-proof-set-derivation`.
  It needs a route to `main`, which is the owner's call. No reply has been posted to 6247208927 yet.
- The four scratch worktrees are removed. The #90 worktree stays until the plan correction has landed.

