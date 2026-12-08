# Plan — PR #82 re-review at `01eeb63`

**Owner intent:** re-review PR #82 at `01eeb636bf39d4cf29d5a82f7104bbf9f7b400fa`, the author's answer to
reviews 6205352879 and 6205396050, and post the result.

## Decisions

- Base `799a66871eb21a27b3a73d17c698f05d511fa0bf` (`main` when the PR was last synced), head
  `01eeb636bf39d4cf29d5a82f7104bbf9f7b400fa`, previous reviewed head
  `30784b64300589fa18d843bee3494dd50c3a55ff`. Scope: `30784b6..01eeb63`, then the whole diff against the
  base for regressions.
- Review only. No production edits. The owner's workspace edits are left alone; this file is the only
  file written in the checkout.
- Isolated copies: detached worktrees of the head and the base in the session scratchpad.
- One adversarial sub-agent, given the round's diff and the author's claims and none of my findings.
- Posting is authorized (the first review was posted on request and this is its re-review). State is
  COMMENT.

## Checklist

- [x] 1. Identify the PR: head, commits, reviews, the author's reply (comment 7444231184), CI.
- [x] 2. Prior findings first: replay each probe on the new head; mark fixed or open.
- [x] 3. Read the round's diff; tests bite (base failures, mutants); claim audit of the new text.
- [x] 4. Adversarial reviewer; reproduce what it reports. (Back after the review was posted; follow-up posted.)
- [x] 5. Recheck head and CI, post, record the outcome.

## Results

**Posted:** https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205599029
(COMMENT, on `01eeb636bf39d4cf29d5a82f7104bbf9f7b400fa`; head and comments rechecked immediately before
posting).

**Follow-up posted:** https://github.com/moisesja/dataproofs-dotnet/pull/82#pullrequestreview-6205691611
(COMMENT, same head), after the adversarial pass finished.

**Verdict:** ready to merge; no P1, no P2. First stated as subject to the adversarial pass on this
round; the follow-up confirms it.

**Prior findings**

- Follow-up (verifier mutant survived): fixed. The mutant now fails 5 tests; the 272-byte variant fails 2.
- P3-1 (PR body): fixed. `ed18055` keeps its empty commit body.
- P3-2 (holders on 2.1.0): fixed, `CHANGELOG.md:14-16`.
- P3-3 (CHANGELOG wording): fixed; the 2.0.0 entry was reverted instead of versioned (N1).
- P3-4 (XML docs): fixed.
- P3-5 (test gaps): fixed. Zero-message store-signature mutant is caught only by the new test; both
  limit mutants are caught.
- P3-6 ("two sample disclosures"): fixed.

**New (all P3, none blocking)**

- **N1.** Issue #70's "Known limitations entry is closed" item is unmet after the revert at
  `CHANGELOG.md:1007`.
- **N2.** The helper's "missing mandatory statement" case (`BbsDisclosureAssertions.cs:27-28`) is
  rejected by the index range check, not the header binding. The changed-issuer case pins the header.
- **N3.** A mid-sentence line break at `CHANGELOG.md:14`; "Holders on 2.1.0" was only checked for 2.1.0.

- **N4 (follow-up).** `Bbs2023Cryptosuite.cs:319-322` lists an empty message list as an
  `ArgumentException` cause. NetCrypto 1.9.1's `SignBbsAsync` contract says an empty list is not a fault
  and a store advertising `BbsSign` must accept it. My P3-4 quoted the 1.7.1 behaviour and led there.
- **N5 (follow-up).** Three checks are unpinned for the new shapes (shape-conditional mutants pass all
  1,329 Rdfc tests): the holder's base-signature check (`:945`), the proof-options binding (`:712`), the
  holder's header-consistency check (`:937`).
- **N6 (follow-up).** The `mandatoryPointers` docs dropped "not part of a value"; still enforced.

**Tests and CI**

- The round changes only XML comments under `src/` (filtered diff is empty).
- Full suite on `01eeb63`: 4,942 pass, 0 skipped. `gh pr checks 82`: 12 of 12 pass.
- Seven mutants, each caught: two verifier mutants, two limit mutants, the zero-message
  store-signature mutant, the two guard removals.
- The head's tests on `main`'s source (`799a668`): 10 fail (the earlier 8 plus the `[""]` parity row and
  the zero-message lying-store test).

**Adversarial reviewer** (one sub-agent, given the round's diff and the author's claims, not my
findings). No P1 or P2; 54 mutants, 38 killed.

| # | Claim | Severity | Introduced? | Disposition |
|---|---|---|---|---|
| 1 | Base-signature check skipped for zero messages or zero selective indexes passes all tests | P3 (test gap) | Yes, the shapes are new | Reproduced (both variants, 1,329 pass; head refuses a flipped signature on both shapes). Posted as N5. |
| 2 | Proof-options binding skipped for zero selective indexes passes all tests | P3 (test gap) | Yes | Mutant reproduced (1,329 pass). The re-pointed `ProofOptionsBindingTests` demonstration is reported, not rerun. Posted as N5. |
| 3 | Header-consistency check skipped for zero selective indexes passes all tests | P3 (test gap) | Yes | Reproduced (1,329 pass). Posted as N5. |
| 4 | "Missing mandatory statement" case hits the index range check | P3 (test quality) | Yes, this round | Same as my N2, reached independently. The renumbered-index result is reported, not rerun. |
| 5 | `ArgumentException` text contradicts NetCrypto 1.9.1 | P3 (docs) | Yes, this round | Confirmed against `NetCrypto.xml` 1.9.1. Posted as N4. |
| 6 | "not part of a value" dropped from `mandatoryPointers` | P3 (docs) | Yes, this round | Confirmed by the diff. Posted as N6. |
| 7 | CHANGELOG does not mention issuers on 2.1.0; "13 focused tests" has no filter | nit | Yes | Not posted. |
| 8 | Core verification mutants on the new shapes are killed; 2.1.0 claims and interop hold | none | n/a | Agrees with my runs. |

**Limits:** the first review's tamper matrix, 2.1.0 package check and reverse JavaScript interop were
not rerun (production code is unchanged apart from comments). Native AOT parity and the sample runs
were not rerun locally (CI `ac-12` and `ac-9` are green).

**No product source changed.**
