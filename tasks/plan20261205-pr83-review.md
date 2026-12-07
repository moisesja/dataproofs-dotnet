# Plan — PR #83 review (first review)

**Owner intent:** review PR #83 ("Skolemize expanded BBS JSON-LD while preserving source pointers",
closes #38) as the reviewer, be blunt and specific, and post the review.

## Decisions

- Head `c8dc5ddd024ad007dbc2aa55e93ca8d0fcf04f31` (commit `fb5c918` plus a merge of `main`), base
  `148e40c7e59eb292be126827738e746d0b2b1c5c` (`main`, the merge of #82). Diff scope `base...head`.
- Review only. No production edits. The owner's workspace edits are left alone; this file is the only
  file written in the checkout.
- Isolated copies: detached worktrees in the session scratchpad (head, base, and a head and a base copy
  for the adversarial reviewer). Mutations were applied to the scratch head copy and reverted.
- One adversarial sub-agent, given the diff and the PR's claims and none of my findings. No workflow.
- Posting is authorized by the request ("post a review comment"). State is COMMENT.

## Checklist

- [x] 1. Identify the PR: title, body, commits, reviews and comments (none), issue #38, lessons.
- [x] 2. Read the complete diff, callers, PRD FR-12, tests, the PR's plan file.
- [x] 3. Run tests, reproduce on head and base, adversarial reviewer (started; see Results).
- [x] 4. Recheck head and CI, post.
- [x] 5. Record the outcome.

## Results

**Posted:** https://github.com/moisesja/dataproofs-dotnet/pull/83#pullrequestreview-6206584656
(COMMENT, on `c8dc5ddd024ad007dbc2aa55e93ca8d0fcf04f31`; head and comments rechecked immediately before
posting, no other review or comment on the PR).

**Verdict:** do not merge until P2-1 and P2-2 are fixed or explicitly accepted. No P1.

**Findings**

- **P2-1, guard bypass (introduced by the PR).** `ExpandedSkolemization.cs:83-87` treats a value object
  as atomic only when `@language`, `@direction` or `@type` are spelled literally. With
  `{"v":"@value","lang":"@language"}` and `extra: [{"v":"x","lang":"en"},"x"]`, the pointer
  `/credentialSubject/extra/0/v` is accepted as selective and as mandatory; the reveal is
  `"extra":[{"v":"x"}]` and verifies, i.e. the plain `"x"` neighbour is disclosed or mandated instead of
  `"x"@en`. Same with `"t":"@type"`. Controls with literal keywords, and without the neighbour, are
  refused. Base refuses these documents outright.
- **P2-2, undeclared compatibility break.** A language map with an `id` (or `type`) entry is signable on
  `main`, whose selection copies those entries. Head no longer copies them. With a mandatory pointer
  `/credentialSubject/extra/en` into `{"en":"x","id":"halo"}` the `proofValue` differs
  (`FC8F68F1…` on base, `170CBFCF…` on head) and derivation across builds fails in both directions with
  "The base proof's BBS header does not match…". With the pointer selective both directions verify. Not
  run against the 2.1.0 package or the JavaScript reference.
- **P3-1, tests do not bite.** Deleting the per-selection `RequireSameDataset`
  (`Bbs2023Cryptosuite.cs:878`) fails 0 of 1,348 tests; deleting `WholeValues.Add(wrapper)` fails 0;
  making the compact fallback throw fails 4 (one positive row, three refusal-message tests).
  `Bbs2023_RejectsSelectingOnlyAnAliasedLanguageValue` passes without the code it names. No new test
  for a caller-supplied canonicalizer with a new shape.
- **P3-2, partial fix and lost diagnostics.** A `@json` value combined with a layout that needs the
  compact fallback is still refused (two reproductions). The refusal message no longer names a cause.
  `RdfcDocumentCanonicalizer.cs:168-175` plus `Bbs2023Cryptosuite.cs:824-827` turn any exception in the
  new path into that data-loss message with no inner cause and no fallback (no triggering input found).
  A holder on `main` cannot derive from a head-issued credential that holds a `@json` value; the
  CHANGELOG does not say holders need this release.
- **P3-3, cost.** 1,000 array entries: issue 5.9–7.4 s → 7.5–9.1 s, derive 8.6–9.2 s → 10.1–11.2 s
  (three runs). 3,000 entries: 110 s → 163 s and 117 s → 169 s (one run). Shared machine; verification
  unchanged. On the #92 path.
- **P3-4, design.** Not the expand → skolemize → compact algorithm #38 described: compaction output is
  aligned back onto the source heuristically, checked, and otherwise the old skolemizer is used, with
  the expanded layout's sets still applied. Implicit `@graph` objects get no identifier
  (VC-DI-ECDSA §3.4.7 gives one); refused on base and head alike. The new path is selected by
  `_canonicalizer as RdfcDocumentCanonicalizer`, so a wrapping canonicalizer keeps the old behaviour
  (by reading).
- **P3-5, commits and records.** One 624-line commit with an empty body; the PR's plan file still says
  it stacks on #82 at `ed18055` and reports 4,877 tests.

**Tests and CI**

- CI: all 12 checks pass on the head.
- `DataProofsDotnet.Rdfc.Tests` at the head: 1,348 passed, 0 skipped.
- Probe through the public API on head and base: 34 documents `main` supports give identical
  `proofValue`, identical reveals, and verify on both. The W3C wind base proof is byte-identical, and
  cross-build issue/derive on it verifies in both directions.
- Not run: the JavaScript interoperability check, Native AOT, the full solution locally.

**Follow-up posted:** https://github.com/moisesja/dataproofs-dotnet/pull/83#pullrequestreview-6206721359
(COMMENT, same head, rechecked before posting), after the adversarial pass finished. Verdict unchanged.

**Adversarial claims, re-run by me on head and base**

- Confirmed, posted as **P2-3**: pointers into a `@json` value that `main` accepted are refused on
  head. `"js":{"a":1,"id":"x"}` with mandatory `/credentialSubject/js/a` issues, derives and verifies
  on base; head refuses issuance, and refuses to derive from the base-issued proof. `"js":[1,2,3]`
  with all three indexes selective derives on base and is refused on head.
- Confirmed, posted as **P3-6**: an `id` redefined by a property-scoped context as an `@type: @id`
  property is copied into every selection through that node; base refuses the document, head issues
  it and the reveal carries the unselected `id`.
- Confirmed, posted as **P3-7**: with `"identifier":"@id"` head issues a base proof and then refuses
  every pointer below that node with "selects part of a value"; base refuses issuance.
- Confirmed, added to P3-2: a `@json` value plus an `"@id":"_:k"` label, plus a `null` in an array of
  nodes, plus a single node under a `@container: @set` term, are all still refused.
- Not reproduced, omitted: "`@json` plus a nested array of nodes is refused" (my case issued and
  verified on head); "`@json` plus a full-IRI key" (my case was invalid for another reason).
- Posted as reported, not re-run: 159 of 359 fuzz documents taking the fallback, seven further
  surviving mutants, the per-selection check never firing, its timing table, and its refuted attacks
  (1,100 fuzz documents, exception contract, AOT, concurrency, caller-supplied canonicalizer).
- Some of its findings concern behaviour that predates this PR. Those were given to the owner only
  and are not recorded here.

**No product source changed.** The probe file and the mutations lived only in scratch worktrees.
