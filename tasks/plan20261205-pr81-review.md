# Plan — PR #81 review (first review)

**Owner intent:** review PR #81 ("Recheck baseline BBS against the September CRD", closes #72) as the
reviewer, be blunt and specific, and post the review.

## Decisions

- Base `fa9e0a4cff8607d5df6940ea48dea6c23eff79af` (main after #80), head
  `b09c70701e1ee5e0408b5ffcef3f79686f9020a2` (one commit `5a4753f` plus a merge of main).
- Review only. No production edits. The owner's workspace edits are left alone; this file is the only
  file written in the checkout.
- Isolated copies: detached worktrees of head and base in the session scratchpad, plus a second head
  worktree for the adversarial reviewer.
- One adversarial sub-agent, given the diff and the PR's claims and none of my findings. No workflow.
- Posting is authorized by the request ("post a review comment"). State is COMMENT.
- Spec text is read from the published snapshots (September and April BBS CRDs, DI 1.1 WD of
  2 September), fetched and hashed, not from memory.

## Checklist

- [x] 1. Identify the PR: title, body, commits, reviews and comments (none), issue #72, lessons.
- [x] 2. Read the complete diff, callers, PRD FR-12, RELEASING.md accept-set rule, tests.
- [x] 3. Run tests, reproduce on head and base, adversarial reviewer.
- [x] 4. Recheck head and CI, post.
- [x] 5. Record the outcome.

## Results

**Posted:** https://github.com/moisesja/dataproofs-dotnet/pull/81#pullrequestreview-6204674113
(COMMENT, on `b09c70701e1ee5e0408b5ffcef3f79686f9020a2`; head rechecked immediately before posting, no
other review or comment on the PR).

**Verdict:** do not merge until the two P2 findings are fixed or decided.

**Findings**

- **P2, recheck record wrong on the baseline path.**
  (a) September §3.3.5 → DI 1.1 §4.4.4 step 1 → §4.2.4.2 step 3 makes the verifier run Proof
  Configuration, so an invalid `created` MUST fail verification. April §3.3.8 hashed the proof options
  directly. Head still returns `Verified=True` (suite and pipeline) for a reveal with
  `created: "yesterday"`, and still derives from such a base. Same on base. PROVENANCE says "retains".
  (b) DI 1.1 §4.4.3 computes selective indexes against the combined list; April §3.3.3 used the
  non-mandatory list. On the wind vector: April `[3,4,5,8,9,10]` (equals the vector), September text
  `[0,1,3,4,5,6,7,11,12,13]`. The library is right to follow the vectors; PROVENANCE's "preserve …
  relative indexes" is false and the upstream defect is unrecorded.
  (c) PROVENANCE does not say whether the DI 1.1 §4.7 primitives were compared with DI-ECDSA.
- **P2, compatibility break at derivation.** A base issued by `fa9e0a4` with mandatory pointer
  `/credentialSubject/sails/01` derives on base and throws `ProofGenerationException` on head. DI 1.1
  §4.7.13 and the pinned reference (`di-sd-primitives` 3.3.0, `parseInt(path, 10)`) accept it. The
  CHANGELOG addresses the remedy to the issuer, and no test covers a stored base with a bad mandatory
  pointer.
- **P3** `expires` unchecked at bbs-2023 issuance (derived proofs then fail the pipeline).
- **P3** `eddsa-rdfc-2022` and `ecdsa-rdfc-2019` still sign and verify `created: "yesterday"`.
- **P3** `XmlDateTimeStamp` accepts a trailing newline (`$` instead of `\z`); refuses a few valid XSD
  values. Predates the PR.
- **P3** stale references left: `JsonLdSkolemizer.cs:9`, `dataproofs-concept.md:53,204`,
  `Contexts/PROVENANCE.md:36`.
- **P3** one commit with an empty body for four concerns; title hides the break; plan Review stale.

**Tests and CI**

- CI: 12 of 12 checks pass on the head.
- Local: `DataProofsDotnet.Rdfc.Tests` at head, 1,301 passed, 0 failed, 0 skipped.
- New tests copied onto base source: the validation rows fail there (both `InvalidCreated` rows, the
  key-store one, four `InvalidArrayIndex` rows, pointer-theory rows `01`, `+1`, `-0`, ` 1`, `1\0`); the
  two vector tests pass on base, as the PR says.
- Probe through the public API, built against head and against base, with artifacts issued on base.

**Spec evidence**

- Snapshot hashes match PROVENANCE (September `b61fcd72…`, April `707961d8…`); DI 1.1 WD 2026-09-02
  fetched and read. Upstream comparison and W3C #216/#217 confirmed with `gh api`.
- Renumbered citations checked against the tables of contents.

**Adversarial pass:** finished after the first review was posted. Follow-up posted as a second COMMENT
review: https://github.com/moisesja/dataproofs-dotnet/pull/81#pullrequestreview-6204807843 (same head,
rechecked before posting).

- It found no bypass, forgery or contract escape, and contradicted nothing in the first review.
- Confirmed independently (its own probes on head and base): `created` accepted at derivation and
  verification, `expires` unchecked at issuance, the two RDFC sibling suites, the trailing newline, the
  refused valid XSD values, and the derivation break for legacy mandatory indexes.
- New, re-run by me on head: `created: "02023-08-15T23:36:38Z"` is issued (`\d{4,}`);
  `BlankNodeLabels.cs:16` cites §3.2.1 for `createShuffledIdLabelMapFunction`, which is now
  serializeBaseProofValue; the derivation refusal uses the generic message from `Group`
  (`Bbs2023Cryptosuite.cs:799-801`), not the specific one at `:564`.
- Cited as "reported", not re-run: mutation results (leading-zero, non-digit and `created` mutants
  killed; the `NumberStyles` revert and a "accept legacy mandatory indexes at derivation" mutant
  survive all 1,301 tests); 32 index tokens and two cultures; reserved names in `AdditionalProperties`
  refused; `JsonPointer.Parse` accepts a malformed `~n` escape (predates the PR).
- It did not look for, and so did not find, the selective-index delta in DI 1.1 §4.4.3.

**Limits:** full suite, AOT legs, samples and the JavaScript interop harness not run locally (CI covers
them). The reference issuer was not run; only its pointer parser. DI 1.1 §4.7 was not compared with
DI-ECDSA.

**No product source changed.** The three scratch worktrees were removed with `git worktree remove`.
