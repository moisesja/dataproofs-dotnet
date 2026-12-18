# PR #105 review

**Owner intent** Review the new PR, assess testing, commits, scope and critical paths, and post a specific verdict on GitHub.

## Decisions

- Compare base `e85f3ff1e6392a41e3576083eb3e4591dccd7cb5` with head `be5f6486a6b4d6afa5411580a6faf933a092485c`. Both Git objects are local. Work in archives under `/private/tmp/dataproofs-pr105-be5f648.gTvpenqA` and preserve all existing workspace edits. Review only, no production changes.
- Use one independent reviewer. Check BBS changes and COSE guidance separately, run the Release suite and run new regression tests on the base. The owner authorized a COMMENT review.

## Checklist

- [x] Read title, body, commits, discussion, linked context and lessons.
- [x] Review the complete diff, callers, PRD and tests.
- [x] Run the suite, compare with the base and verify findings independently.
- [x] Check the latest commit, comments and CI. Post and verify the review.
- [x] Record results and limitations.

## Review

**Hold merge for the COSE documentation correction.** [Posted the review](https://github.com/moisesja/dataproofs-dotnet/pull/105#pullrequestreview-6411155109) and checked its body, COMMENTED state and commit on GitHub.

- **P2** The new advice conflates message deduplication with caching the verdict. A scratch test on both revisions used RFC 8392 A.3 and the public APIs. Changing only the signature kept the payload and protected headers identical and produced InvalidSignature. The original token passed one second before expiry and failed at expiry. At 30 seconds past expiry, changing skew from zero to 60 seconds changed the result from Expired to verified. The library behaves correctly. The review asks for deduplication after verification and fresh time checks. Confirmed the independent reviewer's time and skew finding.
- **P3** Confirmed the independent reviewer's qualification of Part 1. The W3C draft-02 holder-binding reveal remains unsupported despite deterministic CBOR. Its pre-existing framing refusal is covered by the holder-binding test and the new fixture sweep.
- Reviewed 20 commits and 14 files. The COSE addition has its own documentation commit. Most additions are tests and the plan. No BBS blocker found. Proof parsing still has a 1 MiB character limit. Re-encoding rebuilds and sorts the label map on each parse. The author measured that cost in Decision 2. I did not independently benchmark it.
- All 5,922 Release tests passed across seven projects with zero skips. On base, 144 of the 240 new cases failed as expected and 96 passed. The additional COSE check and ten existing time cases passed on each revision. Whitespace and [all 12 hosted checks](https://github.com/moisesja/dataproofs-dotnet/actions/runs/50303161144) passed. Relied on CI for native AOT and JavaScript interop. Local NuGet audit was off. Source Link warned about missing Git metadata in the archives. No product source changed.
