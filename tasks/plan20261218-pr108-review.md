# PR #108 review at 7728a7d

**Owner intent** Review the new pull request for regressions, test coverage, commit clarity, scope and impact on verification. Post a specific review or a brief approval on GitHub.

## Decisions

- Review [#108](https://github.com/moisesja/dataproofs-dotnet/pull/108), which is open. The whitespace link points to #107, already merged. Posting a COMMENT review is authorized.
- Compare head `667b09d1a73b077bbaf5451f092afdff662f6636` with merge base `8f7a10281f02b139a3a2af6d544580db6f122573`. GitHub reported base `749876e21d9b5f5e3e2ce8b646bb495da5f70fd4`. Also check integration with fetched main `5119a511e152aedfa2d03e12912765426773446f` after #107.
- The live head moved to `7728a7d9634430f7745c0ea55dd0382052b0d280` before publication. Check the merge against new base `5119a511e152aedfa2d03e12912765426773446f`, rerun tests and refresh line references. The author already resolved the CHANGELOG conflict in `7b7d0ee`. Omit that obsolete request from the review.
- Use isolated archives under `/private/tmp/dataproofs-pr108-667b09d.4NAFhhXl` and one independent reviewer. Leave the existing workspace changes and all product files untouched.
- Read the verification contracts and check the effects of each of the five changes. Compare the new tests on the original and revised implementations, verify CI and reproduce any concerns before publication.

## Checklist

- [x] Read title, description, commit history, discussion and lessons. No linked issue.
- [x] Read all changes, tests, callers, related specifications and release policy.
- [x] Run local tests, check integration, and verify independent review findings.
- [x] Confirm live head, discussion and CI, post the review and read it back.
- [x] Record outcome and limits.

## Review

All 12 [hosted checks](https://github.com/moisesja/dataproofs-dotnet/actions/runs/50351934489) passed on `7728a7d` after publication, including Windows and Ubuntu.

**Two P3 changes requested.** [Posted the review](https://github.com/moisesja/dataproofs-dotnet/pull/108#pullrequestreview-6415299206) and verified its text, COMMENTED state and commit `7728a7d`. No P1 or P2 regression found. The 25 commits separate the five verification changes, tests, documentation and integration with main. Of 2,149 additions, 1,363 are under tests and 524 are the plan. The new checks add constant work to existing verification paths. The PR changes no public signatures, dependency versions or signing output.

| Claim | Location at 7728a7d | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| Only protected alg is used and unprotected typ fails | CoseSign1.cs, VerifyCore and CoseHeaderBucketTests.cs | Behavior | Three verification APIs, positive controls, external data, detached payload, tag forms and the unchanged cose-wg vector. The external-data restriction is a documented library decision under [RFC 9052 §3.1](https://www.rfc-editor.org/rfc/rfc9052#section-3.1). The typ rule follows [RFC 9596 §2](https://www.rfc-editor.org/rfc/rfc9596#section-2). | Holds |
| Either header accepts content type and an unprotected typ gives InvalidType | CoseSign1Message.cs 84–98, dataproofs-prd.md 300–301 and 395 | Documentation | Signed examples on base and head. COSE and CWT accept label 3 unprotected. VC requires protected application/vc, with protected application/vc+cose at label 16. With missing alg and unprotected typ, only VC returns InvalidType first. | P3. Narrow the new guidance and clarify the existing AC-4 wording. |
| Embedded plus supplied detached payload returns PayloadMissing | CoseSign1RoundTripTests.cs 198–235 | Behavior | Equal, different and null-array cases throw on the original implementation and give the specified code on head. | Holds |
| CWT fractional seconds truncate toward zero to milliseconds | CwtClaimsCodec.cs 224, CwtNumericDateRangeTests.cs 84–89, PR plan 497 | Coverage | All 470 COSE tests passed after changing the conversion to Math.Round. Two added scratch cases for ±1/512 second returned ±1 ms on base and head and ±2 ms with rounding. | P3. The implementation truncates but the PR tests cannot prove it. |
| CWT and JWT time comparisons avoid overflow | Cwt.cs and JwtHandler.cs, CwtNumericDateRangeTests and JwtDateRangeEdgeTests | Behavior | Boundary, offset and skew tests passed. JWT keeps its existing equality rule, which differs from CWT. | Holds for the stated compatibility goal |

Confirmed both findings from the independent read-only review. Five temporary public API checks passed on each of `5119a51` and `7728a7d`. The two fractional cases alone failed with rounding. The source and test lines added and removed by this PR were identical across the main merge. Whitespace checks passed. No product source changed in the owner's checkout.

Local Release runs passed all 6,236 tests on `667b09d` and all 6,885 on `7728a7d`, with zero skipped. Against the original `8f7a102` code, the PR tests produced 111 failures and 359 passes in COSE and 180 failures and 2,288 passes in JOSE. Failures were confined to the changed cases. Source Link metadata was unavailable in the archives, and NuGet auditing was off locally. Packaging and native AOT relied on CI. The temporary source and build copies were removed after the runs.
