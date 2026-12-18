# PR #103 review, 2026-12-17

**Owner intent**  Review the new pull request for correctness, critical paths, tests, scope and commit clarity. Publish a specific GitHub review with changes requested where justified or a brief approval.

## Decisions

- Review the only open PR, #103, against issue #100. Base `379ab61608d4f27a96151db4767dcfe9ab3cdcb4`, head `45a2578dfd8aad030b38c1f849df620a11e51f27`. Both Git objects are present locally.
- Review only. Use archives in `/private/tmp/dataproofs-pr103.i94JKoWE` for execution. Preserve the existing milestone plan edit. Only this review record belongs in the checkout.
- Use one independent reviewer for a critical reading of correctness, coverage and compatibility. Check the cross-suite behavior and the direct API separately. No workflow.
- The owner authorized a GitHub COMMENT review. Check the SHA, discussion and CI immediately before posting, then read back the review.

## Checklist

- [x] Read the title, body, commits, discussion, linked issue and relevant project lessons.
- [x] Review the complete diff, callers, requirements, documentation and tests.
- [x] Test the head, compare new tests with the base and verify independent observations.
- [x] Recheck GitHub and post the verified verdict.
- [x] Record results, evidence, limits and review URL.

## Review

- [Review posted and verified](https://github.com/moisesja/dataproofs-dotnet/pull/103#pullrequestreview-6398809444) as COMMENTED on `45a2578`. GitHub returned the exact submitted text and commit. The PR was open with no earlier reviews or comments. Hold the merge for the P2.
- **P2**  The new Core test at `Issue100ReceivedProofTests.cs:207` uses the system clock. I reproduced the independent reviewer's finding in an isolated copy by specifying the expiry instant of 2027-01-01 UTC. All three rows failed at the domain assertion. A verification time of 2026-12-16 UTC passed all three, preserving the separate 2028 expiry control.
- **P3**  Confirmed the independent reviewer's observation at `CHANGELOG.md:235–240` with both BBS derivation APIs. A single matching base proof with null `proofValue` already threw on base. Only the diagnostic changed in this case. Requested narrower wording.
- Reviewed all 21 changed files and nine commits. The scope follows issue #100. Checked the pipeline and direct API distinction, error ordering, extension handling, BBS selection and legacy output against FR-3 through FR-5 and the release policy. No production blocker identified.
- Release tests on the exact head passed 5,577 with none skipped. The sandbox denied MSBuild pipe access on the initial attempt. The rerun used .NET 10.0.405 and disabled NuGet audit for local testing. Archives lack Git metadata so Source Link warned. All [12 hosted checks](https://github.com/moisesja/dataproofs-dotnet/actions/runs/50137307470) passed and the diff whitespace check was clean.
- The changed tests on base failed/passed 84/19 Core, 17/2 Rdfc and 7/4 Legacy, matching the PR. Two Core methods require the new internal interface and were excluded from the base run. Relied on hosted results for native AOT and interop. No throughput benchmark.
- No product source changed. The pre-existing milestone edit was preserved.
