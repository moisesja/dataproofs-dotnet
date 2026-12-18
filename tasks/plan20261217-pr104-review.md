# PR #104 review

**Owner intent**  Read the new PR, check scope, commits, tests and critical paths, and publish a specific verdict on GitHub.

## Decisions

- Review only. Preserve the existing milestone edit and PR #103 review records. Work from isolated archives in `/private/tmp/dataproofs-pr104.oLn4Hxp5`. Leave product files unchanged.
- Check the GitHub comparison from `379ab61608d4f27a96151db4767dcfe9ab3cdcb4` to `7109cb9cb61a48dc158c8e5d5cea4f50f06ec81b`. Review the feature relative to the #103 commit it carries, `f1ef6e77bf0c675b602581cce93c9386e477804b`, and compare it with the subsequently merged #103.
- During review the author merged `main`. Use final base `281c76aba5ffa554d14c24a2ef1569f014caf785` and head `85ffb5abe0b268676abfd33b086bbf8e1599962d` for publication. The 38-file feature diff retained the same stable patch ID. Recheck the boundary and header tests at those revisions and rerun the updated Release tests.
- Use one independent reviewer for a second reading of behavior, tests and documentation. No workflow. The owner authorized a COMMENT review.

## Checklist

- [x] Read the title, description, commits, discussion, issue #73 and relevant lessons.
- [x] Review the diff with callers, requirements, tests and documentation.
- [x] Run the head tests and verify any concerns against the appropriate baseline and independent feedback.
- [x] Recheck the commit, discussion and CI, then post the review and confirm receipt.
- [x] Record the outcome and limits.

## Review

**Hold the merge for the P2.** [Posted a COMMENT review](https://github.com/moisesja/dataproofs-dotnet/pull/104#pullrequestreview-6404327216) and confirmed its body, state and commit on GitHub. There were no other reviews or comments at the final check. The feature spans 38 files with 3,529 additions and 154 deletions. Its scope and commit messages were clear.

- **P2** Confirmed the independent reviewer's concern about input validation order. On the W3C license, 98,267 copies of the issuer pointer yielded a 1,048,568-character proof. One more exceeded the size limit, but the recording store had already received the lookup and blind-signing calls. The baseline signing path also did this before and after the PR. Requested shared size validation before lookup and boundary tests with zero store calls on failure.
- **P3** Confirmed the sample reused its commitment. Its new raw key did not match the original verification method. The sample resolver refused the resulting credential while direct verification with the fixture key succeeded. A separate commitment, fresh HMAC and matching method and resolver passed in scratch.
- **P3** Confirmed the README ignored the holder check and derivation could still succeed with the embedded key after a failed trusted-method check. Flagged the two raw-key entry points in the README and FR-2 and the outdated XML statement about public material. The separate wording about proof selection was left out because the method already describes filtering by header.
- **P3** Confirmed the peer resolved a relative checkout path twice. Default and absolute paths passed. The same scripts and sample are present on both heads.
- **Verification** Local Release tests passed on the original head (5,662) and the merged head (5,676, zero skipped). MSBuild initially reused an old RDFC test assembly because of archive timestamps. Refreshed the timestamp and reran that project, confirming 1,696 passes including all 14 merged cases. The updated header tests failed on base only for the two changed headers and passed on head. Verified fixture checksums, the whitespace check, both default interop scripts and the absolute-path holder-binding check. [All 12 CI checks](https://github.com/moisesja/dataproofs-dotnet/actions/runs/50217466223) passed. Used hosted native AOT results. Local .NET runs disabled NuGet audit and emitted Source Link warnings in the archives. No product source changed in the checkout.
