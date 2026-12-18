# PR #107 review

**Owner intent** Review [PR #107](https://github.com/moisesja/dataproofs-dotnet/pull/107) for correctness, tests, scope, commit quality and critical paths. Publish the verdict and specific requests on GitHub.

## Decisions

- Compare main `77da2902a577556534b0b017d242813fbfca84f9` to `60886c4944679b744b0cc3b540f4f076ca19b97f`. Check the two points from #105, the JOSE inventory and the wording after merging #106.
- Use archives in `/private/tmp/dataproofs-pr107-60886c4.cZ7bu7kn` and one independent reviewer. Review only. Preserve existing local edits and leave product files untouched.
- The owner authorized a GitHub COMMENT review. Verify the exact head before posting.

## Checklist

- [x] Read the PR, commits, discussion, referenced review, lessons and CI.
- [x] Read the complete diff and check the claims against the requirements, API and tests.
- [x] Run affected tests, check evidence for any findings on both revisions and assess independent feedback.
- [x] Recheck the PR and CI, publish the review and confirm its contents.
- [x] Record the outcome and limits.

## Review

**Ready to merge with three nonblocking P3 documentation corrections.** [Published the review](https://github.com/moisesja/dataproofs-dotnet/pull/107#pullrequestreview-6413658711) and verified its exact text, COMMENTED status and commit. The PR was open with no other reviews or comments before posting.

All six commits are clear. The eight changed files cover documentation and the related plan. The four C# diffs contain only XML comments. Whitespace checks passed. No runtime, scalability or public API changes. No new production tests needed for this diff.

| Claim | Location | Kind | Evidence | Verdict |
| --- | --- | --- | --- | --- |
| BBS verification depends on suite configuration | README.md 414–419, FR-12, Bbs2023Cryptosuite.cs 2091–2116 | Behavior | W3C reveal passed at 14 and failed at 13 with the same arguments to both direct methods and the raw-key pipeline. The pseudonym method refers to the same rule and adds the expected context at 2156–2157. | #105 addressed |
| CWT identity requires a profile-defined identifier | README.md 429–432, Cwt.cs 47–60, FR-19 | Behavior and citation | Two subjects verified with the same issuer and no token ID. A control retained its ID. [RFC 8392 §3.1](https://www.rfc-editor.org/rfc/rfc8392.html#section-3.1) leaves registered claims optional. The suite checks time and skew. | #105 addressed |
| COSE message identity covers the signed context | CoseSign1.cs 94–95, README.md 425–426 | Guidance | Same key, payload and protected headers with distinct external data. Both messages verified only in their own context. [RFC 9052 §4.4](https://www.rfc-editor.org/rfc/rfc9052.html#section-4.4) includes the external data. | P3, pre-existing omission |
| Pipeline reuse names the relevant inputs | README.md 414–419, FR-12 | Guidance | Removing assertionMethod while keeping the key and resolver fixed changed VerifyAsync to INVALID_VERIFICATION_METHOD. Restoring authorization restored success. Raw-key Verify passed throughout the denial check. | P3, pre-existing omission |
| Private key inventory is exhaustive | README.md 23–32, FR-2, CHANGELOG.md 160–167 | Scope | ToJsonWebKey retained D for Ed25519 and P-256 private JWKs and returned null D for public controls. See JwkConversion.cs 49 and PublicAPI.Unshipped.txt 396. | P3, new claim |

All three independent review observations were confirmed on both revisions. Six temporary checks per revision ran in separate archives. The unmodified head passed all 6,331 Release tests locally with zero skips. The initial sandboxed run could not open MSBuild pipes and was stopped. The successful run used the same archive with local NuGet audit disabled and no Git metadata for Source Link. All [12 CI checks](https://github.com/moisesja/dataproofs-dotnet/actions/runs/50328379151) passed. Relied on CI for native AOT and JavaScript interop. No product source changed in the checkout.
