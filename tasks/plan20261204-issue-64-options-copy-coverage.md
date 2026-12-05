# Plan — issue #64

Branch `test/issue-64-options-copy-coverage` stacks on PR #83 at
`fb5c918a802decf074b1ee39273b0896a66329c6`. The owner approved the milestone workflow.

## Intent and decisions

The owner asks to pin six coverage gaps from PR #62 and remove misleading rows.
The original R6GapRows scratch artifacts are absent from the checkout, reachable
history, and available scratch storage. The final review and issue describe the
intended cases.

0. Target milestone 2.2.0 (strike if wrong). Release versioning and tags stay with the release procedure.
1. Use public proof and reference entry points with the existing controlled caller
   fixtures. Record the RDFC hash argument because the current document canonicalizes
   identically under both candidate hashes. A count comparison and the actual
   non-generic enumerator test the two distinct read-only-list contracts.
2. Use ordinary valid BBS vector pointers and finite alternate enumerations. Use a
   disposed caller-owned JSON document for the proof-chain copy guard. Exercise
   dictionary enumeration with a negative reported count, retaining the zero-count control.
3. Put test cases on the classes that provide the behavior they exercise. Keep
   separate legacy JCS chain-refusal coverage. Keep production code and release
   metadata outside the committed diff.

## Checklist

- [x] Trace gaps and false rows to the predecessor. Check artifact availability.
- [x] Implement focused tests and put test discovery on applicable fixture classes.
- [x] Verify each named defensive fault in an isolated local control without editing the candidate source.
- [x] Run solution build, full tests, local gates, and independent defensive review.
- [ ] Open the stacked PR for external review.

## Review

- Release build completed with zero warnings and errors. The solution passed
  4,870 tests with zero failures or skips (API surface 7, Core 745, COSE 129,
  dependency injection 11, JOSE 2,071, Legacy 592, RDFC 1,315).
- The dependency hygiene, API surface, and sample coverage gates passed.
  All 16 samples exited successfully. The diff contains tests and this plan.
- Test discovery retains 16 applicable shared canonicalizer callback rows
  plus two existing BBS rows, four shifting-key rows, and 18 chain snapshot
  rows. The original 34 misleading rows are absent. Two explicit Legacy
  JCS chain refusal cases take the place of six rejection-only theory rows.
- Independent static defensive review reported no blocker. The source
  controls ran in a separate worktree and never entered the candidate branch.

### Defensive controls at fb5c918

| Local change | Rows that detected it |
| --- | ---: |
| Re-read the signing key type for the RDFC hash | 2 |
| Check mandatory pointers on the caller's collection | 2 |
| Check selective pointers on the caller's collection | 1 |
| Find existing proofs in the original caller document | 1 |
| Return the original options object when context and extensions are absent | 3 |
| Use the caller's extension count as dictionary capacity | 16 |
| Return a previous-proof count one short | 1 |
| Yield an empty non-generic previous-proof enumerator | 1 |

The same 37 focused rows passed on the candidate. On the control builds, the
27 rows above failed and 10 controls passed, including the eight zero-count
cases and the two JCS key-type snapshots.
