# Plan — issue #71 verification reasons

Stack on PR #86, `fix/issue-66-canonicalizer-exceptions` at
`db45d2d6618514b25f1b81999e7c24c235f95fa6`. Work on
`feat/issue-71-verification-reasons`.

## Owner intent

Keep `PROOF_VERIFICATION_ERROR` and allow a caller to distinguish the five
conditions in issue #71 without retaining message text or document content.
The milestone plan and its stacked implementation were approved.

## Evidence

The pipeline reaches the same W3C code for expired proofs and unsupported
suite dispatch. BBS verification also uses it for parser refusals and for a
provider rejection. The [September CRD](https://www.w3.org/TR/2026/CRD-vc-di-bbs-20260910/)
§§3.2.2 and 3.2.4 distinguish baseline headers 02 and 03 and six optional
feature headers 04 through 09. The current decoder verifies the bounded
multibase envelope once and the derived verification surface recognizes
only baseline derived proofs. Headers for pseudonyms in some vendored
examples use the same bytes as the combined optional feature.

## Decisions

0. Target milestone 2.2.0 (strike if wrong). No version or release change.
1. Add nullable `ProofProblem.Reason` and stable string constants to
   `ProofProblemCodes`. Preserve the existing factory signature and use a
   separately named additive factory for newly classified failures. The analyzer
   rejects a longer overload beside the existing optional arguments.
2. Classify unsupported suite dispatch, expiry, incompatible baseline kind,
   unsupported BBS feature, and actual cryptographic verification failure.
   A BBS provider rejection can also represent its configured limit.
3. Classify BBS from the existing bounded decode, before reading unsupported
   payloads. Only use a kind or feature reason for a recognized header
   followed by payload bytes. Unrecognized headers and failed envelope decoding stay unclassified.
4. Issue #68 can use the same proof-kind reason when introducing explicit
   base verification. Issue #67 can define a presentation-header reason.
   The separate #75 budget diagnostic can remain distinguishable.

## Verification

- [x] Show focused reason assertions fail when the feature surface exists
  but results still follow predecessor behavior.
- [x] Run the focused tests again, then the full applicable local gates.
- [x] Audit all new public names, examples and docs.
- [x] Complete two independent static defensive review passes.
- [x] Prepare the verified changes for the stacked PR.

## Review

On `db45d2d` with only the new data declarations and test assertions added,
both pipeline rows and all nine BBS reason rows failed on absent reasons.
The unknown-header control passed. In a separate worktree, dropping reasons
from the new factory failed 15 rows. Keeping the new factory and deliberately
overclassifying short or unknown headers and a legacy context refusal failed
six guard rows. These controls did not modify the verification verdict.

Independent static review checked the bounded decoder, both header guards,
legacy fallback, binary API continuity, and public claims in two passes.
The review prompted the header-only and pre-cryptography context-refusal
controls. No remaining findings.

Release build passed with zero warnings and errors. The solution passed all
4,907 tests with zero skips across API surface (7), DI (11), Cose (129),
Jose (2,071), Core (745), Legacy (609), and Rdfc (1,335).
Dependency hygiene, API scan, sample coverage, and all 16 samples passed.
The pinned JavaScript verifier checked four BBS disclosures. The macOS
arm64 Native AOT gate compared 29 deterministic values across four reports
and completed cross-verification and both IL-scan checks. Package installation
smoke runs in GitHub CI when the stack targets main. No dependency changed.
