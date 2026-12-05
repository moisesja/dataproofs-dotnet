# Issue #66 exception contract for Data Integrity caller code

Branch `fix/issue-66-canonicalizer-exceptions` starts at stacked PR #85 head
`182d4a59322397cb17e109bba31f2cc34a8edb5e`. The owner approved the milestone plan.

## Owner intent and evidence

Preserve cancellation and the original exception from a caller's canonicalizer during issuance and
holder derivation. Keep the existing `IRdfCanonicalizer` validation contract and failed verification
results for invalid proof data. FR-2 currently names cancellation propagation in the JCS, RDFC and
legacy suites. BBS has an unfiltered final `VerifyProof` catch. Legacy issuance has JCS preparation
catches around both transformations. BBS derivation's `CryptographicException` catch encloses the
canonicalizer as well as the BBS provider. The pinned dotNetRDF `RemoteContextProvider` wraps a
loader's cancellation in `JsonLdProcessorException`, so the built-in canonicalizer must recover
it at the same layer as an existing typed loader failure.

## Decisions

0. The work targets milestone 2.2.0 (strike if wrong). This PR does not change the version or release.
1. Propagate cancellation from all suite verification paths. Recover a caller loader's original
   cancellation through either built-in JSON-LD operation. Keep expansion, the context snapshot,
   and typed RDFC validation results unchanged.
2. Restrict legacy JCS preparation translation to JCS. Keep its RDFC validation translation
   aligned with the modern RDFC suite, which already leaves exceptions outside its documented
   validation contract alone.
3. Restrict the BBS derivation translation to its provider calls. Keep invalid base signatures on
   the existing `ProofGenerationException` boundary, with native capability faults unchanged.

## Verification

- [x] Run the new tests on the exact stack base and check the expected failures and controls.
- [x] Test BBS cancellation through direct verification and the pipeline for both a custom
  canonicalizer and a custom loader. Exercise the built-in skolemization entry with that loader.
- [x] Assert exception identity for both legacy suites and BBS base creation and derivation, and
  verify the existing JCS depth and provider-specific exception contracts.
- [x] Run applicable repository verification gates and independent defensive review.
- [ ] Open the stacked issue PR for external review.

## Review

- On the exact predecessor with the tests added, Release built with zero warnings and errors.
  Eleven tests failed for the expected exception-boundary change, and three controls passed.
  The four BBS verification rows detect the broad catch. The two direct context operation rows
  detect the swallowed loader cancellation. Four legacy issuance rows detect the cross-variant
  preparation catch. The BBS derivation row detects the provider catch enclosing canonicalization.
- The three predecessor controls cover typed legacy RDF validation, both BBS issuance overloads,
  and the BBS provider's failure during derivation. The final suite includes existing malformed
  input, JCS depth, and successful proof controls.
- The independent defensive review found two documentation and test precision gaps. The public
  BBS verification docs now name cancellation and native capability exceptions, and the loader
  regression asserts the specific loader frame. Both secondary JSON-LD audit expansions now let
  wrapped cancellation reach the same recovery as the initial expansion. The second pass found
  no remaining blocker.
- The final Release build completed with zero warnings and errors. All 4,896 tests passed with
  zero skips (ApiSurface 7, Core 745, COSE 129, DependencyInjection 11, JOSE 2,071, Legacy 609,
  RDFC 1,324). Both key-store filters passed (Core 4, BBS 132).
- Dependency hygiene, public API scan, sample coverage and all 16 samples passed. The pinned
  JavaScript verifier accepted four disclosures. All four macOS arm64 AOT parity legs passed
  with 29 deterministic matches, 34 checks per cross-verification, and a clean IL allowlist scan.
  Full package-install smoke is a hosted check and will run when this stacked PR targets main.
