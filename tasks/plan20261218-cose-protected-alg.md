# Plan — COSE: `alg` must be carried in the protected header (RFC 9052 §3.1)

Branch `fix/cose-protected-alg`, base `origin/main` at `8f7a102` (it carries the merged #100, #101 and #73 work).
Milestone 2.2.0. There is no issue; the owner asked for the change in session on 2026-12-18.

## Owner's intent

- Owner, 2026-12-18: COSE verification takes the algorithm (`alg`, label 1) only from the protected header; fix it
  in 2.2.0, after reproducing the current behaviour.
- Milestone plan (owner-approved 2026-12-16): the PR review is the gate; version 2.2.0; no public member removed or
  changed.

## Evidence (origin/main `8f7a102`)

- **Reproduced.** A scratch program (outside the repo) builds COSE_Sign1 messages with a valid signature over their
  Sig_structure and runs them through the public verify APIs, against the worktree and against the published
  `DataProofsDotnet.Cose` 2.1.0 package. The two agree. Verification reads `alg` from either bucket: a message
  whose `alg` is only in the unprotected bucket verifies through `CoseSign1.Verify` and `Cwt.Verify` (protected
  bucket `h''`, `h'a0'`, or holding other parameters), and through `VcCose.Verify` when the protected bucket holds
  `typ` and content type (an empty protected bucket fails there with `InvalidType`). `alg` in both buckets is
  refused as `MalformedMessage` (duplicate label, RFC 9052 §3) at all three, and `CoseSign1.Decode` throws for it;
  `alg` in neither fails with `MissingAlgorithm`.
- **Spec text.**
  - RFC 9052 §3.1, `alg`: "This header parameter MUST be authenticated where the ability to do so exists. This
    support is provided by AEAD algorithms or construction (e.g., COSE_Sign and COSE_Mac0). This authentication
    can be done either by placing the header parameter in the protected-header-parameters bucket or as part of the
    externally supplied data (Section 4.3)."
  - RFC 9052 §3, the buckets: "protected: Contains parameters about the current layer that are cryptographically
    protected." "unprotected: Contains parameters about the current layer that are not cryptographically
    protected." "Recipients MUST accept both a zero-length byte string and a zero-length map encoded in a byte
    string." Labels: "Labels in each of the maps MUST be unique. When processing messages, if a label appears
    multiple times, the message MUST be rejected as malformed. Applications SHOULD verify that the same label does
    not occur in both the protected and unprotected header parameters. If the message is not rejected as malformed,
    attributes MUST be obtained from the protected bucket, and only if an attribute is not found in the protected
    bucket can that attribute be obtained from the unprotected bucket."
  - RFC 9052 §4.4, verification step 3: "Call the signature verification algorithm, passing in K (the key to verify
    with), alg (the algorithm used to sign with), ToBeSigned (the value to sign), and sig (the signature to be
    verified)." §4.3 leaves the construction of the externally supplied data to the application: "Applications that
    use this feature need to define how the externally supplied authenticated data is to be constructed."
  - RFC 8392 §7.2 step 5 validates a signed CWT by "the steps specified in Section 4 of [RFC8152]"; RFC 8152 §3.1
    gives `alg` the same requirement ("MUST be authenticated where the ability to do so exists").
  - W3C VC-JOSE-COSE (Recommendation, 13 October 2026) §3.3.1: "A conforming COSE verifier implementation MUST use
    COSE_Sign1 as specified in [RFC9052]"; §5.3 follows RFC 9052's "Signing and Verification Process for
    COSE_Sign1". It states nothing further about where `alg` goes.
  - RFC 9596 and RFC 9360 add no requirement on `alg`.
- **Writers.** `CoseSign1Codec.EncodeProtectedHeaders` writes `alg` into the protected map unconditionally at every
  release tag from `v1.0.0` to `v2.1.0` and on `main`, and `CoseSign1.SignAsync` is its only caller;
  `Cwt.SignAsync` and `VcCose.EnvelopeCredentialAsync` sign through `CoseSign1.SignAsync`. The unprotected map this
  library emits holds only `kid`.
- **Published examples.** RFC 9052 Appendix C.2.1, RFC 8392 Appendix A.3 and the W3C VC-JOSE-COSE COSE examples
  (protected `h'a1013822'`, `{1: -35}`) carry `alg` in the protected header. The vendored cose-wg vector
  `sign1-tests/sign-pass-01.json` ("Redo protected") carries `alg` only in the unprotected bucket, with protected
  `h'a0'` and no external data; after this change it is refused. Two other implementations already refuse it, run
  in the scratchpad: `System.Security.Cryptography.Cose` 10.0.16 ("Algorithm (alg) header is required and it must
  be a protected header.") and go-cose 1.3.0 ("algorithm not found").
- **JOSE half.** `JwsParser` already takes `alg` only from the JWS Protected Header; RFC 7515 §10.7 lists
  "Require that the "alg" Header Parameter be carried in the JWS Protected Header" as an application choice. This
  change gives the COSE half the same rule.

## Decisions

0. **Version: 2.2.0, a minor; `DataProofsVersion` is not touched (release prep does it).** Strike if wrong. No public
   member is added, removed or changed. Under RELEASING.md's accept-set rule this is not a patch: RFC 9052 §3.1 also
   allows `alg` to be authenticated through externally supplied data, so some refused messages are spec-valid. By
   the 2.1.0 worked example ("A narrowing whose refused shape has a known conformant use is a major") it is a minor:
   no known conformant sender uses that form. This library's signers never emit it, the RFC and W3C examples do not
   use it, and the one published vector that puts `alg` unprotected (cose-wg `sign-pass-01`) has no external data,
   so it does not meet §3.1, and two other implementations refuse it.
1. **Rule: verification takes `alg` only from the protected bucket.** A message whose `alg` is in the unprotected
   bucket fails verification, whatever its value. As a consequence a COSE_Sign1 with an empty protected bucket
   (`h''` or `h'a0'`) cannot verify. Both encodings are treated the same, as RFC 9052 §3 requires. Lost: accepting
   an unprotected `alg` when external AAD is supplied (the verifier cannot tell whether the AAD covers `alg`); an
   opt-in option to accept it (new public API, and no known sender needs it; it can be added later if one does).
2. **Failure code: `MissingAlgorithm`, the code each entry point already returns when no `alg` is present.** After
   this change the verifier finds no algorithm where it reads one. The failure message names the unprotected
   bucket. Each entry point keeps its contract: a structured result, never an exception. Lost: `MalformedMessage`
   (RFC 9052's CDDL allows `alg` in either bucket, so the message is not structurally malformed);
   `UnsupportedAlgorithm` (the value may be supported); a new enum member (public API).
3. **One enforcement point: `CoseSign1.VerifyCore`**, which `CoseSign1.Verify`, `Cwt.Verify` and `VcCose.Verify`
   all call. The codec records whether `alg` was read from the unprotected bucket; `VerifyCore` refuses it before it
   reads the value. `VcCose.Verify` keeps its order: `typ` and content type are checked first. `CoseSign1.Decode`
   is unchanged and still reports such an `alg` in `CoseSign1Message.Algorithm`: it decodes without verifying, and
   it already returns messages that fail verification. Lost: refusing in the codec (it would make `Decode` throw
   for a message that RFC 9052's CDDL allows).
4. **`alg` in both buckets: unchanged** (`MalformedMessage`, refused in the codec). Tests now cover it at all three
   verify entry points.
5. **cose-wg `sign-pass-01`:** the AC-4 theory now expects `MissingAlgorithm` for it; its Sig_structure stays in the
   byte-exactness theory (it still exercises the `h'a0'` normalization). PROVENANCE.md and PRD AC-4 say so. The
   vendored file is not changed.

## Out of scope / follow-ups

- Same-class sweep findings (other COSE header parameters, the JOSE half) are reported to the owner for routing;
  none is folded in here.

## Checklist

- [x] Reproduce on `8f7a102` and on the published 2.1.0 package
- [x] Spec text, writers on every tag, published examples, two other implementations
- [ ] Tests first; show they fail on the base
- [ ] Fix in `CoseSign1.VerifyCore` (codec records the bucket)
- [ ] `test-proof`: revert proof, mutants per guard
- [ ] XML docs (`CoseSign1.Verify`, `Cwt.Verify`, `VcCose.Verify`, `CoseSign1Message.Algorithm`,
      `CoseVerificationErrorCode.MissingAlgorithm`), CHANGELOG `### Changed`, PRD FR-19 and AC-4, cose-wg PROVENANCE
- [ ] `dataproofs-verify`
- [ ] Two adversarial passes
- [ ] `claim-audit`
- [ ] PR, hosted CI

## Verification

## Adversarial review

## Review
