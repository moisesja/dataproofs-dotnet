# Reproducible BBS cross-stack check

Requires .NET 10 with native BBS available, Node.js 22 or later (the pinned dependencies declare engines up to `>=22`; CI
uses 24), and access to GitHub for the pinned Grotto dependency.

```sh
cd tasks/check-bbs-interop
npm ci --ignore-scripts
npm test
```

The script runs the current .NET BBS sample, writes only public proof/key artifacts into a fresh
temporary directory, and verifies four disclosures with the pinned JavaScript stack. Two reveal
different optional claims, one reveals only the mandatory statements, and one comes from a
credential whose every statement was mandatory. Changing a mandatory issuer value must make
verification fail in each case. Context resolution is entirely local;
unrecognized retrievals fail. Missing native BBS fails the check instead of silently skipping it.

`holder-binding.mjs` (run by `npm test` after `verify.mjs`) checks `bbs-2023` anonymous holder binding (issue #73) on
the Blind BBS draft-05 profile. No bbs-2023 cryptosuite implements that profile, so it pairs Grotto's Blind BBS
(`Wind4Greg/grotto-bbs-signatures` at `98bcb8f195fe07ec3b46f26ce4d53df1e317a6fd`, the last commit to change
`lib/BlindBBS.js` before its move to the -06 drafts in `0cc8971`; npm has no release of it). Its commitment, generator and
signature fixtures equal draft-05 §10.1.1–10.1.4. Its proof fixtures differ from the printed §10.1.5 vectors: Grotto
changed its proof challenge after draft-05 was published (`ef7907b`, 2026-11-02, "N=0 challenge bug"), and NetCrypto
2.0.0 agrees with Grotto in both directions of this check with `@digitalbazaar/di-sd-primitives`
3.3.0 for the bbs-2023 verify data, and reads and writes the `0xd95d05` proof value itself. Grotto is a git
dependency pinned by that SHA; `npm ci --ignore-scripts` installs it, as the other dependencies. The
`HolderBindingPeer` project is the .NET side:

- .NET holder, JavaScript verifier: the peer issues the W3C license credential to a fresh NetCrypto holder and
  derives a selective and a mandatory-only reveal. Grotto must verify both, and refuse each with a changed claim or
  with `lengthBBSMessages` one less.
- JavaScript holder, .NET verifier: Grotto derives a draft-05 proof from the published W3C HolderBinding base with
  the published holder secret and prover blind, inside the published W3C disclosure. The peer must verify it with
  holder binding required, and refuse it with a changed claim. `--write-fixture <path>` saves that reveal; the
  committed copy is `tests/fixtures/generated/bbs-2023-holder-binding/grotto-derived-reveal.json`.

`--repo <checkout>` runs a copy of either script, with its own `node_modules`, against another checkout; a relative path
is resolved against the current directory.

The checked-in lockfile pins the development-only oracle dependencies; they are not runtime NuGet
dependencies. CI runs this check in the existing `ac-1` job. The reverse verification direction uses the committed W3C `derivedRevealDocument.json`
in `Bbs2023ConformanceTests`. This small cross-stack check is bounded interoperability evidence,
not a replacement for specification tests. In particular, the Unicode code-point correction is
intentionally incompatible with this oracle's UTF-16 ordering for affected character pairs.

The previous PR's separate 120-credential/26,000-dataset experiments are historical reports, not
reproducible evidence supplied by this script. The separate `generate-rdfc-differential` tool
regenerates the committed 1,870-case canonicalization corpus.
