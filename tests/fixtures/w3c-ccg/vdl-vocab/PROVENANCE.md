# Provenance — `tests/fixtures/w3c-ccg/vdl-vocab/`

The two JSON-LD contexts the W3C `bbs-2023` license credential (`tests/fixtures/w3c/vc-di-bbs/TestVectors/FeatureInputs/license.json`,
used by the `HolderBinding/` vectors) names besides the core contexts. They are loaded by test document loaders in
`Bbs2023HolderBindingTests` (issue #73) and in the cross-check `tasks/check-bbs-interop/` (`HolderBindingPeer` and
`holder-binding.mjs`); the offline loader does not bundle them.

- **Retrieval date:** 2026-12-17, `curl -sSL -H 'Accept: application/ld+json'`, following redirects; saved byte-exact as
  served.
- **Pin verification:** the served bytes are SHA-256-identical to the files in `w3c-ccg/vdl-vocab` at the commits below.
- **Fixture count: 2** context files.

| File | Requested URL | Final URL | Git pin (`w3c-ccg/vdl-vocab`) | Bytes | SHA-256 |
| --- | --- | --- | --- | --- | --- |
| `vdl-v1.jsonld` | `https://w3id.org/vdl/v1` | `https://w3c-ccg.github.io/vdl-vocab/context/v1.jsonld` | `40fe4e696f38f7e7b1ed8895a8b7d5e60073fbf6`, `context/v1.jsonld` | 4187 | `b069d7ad1fab36cdc811d6bfa46d8d897277635258b9b9ccb130e3ed76df28d6` |
| `vdl-aamva-v1.jsonld` | `https://w3id.org/vdl/aamva/v1` | `https://w3c-ccg.github.io/vdl-vocab/context/aamva/v1.jsonld` | `dea367e9d26fadf816bf036f47c2814524d0a414`, `context/aamva/v1.jsonld` | 2205 | `7a6060ae97a4b780d9b71af5a1bb2a5a3f9b7b189208544c375a89d7d28460eb` |
