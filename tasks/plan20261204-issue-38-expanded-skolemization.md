# Plan for issue #38

Branch `fix/issue-38-expanded-skolemization` stacks on PR #82 at
`ed18055b57025da9abcc08351fb04d12208d577a`. The milestone plan is approved.

The owner wants BBS to issue, derive, and verify proofs with JSON literals,
container maps, and keyword aliases while preserving source JSON Pointers
and the published baseline proof bytes.

## Evidence

The predecessor assigns identifiers in compact JSON by shape alone. It
cannot distinguish a JSON literal or a container map from an RDF node.
VC Data Integrity 1.1 Working Draft 2 September 2026 §4.7.10 steps 2.1–2.4
and §4.7.11 steps 1–3 process context before assigning identifiers and
compact again afterwards. The production dotNetRDF compaction probe
confirmed that alias selection and singleton array compaction change the
JSON paths.

## Decisions

0. Target milestone 2.2.0 (strike if wrong). Release versioning and tags go
   through the separate release procedure.
1. Use the built-in canonicalizer's audited expansion and configured context
   loader. Derive an identifier overlay from compaction and retain the source
   JSON shape for selection. Directly selecting from normalized compaction
   would change which value a pointer addresses.
2. Retain the whole-dataset and reserved-namespace checks and test selection
   equivalence. Treat a JSON literal as an atomic disclosed statement. Use
   original source JSON for the emitted reveal.
3. Preserve the existing path when an externally implemented canonicalizer
   does not expose the built-in JSON-LD processor or context loader. Keep
   the dataset check for this API.
4. Do not add public types or change proof serialization.

## Checklist

- [x] Prove the acceptance cases against the predecessor.
- [x] Implement audited expansion, source-layout selection, and disclosure checks.
- [x] Verify lifecycle, input guards, W3C vectors, and interoperability.
- [x] Complete independent static review and audit documentation.
- [x] Open the stacked PR for external review. [PR #83](https://github.com/moisesja/dataproofs-dotnet/pull/83)

## Review


- The six requested shapes failed on the predecessor. A singleton-array pointer
  already worked and stayed as a compatibility control. The final suite
  verifies mandatory and selective pointers, exact source values, a changed
  value failing verification, source aliases, and anonymous ID-map entries.
- Two static review passes caught compaction preferring a different source
  alias, the Indonesian language tag colliding with the lexical identifier
  name, and alias-value metadata selection. Tests pin the corrected behavior.
  The legacy compact projection is accepted only after the same full and
  selected dataset checks. The audited layout continues to guard literals.
- Release build passed with zero warnings and errors. All 4,877 solution tests
  passed with zero failures or skips. The key-store filters passed 4 Core and
  126 RDFC tests. Dependency, API and coverage checks and all 16 samples passed.
  The published W3C base bytes and both vector directions remain covered.
- The pinned JavaScript verifier checked four .NET disclosures and rejected
  changed data. All four local arm64 Native AOT/JIT legs passed and reproduced
  the reported deterministic values. The IL scan passed with known dependency
  warnings and both analyzer canaries. A concurrent file-based build first
  missed an assembly, and the sequential repeat passed. Separate consumer
  package installation is left to main-targeted CI because no package or version
  changes are in this issue.

### Main sync on 2026-12-05

- Merged main at `148e40c7e59eb292be126827738e746d0b2b1c5c` into the existing
  PR branch. Resolved CHANGELOG, FR-12, and suite-comment conflicts by retaining
  the accepted #81 timestamp and pointer behavior and #82 disclosure behavior.
  The independent static check confirmed both contracts and the unchanged W3C
  fixture tree. The changelog now identifies the exact match as the base proof.
- Release build passed with zero warnings and errors. All 4,961 solution tests
  passed with zero skips. Both key-store filters passed with 4 Core and 131 RDFC
  tests. Dependency and API checks, sample coverage, and all 16 samples passed.
- The pinned JavaScript verifier accepted four .NET disclosures and rejected
  their changed versions. Local arm64 JIT and Native AOT passed all four legs,
  compared 29 deterministic values, and passed all four cross-verification runs.
  Both BLS resolver probes passed. The linker warning check accepted the known
  diagnostics and both canaries.
