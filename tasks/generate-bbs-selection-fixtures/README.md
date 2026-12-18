# Generate the `bbs-2023` selection fixtures

Issues a `bbs-2023` base proof for each document in `Program.cs` (`Cases.All`), with the built-in RDFC canonicalizer
and with a caller's canonicalizer (the compact selection path), and records the base proof, or the refusal, and the
canonical N-Quads of one reveal derived from it. `verify` records whether a build verifies and derives from base proofs
another build issued. The outputs are `tests/fixtures/generated/bbs-2023-selection/`; its PROVENANCE.md says which
build made each file. The files are regression pins: regenerate them only to pin another build, never to make a test
pass.

The project builds against the checkout named by `DataProofsRepo` (default: this one). To pin another commit, copy
this folder into a checkout of that commit and run it there:

```sh
dotnet run --project tasks/generate-bbs-selection-fixtures -c Release -- tests/fixtures bases-<commit>.json <commit>
dotnet run --project tasks/generate-bbs-selection-fixtures -c Release -- verify tests/fixtures <bases.json> verdicts.json <commit>
```

To pin a published release, compile `Program.cs` outside the repository in a console project with
`<PackageReference Include="DataProofsDotnet.Core" Version="2.1.0" />`, the same for `DataProofsDotnet.Rdfc`, and
`<DefineConstants>$(DefineConstants);DATAPROOFS_210</DefineConstants>`, which leaves out `verify` (2.1.0 has no
`VerifyBaseProof`). Run it with the first form of the command above.
