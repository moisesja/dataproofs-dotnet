# Release preparation

The owner authorized preparing the next release and said more issues must be resolved before release. The current GitHub milestone is 2.2.0. The release version and the scope of the three unassigned issues are open decisions.

- [x] Check open repository issues, milestone assignments, open PRs and the two upstream BBS dependencies.
- [ ] Resolve [#93](https://github.com/moisesja/dataproofs-dotnet/issues/93) through [PR #96](https://github.com/moisesja/dataproofs-dotnet/pull/96). Record the version decision for the valid BLS G2 conversion that worked in 2.1.0.
- [ ] Complete anonymous holder binding [#73](https://github.com/moisesja/dataproofs-dotnet/issues/73), which depends on [NetCrypto blind signatures](https://github.com/moisesja/crypto-dotnet/issues/35).
- [ ] Complete pseudonyms [#74](https://github.com/moisesja/dataproofs-dotnet/issues/74), which depends on #73 and [NetCrypto pseudonym primitives](https://github.com/moisesja/crypto-dotnet/issues/36).
- [ ] Confirm which unassigned issues must land before release. The current candidates are [RDFC expansion performance #92](https://github.com/moisesja/dataproofs-dotnet/issues/92), [BBS exception preservation #97](https://github.com/moisesja/dataproofs-dotnet/issues/97) and [verification problem codes #98](https://github.com/moisesja/dataproofs-dotnet/issues/98).
- [ ] After the agreed fixes land, verify CI on the release commit and finalize the versioned changelog against the release policy.

## Review

On December 8, GitHub listed three open milestone issues, three open unassigned issues and one open PR (#96). Both upstream dependencies were open. Release preparation is local pending scope and version decisions.
