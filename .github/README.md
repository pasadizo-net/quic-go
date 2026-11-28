<p align="center">
  <img src="https://raw.githubusercontent.com/pasadizo-net/.github/main/assets/banner.png" alt="Pasadizo, a secret passage for your whole network" width="100%">
</p>

<p align="center">
  <a href="https://github.com/pasadizo-net/quic-go/actions/workflows/pasadizo-ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/pasadizo-net/quic-go/pasadizo-ci.yml?branch=main&label=ci"></a>
  <a href="https://github.com/pasadizo-net/quic-go/actions/workflows/pasadizo-sync.yml"><img alt="Upstream sync" src="https://img.shields.io/github/actions/workflow/status/pasadizo-net/quic-go/pasadizo-sync.yml?branch=main&label=upstream%20sync"></a>
  <a href="../LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-1E1B4B"></a>
  <a href="https://github.com/SagerNet/quic-go"><img alt="Based on sagernet/quic-go" src="https://img.shields.io/badge/based%20on-sagernet%2Fquic--go-64748B"></a>
</p>

# quic-go for Pasadizo

This repository is [sagernet/quic-go](https://github.com/SagerNet/quic-go), the fork of [quic-go](https://github.com/quic-go/quic-go) that sing-box and sing-quic use, with the changes that [Pasadizo](https://github.com/pasadizo-net/pasadizo) needs in it. It is upstream's history of the `dev` branch, and each change is one commit on top of it.

**This repository is not affiliated with quic-go, sagernet/quic-go, sing-box or their authors**, and it is not endorsed by them. Report problems with this build here, never upstream.

## The changes

None yet.

Changes go into new files where that is possible, so that a merge of upstream seldom conflicts.

## How Pasadizo uses it

The module path is still `github.com/sagernet/quic-go`, so no import changes anywhere. Pasadizo's `go.mod` takes this repository with a `replace`:

```
replace github.com/sagernet/quic-go => github.com/pasadizo-net/quic-go <version of a commit of main>
```

Pasadizo's `require` line keeps the version that sing-box pins. That commit must be an ancestor of the commit the `replace` names: otherwise Pasadizo would build with older QUIC code than sing-box asks for.

There are no releases and no tags of this repository's own: a Go pseudo-version of a commit of `main` is enough for the `replace`.

## Staying in sync with upstream

`.github/workflows/pasadizo-sync.yml` runs every Monday, before Pasadizo's own sync. When upstream's `dev` has new commits, it merges them into a branch `sync/<commit>`, vets, builds and tests the merge, and opens a pull request against `main`; on a merge conflict it opens an issue. Nothing reaches `main` without a person merging the pull request.

The job that runs upstream's code has a read-only token. A second job, which runs no code from the repository, repeats the merge and opens the pull request.

Upstream removes quic-go's tests from its fork (`remove-unused.sh`), so the only tests here are the ones that come with Pasadizo's changes.

## License

MIT, as upstream. See [LICENSE](../LICENSE).
