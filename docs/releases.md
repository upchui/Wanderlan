[← README](../README.md) · [Documentation](README.md)

# Maintainers: releases and the APT repository

Publishing is automatic: every push to `main` whose CI run is green (fmt,
clippy, tests, packages for amd64 and arm64 with a smoke test, integration
tests, systemd test) is published by `publish.yml`:

* as the version of the commit (`scripts/version.sh`): the version in
  `Cargo.toml` with its last number raised by the commits since that line
  last changed, so the commit that sets 1.1.0 is 1.1.0 and the next one
  1.1.1; the package version is the same, `--version`, the job names, the
  summaries and the release title add the commit;
* into the signed repository on the branch `gh-pages` (one commit without
  history), suite `stable`; the newest 20 versions per architecture stay,
  tagged releases forever; apt fetches the indices by their hash
  (`Acquire-By-Hash`), so a cache that still serves the `InRelease` of the
  publication before never mixes it with newer indices (those of the last
  hour stay);
* `verify-apt.yml` then installs it from GitHub Pages with the [commands of the
  README](../README.md#installation)
  on Debian 13, Debian 12 and Ubuntu 24.04, also exactly this version and a
  downgrade, and runs two hosts with an invitation.

A tag `v<version>` on a commit, with that commit's version (e.g. `v1.0.7`),
additionally makes `release.yml` create a GitHub release with binaries,
packages and `SHA256SUMS` and keeps the package `<version>` in the
repository forever. To start a new version line, set e.g. `1.1.0` in
`Cargo.toml`: that commit is 1.1.0, the next 1.1.1.

One-time setup (done for this repository):

1. Create the signing key (RSA 4096) outside the repository with
   `scripts/gen-apt-key.sh ~/wanderlan-apt-key` and commit its public part
   as `key.gpg`. Current fingerprint:
   `F6C4 00CF 318B FD47 E3A6  B8A7 7BC2 D7AE 6699 82D4`.
2. Store `private.asc` as the repository secret `APT_GPG_PRIVATE_KEY` and
   keep a backup offline; without it a publication stops and changes nothing.
3. GitHub Pages: "Deploy from a branch", branch `gh-pages`, folder `/`.

Locally: `scripts/build.sh` (with `WANDERLAN_VERSION=…` for a specific
version), `scripts/smoke-test.sh dist <package version>`,
`scripts/test-apt-repo.sh` (the repository script with a throwaway key).
