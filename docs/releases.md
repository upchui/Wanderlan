[← README](../README.md) · [Documentation](README.md)

# Maintainers: releases and the APT repository

Publishing is automatic: every push to `main` whose CI run is green (fmt,
clippy, tests, packages for amd64 and arm64 with a smoke test, integration
tests, systemd test) is published by `publish.yml`:

* as one version, however many commits the push brings
  (`scripts/version.sh`). Before it publishes the packages, `publish.yml`
  tags the head commit of the push `apt/<version>`, and the commits after
  it share the next number until a push of them is
  published: after `apt/1.3.4` every commit is 1.3.5, and the next push is
  published as 1.3.5. Major and minor come from `Cargo.toml`; where no
  commit of that major.minor is tagged yet, the version is the one in
  `Cargo.toml` itself, so the first push after setting 1.4.0 there is
  1.4.0, the next 1.4.1. The package version is the same; `--version`, the
  job names, the summaries and the release title add the commit, which
  tells apart the commits that share a number;
* into the signed repository on the branch `gh-pages` (one commit without
  history), suite `stable`; the newest 20 versions per architecture stay,
  tagged releases forever, and so does 1.3.31, the last version for kernels
  before 6.6 (`LAST_FOR_OLDER` in `scripts/apt-repo.sh`; the [preinst of the
  package](../packaging/debian/preinst) and the daemon name it, and tests
  compare them); apt fetches the indices by their hash
  (`Acquire-By-Hash`), so a cache that still serves the `InRelease` of the
  publication before never mixes it with newer indices (those of the last
  hour stay);
* `verify-apt.yml` then installs it from GitHub Pages with the [commands of the
  README](../README.md#installation)
  on Debian 13 and Ubuntu 24.04, also exactly this version and a
  downgrade, and runs two hosts with an invitation.

## What CI tests on main

A pull request is tested on its merge with `main`. Merged before anything
else came to `main`, `main` has the same files, to the last byte (the same
git tree). The integration tests, by far the longest part, are then left
out on `main`. Everything else runs there again: fmt, clippy and the unit
tests, the build of the packages for both architectures with the smoke test,
and the systemd test.

The job `plan` looks for the run that tested the files
(`scripts/tree-tested.sh`). It must be one of this repository (a run for a
fork does not count, whoever approved it), of the week before, on a commit
with the same tree, and every one of its jobs must be green, with all parts
of the integration tests; a run that left them out itself does not count.
Without a clear yes, also when GitHub does not answer, everything runs. "Re-run
all jobs" always runs everything, and so does a run by hand.

`publish.yml` still waits for the green CI run on `main`, and its job
`everything was tested` looks for itself, before anything is tagged or
signed: every job of that run was green, or only the integration tests were
left out and the full green run on the same tree is there. Otherwise nothing
is published. The packages always come from the CI run on `main`, never from
that of a pull request: built there from the commit that is published, with
its version, and with the smoke test and the systemd test behind them. So
version and content are the same whether the integration tests ran again or
not.

## Version numbers

CI counts the version when its run starts. A push during the CI run of
the one before cancels that run, so only the newer one is published. A
push that comes while the one before is being published (its CI is
through, its tag not set yet) counts the same number: `publish.yml`
refuses it (`apt/<version>` is on another commit) and publishes nothing,
and the next push to `main` gets the next number and brings its commits
along. A number whose tag is set but whose publication then fails is a
gap; running the publication again publishes it. Where the tag cannot be
pushed (a rule that protects tags), nothing is published. Never move or
delete a tag `apt/*`: every later version counts on from it.

The systemd test updates from the previous version and downgrades back to
it. CI builds the commit `main` pointed to before the push (on a pull
request its base); where that is not lower than the version under test
(its publication still under way or refused, a new branch, a run by hand),
the newest published commit with a lower version, else the commit before,
else `origin/main`, else the last commit of the major.minor before, which
needs no tag (`scripts/previous.sh`). Locally `scripts/systemd-test.sh`
takes the newest published commit before the checked-out one, else
`origin/main`, else the last commit of the major.minor before, else a
fixed old commit; `PREV_REF` names another.

A tag `v<version>` on a published commit, the one tagged `apt/<version>`
(e.g. `v1.3.4` beside `apt/1.3.4`), additionally makes `release.yml`
create a GitHub release with binaries, packages and `SHA256SUMS` and keeps
the package `<version>` in the repository forever; on any other commit it
fails. To start a new version line, set e.g. `1.4.0` in `Cargo.toml`: the
next push is 1.4.0, the one after it 1.4.1.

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
`scripts/test-apt-repo.sh` (the repository script with a throwaway key),
`scripts/test-version.sh` (the numbering, the previous version and the tag
`apt/<version>` in throwaway repositories).
