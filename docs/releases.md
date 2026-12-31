[← README](../README.md) · [Documentation](README.md)

# Maintainers: releases and the APT repository

Publishing is automatic, unless an approval is asked for
([below](#approving-a-publication)): every push to `main` whose CI run is green (fmt,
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
  tagged releases forever, and so do the last versions for older kernels,
  tagged or not: 1.3.31 for those before 6.6 and 1.5.3 for 6.6 to 6.11
  (`LAST_FOR_OLDER` in `scripts/apt-repo.sh`; tests check that each version the
  [preinst of the package](../packaging/debian/preinst) and the daemon name is
  one of them); apt fetches the indices by their hash
  (`Acquire-By-Hash`), so a cache that still serves the `InRelease` of the
  publication before never mixes it with newer indices (those of the last
  hour stay). Before it adds anything, `scripts/apt-repo.sh` checks the
  repository as published against the signing key (`KEY_FPR` there,
  `key.gpg` in this repository): `InRelease` must carry exactly one good
  signature of it, the indices must have the hashes it signs, and every
  file in the pool must be a package they list with its hash; no other
  index and no symbolic link may be there. Otherwise nothing is published.
  A new repository starts from an empty branch; to take over packages of
  a branch without `InRelease`, run it by hand with `APT_BOOTSTRAP=1`
  after checking them;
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
is published, and nobody is asked for the
[approval](#approving-a-publication), which comes after it. The packages
always come from the CI run on `main`, never from that of a pull request:
built there from the commit that is published, with its version, and with
the smoke test and the systemd test behind them. So version and content are
the same whether the integration tests ran again or not.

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

## Approving a publication

Both jobs that sign, `APT repository` in `publish.yml` and in
`release.yml`, name the GitHub environment `apt`. An environment without
rules changes nothing: every green push is published as described above,
and GitHub creates the environment on the first run. With the settings
below a person approves each publication first, and until then neither the
tag `apt/<version>` nor the signing key is touched. So a push to `main` with
somebody else's hands on it does not reach the boxes on its own.

Under Settings → Environments → `apt`:

1. "Required reviewers": the maintainers who may approve. Leave "Prevent
   self-review" off while there is only one: nobody else could approve
   their pushes.
2. Turn off "Allow administrators to bypass configured protection rules".
3. "Deployment branches and tags": "Selected branches and tags", with the
   branch `main` (`publish.yml`) and the tag `v*` (`release.yml`). A
   workflow on another branch that names the environment then gets
   nothing.
4. "Environment secrets": add `APT_GPG_PRIVATE_KEY`, and
   `APT_GPG_PASSPHRASE` if the key has one. After the next publication
   went through, delete both under Settings → Secrets and variables →
   Actions. This step counts: a secret of the repository is there for
   every workflow on every branch, without an approval.

A waiting run is approved on its page (Actions → the run → "Review
deployments"), after a look at the commits since the last tag `apt/*`.
Pushes that wait side by side carry the same version number, so approve the
newest, which has the commits of the others, and reject the rest; an older
one approved later is refused, since the number is taken. CI keeps the
packages for 7 days: after that the publication stops before its tag, and
CI has to run again (or the next push brings the commits along). An
approval is worth as much as the account that gives it: a classic token
with the scope `repo`, or a fine-grained one that may write deployments,
approves as well, so do not leave such a token of a reviewer on machines
that build or push.

## Setup

One-time (done for this repository; the approval above is a choice):

1. Create the signing key (RSA 4096) outside the repository with
   `scripts/gen-apt-key.sh ~/wanderlan-apt-key` and commit its public part
   as `key.gpg`. Current fingerprint:
   `F6C4 00CF 318B FD47 E3A6  B8A7 7BC2 D7AE 6699 82D4`.
2. Store `private.asc` as the secret `APT_GPG_PRIVATE_KEY` of the
   environment `apt` (above; a secret of the repository works too) and
   keep a backup offline; without it a publication stops and changes nothing.
3. GitHub Pages: "Deploy from a branch", branch `gh-pages`, folder `/`.

A new signing key changes the fingerprint in every place that names it,
in one commit: `key.gpg`, `KEY_FPR` in `scripts/apt-repo.sh`, the install
commands and the text of the README, the stage `repotest` of
`docker/Dockerfile`, `docs/installation.md` and this page
(`scripts/test-apt-repo.sh` compares them). The publication refuses a
repository the new key did not sign: check the published one with the old
key, remove `apt/dists/stable/InRelease` and `Release.gpg` from `gh-pages`,
and run the first publication by hand with `APT_BOOTSTRAP=1`. Every box
then needs the first command of the README again (apt refuses the new
signature until then); say so in the changelog.

Locally: `scripts/build.sh` (with `WANDERLAN_VERSION=…` for a specific
version), `scripts/smoke-test.sh dist <package version>`,
`scripts/test-apt-repo.sh` (the repository script with a throwaway key),
`scripts/test-version.sh` (the numbering, the previous version and the tag
`apt/<version>` in throwaway repositories), `scripts/test-workflows.sh`
(every job that signs names the environment `apt`).
