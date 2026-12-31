[← README](../README.md) · [Documentation](README.md)

# Development

Everything builds and runs in Docker; nothing else is needed on the
development machine.

```sh
scripts/check.sh              # cargo fmt --check, clippy -D warnings, unit and snapshot tests
scripts/cargo.sh test         # any cargo command in the build container
WANDERLAN_REGENERATE=1 scripts/cargo.sh test -p wanderlan manual   # man wanderlan and the completions anew
scripts/build.sh amd64        # static binaries and .deb into dist/ (also arm64)
scripts/integration.sh        # the .deb in Debian 13 containers: five sites, a router, clients
scripts/systemd-test.sh       # the daemon under systemd with the hardened unit
scripts/kernel-tests.sh       # the BPF programs with real frames on this machine's kernel (TCX links too)
scripts/pi-kernels.sh         # the same on Raspberry Pi OS, Debian and Ubuntu kernels (QEMU, arm64)
scripts/box-interface-kernels.sh  # what the box interfaces need of the kernel and nft, on 6.12 and 6.18 (QEMU, arm64)
scripts/bench.sh              # throughput, packets per second, CPU and drops of two sites; A/B: --ref A --ref B
scripts/relay-cap.sh          # what the cap of the lane relay costs and gives on an emulated line (rate, ping)
scripts/vm-bench.sh           # the same as bench.sh in VMs on KVM, like Proxmox: where packets are dropped
scripts/bpf-cost.sh           # ns per packet of each block of the BPF programs on this machine's kernel
```

`scripts/bench.sh --ref <before> --ref <after>` builds both, runs both
topologies side by side and every measurement on each right after the
other (in the order ABBA over 7 rounds), with the iperf3 flows pinned to
fixed cores (`--cores`, `--server-cores`, `--flows`). The report gives per
measurement the median of the paired differences with a bootstrap 95 %
confidence interval and says where it is not significant; the same ref
twice shows the noise of the box. Besides throughput it reports the CPU of
every core (softirq, NET_RX) and every drop, error and retransmit in the
namespaces of the sites, clients and router. Its sites have a BPF file
system of their own, as the service has, so the programs
take the way the daemon decides there (TCX links); the report says
which (`bpf_access`, `bpf_attach`).

`scripts/integration.sh` loads the needed kernel modules into the host kernel
through a privileged helper container and runs the scenarios in
`tests/integration/cases` (see [`tests/integration/README.md`](../tests/integration/README.md)).
CI runs them in three parts at the same time, each on a machine of its own;
`tests/integration/parts.sh show` prints which part runs what, and
`PART=1/3 tests/integration/run.sh` runs one of them here. A new case needs
no entry anywhere: it runs after the case before it, in the same part. What
a case may say about where it belongs is in
[`tests/integration/README.md`](../tests/integration/README.md#chains-and-parts).
On `main` CI leaves them out where the pull request was tested with the same
files ([releases](releases.md#what-ci-tests-on-main)).
`scripts/systemd-test.sh` boots two Debian 13 containers with systemd as
PID 1 and goes through what users do (and what a box with a kernel too old
for the new version sees: a refused update that leaves its tunnels alone): the manual (`man wanderlan`, without
warnings of groff) and the completions, a new network, an invitation, a join, a
mistyped `wanderland`, a deleted socket, a reset, a new network while the old
one still lists the site, a crash, restart and stop, an update from the
previous version (`PREV_REF`, built from its commit) and a downgrade back,
and `apt remove`; after every end it checks that nothing of wanderlan is
left (links, tc filters, TCX links and their pins, nftables tables, BPF
programs and maps); its hosts have a BPF file system of their own, so the
daemon takes TCX there. The integration tests have none: they run on
cls_bpf (`wl-hooks` in the test images lists the programs either way).

The workspace has three crates: `wanderlan-core` (configuration, topology,
views, rights, desired state, reconciliation, system access behind traits
with a netlink and an in-memory implementation), `wanderland` (the daemon)
and `wanderlan` (TUI and CLI).

`man wanderlan` (`packaging/man/wanderlan.1`) and the shell completions
(`packaging/completions/`) are checked in, so that the build runs no
binary (arm64 is cross-compiled): a test of `wanderlan` makes them from
the command lines of both programs, `packaging/man/config-keys.toml` (the
keys of the configuration files; a test of `wanderlan-core` checks that it
has every key the parser takes) and the fragments in `packaging/man/`, and
compares. After a change of a command, an option or a key, write them
anew with `WANDERLAN_REGENERATE=1 scripts/cargo.sh test -p wanderlan manual`.

## Updates of the actions and crates

The workflows run each action at the commit of a release: its hash, with
the tag as a comment. Dependabot (`.github/dependabot.yml`) proposes new
versions once a week: the actions in one pull request, the crates for
netlink in one, every other compatible update of a crate in one, and each
other incompatible one in a pull request of its own. The crates for
netlink (`rtnetlink`, `genetlink`, `netlink-*`) hand each other their
types: an incompatible version builds only once all of them have it. It
leaves `spake2` alone, a pre-release pinned in `Cargo.toml`: both ends of a
join must derive the same key from the code, so a new version comes by
hand, with a join between the versions before and after it.

## Audit of the crates

`.github/workflows/audit.yml` checks the crates of `Cargo.lock` against
`deny.toml` with cargo-deny every day, and on each change of the crates:
advisories of the RustSec database, yanked versions, licenses, bans and
sources. It is not a required check (a new advisory fails it without a
commit). To run it here:

```sh
docker build -q -f docker/Dockerfile --target deny -t wanderlan-deny .
docker run --rm -v "$PWD":/src wanderlan-deny check
```

An advisory that does not apply, or has no fix yet, goes into `ignore` of
`deny.toml` with its reason; a new license of a crate into `allow`.

## Pinned images

The builds and tests start from images pinned to the digest of their
index, one for all platforms; the tag before the digest only names it.
They are the `syntax` line, `RUST_IMAGE`, `DEBIAN_IMAGE`, `REPOTEST_BASE`
and the stage `modloader` of `docker/Dockerfile`, `tests/vm/Dockerfile`,
`tests/bench/Dockerfile`, `scripts/screenshots.sh`, `scripts/smoke-test.sh`
and the matrix of `.github/workflows/verify-apt.yml`. A tag that moves
changes nothing here, so the digests are updated on purpose: with each
release and when Debian, Ubuntu or Rust publish fixes. This looks up the
digest a tag has now and puts it everywhere the tag is pinned:

```sh
tag=debian:trixie-slim
new=$(docker buildx imagetools inspect "$tag" --format '{{.Manifest.Digest}}')
git grep -l "$tag@sha256:" | xargs perl -pi -e "s|\Q$tag\E\@sha256:[0-9a-f]{64}|$tag\@$new|g"
```

A new Rust version changes the tag of `RUST_IMAGE` and
`rust-toolchain.toml` together. Then `scripts/check.sh` and CI build and
test everything on the new images.
