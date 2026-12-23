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
scripts/box-interface-kernels.sh  # what the box interfaces need of the kernel and nft, on 6.6, 6.12 and 6.18 (QEMU, arm64)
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
