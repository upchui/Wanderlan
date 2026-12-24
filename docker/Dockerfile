# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# All builds and tests of wanderlan run in this file's stages:
#   base      Rust toolchain, musl targets for amd64 and arm64, cargo-deb
#   deps      the dependencies fetched; check-deps and build-deps compile them
#   check     cargo fmt --check, cargo clippy -D warnings, cargo test
#   deny      cargo-deny: the crates of Cargo.lock against deny.toml
#   build     release build for TARGET plus .deb package (output in /out)
#   artifacts the contents of /out only, for `docker build --output`; a
#             build context "artifacts" (a directory with the .deb) takes
#             its place for testnode and systemdnode
#   testnode  slim Debian with the built .deb installed, simulates a site
#   pikernel  QEMU for the kernel tests on arm64 kernels (Pi OS, Debian, Ubuntu)
#   boxifkernel  pikernel with the tools of tests/boxif/kernel-check for arm64
#   boxifcheck   the same tools for the running kernel
#   modloader loads the kernel modules for the integration tests
#   aptrepo   apt-ftparchive and gpg to build the APT repository
#   repotest  fresh Debian/Ubuntu that installs wanderlan from the APT repo
#   repoe2e   repotest plus test tools, for two hosts with the example config

# Each image is pinned to the digest of its index (one for all platforms);
# the tag only names it. docs/development.md says how to update them.
ARG RUST_IMAGE=rust:1.99.1-trixie@sha256:8a4e90c7946b74626488b1446f712c0fe0ed1a596cbd3d871684bc9c5433ae07
ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
ARG REPOTEST_BASE=debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c

FROM ${RUST_IMAGE} AS base
ARG CARGO_DEB_VERSION=3.8.0
RUN rustup component add rustfmt clippy \
 && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install --locked cargo-deb --version "${CARGO_DEB_VERSION}"
ENV CARGO_TERM_COLOR=always
WORKDIR /src

# The dependencies, fetched here and compiled in check-deps and build-deps
# (the crates of the workspace empty). The builds below keep target/ in a
# cache mount, which a builder of CI starts without (its cache, type=gha,
# keeps layers, not cache mounts): a new cache mount starts as the target/
# of those stages (from=), so CI compiles only the workspace while
# Cargo.lock stays the same. A cache mount that is there stays as it is.
FROM base AS deps
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo .cargo
COPY crates/wanderlan-core/Cargo.toml crates/wanderlan-core/Cargo.toml
COPY crates/wanderland/Cargo.toml crates/wanderland/Cargo.toml
COPY crates/wanderlan/Cargo.toml crates/wanderlan/Cargo.toml
RUN mkdir -p crates/wanderlan-core/src crates/wanderland/src crates/wanderlan/src \
 && touch crates/wanderlan-core/src/lib.rs \
 && echo 'fn main() {}' > crates/wanderland/src/main.rs \
 && echo 'fn main() {}' > crates/wanderlan/src/main.rs \
 && cargo fetch --locked

FROM deps AS check-deps
RUN cargo clippy --workspace --all-targets --locked --offline \
 && cargo test --workspace --no-run --locked --offline

FROM deps AS check
# Everything but what the checks neither compile nor read (.github, docker,
# scripts, tests, CHANGELOG.md, deny.toml): a commit that changes only those
# finds the checks in the cache.
COPY --exclude=.github --exclude=docker --exclude=scripts --exclude=tests --exclude=CHANGELOG.md --exclude=deny.toml . .
# The cache of target/ is shared by every build on the box (also of other
# worktrees, whose outputs may be newer than these sources): the sources of
# the workspace are made newer than anything in it, so cargo compiles them
# anew (the dependencies stay cached). One build at a time takes it
# (sharing=locked): two at once could test each other's binaries.
RUN --mount=type=cache,target=/src/target,id=wanderlan-target-check,sharing=locked,from=check-deps,source=/src/target \
    find crates -name '*.rs' -exec touch {} + \
 && cargo fmt --all --check \
 && cargo clippy --workspace --all-targets --locked --offline -- -D warnings \
 && cargo test --workspace --locked --offline

# cargo-deny for .github/workflows/audit.yml: advisories, licenses, bans and
# sources of the crates in Cargo.lock, against deny.toml. It runs on the
# repository mounted at /src (`docker run --rm -v "$PWD":/src wanderlan-deny
# check`) and fetches the advisories then, not when the image is built.
FROM base AS deny
ARG CARGO_DENY_VERSION=0.22.3
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo install --locked cargo-deny --version "${CARGO_DENY_VERSION}"
ENTRYPOINT ["cargo", "deny", "--locked"]

# Release build and .deb package. RUST_TARGET defaults to the musl target of
# the platform being built; set it to cross-compile (e.g. arm64 on amd64).
# WANDERLAN_VERSION overrides the version from Cargo.toml (binaries, package
# version and file names: the package is named exactly like the version);
# WANDERLAN_COMMIT is the commit `--version` names. Both come from
# scripts/version.sh, in CI and in the local scripts. build-deps compiles
# the dependencies for the target (see deps) and keeps the target in
# /rust-target for build.
FROM deps AS build-deps
ARG TARGETARCH
ARG RUST_TARGET=""
RUN set -eu; \
    target="${RUST_TARGET}"; \
    if [ -z "$target" ]; then \
      case "${TARGETARCH:-amd64}" in \
        amd64) target=x86_64-unknown-linux-musl ;; \
        arm64) target=aarch64-unknown-linux-musl ;; \
        *) echo "unsupported architecture ${TARGETARCH}" >&2; exit 1 ;; \
      esac; \
    fi; \
    echo "$target" > /rust-target; \
    cargo build --release --locked --offline --target "$target" -p wanderland -p wanderlan

FROM build-deps AS build
ARG WANDERLAN_VERSION=""
ARG WANDERLAN_COMMIT=""
COPY . .
# (The sources made newer than the shared cache, as for `check`.)
RUN --mount=type=cache,target=/src/target,id=wanderlan-target-build,sharing=locked,from=build-deps,source=/src/target \
    set -eu; \
    find crates -name '*.rs' -exec touch {} +; \
    target=$(cat /rust-target); \
    version="${WANDERLAN_VERSION}"; \
    if [ -z "$version" ]; then \
      version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1); \
    fi; \
    export WANDERLAN_VERSION="$version" WANDERLAN_COMMIT="${WANDERLAN_COMMIT}"; \
    cargo build --release --locked --offline --target "$target" -p wanderland -p wanderlan; \
    mkdir -p /out; \
    cargo deb --no-build --locked --offline --target "$target" -p wanderlan \
      --deb-version "${version}" --output /out/; \
    case "$target" in x86_64*) arch=amd64 ;; aarch64*) arch=arm64 ;; esac; \
    cp "target/$target/release/wanderland" "/out/wanderland-${version}-linux-${arch}"; \
    cp "target/$target/release/wanderlan" "/out/wanderlan-${version}-linux-${arch}"; \
    ls -l /out

FROM scratch AS artifacts
COPY --from=build /out/ /

# A simulated site for the integration tests: slim Debian 13 with the package
# installed exactly as a user would install it.
FROM ${DEBIAN_IMAGE} AS testnode
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iproute2 nftables iptables iputils-ping tcpdump netcat-openbsd jq procps conntrack \
      ethtool iperf3 miniupnpc natpmpc bpftool busybox strace \
      dnsmasq-base openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/*
# The .deb mounted, not copied (no layer keeps it); its only dependency,
# nftables, is there, so no index is fetched again.
RUN --mount=type=bind,from=artifacts,target=/tmp/out \
    apt-get install -y /tmp/out/wanderlan_*.deb
COPY tests/integration/node/ /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/node-entrypoint"]

# A site that runs wanderland exactly like a real host: systemd as PID 1, the
# hardened unit from the package (tests/systemd). Run privileged with a
# private cgroup namespace.
FROM ${DEBIAN_IMAGE} AS systemdnode
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      systemd systemd-sysv dbus iproute2 nftables iputils-ping jq procps kmod bpftool \
      man-db groff-base \
 && rm -rf /var/lib/apt/lists/*
# (The .deb mounted, as for testnode.) The slim image leaves the manual
# pages out; like a real host, this one keeps them from here on, so that
# man-db indexes `man wanderlan` when the package comes.
RUN --mount=type=bind,from=artifacts,target=/tmp/out \
    sed -i '\|^path-exclude /usr/share/man/|d' /etc/dpkg/dpkg.cfg.d/docker \
 && apt-get install -y /tmp/out/wanderlan_*.deb \
 && mkdir -p /var/cache/wanderlan-test \
 && cp /tmp/out/wanderlan_*.deb /var/cache/wanderlan-test/wanderlan.deb \
 # Like a real host: package scripts may start and stop services (the
 # Docker image forbids it, for builds).
 && rm -f /usr/sbin/policy-rc.d
COPY tests/integration/node/ /usr/local/bin/
COPY tests/systemd/wl-node-setup tests/systemd/wl-state /usr/local/bin/
COPY tests/systemd/wl-node-setup.service /etc/systemd/system/
RUN systemctl enable wl-node-setup.service wanderland.service \
 && systemctl mask getty.target console-getty.service systemd-firstboot.service
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]

# Boots arm64 kernels (Raspberry Pi OS, Debian, Ubuntu) in QEMU for the kernel
# tests of wanderlan-core (scripts/pi-kernels.sh).
FROM ${DEBIAN_IMAGE} AS pikernel
RUN dpkg --add-architecture arm64 \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      qemu-system-arm cpio xz-utils zstd gzip curl ca-certificates \
 && cd /tmp \
 && apt-get download busybox-static:arm64 \
 && dpkg-deb -x busybox-static_*_arm64.deb /opt/busybox-arm64 \
 && rm -f busybox-static_*_arm64.deb \
 && rm -rf /var/lib/apt/lists/*
COPY tests/pi/boot-kernels /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/boot-kernels"]

# The same with the tools tests/boxif/kernel-check needs, for arm64: the
# packages are only unpacked into a root of their own for the initramfs
# (scripts/box-interface-kernels.sh). apt chooses them as for an empty arm64
# system: next to the packages of this image coreutils and the like of
# another architecture are refused.
FROM pikernel AS boxifkernel
RUN mkdir -p /tmp/arm64/partial /tmp/arm64-lists/partial /opt/tools-arm64 \
 && touch /tmp/arm64-status \
 && printf '%s\n' 'APT::Architecture "arm64";' 'APT::Architectures { "arm64"; };' \
      'Dir::State::status "/tmp/arm64-status";' 'Dir::State::lists "/tmp/arm64-lists";' \
      'Dir::Cache::archives "/tmp/arm64";' > /tmp/arm64.conf \
 && export APT_CONFIG=/tmp/arm64.conf \
 && apt-get update \
 && apt-get install -y --no-install-recommends --download-only \
      base-files iproute2 nftables wireguard-tools python3 iputils-ping procps \
      coreutils dash grep \
 && for d in /tmp/arm64/*.deb; do dpkg-deb -x "$d" /opt/tools-arm64; done \
 && rm -rf /tmp/arm64*

# The tools for the running kernel.
FROM ${DEBIAN_IMAGE} AS boxifcheck
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      iproute2 nftables wireguard-tools python3-minimal libpython3-stdlib iputils-ping procps \
 && rm -rf /var/lib/apt/lists/*

# Loads the kernel modules needed by the integration tests into the host
# kernel (run privileged with /lib/modules mounted).
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS modloader
RUN apt-get update && apt-get install -y --no-install-recommends kmod && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["modprobe", "-a"]

# Tools to build and sign the APT repository (apt-ftparchive, gpg).
FROM ${DEBIAN_IMAGE} AS aptrepo
RUN apt-get update \
 && apt-get install -y --no-install-recommends apt-utils gnupg gpgv gzip ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# A fresh Debian/Ubuntu that installs wanderlan from the published APT
# repository with exactly the commands from the README. MIN_VERSION: the
# installed (newest) version must be at least this one.
FROM ${REPOTEST_BASE} AS repotest
ARG REPO_URL=https://upchui.github.io/Wanderlan
ARG MIN_VERSION=""
ARG CACHE_BUST=""
ENV DEBIAN_FRONTEND=noninteractive
# Prerequisites a minimal container lacks (a normal installation has them),
# and "yes" to apt's question so the README commands run unchanged.
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl gpg ca-certificates sudo \
 && rm -rf /var/lib/apt/lists/* \
 && echo 'APT::Get::Assume-Yes "true";' > /etc/apt/apt.conf.d/90assume-yes
RUN echo "repotest ${CACHE_BUST}" \
 && sudo sh -c 'set -e; dir=$(mktemp -d); trap "rm -rf $dir" EXIT; \
      curl -fsSL '"${REPO_URL}"'/key.gpg -o $dir/key.asc; \
      gpg --homedir $dir --batch --quiet --with-colons --show-keys $dir/key.asc | awk -F: " \
        /^pub:/ {n++; p = 1; next} p && /^fpr:/ {f = \$10; p = 0} \
        END {exit !(n == 1 && f == \"F6C400CF318BFD47E3A6B8A77BC2D7AE669982D4\")}"; \
      gpg --dearmor <$dir/key.asc >$dir/key.gpg; \
      install -m 644 $dir/key.gpg /usr/share/keyrings/wanderlan.gpg' \
 && echo "deb [signed-by=/usr/share/keyrings/wanderlan.gpg] ${REPO_URL}/apt stable main" | sudo tee /etc/apt/sources.list.d/wanderlan.list \
 && sudo apt update && sudo apt install wanderlan
RUN wanderlan --version && wanderland --version \
 && installed=$(dpkg-query -W -f '${Version}' wanderlan) \
 && echo "installed wanderlan ${installed}" \
 && if [ -n "${MIN_VERSION}" ]; then dpkg --compare-versions "${installed}" ge "${MIN_VERSION}"; fi \
 && getent group wanderlan \
 && test -f /lib/systemd/system/wanderland.service -o -f /usr/lib/systemd/system/wanderland.service \
 && wanderlan init | grep -q '^\[network\]' 

# The repository installation plus test tools, to run two hosts with the
# example configuration (tests/repotest).
FROM repotest AS repoe2e
RUN apt-get update \
 && apt-get install -y --no-install-recommends iproute2 iputils-ping procps jq \
 && rm -rf /var/lib/apt/lists/*
COPY tests/integration/node/ /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/node-entrypoint"]
