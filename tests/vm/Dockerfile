# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# The images of scripts/vm-bench.sh (benchmark with virtual machines), the
# same for every commit measured; only the .deb comes from the commit, as
# the build context `deb` (a directory with wanderlan_*.deb):
#   host   QEMU/KVM and the tools of the runner (tests/vm/run): the "host" of
#          the VMs, their bridges and taps live in its network namespace
#   guest  Debian 13 with systemd, the distro kernel, the measuring tools and
#          the .deb installed: the root file system of every VM
#   disk   the guest as an ext4 image (mke2fs -d, no loop mount), as qcow2
#   image  disk.qcow2, vmlinuz and initrd.img only, for `docker build --output`

ARG DEBIAN_IMAGE=debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

FROM ${DEBIAN_IMAGE} AS tools
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      qemu-system-x86 qemu-utils e2fsprogs iproute2 jq python3 procps util-linux \
 && rm -rf /var/lib/apt/lists/*

FROM tools AS host
COPY qga run report /usr/local/bin/
ENTRYPOINT ["/usr/local/bin/run"]

# Everything but wanderlan: cached, the same for every commit.
FROM ${DEBIAN_IMAGE} AS guest-base
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      linux-image-amd64 initramfs-tools zstd systemd systemd-sysv udev dbus kmod \
      qemu-guest-agent iproute2 iputils-ping ethtool nftables procps bpftool iperf3 jq \
 && rm -rf /var/lib/apt/lists/* \
 # Nothing asks at the first boot, nothing runs on a timer while measuring;
 # no network manager (the runner configures the interfaces), nothing waits
 # for one. An empty machine-id: a new one at every boot, but no first boot
 # (that would enable every unit by the presets).
 && systemctl mask systemd-firstboot.service apt-daily.timer apt-daily-upgrade.timer \
      dpkg-db-backup.timer e2scrub_all.timer fstrim.timer man-db.timer \
      systemd-networkd.service systemd-networkd.socket systemd-networkd-wait-online.service \
 && rm -f /var/lib/dbus/machine-id && : >/etc/machine-id \
 && ls /boot/vmlinuz-* /boot/initrd.img-*
COPY guest/vm-counters /usr/local/bin/

# The commit measured: its .deb, installed like a user would.
FROM guest-base AS guest
COPY --from=deb wanderlan_*.deb /tmp/deb/
RUN dpkg -i /tmp/deb/wanderlan_*.deb \
 && rm -rf /tmp/deb \
 && systemctl enable wanderland.service

FROM tools AS disk
RUN --mount=type=bind,from=guest,target=/rootfs \
    set -eu; \
    mkdir /out; \
    cp /rootfs/boot/vmlinuz-* /out/vmlinuz; \
    cp /rootfs/boot/initrd.img-* /out/initrd.img; \
    used=$(du -sxm /rootfs | cut -f1); \
    mke2fs -q -t ext4 -L root -d /rootfs -E root_owner=0:0 /tmp/disk.img "$((used * 13 / 10 + 768))M"; \
    qemu-img convert -O qcow2 /tmp/disk.img /out/disk.qcow2; \
    rm -f /tmp/disk.img; \
    ls -l /out

FROM scratch AS image
COPY --from=disk /out/ /
