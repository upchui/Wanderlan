#!/usr/bin/env bash
# Measures the datapath in virtual machines, like a Proxmox setup: four VMs
# on KVM (QEMU in a container, virtio-net with vhost), all running Debian 13
# with systemd and the real wanderland.service. site-a is a server, site-b its
# client (tunnel direct); dev-a and dev-b sit on their trunks in VLAN 20, and
# iperf3 runs from dev-a through the tunnel (tests/vm/run has the topology).
#
# Usage: scripts/vm-bench.sh [options] [-- <docker build arguments>]
#   --ref <git-ref>      a commit, its .deb built from `git archive` (no
#                        checkout); default the working tree
#   --vcpus <n>          vCPUs of site-a and site-b (default 2)
#   --queues <n>         queues of their NICs, 1 to <vcpus> (default 1;
#                        more: multiqueue with 2n+2 vectors)
#   --cpu <model>        CPU model of site-a and site-b (default qemu64, what
#                        Proxmox calls "QEMU Virtual CPU version 2.5+"; host)
#   --rx-ring <n>        receive ring of their NICs (rx_queue_size: 256, the
#                        default of QEMU, to 1024, what Proxmox sets for
#                        machine versions from 7.1)
#   --endpoint-on-box    the iperf3 server runs on site-b itself, reached at
#                        its transport address through the tunnel (VLAN 20 and
#                        the transport are one L2 network)
#   --name <name>        report target/vm-bench/<name>.md, raw data in
#                        target/vm-bench/<name>/ (default from ref and variant)
#   --site-mem <MiB>     memory of site-a and site-b (default 1024, as all VMs)
#   --stalls             the check of stalls instead of the benchmark: short
#                        runs (TCP -P 1 four times, -P 8, -P 60, 7 s each, two
#                        rounds, no UDP) reported per 0.25 s; the script fails
#                        where one carried less than 10 Mbit/s in a quarter
#                        after its first second (STALL_MBIT, tests/vm/run),
#                        one of its connections stood for a second, or it
#                        went past the lane relay. On sites of 1 GiB 1.4.0
#                        fails it: its relay cut the receive buffer of a
#                        busy leg where the box's TCP memory was short, and
#                        the connection stood for seconds
#
# Measured: iperf3 TCP -P 1, -P 4, -P 8 and -R, UDP with 1400 B datagrams at
# a few rates, each once per round; before and after every run the counters
# of each guest (softnet_stat, /proc/stat per CPU, interfaces, qdiscs, the
# queues of the NICs, nstat) and of the host (its taps: TX dropped = the
# guest did not keep up; the CPU time of the vCPU and vhost threads, the
# vhost ones only from host kernel 6.4 on: before, they are kernel threads,
# neither pinned nor counted, and the report says so). The report has the
# median and spread of every measurement and the counters by place. The
# vCPUs are pinned to host CPUs where they fit (PIN=off: not).
#
# Needs Docker and /dev/kvm, /dev/vhost-net and /dev/net/tun on the host
# (amd64); no root, nothing installed. The images are cached: the guest image
# per commit in target/vm-bench/images/<commit>/, its Docker layers too.
#
#   ROUNDS=3           rounds (the median of these)
#   DURATION=30        seconds per iperf3 run (TCP: 1 s more, omitted)
#   UDP_RATES="1G 2G 4G"     rates of the UDP runs
#   TCP_TESTS="P1 P4 P8 R"   the TCP runs (also R4: -R -P 4, P60: -P 60)
#   DEV_VCPUS=1        vCPUs of dev-a and dev-b (-cpu host)
#   PIN=off            do not pin the vCPUs
#   CPUS=4-15          the host CPUs to place the VMs on (default: all the
#                      container may use; a power daemon may change that)
#   KEEP=1             keep the VMs running afterwards (until Ctrl-C)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

ref=""
vcpus=2
queues=1
cpu=qemu64
rx_ring=256
endpoint=dev
name=""
site_mem=""
stalls=""
build_args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ref) ref=${2:?--ref needs a git ref}; shift 2 ;;
    --ref=*) ref=${1#--ref=}; shift ;;
    --vcpus) vcpus=${2:?--vcpus needs a number}; shift 2 ;;
    --vcpus=*) vcpus=${1#--vcpus=}; shift ;;
    --queues) queues=${2:?--queues needs a number}; shift 2 ;;
    --queues=*) queues=${1#--queues=}; shift ;;
    --cpu) cpu=${2:?--cpu needs a CPU model}; shift 2 ;;
    --cpu=*) cpu=${1#--cpu=}; shift ;;
    --rx-ring) rx_ring=${2:?--rx-ring needs a number}; shift 2 ;;
    --rx-ring=*) rx_ring=${1#--rx-ring=}; shift ;;
    --endpoint-on-box) endpoint=box; shift ;;
    --name) name=${2:?--name needs a name}; shift 2 ;;
    --name=*) name=${1#--name=}; shift ;;
    --site-mem) site_mem=${2:?--site-mem needs MiB}; shift 2 ;;
    --site-mem=*) site_mem=${1#--site-mem=}; shift ;;
    --stalls) stalls=1; shift ;;
    --) shift; build_args=("$@"); break ;;
    -h | --help) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 2 ;;
  esac
done
[[ $vcpus =~ ^[1-9][0-9]*$ ]] || { echo "--vcpus: a number from 1, not $vcpus" >&2; exit 2; }
if ! [[ $queues =~ ^[1-9][0-9]*$ ]] || ((queues > vcpus)); then
  echo "--queues: a number from 1 to --vcpus ($vcpus), not $queues" >&2
  exit 2
fi
[[ $cpu =~ ^[A-Za-z0-9_.,=+-]+$ ]] || { echo "--cpu: not a CPU model: $cpu" >&2; exit 2; }
[ -z "$site_mem" ] || [[ $site_mem =~ ^[1-9][0-9]{2,5}$ ]] || { echo "--site-mem: MiB from 100, not $site_mem" >&2; exit 2; }
if [ -n "$stalls" ]; then
  export STALL_MBIT=${STALL_MBIT:-10} TCP_TESTS=${TCP_TESTS:-P1 P1 P1 P1 P8 P60}
  export ROUNDS=${ROUNDS:-2} DURATION=${DURATION:-7} UDP_RATES=${UDP_RATES-}
fi
case "$rx_ring" in
  256 | 512 | 1024) ;;
  *) echo "--rx-ring: 256, 512 or 1024 (QEMU takes powers of 2 in that range), not $rx_ring" >&2; exit 2 ;;
esac

log() { printf '\033[1;34m==>\033[0m %s\n' "$*" >&2; }

# KVM, vhost-net and tun: the VMs run on KVM, their NICs with vhost.
if [ "$(uname -m)" != x86_64 ]; then
  echo "vm-bench runs x86_64 VMs on KVM: it needs an amd64 host (this is $(uname -m))" >&2
  exit 1
fi
for dev in /dev/kvm /dev/vhost-net /dev/net/tun; do
  if [ ! -c "$dev" ]; then
    case "$dev" in
      /dev/kvm) echo "no /dev/kvm: KVM is off (BIOS: VT-x/AMD-V; modules kvm_intel or kvm_amd) or this is a VM without nested virtualization" >&2 ;;
      *) echo "no $dev: load its module (vhost_net, tun)" >&2 ;;
    esac
    exit 1
  fi
  if [ ! -r "$dev" ] || [ ! -w "$dev" ]; then
    echo "$dev is there but not usable for $(id -un) ($(stat -c '%A %U:%G' "$dev")): add yourself to its group (e.g. kvm) or open it up" >&2
    exit 1
  fi
done
docker info >/dev/null 2>&1 || { echo "Docker does not answer (is it running, may $(id -un) use it?)" >&2; exit 1; }

# The commit measured.
if [ -n "$ref" ]; then
  commit=$(git rev-parse --verify --quiet "$ref^{commit}") || { echo "unknown ref: $ref" >&2; exit 2; }
  version=$(scripts/version.sh --ref "$commit")
  label=$(scripts/version.sh --ref "$commit" --commit)
  refname=${ref//[^A-Za-z0-9_.-]/-}
else
  version=$(scripts/version.sh)
  label=$(scripts/version.sh --commit)
  refname=worktree
fi
variant="$cpu-${vcpus}c${queues}q"
[ "$rx_ring" = 256 ] || variant+="-rx$rx_ring"
[ "$endpoint" = box ] && variant+="-box"
[ -z "$site_mem" ] || variant+="-${site_mem}m"
[ -z "$stalls" ] || variant+="-stalls"
name=${name:-$refname-$variant}
[[ $name =~ ^[A-Za-z0-9_.-]+$ ]] || { echo "--name: letters, digits, _ . - only" >&2; exit 2; }

OUT=$ROOT/target/vm-bench
DEBS=$OUT/debs/$label
IMAGES=$OUT/images/$label
mkdir -p "$OUT"

# ---- images --------------------------------------------------------------

log "Building the .deb of wanderlan $version ($label)"
rm -rf "$DEBS"
mkdir -p "$DEBS"
build=(docker build -f docker/Dockerfile --target artifacts
  --build-arg WANDERLAN_VERSION="$version" --build-arg WANDERLAN_COMMIT="$label"
  --output "type=local,dest=$DEBS" "${build_args[@]}")
if [ -n "$ref" ]; then
  git archive --format=tar "$commit" | "${build[@]}" -
else
  "${build[@]}" .
fi
# Only the package: the guest image is built from it.
find "$DEBS" -type f ! -name 'wanderlan_*.deb' -delete

log "Building the guest image (Debian 13, wanderlan $version) into ${IMAGES#"$ROOT"/}"
mkdir -p "$IMAGES"
docker build -f tests/vm/Dockerfile --target image --build-context deb="$DEBS" \
  --output "type=local,dest=$IMAGES" tests/vm
log "Building the host image (QEMU)"
docker build -q -f tests/vm/Dockerfile --target host -t wanderlan-vmhost tests/vm >/dev/null

# vhost_net, tun, bridge and veth in the host kernel (opening the devices
# loads the first two on most kernels anyway).
missing=()
for m in vhost_net tun bridge veth; do
  [ -d "/sys/module/$m" ] || missing+=("$m")
done
if [ ${#missing[@]} -gt 0 ]; then
  log "Loading ${missing[*]}"
  docker build -q -f docker/Dockerfile --target modloader -t wanderlan-modloader . >/dev/null
  docker run --rm --privileged -v "$(readlink -f /lib/modules):/lib/modules:ro" \
    wanderlan-modloader "${missing[@]}" || log "Could not load ${missing[*]}; going on"
fi

# ---- run -------------------------------------------------------------------

# What on the host may move the VMs between cores or change their clock.
host_note=""
if command -v powerprofilesctl >/dev/null 2>&1; then
  host_note="power profile $(powerprofilesctl get 2>/dev/null || echo unknown)"
fi
if pgrep -x intel_lpmd >/dev/null 2>&1; then
  host_note+="${host_note:+; }intel_lpmd runs (it may restrict the cores of all tasks)"
fi

container=wanderlan-vmbench-$$
cleanup() { docker rm -f "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT
trap 'exit 130' INT TERM
log "Running $name"
tty=()
[ -t 1 ] && tty=(-t)
docker run --rm "${tty[@]}" --name "$container" \
  --device /dev/kvm --device /dev/vhost-net --device /dev/net/tun --cap-add NET_ADMIN \
  -v "$IMAGES:/images:ro" -v "$OUT:/out" \
  -e NAME="$name" -e VCPUS="$vcpus" -e QUEUES="$queues" -e CPU="$cpu" -e ENDPOINT="$endpoint" -e RX_RING="$rx_ring" \
  -e ROUNDS -e DURATION -e UDP_RATES -e TCP_TESTS -e DEV_VCPUS -e PIN -e CPUS -e KEEP \
  -e SITE_MEM="$site_mem" -e STALL_MBIT \
  -e LABEL="$label" -e VERSION="$version" -e REF="$ref" \
  -e HOST_DOCKER="$(docker version --format '{{.Server.Version}}' 2>/dev/null)" -e HOST_NOTE="$host_note" \
  -e HOST_UID="$(id -u)" -e HOST_GID="$(id -g)" \
  wanderlan-vmhost
log "Report: target/vm-bench/$name.md"
