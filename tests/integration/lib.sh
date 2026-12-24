# Helpers for the integration tests. Sourced by run.sh.
# shellcheck shell=bash

COMPOSE=(docker compose -p "${PROJECT:-wanderlan-it}" -f "$IT_DIR/compose.yml")
RUN_DIR="$IT_DIR/.run"
FAILURES=0
CASE=""

# Site name -> transport address and VLAN host number.
declare -A ADDR=([site1]=10.100.1.10 [site2]=10.100.2.10 [site3]=10.100.11.10 [site4]=10.100.12.10 [site5]=10.100.13.10)
declare -A HOSTNUM=([site1]=1 [site2]=2 [site3]=11 [site4]=12 [site5]=13)
# The identities of the boxes (see `identities`), by service.
declare -A IDS=()

log() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }

begin() {
  CASE="$1"
  log "$CASE"
}

pass() {
  printf '    \033[32mok\033[0m %s\n' "$*"
  echo >>"$RUN_DIR/passed" # a line each: run.sh counts them per case
}

fail() {
  printf '    \033[31mFAIL\033[0m %s\n' "$*"
  FAILURES=$((FAILURES + 1))
  # A line each.
  printf '%s\n' "$CASE: ${*//$'\n'/ }" >>"$RUN_DIR/failures"
  # GitHub Actions annotations are visible without access to the job logs.
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    printf '::error title=%s::%s\n' "${CASE//,/;}" "$(printf '%s' "$*" | tr '\n' ' ' | cut -c1-900)"
  fi
}

# A command that is not there is a failure too: a helper with a mistyped name
# or one that was renamed. bash calls this in place of the command, in a
# subshell. (Once per command and case: a wait tries it every second. To
# stderr: it may be the output of the command that is read.)
command_not_found_handle() {
  local what="$1: command not found"
  grep -qxF -- "$CASE: $what" "$RUN_DIR/failures" 2>/dev/null || fail "$what" >&2
  return 127
}

# read_to_end: copies stdin to stdout and, where stdout is a pipe that its
# reader closed, reads the rest of stdin into nothing, so the writer never
# meets the closed pipe. (Into a file it is a plain cat: an error there,
# a full disk, still shows.)
read_to_end() (
  trap '' PIPE
  if [ -p /dev/stdout ]; then
    cat 2>/dev/null
    cat >/dev/null
  else
    exec cat
  fi
)

# Runs a shell command in a container; its status is the command's. Its
# output is read to the end even where the reader stops at what it looks
# for (grep -q, head): the Docker CLI would die of the closed pipe ("write
# /dev/stdout: broken pipe", status 1), and with the pipefail of run.sh a
# check whose grep found its line would fail (a negated one pass).
x() {
  local svc="$1"
  shift
  "${COMPOSE[@]}" exec -T "$svc" bash -c "$NOT_FOUND$*" | read_to_end
  return "${PIPESTATUS[0]}"
}

# Before each command of x: a command in it that is not there goes into a
# file of the container (a check does not show what it writes to stderr, and
# a negated one would pass), which run.sh reads at the end (not_found).
NOT_FOUND='command_not_found_handle() {
  echo "$1: command not found" | tee -a /run/wl-not-found >&2
  return 127
}
'
not_found() { x "$1" "! test -s /run/wl-not-found || sort -u /run/wl-not-found"; }

# Same, but without output.
xq() { x "$@" >/dev/null 2>&1; }

# Same as x, with every capability (a daemon it starts has them too: the
# lane relay's namespace needs CAP_SYS_ADMIN, which the unit grants; the
# container's seccomp filter and AppArmor profile must let it, see natc1 and
# site2 in compose.yml).
xp() {
  local svc="$1"
  shift
  "${COMPOSE[@]}" exec --privileged -T "$svc" bash -c "$NOT_FOUND$*" | read_to_end
  return "${PIPESTATUS[0]}"
}

# entry_of <site> <name>: the entry of site <name> in the network.toml of <site>.
entry_of() { x "$1" "site-entry $2"; }

# tunnel_of <box> <site>: the tunnel interface of <box> to <site> (named
# by the identity of the site, see the node helper `tun`).
tunnel_of() { x "$1" "tun $2"; }

# Writes stdin to a file in a container.
put() {
  local svc="$1" path="$2"
  "${COMPOSE[@]}" exec -T "$svc" sh -c "mkdir -p \"\$(dirname '$path')\" && cat > '$path'"
}

# wait_for <seconds> <description> <command...>: retries until success.
wait_for() {
  local timeout="$1" what="$2"
  shift 2
  local start=$SECONDS
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS - start >= timeout)); then
      fail "timed out after ${timeout}s waiting for: $what"
      return 1
    fi
    sleep 1
  done
  pass "$what ($((SECONDS - start))s)"
}

# wait_eq <seconds> <description> <expected> <command...>: retries until the
# output of the command (run anew each time) equals the expected value.
wait_eq() {
  local timeout="$1" what="$2" want="$3"
  shift 3
  local start=$SECONDS got=""
  while true; do
    got=$("$@" 2>/dev/null)
    [ "$got" = "$want" ] && break
    if ((SECONDS - start >= timeout)); then
      fail "timed out after ${timeout}s waiting for: $what (got '$got', expected '$want')"
      return 1
    fi
    sleep 1
  done
  pass "$what ($((SECONDS - start))s)"
}

# check <description> <command...>: where it fails, with what the command said
# last. (By way of a file: a function runs in this shell, and x copies its
# output there as into /dev/null.)
check() {
  local what="$1" out="$RUN_DIR/check.$BASHPID"
  shift
  if "$@" >"$out" 2>&1; then
    pass "$what"
  else
    fail "$what"
    tail -n 5 "$out" | cut -c1-500 | sed 's/^/         /'
  fi
  rm -f "$out"
}

# ---- configuration -------------------------------------------------------

# Revision of the generated networks. Every new configuration gets a higher
# revision so the sync between the daemons never prefers an older one.
NETWORK_REVISION=${NETWORK_REVISION:-100}

# Raises NETWORK_REVISION above the revision of every running site: the
# daemons raise it themselves too (a site claims its identity in the network
# at its first start), so a counter of our own would fall behind.
next_revision() {
  local s r
  for s in "${!ADDR[@]}"; do
    r=$(jqs "$s" .revision 2>/dev/null) || continue
    if [[ "$r" =~ ^[0-9]+$ ]] && [ "$r" -gt "$NETWORK_REVISION" ]; then
      NETWORK_REVISION=$r
    fi
  done
  NETWORK_REVISION=$((NETWORK_REVISION + 1))
}

# network_toml <vlans> <site[=vlans]>... prints a network.toml; `site=20,30`
# limits a site to some of the VLANs.
network_toml() {
  local vlans="$1"
  shift
  next_revision
  printf '[network]\nrevision = %s\nvlans = "%s"\nmtu_probe_interval = "%s"\ncommit_timeout = "%s"\n' \
    "${REVISION:-$NETWORK_REVISION}" "$vlans" "${PROBE_INTERVAL:-15s}" "${COMMIT_TIMEOUT:-60s}"
  local spec name site_vlans id
  for spec in "$@"; do
    name="${spec%%=*}"
    site_vlans=""
    [[ "$spec" == *=* ]] && site_vlans="${spec#*=}"
    printf '\n[[site]]\nname = "%s"\naddress = "%s"\n' "$name" "${ADDR[$name]}"
    # The identity of its box: no daemon takes a key it was not given.
    id=$(site_id "$name")
    if [ -n "$id" ]; then
      printf 'id = "%s"\n' "$id"
    fi
    if [ -n "$site_vlans" ]; then
      printf 'vlans = "%s"\n' "$site_vlans"
    fi
  done
  if [ -n "${NETWORK_EXTRA:-}" ]; then
    printf '\n%s\n' "$NETWORK_EXTRA"
  fi
}

# site_id <site>: the identity of the box of <site>: from its daemon, else
# as `identities` found it; empty where neither knows it.
site_id() {
  local id
  id=$(status_json "$1" 2>/dev/null | jq -r '.site_id // empty' 2>/dev/null)
  echo "${id:-${IDS[$1]:-}}"
}

# identities <service>...: each box has an identity, known to `site_id`: a
# daemon that does not run is started (not configured yet, it makes its
# identity when asked, as `wanderlan status` shows it before a box is set
# up) and stopped again. That run is the lab's, not one of the box: its
# note of the boot goes with it, so the start that follows is still the
# first since the boot (the table of the compression does not wait its
# hold).
identities() {
  local s
  for s in "$@"; do
    if x "$s" "wl-daemon status" >/dev/null 2>&1; then
      IDS[$s]=$(site_id "$s")
      continue
    fi
    x "$s" "wl-daemon start"
    wait_for 30 "$s tells the identity of its box" eval "[ -n \"\$(status_json $s | jq -r '.site_id // empty')\" ]"
    IDS[$s]=$(status_json "$s" | jq -r '.site_id // empty')
    x "$s" "wl-daemon stop"
    x "$s" "rm -f /var/lib/wanderlan/compress-table"
  done
}

# keyed <site>...: waits until each site has confirmed the identity of all
# its peers (after a new network every site claims its identity; until the
# claims have spread, the tunnels get their keys one by one).
keyed() {
  local s
  for s in "$@"; do
    wait_eq 90 "$s confirmed the identities of all its peers" true \
      jqs "$s" '[.peers[] | .identity_state == "confirmed" and .port_state == "up"] | (length > 0 and all)'
  done
}

# five_sites: the network of cases 10 and 20 without their checks, for a
# chain of cases that starts from it (parts.sh): site1 to site5, each with a
# tunnel to every other one, and a client in VLAN 20 behind each.
five_sites() {
  local s
  begin "Five sites: the network the next cases start from"
  # (Where lib.sh has it, the network names each box by its identity.)
  ! declare -F identities >/dev/null || identities site1 site2 site3 site4 site5
  network_toml "10-50" site1 site2 site3 site4 site5 >"$RUN_DIR/network-5.toml"
  for s in site1 site2 site3 site4 site5; do
    configure "$s" "$RUN_DIR/network-5.toml"
    x "$s" "wl-daemon start"
    client_vlan "c-$s" 20 "10.20.0.${HOSTNUM[$s]}/24"
  done
  keyed site1 site2 site3 site4 site5
  for s in site2 site3 site4 site5; do
    expect_ping "c-$s" 10.20.0.1 "VLAN 20: $s's client reaches site1's"
  done
}

# renew <network-file>: gives a previously generated network a new, higher revision
# (reusing an old file would let the sync bring back a newer configuration).
renew() {
  next_revision
  sed -i "s/^revision = .*/revision = $NETWORK_REVISION/" "$1"
}

# configure <site> <network-file>: writes network.toml and local.toml of a site.
configure() {
  local site="$1" network="$2"
  put "$site" /etc/wanderlan/network.toml <"$network"
  printf 'self = "%s"\ntrunk = "trunk0"\n' "$site" | put "$site" /etc/wanderlan/local.toml
}

# reconfigure <network-file> <site>...: the sites take the network of the
# file, with a new revision, by a reload. A daemon that writes its files
# between the two (a new revision for the signatures, a few seconds after a
# change) keeps the edit aside (network.toml.edited) and goes on with its
# own: then once more, with a newer revision.
reconfigure() {
  local network="$1" s try again
  shift
  for try in 1 2 3; do
    renew "$network"
    for s in "$@"; do
      x "$s" "rm -f /etc/wanderlan/network.toml.edited /etc/wanderlan/local.toml.edited"
      configure "$s" "$network"
      x "$s" "wl-daemon reload"
    done
    sleep 1
    again=
    for s in "$@"; do
      if x "$s" "test -e /etc/wanderlan/network.toml.edited"; then
        echo "    ($s kept the edit aside: once more)"
        again=1
      fi
    done
    [ -z "$again" ] && return 0
  done
}

# ---- a change a server loses ---------------------------------------------

# limited <box> <site> <vlans>: <box> has the network in which <site>
# carries only these VLANs.
limited() { entry_of "$1" "$2" | grep -qx "vlans = \"$3\""; }
unlimited() { ! entry_of "$1" "$2" | grep -q '^vlans ='; }
in_sync() { [ "$(jqs "$1" ".peers[] | select(.name == \"$2\") | .in_sync")" = true ]; }
lost_files() { x "$1" "ls /etc/wanderlan/network.toml.lost-* 2>/dev/null || true"; }

# lose_change <server> <site> <restart|kill> <vlans> [<via>]: <site> limits
# its own VLANs and confirms it; <server> takes the change (through <via>,
# the client between the two in a chain) but stops before it confirmed it,
# and after its start gives itself own VLANs, others each time, until its
# network is the newer one (drop_own_vlans takes them away again). (It
# confirms a change it took once a peer answers its probe, every 5 s: none of
# them gets out meanwhile. The change itself goes by TCP.)
OWN_VLAN=3000
lose_change() {
  local server="$1" site="$2" how="$3" vlans="$4" next="${5:-$2}" stop="wl-daemon stop"
  local what="$1 goes down ($3), starts without the change and makes newer ones of its own" rev out
  # (Started again only once the killed one is gone, as systemd does.)
  [ "$how" = kill ] && stop='p=$(cat /run/wanderland.pid); kill -9 "$p"
      for i in $(seq 100); do kill -0 "$p" 2>/dev/null || break; sleep 0.1; done; rm -f /run/wanderland.pid'
  wait_for 60 "$server and $next are in sync" in_sync "$server" "$next"
  [ "$next" = "$site" ] || wait_for 60 "$next and $site are in sync" in_sync "$next" "$site"
  LOST_BEFORE=$(lost_files "$next")
  x "$server" "nft add table inet mute && nft 'add chain inet mute out { type filter hook output priority -10 ; }' && nft add rule inet mute out oifname != lo meta l4proto udp drop"
  check "$site limits its VLANs to $vlans, confirmed" \
    x "$site" "wanderlan site vlans $site $vlans --confirm"
  wait_for 40 "$server took the change, not confirmed yet" \
    x "$server" "wanderlan status --json | jq -e '.pending != null'"
  rev=$(jqs "$next" .revision)
  # In one go: before the two have heard of each other again.
  if out=$(x "$server" "$stop; wl-daemon start; nft delete table inet mute
      for i in \$(seq 50); do wanderlan status --json 2>/dev/null | jq -e '.state == \"running\"' >/dev/null && break; sleep 0.1; done
      ! site-entry $site | grep -x 'vlans = \"$vlans\"' || exit 1
      for vlan in \$(seq $((OWN_VLAN + 1)) $((OWN_VLAN + 9))); do
        # (Another server may have sent it the change already: it waits here
        # to be confirmed, and no other is taken meanwhile.)
        for i in \$(seq 50); do out=\$(wanderlan own-vlans $server \$vlan --confirm 2>&1) && break; sleep 0.2; done
        [ \$i -lt 50 ] || { echo \"\$out\"; exit 1; }
        [ \"\$(wanderlan status --json | jq .revision)\" -gt $rev ] && exit 0
      done
      exit 1" 2>&1); then
    pass "$what"
  else
    fail "$what: $out"
  fi
  OWN_VLAN=$((OWN_VLAN + 10))
  info "$server has revision $(jqs "$server" .revision), $next had $rev"
}

# cut_off <site> <all|udp|address|none>: nothing gets from <site> to the others
# and back, to and from that address only, or (udp) nothing that it sends by
# UDP; none ends it.
cut_off() {
  local out="" in="drop"
  x "$1" "nft delete table inet cutoff 2>/dev/null || true"
  case "$2" in
    none) return 0 ;;
    all) ;;
    udp) out="meta l4proto udp" in="accept" ;;
    *) out="ip daddr $2" in="ip saddr $2 drop" ;;
  esac
  x "$1" "nft add table inet cutoff && nft 'add chain inet cutoff in { type filter hook input priority -10 ; }' &&
    nft 'add chain inet cutoff out { type filter hook output priority -10 ; }' &&
    nft add rule inet cutoff out oifname != lo $out drop && nft add rule inet cutoff in iifname != lo $in"
}

# drop_own_vlans <server> <peer>: after lose_change, and <peer> has it too.
drop_own_vlans() {
  check "$1 drops its own VLANs" x "$1" "wanderlan own-vlans $1 none --confirm"
  wait_for 60 "$2 has that" without_own_vlans "$2" "$1"
}
without_own_vlans() { ! entry_of "$1" "$2" | grep -q '^own_vlans ='; }

# not_lost <server> <site> <vlans> [<via>]: after lose_change all have the
# change after all, and nothing was kept aside.
not_lost() {
  local next="${4:-$2}"
  wait_for 60 "$1 has the change of $2 after all" limited "$1" "$2" "$3"
  wait_for 60 "$1 has it for good" x "$1" "wanderlan status --json | jq -e '.pending == null'"
  wait_for 60 "$next and $1 are in sync" in_sync "$next" "$1"
  check "$2 still has its change" limited "$2" "$2" "$3"
  check "$next kept nothing aside" test "$(lost_files "$next")" = "$LOST_BEFORE"
}

# ---- clients -------------------------------------------------------------

# client_vlan <client> <vid> <cidr>: adds a VLAN subinterface with an address.
client_vlan() {
  local c="$1" vid="$2" cidr="$3"
  x "$c" "ip link show trunk0.$vid >/dev/null 2>&1 || ip link add link trunk0 name trunk0.$vid type vlan id $vid;
          ip addr flush dev trunk0.$vid; ip addr add $cidr dev trunk0.$vid; ip link set trunk0.$vid up"
}

client_vlan_del() { x "$1" "ip link del trunk0.$2 2>/dev/null || true"; }

# client_native <client> <cidr>: sets an untagged address on the trunk.
client_native() { x "$1" "ip addr flush dev trunk0; ip addr add $2 dev trunk0"; }
client_native_del() { x "$1" "ip addr flush dev trunk0"; }

ping_once() { x "$1" "ping -c 2 -i 0.2 -W 1 $2"; }

# A jq filter over the output of `iperf3 -u -J` (either direction): true
# where datagrams were sent and at least 99 % of them arrived. Not
# `.end.sum.lost_percent`: that is the sender's, 0 also where none arrived.
UDP_ARRIVED='(.end.sum_sent.packets // 0) > 0 and (.end.sum_received.packets // 0) * 100 >= .end.sum_sent.packets * 99'

expect_ping() {
  local c="$1" ip="$2" what="${3:-$1 reaches $2}"
  wait_for "${PING_TIMEOUT:-20}" "$what" ping_once "$c" "$ip"
}

expect_no_ping() {
  local c="$1" ip="$2" what="${3:-$1 does not reach $2}"
  if x "$c" "ping -c 3 -i 0.3 -W 1 $ip" >/dev/null 2>&1; then
    fail "$what"
  else
    pass "$what"
  fi
}

# ---- daemon --------------------------------------------------------------

daemon_log_lines() { x "$1" "wc -l < /var/log/wanderland.log 2>/dev/null || echo 0"; }

# Prints the daemon log of a site from line <start>.
daemon_log_since() { x "$1" "tail -n +$(($2 + 1)) /var/log/wanderland.log 2>/dev/null"; }

# The same without the colours of the log.
daemon_log_plain() { daemon_log_since "$@" | sed 's/\x1b\[[0-9;]*m//g'; }

# The lines that say the daemon changed something of the box: it marks them
# itself (`log_change`, crates/wanderland/src/logging.rs).
changes_since() { daemon_log_plain "$@" | grep ' change=true$'; }

# expect_no_changes <site> <line> <what> [<pattern>]: from line <line> of
# its log on the daemon of the site changed nothing (but what the pattern
# allows), nothing failed, and it runs.
expect_no_changes() {
  local s="$1" mark="$2" what="$3" allowed="${4:-}" state log errors changes
  state=$(jqs "$s" .state 2>/dev/null)
  log=$(daemon_log_plain "$s" "$mark")
  errors=$(grep -E '^[^ ]+ +ERROR ' <<<"$log")
  changes=$(grep ' change=true$' <<<"$log")
  [ -z "$allowed" ] || changes=$(grep -vE -- "$allowed" <<<"$changes")
  if [ "$state" != running ]; then
    fail "$what: but its daemon is not well (${state:-no answer})"
  elif [ -n "$errors" ]; then
    fail "$what: but something failed: $errors"
  elif [ -n "$changes" ]; then
    fail "$what: it made $(wc -l <<<"$changes") changes: $changes"
  else
    pass "$what"
    return 0
  fi
  printf '%s\n' "$log"
  return 1
}

# read_files_since <site> <line>: its daemon has read its files and found
# them in order. (It does not read them while a change waits to be
# confirmed; those that are invalid change nothing.)
read_files_since() { daemon_log_plain "$@" | grep ' Loaded configuration: ' >/dev/null; }

# reload_changes_nothing <site> <what>: its daemon reads its files again,
# and neither that nor the reconciles in the 8 s after it change anything.
reload_changes_nothing() {
  local s="$1" what="$2" mark
  mark=$(daemon_log_lines "$s")
  if ! x "$s" "wl-daemon reload"; then
    fail "$what: but there is no daemon to reload"
    return 1
  fi
  wait_for 15 "$s: the daemon read its files again" read_files_since "$s" "$mark" || return 1
  sleep 8
  expect_no_changes "$s" "$mark" "$what"
}

# bpf_left: the BPF programs and maps of wanderlan that this run left in the
# kernel, which all containers share: neither those that something outside of
# this run uses nor those from before it (run.sh notes them). Listing them
# takes more than the sites may (CAP_SYS_ADMIN): a privileged container of
# the same image.
bpf_left() {
  local pids
  pids=$("${COMPOSE[@]}" ps -q | xargs -r docker inspect -f '{{.State.Pid}}')
  # shellcheck disable=SC2086
  docker run --rm --privileged --pid=host --entrypoint wl-bpf-left \
    "${TESTNODE_IMAGE:-wanderlan-testnode}" $pids 2>&1 | grep -vxFf "$RUN_DIR/bpf-before"
}

# takes_boxes <site>: for box interfaces. Its daemon writes /proc/sys, as on
# a box (read-only in the containers; which sites may: compose.yml), and it
# has a machine id of its own: the sites are one image on one host, so they
# would all derive the same MAC address.
takes_boxes() {
  xp "$1" "mount -o remount,rw /proc/sys"
  x "$1" "tr -d - </proc/sys/kernel/random/uuid >/etc/machine-id; wl-daemon restart"
  wait_for 60 "$1 runs with a machine id of its own" \
    x "$1" "wanderlan status --json | jq -e '.state == \"running\"'"
  keyed "$1"
}

# box_users <site> <its address in the VLAN> <client> <its address there>:
# a box interface serves the programs of every user of the box. The tunnel
# packets around what they send still have their socket, so nothing that
# keeps other users from the tunnels may take them for packets sent to a
# tunnel. (Root's own passed anyway.) With br_netfilter the bridge takes the
# socket off first, which would hide such a mistake: off meanwhile.
box_users() {
  local site=$1 at=$2 client=$3 to=$4 nobody="setpriv --reuid 65534 --regid 65534 --clear-groups" nf
  nf=$(bridge_nf "$site" 0 0)
  [[ $nf =~ ^([01]\ [01])?$ ]] || fail "$site: br_netfilter off for its bridge ($nf)"
  x "$client" "(setsid nc -lk 7070 >/dev/null 2>&1 </dev/null &)"
  x "$site" "(setsid $nobody nc -lk 7071 >/dev/null 2>&1 </dev/null &)"
  wait_for 10 "$site: a service of uid 65534 listens" \
    x "$site" "ss -Hltne | grep ':7071 ' | grep -q 'uid:65534'"
  # (No lane relay takes a ping, which would send in root's name.)
  check "a ping of uid 65534 on $site reaches $client through the tunnel" \
    x "$site" "$nobody ping -c 1 -W 2 -I $at $to"
  check "a program of uid 65534 on $site reaches $client through the tunnel" \
    x "$site" "$nobody nc -z -w 3 -s $at $to 7070"
  check "a service of uid 65534 on $site answers $client through the tunnel" \
    x "$client" "nc -z -w 3 $at 7071"
  check "and sends it 1 MB" \
    x "$site" "$nobody bash -c 'set -o pipefail; head -c 1000000 /dev/zero | nc -N -w 5 -s $at $to 7070'"
  x "$site" "pkill -f 'nc -lk 7071'; true"
  x "$client" "pkill -f 'nc -lk 7070'; true"
  if [[ $nf == [01]\ [01] ]]; then bridge_nf "$site" $nf >/dev/null; fi
}

# bridge_nf <site> <0|1> <0|1>: whether the bridges of <site> give frames to
# iptables and ip6tables (/proc/sys has to be writable: takes_boxes). Prints
# what was set before, nothing without br_netfilter.
bridge_nf() {
  xp "$1" "cd /proc/sys/net/bridge 2>/dev/null || exit 0
    echo \$(cat bridge-nf-call-iptables bridge-nf-call-ip6tables)
    { echo $2 >bridge-nf-call-iptables && echo $3 >bridge-nf-call-ip6tables; } 2>&1"
}

dump_logs() {
  local svc
  for svc in "$@"; do
    echo "----- $svc: wanderland.log -----"
    x "$svc" "tail -n 80 /var/log/wanderland.log 2>/dev/null" || true
  done
}

# vlan_summary <svc> <dev>: VLANs of a bridge port in compact form, e.g.
# "10-19,20:pu,21-50" (p = PVID, u = egress untagged).
vlan_summary() {
  x "$1" "bridge -j vlan show dev $2" | jq -r '
    [.[0].vlans[]? | {v: .vlan, e: (.vlanEnd // .vlan),
      f: ([(.flags // [])[] | if . == "PVID" then "p" elif . == "Egress Untagged" then "u" else . end] | sort | join(""))}]
    | reduce .[] as $x ([];
        if (length > 0) and (.[-1].f == "") and ($x.f == "") and (.[-1].e + 1 == $x.v)
        then .[-1].e = $x.e else . + [$x] end)
    | map((if .v == .e then "\(.v)" else "\(.v)-\(.e)" end) + (if .f != "" then ":" + .f else "" end))
    | join(",")'
}

# tunnels_carry <site> <summary>: every tunnel of the site carries the VLANs
# (in the form of vlan_summary).
tunnels_carry() {
  local p
  for p in $(x "$1" "br-ports br0 tunnels"); do
    [ "$(vlan_summary "$1" "$(tunnel_of "$1" "$p")")" = "$2" ] || return 1
  done
}

# expect_vlans <svc> <dev|to:site> <summary>; `to:site2` is the tunnel to
# site2.
expect_vlans() {
  local got dev="$2" shown="$2"
  if [[ "$dev" == to:* ]]; then
    dev=$(tunnel_of "$1" "${dev#to:}")
    shown="the tunnel to ${2#to:}"
  fi
  got=$(vlan_summary "$1" "$dev")
  if [ "$got" = "$3" ]; then
    pass "$1: $shown carries VLANs $3"
  else
    fail "$1: $shown carries VLANs '$got', expected '$3'"
  fi
}

# status_json <site>: the daemon status as JSON.
status_json() { x "$1" "wanderlan status --json"; }

# jqs <site> <jq filter>: a value from the daemon status.
jqs() { status_json "$1" | jq -r "$2"; }
