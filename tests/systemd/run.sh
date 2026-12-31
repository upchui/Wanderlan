#!/usr/bin/env bash
# wanderland under systemd with the hardened unit of the package, driven
# through what users do: read `man wanderlan`, start a network, invite,
# join, type `wanderland` by
# mistake, delete the socket, reset, start a new network while the old one
# still lists the site, join again, update from the previous version (first
# refused, on a kernel too old for this one) and downgrade back, kill, crash,
# restart, stop, start on a kernel too old, update, remove and install
# again. After every step
# both services must be active, restarted only as expected, and their
# journals free of internal errors; after every end of the daemon nothing of
# wanderlan is left (tests/systemd/wl-state).
#   SYSTEMDNODE_IMAGE  image (default wanderlan-systemdnode)
#   PREV_DEB           the .deb of the previous version, for the update and
#                      the downgrade (scripts/systemd-test.sh builds it)
#   KEEP=1             keep the containers
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
COMPOSE=(docker compose -f "$here/compose.yml")
# x <service> <command>: runs it in the container; its status is the
# command's. The output is read to the end even where the reader stops
# early (awk's exit, grep -q): the Docker CLI would die of the closed pipe
# and, with pipefail, turn the status of the pipeline into its own.
read_to_end() (
  trap '' PIPE
  if [ -p /dev/stdout ]; then
    cat 2>/dev/null
    cat >/dev/null
  else
    exec cat
  fi
)
x() {
  local s="$1"
  shift
  "${COMPOSE[@]}" exec -T "$s" bash -c "$*" | read_to_end
  return "${PIPESTATUS[0]}"
}
if [ ! -f "${PREV_DEB:-}" ]; then
  echo "PREV_DEB must name the .deb of the previous version (scripts/systemd-test.sh builds it)" >&2
  exit 2
fi

# The failed checks, a line each: in a file, as one in a pipe or a subshell
# counts too.
failed=$(mktemp) || exit 1
failures() { wc -l <"$failed"; }
begin() { printf '\n== %s\n' "$*"; }
pass() { echo "  ok    $*"; }
fail() {
  echo "  FAIL  $*"
  printf '%s\n' "${*//$'\n'/ }" >>"$failed"
}
# A command that is not there is a failure too: a helper with a mistyped name
# or one that was renamed. bash calls this in place of the command, in a
# subshell. (Once per command: a wait tries it every second. To stderr: it
# may be the output of the command that is read.)
command_not_found_handle() {
  grep -qxF -- "$1: command not found" "$failed" || fail "$1: command not found" >&2
  return 127
}
# On GitHub also as annotations, 25 lines each: the job log needs a login,
# the annotations of a check run are public.
annotate() { # annotate <title> <text> [error|notice]
  [ "${GITHUB_ACTIONS:-}" = true ] || return 0
  local -a lines
  local i text
  mapfile -t lines <<<"$2"
  for ((i = 0; i < ${#lines[@]}; i += 25)); do
    printf -v text '%s\n' "${lines[@]:i:25}"
    text=${text//'%'/'%25'}
    text=${text//$'\r'/'%0D'}
    text=${text//$'\n'/'%0A'}
    echo "::${3:-error} title=$1 ($((i / 25 + 1)))::$text"
  done
}
check() {
  local what="$1" out
  shift
  if out=$("$@" 2>&1); then
    pass "$what"
  else
    fail "$what"
    # What the command said, so that a failure tells why.
    [ -z "$out" ] || tail -n 5 <<<"$out" | sed 's/^/          /'
  fi
}
wait_for() {
  local secs="$1" what="$2"
  shift 2
  for _ in $(seq 1 "$secs"); do
    if "$@" >/dev/null 2>&1; then
      pass "$what"
      return 0
    fi
    sleep 1
  done
  fail "$what (not within ${secs}s)"
  return 1
}
expect_output() { # expect_output <what> <pattern> <output>
  if grep -q -- "$2" <<<"$3"; then pass "$1"; else fail "$1: $3"; fi
}

# cap_out <host> <CapEff|CapPrm> <bit>: the capability <bit> is in that set
# of no thread of the daemon: CAP_PERFMON (38; the unit does not grant it,
# and the daemon drops it at its start, before any thread, should an
# override grant it), CAP_SYS_ADMIN (21; the unit grants it for the lane
# relay's network namespace, and every thread drops it right after, also
# where the relay does not run). A thread that ended between the listing
# and the read is skipped (the daemon has short-lived threads for blocking
# calls); at least one must be read.
cap_out() {
  x "$1" "pid=\$(systemctl show -p MainPID --value wanderland); [ \"\$pid\" -gt 0 ] || exit 1
    n=0
    for s in /proc/\$pid/task/*/status; do
      v=\$(sed -n 's/^$2:[[:space:]]*//p' \"\$s\" 2>/dev/null) && [ -n \"\$v\" ] || continue
      [ \$(( 0x\$v >> $3 & 1 )) = 0 ] || exit 1
      n=\$((n + 1))
    done
    [ \$n -gt 0 ]"
}
sys_admin_out() { cap_out "$1" CapEff 21 && cap_out "$1" CapPrm 21; }
declare -A RESTARTS=([alpha]=0 [beta]=0)
healthy() {
  local s
  for s in alpha beta; do
    check "$s: the service is active" test "$(x "$s" 'systemctl is-active wanderland')" = active
    check "$s: restarted by systemd ${RESTARTS[$s]} times" \
      test "$(x "$s" 'systemctl show -p NRestarts --value wanderland')" = "${RESTARTS[$s]}"
    check "$s: no internal error in the journal" \
      x "$s" "! journalctl -u wanderland -b --no-pager -o cat | grep -qE 'panicked|Internal error|internal error'"
    check "$s: CAP_PERFMON in the effective set of no thread of the daemon" cap_out "$s" CapEff 38
    check "$s: CAP_SYS_ADMIN in the effective and permitted sets of no thread of the daemon" sys_admin_out "$s"
  done
}

state() { x "$1" "wanderlan status --json | jq -r .state"; }
new_network() { # new_network <host> <site name> <address>: what the setup wizard does
  x "$1" "printf '[network]\n\n[[site]]\nname = \"$2\"\naddress = \"$3\"\n' > /tmp/network.toml"
  x "$1" "printf 'self = \"$2\"\ntrunk = \"trunk0\"\n' > /tmp/local.toml"
  x "$1" "wanderlan apply --network /tmp/network.toml --local /tmp/local.toml >/dev/null && wanderlan confirm >/dev/null"
}
invite_code() { x "$1" "wanderlan invite" | awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}'; }
join() { # join <host> <code>
  local out
  out=$(x "$1" "wanderlan join 10.8.0.1 $2" 2>&1)
  expect_output "$1 joined alpha's network" 'is part of the network' "$out"
}
ping_ok() { x c-alpha "ping -c 2 -i 0.2 -W 1 10.20.0.2"; }
# The lane relay runs where its gates let it: x86_64 or aarch64, MPTCP on
# (all containers share the host's kernel). Elsewhere its checks are skipped.
relay_kernel() {
  x alpha 'case "$(uname -m)" in x86_64 | aarch64) ;; *) false ;; esac &&
    [ "$(cat /proc/sys/net/mptcp/enabled 2>/dev/null)" = 1 ]'
}
# relay_ready <box> <peer>: its lane relay splits toward the peer now.
relay_ready() { x "$1" "wanderlan status --json" | jq -e --arg p "$2" '.peers[] | select(.name == $p) | .relay.ready == true' >/dev/null; }
# legs_short <box> <peer>: its legs' packets to the peer go without the
# MPTCP option now.
legs_short() { x "$1" "wanderlan status --json" | jq -e --arg p "$2" '.peers[] | select(.name == $p) | .relay.short == true' >/dev/null; }
# relay_left <box>: what of the lane relay is on the box (wl-state: its
# rules, routes, MPTCP endpoints, limits, resend time and blackhole_timeout
# other than at boot, its record, its veths, its pins). (wlr1 and so on are
# its veths; wlrest is that of the bundling, there while the daemon runs.)
relay_left() { x "$1" wl-state | grep -E '^(relay |link wlr[0-9]|pin relay|file /var/lib/wanderlan/relay)'; }
# guard_pins <box>: the calls the pinned programs of its guard hang on.
guard_pins() { x "$1" wl-state | sed -n 's/^pin guard-//p' | xargs; }
# lanes_four <box> <peer>: its tunnel to the peer has four WireGuard lanes.
lanes_four() {
  [ "$(x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | .wireguard.lanes.agreed // 1')" = 4 ]
}
# with_lanes <box> <peer>: four WireGuard lanes on its tunnel to the peer,
# set at neither end, where the lane relay runs on both boxes (its checks
# need a tunnel with lanes).
with_lanes() {
  [ "$RELAY" = 1 ] || return 0
  wait_for 60 "$1 and $2 agree on four lanes, set at neither end (both run the lane relay)" \
    lanes_four "$1" "$2"
}
# mode_of <box> <peer>: how its tunnel to the peer runs (nat, direct, wg).
mode_of() { x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | if .encrypted then "wg" else .tunnel end'; }
# The tunnel of a client that just joined is encrypted (the default of an
# invitation): it runs through WireGuard once both ends have the key of the
# other and had a handshake; the checks after a join wait for it.
settled() { [ "$(mode_of alpha beta) $(mode_of beta alpha)" = "wg wg" ]; }
# handshake_of <box> <peer>: the seconds since its last WireGuard handshake.
handshake_of() { x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | .wireguard.handshake_secs // 999'; }
# encrypted_of <box> <peer>: whether its tunnel to the peer is encrypted.
encrypted_of() { x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | .encrypted // false'; }
# The BPF programs and maps of wanderlan in the kernel, which all containers
# share, but those that something outside of this run uses (another test) and
# those from before it ($bpf_before).
bpf_here() {
  local pids
  pids=$("${COMPOSE[@]}" ps -q | xargs -r docker inspect -f '{{.State.Pid}}')
  # shellcheck disable=SC2086
  docker run --rm --privileged --pid=host --entrypoint wl-bpf-left \
    "${SYSTEMDNODE_IMAGE:-wanderlan-systemdnode}" $pids 2>&1 | grep -vxFf <(echo "$bpf_before")
}
# Those of them that none of the given hosts uses: attached to its interfaces
# or held by its daemon (wl-state --bpf).
bpf_orphans() { # bpf_orphans [<host>...]
  local kernel owned="" h kind id name
  kernel=$(bpf_here)
  for h in "$@"; do owned+=$(x "$h" "wl-state --bpf")$'\n'; done
  while read -r kind id name; do
    [ -z "$kind" ] || grep -qx "$kind $id" <<<"$owned" || echo "$kind $id $name"
  done <<<"$kernel"
}
# expect_none <what> <command...>: the command prints nothing, within 5 s
# (the kernel frees a program a moment after its filter); else it shows
# what it printed.
expect_none() {
  local what="$1" out
  shift
  for _ in 1 2 3 4 5; do
    out=$("$@")
    [ -n "$out" ] || break
    sleep 1
  done
  if [ -z "$out" ]; then
    pass "$what"
  else
    fail "$what"
    sed 's/^/          left: /' <<<"$out"
  fi
}
# Nothing of wanderlan is left on a host (wl-state: no bridge, tunnel,
# breakout or VLAN interface, no clsact or tc filter on any interface, the
# uplinks too, no nftables table, rule, route, record, socket or daemon),
# and the kernel has no BPF program or map of wanderlan (wl_…, the map of
# the clients behind NAT wl_learn too) of this run that the hosts still
# running do not use.
leftovers() {
  x "$1" wl-state
  shift
  bpf_orphans "$@"
}
nothing_left() { # nothing_left <what> <host> [<host still running>...]
  local what="$1"
  shift
  expect_none "$what" leftovers "$@"
}
br0_index() { x alpha "ip -j link show br0 | jq -r '.[0].ifindex'"; }
journal_cursor() { x "$1" "journalctl -n 1 --show-cursor --no-pager -o cat | sed -n 's/^-- cursor: //p'"; }
# The journal of a host after a cursor: the service's lines, systemd's about
# it, and those of short-lived processes such as `wanderland --cleanup`,
# which journald cannot always attribute to the unit.
journal_since() { # journal_since <host> <cursor>
  x "$1" "journalctl -b --no-pager -o short-monotonic --after-cursor='$2' \
    _SYSTEMD_UNIT=wanderland.service + UNIT=wanderland.service + SYSLOG_IDENTIFIER=wanderland"
}

# The daemons are stopped before their containers go: a kernel may keep the
# network namespace of a container that is gone, with the BPF programs on its
# interfaces, and the checks for what is left (bpf_here) of another run on
# the machine would find them.
take_down() {
  local s pids=()
  for s in $("${COMPOSE[@]}" ps --services 2>/dev/null); do
    timeout 20 "${COMPOSE[@]}" exec -T "$s" systemctl stop wanderland </dev/null >/dev/null 2>&1 &
    pids+=($!)
  done
  [ "${#pids[@]}" = 0 ] || wait "${pids[@]}"
  "${COMPOSE[@]}" down -v -t 1 >/dev/null 2>&1
}
cleanup() {
  if [ -s "$failed" ]; then
    annotate "failed checks" "$(cat "$failed")"
    for s in alpha beta; do
      echo "--- journal of $s"
      x "$s" "journalctl -u wanderland -b --no-pager -o short-monotonic | tail -n 60"
    done
  fi
  rm -f "$failed"
  [ "${KEEP:-0}" = 1 ] || take_down
}
trap cleanup EXIT
take_down
bpf_before=""
bpf_before=$(bpf_here | grep -E '^(prog|map) ')
"${COMPOSE[@]}" up -d --quiet-pull || exit 1
# Next to the package of the image (this version): that of the previous one.
for s in alpha beta; do
  "${COMPOSE[@]}" cp "$PREV_DEB" "$s:/var/cache/wanderlan-test/prev.deb" >/dev/null 2>&1 \
    || { echo "cannot copy $PREV_DEB into $s" >&2; exit 1; }
done

begin "Boot: the package's service starts, unconfigured"
if relay_kernel; then RELAY=1; else RELAY=0; fi
for s in alpha beta; do
  wait_for 90 "$s booted" x "$s" "systemctl is-system-running | grep -qE '^(running|degraded)$'"
  wait_for 30 "$s: wanderland answers" x "$s" "wanderlan status --json"
  check "$s is unconfigured" test "$(state "$s")" = unconfigured
  # (The image has no program of its own there: what counts is where the
  # daemon looks.)
  check "$s: the daemon starts programs from the directories of the distribution only" \
    x "$s" "tr '\\0' '\\n' </proc/\$(systemctl show -p MainPID --value wanderland)/environ | grep -qx 'PATH=/usr/sbin:/usr/bin:/sbin:/bin'"
  # The kernel of the tests takes direct packet access without CAP_PERFMON,
  # which the daemon never has.
  check "$s: the BPF programs get at the frames directly" \
    test "$(x "$s" "wanderlan status --json | jq -r .bpf_access.way")" = direct
  check "$s: CAP_PERFMON not even permitted to any thread of the daemon" cap_out "$s" CapPrm 38
  check "$s: CAP_SYS_ADMIN (granted for the lane relay's namespace) dropped by every thread of the daemon" \
    sys_admin_out "$s"
  if [ "$RELAY" = 1 ]; then
    check "$s: the lane relay runs under the hardened unit (its namespace with its settings, its programs)" \
      x "$s" "journalctl -u wanderland -b --no-pager -o cat | grep -q 'Lane relay: on: '"
    check "$s: without tunnels with lanes it changed nothing of the box (no rule, route, endpoint, limit, record, pin)" \
      eval '[ -z "$(relay_left "$s")" ]'
  else
    echo "  info  $s: the kernel ($(x "$s" 'uname -rm')) is below the lane relay's gates: its checks are skipped"
  fi
  # The kernel of the tests has TCX, the host a BPF file system of its own:
  # the unit made the directory of the pins, the daemon could pin there.
  check "$s: the BPF programs hang on TCX links (pinned in /sys/fs/bpf/wanderlan)" \
    x "$s" "wanderlan status --json | jq -e '.bpf_attach.tcx' && test -d /sys/fs/bpf/wanderlan"
done
# The daemons hold the maps of their pacers from the start, unconfigured
# too; nothing else of wanderlan is in the kernel.
expect_none "the kernel has no BPF program or map of wanderlan but the maps the daemons hold" \
  bpf_orphans alpha beta
for c in c-alpha c-beta; do
  wait_for 30 "$c is ready" x "$c" "test -f /run/node-ready"
done
x c-alpha "ip link add link trunk0 name trunk0.20 type vlan id 20 && ip addr add 10.20.0.1/24 dev trunk0.20 && ip link set trunk0.20 up"
x c-beta "ip link add link trunk0 name trunk0.20 type vlan id 20 && ip addr add 10.20.0.2/24 dev trunk0.20 && ip link set trunk0.20 up"
healthy

begin "The manual and the shell completions of the package"
check "man -w finds wanderlan(1)" \
  x alpha "man -w wanderlan | grep -qx /usr/share/man/man1/wanderlan.1.gz"
# (man-db follows the link of wanderland to the page it names.)
check "man -w finds wanderland, a link to the same page" \
  x alpha "man -w wanderland | grep -qE '/man(1/wanderlan[.]1|8/wanderland[.]8)[.]gz\$' \
    && zcat /usr/share/man/man8/wanderland.8.gz | grep -qx '.so man1/wanderlan.1'"
# Rendered as a user reads it (man formats for a pipe without bold).
page=$(x alpha "MANWIDTH=80 man wanderlan 2>/dev/null")
for word in 'wanderlan breakout' --uplink --natpmp 'wanderland --cleanup' commit_timeout \
  skip_conntrack 'EXIT STATUS' WANDERLAN_NET /var/lib/wanderlan/networks /sys/fs/bpf/wanderlan; do
  check "man wanderlan has $word" grep -qF -- "$word" <<<"$page"
done
check "man wanderland shows it too" \
  x alpha "MANWIDTH=80 man wanderland 2>/dev/null | grep -q '^WANDERLAN(1)'"
# (The file itself: of a page by its name man may show the one it formatted
# above and kept, without a warning.)
warnings=$(x alpha "MANWIDTH=80 man --warnings -l \"\$(man -w wanderlan)\" 2>&1 >/dev/null")
check "groff gives no warnings for it (man --warnings)" test -z "$warnings"
[ -z "$warnings" ] || head -n 5 <<<"$warnings" | sed 's/^/          /'
check "whatis finds both (man-db indexed them)" \
  x alpha "whatis wanderlan | grep -q '^wanderlan (1)' && whatis wanderland | grep -q '^wanderland (8)'"
check "the completions for bash, zsh and fish are installed" \
  x alpha "test -s /usr/share/bash-completion/completions/wanderlan \
    && test -s /usr/share/zsh/vendor-completions/_wanderlan \
    && test -s /usr/share/fish/vendor_completions.d/wanderlan.fish"
check "bash takes its completion" \
  x alpha "bash -c '. /usr/share/bash-completion/completions/wanderlan && complete -p wanderlan'"

begin "A new network, an invitation, a join"
check "alpha starts a new network" new_network alpha alpha 10.8.0.1
code=$(invite_code alpha)
check "alpha created an invitation ($code)" test -n "$code"
join beta "$code"
out=$(x alpha "wanderlan online beta --confirm" 2>&1)
expect_output "alpha takes beta online right after the join" 'beta is online' "$out"
wait_for 30 "VLAN 20: the clients reach each other" ping_ok
wait_for 60 "the tunnel runs through WireGuard at both ends (encrypted by default)" settled
check "WireGuard under the hardened unit: the device of the network, a handshake both ways" \
  eval 'x alpha "ip -d link show wlgx | grep -q wireguard" && [ "$(handshake_of alpha beta)" -lt 180 ] && [ "$(handshake_of beta alpha)" -lt 180 ]'
# The table of the compression (on TCX here): both ends define entries
# towards each other, the pings of the clients go short, the start is noted
# in the state directory (the unit lets it write there only).
# table_of <box> <peer>: "<defines entries> <the peer decodes the table>"
table_of() { x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | .wireguard.compress.table | "\(.sends) \(.peer_decodes)"'; }
wait_for 60 "the table of the compression runs both ways" \
  eval '[ "$(table_of alpha beta) $(table_of beta alpha)" = "true true true true" ]'
x c-alpha "ping -c 20 -i 0.05 -W 1 10.20.0.2" >/dev/null 2>&1 || true
wait_for 30 "alpha: the clients' pings went short to beta (by the table)" \
  eval '[ "$(x alpha "wanderlan status --json" | jq -r ".peers[] | select(.name == \"beta\") | .wireguard.compress.table.sent_short // 0")" -gt 0 ]'
check "alpha: the start is noted in /var/lib/wanderlan/compress-table" \
  x alpha "test -s /var/lib/wanderlan/compress-table"
healthy

begin "The lane relay under the hardened unit"
if [ "$RELAY" = 1 ]; then
  with_lanes alpha beta
  wait_for 120 "alpha: the lane relay splits toward beta (ready)" relay_ready alpha beta
  wait_for 60 "beta: the lane relay splits toward alpha (ready)" relay_ready beta alpha
  # (The kernel takes the programs of it under the unit's few capabilities.)
  for s in alpha:beta beta:alpha; do
    wait_for 60 "${s%:*}: the packets of the legs to ${s#*:} go without the MPTCP option" legs_short "${s%:*}" "${s#*:}"
  done
  # (Not "out": check has a local of that name, which eval would read.)
  relay_out=$(relay_left alpha)
  echo "  info  what of the lane relay is on alpha (and $(grep -c '^link wlr' <<<"$relay_out") veths wlr<k>):"
  grep -v '^link wlr' <<<"$relay_out" | sed 's/^/          /'
  # (Two servers: the one with the smaller identity is the lane client, and
  # announces nothing.) The lane server has one for each subflow but the
  # first that a leg of this box can have, however many lanes there are: 8
  # subflows, 16 from Linux 7.2 on (docs/how-it-works.md, The lane relay).
  relay_role=$(x alpha "wanderlan status --json" | jq -r '.peers[] | select(.name == "beta") | .wireguard.lanes.role')
  relay_ports=""
  if [ "$relay_role" = server ]; then
    relay_last=51807
    if [ "$(printf '7.2\n%s\n' "$(x alpha "uname -r" | cut -d. -f1,2)" | sort -V | head -n 1)" = 7.2 ]; then relay_last=51815; fi
    relay_ports=$(seq 51804 "$relay_last"; seq 51825 51827)
  fi
  check "alpha: $(grep -c . <<<"$relay_ports") signal endpoints, at the ports of its subflows (it is beta's lane $relay_role; wl-state sees them)" \
    test "$(sed -n 's/^relay mptcp endpoint .* port \([0-9]*\) signal *$/\1/p' <<<"$relay_out" | sort -n)" = "$relay_ports"
  check "alpha: and no other endpoint" \
    test "$(grep -c 'relay mptcp endpoint' <<<"$relay_out")" = "$(grep -c . <<<"$relay_ports")"
  check "alpha: its rules by port (proto 88) and its record" \
    eval 'grep -q "^relay rule -4 " <<<"$relay_out" && grep -q "^file /var/lib/wanderlan/relay.json$" <<<"$relay_out"'
  check "alpha: the kernel's detection of MPTCP blackholes is off (the unit lets it write blackhole_timeout)" \
    eval 'grep -q "^relay mptcp blackhole_timeout 0 " <<<"$relay_out"'
  check "alpha: an unanswered announcement of a lane is repeated after 1 s (the unit lets it write add_addr_timeout)" \
    eval 'grep -q "^relay mptcp add_addr_timeout 1 " <<<"$relay_out"'
  wait_for 30 "VLAN 20: the clients reach each other with the relay on" ping_ok
else
  echo "  info  the kernel is below the lane relay's gates: skipped"
fi
healthy

begin "A support bundle"
# (An open invitation, whose code would let a box join.)
code=$(invite_code alpha)
out=$(x alpha "cd /root && wanderlan support -o /root/support.tar.gz" 2>&1)
expect_output "wanderlan support writes the archive" 'Wrote /root/support.tar.gz' "$out"
check "it holds status.json, the journal and the nftables rules (as root)" \
  x alpha "tar -tzf /root/support.tar.gz > /root/support.list && grep -q '/status.json\$' /root/support.list && grep -q '/journal.txt\$' /root/support.list && grep -q '/nft-ruleset.txt\$' /root/support.list"
check "it is readable by its owner only" x alpha "[ \"\$(stat -c %a /root/support.tar.gz)\" = 600 ]"
check "it holds no key of the box" \
  x alpha "mkdir /root/support && tar -xzf /root/support.tar.gz -C /root/support && ! grep -rqF \"\$(cat /var/lib/wanderlan/identity)\" /root/support"
check "nor the code of the open invitation ($code)" \
  x alpha "[ -n '$code' ] && ! grep -rqiE '$code|${code/-/}' /root/support"
check "nothing that looked like a secret had to be taken out of it" \
  x alpha "! grep -rqF '(removed: a secret?)' /root/support"
x alpha "wanderlan invite delete $code"
x alpha "rm -rf /root/support /root/support.list /root/support.tar.gz"
healthy

begin "wanderland typed by mistake"
out=$(x alpha "timeout 10 wanderland; echo exit=\$?" 2>&1)
expect_output "a second daemon refuses to start" 'already running' "$out"
expect_output "and exits with 1" 'exit=1' "$out"
out=$(x alpha "script -qec 'timeout 10 wanderland' /dev/null; echo exit=\$?" 2>&1)
expect_output "in a terminal it only explains what it is" 'The user interface is `wanderlan`' "$out"
expect_output "and exits with 2" 'exit=2' "$out"
check "the socket is still there" x alpha "test -S /run/wanderlan/wanderlan.sock"
# (So nobody but root puts anything in the place of the socket.)
check "the group wanderlan uses the socket, but neither removes it nor makes a file beside it" \
  x alpha "as() { setpriv --reuid nobody --regid wanderlan --clear-groups \"\$@\"; }
    as wanderlan status --json >/dev/null && ! as rm -f /run/wanderlan/wanderlan.sock && ! as ln -s /etc/shadow /run/wanderlan/x && test -S /run/wanderlan/wanderlan.sock"
check "the tunnel is still there" x alpha "[ -n \"\$(tun beta)\" ]"
check "the unit left the kernel check for the daemon (it sees no /lib/modules)" \
  x alpha "jq -e '.release != \"\" and (.functions | length > 0)' /run/wanderlan/kernel.json"
check "VLAN 20 still works" ping_ok
healthy

begin "A deleted socket is created again"
x alpha "rm -f /run/wanderlan/wanderlan.sock"
wait_for 15 "the CLI reaches the daemon again" x alpha "wanderlan status --json"
check "the journal explains it" \
  x alpha "journalctl -u wanderland -b --no-pager -o cat | grep -q 'was removed or replaced'"
healthy

begin "Reset under ProtectSystem=strict"
out=$(x alpha "wanderlan reset --yes" 2>&1)
expect_output "alpha is reset" 'Reset done' "$out"
check "alpha is unconfigured" test "$(state alpha)" = unconfigured
check "no bridge and no tunnels are left" \
  x alpha "! ip link show br0 2>/dev/null && ! ip -o link show | grep -q ' vx'"
check "no nftables table is left" x alpha "! nft list table bridge wanderlan 2>/dev/null"
check "no pin of the guard is left" eval '[ -z "$(guard_pins alpha)" ]'
# (The lane relay takes its record and the rest out 5 s after its last
# network with lanes, and up to 30 s after it while sockets of its legs may
# still send. The network itself counts as gone a moment later.)
# (The status of a box not configured shows the identity it makes.)
wait_for 60 "the state directory exists and holds nothing but a new identity" \
  x alpha "[ -d /var/lib/wanderlan ] && [ -z \"\$(ls -A /var/lib/wanderlan | grep -vx identity)\" ]"
if [ "$RELAY" = 1 ]; then
  expect_none "alpha: nothing of the lane relay is left (rules, routes, endpoints, limits, resend time, blackhole_timeout, veths, pins)" \
    relay_left alpha
fi
check "the configuration files are the package templates" \
  x alpha "grep -q 'not configured yet' /etc/wanderlan/network.toml && ! grep -q '^self' /etc/wanderlan/local.toml"
out=$(x alpha "wanderlan reset --yes" 2>&1)
expect_output "a second reset succeeds too" 'Reset done' "$out"
healthy

begin "A new network while the old one still lists this site"
check "beta still lists alpha (revision $(x beta 'wanderlan status --json | jq .revision'))" \
  x beta "wanderlan status --json | jq -e '.sites | any(.name == \"alpha\")'"
check "alpha starts a new network anyway" new_network alpha alpha 10.8.0.1
check "alpha runs its new network alone" \
  test "$(x alpha "wanderlan status --json | jq -r '\"\(.state) \(.sites | length) \(.peers | length)\"'")" = "running 1 0"
healthy

begin "beta leaves and joins the new network"
out=$(x beta "wanderlan reset --yes" 2>&1)
expect_output "beta is reset" 'Reset done' "$out"
code=$(invite_code alpha)
join beta "$code"
out=$(x alpha "wanderlan online beta --confirm" 2>&1)
expect_output "alpha takes beta online right after the join" 'beta is online' "$out"
wait_for 30 "VLAN 20: the clients reach each other again" ping_ok
wait_for 60 "the tunnel runs through WireGuard at both ends" settled
healthy

begin "RPS under the hardened unit, passive auto and a manual calibration"
rps_off_of() { grep -Eq '^[0,]+$' <<<"$(x beta "cat /sys/class/net/$1/queues/rx-0/rps_cpus")"; }
check "beta: automatic RPS of trunk0 starts off" rps_off_of trunk0
check "beta: rps-trunk on" x beta "wanderlan settings rps-trunk on --confirm"
wait_for 20 "beta: RPS of trunk0 is on, as set (ReadWritePaths=/sys/devices)" eval '! rps_off_of trunk0'
# Killed, the daemon cannot put it back itself: the cleanup does, from the
# record of the old values; the new daemon sets it again.
x beta "systemctl kill -s KILL wanderland"
wait_for 30 "beta: after a kill the cleanup put RPS of trunk0 back (from the record)" \
  x beta "journalctl -u wanderland -o cat | grep -q 'RPS of trunk0 back to how it was (left by an earlier run)'"
wait_for 30 "beta: started again, RPS of trunk0 is on again, as set" eval '! rps_off_of trunk0'
wait_for 30 "VLAN 20: the clients reach each other again" ping_ok
check "beta: rps-trunk off" x beta "wanderlan settings rps-trunk off --confirm"
wait_for 20 "beta: RPS of trunk0 is off again (its value before)" rps_off_of trunk0
for s in alpha beta; do
  check "$s: no calibration before a manual request" x "$s" \
    "wanderlan status --json | jq -e 'all(.peers[]; .tuning == null)'"
  check "$s: measure the transport alone" x "$s" "wanderlan settings rps-tunnel off --confirm"
done
x beta "wanderlan tune alpha" 2>&1 | sed 's/^/  info  /'
line=$(x beta "journalctl -u wanderland -o cat | grep 'Calibrated the receive work with' | tail -1")
echo "  info  $line"
# " here …" (not "there …").
nic=$(grep -o ' here [^ ]* RPS o[nf]*' <<<"$line" | head -1 | awk '{print $2}')
kept=$(grep -o ' here [^ ]* RPS o[nf]*' <<<"$line" | head -1 | awk '{print $4}')
check "beta calibrated RPS of its transport interface with alpha: ${nic:-none}" test -n "$nic"
if [ "$kept" = on ]; then
  check "beta: RPS of $nic is on, as measured" eval '! rps_off_of $nic'
else
  check "beta: RPS of $nic is off, as measured" rps_off_of "$nic"
fi
check "alpha logged its side" \
  x alpha "journalctl -u wanderland -o cat | grep -q 'Calibrated the receive work with \"beta\"'"
# The optimization of the tunnel in the status (terminal UI): "<state> <by_peer>".
tuning_of() { x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | .tuning | "\(.state) \(.by_peer)"'; }
check "the status shows it on beta (it measured) and on alpha (it was measured)" \
  eval '[ "$(tuning_of beta alpha)" = "done false" ] && [ "$(tuning_of alpha beta)" = "done true" ]'
x beta "systemctl stop wanderland"
check "beta: after a stop RPS of $nic has its value before again" rps_off_of "$nic"
x beta "systemctl start wanderland"
wait_for 30 "VLAN 20: the clients reach each other again" ping_ok
for s in alpha beta; do
  check "$s: rps-tunnel auto again" x "$s" "wanderlan settings rps-tunnel default --confirm"
done
healthy

begin "The TCP congestion control of the box under the hardened unit: BBR, and the value before back"
# beta's network namespace took the host's default when it was made; the
# daemon replaces only the kernel's own. So beta starts from that (written
# in its network namespace while the daemon is stopped), found as the
# daemon finds it: CONFIG_DEFAULT_TCP_CONG, else cubic where the kernel has
# it. A network namespace of its own may only take a default the host
# allows (tcp_allowed_congestion_control; a host allows reno and its own
# default, and what it ever had as its default): without bbr there, or
# without BBR in the kernel, the status must say why the box keeps its own.
congestion() { x beta "cat /proc/sys/net/ipv4/tcp_congestion_control"; }
tcp_line() { x beta "wanderlan status 2>/dev/null | grep '^TCP congestion control'"; }
has() { x beta "grep -qw $2 /proc/sys/net/ipv4/tcp_$1_congestion_control"; }
record=/var/lib/wanderlan/tcp-congestion-before
own=$(x beta "{ cat /boot/config-\$(uname -r) 2>/dev/null || zcat /proc/config.gz 2>/dev/null; } |
  sed -n 's/^CONFIG_DEFAULT_TCP_CONG=\"\(.*\)\"\$/\1/p'")
if [ -z "$own" ]; then
  own=reno
  if has available cubic; then own=cubic; fi
fi
x beta "systemctl stop wanderland"
pinned=$(x beta "echo $own > /proc/sys/net/ipv4/tcp_congestion_control && echo yes" 2>/dev/null)
x beta "systemctl start wanderland"
wait_for 30 "beta: the status names the TCP congestion control of the box" eval '[ -n "$(tcp_line)" ]'
line=$(tcp_line)
echo "  info  beta: $line"
if [ "$pinned" != yes ] || [ "$own" = bbr ]; then
  echo "  info  beta cannot start from the kernel's own default ($own): not checked"
elif ! has available bbr; then
  check "beta: the kernel has no BBR, the status says so" \
    grep -qF "TCP congestion control of this box: $own (BBR is not loaded and the kernel did not load it" <<<"$line"
elif ! has allowed bbr; then
  check "beta: the host does not allow bbr in a network namespace of its own, the status says so" \
    grep -qF "TCP congestion control of this box: $own (cannot set bbr: a network namespace of its own may only take what the host allows" <<<"$line"
else
  check "beta: bbr in place of $own (ReadWritePaths, tcp_bbr)" test "$(congestion)" = bbr
  check "beta: the value before is written down" test "$(x beta "jq -r .before $record")" = "$own"
  check "beta: the status says it" \
    test "$line" = "TCP congestion control of this box: bbr (set by wanderlan; was $own, back when it stops)"
  check "beta: tcp-congestion system" x beta "wanderlan settings tcp-congestion system --confirm"
  wait_for 20 "beta: $own again, the record gone" \
    eval '[ "$(congestion)" = "$own" ] && x beta "[ ! -e $record ]"'
  check "beta: tcp-congestion default" x beta "wanderlan settings tcp-congestion default --confirm"
  wait_for 20 "beta: bbr again" eval '[ "$(congestion)" = bbr ]'
  # Killed, the daemon cannot put it back itself: the cleanup does, from the
  # record; the new daemon sets it again.
  cursor=$(journal_cursor beta)
  x beta "systemctl kill -s KILL wanderland"
  wait_for 30 "beta: after a kill the cleanup put $own back (from the record)" \
    eval 'journal_since beta "$cursor" | grep -F "TCP congestion control of this box back to $own (left by an earlier run)" >/dev/null'
  wait_for 30 "beta: started again, bbr again" eval '[ "$(congestion)" = bbr ]'
  x beta "systemctl stop wanderland"
  check "beta: after a stop $own again, the record gone" \
    eval '[ "$(congestion)" = "$own" ] && x beta "[ ! -e $record ]"'
  x beta "systemctl start wanderland"
  wait_for 30 "beta: bbr again after the start" eval '[ "$(congestion)" = bbr ]'
fi
wait_for 30 "VLAN 20: the clients reach each other again" ping_ok
healthy

begin "Splitting packets under the hardened unit (CAP_BPF, the call bpf), and taken down"
# The ids of the programs of beta's tunnel to alpha (on a TCX link or a
# filter, bpftool says them); released: the kernel has no program with that
# id any more (it never uses an id again).
split_ids() { x beta "wl-state --ids \$(tun alpha) egress"; }
released() { [ -n "$1" ] && ! x beta "bpftool prog show id $1" >/dev/null 2>&1; }
# The kernel has the program of that filter: its id in $ids. Read and looked
# up again until both fit: in the first seconds after a start beta changes
# the program several times (what it learns of alpha, the lanes, the relay),
# so also between the two.
split_loaded() {
  ids=$(split_ids)
  [ "$(wc -w <<<"$ids")" = 1 ] && x beta "bpftool prog show id $ids | grep -q 'name wl_e_'"
}
check "beta: fragments inside" x beta "wanderlan settings fragments inside --confirm"
# 1386: a path of 1500 less the outer headers and WireGuard's (60), rounded
# down to a multiple of 16 (1440, what WireGuard encrypts), less the VXLAN
# inside (54). (With the lane relay on both boxes the tunnel has four lanes,
# set at neither end: the pacer's laws per lane, planes=4.)
wait_for 30 "beta splits IPv4 packets larger than 1386 bytes on its tunnel to alpha (BPF loaded)" \
  x beta "wl-hooks \$(tun alpha) egress | grep -qE '^wl e[0-9a-f]{8} (mss=[0-9]+/[0-9]+ )?(pace (planes=[0-9]+ )?(hold )?)?(nat=[0-9]+ |hash )?frag=1386( |$)'" ||
  echo "  info  beta's program toward alpha: $(x beta "wl-hooks \$(tun alpha) egress" 2>&1 | head -1)"
# Both ends of this version: alpha puts the tunnel packets together, so
# beta sends the frames whole (their packets split between the boxes); the
# limits of the reassembly widened under the hardened unit (ReadWritePaths).
check "beta: the parts of a packet wait 1 s in its reassembly (ReadWritePaths)" \
  test "$(x beta 'cat /proc/sys/net/ipv4/ipfrag_time')" = 1
check "beta: up to 4096 others may come between them (ReadWritePaths)" \
  test "$(x beta 'cat /proc/sys/net/ipv4/ipfrag_max_dist')" = 4096
split_between_of() { x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | .split_between'; }
wait_for 60 "beta: alpha puts the tunnel packets together, the frames to it go whole" \
  eval '[ "$(split_between_of beta alpha)" = true ]'
check "beta: on a TCX link, no filter of tc" \
  x beta "wl-hooks --attach \$(tun alpha) egress | grep -q '^tcx wl e' && [ -z \"\$(tc filter show dev \$(tun alpha) egress)\" ]"
wait_for 15 "the kernel has the program of the filter" split_loaded
wait_for 20 "VLAN 20: the clients reach each other with the split" ping_ok
hurry=/sys/kernel/rcu_expedited
hurry_before=$(x beta "cat $hurry" 2>/dev/null || true)
cursor=$(journal_cursor beta)
x beta "systemctl stop wanderland"
# (One setting for all containers: only this stop changes it now.)
if [ "$hurry_before" = 0 ]; then
  check "beta stopped: the kernel did not wait for its ticks meanwhile (ReadWritePaths)" \
    eval 'journal_since beta "$cursor" | grep -F "until everything is removed ($hurry 1, 0 before)" >/dev/null'
  check "beta stopped: it does again, the record gone" \
    eval '[ "$(x beta "cat $hurry")" = 0 ] && x beta "[ ! -e /var/lib/wanderlan/rcu-expedited-before ]"'
else
  echo "  info  $hurry is ${hurry_before:-not there}: left alone"
fi
check "beta stopped: the lane relay stopped in its time" \
  eval '! journal_since beta "$cursor" | grep -F "did not stop in time" >/dev/null'
check "beta stopped: its reassembly as before, the record gone" \
  eval '[ "$(x beta "cat /proc/sys/net/ipv4/ipfrag_time /proc/sys/net/ipv4/ipfrag_max_dist" | xargs)" = "30 64" ] && x beta "[ ! -e /var/lib/wanderlan/ipfrag-before ]"'
check "beta stopped: no tunnel left, its program released" \
  eval '[ -z "$(x beta "ip -o link show type vxlan")" ] && released "$ids"'
nothing_left "beta stopped: nothing of wanderlan left" beta alpha
x beta "systemctl start wanderland"
wait_for 30 "beta started again: it splits again (fragments inside)" \
  x beta "wl-hooks \$(tun alpha) egress | grep -qE '^wl e[0-9a-f]{8} (mss=[0-9]+/[0-9]+ )?(pace (planes=[0-9]+ )?(hold )?)?(nat=[0-9]+ |hash )?frag=1386( |$)'"
wait_for 15 "the kernel has the program of the filter" split_loaded
wait_for 60 "beta: alpha says again that it puts the tunnel packets together" \
  eval '[ "$(split_between_of beta alpha)" = true ]'
check "beta: fragments auto again" x beta "wanderlan settings fragments default --confirm"
# (A tunnel with lanes splits them whatever is set and the path does with
# fragments. With one lane beta follows the test of the path again, where
# the boxes do not bundle: those that do cut the frames on any path.)
if [ "$RELAY" = 1 ]; then
  # (Beta has just started and has one lane until it heard alpha's offer, up to
  # 6 s. And about 5 s after the start it takes what alpha can do back until
  # alpha's next answer, 0.2 s in which it splits by itself.)
  with_lanes beta alpha
  sleep 3
  wait_for 10 "beta still splits them between the boxes: its tunnel to alpha has lanes" \
    eval '[ "$(split_between_of beta alpha)" = true ]'
  check "beta: one lane to alpha" x beta "wanderlan settings lanes alpha 1 --confirm"
  wait_for 60 "beta: one lane to alpha now" eval '! lanes_four beta alpha'
fi
bundled_of() { x "$1" "wanderlan status --json" | jq -r --arg p "$2" '.peers[] | select(.name == $p) | "\(.split_above) \(.bundled // false)"'; }
wait_for 60 "beta cuts them still, though the path keeps the fragments: it bundles to alpha" \
  eval '[ "$(bundled_of beta alpha)" = "1386 true" ]'
# The bundling off at alpha: beta's frames to it go as to a box of before.
drop_in=/run/systemd/system/wanderland.service.d
check "alpha: the bundling off (WANDERLAN_BUNDLE=0)" \
  x alpha "mkdir -p $drop_in && printf '[Service]\nEnvironment=WANDERLAN_BUNDLE=0\n' > $drop_in/bundle.conf && systemctl daemon-reload && systemctl restart wanderland"
wait_for 60 "beta no longer splits them (the path keeps the fragments; its program only clamps the MSS)" \
  x beta "! wl-hooks \$(tun alpha) egress | grep -q 'frag=' && wl-hooks \$(tun alpha) egress | grep -q ' mss='"
wait_for 30 "the program is released while beta runs on" released "$ids"
wait_for 30 "VLAN 20: the clients reach each other again" ping_ok
check "alpha: the bundling on again" \
  x alpha "rm $drop_in/bundle.conf && rmdir $drop_in && systemctl daemon-reload && systemctl restart wanderland"
wait_for 90 "beta bundles to alpha again" eval '[ "$(bundled_of beta alpha)" = "1386 true" ]'
wait_for 30 "VLAN 20: the clients reach each other with the bundling" ping_ok
if [ "$RELAY" = 1 ]; then
  check "beta: the lanes of its tunnel to alpha as before" \
    x beta "wanderlan settings lanes alpha default --confirm"
  with_lanes beta alpha
fi
healthy

begin "Local breakout under the hardened unit: sysctls written and put back"
uplink=$(x beta "ip -o -4 addr show | awk '/ 10\\.8\\.0\\.2\\// {print \$2}'")
forwarding() { x beta "cat /proc/sys/net/ipv4/conf/$uplink/forwarding"; }
x beta "ip route replace default via 10.8.0.254; sysctl -qw net.ipv4.conf.$uplink.forwarding=0"
out=$(x beta "wanderlan breakout beta 20 on --confirm" 2>&1)
expect_output "beta (restricted) may not break out by itself" 'may not' "$out"
check "alpha (its manager) lets beta break out VLAN 20" \
  x alpha "wanderlan breakout beta 20 on --confirm"
wait_for 30 "beta: the breakout of VLAN 20 is in place, out of $uplink" \
  x beta "wanderlan status --json | jq -e '.breakout[0].ready and .breakout[0].ipv4.dev == \"$uplink\"'"
check "beta: the daemon turned on forwarding on $uplink (ProtectKernelTunables, ReadWritePaths)" \
  test "$(forwarding)" = 1
check "beta: and wrote down the value before" x beta "grep -q 'ipv4/conf/$uplink/forwarding' /var/lib/wanderlan/breakout-sysctl"
check "beta: the nftables table is there (the NAT modules load), none of the bridge" \
  x beta "nft list table inet wanderlan-breakout >/dev/null && ! nft list table bridge wanderlan-breakout 2>/dev/null"
check "beta: the flowtable of the fast path holds wlbo20 and $uplink" \
  x beta "devs=\$(nft list flowtable inet wanderlan-breakout ft | grep devices) && grep -qw wlbo20 <<<\"\$devs\" && grep -qw $uplink <<<\"\$devs\""
wait_for 30 "beta: the program of trunk0 sends VLAN 20 to its router (loaded under the unit)" \
  x beta "wl-hooks trunk0 ingress | grep -q ' bo=20'"
# pause_over <host>: the table that holds the connections of the breakouts
# after a stop is gone, and the unit that waits for its end too.
pause_over() { x "$1" "! nft list table inet wanderlan-pause 2>/dev/null && [ \"\$(systemctl show -p ActiveState --value wanderland-pause)\" = inactive ]"; }
check "beta: the connections of its breakouts outlive a stop for 5 s" x beta "wanderlan settings breakout-keep 5 --confirm"
check "beta: the kernel takes its time in a stop" x beta "wanderlan settings fast-stop off --confirm"
cursor=$(journal_cursor beta)
x beta "systemctl stop wanderland"
check "beta stopped: $hurry was left alone" \
  eval '! journal_since beta "$cursor" | grep -F "$hurry" >/dev/null && [ "$(x beta "cat $hurry" 2>/dev/null || true)" = "$hurry_before" ]'
check "beta: a table that drops the packets of its connections takes the place of the breakout's" \
  x beta "nft list table inet wanderlan-pause | grep -q 'ct mark'"
wait_for 15 "beta: and goes, with the unit that waited for it" pause_over beta
check "beta: after a stop forwarding on $uplink is off again" test "$(forwarding)" = 0
check "beta: no breakout interface, table or rule is left" \
  x beta "! ip link show wlbo20 2>/dev/null && ! nft list table inet wanderlan-breakout 2>/dev/null && ! ip rule show | grep -q 'proto 87' && [ ! -e /var/lib/wanderlan/breakout-sysctl ]"
nothing_left "beta stopped: nothing of wanderlan left" beta alpha
x beta "systemctl start wanderland"
wait_for 30 "beta: the breakout is back after the start" \
  x beta "wanderlan status --json | jq -e '.breakout[0].ready'"
x beta "systemctl restart wanderland"
wait_for 30 "beta: and after a restart, which ended the pause itself" \
  x beta "wanderlan status --json | jq -e '.breakout[0].ready' && ! nft list table inet wanderlan-pause 2>/dev/null"
check "beta: the defaults again" \
  x beta "wanderlan settings breakout-keep default --confirm && wanderlan settings fast-stop default --confirm"
check "alpha takes the breakout of beta back" x alpha "wanderlan breakout beta 20 off --confirm"
wait_for 30 "beta: forwarding on $uplink is off again" eval '[ "$(forwarding)" = 0 ]'
x beta "ip route del default via 10.8.0.254"
wait_for 30 "VLAN 20: the clients still reach each other" ping_ok
healthy

begin "Box interfaces under the hardened unit: alpha itself in VLAN 20"
mark=$(journal_cursor alpha)
check "alpha gets an address in VLAN 20" \
  x alpha "wanderlan interface add 20 --ipv4 10.20.0.200/24 --gateway 10.20.0.2 --confirm"
wait_for 30 "alpha: it has it (the sysctls of the interface written under ProtectKernelTunables)" \
  x alpha "wanderlan status --json | jq -e '.box_interfaces[0] | .state == \"ok\" and .addresses[0].address == \"10.20.0.200/24\"'"
check "alpha: it answers ARP only for itself" \
  test "$(x alpha "cat /proc/sys/net/ipv4/conf/wlh20/arp_ignore /proc/sys/net/ipv4/conf/wlh20/arp_announce" | tr -d '\n')" = 12
check "alpha: the gateway carries replies only, with loose reverse path filtering on wlh20" \
  x alpha "test \$(cat /proc/sys/net/ipv4/conf/wlh20/rp_filter) = 2 &&
    ip route get 198.51.100.7 from 10.20.0.200 | grep -q 'via 10.20.0.2 dev wlh20 ' &&
    ! ip route show table main default | grep -q wlh20"
wait_for 15 "the client behind beta reaches alpha itself through the tunnel" \
  x c-beta "ping -c 2 -i 0.2 -W 1 10.20.0.200"
# The unit hides neither the machine id nor the serial numbers: what the
# daemon names is what root reads here.
parts=$(x alpha "wanderlan status --json | jq -r '.box_interfaces[0].mac_parts | join(\", \")'")
serial=$(x alpha "tr -d '\\0' </proc/device-tree/serial-number 2>/dev/null || cat /sys/class/dmi/id/product_uuid 2>/dev/null")
echo "  info  alpha: the derived MAC is made from: $parts"
case "$serial" in
  "" | *[!0-9a-fA-F-]* | 0000* | ffff* | FFFF*) check "alpha: the machine id is in the MAC" grep -q 'machine id' <<<"$parts" ;;
  *) check "alpha: the machine id and the serial number are in the MAC" \
    grep -qE 'machine id, (serial number of the board|product UUID)' <<<"$parts" ;;
esac
mac=$(x alpha "cat /sys/class/net/wlh20/address")
x alpha "systemctl restart wanderland"
wait_for 30 "alpha: the same interface with the same MAC after a restart" \
  x alpha "wanderlan status --json | jq -e '.box_interfaces[0] | .state == \"ok\" and .mac == \"$mac\"'"
check "alpha: nothing of it failed" \
  eval '! journal_since alpha "$mark" | grep -iE "error.*(wlh|box interface)"'

begin "Box interfaces: TCP of alpha itself through the tunnel, with the lane relay"
# The client behind beta gets 100 MB from alpha itself and sends it as many,
# then alpha opens the connections. (bash and systemd have all it takes: the
# image has no netcat.) The other box splits the connections to alpha; those
# alpha opens itself go unsplit.
check "alpha opens two more ports" \
  x alpha "wanderlan interface set 20 --allow ssh,ping,tcp/8088-8089 --confirm"
# serves <host>: port 8088 gives /root/out, 8089 takes 100 MB and answers
# with their checksum.
serves() {
  x "$1" "head -c 100000000 /dev/urandom >/root/out
    for p in 8088:'cat /root/out' 8089:'head -c 100000000 | sha256sum'; do
      setsid systemd-socket-activate -l \${p%%:*} --inetd -a sh -c \"\${p#*:}\" >/dev/null 2>&1 </dev/null &
    done"
}
sum_of() { x "$1" "sha256sum </root/out"; }
gets() { x "$1" "timeout 60 sha256sum </dev/tcp/$2/8088"; } # gets <host> <address>
sends() { x "$1" "exec 3<>/dev/tcp/$2/8089 && timeout 60 cat /root/out >&3 && timeout 60 cat <&3"; }
for s in alpha c-beta; do serves "$s"; done
splits() { x beta "wanderlan status --json" | jq -r '.peers[0].relay.splits // 0'; }
for s in alpha c-beta; do
  wait_for 10 "$s serves" x "$s" "ss -Hltn | grep -q ':8088 ' && ss -Hltn | grep -q ':8089 '"
done
# (alpha's daemon has just been started again: beta splits only once the
# relay of both is ready.)
[ "$RELAY" = 0 ] || wait_for 120 "beta: the lane relay splits toward alpha (ready)" relay_ready beta alpha
# (Nor does it split to a MAC address it has not learned. The daemon makes
# its bridges forget all of them when the topology changes, and again 10 and
# 30 s later; the first connection after each time passes unsplit. The last
# change was a moment ago: the checks begin once its last flush is over.)
flushed_out() {
  local last
  last=$(x beta "journalctl -u wanderland -o short-unix --no-pager | grep 'Flushing learned MAC addresses' | tail -n 1 | cut -d. -f1")
  [ -z "$last" ] || [ $(($(date +%s) - last)) -ge 32 ]
}
[ "$RELAY" = 0 ] || wait_for 60 "beta's bridge forgets nothing any more" flushed_out
# (And the client still has alpha's in its ARP table.)
wait_for 30 "beta learns where alpha is" x c-beta "ping -c 2 -i 0.2 -W 1 10.20.0.200"
# (And the relay takes the addresses over from the bridge once a second: a
# connection opened before that passes unsplit.)
splits_one() {
  local had i
  had=$(splits)
  x c-beta "timeout 5 head -c 1 </dev/tcp/10.20.0.200/8088 >/dev/null" || return 1
  for i in $(seq 15); do
    [ "$(splits)" -gt "$had" ] && return 0
    sleep 0.2
  done
  return 1
}
[ "$RELAY" = 0 ] || wait_for 30 "beta splits a connection to alpha" splits_one
before=$(splits)
check "the client behind beta gets 100 MB from alpha itself, byte-exact" \
  test "$(gets c-beta 10.20.0.200)" = "$(sum_of alpha)"
check "and sends it 100 MB, byte-exact" test "$(sends c-beta 10.20.0.200)" = "$(sum_of c-beta)"
[ "$RELAY" = 0 ] || check "beta split both for the lane relay" test $(($(splits) - before)) -ge 2
check "alpha itself gets 100 MB from the client behind beta, byte-exact" \
  test "$(gets alpha 10.20.0.2)" = "$(sum_of c-beta)"
check "and sends it 100 MB, byte-exact" test "$(sends alpha 10.20.0.2)" = "$(sum_of alpha)"
for s in alpha c-beta; do x "$s" "pkill -f systemd-socket-activate; rm -f /root/out; true"; done

begin "Box interfaces: full UDP frames of alpha itself, with the bundling"
# What alpha sends itself has its checksum still to be computed, as that of a
# VM has, and a full frame is larger than the path inside WireGuard: it takes
# the detour for its checksum, is cut, and its rest travels in the next packet
# (docs/how-it-works.md).
check "alpha opens a UDP port too" \
  x alpha "wanderlan interface set 20 --allow ssh,ping,udp/5296 --confirm"
wait_for 90 "alpha bundles to beta" eval '[[ "$(bundled_of alpha beta)" = *" true" ]]'
cut_of() { x alpha "wanderlan status --json" | jq '.peers[0].wireguard.bundle.frames // 0'; }
# How WireGuard hands on at a box what it decrypted: "1" in a kernel thread
# per peer (threaded NAPI, the default from Linux 6.16 on), "0" in softirq.
napi_of() { x "$1" "cat /sys/class/net/wlgx*/threaded 2>&1 | sort -u | paste -sd ' '"; }
# How many bundles came to a box behind a later one, by its own count.
late_at() { x "$1" "wanderlan status --json" | jq '.peers[0].wireguard.bundle.behind'; }
# in_order <what> <box that received> <arrived> <behind a later one> <its count
# of late bundles before>: in softirq two CPUs empty their queues each in its
# own time, bundled or not (docs/how-it-works.md): there at most 2 % may come
# behind a later one, and the box's own count has to stay (as in case 96 of
# the integration test).
in_order() {
  local napi late
  napi=$(napi_of "$2")
  case $napi in
    1) check "$1: in order" test "${4:-x}" = 0 ;;
    0)
      late=$(late_at "$2")
      check "$1: at most 2 % behind a later one ($2's WireGuard receives in softirq)" \
        test "${3:-0}" -gt 0 -a $((${4:-${3:-0}} * 100)) -le $((${3:-0} * 2))
      check "$1: no bundle came to $2 behind a later one (its count: ${5:-none} before, ${late:-none} after)" \
        test "${late:-none}" -eq "${5:-none}"
      ;;
    *) fail "$1: in order: cannot tell how $2's WireGuard receives (/sys/class/net/wlgx*/threaded there: '$napi', not 0 or 1)" ;;
  esac
}
# udp_ok <what> <from> <its address> <to> <its address> <order|any> <sizes>:
# 3 s of datagrams of these sizes in turn arrive with their content, once.
udp_ok() {
  local sent got wrong behind twice gap from late
  late=$(late_at "${4#c-}")
  x "$4" "rm -f /tmp/udp.txt; (timeout 60 udp-check recv 5296 >/tmp/udp.txt 2>&1 &)
    for i in \$(seq 50); do ss -Hlun | grep -q ':5296 ' && break; sleep 0.1; done"
  sent=$(x "$2" "udp-check send $5 5296 3 4 1000 $7")
  read -r got wrong behind twice gap from <<<"$(x "$4" \
    "for i in \$(seq 100); do [ -s /tmp/udp.txt ] && break; sleep 0.1; done; cat /tmp/udp.txt")"
  echo "  info  $1: $sent sent, $got arrived, $wrong wrong, $behind behind a later one, $twice twice, at most $gap ms without one, from $from"
  check "$1: at most 1 % lost" test "${sent:-0}" -ge 1000 -a $((${got:-0} * 100)) -ge $((${sent:-0} * 99))
  check "$1: each with its content, once, from its sender" \
    test "${wrong:-x} ${twice:-x} ${from:-x}" = "0 0 ::ffff:$3"
  [ "$6" = any ] || in_order "$1" "${4#c-}" "$got" "$behind" "$late"
}
cut_before=$(cut_of)
udp_ok "alpha to the client behind beta" alpha 10.20.0.200 c-beta 10.20.0.2 order "1472 60 1472 1400 700 1472"
check "alpha cut the full ones" test $(($(cut_of) - cut_before)) -ge 1000
udp_ok "the client to alpha" c-beta 10.20.0.2 alpha 10.20.0.200 order "1472 60 1472 1400 700 1472"
# (Datagrams the sender's own kernel cuts into IP fragments first: those have
# no ports, so they may take another lane than the rest of the flow.)
udp_ok "alpha to the client, some in IP fragments" alpha 10.20.0.200 c-beta 10.20.0.2 any "1472 4000 60 8000 1400"
udp_ok "the client to alpha, some in IP fragments" c-beta 10.20.0.2 alpha 10.20.0.200 any "1472 4000 60 8000 1400"
check "pings of full frames to alpha pass" x c-beta "ping -c 5 -i 0.2 -W 1 -s 1472 -M do 10.20.0.200"
check "and from alpha" x alpha "ping -c 5 -i 0.2 -W 1 -s 1472 -M do 10.20.0.2"

begin "Box interfaces: alpha restarts as a whole"
# [state, MAC, address] of alpha's box interface.
box_20() { x alpha "wanderlan status --json" | jq -c '.box_interfaces[0] | [.state, .mac, .addresses[0].address]'; }
before=$(box_20)
check "alpha restarts" "${COMPOSE[@]}" restart -t 10 alpha
wait_for 120 "alpha: its interface works again" \
  x alpha "wanderlan status --json | jq -e '.box_interfaces[0].state == \"ok\"'"
check "alpha: with the MAC and the address it had ($before)" test "$(box_20)" = "$before"
wait_for 90 "the client behind beta reaches it through the tunnel again" \
  x c-beta "ping -c 1 -W 1 10.20.0.200"

begin "Box interfaces next to systemd-networkd, which takes every interface"
# As images and generators have it: a file for every interface, with DHCP;
# and one that gives wlh20 an address and a default route. (The transport of
# the containers stays Docker's. With a writable /sys networkd waits for
# udev, which is not here; the daemon has a view of its own.)
transport=$(x alpha "ip -o -4 addr show to 10.8.0.0/24 | awk '{print \$2; exit}'")
x alpha "mkdir -p /etc/systemd/network
  printf '[Match]\nName=$transport lo\n[Link]\nUnmanaged=yes\n' >/etc/systemd/network/05-transport.network
  printf '[Match]\nName=*\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\nIPv6AcceptRA=no\n' >/etc/systemd/network/50-all.network
  printf '[Match]\nName=wlh20\n[Network]\nLinkLocalAddressing=no\nIPv6AcceptRA=no\nAddress=10.20.0.77/24\nGateway=10.20.0.2\n' >/etc/systemd/network/40-address.network
  mount -o remount,bind,ro /sys"
# box_state: what of the box interface is on alpha.
box_state() { x alpha "wl-state | grep -E '^(link wlh|box |nft .*wanderlan-box)'; ip -o -4 addr show dev wlh20 | awk '{print \$4}'"; }
# setup_of <interface>: what networkd does with it.
setup_of() { x alpha "networkctl list --no-legend --no-pager '$1' | awk '{print \$NF}'"; }
box_has() { x alpha "wanderlan status --json" | jq -e ".box_interfaces[0] | $1" >/dev/null; }
box_before=$(box_state)
# (Where it runs already it is to read all that.)
networkd_was=$(x alpha "systemctl is-active systemd-networkd")
check "alpha: systemd-networkd starts" x alpha "systemctl restart systemd-networkd"
wait_for 20 "networkd took the trunk" eval '[[ "$(setup_of trunk0)" =~ ^(configur|routable|degraded) ]]'
check "with the file of the package it leaves wlh20 alone" test "$(setup_of wlh20)" = unmanaged
check "and wlhp20" test "$(setup_of wlhp20)" = unmanaged
# It removes every rule and route it does not know when it starts.
wait_for 45 "alpha: addresses, rules, routes and filter are as before networkd started" \
  eval '[ "$(box_state)" = "$box_before" ]'
wait_for 15 "the client behind beta reaches alpha itself" x c-beta "ping -c 2 -i 0.2 -W 1 10.20.0.200"
# With one that does not name them (of an older version, say) it configures
# wlh20: an address and a default route. (Not without any: networkd gives up
# on all interfaces once it fails at a WireGuard device.)
x alpha "sed 's/ wlh\[0-9\]\* wlhp\[0-9\]\*//' /usr/lib/systemd/network/10-wanderlan.network >/etc/systemd/network/10-wanderlan.network"
check "a file of the package without the box interfaces" \
  x alpha "grep -q '^Name=.* wlbp' /etc/systemd/network/10-wanderlan.network && ! grep -q '^Name=.* wlh' /etc/systemd/network/10-wanderlan.network && networkctl reload"
wait_for 40 "with that networkd configures wlh20, and the status says so" \
  box_has '([.reason // empty] + .notes | join(" ")) | test("another program configure")'
wait_for 40 "alpha: no address or default route of networkd stays on wlh20" \
  x alpha "! ip -4 addr show dev wlh20 | grep -q 10.20.0.77 && ! ip -4 route show table main default | grep -q wlh20"
check "the way to beta is the transport" x alpha "ip route get 10.8.0.2 | grep -q ' dev $transport '"
wait_for 20 "VLAN 20: the clients still reach each other" ping_ok
x alpha "rm /etc/systemd/network/10-wanderlan.network; networkctl reload"
wait_for 20 "with the file of the package again networkd lets go of wlh20" eval '[ "$(setup_of wlh20)" = unmanaged ]'
wait_for 45 "alpha: everything is as before" eval '[ "$(box_state)" = "$box_before" ]'
x alpha "systemctl stop systemd-networkd.socket systemd-networkd
  rm -r /etc/systemd/network/05-transport.network /etc/systemd/network/40-address.network \
    /etc/systemd/network/50-all.network
  mount -o remount,bind,rw /sys
  [ '$networkd_was' != active ] || systemctl start systemd-networkd"
wait_for 45 "alpha: everything is as before without those files" eval '[ "$(box_state)" = "$box_before" ]'
wait_for 15 "the client behind beta reaches alpha itself" x c-beta "ping -c 2 -i 0.2 -W 1 10.20.0.200"

check "alpha gives the address up" x alpha "wanderlan interface remove 20 --confirm"
wait_for 10 "alpha: no interface, filter, rule or route of it is left" \
  eval '! x alpha wl-state | grep -E "^(link wlh|box |nft .*wanderlan-box)"'
wait_for 30 "VLAN 20: the clients still reach each other" ping_ok
healthy

DEBS=/var/cache/wanderlan-test
new_ver=$(x beta "dpkg-deb -f $DEBS/wanderlan.deb Version")
prev_ver=$(x beta "dpkg-deb -f $DEBS/prev.deb Version")
# runs <host> <version>: the package and the running daemon are of <version>.
runs() {
  x "$1" "dpkg-query -W -f '\${Version}' wanderlan | grep -qxF '$2' \
    && wanderlan status --json | jq -e --arg v '$2' '.state == \"running\" and (.version | split(\" \")[0]) == \$v'"
}
# apt_get <what> <host> <arguments>: apt-get as on a real host, without
# questions (the configuration files the daemon wrote stay).
apt_get() {
  local what="$1" host="$2" out
  shift 2
  if out=$(x "$host" "DEBIAN_FRONTEND=noninteractive apt-get -y -q -o Dpkg::Options::=--force-confdef \
      -o Dpkg::Options::=--force-confold $* </dev/null 2>&1"); then
    pass "$what"
  else
    fail "$what"
    tail -n 20 <<<"$out" | sed 's/^/          /'
  fi
}
# What beta gets configured below, in place: the mapping (BPF both ways on
# trunk0), the split on its tunnel to alpha (1446 plain, 1386 encrypted)
# and the breakout.
features() {
  x beta "wl-hooks trunk0 ingress | grep -q '130>30' && wl-hooks trunk0 egress | grep -q '30>130' \
    && { wl-hooks \$(tun alpha) egress | grep -qE 'frag=(1446|1386)' || tc filter show dev \$(tun alpha) egress | grep -q 'wl-frag-1446'; } \
    && wanderlan status --json | jq -e '.breakout[0].ready' >/dev/null"
}
# synced: beta has alpha's network in effect, confirmed.
synced() {
  [ "$(x alpha "wanderlan status --json | jq -r .fingerprint")" = "$(x beta "wanderlan status --json | jq -r .fingerprint")" ] \
    && x beta "wanderlan status --json | jq -e '.pending == null'"
}
works() { # works <when>
  wait_for 30 "VLAN 20 works $1" ping_ok
  wait_for 30 "VLAN 30 (130 at beta) works $1" x c-alpha "ping -c 2 -i 0.2 -W 1 10.30.0.2"
  wait_for 30 "packets of 1500 bytes pass $1" x c-beta "ping -c 2 -i 0.2 -W 1 -s 1472 10.20.0.1"
}
# Interfaces and directions with more than one tc filter or program on a TCX
# link (one of each too: a frame would meet both).
doubled() { x "$1" wl-state | awk '$1 == "filter" || $1 == "tcx" {print $2, $3}' | sort | uniq -d; }
# gone <host> <wl-state --bpf of before>: none of those programs and maps is
# in the kernel any more (the kernel never reuses an id).
gone() {
  local kernel kind id
  kernel=$(x "$1" "wl-state --kernel")
  while read -r kind id; do
    [ -z "$kind" ] || ! grep -q "^$kind $id " <<<"$kernel" || return 1
  done <<<"$2"
}
# listed <host> <wl-state --bpf>: the kernel lists all those programs as
# wanderlan's (wl_…), so the checks of the kernel see them. Something may be
# made anew between the two looks (a tunnel in its other mode), with other
# ids: where one is not listed, what the host uses is read once more and
# compared again. It must be as many programs as before then: one that is
# gone for good is in no second look.
listed() {
  local before now
  listed_now "$1" "$2" && return 0
  before=$(grep -c '^prog' <<<"$2")
  now=$(settled "$1" --bpf)
  if [ "$(grep -c '^prog' <<<"$now")" -lt "$before" ]; then
    echo "$before programs before, $(grep -c '^prog' <<<"$now") now"
    return 1
  fi
  listed_now "$1" "$now"
}
# listed_now <host> <wl-state --bpf>: one look for listed.
listed_now() {
  local kernel kind id
  kernel=$(x "$1" "wl-state --kernel")
  while read -r kind id; do
    if [ "$kind" = prog ] && ! grep -q "^prog $id wl_" <<<"$kernel"; then
      echo "prog $id is not wanderlan's: $(x "$1" "bpftool prog show id $id" 2>&1 | head -n 1)"
      return 1
    fi
  done <<<"$2"
}
# settled <host> [--bpf]: wl-state (or its BPF programs and maps) once it
# holds still (two samples 2 s apart agree). A version may still make its
# tunnel or its programs anew after its start, and a program it replaced
# between two reads is in no list of the kernel.
settled() {
  local a b
  b=$(x "$1" "wl-state ${2:-}")
  for _ in $(seq 1 15); do
    a=$b
    sleep 2
    b=$(x "$1" "wl-state ${2:-}")
    [ "$a" != "$b" ] || break
  done
  printf '%s\n' "$b"
}
# as_fresh <what> <host> <wl-state>: a restart (the daemon removes
# everything, the cleanup, a new daemon) builds the same again, nothing more
# and nothing less.
as_fresh() {
  local what="$1" host="$2" now=""
  x "$host" "systemctl restart wanderland"
  for _ in $(seq 1 60); do
    now=$(x "$host" wl-state)
    [ "$now" != "$3" ] || break
    sleep 1
  done
  if [ "$now" = "$3" ]; then
    pass "$what"
  else
    fail "$what"
    diff <(printf '%s\n' "$3") <(printf '%s\n' "$now") | sed 's/^/          /'
  fi
}
# after_change <what was installed>: the checks after an update or a
# downgrade on beta; $cursor is the journal before it, $before what of BPF
# the version before used.
after_change() {
  local now
  check "the daemon before removed everything before the new one started" \
    eval 'journal_since beta "$cursor" | grep "Stopping; removing everything wanderlan created" >/dev/null'
  wait_for 60 "beta: the mapping, the split and the breakout are in place again" features
  works "after the $1"
  check "beta: none of the $(grep -c . <<<"$before") BPF programs and maps of the version before is left" \
    gone beta "$before"
  expect_none "beta: at most one tc filter or TCX program per interface and direction (nothing twice)" doubled beta
  now=$(settled beta --bpf)
  check "beta uses BPF programs ($(grep -c '^prog' <<<"$now")), the kernel lists them as wanderlan's" \
    eval 'grep -q "^prog" <<<"$now" && listed beta "$now"'
  expect_none "no BPF program or map of wanderlan that neither host uses" bpf_orphans alpha beta
}
# show_state <host> <wl-state> <title>: it as info, and that it sees what
# wanderlan built (else the comparisons with it would prove nothing).
show_state() {
  local shown="$2" tunnel
  tunnel=$(x "$1" "tun alpha")
  echo "  info  $3:"
  sed 's/^/          /' <<<"$shown"
  check "wl-state sees the bridge, the programs of the tunnel and of trunk0 both ways, nftables" \
    eval 'grep -q "^link br0$" <<<"$shown" && grep -Eq "^(filter|tcx) $tunnel egress " <<<"$shown" \
      && grep -Eq "^(filter|tcx) trunk0 ingress " <<<"$shown" && grep -Eq "^(filter|tcx) trunk0 egress " <<<"$shown" \
      && grep -q "^nft " <<<"$shown"'
}

# old_kernel <host> [<release>]: the host says it runs that kernel, Ubuntu
# 24.04's own 6.8 or the one given (/proc is the kernel's own: a file
# mounted over the one that tells the release). real_kernel <host> takes
# that back.
OLD_RELEASE=6.8.0-163-generic
OLDER_RELEASE=6.1.0-28-amd64
old_kernel() {
  local release="${2:-$OLD_RELEASE}"
  x "$1" "echo $release > /run/old-osrelease && mount --bind /run/old-osrelease /proc/sys/kernel/osrelease \
    && [ \"\$(cat /proc/sys/kernel/osrelease)\" = $release ]"
}
real_kernel() { x "$1" "umount /proc/sys/kernel/osrelease && rm /run/old-osrelease"; }
# service_of <host>: which daemon runs there and since when, the restarts of
# systemd, the state of the package.
service_of() {
  x "$1" "systemctl show -p MainPID,NRestarts,ActiveState,ActiveEnterTimestampMonotonic wanderland
    dpkg-query -W -f '\${Version} \${Status}\n' wanderlan"
}
# refused <what> <host> <text> [<other package>]: apt-get does not install
# this version there: it fails, says <text>, and the daemon, its package and
# its service are as before ($service).
refused() {
  local what="$1" host="$2" out
  if out=$(x "$host" "DEBIAN_FRONTEND=noninteractive apt-get -y -q install $DEBS/wanderlan.deb ${4:-} </dev/null 2>&1"); then
    fail "$what: apt-get installed it"
  else
    pass "$what: apt-get fails"
  fi
  while read -r text; do
    if grep -qF -- "$text" <<<"$out"; then
      pass "it says: $text"
    else
      fail "it does not say: $text"
      tail -n 30 <<<"$out" | sed 's/^/          /'
    fi
  done <<<"$3"
  check "$host: the same daemon runs on, not restarted, the package as before" \
    test "$(service_of "$host")" = "$service"
}

begin "Update from the previous version ($prev_ver) and downgrade back"
# The mapping, the split and the breakout are set with this version, before
# the downgrade: its network takes only signed changes and $prev_ver signs
# none, so after the update beta would refuse a change alpha made with
# $prev_ver (as one from anyone). A version and the one before may speak
# different protocols (every site of a network is updated together): both
# boxes change their version, beta is the one whose leftovers are checked.
# $prev_ver reads no network with an encrypted tunnel: as the CHANGELOG
# says, every tunnel is made plain before the downgrade, and encrypted
# again after the last update.
check "alpha makes every tunnel plain before the downgrade" x alpha "wanderlan encrypt --all off --confirm"
wait_for 60 "beta's tunnel to alpha is plain (VXLAN, no WireGuard)" \
  eval '[ "$(encrypted_of beta alpha)" = false ] && [ "$(mode_of beta alpha)" != wg ]'
x c-alpha "ip link add link trunk0 name trunk0.30 type vlan id 30 && ip addr add 10.30.0.1/24 dev trunk0.30 && ip link set trunk0.30 up"
x c-beta "ip link add link trunk0 name trunk0.130 type vlan id 130 && ip addr add 10.30.0.2/24 dev trunk0.130 && ip link set trunk0.130 up"
check "alpha maps VLAN 30 to 130 at beta" x alpha "wanderlan map add beta 30 130 --confirm"
# Tried again for a while: the change of alpha may still wait for its
# confirmation at beta.
wait_for 30 "beta: fragments inside" x beta "wanderlan settings fragments inside --confirm"
x beta "ip route replace default via 10.8.0.254"
check "alpha lets beta break out VLAN 20" x alpha "wanderlan breakout beta 20 on --confirm"
wait_for 60 "beta ($new_ver): the mapping on trunk0 both ways, the split on its tunnel, the breakout" features
wait_for 30 "beta took alpha's network over (confirmed)" synced

# Versions before 1.5.0 do not read the settings of the strict breakout
# check, nor the box interfaces. A box that goes back to one with them has no
# network, so nothing breaks out unchecked, and its journal names the
# settings. From 1.5.0 on a version reads both: a box that goes back to it
# runs the check strict and keeps its address. Once they are taken back (what
# docs/installation.md says to do before a downgrade to 1.4.0 or older) the
# files have none of them. Beta has both in one VLAN meanwhile.
prev_is() { x beta "dpkg --compare-versions '$prev_ver' $1 $2"; }
prev_strict=no
if prev_is ge 1.5.0~; then prev_strict=yes; fi
strict() { x alpha "wanderlan breakout beta 20 on --check firewall --check-mode strict --check-gateway 10.20.0.1 --check-outage 300 --confirm 2>&1"; }
paced() { x beta "wanderlan status --json | jq -e '.breakout[0].ready and .breakout[0].check.check_mode == \"$1\"'"; }
new_keys() { x "$1" "grep -Eq 'check_(mode|gateway|outage)|interfaces|lanes_min|user_guard|fast_stop|relay_fresh_start|spanning_tree' /etc/wanderlan/network.toml /etc/wanderlan/local.toml"; }
# beta_20: state, MAC and address of beta's box interface.
beta_20() { x beta "wanderlan status --json" | jq -c '.box_interfaces[0] | [.state, .mac, .addresses[0].address]'; }
beta_there() { [[ "$(beta_20)" = '["ok",'* ]] && x c-beta "ping -c 1 -W 1 10.20.0.201"; }
# beta_open: beta's strict check is ready, its gateway answers, and it is not
# closed for new connections. (Without the gateway: for some seconds after a
# start it is not closed whether one answers or not.)
beta_open() { x beta "wanderlan status --json | jq -e '.breakout[0] | .ready and .check.check_mode == \"strict\" and .check.gateways[0].mac != null and .check.closed == null'"; }
# beta_check: the mode, the outage and the gateways of beta's check.
beta_check() { x beta "wanderlan status --json" | jq -c '.breakout[0].check | [.check_mode, .outage_secs, .gateways]'; }
# nothing_out: beta, whose $prev_ver takes no network with a setting it does
# not know, breaks out nothing unchecked.
nothing_out() {
  wait_for 30 "beta ($prev_ver) has no network" eval '[ "$(state beta)" = unconfigured ]'
  check "beta ($prev_ver) breaks out nothing" \
    x beta "! ip link show wlbo20 2>/dev/null && ! nft list table inet wanderlan-breakout 2>/dev/null"
  check "and nothing of the box interface or of strict mode is left" \
    x beta "! ip link show wlh20 2>/dev/null && ! nft list tables | grep -Eq 'wanderlan-(box|strict)' && ! ip rule show | grep -Eq 'proto (87|89)'"
}
# strict_again: beta is updated, with the strict check and the box interface.
strict_again() {
  apt_get "beta: apt-get updates to $new_ver" beta install "$DEBS/wanderlan.deb"
  wait_for 30 "beta runs $new_ver" runs beta "$new_ver"
  wait_for 60 "beta ($new_ver) runs it strict again" paced strict
  wait_for 30 "and has its address again" beta_there
  check "with the MAC it had ($box_was)" test "$(beta_20)" = "$box_was"
}
check "alpha sets the breakout check of beta to strict" strict
wait_for 60 "beta runs it strict" paced strict
check "beta sets it for itself too" \
  x beta "wanderlan settings breakout-check-mode strict --confirm && wanderlan settings breakout-check-outage 60 --confirm"
check "and gets an address of its own in VLAN 20" \
  x beta "wanderlan interface add 20 --ipv4 10.20.0.201/24 --confirm"
wait_for 30 "the client behind beta reaches it there, beside the strict check" beta_there
check "the breakout is still strict and open" \
  x beta "wanderlan status --json | jq -e '.breakout[0].check | .check_mode == \"strict\" and .closed == null'"
box_was=$(beta_20)
wait_for 30 "beta knows the gateway that decides" beta_open
check_was=$(beta_check)
wait_for 30 "beta has alpha's network in effect" synced
cursor=$(journal_cursor beta)
apt_get "beta: apt-get installs $prev_ver with the strict check and a box interface set" \
  beta install --allow-downgrades "$DEBS/prev.deb"
if prev_is lt 1.5.3~; then
  check "beta: no pause is left that $prev_ver would not end" \
    x beta "! nft list table inet wanderlan-pause 2>/dev/null && [ ! -e /run/wanderlan/no-pause ]"
fi
if [ "$prev_strict" = yes ]; then
  wait_for 30 "beta runs $prev_ver with them" runs beta "$prev_ver"
  wait_for 60 "beta ($prev_ver) runs the check strict, and the breakout is open" beta_open
  check "the breakout and strict mode are in place" \
    x beta "ip link show wlbo20 && nft list table inet wanderlan-breakout && nft list tables | grep -q wanderlan-strict"
  wait_for 30 "the client behind beta reaches it at its address in VLAN 20" beta_there
  check "with the MAC it had under $new_ver ($box_was)" test "$(beta_20)" = "$box_was"
  wait_for 30 "and the check as it was ($check_was)" eval '[ "$(beta_check)" = "$check_was" ]'
  check "beta ($prev_ver) names no setting it does not know" \
    eval 'said=$(journal_since beta "$cursor") && [ -n "$said" ] && ! grep "unknown field" <<<"$said"'
else
  wait_for 30 "beta ($prev_ver) names a setting it does not know" \
    eval 'journal_since beta "$cursor" | grep -Eq "network.toml.*unknown field .check_(mode|gateway|outage)"'
  check "and one of its own ($(journal_since beta "$cursor" | grep -Eo 'local.toml.*unknown field [^,]*' | head -n 1))" \
    eval 'journal_since beta "$cursor" | grep -Eq "local.toml.*unknown field .(breakout_check_mode|breakout_check_outage|interfaces)"'
  nothing_out
fi
strict_again
# The same where the daemon was stopped before: the pause that the stop left
# goes with this version, not up to a minute later.
if prev_is lt 1.5.3~; then
  wait_for 30 "beta: the breakout is there again" beta_open
  x beta "systemctl stop wanderland"
  check "beta stopped: the pause of its breakout stands" \
    x beta "nft list table inet wanderlan-pause | grep -q 'ct mark'"
  apt_get "beta: apt-get installs $prev_ver after the stop" \
    beta install --allow-downgrades "$DEBS/prev.deb"
  check "beta: that pause is gone too, with the unit that waited for its end" \
    x beta "! nft list table inet wanderlan-pause 2>/dev/null && ! pgrep -af '[w]anderland --end-pause'"
  wait_for 30 "beta runs $prev_ver after it" runs beta "$prev_ver"
  strict_again
fi
# A local setting that $prev_ver does not know yet: with it that version has
# no network. (For a later version: a setting that came after it.)
newer=""
if [ "$prev_strict" = yes ]; then
  if prev_is lt 1.5.1~; then newer="lanes-min 3"; elif prev_is lt 1.5.2~; then newer="user-guard off"
  elif prev_is lt 1.5.4~; then newer="fast-stop off"
  elif prev_is lt 1.5.5~; then newer="relay-fresh-start off"; fi
fi
if [ -n "$newer" ]; then
  newer_key=${newer% *}
  check "beta sets $newer, which $prev_ver does not know" x beta "wanderlan settings $newer --confirm"
  cursor=$(journal_cursor beta)
  apt_get "beta: apt-get installs $prev_ver with that set" \
    beta install --allow-downgrades "$DEBS/prev.deb"
  wait_for 30 "beta ($prev_ver) names the setting" \
    eval 'journal_since beta "$cursor" | grep -Eq "local.toml.*unknown field .${newer_key//-/_}"'
  nothing_out
  strict_again
  check "beta takes it back" x beta "wanderlan settings $newer_key default --confirm"
fi
check "beta gives the address up" x beta "wanderlan interface remove 20 --confirm"
check "beta takes its own settings back" \
  x beta "wanderlan settings breakout-check-mode default --confirm && wanderlan settings breakout-check-outage default --confirm"
check "alpha takes the check back" \
  x alpha "wanderlan breakout beta 20 on --check off --check-mode fast --check-gateway none --check-outage default --confirm"
wait_for 30 "beta took that over (confirmed)" synced
check "no file of the two has a setting of these any more" eval '! new_keys alpha && ! new_keys beta'

# A client of a version before 1.5.0: its server does not set strict for it.
# Where a file says it all the same, the client goes on with the network it
# has, and the server says that it runs without the check. A client of 1.5.0
# or later runs it strict.
apt_get "beta: apt-get installs the previous version $prev_ver over $new_ver" \
  beta install --allow-downgrades "$DEBS/prev.deb"
wait_for 30 "beta runs $prev_ver" runs beta "$prev_ver"
wait_for 60 "alpha knows that beta runs $prev_ver" \
  x alpha "wanderlan status --json | jq -e '.peers[] | select(.name == \"beta\") | .version | startswith(\"$prev_ver\")'"
outage=""
if [ "$prev_strict" = yes ]; then
  outage="--check-outage default"
  check "alpha sets strict for it" strict
  wait_for 60 "beta took alpha's network over (confirmed)" synced
  wait_for 60 "beta ($prev_ver) runs it strict, and the breakout is open" beta_open
  # (Beta tells alpha what its breakouts do every 10 s.)
  wait_for 60 "alpha shows it strict, and does not say that beta runs without the check" \
    x alpha "wanderlan status --json | jq -e '.client_breakouts[] | select(.site == \"beta\") | .breakouts[0] | .check.check_mode == \"strict\" and ((.notes // []) | any(contains(\"without the check\")) | not)'"
  wait_for 30 "beta ($prev_ver): the mapping, the split and the breakout are in place" features
else
  check "alpha does not set strict for it and says why" \
    eval '! out=$(strict) && grep -q "beta runs $prev_ver" <<<"$out"'
  x alpha "sed -i 's/^breakout = { 20 = {.*} }\$/breakout = { 20 = { check = \"firewall\", check_mode = \"strict\", check_gateway = \"10.20.0.1\" } }/' /etc/wanderlan/network.toml
         grep -q check_mode /etc/wanderlan/network.toml && systemctl reload wanderland"
  wait_for 90 "a file of alpha says strict: alpha says that beta runs without the check" \
    x alpha "wanderlan breakout | grep -q 'runs without the check: $prev_ver does not know strict'"
fi
check "beta goes on with the breakout it has" features
check "alpha takes it back" \
  x alpha "wanderlan breakout beta 20 on --check off --check-mode fast --check-gateway none $outage --confirm"
wait_for 60 "beta took alpha's network over (confirmed)" synced
apt_get "alpha: apt-get installs the previous version $prev_ver over $new_ver" \
  alpha install --allow-downgrades "$DEBS/prev.deb"
for s in alpha beta; do
  wait_for 30 "$s runs $prev_ver" runs "$s" "$prev_ver"
done
# (The previous version may still test its tunnel after its start: it then
# makes it anew.)
wait_for 60 "VLAN 20 works with $prev_ver at both ends" ping_ok
wait_for 60 "beta ($prev_ver): the mapping on trunk0 both ways, the split on its tunnel, the breakout" features
works "with $prev_ver"
before=$(settled beta --bpf)
check "beta ($prev_ver) uses BPF programs ($(grep -c '^prog' <<<"$before")), the kernel lists them as wanderlan's" \
  eval 'grep -q "^prog" <<<"$before" && listed beta "$before"'

# On a kernel before 6.12 the update stops before it touches anything. (The
# postinst of a version up to 1.3.31 restarts the daemon after an update that
# stopped, and the preinst keeps it from that.) A ping goes through the
# tunnel all the while. First a kernel before 6.6, whose last version is
# another one, then one from 6.6 on.
service=$(service_of beta)
x c-alpha "rm -f /tmp/refused.txt; timeout -s INT 300 ping -i 0.05 10.20.0.2 > /tmp/refused.txt" &
pinging=$!
for old in "$OLDER_RELEASE 1.3.31" "$OLD_RELEASE 1.5.3"; do
  read -r release last <<<"$old"
  check "beta says it runs Linux $release" old_kernel beta "$release"
  says="wanderlan $new_ver needs Linux 6.12 or later, and this box runs $release.
It was not updated: wanderlan $prev_ver stays, its daemon and its tunnels go on.
sudo apt --fix-broken install
For new versions: install a newer kernel, reboot the box and run
wanderlan $last is the last version for it.
sudo apt-mark hold wanderlan"
  # (Not where that is the version on the box.)
  [ "$prev_ver" = "$last" ] || says+=$'\n'"sudo apt install wanderlan=$last"
  for try in 1 2; do
    refused "beta, kernel $release, try $try" beta "$says"
  done
  [ "$release" = "$OLD_RELEASE" ] || check "beta says its own kernel again" real_kernel beta
done
x beta "mkdir -p /lib/modules/6.12.9+bpo-amd64 && touch /lib/modules/6.12.9+bpo-amd64/modules.builtin"
refused "beta, kernel $OLD_RELEASE, a newer one installed but not booted" beta \
  "Linux 6.12.9+bpo-amd64 is on the box already, but not running: then reboot the box"
x beta "rm -r /lib/modules/6.12.9+bpo-amd64"
# APT stops after the error: another package of the same run stays unpacked
# (a new kernel without its initramfs, say). What the message says sets it up
# and leaves wanderlan alone.
x beta "mkdir -p /tmp/other/DEBIAN && printf 'Package: wl-other\nVersion: 1\nArchitecture: all\nMaintainer: test <test@example.org>\nDescription: another package of the same update\n' \
  > /tmp/other/DEBIAN/control && dpkg-deb -b /tmp/other /tmp/wl-other.deb"
refused "beta, kernel $OLD_RELEASE, with another package in the same run" beta "sudo apt --fix-broken install" /tmp/wl-other.deb
other() { x beta "dpkg-query -W -f '\${db:Status-Status}' wl-other"; }
check "the other package is unpacked, not set up" test "$(other)" = unpacked
apt_get "beta: apt-get --fix-broken install" beta --fix-broken install
check "the other package is set up" test "$(other)" = installed
check "beta: the same daemon runs on after that, the package as before" test "$(service_of beta)" = "$service"
x beta "dpkg -P wl-other"
check "beta: dpkg finds nothing half done" eval '[ -z "$(x beta "dpkg --audit")" ]'
check "beta: the line that keeps the daemon running is in its postinst once" \
  test "$(x beta "grep -cxF 'if [ \"\$1\" = \"abort-upgrade\" ]; then exit 0; fi' \$(dpkg-query --control-path wanderlan postinst)")" = 1
x c-alpha "pkill -INT -x ping"
wait "$pinging"
lost=$(x c-alpha "tail -n 2 /tmp/refused.txt")
check "the ping through the tunnel went on during the refused updates ($(head -n 1 <<<"$lost"))" \
  eval 'awk "/packet loss/ {for (i = 1; i <= NF; i++) if (\$i ~ /%/) {sub(/%/, \"\", \$i); exit !(\$i <= 2)}}" <<<"$lost"'
check "beta says its own kernel again" real_kernel beta

cursor=$(journal_cursor beta)
apt_get "beta: apt-get updates to $new_ver" beta install "$DEBS/wanderlan.deb"
apt_get "alpha: apt-get updates to $new_ver" alpha install "$DEBS/wanderlan.deb"
wait_for 30 "beta runs $new_ver" runs beta "$new_ver"
wait_for 30 "alpha runs $new_ver" runs alpha "$new_ver"
after_change update
check "beta: its tunnel to alpha stayed plain over the update (tunnels of before stay plain)" \
  test "$(encrypted_of beta alpha)" = false
# $prev_ver clamped the MSS in nftables (table bridge wanderlan); now the
# program of the tunnel does, and that table is gone. Its breakout sent the
# frames to the router by the table bridge wanderlan-breakout; now the
# program of trunk0 does.
wait_for 30 "beta: no table bridge wanderlan any more, the program of its tunnel to alpha clamps (mss=)" \
  x beta "! nft list table bridge wanderlan 2>/dev/null && wl-hooks \$(tun alpha) egress | grep -qE ' mss=[0-9]+/[0-9]+( |$)'"
wait_for 30 "beta: no table bridge wanderlan-breakout any more, the program of trunk0 sends VLAN 20 to its router" \
  x beta "! nft list table bridge wanderlan-breakout 2>/dev/null && wl-hooks trunk0 ingress | grep -q ' bo=20'"
# $prev_ver hung them on filters of cls_bpf (its cleanup removed them),
# $new_ver on TCX links.
check "beta ($new_ver): the programs on TCX links, no filter of wanderlan left" \
  x beta "wl-hooks --attach trunk0 ingress | grep -q '^tcx ' && ! tc filter show dev trunk0 ingress | grep -q ' wl '"
state=$(settled beta)
show_state beta "$state" "what of wanderlan is on beta after the update"
as_fresh "beta: the update left exactly what a fresh start of $new_ver builds" beta "$state"
works "after a restart"

before=$(x beta "wl-state --bpf")
cursor=$(journal_cursor beta)
apt_get "beta: apt-get downgrades to $prev_ver" beta install --allow-downgrades "$DEBS/prev.deb"
apt_get "alpha: apt-get downgrades to $prev_ver" alpha install --allow-downgrades "$DEBS/prev.deb"
wait_for 30 "beta runs $prev_ver again" runs beta "$prev_ver"
wait_for 30 "alpha runs $prev_ver again" runs alpha "$prev_ver"
after_change downgrade
state=$(settled beta)
show_state beta "$state" "what of wanderlan is on beta after the downgrade"
as_fresh "beta: the downgrade left exactly what a fresh start of $prev_ver builds" beta "$state"
works "after a restart"

before=$(x beta "wl-state --bpf")
cursor=$(journal_cursor beta)
apt_get "beta: apt-get updates to $new_ver again" beta install "$DEBS/wanderlan.deb"
apt_get "alpha: apt-get updates to $new_ver again" alpha install "$DEBS/wanderlan.deb"
wait_for 30 "beta runs $new_ver again" runs beta "$new_ver"
wait_for 30 "alpha runs $new_ver again" runs alpha "$new_ver"
after_change update
check "alpha encrypts every tunnel again" x alpha "wanderlan encrypt --all on --confirm"
wait_for 60 "the tunnel runs through WireGuard at both ends again" \
  eval '[ "$(mode_of alpha beta) $(mode_of beta alpha)" = "wg wg" ]'
works "encrypted again"
healthy

begin "kill -9 without a restart, and a stop: the cleanup alone leaves nothing"
dropin=/run/systemd/system/wanderland.service.d
check "beta: the connections of its breakout outlive the end for 5 s" x beta "wanderlan settings breakout-keep 5 --confirm"
x beta "mkdir -p $dropin && printf '[Service]\nRestart=no\n' > $dropin/no-restart.conf && systemctl daemon-reload"
x beta "kill -KILL \$(systemctl show -p MainPID --value wanderland)"
wait_for 30 "beta: the daemon is dead and its cleanup ran (ExecStopPost)" x beta "systemctl is-failed -q wanderland"
check "beta: a table that drops the packets of its connections stands after a crash too" \
  x beta "nft list table inet wanderlan-pause | grep -q 'ct mark'"
wait_for 15 "beta: and goes" pause_over beta
nothing_left "beta killed: nothing of wanderlan left (mapping, split and breakout were on)" beta alpha
x beta "rm -r $dropin && systemctl daemon-reload && systemctl start wanderland"
wait_for 60 "beta started again: the mapping, the split and the breakout are in place" features
works "after the start"
x beta "systemctl stop wanderland"
wait_for 15 "beta: the pause of its breakout is over" pause_over beta
nothing_left "beta stopped: nothing of wanderlan left (mapping, split and breakout were on)" beta alpha
x beta "systemctl start wanderland"
wait_for 60 "beta started again: the mapping, the split and the breakout are in place" features
works "after the start"
check "beta: the default again" x beta "wanderlan settings breakout-keep default --confirm"
# The mapping and the split stay for the rest: beta keeps BPF programs while
# alpha is checked.
check "alpha takes the breakout of beta back" x alpha "wanderlan breakout beta 20 off --confirm"
x beta "ip route del default via 10.8.0.254"
wait_for 30 "VLAN 20 works" ping_ok
healthy

begin "The pins of the guard: there with the tunnels, and gone after them"
guarded="bind4 bind6 connect4 connect6 sendmsg4 sendmsg6"
# guard_holds <box>: another user gets EPERM for an inner address.
guard_holds() { x "$1" "setpriv --reuid nobody --clear-groups bash -c ': >/dev/udp/240.0.0.9/9' 2>&1 | grep -q 'not permitted'"; }
check "beta: they are there" test "$(guard_pins beta)" = "$guarded"
check "beta: the guard holds" guard_holds beta
# A run without the cleanup before and after it.
x beta "mkdir -p $dropin && printf '[Service]\nRestart=no\nExecStopPost=\nExecStartPre=\nExecStartPre=-+/bin/mkdir -p -m 0700 /sys/fs/bpf/wanderlan\n' > $dropin/no-cleanup.conf && systemctl daemon-reload"
x beta "kill -KILL \$(systemctl show -p MainPID --value wanderland)"
wait_for 10 "beta: the daemon is dead" x beta "systemctl is-failed -q wanderland"
check "beta: its tunnels and the guard are there" \
  eval '[ -n "$(x beta "ip -o link show type vxlan")" ] && [ "$(guard_pins beta)" = "$guarded" ] && guard_holds beta'
x beta "systemctl start wanderland"
wait_for 30 "beta: the next daemon is up on what is there" ping_ok
check "beta: its guard took the place of the one before" \
  eval '[ "$(guard_pins beta)" = "$guarded" ] && guard_holds beta'
expect_none "beta: and nothing is left of that one in the kernel" bpf_orphans alpha beta
x beta "rm -r $dropin && systemctl daemon-reload && systemctl stop wanderland"
wait_for 70 "beta: the pause of its breakout is over" pause_over beta
nothing_left "beta stopped: nothing of wanderlan left" beta alpha
x beta "systemctl start wanderland"
wait_for 30 "VLAN 20 works" ping_ok
healthy

begin "A crash: the cleanup removes what is left, the restart builds it anew"
dead=$(x alpha "wl-state --bpf")
before=$(br0_index)
cursor=$(journal_cursor alpha)
failures_before=$(failures)
# systemd's debug messages show what became of ExecStopPost.
x alpha "systemd-analyze log-level debug"
x alpha "systemctl kill -s KILL wanderland"
RESTARTS[alpha]=1
wait_for 20 "systemd restarted wanderland" \
  x alpha "systemctl is-active wanderland | grep -qx active && wanderlan status --json | jq -e '.state == \"running\"'"
wait_for 10 "the cleanup after the crash removed the interfaces of the dead daemon" \
  eval 'journal_since alpha "$cursor" | grep "Cleanup: .* changes undone" >/dev/null'
wait_for 30 "the new daemon built br0 anew" eval '[ -n "$(br0_index)" ] && [ "$(br0_index)" != "'"$before"'" ]'
x alpha "systemd-analyze log-level info"
# Which hook cleaned up: ExecStopPost, or (where the kernel killed it at
# once) the ExecStartPre of the restart.
hooks=$(x alpha "journalctl -b --no-pager -o cat --after-cursor='$cursor' UNIT=wanderland.service \
  | grep -E 'Control process exited|stop-post|start-pre' | grep -v 'Got notification'")
echo "  info  the hooks after the kill:"
sed 's/^/          /' <<<"$hooks"
annotate "hooks after the kill" "$hooks" notice
if [ "$(failures)" -gt "$failures_before" ]; then
  report=$(
    echo "--- journal of alpha since the kill (all units, without debug messages)"
    x alpha "journalctl -b -p info --no-pager -o short-monotonic --after-cursor='$cursor' | grep -v 'modprobe: WARNING'"
    echo "--- links of alpha"
    x alpha "ip -br link"
    echo "--- nftables tables of alpha"
    x alpha "nft list tables"
  )
  printf '%s\n' "$report"
  annotate "crash cleanup" "$report"
fi
wait_for 30 "VLAN 20 works" ping_ok
check "none of the $(grep -c . <<<"$dead") BPF programs and maps of the dead daemon is left" gone alpha "$dead"
expect_none "no BPF program or map of wanderlan that neither host uses" bpf_orphans alpha beta
healthy

begin "systemctl restart and stop/start"
x alpha "systemctl restart wanderland"
RESTARTS[alpha]=0 # an explicit start resets systemd's counter
wait_for 20 "alpha runs again after a restart" x alpha "wanderlan status --json | jq -e '.state == \"running\"'"
wait_for 30 "VLAN 20 works after the restart" ping_ok
x alpha "systemctl stop wanderland"
nothing_left "stopping removes everything: interfaces, tc, nftables, BPF, socket" alpha beta
x alpha "systemctl start wanderland"
wait_for 20 "alpha runs again after a start" x alpha "wanderlan status --json | jq -e '.state == \"running\"'"
wait_for 30 "VLAN 20 works after the start" ping_ok
healthy

begin "A kernel too old under this version (an old one booted again): the daemon does not start and says why"
check "alpha says it runs Linux $OLD_RELEASE" old_kernel alpha
cursor=$(journal_cursor alpha)
# (A simple service: systemctl does not wait for the daemon's end.)
x alpha "systemctl restart wanderland"
ended() {
  x alpha "systemctl show -p ActiveState,ExecMainStatus,NRestarts wanderland | sort | tr '\n' ' '" |
    grep -qx "ActiveState=failed ExecMainStatus=78 NRestarts=0 "
}
wait_for 20 "the service failed with the exit code of a kernel too old (78)" ended
why="wanderlan needs Linux 6.12 or later, this box runs $OLD_RELEASE"
check "its journal says why" \
  eval 'journal_since alpha "$cursor" | grep -F "wanderland does not start: $why" >/dev/null'
out=$(x alpha "wanderlan status" 2>&1) && fail "wanderlan status ends with 0"
expect_output "wanderlan status says why" "the wanderlan daemon is not running: $why" "$out"
out=$(x alpha "wanderlan kernel" 2>&1) && fail "wanderlan kernel ends with 0"
expect_output "wanderlan kernel says why" "$why" "$out"
out=$(x alpha "wanderlan check" 2>&1)
expect_output "wanderlan check is critical and says why" "^CRITICAL.*$why" "$out"
nothing_left "nothing of wanderlan is left on alpha" alpha beta
# (RestartSec is 2 s.)
sleep 5
check "systemd does not start it again" ended
check "alpha says its own kernel again" real_kernel alpha
x alpha "systemctl start wanderland"
wait_for 20 "alpha runs again" x alpha "wanderlan status --json | jq -e '.state == \"running\"'"
wait_for 30 "VLAN 20 works again" ping_ok
healthy

begin "An update restarts the daemon"
pid=$(x alpha "systemctl show -p MainPID --value wanderland")
x alpha "dpkg -i /var/cache/wanderlan-test/wanderlan.deb >/dev/null 2>&1"
RESTARTS[alpha]=0
wait_for 20 "a new daemon runs after the update" \
  x alpha "[ \"\$(systemctl show -p MainPID --value wanderland)\" != '$pid' ] && wanderlan status --json | jq -e '.state == \"running\"'"
check "the old one removed everything first" \
  x alpha "journalctl -u wanderland -b --no-pager -o cat | grep -q 'Stopping; removing everything wanderlan created'"
wait_for 30 "VLAN 20 works after the update" ping_ok
healthy

begin "Removing the package removes everything, installing it again brings it back"
x alpha "dpkg -r wanderlan >/dev/null 2>&1"
check "the package is removed" x alpha "! test -x /usr/bin/wanderland"
nothing_left "nothing of wanderlan is left" alpha beta
check "the configuration is kept" x alpha "site-entry alpha | grep -q '^address = '"
x alpha "dpkg -i /var/cache/wanderlan-test/wanderlan.deb >/dev/null 2>&1"
wait_for 20 "alpha runs again with its configuration" \
  x alpha "systemctl is-active wanderland | grep -qx active && wanderlan status --json | jq -e '.state == \"running\"'"
wait_for 30 "VLAN 20 works again" ping_ok
healthy

begin "apt-get remove (not purge) on beta, with its mapping and split on; then alpha stops too"
check "beta still has its BPF programs" x beta "wl-state --bpf | grep -q '^prog'"
apt_get "beta: apt-get remove wanderlan" beta remove wanderlan
check "beta: the package is removed" x beta "! test -x /usr/bin/wanderland"
check "beta: no unit of wanderlan counts as failed" x beta "! systemctl list-units --all --state=failed --plain --no-legend | grep wanderland"
nothing_left "beta: nothing of wanderlan is left" beta alpha
check "beta: the configuration is kept" x beta "grep -q '^self' /etc/wanderlan/local.toml"
x alpha "systemctl stop wanderland"
nothing_left "alpha stopped too: nothing of wanderlan on alpha nor in the kernel" alpha

echo
if [ -s "$failed" ]; then
  echo "systemd test: $(failures) checks FAILED"
  exit 1
fi
echo "systemd test: all checks passed"
