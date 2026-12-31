# shellcheck shell=bash
# A first configuration that cannot be applied (the setup, the files, a
# network besides another one, a join): what it built goes again, what the
# other networks of the box have stays, and the answer says so; and a later
# change that cannot be applied. And one with a breakout check that is rolled
# back. Leaves site1, site2 and site3 as they were, not configured.
#
# It fails because of nft: one before the real one in the path that does not
# write the guard of the encrypted tunnels. The reconcile goes on with the
# rest then and ends with the error, the bridge and the tunnels in place.

# nft_refuses <site> [all|late]: nft writes nothing there from now on (`all`:
# nor does it read; `late`: it takes 5 s to refuse).
nft_refuses() {
  local writes='-f' first=
  [ "${2:-}" = all ] && writes='*'
  [ "${2:-}" = late ] && first='sleep 5;'
  put "$1" /usr/local/sbin/nft <<EOF
#!/bin/sh
case "\$1" in
  $writes) cat >/dev/null; $first echo "refused by the test" >&2; exit 1 ;;
esac
exec /usr/sbin/nft "\$@"
EOF
  x "$1" "chmod +x /usr/local/sbin/nft"
}

nft_works() { x "$1" "rm -f /usr/local/sbin/nft"; }

# nft_slow <site>: nft takes 3 s longer for all it writes there.
nft_slow() {
  put "$1" /usr/local/sbin/nft <<'EOF'
#!/bin/sh
[ "$1" != -f ] || sleep 3
exec /usr/sbin/nft "$@"
EOF
  x "$1" "chmod +x /usr/local/sbin/nft"
}

# first_network <vlans>: a network of site1 and site3 with an encrypted
# tunnel. site3 does not run; it has an identity (without one there is no
# tunnel to it yet).
first_network() {
  local id3="YeWr6CBY3LsKwD4DLOsL/LX5AT0Fc0ICaFOYuETS1DQ="
  printf '[network]\nrevision = 1\nvlans = "%s"\ncommit_timeout = "10s"\n' "$1"
  printf '\n[site.site1]\naddress = "%s"\nencrypted_tunnels = ["%s"]\n' "${ADDR[site1]}" "$id3"
  printf '\n[site."%s"]\nname = "site3"\naddress = "%s"\n' "$id3" "${ADDR[site3]}"
}

# bare <site>: nothing of wanderlan is on the box.
bare() {
  x "$1" "! ip link show br0 2>/dev/null && [ -z \"\$(ip -o link show | grep -E ' (vx|v[a-wyz0-9][a-z2-7]{13}|wlg)')\" ] \
    && ip -j link show trunk0 | jq -e '.[0].master == null' \
    && [ -z \"\$(tc filter show dev trunk0 ingress; tc filter show dev trunk0 egress)\" ] \
    && ! /usr/sbin/nft list table ip wanderlan 2>/dev/null"
}

# unbuilt <site> <what>: what a first configuration left there (nothing).
unbuilt() {
  check "$1: nothing of $2 is left, trunk0 is out of br0" bare "$1"
  check "$1 is not configured" x "$1" "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
  check "$1 keeps no name of a network" x "$1" "[ ! -e /var/lib/wanderlan/network-names ]"
}

# not_applied <what> <output> [<how it ends>]: the output of a command that
# applies a first configuration says that it could not be applied, and that
# what it had built is gone again.
not_applied() {
  local ends="${3:-what it had built was removed again}"
  if grep -q 'cannot apply the configuration: .*refused by the test' <<<"$2" &&
    grep -q "$ends" <<<"$2" && ! grep -q 'previous state' <<<"$2"; then
    pass "$1 is refused, and the answer says what became of it"
  else
    fail "$1: unexpected output: $(tail -n 4 <<<"$2")"
  fi
}

begin "First configuration: one that cannot be applied leaves nothing behind"

first_network 10-50 >"$RUN_DIR/network-first.toml"
x site1 "wl-daemon start"
wait_for 30 "site1 runs, not configured" \
  x site1 "wanderlan status --json | jq -e '.state == \"unconfigured\"'"

put site1 /tmp/first.toml <"$RUN_DIR/network-first.toml"
printf 'self = "site1"\ntrunk = "trunk0"\n' | put site1 /tmp/first-local.toml
first="wanderlan apply --network /tmp/first.toml --local /tmp/first-local.toml"
nft_refuses site1
mark=$(daemon_log_lines site1)
not_applied "the configuration" "$(x site1 "$first" 2>&1)"
check "site1 had built the bridge and the tunnel to site3" \
  eval 'built=$(daemon_log_since site1 "$mark") && grep -q "Creating bridge br0" <<<"$built" && grep -q "Creating VXLAN tunnel .* to site \"site3\"" <<<"$built"'
unbuilt site1 "the configuration"

# From the files: they go aside, the templates come back.
configure site1 "$RUN_DIR/network-first.toml"
not_applied "the configuration of the files" "$(x site1 "wanderlan apply" 2>&1)"
unbuilt site1 "the configuration of the files"
check "the files are kept as *.rejected" \
  x site1 "grep -q site3 /etc/wanderlan/network.toml.rejected && grep -q '^self' /etc/wanderlan/local.toml.rejected"
check "the templates are back" \
  x site1 "[ -e /etc/wanderlan/network.toml ] && ! grep -q site3 /etc/wanderlan/network.toml && [ -e /etc/wanderlan/local.toml ] && ! grep -q '^self' /etc/wanderlan/local.toml"
check "no change of the files waits any more" x site1 "[ ! -e /var/lib/wanderlan/pending-files ]"

# The cleaning up cannot read nftables either: the answer does not say that
# all is gone.
nft_refuses site1 all
not_applied "the configuration" "$(x site1 "$first" 2>&1)" "removing what it had built failed too: .*refused by the test"
check "the log says it too" x site1 "wanderlan log | grep -q 'cleanup failed: .*refused by the test'"
nft_works site1
check "what it built is gone all the same" bare site1

begin "First configuration: one with a breakout check that is rolled back, or reset"

# Of site3, a client of site1, which does not run.
first_breakout() {
  local id1="YeWr6CBY3LsKwD4DLOsL/LX5AT0Fc0ICaFOYuETS1DQ="
  printf '[network]\nrevision = 1\nvlans = "44"\ncommit_timeout = "60s"\n'
  printf '\n[site."%s"]\nname = "site1"\naddress = "%s"\n' "$id1" "${ADDR[site1]}"
  printf '\n[site.site3]\naddress = "%s"\nserver = "%s"\n' "${ADDR[site3]}" "$id1"
  printf 'breakout = { 44 = { check = "firewall" } }\n'
}

# checked: site3 applies it from its files, and has the table of the check.
checked() {
  configure site3 "$RUN_DIR/network-breakout.toml"
  check "site3 applies a first configuration with the check" x site3 "wanderlan apply"
  wait_for 20 "the check has its table" x site3 "nft list table inet wanderlan-fwcheck"
  mark=$(daemon_log_lines site3)
}

# unchecked <after what>: the check ended, else it would miss its table
# within 30 s and write it again.
unchecked() {
  wait_for 10 "the check ended with $1" \
    eval 'daemon_log_plain site3 "$mark" | grep "Breakout check off" >/dev/null'
  check "its table is gone" x site3 "! nft list table inet wanderlan-fwcheck 2>/dev/null"
}

first_breakout >"$RUN_DIR/network-breakout.toml"
x site3 "wl-daemon start"
wait_for 30 "site3 runs, not configured" \
  x site3 "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
checked
check "site3 rolls it back, and says that it is not configured any more" \
  x site3 "wanderlan rollback | grep -q 'not configured any more'"
unchecked "the rollback"
unbuilt site3 "the configuration"
out=$(daemon_log_plain site3 "$mark")
if grep -q 'The first configuration was rolled back, this site is unconfigured again: rolled back on request' <<<"$out" &&
  grep -q 'The files of the first configuration are kept as \*.rejected' <<<"$out" &&
  ! grep -qE 'previous configuration|confirmed configuration files' <<<"$out"; then
  pass "the log says that there was none before"
else
  fail "unexpected log after the rollback: $out"
fi
checked
check "site3 confirms it" x site3 "wanderlan confirm"
check "site3 is reset" x site3 "wanderlan reset --yes"
unchecked "the reset"
x site3 "wl-daemon stop"
check "site3: nothing is left" bare site3

begin "First configuration: that of another network takes nothing from the first one"

check "site1 can be configured once nft works" x site1 "$first && wanderlan confirm"
wait_for 20 "site1 has its bridge and the tunnel to site3" \
  x site1 "[ \"\$(br-ports br0)\" = 'site3 trunk0' ]"
check "site1 adds network lab" x site1 "wanderlan networks add lab"
first_network 60-70 | put site1 /tmp/first-lab.toml
nft_refuses site1
not_applied "the configuration of lab" \
  "$(x site1 "wanderlan --net lab apply --network /tmp/first-lab.toml --local /tmp/first-local.toml" 2>&1)"
nft_works site1
check "lab is not configured" x site1 "wanderlan --net lab status --json | jq -e '.state == \"unconfigured\"'"
check "lab has no tunnel and no VLAN on trunk0, the default network has its own" \
  x site1 "[ \"\$(br-ports br0)\" = 'site3 trunk0' ]"
expect_vlans site1 trunk0 "10-50"
check "the default network has its rules in nftables" x site1 "nft list table ip wanderlan"
check "site1 removes lab" x site1 "wanderlan networks remove lab --yes"

begin "First configuration: a later change that cannot be applied goes back to it"

# Without the encrypted tunnel its guard would go from nftables.
x site1 "wanderlan export | grep -v '^encrypted_tunnels' >/tmp/plain.toml"
# Another tunnel port of site1 moves the guard to the inner port of the new
# one: the table is written also where nft does not read it. (Where nothing
# in it is wanted any more, a table that cannot be read stays as it is: the
# apply goes through, unless the daemon read it less than 5 s before.)
x site1 "wanderlan export | sed '/^address = \"${ADDR[site1]}\"/a tunnel_port = 51832' >/tmp/moved.toml"
check "the change moves the tunnel port of site1" x site1 "grep -c '^tunnel_port = 51832' /tmp/moved.toml | grep -qx 1"
taken_back() { # taken_back <file> <how it ends>: site1 takes the change back
  local out
  out=$(x site1 "wanderlan apply --network $1" 2>&1)
  if grep -q "cannot apply the configuration: .*refused by the test; $2" <<<"$out"; then
    pass "the change is refused: $2"
  else
    fail "unexpected output: $(tail -n 4 <<<"$out")"
  fi
}
nft_refuses site1
taken_back /tmp/plain.toml "the previous state was restored"
nft_refuses site1 all
# (After more than 5 s the daemon no longer takes the table from memory, as
# it read it last: the restore needs it, and cannot read it either.)
sleep 6
taken_back /tmp/moved.toml "restoring the previous state failed too"
nft_works site1
check "site1 has its encrypted tunnel still, at its port" \
  x site1 "wanderlan export | grep -q '^encrypted_tunnels' && ! wanderlan export | grep -q '^tunnel_port = 51832' \
    && ip link show type wireguard | grep -q wlg && [ \"\$(br-ports br0)\" = 'site3 trunk0' ]"
wait_eq 30 "site1 runs without an error" running jqs site1 .state

begin "First configuration: a join that cannot be applied leaves nothing behind"

x site2 "wl-daemon start"
wait_for 30 "site2 runs, not configured" \
  x site2 "wanderlan status --json | jq -e '.state == \"unconfigured\"'"
code=$(x site1 "wanderlan invite" | awk '$1 == "wanderlan" && $2 == "join" {print $4; exit}')
# (Its setup fails after 5 s, and it answers the probes of site1 meanwhile:
# site1 must wait until site2 says that it is set up.)
nft_refuses site2 late
mark=$(daemon_log_lines site2)
mark1=$(daemon_log_lines site1)
not_applied "the join" "$(x site2 "wanderlan join 10.100.1.10 $code" 2>&1)"
check "site2 had built the tunnel to site1" \
  eval 'built=$(daemon_log_since site2 "$mark") && grep -q "Creating bridge br0" <<<"$built" && grep -q "Creating VXLAN tunnel vx" <<<"$built"'
unbuilt site2 "the join"
nft_works site2
wait_for 45 "site1 takes the new site out again" \
  x site1 "wanderlan status --json | jq -e '.pending == null and ([.sites[].name] | index(\"site2\") | not)'"
check "site1 says that site2 answered at first, but could not be set up" \
  eval 'daemon_log_plain site1 "$mark1" | grep "answered this site.s probes at first, then no more: it could not be set up there" >/dev/null'

begin "First configuration: the inviting site restarts while the new one sets itself up"

# site1 forgets the join that waits: it knows nothing of site2 after its
# start, the code works again, and site2 hears no more of it.
nft_slow site2
x site2 "rm -f /tmp/join.out; { wanderlan join 10.100.1.10 $code; echo \"status \$?\"; } </dev/null >/tmp/join.out 2>&1 &"
wait_for 20 "site1 waits until site2 is set up" \
  x site1 "wanderlan status --json | jq -e '.pending != null'"
x site1 "wl-daemon restart"
wait_for 90 "the join of site2 ends" x site2 "grep -q '^status' /tmp/join.out"
check "it did not join" x site2 "! grep -q '^Done: ' /tmp/join.out && ! grep -qx 'status 0' /tmp/join.out"
unbuilt site2 "the join"
check "site1 does not know site2" \
  x site1 "wanderlan status --json | jq -e '.pending == null and ([.sites[].name] | index(\"site2\") | not)'"

begin "First configuration: a join whose setup takes its time counts once it is done"

# said_at <mark> <text>: when site1 logged it, in seconds (none: 0).
said_at() {
  local at
  at=$(daemon_log_plain site1 "$1" | awk -v text="$2" 'index($0, text) {at = $1} END {print at}')
  date -d "${at:-@0}" +%s
}
mark1=$(daemon_log_lines site1)
out=$(x site2 "wanderlan join 10.100.1.10 $code" 2>&1)
if grep -q 'Done: "site2" is part of the network' <<<"$out"; then
  pass "site2 joins with the same code"
else
  fail "unexpected join output: $out"
fi
wait_for 20 "site1 has it for good" \
  x site1 "wanderlan status --json | jq -e '.pending == null and ([.sites[].name] | index(\"site2\"))'"
took=$(($(said_at "$mark1" '"site2" joined the network') - $(said_at "$mark1" 'is joining with invitation')))
if [ "$took" -ge 3 ] && [ "$took" -lt 30 ]; then
  pass "site1 waited for it ($took s)"
else
  fail "site1 did not wait for it as it should: $took s"
fi
nft_works site2

for s in site2 site1; do
  check "$s is reset" x "$s" "wanderlan reset --yes"
  x "$s" "wl-daemon stop"
  check "$s: nothing is left" bare "$s"
done
