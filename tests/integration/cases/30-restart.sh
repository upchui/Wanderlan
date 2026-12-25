# shellcheck shell=bash
# Restarts: a site container restart and a daemon crash.

begin "Restart of a site: the others reconnect without intervention"

"${COMPOSE[@]}" restart -t 2 site1 >/dev/null 2>&1
wait_for 30 "site1 is back" x site1 "test -f /run/node-ready"
wait_for 30 "site1's daemon rebuilt its tunnels" \
  x site1 "[ \"\$(br-ports br0)\" = 'site2 site3 site4 site5 trunk0' ]"
expect_ping c-site3 10.20.0.12 "VLAN 20: site3 reaches site4 again"
expect_ping c-site3 10.20.0.13 "VLAN 20: site3 reaches site5 again"
expect_ping c-site5 10.20.0.11 "VLAN 20: site5 reaches site3 again"

begin "Daemon crash: the restarted daemon adopts the existing interfaces"

# Settled before the crash: a daemon killed while it applies a change leaves
# that change to the new one (the network of the case before, taken back a
# second earlier, made the new one add a VLAN to three tunnels).
wait_for 30 "site4: every tunnel carries VLANs 10-50" tunnels_carry site4 10-50
wait_eq 30 "site4 has the network of site1" "$(jqs site1 .fingerprint)" jqs site4 .fingerprint
wait_eq 30 "site4 has no change waiting" null jqs site4 .pending
rules=$(x site4 "nft -s list table ip wanderlan")
check "site4 has rules of its own" grep -q 'chain ' <<<"$rules"
x site4 'kill -9 "$(cat /run/wanderland.pid)"; rm -f /run/wanderland.pid'
check "site4's interfaces survive the crash" x site4 "[ -n \"\$(tun site1)\" ]"
mark=$(daemon_log_lines site4)
x site4 "wl-daemon start"
sleep 6
# The programs that learn the devices and those that measure the TCP of the
# tunnels for the pacer write into maps of the daemon, which makes them anew
# when it starts: a new daemon replaces those programs its predecessor left
# (in place, at once). The floor of the path MTU guard follows what a daemon
# has measured: the default first, then the size of the paths again. Rules it
# finds it writes anew once, whatever they say (another program may have
# changed them meanwhile): the same ones. Nothing else changes.
expect_no_changes site4 "$mark" "the restarted daemon changed nothing" \
  "the IP addresses and DHCP names of the devices are learned|is measured for its pacer|Dropping ICMP that would lower the path MTU|\(table ip wanderlan\) change=true$"
wait_eq 30 "its rules are those from before the crash" "$rules" \
  x site4 "nft -s list table ip wanderlan"
expect_ping c-site4 10.20.0.13 "VLAN 20: site4 reaches site5"

begin "Upgrade from an older build: its configuration file is moved and converted"

rev=$(jqs site4 .revision)
# The network as the sites write and exchange it: the sites by their
# identities.
x site4 "wanderlan export" >"$RUN_DIR/site4-wire.toml"
check "the sites exchange the network with the identities" \
  eval "grep -q '^\[site\.\"' '$RUN_DIR/site4-wire.toml' && ! grep -q '^\[\[site\]\]' '$RUN_DIR/site4-wire.toml'"
# What an older build wrote: format 1, `[[site]]` with the `id` line and
# references by identity (no site has a manager here).
awk '
  /^\[site\."/ { id = $0; sub(/^\[site\."/, "", id); sub(/".*/, "", id)
                  print "[[site]]"; print "id = \"" id "\""; next }
  /^server = / { sub(/^server/, "uplink"); sub(/  #.*/, ""); print; next }
  { print }' "$RUN_DIR/site4-wire.toml" >"$RUN_DIR/site4-format1.toml"
check "the file of the older build is in format 1" \
  grep -q '^\[\[site\]\]$' "$RUN_DIR/site4-format1.toml"
x site4 "wl-daemon stop"
# What an older build left behind: the file under its old name with the old
# table name, the confirmed copy likewise, and the package's new template.
sed 's/^\[network\]$/[mesh]/' "$RUN_DIR/site4-format1.toml" | put site4 /etc/wanderlan/mesh.toml
x site4 "cp /etc/wanderlan/mesh.toml /var/lib/wanderlan/confirmed/mesh.toml && rm /var/lib/wanderlan/confirmed/network.toml && printf '# This site is not configured yet.\n' > /etc/wanderlan/network.toml"
check "the old file has the old table name" x site4 "grep -qx '\[mesh\]' /etc/wanderlan/mesh.toml"
x site4 "wl-daemon start"
wait_for 30 "site4 runs again" x site4 "wanderlan status --json | jq -e '.state == \"running\"'"
# Every site has an identity: the sites by it (format 3).
check "network.toml holds the configuration in the new format" \
  x site4 "grep -qx '\[network\]' /etc/wanderlan/network.toml && site-entry site4 | grep -q '^\[site\.\"' && ! grep -q '^\[\[site\]\]' /etc/wanderlan/network.toml"
check "the file in the old format is kept as network.toml.v1" \
  x site4 "grep -q '^name = \"site4\"' /etc/wanderlan/network.toml.v1"
check "the old files are gone" \
  x site4 "[ ! -e /etc/wanderlan/mesh.toml ] && [ ! -e /var/lib/wanderlan/confirmed/mesh.toml ]"
check "the revision is the same ($rev)" test "$(jqs site4 .revision)" = "$rev"
check "the log says what was moved and converted" \
  x site4 "wanderlan log | grep -q 'to /etc/wanderlan/network.toml' && wanderlan log | grep -q 'converted to format 3'"
expect_ping c-site4 10.20.0.13 "VLAN 20: site4 reaches site5"

begin "A file written by hand with names keeps the identities"

# Settled after the restart above: its peers known by their keys (a change
# from a peer is confirmed once one answers), the network of the others,
# nothing waiting.
keyed site4
wait_eq 60 "site4 has the network of site1" "$(jqs site1 .fingerprint)" jqs site4 .fingerprint
wait_eq 30 "site4 has no change waiting" null jqs site4 .pending
id4=$(jqs site4 .site_id)
rev4=$(jqs site4 .revision)
# The sites by their names, without identities (as a person writes it).
# (Nothing in the pipe may read stdin: `jqs` there would eat the file.)
awk '
  /^\[site\."/ { print "[[site]]"; next }
  /^server = / { sub(/^server/, "uplink"); sub(/  #.*/, ""); print; next }
  { print }' "$RUN_DIR/site4-wire.toml" | sed "s/^revision = .*/revision = $rev4/" \
  >"$RUN_DIR/site4-names.toml"
put site4 /etc/wanderlan/network.toml <"$RUN_DIR/site4-names.toml"
check "the file names the sites by their names only" \
  x site4 "! grep -q '^\[site\.\"' /etc/wanderlan/network.toml && grep -q '^name = \"site4\"' /etc/wanderlan/network.toml"
x site4 "wl-daemon reload"
# (The identity is read before: `jqs` in the pipe would eat the line.)
wait_for 30 "site4 wrote it back with its identity" \
  eval "x site4 'site-entry site4' | head -n 1 | grep -qF '$id4'"
for i in 1 2; do
  x site4 "wl-daemon stop; wl-daemon start"
  wait_for 30 "restart $i: site4 runs" x site4 "wanderlan status --json | jq -e '.state == \"running\"'"
  check "restart $i: site4 has its identity" test "$(jqs site4 .site_id)" = "$id4"
done
wait_for 60 "site4's tunnels are up again" x site4 "[ -n \"\$(tun site5)\" ]"
expect_ping c-site4 10.20.0.13 "VLAN 20: site4 reaches site5"

begin "A second daemon started by mistake changes nothing"

mark=$(daemon_log_lines site4)
out=$(x site4 "timeout 10 wanderland; echo \"exit=\$?\"" 2>&1)
if grep -q 'already running' <<<"$out" && grep -q 'exit=1' <<<"$out"; then
  pass "a second wanderland refuses to start"
else
  fail "unexpected output of a second wanderland: $out"
fi
out=$(x site4 "script -qec 'timeout 10 wanderland' /dev/null; echo \"exit=\$?\"" 2>&1)
if grep -q 'The user interface is `wanderlan`' <<<"$out" && grep -q 'exit=2' <<<"$out"; then
  pass "started from a terminal, wanderland only explains what it is"
else
  fail "unexpected output of wanderland in a terminal: $out"
fi
check "the API socket is still there" x site4 "test -S /run/wanderlan/wanderlan.sock"
check "the tunnels are still there" x site4 "[ -n \"\$(tun site5)\" ]"
# (A measurement of a path may end meanwhile and move the floor of the
# guard of the path MTU: that writes its rules alone.)
expect_no_changes site4 "$mark" "the running daemon changed nothing" 'Dropping ICMP that would lower the path MTU'
expect_ping c-site4 10.20.0.13 "VLAN 20: site4 still reaches site5"

begin "A deleted API socket is created again"

x site4 "rm -f /run/wanderlan/wanderlan.sock"
wait_for 15 "the daemon created its socket again" \
  x site4 "wanderlan status --json | jq -e '.state == \"running\"'"
check "the log explains it" x site4 "grep -q 'was removed or replaced; creating it again' /var/log/wanderland.log"
