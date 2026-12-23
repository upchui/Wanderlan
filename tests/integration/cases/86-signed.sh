# shellcheck shell=bash
# Signed changes: every site signs what it changes. Once every site does,
# a site takes no network with a change that is not signed by a site that
# may make it, also not from a server: root on site3 gives site5 (a client
# of site1) another key, the others refuse it.

begin "Signatures: every site signs its changes, the network takes only signed ones"

for s in site1 site2 site3 site4 site5; do
  wait_eq 120 "$s takes only signed changes (stage 2)" 2 jqs "$s" .signatures.stage
done
check "the status tells the stage" x site1 "wanderlan status | grep -q '^Signed changes: stage 2'"
check "site3 keeps the signatures and the stage in its state directory" \
  x site3 "grep -qx 'stage 2' /var/lib/wanderlan/signatures && grep -q '^sig ' /var/lib/wanderlan/signatures"
id3=$(jqs site3 .site_id)
# (Written with the identities of the boxes, the network has site3 with
# its key from the start: site3 claims none, and its ports are signed by
# the site that added them, which may; a box that claims its identity signs
# them itself. Either signature travels.)
check "the network travels with the signatures (site1 has the one of site3's ports)" \
  x site1 "awk -v id='$id3' '\$1 == \"sig\" && \$5 == \"ports\" && \$6 == id { found = 1 } END { exit !found }' /var/lib/wanderlan/signatures"
# The names of the network: site5 signs with the one its server site1 gave.
id1=$(jqs site1 .site_id)
id5=$(jqs site5 .site_id)
wait_for 60 "site5 signs with the name that site1 gives the network" \
  x site5 "awk -v id='$id1' '\$1 == \"name\" { found = \$2 == id; exit } END { exit !found }' /var/lib/wanderlan/network-names"
wait_for 60 "site2 has the signature of site5's ports with a name" \
  x site2 "awk -v id='$id5' '\$1 == \"sig\" && \$5 == \"ports\" && \$6 == id && \$7 == \"proof\" { found = 1 } END { exit !found }' /var/lib/wanderlan/signatures"

begin "Signatures: a server with a manipulated network text is refused"

# servers86: the network of each server, "<site> <fingerprint> <pending>".
servers86() {
  local s
  for s in site1 site2 site3 site4; do
    echo "$s $(jqs "$s" '"\(.fingerprint) \(.pending)"')"
  done
}
# agree86: "one network" where the servers have one, nothing pending at
# any of them; else what each has.
agree86() {
  local out
  out=$(servers86)
  if [ "$(awk '{print $2, $3}' <<<"$out" | sort -u)" = "$(awk 'NR == 1 {print $2, "null"}' <<<"$out")" ]; then
    echo "one network"
  else
    tr '\n' ';' <<<"$out"
  fi
}

# (Read before: `jqs` in a pipe would eat the lines of the next command.)
id5=$(jqs site5 .site_id)
# Every server has the same network first: the manipulated one must be
# newer than what each of them has. Confirmed too: the status shows a
# change while it waits, the files only once it is confirmed, and those of
# site3 are copied below (an older network there, in which site4 was not
# yet a server, would not answer site4's probes). The last change of the
# case before was site2's: site1 may still be on its way to it.
wait_eq 120 "site1 to site4 have one network, confirmed" "one network" agree86
fp=$(jqs site1 .fingerprint)
rev3=$(jqs site3 .revision)
# A key no box holds (the bytes 1 to 32).
fake="AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA="
check "site5 has an identity ($id5)" grep -qE '^[A-Za-z0-9+/]{43}=$' <<<"$id5"
x site3 "cp /etc/wanderlan/network.toml /tmp/network.signed && cp /var/lib/wanderlan/confirmed/network.toml /tmp/confirmed.signed && cp /var/lib/wanderlan/signatures /tmp/signatures.signed"
# Root on site3 edits its files: site5 gets the key, with a revision the
# others take for newer.
x site3 "wl-daemon stop"
x site3 "sed -i -e 's|$id5|$fake|g' -e 's/^revision = .*/revision = $((rev3 + 10))/' /etc/wanderlan/network.toml"
x site3 "wl-daemon start"
wait_for 30 "site3 runs the manipulated network" \
  eval "entry_of site3 site5 | head -n 1 | grep -qF '$fake'"
for s in site1 site2 site4; do
  # Unsigned, or signed by site3 itself (to site3, site5 with the made-up
  # key looks like a new site, whose parts any server may sign): either way
  # a change of the identity of site5 that site3 may not make.
  wait_for 60 "$s refuses it: site5 gets another identity that site3 may not give it" \
    x "$s" "wanderlan log | grep -qE 'Not using the configuration from \"site3\": (.*; )?(site \"site5\" has another identity without a signature|\"site3\" may not give site \"site5\" another identity)'"
  check "$s keeps the identity of site5" \
    eval "entry_of $s site5 | head -n 1 | grep -qF '$id5'"
  check "$s keeps its network" test "$(jqs "$s" .fingerprint)" = "$fp"
done
check "site5 keeps its tunnel to site1, with its key" \
  x site5 "wanderlan status --json | jq -e '.peers[] | select(.name == \"site1\") | .identity_state == \"confirmed\" and .port_state == \"up\"'"
expect_ping c-site5 10.20.0.1 "VLAN 20: site5 still reaches site1's client"

# site3 back to the network of the others, with its signatures.
x site3 "wl-daemon stop"
x site3 "cp /tmp/network.signed /etc/wanderlan/network.toml && cp /tmp/confirmed.signed /var/lib/wanderlan/confirmed/network.toml && cp /tmp/signatures.signed /var/lib/wanderlan/signatures"
x site3 "wl-daemon start"
wait_eq 60 "site3 has the network of the others again" "$fp" jqs site3 .fingerprint
wait_eq 30 "site3 takes only signed changes again" 2 jqs site3 .signatures.stage

begin "Signatures: a server made a client again signs with the name of its server"

signs_as() { # <site> <server>: the first name is the one a client signs with
  x "$1" "awk -v id='$2' '\$1 == \"name\" { found = \$2 == id; exit } END { exit !found }' /var/lib/wanderlan/network-names"
}
quiet86() { # the network goes from site to site no more
  local rev
  rev=$(jqs site1 .revision)
  sleep 12
  [ "$(jqs site1 .revision)" = "$rev" ] &&
    [ "$(jqs site5 .fingerprint)" = "$(jqs site1 .fingerprint)" ]
}
check "site1 makes site5 a server" x site1 "wanderlan role site5 server --confirm"
wait_for 60 "site5 has its tunnels to the servers" \
  x site5 "[ -n \"\$(tun site2)\" ] && [ -n \"\$(tun site3)\" ]"
wait_for 60 "site5 has that for good" x site5 "wanderlan status --json | jq -e '.pending == null'"
# A box that is a server for the first time makes its name: the newest, it
# comes first (site5 was one in case 85, and got site1's again since).
x site5 "wl-daemon stop; cd /var/lib/wanderlan
  { grep -v '^name' network-names; grep '^name $id5 ' network-names
    grep '^name' network-names | grep -v '^name $id5 '; } >/tmp/names
  cat /tmp/names >network-names; wl-daemon start"
check "site5's own name of the network comes first" signs_as site5 "$id5"
# (The next network from site1 would bring the name along: there is none.)
wait_for 90 "nobody changes the network any more" quiet86
check "site1 makes site5 its client again" x site1 "wanderlan role site5 client site1 --confirm"
wait_for 60 "site5's only tunnel leads to site1 again" \
  x site5 "[ \"\$(br-ports br0 tunnels)\" = site1 ]"
wait_for 30 "site5 signs with the name that site1 gives the network again" signs_as site5 "$id1"
expect_ping c-site5 10.20.0.1 "VLAN 20: site5 reaches site1's client again"
