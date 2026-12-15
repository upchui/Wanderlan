# shellcheck shell=bash
# A confirmed change of a client (site5, its server is site1) that its
# server took and lost: there it waits in memory until a peer answers, and
# the server stops before that. Its own changes after the start make its
# network the newer one, which the client takes over. (The same for a chain
# is in case 85.)

same87() { # the servers have the network of site1
  local s fp
  fp=$(jqs site1 .fingerprint)
  for s in site2 site3 site4; do
    [ "$(jqs "$s" .fingerprint)" = "$fp" ] || return 1
  done
}
one_network87() { wait_for 60 "site1 to site4 have one network" same87; }
settled87() { x "$1" "wanderlan status --json | jq -e '.pending == null'"; }

begin "Sync: a client's change is not lost when its server restarts at once"

one_network87
lose_change site1 site5 restart 10-41
not_lost site1 site5 10-41
for s in site2 site3 site4; do
  wait_for 60 "$s has it too" limited "$s" site5 10-41
done

begin "Sync: nor when its server is killed (SIGKILL)"

lose_change site1 site5 kill 10-42
not_lost site1 site5 10-42

begin "Sync: what the server changed itself since does not come back"

aside=$(lost_files site5)
check "site1 takes the limit of site5 back" x site1 "wanderlan site vlans site5 default --confirm"
x site1 "wl-daemon restart"
check "site1 sets the VLANs of the network" x site1 "wanderlan vlans 10-51 --confirm"
check "and takes them back" x site1 "wanderlan vlans 10-50 --confirm"
wait_for 60 "site5 has no limit any more" unlimited site5 site5
wait_for 60 "site5 is in sync with site1" in_sync site5 site1
sleep 20
check "20 s later site1 still has none" unlimited site1 site5
check "nor has site5" unlimited site5 site5
check "site5 kept nothing aside" eval '[ "$(lost_files site5)" = "$aside" ]'

begin "Sync: nor does it when the client restarts before it heard of it"

# site1 answers that it took the change, confirms it and takes it back while
# site5 is down.
wait_for 60 "site1 and site5 are in sync" in_sync site1 site5
cut_off site1 udp
check "site5 limits its VLANs to 10-44, confirmed" \
  x site5 "wanderlan site vlans site5 10-44 --confirm"
wait_for 40 "site1 took the change, not confirmed yet" \
  x site1 "wanderlan status --json | jq -e '.pending != null'"
sleep 1 # (its answer comes right after that)
x site5 "wl-daemon stop"
cut_off site1 none
wait_for 60 "site1 has it for good" settled87 site1
check "site1 has the limit of site5" limited site1 site5 10-44
check "site1 takes it back" x site1 "wanderlan site vlans site5 default --confirm"
x site5 "wl-daemon start"
wait_for 60 "site5 has no limit any more" unlimited site5 site5
check "site5 kept its change aside" eval '[ "$(lost_files site5)" != "$aside" ]'
wait_for 60 "site5 is in sync with site1" in_sync site5 site1
sleep 10
check "10 s later site1 still has no limit for site5" unlimited site1 site5
check "nor has site5" unlimited site5 site5

begin "Sync: a server's step back outlasts a newer network without it"

# site1 limits itself and takes that back, while site2 changes something and
# undoes it: site3 and site4 count the network with the limit on to site2's
# revision, above that of site1's step back.
one_network87
check "site1 limits its VLANs to 10-45" x site1 "wanderlan site vlans site1 10-45 --confirm"
for s in site2 site3 site4; do
  wait_for 60 "$s has the limit" limited "$s" site1 10-45
done
one_network87
for s in site1 site2; do wait_for 60 "$s has nothing to confirm" settled87 "$s"; done
cut_off site1 all
cut_off site2 all
check "site2 gives itself a VLAN and takes it back, unseen" \
  x site2 "wanderlan own-vlans site2 3090 --confirm && wanderlan own-vlans site2 none --confirm"
rev=$(jqs site2 .revision)
cut_off site2 none
for s in site3 site4; do
  wait_eq 60 "$s counts on to the revision of site2" "$rev" jqs "$s" .revision
done
check "site1 takes its limit back meanwhile" x site1 "wanderlan site vlans site1 default --confirm"
# It hears of the newer network from site3 or site4, not from site2 (whose
# network tells that it came back to this one).
cut_off site1 "$(jqs site1 '.sites[] | select(.name == "site2") | .address')"
for s in site3 site4 site2; do
  wait_for 60 "$s has no limit for site1 any more" unlimited "$s" site1
done
cut_off site1 none
check "site1 has none either" unlimited site1 site1
one_network87

begin "Sync: a server's change is not lost when another server restarts at once"

lose_change site2 site1 restart 10-43
not_lost site2 site1 10-43
for s in site3 site4; do
  wait_for 60 "$s has it too" limited "$s" site1 10-43
done
check "site1 takes its limit back" x site1 "wanderlan site vlans site1 default --confirm"
for s in site2 site3 site4; do
  wait_for 60 "$s has no limit for site1 any more" unlimited "$s" site1
done
# The next cases start from one network, without what these left.
one_network87
drop_own_vlans site1 site2
one_network87
drop_own_vlans site2 site1
one_network87
wait_for 60 "site5 is in sync with site1" in_sync site5 site1
