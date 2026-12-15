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
