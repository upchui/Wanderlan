[← README](../README.md) · [Documentation](README.md)

# Troubleshooting

* **The TUI says the daemon is not reachable**: it shows the state of the
  service and its last log lines; more with `systemctl status wanderland` and
  `journalctl -u wanderland -e`.
* **Typed `wanderland` instead of `wanderlan`**: harmless; the daemon only
  explains what it is and never runs twice.
* **Permission denied on the socket**: join the group `wanderlan` and log in
  again, or use `sudo`.
* **"Operation not supported" or "No such file or directory" when creating
  interfaces or tables**: the kernel lacks a module (vendor kernels of small
  boards often do). `wanderlan kernel` names what is missing and what it
  takes with it.
* **"the split horizon needs BPF programs"** / **"the split horizon on vx…
  needs the BPF program of wanderlan"**: this site passes VLANs on between
  servers (see [Loops](how-it-works.md#loops)), and its tunnels need their BPF programs
  for it: the kernel runs none (`wanderlan kernel` says what is missing), or
  a filter of other software sits in their place (remove it).
* **"trunk interface … is already attached to vmbr0"**: the trunk must not be
  part of another bridge or bond (on Proxmox: a dedicated NIC for the VM).
* **"interface br0 already exists and was not created by wanderlan"**: give
  wanderlan's bridge another name (`wanderlan settings bridge lan0`; before
  the setup `bridge = "lan0"` in `local.toml`, see
  [Configuration](configuration.md)), or remove or rename the other one;
  wanderlan does not touch foreign interfaces.
* **A new site gets no traffic**: it starts offline; take it online on its
  server (Sites, `o`).
* **"SYNC FAILED from …" / "Sync" in the peer details / changes refused
  with "which cannot be applied here"**: the configuration of that peer came
  but cannot be applied on this box (the reason follows, e.g. a kernel
  module). Changes here wait for it, so nothing is lost on either side; it
  is tried again by itself, less and less often (at most every 10 minutes,
  at once when the peer has another revision).
* **"its revision … is more than 1048576 above the one here"** (the peer
  details, `wanderlan status`): the network of that peer has a revision far
  ahead of this one (written by hand, say), which no site takes, announced
  or fetched; nor does that site take the networks of the others. Reset
  the site whose revision is wrong (`wanderlan reset` there) and let it
  join again.
* **The box is not reached at its address in a VLAN**: `wanderlan
  interface` shows the gateway used for replies to other subnets. Check
  that it belongs to the right VLAN and address family, that the router
  permits the connection and that the service listens on the VLAN address.
  Check `allow` and `allow_from`. Replies need no `routes` entry. A note names another
  firewall on the box that drops what it does not accept (ufw, Proxmox VE):
  allow it there too.
* **A box interface waits for DHCP**: `no tunnel with this VLAN is up` in its
  state where the server is at another site; else the DHCP server of the
  VLAN does not answer, or has no free address. `wanderlan interface renew
  <vlan>` asks at once.
* **The DHCP server gives the box another address than before**: its MAC
  address is another one. The derived one changes with a new image and
  when the medium moves to another board; `wanderlan interface` names the
  parts it was made from. Renew the reservation, or keep one for good with
  `--mac random` or an address of your own (see [The MAC
  address](box-interfaces.md#the-mac-address)).
* **"the DHCP server … gives …: refused, it is …"** at a box interface: the
  box has this address elsewhere already. Either the VLAN and the network of
  that interface have the same subnet (change one, or
  [enter a free address](box-interfaces.md#the-address)), or a device in the
  VLAN that is no DHCP server of yours answers: the message names it.
* **"another program configures it again and again"** at a box interface: a
  DHCP client or network manager of the box takes hold of `wlh*`; exclude
  it there (see [NetworkManager, systemd-networkd and
  dhcpcd](installation.md#networkmanager-systemd-networkd-and-dhcpcd)).
* **On a box with Docker, large UDP packets do not arrive** (more than 1472
  bytes) that a device sends to another site without a VLAN tag: up to 1.5.4.
  Docker loads `br_netfilter`, and with
  `net.bridge.bridge-nf-call-iptables = 1` the kernel put their fragments
  together on the bridge and dropped the result as too large. Now wanderlan
  keeps fragments out of that, and so out of iptables rules of the box for
  bridged frames (see [The box's own
  rules](how-it-works.md#the-boxs-own-rules-for-bridged-frames)). On an
  older version set the value
  to 0, if nothing on the box needs it:
  `sysctl -w net.bridge.bridge-nf-call-iptables=0` (and in `/etc/sysctl.d`, to
  keep it).
* **Tunnel up but no traffic in a VLAN**: the VLAN must be one of the VLANs of
  both ends (`status` shows the VLANs per tunnel; for two clients also their
  server's), and the switch port or VM must carry it tagged. UDP to the
  tunnel port (51822; an encrypted tunnel: the tunnel port + 1, 51823)
  must pass between the site addresses: `tcpdump -ni any udp port 51822
  or udp port 51823`. An encrypted tunnel with handshakes that carries
  nothing: the firewall of a box drops what comes in at `wlg*` (the VXLAN
  packets inside, IPv4 to the tunnel port + 2; `tcpdump -ni wlgx` shows
  them arrive, with lanes also `wlgx1` and so on); it must accept them (see [Firewall and port
  forwarding](installation.md#firewall-and-port-forwarding)).
* **Some TCP connections through an encrypted tunnel hang, others pass**
  (since an update, often): the tunnel has several lanes now (2 to 16
  where both boxes run the [lane relay](how-it-works.md#the-lane-relay)),
  and a firewall on a box lets in `wlgx` by its name but not `wlgx1` to
  `wlgx15`, or lets in the VXLAN port inside but not the relay's TCP
  51824 to 51827 (with more than four lanes 51804 to 51815 too): the
  flows pinned to those lanes, or the relay's
  subflows, are dropped without a sign. Let in `wlg*` (`iifname "wlg*"
  accept`). `wanderlan settings lanes <site> 1` on one box keeps that
  tunnel at one lane meanwhile.
* **Pings, calls or other packets but TCP through an encrypted tunnel get
  lost, TCP passes** (since 1.3.28 at both ends): `wanderlan status`
  shows at the tunnel how its
  [compression](how-it-works.md#compression-between-the-wireguard-devices)
  runs and how many packets did not decode (dropped). `WANDERLAN_COMPRESS=0`
  on one box (`systemctl edit wanderland`, `Environment=…`) turns it off
  for its tunnels both ways, as its peers then send their packets
  uncompressed too. Its line `table:` (since 1.3.29) counts the short
  packets dropped without their entry: a few after a restart of either
  daemon are expected (the sender defines them again within a second),
  a count that keeps growing is not; `WANDERLAN_COMPRESS_TABLE=0` on one
  box turns only the [table](how-it-works.md#the-table) off.
* <a id="no-handshake"></a>**"no WireGuard handshake with "hq" 45 s
  after it was set, though its control port answers: is UDP 51823
  forwarded to it at the router in front of it, and open?"** (on the
  server: "client "office" answers, but its WireGuard has not reached
  this site 45 s after it was set: is UDP 51823 forwarded to this box at
  the router in front of this site, and open?"): the tunnel is encrypted,
  its peer answers the probes, but the WireGuard packets do not get
  through. Typically a router forwards the control port (51821) to the
  server and not the tunnel port + 1 (51823): the tunnel says up and
  carries nothing. Where the port is open the first handshake comes
  within seconds, so both ends say so 30 s after the peer was put into
  the WireGuard device and answers, with the same network on both sides
  and no change waiting for confirmation (until then the peer may not
  have the tunnel yet; after the peer answers again WireGuard tries with
  its next keepalive, within 25 s). The log has it once (`wanderlan log`),
  and the handshake that ends it once, also where the peer was set anew
  meanwhile (it restarted). A tunnel that had handshakes and then has none
  for 5 minutes (a session is renewed every 2 minutes) says `no WireGuard
  handshake with "hq" for 300 s: is UDP 51823 open at "hq"?` (on a
  server: `"office" has not reached this site over WireGuard for 300 s: is
  UDP 51823 open here?`), once the peer has answered for 30 s as well (not
  right after an outage). UDP to the tunnel port + 1 (51823
  by default) must reach the server: a firewall in front of it or on it,
  a router without the port forwarding (see [Firewall and port
  forwarding](installation.md#firewall-and-port-forwarding)). The probes
  get through all the same (they use the control port), so the peer is
  reachable and the tunnel still down. `wanderlan status --json` shows
  the last handshake of each peer (`wireguard`), `wg show`
  (wireguard-tools) the device itself. A firewall on the box must also
  accept what comes in at `wlg*`.
* **An encrypted tunnel stays down** with "it is encrypted, but this
  kernel has no WireGuard (module wireguard)": the box lacks what
  encrypted tunnels need (see [Kernel modules and
  BPF](installation.md#kernel-modules-and-bpf); `wanderlan kernel` names
  it, nftables too: without the guard of the inner port the tunnel does
  not come up). IPv6 is not needed. Or make the tunnel plain (`wanderlan
  encrypt <site> off`), where the transport is private. The other end
  learns it from the probes and says ""lab" has no WireGuard, its kernel
  lacks it: the encrypted tunnel stays down there (`wanderlan kernel` on
  "lab" says what is missing)" instead of asking for a port. "waiting for
  the WireGuard key of site "hq" (its encrypted control probes)": its probes
  have not arrived yet (see [below](#control-probes)). **CRITICAL: an
  identity collides** ("its inner address 24x.… is that of site "hq" too",
  "the same VNI", "announces the WireGuard key of …"): two identities meet
  where one of them would take the traffic of the other, by chance or
  chosen so; neither tunnel is built. `wanderlan reset` and a new join of
  the box that should not have it gives it another identity. "network …
  has it on this box": another network of the box has that inner address;
  the network added first keeps it.
* **Untagged clients get nothing (e.g. no DHCP)**: the site must take part in
  `native` (the default "all" does), or put its untagged traffic into a VLAN
  with a mapping. On Proxmox, switch off the firewall (or its MAC filter) on
  the trunk NIC of the wanderlan VM: it drops frames with foreign source MAC
  addresses, which is all bridged traffic.
* **`wanderlan join` fails** (or the setup of the terminal UI): "the site
  at … did not accept the invitation code: wrong, expired or already used"
  (after a day unless created with `--valid`; typed wrong: try again, at
  most 5 wrong codes per minute and address, 20 per IPv6 /48, beyond them
  "too many join attempts from this network; try again in a minute", or
  with more than 120 a minute from everywhere "too many join attempts
  right now; try again in a minute"), or
  TCP on the control port
  of the inviting site is not reachable. "… is a private address: from
  outside its LAN or VPN, join at the public address of the router in
  front of it": you took an internal line of the invitation; from
  elsewhere join at the router's public address (a line of its own in the
  invitation, where the site finds it out), which forwards TCP 51821
  and UDP 51821 to 51823 to it (see [A server behind a
  router](concepts.md#a-server-behind-a-router)). "… runs an older
  wanderlan that does not join encrypted (join protocol 5); update it
  first": both boxes need 1.2 or later. "create a new invitation": the
  code dates from before the update and starts like another open one. "this
  site has no IPv6 address in the network yet, and "dc" runs wanderlan
  1.5.3, which cannot read a network with one": the box joins over the
  family its server has no address of in the network; update the server named
  there, or join at the other address. "… is a temporary address of this
  site, it changes": join at the address the invitation shows. A
  site the inviting site took in is removed again, and the join is rolled
  back, unless it says within the commit timeout (at least 30 s) that it is
  set up. Its code works again. The log of the inviting site tells what
  it was: no probe of the new site arrived; "it answered this site's probes
  at first, then no more" (the setup of the new box failed: see its log); or
  "it answers this site's probes, but did not say that it is set up" (its
  setup takes longer than that).
  10 s after the join the joining box says so: ""hq" does not answer at
  203.0.113.20: TCP 51821 took the join there, but this box's probes to
  UDP 51821 get no answer. A router in front of "hq" must forward UDP
  51821 and 51823 (WireGuard) to it as well, and the firewalls on the way
  must let them through." Allow UDP on the control port and on the tunnel
  port + 1 (WireGuard; the tunnel port, control port + 1, for a plain
  tunnel) between the two boxes, in both firewalls and in the port forward
  of a router in front of the inviting site. Its log says whether any
  probe of the new site arrived ("no probe of it reached this site at UDP
  51821"). The setup goes back to its summary with the same fields.
  "took the request but no answer arrived": the connection stood, but the
  answer (the network, several full packets) was lost on the way. The join
  and the sync send in the least packets every path carries (576 bytes
  over IPv4, 1280 over IPv6) for such paths (a VPN without MSS clamping,
  ICMP "fragmentation needed" dropped); the joining box needs a version
  that does. Check the path with
  `ping -M do -s 1472 <address>` (lost where the path is smaller) and
  `tcpdump -ni any 'tcp port 51821 or icmp'` on both boxes.
* **A box that reached its server before does not any more, and
  `wanderlan status` says `reached at …, set here`** under the tunnel: it
  reaches the server at an address it keeps for it (where it joined, the
  public address of a router in front of the server), and that address
  changed (a router with a dynamic address). `wanderlan settings
  tunnel-address <server> <new address>` sets the new one; `… default`
  goes back to the server's address in the network.
* <a id="control-probes"></a>**A neighbour "does not answer control probes"**: allow UDP and TCP on the
  control port between the site addresses. "sends control probes of an
  older version of wanderlan" in the log: the two run versions whose
  probes do not understand each other; update every site of the network.
* **""office" runs wanderlan 1.1.40, which sends its control traffic in
  the clear; this site (1.2.0) talks to other sites only encrypted:
  update "office""**: 1.2 talks to older versions no more, so sync and
  tunnels with that site stand still until it runs 1.2 too (see [Versions
  and updates](installation.md#versions-and-updates)); the site of the
  older version refuses in turn. Update it; the tunnels come back by
  themselves.
* **"office runs 1.1.40; this site runs 1.1.42"** (`wanderlan status`, the
  status line of the terminal UI, `wanderlan check`, the log): a neighbour
  runs another version of wanderlan, as its probes say ("an older
  version": its probes say none). The release counts, not the commit:
  `1.1.42 (c463aa1)` and `1.1.42 (0f3e5d1)` are the same version. Sites of
  one release line (1.3.x) work together all the same; a site of 1.2.127
  keeps its tunnel and the sync with one of 1.3, but on one lane and with
  nothing split by the lane relay; 1.1 and 1.2 do not work together (see
  above). Update every site to the same version. `wanderlan join` says the
  same of the site that let it join.
* **"waiting for client … to connect"** on a server (a plain tunnel; an
  encrypted one waits for its [handshake](#no-handshake)): no keepalive of the
  client arrived yet; UDP to the tunnel port (51822) must pass from the
  client to the server (a firewall in front of the server?). The client
  sends one every 15 s once its own tunnel is up. A server whose kernel runs
  no BPF programs (`wanderlan status` says so under "Kernel") never sees
  one.
* **"identity not confirmed yet"**: the tunnel waits for an answer to the
  control probes with the neighbour's key; the probes do not get through
  (see [above](#control-probes)), or the neighbour runs an older version (update it).
* **"answers with another key"** / **"wrong key"**: another box answers at
  the neighbour's address, e.g. one that was reset or a second box behind
  the same NAT. A reset box joins again with an invitation that names its
  site (`wanderlan invite --name <site>`); every box needs its own address
  in the transport network.
* **"belongs to another box; a box takes it over only with an invitation
  for it"** when joining: the box joins at the address of a site that has
  another box's key, with an invitation that does not name that site. If
  the box takes the place of that site (it was reset or replaced), create
  an invitation for it: `wanderlan invite --name <site>`; it takes the entry
  with the rules it has (and the role of a server where it is one), so it
  carries no other options.
* **"offers an identity that is not confirmed here"** in `wanderlan status`
  (`offers identity …` in the log): a site added by hand, whose box
  answered with the key shown in full. No key is taken on trust: compare
  it with the identity `wanderlan status` shows on that box, then
  `wanderlan online <site> --identity <key>` (or `o` on it in Sites). A
  key that differs is another box at its address. **"is online without a
  confirmed identity"**: a site added by hand before 1.5.2; its tunnels
  come up once its key is confirmed the same way.
* **"another box joined as …"** on a site: its entry now belongs to another
  box (a reset copy, a cloned machine). Reset this box and join again, or
  remove the other one.
* <a id="server-gone"></a>**A server is gone for good** (its box is lost,
  or it will not come back): on another server, `wanderlan site remove
  <server> --with-clients --confirm` removes it together with its clients
  (and theirs): their place belongs to their server, and once the network
  takes only signed changes only a server that removes their server may
  remove them with it. Then reset each of those clients (`wanderlan reset`)
  and let it join again, through any server, with an invitation: it is a
  new site. A reset server joins again the same way, or through another
  server that takes over its entry with its clients, with an invitation
  that names it (`wanderlan invite --name <server>`; the joining box
  consents with its new key).
* **"not signed as it must be"** in the log or `wanderlan status`
  (`Signed changes: stage 1`): a change came without the signature of a
  site that may make it (see [Signed changes](concepts.md#signed-changes)),
  e.g. from a site of an older version; it was taken over all the same.
  "stage 2 waits for …" names what is missing: a neighbour that does not
  say that it signs (an older version, or one that does not answer: update
  or remove it), or parts without a valid signature. A part that a site of
  an older version changed after it was signed stays so until a site that
  may change it changes it again. In stage 2 such a network is refused ("Not
  using the configuration from …"): the site that sent it runs an older
  version, or someone changed its files by hand. "Signed by … without the
  name of this network" (from 1 July 2027 on): that site runs a version
  before 1.3.8; update it, and its changes are taken again.
* **A breakout VLAN does not reach the internet**: `wanderlan breakout` says
  where IPv4 and IPv6 leave, or why they go through the tunnel, and which
  IPv6 routers of the VLAN the box learned (none yet: IPv6 goes through the
  tunnel until it sees one). `wanderlan status` shows `bo=<VLANs>` at the
  trunk, ingress, where the frames go to a router. A firewall
  on the box that drops forwarded traffic (ufw's default) must let the
  traffic from `wlbo*` out to the uplink; the status and the Breakout view
  (`4`) name such a chain. Docker's chain wanderlan opens itself where
  iptables runs on nftables ([Local breakout](local-breakout.md)). Where
  `/proc/sys` is read-only (a container), forwarding must be on already and
  the source checks loose (`net.ipv4.conf.all.rp_filter = 2`); a breakout
  with `check_mode = "strict"` also needs
  `net.ipv4.conf.all.src_valid_mark = 1` there. A VLAN with
  public addresses of its own (a DMZ) needs its network as an exception.
  Two segments of one box with a breakout must not use the same addresses.
* **Large transfers stall**: compare the path MTU in `wanderlan status` with
  the MTU of the VPN; set `mss` if probes are filtered.
* **Slower than expected**: `wanderlan speedtest <site>` compares the
  transport with the tunnel; `wanderlan perf` during a transfer names what
  limits the box (see [Performance](performance.md)). Where the tunnel
  carries far less than TCP and loses frames without a busy core, a direct
  tunnel may fare better through NAT (the test names the comparison;
  between servers, for the way back, the setting at the other end); one
  that is one flow already (every encrypted tunnel, a plain one through
  NAT) has its UDP packets lost on the way while TCP gets through. Compare
  UDP without the tunnel at the rate TCP had (`iperf3 -s` on the peer,
  here `iperf3 -c <peer> -u -b <rate> -l <size>`, the test gives the
  command; for the way back with `-R`, so that the peer sends, also to a
  box behind NAT): lost too, a VPN or a policer on the way limits UDP;
  `wanderlan perf` on the receiver during a test says whether the box
  drops them itself. Where the tunnel carries more than one TCP connection
  reached, the tunnel is not the limit: over a long round trip one
  connection with CUBIC grows back slowly after each loss (the TCP row
  names what the sending box used; by default a box sends with BBR where
  it can set it, see [TCP of the box
  itself](performance.md#tcp-of-the-box-itself)). In a VM with one
  queue per network device, Multiqueue spreads the frames of the trunk and
  of several tunnels over the cores (an encrypted tunnel is one flow and
  stays on one queue). [Automatic RPS](performance.md#automatic-receive-steering)
  follows local load on the trunk, transport and tunnel. It waits for a
  quiet interval to switch. For a lab of VMs see [Test
  labs in VMs](performance.md#test-labs-in-vms-proxmox): where the
  endpoint goes, pacing on the test senders, repeated runs and the drops
  in the host.
* <a id="dhcp-replies-get-lost"></a>**DHCP replies get lost** (`WARNING: DHCP replies for VLAN 114 … get
  lost`): the trunk of this site and that of a peer hang in one switch
  network (the status notes that much: `Note: Trunk ens19 is in one switch
  network with a peer`, harmless as such). The switch sees every device of
  the mapped VLAN twice: in the mapped VLAN at its own port, in the source
  VLAN at the port of the peer's trunk. A switch that binds a device to one
  port (DHCP snooping, UniFi "Rogue DHCP Server Detection", DHCP guarding,
  port security) may send its DHCP replies to the wrong port; devices lose
  their address one by one. While a trunk is shared, wanderlan watches the
  DHCP of the mapped VLAN (small BPF programs on the ingress of the trunk
  and of its tunnels count the requests and replies per device, `wl watch
  …`, read every second; without BPF packet sockets take them): once a
  device's requests go unanswered 3 times in a row, the requests from
  there ask for broadcast replies (the BPF programs of the other ports of
  its bridge set the flag as they leave: `wanderlan status` shows
  `dhcp=<trunk>.<source VLAN>` at the tunnel, egress; until the trunk is alone
  again); only if they stay unanswered all the same, it warns. Turn those
  features off for these VLANs, or keep the trunks in separate networks.
  A DHCP server on this site's own LAN that answers by unicast is
  invisible to wanderlan: there, requests may count as unanswered although
  they are not (no harm beyond the broadcast replies and the warning).
* **A port is BLOCKED**: the loop guard found a loop through another layer-2
  path between sites, with a storm of broadcasts through the port; remove
  it, then `wanderlan unblock <site>` (or the port; `u` on the peer in the
  terminal UI, `U` for a trunk port). Without that the port comes up again
  on its own (after a minute, then twice as long each time, up to an hour;
  `loop_guard_return` sets it otherwise) and is shut down again while the
  loop is there. A slow line may never carry the 1000 broadcasts a second
  that shut a port down: the log then keeps saying that addresses move
  without a storm, and `wanderlan settings loop-guard 200` lowers the
  number.
* **"The same MAC address at two sites?"**: one address keeps moving
  between the trunk and a tunnel, the others stay put; usually two devices
  with the same MAC address (a cloned VM), one at each site. Give one of
  them another address. Nothing is shut down for it.
* **A file `network.toml.lost-<revision>`** next to `network.toml`: this
  site and another server changed the network at the same time, and the two
  could not be put together (both changed the same, where both started was
  not known any more, or together they were not valid), or the server of
  this client did not take its change in time, or took it and may have lost
  it in a restart (a client sends such a change again by itself where it can
  tell, once), or took it back while this client was down; the log says
  why. The file is the network as it was here:
  make the change again if it is still needed, then delete the file.
* **A change was rolled back**: confirm within the commit timeout (`c`,
  `wanderlan confirm`).
* **A change did not arrive at a site**: `wanderlan log` there and on its
  server shows why (e.g. not allowed for that site, or invalid there).
* **"Your change was not taken over by …"** on a client, or `refused` in
  the CONFIG column of its server: the server could not take over the
  client's change; the reason follows (e.g. the name of a new client is
  already used in the network, where the client cannot see it). The client
  runs with the server's configuration again; correct the change and apply
  it once more. The message goes away with the next change confirmed on the
  client.

## The pacer line of a tunnel

`wanderlan status` shows at each tunnel what the box measures of the TCP
it sends into it (`pacer:`; the peer details of the terminal UI: `Pacer`;
`--json`: `pacer`; the other way shows at the other end), see [What the
box measures in each
tunnel](how-it-works.md#what-the-box-measures-in-each-tunnel). What the
pacer does about it is the line below, `steering:` (see [The steering of
a tunnel](#the-steering-of-a-tunnel)).

* **`retransmitted 2.10 % over 60 s … (budget 1 %)`**: segments that
  had gone through the box into the tunnel were sent again, and the
  receivers did not report them twice (D-SACK; the share leaves those
  out): they got lost behind the box, on the way or at the other end. A
  share above the budget for minutes is a path that loses packets: compare
  with `wanderlan speedtest`, and UDP without the tunnel (see above, *Slower
  than expected*).
* **Many `D-SACKs`**: the senders sent again what had arrived: round trips
  that jump, or reordering on the way. No loss.
* **`packets of more than 1452 bytes arrive out of order`** (the status and
  the peer details): something on the way cuts full packets, out of sight.
  What does not fit the path whole goes in packets that arrive in order
  (`split_size`, see [MTU and MSS](how-it-works.md#mtu-and-mss)); the other
  packets of more than that size may still come mixed.
* **`order of the packets to it: measuring 1500 bytes: 3 of 84 came late,
  12 lost, on in 20 s`** (the status and the peer details): the box still
  measures whether they arrive in order. Losses come from a full line; the
  measurement goes on by itself, and what an earlier one found stays in use
  meanwhile. `wanderlan probe` begins it anew.
* **Many `first sightings`**: segments the box saw for the first time
  only after a gap in their connection: lost or reordered before the box,
  in the LAN or a WiFi of this site, or in a device itself. They never
  count as retransmissions of the tunnel.
* **`40 % not TCP`**: much of what goes into the tunnel is UDP (QUIC of
  browsers, calls), a VPN inside it or other protocols, which the box does
  not measure: rate, round trip and losses are those of the TCP alone.
* **`measuring; no TCP through it yet`**: no connection sent data through
  the tunnel since the daemon started.
* **`ticks late by up to 40 ms`**: the daemon reads the counters every
  100 ms and was that late within the last minute: the box is short of CPU
  time. Past 3 s the measuring stops until the next tick (the log warns
  from 1 s on).
* **`none: the kernel refused the program of vx… with the measuring of the
  pacer (…)`**: the tunnel runs with its program without the measuring
  (its MSS clamping, splitting and the rest stay); `wanderlan kernel`
  (as root) says whether this kernel takes it (`Measuring of the tunnels`)
  and why not.
* **`none: no maps for the measuring: …`**: the daemon could not make the
  maps of the measuring at its start (the log says why at the start);
  every tunnel runs without it.
* **`none: no counters: more than 1024 tunnels on this box`**: the maps of
  the measuring hold 1024 tunnels; those beyond count nothing.
* **`none: the tunnel is down`**: a site is offline, or the loop guard
  blocked the tunnel: nothing to measure.

## The steering of a tunnel

`wanderlan status` shows at each tunnel what its pacer does (`steering:`;
the peer details of the terminal UI: `Steering`; `--json`: `steering`,
`paced`, `why_not`, `phase`, `window_bytes`, `edge_bytes`, `competition`
in `pacer`), see [Pacing and windows in the
tunnel](how-it-works.md#pacing-and-windows-in-the-tunnel).

* **`cruise, window 1.2 MB (edge 1.3 MB), class cubic, paced`**: the TCP
  through the tunnel may have 1.2 MB in flight, the edge is 0.98 × what
  was in flight when a probe lost more than the budget, and fq paces it.
  `startup`, `seeded`, `refill`, `up` and `down` come and go with the
  probes.
* **`… window only: no loss over the budget within 10 min`**: a tunnel
  in a LAN (the least round trip of its probes and its TCP under 2 ms):
  the law holds the windows; fq comes with the first loss over the
  budget (a tunnel in a LAN that loses nothing needs no pacing). Any
  other tunnel is paced while its law acts.
* **`… window only: this kernel has no fq qdisc (module sch_fq)`**: the
  windows hold, nothing paces the segments. `wanderlan kernel` says
  whether the module is there (`Pacing of the tunnels`); the service loads
  it at its start.
* **`… window only: a root qdisc of someone else is on it (…)`**: a
  qdisc that wanderlan did not put there is the root of the tunnel
  interface, and wanderlan leaves it alone. Remove it (`tc qdisc del dev
  vx… root`) for the pacing.
* **`… window only: fq is not in place yet`**: the law acts and the next
  reconcile (within a second) puts fq in place.
* **`competition`**: an upload outside the tunnel takes part of the line;
  the box's own BBR yields (more headroom, probes further apart) until
  the line is free again.
* **`off: stepped aside: no loss over the budget and no queue for 10
  min`**: a tunnel in a LAN; nothing to do: the next loss over the
  budget or the next queue makes it act. The law of any other tunnel
  does not step aside.
* **`off: shape is set: the shaper paces it`** (a plain tunnel), **`off: a speed test
  runs`**: the law only measures meanwhile.
* **`off: no TCP through it yet`**: its law starts with the first
  connection.
* **`off: no TCP through it since the loss budget is on again`**: its law
  went when the budget was off, and the next connection starts a new one.

**Switching the steering of a tunnel off**: `wanderlan settings
loss-budget <site> off` (or `b` in the peer details, `loss_budget =
"off"` in `local.toml`) on this box: the tunnel is only measured, its fq
goes, and the status says `off: the loss budget is off`. `wanderlan
settings loss-budget <site> auto` steers it again. Where a tunnel is
slower with the steering than without, compare `wanderlan speedtest` both
ways and say so in a report, with `wanderlan support` (the log has the
phases, edges and probes of the law at the debug level).

### The tunnel is dead for seconds under full load

While a transfer runs at the full rate of the line, everything to the other
site stops for about three seconds and comes back by itself; before it, a
ping to the provider's router loses some packets. The line drops what is too
much instead of queueing it, and at some point it lets nothing through.
Sending a little less avoids that, see
[The send limit](performance.md#the-send-limit): `wanderlan settings shape
<site> auto` on the box that sends, or a rate a little below what the line
carries. `wanderlan status` shows at the tunnel what holds (`shaper: send
limit …`), the log what `auto` found (`journalctl -u wanderland | grep "send
limit"`).

### Fewer WireGuard lanes than set

`wanderlan status` (a line `lanes:` at the tunnel), the row `Lanes` in the peer
details and `lanes` in `wanderlan status --json` say what both ends
offer, what they agreed and why the tunnel has fewer than four lanes
where the settings do not say so (`fewer than 4: …`; in `--json`,
`fewer` is why this site offers fewer, see [WireGuard
lanes](how-it-works.md#wireguard-lanes)):

* **`this site runs no lane relay on the tunnel`** (or why: `this box:
  …`), **`the peer runs no lane relay on the tunnel`**: set at neither
  end, a tunnel has more than one lane only where both boxes run the [lane
  relay](how-it-works.md#the-lane-relay) on it; see [The lane
  relay](#the-lane-relay) below. A box with `shape` and classes for VLANs
  (`[priority]`) offers none, and only the first network by name of a box with
  encrypted tunnels has it. `wanderlan settings lanes <site> <n>` sets a
  number at either end anyway (without the relay, a flow still stays on
  its lane).
* **the other end offers fewer, or follows**: set `lanes` there too
  (`wanderlan settings lanes <site> <n>` on that box), or it is an older
  version, which offers none.
* **`the number set at the other end holds for both directions`**: `auto`
  here finds nothing while a number is set there. `wanderlan settings lanes
  <site> auto` on that box lets the tunnel [find its
  number](how-it-works.md#lanes-auto); a number set here too counts where it
  is the smaller one.
* **`lanes = auto: finds no number: …`**: why, such as a box of 1.5.0 or older
  at the other end, no lane relay, or a strict reverse path filtering
  (`sysctl net.ipv4.conf.all.rp_filter`; 2, loose, lets `auto` work). The
  tunnel keeps four lanes then, or one without the relay.
* **`lanes = auto: …; the next test waits for a transfer …`**: nothing has
  filled the line for 20 s yet. That is no fault.
* **`lanes = auto: …; compares 2 and 4 lanes right now (compared 5 times so
  far)`**: a test takes 4 to 24 comparisons of 10 s each, and two tests have
  to agree before the number changes. In between it says that it tests again
  in some seconds, or waits for another measurement: the relay's connections
  and `shape = auto` have their turn then.
* **`UDP … belongs to network …`**, **`the tunnel port … leaves no port
  for lane …`**, **`lane … failed: …`**: the local port of a lane (tunnel port + 3 to + 5, from the fifth lane on 61004 to 61015) is taken by
  something else, or its device could not be made; the lanes from there
  on are left out, lane 1 runs.
* **`lanes off for … min more: …`**: no handshake on any lane within
  60 s while lane 1 ran, or lane 1 moved three times within a minute: the
  path drops or changes the packets of the lanes. They are tried again
  after 30 minutes; `wanderlan settings lanes <site> 1` keeps that tunnel
  at one.

A single lane that stays `waiting (no handshake in time …: on a new
port, another in … min without one)` got no handshake while another lane
of the tunnel did: the path drops that lane's port on the wire, or its
handshakes went astray. The tunnel keeps its other lanes (new flows go
only to lanes that are up); the lane took a new port at once and takes
another after 2 minutes without a handshake there, then after 4, 8, 16
and every 30, until one gets through. The log says each time
(`WireGuard lane … to "…": no WireGuard handshake within …`).

`wanderlan check` warns of lanes without a handshake and of lanes that
are off.

### The lane relay

The line `lane relay:` at each encrypted tunnel in `wanderlan status`
(the row `Lane relay` in the peer details, `relay` in `--json`) says
whether the [lane relay](how-it-works.md#the-lane-relay) splits the
devices' TCP connections through it:

* **`on, ready; …`**: new connections are split; the splits now and
  since the start, the bytes each way and the warm legs follow, then
  whether the legs to the peer go for rate or for round trip and where
  that comes from (`latency first (10 ms of queue, the default)` and
  their cap, `throughput first (legs not capped, set here)` where the
  tunnel's `relay_queue` is `off`,
  `… set by WANDERLAN_LANE_RELAY_QUEUE_MS` where that variable sets it;
  a ping beside a transfer that waits long wants latency first at both
  ends, a transfer that should get the most rate `relay_queue = "off"`
  at both ends), and a
  line per lane with the subflows of the legs (`relay lane 2: 2
  subflows, …`; in the terminal UI the column `RELAY` of the table of the
  lanes): every lane should have as many as the other lanes, and
  the lanes that carried a split bytes. `degraded: …`: no warm leg has a
  subflow on every lane, so the splits ride the one with the most lanes
  while the pool looks for a whole one.
* **`off (this box: …)`**: the relay does not run on this box, with why:
  `WANDERLAN_LANE_RELAY=0`, the architecture (x86_64 and aarch64 only),
  MPTCP missing or off (`sysctl net.mptcp.enabled`), the userspace path
  manager of `mptcpd`, MPTCP endpoints of the box's own that do more than
  open subflows (`ip mptcp endpoint show`), `the relay's network
  namespace was not made` (the unit's `CAP_SYS_ADMIN` or
  `RestrictNamespaces=net mnt` missing, a drop-in that tightens the unit,
  a container). The log says it once at the start (`journalctl -u
  wanderland | grep 'Lane relay'`); `wanderlan kernel` checks the kernel
  (`Lane relay`).
* **`off (the relay serves network "…" of this box)`**: only one network
  of a box relays, the first by name of those with encrypted tunnels.
* **`off (the tunnel has one lane)`**: nothing is split on a tunnel with
  one lane; the line `lanes:` says why it has one.
* **`off (this box shapes the tunnel with classes for VLANs …)`**, **`off (the peer runs no
  lane relay on the tunnel)`**: the tunnel has lanes because `lanes` is
  set, but nothing is split on it: `shape` and `[priority]` are set here, or the other box
  does not run the relay on the tunnel (its own status says why).
* **`on, not ready (…)`**: the relay runs at both ends but splits
  nothing now: `no leg to the peer: …` (the peer does not answer its
  hello: its relay is not up yet, or its firewall drops TCP
  51824 inside), `no warm leg to the peer with a subflow on every lane
  yet` or `warm legs lack a lane's subflow` (a lane's join does not come
  through: its firewall drops TCP 51825 to 51827, or 51804 to 51815, on
  `wlg*`, or the lane is down), `the peer refused the last splits: none for a while` (three
  in a row: 30 s unsplit, less where the peer had only started again), `as
  many connections with the peer as one may have at once` (raise [`relay_share`](configuration.md) on the box that
  has the lower number), `the tunnel's programs are not in place yet`.
  After a restart of one or both boxes this lasts some seconds (up to
  1.3.30 often 50 to 60 s); a connection opened meanwhile stays unsplit
  for as long as it lives.
* **`…; IPv4 only (…)`** at the end of `on`: the devices' connections of
  IPv6 pass unsplit through VXLAN, with why: `the peer does not take
  IPv6: 1.3.28 or older, or off there` (update it, or
  `WANDERLAN_LANE_RELAY_IPV6=0` is set there), `this box:
  WANDERLAN_LANE_RELAY_IPV6=0 here`, or `this box: no IPv6 in this box's
  relay namespace` (the kernel was booted with `ipv6.disable=1`).
  `…; IPv4 and IPv6`: both are split; `(… 3 of IPv6)` counts the splits
  of IPv6 since the start. A connection between link-local addresses, or
  with an extension header after the IPv6 header, is never split. To see
  one: `RUST_LOG=info,wanderland::relay=debug` logs each split, the
  addresses of IPv6 in brackets (`split … [fd00::31]:40000 →
  [fd00::2]:443 (VLAN 20) over …`).

* **`…; the plain way for 02:… in VLAN 10 (servers answer to another
  MAC)`**: the new connections of this device pass unsplit, at the speed of
  one lane, for 24 hours after a server at the other site answered it at
  another MAC than the one it sends from; the log names the server (`Lane
  relay: 192.0.2.5 answers 192.0.2.3 at another MAC than …`). Expected
  behind a router with a shared address (VRRP, CARP) and with network cards
  that share the load without LACP: with one MAC for both ways (LACP, or
  active-backup) such a host is split again after a restart of the daemon.
  Else another device has the same address: the MAC in the ARP table of the
  server (`ip neigh`) is the one that has it there. The first connection is
  reset; see [The server has to mean this
  device](how-it-works.md#the-lane-relay). `wanderlan settings
  relay-mac-check off` at the site of the servers turns the check off.
* **`…; packets with the MPTCP option (…)`** at the end of `on`: the
  packets of the legs are whole, 28 bytes less of data in each, with why:
  `the peer does not take them: 1.3.31 or older, or off there` (update
  it, or `WANDERLAN_LANE_RELAY_HEADERS=0` is set there),
  `WANDERLAN_LANE_RELAY_HEADERS=0 here`, `the kernel of this box refuses
  the programs: …`; `the programs are not in place yet` and `2 subflows
  began without it` pass within seconds of a start, or once a long
  transfer from before it ends; `large packets left with it, tried again
  in a while`: ten minutes long, the log says when it began; `lane 4: its
  data got no answer twice in a short time, tried again in a while`: that
  lane comes and goes, half a minute long. `…; packets
  without the MPTCP option`: it is in use both ways
  ([how](how-it-works.md#the-legs-packets-without-the-mptcp-option)).
  `(with it on lane 4: 1 subflow got no answer for a second)`: nothing gets
  through on that lane now, the others go on without the option. `(5
  that did not fit dropped)` counts the packets the programs dropped
  because they did not belong to a subflow as it is now; TCP sends them
  again. Many of them, or transfers that stall, are worth a report: set
  `WANDERLAN_LANE_RELAY_HEADERS=0` on one box (`systemctl edit
  wanderland`, `Environment=…`) and compare.

A transfer that stands for some seconds each time the internet connection
of a box was gone for a moment: from 1.4.0 the box that sends goes on as
soon as the peer answers again (see *An outage of the path* in [The lane
relay](how-it-works.md#the-lane-relay)). Its log says `Lane relay: the path
to … is back after 3.2 s: 4 waiting subflows went on at once`, and its line
`lane relay:` ends with `went on at once after 1 outage of the path (the
last 3.2 s)`. If neither is there after an outage longer than half a second
in the middle of a transfer, look in the log for the reason:

* `Lane relay: after an outage its subflows wait for their timers, up to
  some seconds: this box drops the ICMP messages …`: a firewall on the box
  drops ICMP that the box sends to itself. Let ICMP on `lo` through.
* `Lane relay: after an outage its subflows wait for their timers: …`: the
  kernel refused the BPF program or the raw socket, with why.
* Nothing at all: the transfer did not go through the lane relay (its line
  says whether it splits), `WANDERLAN_LANE_RELAY_RESUME=0` is set, or the
  box that sends runs an older version: the other box cannot do it for it.

A connection that breaks off while its device takes nothing (a paused
download) may have been reset because the box's TCP memory ran short: then
the log has `Lane relay: the TCP memory of this box is short (…)`. Where
`wanderlan status` says `new connections go the plain way: the TCP memory
of this box is short` (or that they went so a number of times since the
start), the relay had no room beside the connections that carry data at the
same time (idle ones and those that carry little do not count), or the
kernel was under pressure: those connections went through the tunnel as
without the relay, the others stayed on it. The line says what all TCP of
the box held and the first mark of `net.ipv4.tcp_mem`; `grep ^TCP:
/proc/net/sockstat` shows what all TCP of the box holds (`mem`, in pages),
`sysctl net.ipv4.tcp_mem` the kernel's three marks in the same pages (by
default by the RAM): beyond the second the relay resets connections that
stand still, beyond the third no TCP of the box sends any more. Where it
comes back, more RAM or higher marks help: the relay's budget is half of
the first mark. Before 1.3.27 the relay itself could fill that memory on a
box with little RAM: `on, not ready (no leg to the peer: no answer to the
hello within 5 s)` for about a quarter of an hour, with a `mem` beyond the
third mark at one end; up to 1.4.0 one fast connection could stand for a
second or two on a box with 1 or 2 GB. See *Memory* in [The lane
relay](how-it-works.md#the-lane-relay).

A device's connection that is reset right after it opened went to a
closed port, or to a host that did not answer within 10 s: the relay
answers the SYN at once and resets the connection once the other box
knows (see [A split](how-it-works.md#the-lane-relay)). The log has each
split at debug (`RUST_LOG=info,wanderland::relay=debug` in the daemon's
environment, `systemctl edit wanderland`), with how it ended and its
bytes. To compare with the relay off, set `WANDERLAN_LANE_RELAY=0` there
on one box (both boxes then run unsplit, and set at neither end, one
lane).

On the box itself:

* `ss -Mtni '( sport >= :51824 and sport <= :51827 ) or ( dport >=
  :51824 and dport <= :51827 )'`: the legs (MPTCP) and their first four
  subflows (TCP, the subflow being the relay port at either end), with
  their round trip, window and retransmissions; those above the fourth
  are at 51804 to 51815.
* `ip mptcp endpoint show` (a signal endpoint at the inner address for each
  possible subflow but the first on a lane server, ports 51825 to 51827 and from 51804 on),
  `ip mptcp limits show` (at least 6 subflows and 3 accepted announcements
  with legs of four subflows, 8 and 7 with eight, 30 and 15 with sixteen),
  `sysctl net.mptcp.add_addr_timeout
  net.mptcp.blackhole_timeout` (1 and 0 while the relay runs), `ip rule
  show` (priorities from 1060 and from 1076 on, `proto 88`, `iif lo`
  unless `rp_filter` is strict; up to 1.5.0 1090 to 1097) and `ip route
  show table all proto 88` (the lane tables).
* `nstat -az 'MPTcp*'`, the kernel's MPTCP counters: `MPTcpExtMPJoinSynRx`
  and `MPTcpExtMPJoinAckRx` count the joins of the lanes that came in,
  `MPTcpExtAddAddrDrop` the announcements dropped (a lane's subflow comes
  late; while the relay runs, the announcement comes again after a
  second), `MPTcpExtMPJoinSynTxCreatSkErr` joins the kernel could not
  make, `MPTcpExtNoDSSInWindow` data the sender sent past the peer's
  window (kernels before 7.4; a leg then crawls for seconds: keep
  `WANDERLAN_LANE_RELAY_SNDBUF` a quarter of the other end's receive
  buffer or less), `MPTcpExtMPFastcloseTx` and `MPTcpExtMPFastcloseRx`
  the legs reset (a split that failed, a restart), `MPTcpExtBlackhole`
  the times the kernel took a path for one that drops MPTCP and
  `MPTcpExtMPCapableSYNTXDisabled` the connections it then dialed as
  plain TCP. Before 1.3.28 a peer away for a few seconds could do that:
  `degraded: lane 2 has no subflow, …` for up to an hour, with that
  counter rising at each new leg; `sysctl -w
  net.mptcp.blackhole_timeout=3600` (writing it, with any value, ends
  it) or the update helps.

`wanderlan support` collects all of it.

## Support bundle

`wanderlan support` writes `wanderlan-support-<site>-<date>.tar.gz` (`-o`
names another file; one that exists is not overwritten), readable by its
owner only: what helps someone else to find a problem, in one archive to
attach to a report.

* `version.txt`, `uname.txt`, `os-release`: the versions of wanderlan, of
  the kernel and of the system;
* `status.json`, `check.json`, `log.json`, `network.toml`, `local.toml`,
  `history.json` of every network (those besides the default network in
  `networks/<name>/`): `wanderlan status --json`, `wanderlan check
  --json`, the event log, the configuration as `wanderlan export` prints
  it and the changes this site kept (`wanderlan history --json`, without
  the Unix users who made them);
* `kernel.json`: `wanderlan kernel --json`;
* `ip-link.json`, `ip-addr.json`, `ip-route.json`, `ip-route6.json`,
  `bridge-vlan.json`, `bridge-fdb.json`, `tc-qdisc.txt` and
  `tc-filter.txt` (on the trunks and tunnels of wanderlan): the
  interfaces, addresses, routes, VLANs, MAC addresses, qdiscs and filters
  of the box;
* `ip-rule.json`, `ip-rule6.json`, `ip-mptcp-endpoint.txt`,
  `ip-mptcp-limits.txt`, `ss-mptcp.txt` and `nstat-mptcp.txt`: the
  routing rules (the breakout's, the lane relay's by port, those of the box
  interfaces), the MPTCP
  endpoints and limits, the lane relay's legs and subflows (`ss -Mtni` of
  its ports 51824 to 51827 and 51804 to 51815 only) and the kernel's MPTCP counters (see
  [The lane relay](#the-lane-relay));
* `systemctl-status.txt`, `journal.txt` (the journal of the daemon of the
  last two days) and `nft-ruleset.txt`.

Every part is collected on its own: what could not be (the daemon does
not run, a command is missing or not allowed) is named in `errors.txt`.
A member of the group `wanderlan` gets most of it; the journal and the
nftables rules need root (`sudo wanderlan support`). The bundle holds the
addresses and names of the network, its sites and the devices in its
VLANs (their MAC addresses), but no keys: no identity, no invitation
codes, no backups. What looks like one of these or a passphrase all the
same, in the journal for example, is taken out (`(removed: a secret?)`), and
the command names the parts it was in.

## Monitoring

`wanderlan check` tells a monitoring system how a site is: one line `OK`,
`WARNING` or `CRITICAL` with what is wrong, in the words of the status line
of the terminal UI (`1 blocked, 1 down`), then a line per problem with what
to do. The exit code is that of a Nagios plugin: 0 OK, 1 WARNING (a tunnel
down, a refused change, a configuration of a neighbour that cannot be
applied here, a trunk port missing, a change waiting for
confirmation, a neighbour on another version of wanderlan, ...), 2 CRITICAL (an error, a port blocked by the loop guard,
every tunnel down, an unconfigured site, the daemon not running or not
answering within `--timeout`), 3 UNKNOWN (no permission on the socket, a
network the box does not have, a wrong `--net` or another argument it does
not take). `--json` gives the same as an object. It
needs the group `wanderlan` (or root), and checks the network chosen with
`--net`. For more than that, `wanderlan status --json` and the
[API](api.md) of the daemon have every value the status shows (the
round trip of each peer, its version, the traffic), and `wanderlan log
--json -f` the events as they come, one JSON object per line.

* **Nagios, Icinga (NRPE)**: `command[wanderlan]=/usr/bin/wanderlan check`;
  the tunnels need a moment after a start, so give it a few attempts before
  it alerts.
* **A systemd timer**: a service with `ExecStart=/usr/bin/wanderlan check`
  and `OnFailure=` the unit that sends the alert, started by a timer every
  few minutes.
