[← README](../README.md) · [Documentation](README.md)

# Port forwards

A **port forward** does what a router at home does with one: a port (or a
range of ports) of the uplink of a client leads to a device of one of its
VLANs. Someone on the internet connects to the client's address on port 443,
and reaches the camera at `10.30.0.5` port 8443. It works with or without a
[local breakout](local-breakout.md) of that VLAN.

```toml
forward = [
  { name = "camera", vlan = 30, proto = "tcp", port = 443, to = "10.30.0.5:8443" },
  { name = "games", vlan = 30, proto = "both", port = "27015-27030", to = "10.30.0.7" },
  { vlan = 40, port = 2222, to = "10.40.0.9:22", from = ["198.51.100.0/24"] },
]
```

Each forward has:

* the **protocol**: TCP, UDP or both;
* the **port outside**, or a range (`8000-8010`): a range keeps its numbers
  at the device;
* the **device**: its address in the VLAN, and its port where it is another
  one than outside;
* optional: only from some **senders** (`from`), the **uplink** it comes in
  at, **NAT reflection** (on by default), and **on or off** (off: kept in
  the list, the port is closed).

In the terminal UI: NAT (`5`), `n` adds one, `Enter` changes it, `Space`
switches it off and on, `d` removes it. On the command line:
`wanderlan forward add lab 30 tcp 443 10.30.0.5:8443 --name camera`,
`wanderlan forward off lab camera`, `wanderlan forward remove lab 1`, and
`wanderlan forward` lists them, for this site with whether each is open.

![The NAT view of the terminal UI: the port forwards of the clients, grouped by tunnel](screenshots/nat.svg)

*The NAT view (`5`): the port forwards per tunnel, for this site whether each is open.*

## Only clients, at their own trunk

**Only clients forward ports.** A server is where the gateways and firewalls
of its VLANs are: they forward its ports. So the NAT view and `wanderlan
forward` offer only clients, a site that becomes a server loses its forwards
in the same change, and a forward of a server is ignored with a warning.

The device must be at the **trunk of the client** (in the segment of its
tunnel to its server): the box reaches it there, like the devices of a
breakout. A device of the same VLAN at another site is not reached.

Port forwards bypass the firewall of the network, so they are part of the
client's tunnel: **who changes the tunnel decides** ("Changes", see [Who may
change what](concepts.md#who-may-change-what)), and signs them with the
rest of the tunnel ([signed changes](concepts.md#signed-changes)).

## What the device sees

The box reaches the device through a router of its own in the VLAN, the one
a breakout uses (it has one for the forwards also where the VLAN has no
breakout). The answers of the device must come back to the box:

* **Without a breakout** of the VLAN the device would answer through its
  gateway, the one of the network. So it sees the box as the sender
  (`192.0.0.8`, the address of the box's router in every VLAN), answers it,
  and the box sends the answer on. A web server logs `192.0.0.8` then, not
  the address of the visitor.
* **With a breakout** its answers to public addresses leave through the box
  anyway: it sees the **real sender**. Only where the sender is one the
  breakout does not reach (a private address, e.g. of the network in front
  of the uplink, or one of the exceptions) it sees `192.0.0.8` again.

**IPv6** needs a breakout of the VLAN with IPv6: only then do the answers of
the device come back to the box. The device needs an address the box can
reach in the VLAN; the box takes connections at the global addresses of its
uplink. A sender with a private IPv6 address (ULA) is not answered.

## NAT reflection

A device of the VLAN can reach a forward by the public address of the site
too, as from outside: `https://camera.example.com` works at home and on the
way. That is **NAT reflection** (also NAT loopback, or hairpin NAT).

* With a breakout of the VLAN the box does it itself: what a device sends to
  a public address of the box goes to the device of the forward, which sees
  the box as the sender.
* Without one, the device's connection goes to the gateway of the network,
  out to the internet and comes in at the uplink of the box like any other:
  that works by itself where the gateway lets it.

`reflection = false` (field "NAT reflection", or `--reflection off`) turns
it off for one forward.

## The uplink, and a router in front

A forward comes in at the uplink of its VLAN: the one of its breakout, else
the interface of the default route; `uplink = "ens20"` chooses another one
(a VLAN with a breakout takes the breakout's). All forwards of a VLAN come in
at the same uplink, and two forwards that are on may not take the same port
of it.

Behind a router of its own (the uplink has only a private address, e.g.
`192.168.1.50`) the box takes the port only up to that router: forward the
port there to the box too. The NAT view says so above the forwards and at
each forward; `wanderlan forward` and `wanderlan status` too.

## What else to know

* The ports of wanderlan (the control port of the site with TCP or UDP, its
  tunnel port with UDP) are no forward, nor are those of another network of
  the box: a network whose port a forward of an earlier network takes gets
  nothing, a forward of a later network that takes a port of an earlier one
  is left out (the status says so). A port the box uses itself (e.g. 22
  for SSH) can be one: from the uplink the forward takes it then, and the
  status says so.
* The ports of forwards are never given to UPnP or NAT-PMP; a port a device
  opened that a new forward takes closes.
* Established connections of a forward take the [fast
  path](local-breakout.md) of the breakouts where it is on. A change of a
  forward takes every connection back to the full way at once, and the
  connections it no longer lets in (removed, switched off, `from`
  narrowed, another device) are cut in connection tracking: a forward that
  is removed or switched off never stays open, not even for a connection
  that was open.
* Another firewall of the box with a drop policy on forwarded packets
  (ufw) stops the forwards as it stops the breakouts; the status says so.
  Docker's chain `DOCKER-USER` lets them in (see [Local
  breakout](local-breakout.md)).
* Older sites do not read a network with port forwards: update all sites
  first.
