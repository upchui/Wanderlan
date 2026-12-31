<p align="center"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg"><source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg"><img alt="wanderlan" src="docs/assets/banner-dark.svg" width="880"></picture></p>

<p align="center">
  <a href="https://github.com/upchui/Wanderlan/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/upchui/Wanderlan/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/upchui/Wanderlan/actions/workflows/publish.yml"><img alt="Publish" src="https://github.com/upchui/Wanderlan/actions/workflows/publish.yml/badge.svg?branch=main"></a>
  <a href="LICENSE.md"><img alt="License: PolyForm Noncommercial 1.0.0" src="https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue"></a>
  <a href="#requirements"><img alt="Platforms: Debian 13, Ubuntu 24.04, Proxmox VE 9, Raspberry Pi OS" src="https://img.shields.io/badge/platforms-Debian%2013%20%C2%B7%20Ubuntu%2024.04%20%C2%B7%20Proxmox%20VE%209%20%C2%B7%20Raspberry%20Pi%20OS-informational"></a>
  <a href="#requirements"><img alt="Architectures: amd64, arm64" src="https://img.shields.io/badge/arch-amd64%20%C2%B7%20arm64-informational"></a>
  <a href="#installation"><img alt="APT: stable" src="https://img.shields.io/badge/APT-stable-brightgreen"></a>
  <a href="rust-toolchain.toml"><img alt="Rust 1.99" src="https://img.shields.io/badge/rust-1.99-orange"></a>
</p>

<p align="center"><b>Your network at another site, as if you had pulled a long network cable there, only over the internet.</b></p>

<a id="the-example"></a>Say the main office (`hq`), or your home, has a firewall at 10.0.0.1 with
the network 10.0.0.0/24, its DHCP server, the NAS and the printers. A second
office, a second apartment or a holiday house (`office`) should simply be
part of that network, without a network of its own there. With wanderlan, a
small Linux box at each site does that: the devices plugged into the switch
at `office` get their address from the DHCP server at `hq`, use 10.0.0.1 as
their gateway and find the NAS and the printers as if they stood next to
them.

<p align="center"><img alt="Demo of the wanderlan terminal UI on a site: the overview, the details of a peer and the other views" src="docs/screenshots/demo.gif" width="880"></p>

## Why wanderlan

* **A second office in the network of the main office.** The same
  addresses, the same file server and printers, behind the same firewall.
* **A second apartment or house in your home network.** The VLANs for the
  family, guests and smart home devices, the DNS filter, the NAS and the
  firewall rules you set up at home, also at a holiday home or at your
  parents' place: put the box there, and every device on the switch or the
  Wi-Fi access point behind it is in your home network, with the same VLANs
  (the access point's SSIDs on them), DNS and smart home.

What that means:

* **One network, not two.** The second site is not a routed network of its
  own but the same one: broadcasts and discovery (DHCP, mDNS, printers,
  NetBIOS) work like on one switch.
* **Nothing to build at the second site.** No second address range, no
  routes, no NAT, no DHCP server of its own: plug in the box, done.
* **Like a cable to the first site.** The devices at the second site go to
  the internet through the firewall of the first site, and its rules apply
  to them too. Or, VLAN by VLAN, through the second site's own internet
  (local breakout), without them noticing.
* **VLANs come along.** If the network has VLANs (staff, guests, phones), all
  of them reach the other site, or only the ones you choose per site; a VLAN
  can also arrive untagged or with another ID there.
* **More sites.** A third and fourth site join the same way.

## Features

| Feature | What it does |
|---------|--------------|
| [VLANs per site](docs/concepts.md#vlans-like-a-switch-trunk), [VLAN mappings](docs/concepts.md#vlan-mappings) | Each site takes part in all VLANs or a choice of them; its untagged traffic can be a VLAN, and VLAN 30 can be VLAN 130 at another site. |
| [Local breakout](docs/local-breakout.md) | A VLAN of a client reaches public addresses through the internet of its own site, with UPnP/NAT-PMP for its devices and a fast path for its connections. |
| [Port forwards](docs/port-forwards.md) | As a router at home: a port of the uplink of a client leads to a device of one of its VLANs, with or without a breakout, with NAT reflection. |
| [Box interfaces](docs/box-interfaces.md) | The box itself gets an address in a VLAN, by DHCP or entered, and is reached there through the tunnels (SSH and ping, unless you open more), without a change to the route of its uplink. |
| [Clients behind NAT](docs/concepts.md#clients-behind-nat) | A client opens every connection to its server itself; several clients behind one NAT are told apart by their identity. |
| [Encrypted tunnels](docs/concepts.md#encryption) | Every tunnel through WireGuard in the kernel (new tunnels by default), the control traffic always encrypted: over the internet without a VPN. A plain tunnel for a LAN at full speed. |
| [Per-tunnel keys](docs/concepts.md#identities-and-keys) | Derived from the identities of the two boxes, never sent: they authenticate and encrypt the control traffic and add a key of the pair to WireGuard. |
| [Signed changes](docs/concepts.md#signed-changes) | Every site signs what it changes with the key of its identity, and checks what it takes over: one server cannot rewrite another's clients, nor any site's key, ports or name. |
| [Confirm or roll back](docs/concepts.md#online-offline-and-confirmed-changes) | Every change must be confirmed within 60 s, otherwise the previous state comes back: a change that cuts you off undoes itself. |
| [Path MTU and MSS](docs/how-it-works.md#mtu-and-mss) | Measured to every peer; the TCP MSS is clamped to fit, and packets are split where a path loses fragments. |
| [Loop guard](docs/how-it-works.md#loops) | Split horizon and a tree keep the network free of loops; a loop through another path shuts the port down. |
| [Several networks per box](docs/concepts.md#several-networks-on-one-box) | One daemon, independent networks, each with its own identity, ports and trunk. |
| [Terminal UI](docs/terminal-ui.md) and [CLI](docs/cli.md) | Keyboard first, over SSH, with live graphs; the same changes on the command line, `--json` for the status and the measurements. |
| [BPF datapath](docs/design-decisions.md#bpf-datapath) | One small program per interface and direction, assembled by wanderlan itself: the same on every kernel from 6.12 on, Raspberry Pi and vendor kernels too. |
| [Nothing left behind](docs/installation.md#stopping-updating-and-removing) | When the service stops, for whatever reason, everything it set up is removed. |
| [Every green push in APT](docs/releases.md) | Each push to `main` that passes all tests is published as a version of its own. |

## How it works

```mermaid
flowchart LR
  subgraph HQ["hq · server"]
    hqdev["firewall 10.0.0.1<br/>DHCP, NAS 10.0.0.20"] --- hqsw["switch"]
    hqsw ---|"trunk ens19"| hqbox["wanderlan box<br/>bridge br0 · VXLAN"]
  end
  VPN{{"transport network:<br/>internet, VPN or LAN<br/>10.8.0.0/24"}}
  subgraph OFFICE["office · client of hq"]
    ofbox["wanderlan box<br/>bridge br0 · VXLAN"] ---|"trunk ens19"| ofsw["switch"]
    ofsw --- ofdev["laptop 10.0.0.57<br/>printer 10.0.0.58"]
  end
  subgraph LAB["lab · client of hq"]
    lbbox["wanderlan box<br/>bridge br0 · VXLAN"] ---|"trunk ens19"| lbsw["switch"]
    lbsw --- lbdev["devices<br/>10.0.0.x"]
  end
  hqbox <==>|"VXLAN in WireGuard"| VPN
  VPN <==>|"VXLAN in WireGuard"| ofbox
  VPN <==>|"VXLAN in WireGuard"| lbbox
```

Each site runs a small daemon (`wanderland`) with a VLAN-aware Linux bridge
and VXLAN tunnels to the other sites, and a terminal UI (`wanderlan`) to set
it up and watch it. The bridge takes the VLANs from the trunk, the tunnels
carry them over the transport network (the internet, a VPN or a LAN),
encrypted with WireGuard in the kernel, and the switches at every site are
one network. The first site is a server; every further site joins it with an
invitation code as a client and only needs to reach its server, also from
behind NAT. More in [Concepts](docs/concepts.md) and [How it
works](docs/how-it-works.md).

## Requirements

* **Linux 6.12 or later** (`uname -r`) with **Debian 13 (trixie)**, Proxmox
  VE 9, Raspberry Pi OS (64-bit, its kernels 6.12 and 6.18) or Ubuntu 24.04
  with its newer kernel (`linux-generic-hwe-24.04`; its own 6.8 is too old).
  The binaries are static (musl) for amd64 and arm64. On an older
  kernel the package does not install, and a box that runs wanderlan there
  stays on the last version for it, 1.5.3 or 1.3.31: [Older
  kernels](docs/installation.md#older-kernels).
* Per site a VM or small host with a **trunk**: an interface that carries the
  VLANs tagged (and the untagged network) to the switch or hypervisor. It
  must not be part of another bridge or bond. A mini PC with two network
  ports, a Raspberry Pi with a USB network adapter or a VM on Proxmox with
  two network interfaces: one reaches the other site, the other one is the
  trunk to the local switch.
* A **transport network** in which every site has an address: the
  internet, a VPN or a LAN; IPv4, or IPv6 for every site of a network that
  runs over IPv6 (see [IPv4 or IPv6](docs/concepts.md#ipv4-or-ipv6)).
  wanderlan needs **no VPN**: the data of a tunnel goes through WireGuard
  in the kernel (new tunnels by default), and the control traffic between
  the sites is always encrypted. A tunnel within a LAN or an existing VPN
  can run plain, at the full speed of VXLAN (see
  [Encryption](docs/concepts.md#encryption)).
  * **Servers** must reach each other and be reachable by their clients:
    UDP and TCP on the control port (default 51821: probes, configuration
    sync, joining), UDP on the tunnel port + 1 (default 51823: the
    encrypted tunnels, WireGuard) and UDP on the tunnel port (default
    51822: the plain tunnels, VXLAN). Behind a router: forward these
    ports to the box.
  * **Clients** only need to reach their server, outgoing: TCP and UDP to
    its control port, UDP to its tunnel port + 1 and its tunnel port. A
    client may sit behind NAT, several behind the same one, or over IPv6
    behind a stateful firewall (see [Clients behind
    NAT](docs/concepts.md#clients-behind-nat)).
* The kernel modules `bridge`, `vxlan`, `veth`, `sch_ingress`, `cls_bpf`,
  `nf_tables` and `wireguard`, and BPF (standard, Raspberry Pi and vendor
  kernels have them); IPv6 is not needed, also
  not for encrypted tunnels. The [lane
  relay](docs/how-it-works.md#the-lane-relay), which gives one TCP
  connection through an encrypted tunnel all its WireGuard lanes, runs on
  amd64 and arm64 (a Raspberry Pi with the 64-bit Raspberry Pi OS too)
  with MPTCP on; elsewhere the tunnels run without it. `wanderlan kernel` checks a box, also before
  it is set up: [Kernel modules and
  BPF](docs/installation.md#kernel-modules-and-bpf).

## Installation

```
sudo sh -c 'set -e; dir=$(mktemp -d); trap "rm -rf $dir" EXIT
  curl -fsSL https://upchui.github.io/Wanderlan/key.gpg -o $dir/key.asc
  gpg --homedir $dir --batch --quiet --with-colons --show-keys $dir/key.asc | awk -F: "
    /^pub:/ {n++; p = 1; next} p && /^fpr:/ {f = \$10; p = 0}
    END {exit !(n == 1 && f == \"F6C400CF318BFD47E3A6B8A77BC2D7AE669982D4\")}"
  gpg --dearmor <$dir/key.asc >$dir/key.gpg
  install -m 644 $dir/key.gpg /usr/share/keyrings/wanderlan.gpg'
echo "deb [signed-by=/usr/share/keyrings/wanderlan.gpg] https://upchui.github.io/Wanderlan/apt stable main" | sudo tee /etc/apt/sources.list.d/wanderlan.list
sudo apt update && sudo apt install wanderlan
```

The first command installs the signing key only if it is the one with the
fingerprint `F6C4 00CF 318B FD47 E3A6  B8A7 7BC2 D7AE 6699 82D4`, and
fails otherwise. (On minimal installations first `sudo apt install curl gpg`.)

Members of the group `wanderlan` use `wanderlan` without root (`sudo usermod
-aG wanderlan $USER`, then log in again). Versions and updates, what the
package installs and how it leaves the system clean:
[Installation](docs/installation.md). On the box, `man wanderlan` has every
command, option and setting in one page, and bash, zsh and fish complete
the commands and options.

## Quick start: a second site in your network

The [example from the top](#the-example): `hq` (main office, firewall 10.0.0.1, network
10.0.0.0/24) and `office` (the second site). Each has a box with `ens18`
towards the VPN (VPN addresses `10.8.0.1` at `hq` and `10.8.0.2` at
`office`) and `ens19` to the local switch.

1. [Install](#installation) wanderlan on both boxes.
2. On **`hq`** run `sudo wanderlan`. The setup wizard opens; choose **Start a
   new network**:
   * name `hq` (suggested from the host name),
   * trunk `ens19`: the port into 10.0.0.0/24 (an untagged switch port, or a
     trunk port if the network has VLANs),
   * address `10.8.0.1`, its address in the VPN,
   * VLANs empty: everything, the untagged 10.0.0.0/24 included.

   `Enter` shows the change, `Enter` (or `y`) applies it, `c` confirms it.
   Without the TUI:
   `sudo wanderlan new --name hq --address 10.8.0.1 --trunk ens19 --confirm`
   (without `--address` it takes the address of a VPN interface; it warns
   about a public address or one of the default route).
3. The invitation for the next site opens: name `office`, `Enter`. It shows
   the command for the new site, e.g. `wanderlan join 10.8.0.1 K7F3Q-9QX2M`
   (later: Sites, `i`).
4. On **`office`** run it:

   ```
   sudo wanderlan join 10.8.0.1 K7F3Q-9QX2M
   ```

   The box takes its name from the host name (`--name` to choose one) and
   its trunk itself (`--trunk ens19` if there are several candidates), gets
   its part of the configuration and reports when both sides agree. In the
   TUI the wizard offers the same under **Join an existing network**.
5. Back on **`hq`**, the overview shows `office` reachable, with round trip
   and path MTU. A new site starts offline; take it online:

   ```
   sudo wanderlan online office --confirm
   ```

   (or in the TUI: Sites `2`, select it, `o`, `a`, `Enter`, `c`).
6. Plug a laptop into the switch at `office`: it gets a 10.0.0.x address
   from the firewall at `hq`, and `ping 10.0.0.1` answers. In the TUI,
   `Enter` on `office` in the overview shows the tunnel, its traffic and the
   traffic of every VLAN.

### Good to know

* The boxes need no address in 10.0.0.0/24; their own addresses stay in the
  VPN (and their own LAN, if any).
* Only part of the network at a site: give the invitation its VLANs
  (`wanderlan invite --name office --vlans 10,20`), put the untagged traffic
  of the site into a VLAN (`--native 30`) or map VLAN IDs (`--map 30:130`:
  source VLAN 30 is VLAN 130 there); see [Everyday tasks](docs/everyday-tasks.md).
* No DHCP server of its own on the switch at the second site, otherwise the
  one network has two.
* Do not connect the two networks a second way as well (another VPN bridge,
  a cable): that is a loop. The loop guard then shuts the tunnel down until
  it is fixed.
* The tunnel is encrypted (WireGuard), so `hq` could as well be reached at
  a public address instead of the VPN: then forward TCP 51821 and UDP
  51821–51823 to its box. Between two boxes in one LAN, `wanderlan invite
  --plain` makes a plain tunnel for full speed; `wanderlan encrypt
  office off` (or `on`) switches one later.
* Speed and latency are those of the connection between the sites. Path MTU
  and TCP MSS are measured and set automatically.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/peer.svg" alt="The details of a peer in the terminal UI: graphs of its traffic and round trips, the VLANs of the tunnel"><br><sub>A peer: its traffic and round trips over time, the VLANs of the tunnel.</sub></td>
    <td width="50%"><img src="docs/screenshots/sites.svg" alt="The Sites view: every server with its clients indented below it"><br><sub>Sites as a tree: every server with its clients below it.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/vlans.svg" alt="The VLAN view: the VLAN mappings grouped by tunnel, each by source VLAN"><br><sub>VLAN mappings, grouped by tunnel.</sub></td>
    <td width="50%"><img src="docs/screenshots/breakout.svg" alt="The Breakout view: the local breakouts per VLAN with uplink and exceptions, and where IPv4 and IPv6 leave"><br><sub>Local breakout per VLAN, and where IPv4 and IPv6 leave.</sub></td>
  </tr>
</table>

<details>
<summary>More</summary>

<table>
  <tr>
    <td width="50%"><img src="docs/screenshots/log.svg" alt="The Log view: the events of the network in local time"><br><sub>The event log, filtered by level, site and text.</sub></td>
    <td width="50%"><img src="docs/screenshots/settings.svg" alt="The Settings view: the settings of this box, each with an explanation"><br><sub>The settings of this box, each with an explanation.</sub></td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/screenshots/cli-status.svg" alt="Output of wanderlan status: this site, the known sites and the tunnel neighbours"><br><sub><code>wanderlan status</code>: this site, the known sites and the tunnels.</sub></td>
    <td width="50%"><img src="docs/screenshots/cli-perf.svg" alt="Output of wanderlan perf: what limits the throughput of the box, with what helps"><br><sub><code>wanderlan perf</code>: what limits the throughput, and what helps.</sub></td>
  </tr>
</table>

</details>

## Documentation

| Page | What it covers |
|------|----------------|
| [Installation](docs/installation.md) | The kernel modules and BPF a box needs, the ports to open, versions and updates, what the package installs. |
| [Concepts](docs/concepts.md) | Servers and clients, clients behind NAT, VLANs, mappings, rights, identities and keys, encryption, several networks on one box. |
| [Local breakout](docs/local-breakout.md) | A VLAN of a client on the internet of its own site, with UPnP and NAT-PMP. |
| [Port forwards](docs/port-forwards.md) | A port of the uplink of a client to a device of one of its VLANs. |
| [Box interfaces](docs/box-interfaces.md) | An address of the box itself in a VLAN: who reaches it, its routes, its MAC address. |
| [Everyday tasks](docs/everyday-tasks.md) | Inviting sites, VLANs, mappings, breakouts, trunk ports and starting over, step by step. |
| [Configuration](docs/configuration.md) | `network.toml`, `local.toml` and every setting with its default. |
| [How it works](docs/how-it-works.md) | What the daemon builds on each site, the BPF programs, the sync, MTU and MSS, loops. |
| [Performance](docs/performance.md) | What limits the throughput, RPS, the shaper, VMs and what network cards take over. |
| [Terminal UI](docs/terminal-ui.md) | The views, their keys, and how a change is applied and confirmed. |
| [Command line](docs/cli.md) | Every command of `wanderlan`. |
| [API](docs/api.md) | The socket of the daemon for scripts: requests and answers in JSON, events, every method. |
| [Troubleshooting](docs/troubleshooting.md) | Messages and symptoms, and what to do about them. |
| [Project decisions](docs/design-decisions.md) | Why wanderlan is built the way it is. |
| [Development](docs/development.md) | Building and testing in Docker, benchmarks, the crates. |
| [Releases](docs/releases.md) | How every green push reaches the APT repository; tagged releases. |
| [Security](SECURITY.md) | How to report a vulnerability in private. |

## Development

Everything builds and runs in Docker; nothing else is needed on the
development machine. `scripts/check.sh` runs fmt, clippy and the tests; the
other scripts, the integration tests and the benchmarks are in
[Development](docs/development.md).

## License

wanderlan is licensed under the [PolyForm Noncommercial License
1.0.0](LICENSE.md): free for any noncommercial purpose (personal use, hobby
projects, research, charitable and educational organizations, public
institutions). Commercial use needs a license of its own from the licensor.
Versions published before 2026-11-29 were under MIT OR Apache-2.0 and stay
so.

Required Notice: Copyright 2026 Alexander Huthansl
