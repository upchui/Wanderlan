[← README](../README.md) · [Documentation](README.md)

# Documentation

The [README](../README.md) says what wanderlan is for and has the
requirements, the installation and a quick start. These pages have the
details.

| Page | What it covers |
|------|----------------|
| [Installation](installation.md) | The kernel modules and BPF a box needs, the ports to open in a firewall, versions and updates, what the package installs, backup and moving a box, and how the network managers leave wanderlan's interfaces alone. |
| [Concepts](concepts.md) | Servers and clients, clients behind NAT, a server behind a router, VLANs like a switch trunk, VLAN mappings, who may change what, identities and keys, encryption, confirmed changes and several networks on one box. |
| [Local breakout](local-breakout.md) | A VLAN of a client reaches public addresses through the internet of its own site, with a fast path, and UPnP and NAT-PMP for its devices. |
| [Port forwards](port-forwards.md) | A port of the uplink of a client leads to a device of one of its VLANs, as a router at home does it, with or without a local breakout. |
| [Box interfaces](box-interfaces.md) | An address of the box itself in a VLAN, by DHCP or entered: who reaches it and which services, its routes beside those of the uplink, its MAC address, its state. |
| [Everyday tasks](everyday-tasks.md) | Inviting sites, choosing VLANs, mappings, breakouts and trunk ports, the traffic graphs and starting over, in the terminal UI and on the command line. |
| [Configuration](configuration.md) | `network.toml` and `local.toml`, every setting with its default, and how the files are checked. |
| [How it works](how-it-works.md) | What the daemon builds on each site, its BPF programs, the synchronisation, path MTU and MSS, loops and the service. |
| [Performance](performance.md) | What limits the throughput, encrypted and plain tunnels, RPS and the shaper, test labs in VMs and what network cards take over. |
| [Terminal UI](terminal-ui.md) | The views of `wanderlan`, their keys, and how a change is reviewed, applied and confirmed. |
| [Command line](cli.md) | Every command of `wanderlan` and its options. |
| [API](api.md) | The socket of the daemon for scripts: requests and answers in JSON, the events and every method. |
| [Troubleshooting](troubleshooting.md) | Messages and symptoms, and what to do about them, the support bundle and monitoring. |
| [Project decisions](design-decisions.md) | Why wanderlan is built the way it is. |
| [Development](development.md) | Building and testing in Docker, the benchmarks and the crates. |
| [Releases](releases.md) | How every green push to `main` becomes a version in the APT repository, tagged releases and the signing key. |
| [Security](../SECURITY.md) | How to report a vulnerability in private, and which versions get fixes. |
