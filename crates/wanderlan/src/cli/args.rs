//! The command line of `wanderlan`: its subcommands and their arguments.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use wanderlan_core::api::{self, SiteRules};
use wanderlan_core::config::{BreakoutCheck, CheckGateway, VlanSet};
use wanderlan_core::identity::SiteId;
use wanderlan_core::times;

/// Environment variable that chooses the network ([`Args::net`]).
const NET_ENV: &str = "WANDERLAN_NET";

/// Command line of `wanderlan`. Without a subcommand the interactive
/// terminal UI starts.
#[derive(Debug, Parser)]
#[command(name = "wanderlan", version = wanderlan_core::version_line(), about)]
pub struct Args {
    /// Socket of the daemon.
    #[arg(long, global = true, env = api::SOCKET_ENV, default_value = api::SOCKET_PATH)]
    pub socket: PathBuf,
    /// The network of this box to work on (`wanderlan networks` lists
    /// them); without it the default network.
    #[arg(long = "net", global = true, env = NET_ENV, value_name = "NAME")]
    pub net: Option<String>,
    /// Enable mouse support in the terminal UI.
    #[arg(long)]
    pub mouse: bool,
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the state of this site and its peers.
    ///
    /// This site, all known sites with role and link, the tunnel
    /// neighbours (each with what the pacer of its tunnel measures of the
    /// TCP through it: rate, round trip, bytes in flight, connections, and
    /// the retransmissions beside the loss budget; in `--json`: `pacer`),
    /// what the BPF programs counted (frames split, Packet Too Big sent,
    /// frames through the detour of the split, frames dropped for the
    /// mappings), how they get at the
    /// frames (directly or through helpers, why, and those that fell back),
    /// where they hang (TCX links or filters of cls_bpf, and why) and each
    /// program per interface and direction with what it does (in `--json`:
    /// `bpf_access`, `bpf_attach` and `bpf_programs`).
    Status {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check this site for monitoring (Nagios, Icinga, a systemd timer): a
    /// line OK, WARNING or CRITICAL with what is wrong, then a line per
    /// problem. Exit code 0 (OK), 1 (WARNING), 2 (CRITICAL: also a daemon
    /// that does not run or answer), 3 (UNKNOWN: no permission, no such
    /// network, wrong arguments).
    ///
    /// The words are those of the status line of the terminal UI. It needs
    /// the group `wanderlan` (or root) and checks the network chosen with
    /// `--net`.
    Check {
        /// Print JSON.
        #[arg(long)]
        json: bool,
        /// How long to wait for the daemon's answer.
        #[arg(long, default_value = "10s", value_parser = times::parse_duration)]
        timeout: Duration,
    },
    /// Check a network.toml (and optionally a local.toml) for errors.
    Validate {
        /// The network.toml to check.
        file: PathBuf,
        /// A local.toml to check together with the network.
        #[arg(long)]
        local: Option<PathBuf>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Apply a configuration; it is rolled back unless confirmed in time.
    ///
    /// Without --network/--local the files in /etc/wanderlan are applied.
    /// `--dry-run` needs the files (`--network`, `--local`); `wanderlan
    /// validate` checks files without the daemon.
    Apply {
        /// network.toml to apply.
        #[arg(long)]
        network: Option<PathBuf>,
        /// local.toml to apply (default: the running one).
        #[arg(long)]
        local: Option<PathBuf>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Make the pending change permanent.
    Confirm,
    /// Revert the pending change now.
    Rollback,
    /// Write an example network.toml and local.toml.
    ///
    /// The same examples are in /usr/share/doc/wanderlan/examples.
    Init {
        /// Directory to write the files to; prints them if omitted.
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Print the running network.toml (on a client: its part of the network).
    Export,
    /// Show the live traffic of one VLAN on every port of this site and
    /// the MAC addresses in it.
    Vlan {
        /// The VLAN of the network (the source VLAN), e.g. 20, or `native`
        /// (the untagged traffic).
        vid: String,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the learned MAC addresses with the IP addresses, names and
    /// vendors of the devices, grouped by VLAN.
    Macs {
        /// Only the devices that match every word: a MAC (also without
        /// separators), a part of an IP address, a name, vendor, port or
        /// site; `vlan:20` takes VLAN 20 only.
        filter: Vec<String>,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Re-enable a port shut down by the loop guard (a confirmed change
    /// does that too).
    Unblock {
        /// The site whose tunnel it is, or the port (a tunnel interface or a
        /// trunk port).
        port: String,
    },
    /// Show the event log.
    ///
    /// The last 1000 events of the network, kept while the daemon runs; the
    /// journal has them too (`journalctl -u wanderland`).
    Log {
        /// Keep printing new events.
        #[arg(short, long)]
        follow: bool,
        /// Print each event as a JSON object on a line of its own.
        #[arg(long)]
        json: bool,
    },
    /// Measure the path MTU to all peers now.
    Probe,
    /// Look at what limits the throughput of this box: the load of the
    /// cores (with WireGuard's workers), the receive and send queues, packet
    /// sockets that copy every sent packet, the path MTU, connection
    /// tracking. Best during a transfer between devices behind the trunks.
    ///
    /// It shows the network work of each core, the receive queues with the
    /// RPS settings, full send queues, packet sockets for all protocols,
    /// split packets and connection tracking, and what helps.
    Perf {
        /// How long to watch (at most 30 s).
        #[arg(
            long,
            default_value_t = api::PERF_SECONDS,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(api::PERF_MAX_SECONDS))
        )]
        seconds: u32,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check what this kernel has for wanderlan: whether it is new enough
    /// (6.12 or later), the modules (loaded, built in, loadable or missing)
    /// and which function works here, and what it lacks where it does not.
    /// Runs without the daemon, also before setting up; exit code 1 if
    /// wanderlan cannot run on this kernel.
    ///
    /// As root also whether the BPF programs can read the frames directly
    /// (without `CAP_PERFMON`; else they go through helpers), whether they
    /// can hang on TCX links (and why not), whether the programs of the
    /// tunnels load with the blocks that measure and steer their TCP for the
    /// pacer (and why not: they run without them), and the programs of
    /// wanderlan on the interfaces now (TCX or cls_bpf), with what of other
    /// software runs before them.
    Kernel {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Measure with a peer whether spreading the receive work over the cores
    /// (RPS) helps, on both boxes, and keep the better setting (about 30 s
    /// of full load per stage, only on request).
    ///
    /// For `rps_transport = "auto"` (or `rps_tunnel`) here or there: both
    /// cards keep what all their tunnels speak for (the tunnel interfaces
    /// take 30 s more). Where the sending box limited the test and no
    /// setting received 10 % more than another, a box keeps what it had
    /// (inconclusive).
    Tune {
        /// The peer.
        site: String,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Measure the throughput to a peer: TCP between the boxes over the
    /// transport network, and frames through the tunnel, both ways. Towards
    /// a client behind NAT, start it on the client.
    ///
    /// It says what the result means (the CPU of a box as the limit, a
    /// sender that could not send faster, a tunnel far below TCP with
    /// losses, a tunnel above what one TCP connection reached, an
    /// asymmetric uplink, split frames) and shows the test before with that
    /// peer for comparison (`previous` in `--json`).
    Speedtest {
        /// The peer.
        site: String,
        /// Seconds per measurement (at most 10).
        #[arg(
            long,
            default_value_t = api::SPEEDTEST_SECONDS,
            value_parser = clap::value_parser!(u32).range(1..=i64::from(api::SPEEDTEST_MAX_SECONDS))
        )]
        seconds: u32,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Invite a new site: prints the command to run there.
    ///
    /// Works on every site of the network. The code can be used once and is
    /// valid for a day (see --valid), or until it is deleted.
    /// Without `list` or `delete` it creates one with the rules of the
    /// options.
    Invite {
        #[command(subcommand)]
        action: Option<InviteAction>,
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// Take a site online: its tunnels come up (sites that joined with an
    /// invitation start offline). A site added by hand goes online with the
    /// key of its box (--identity).
    Online {
        /// The site.
        site: String,
        /// The identity of the box of a site added by hand, confirmed: the
        /// key `wanderlan status` shows on that box (44 characters). Its
        /// network and its tunnels are taken only from the box that holds
        /// it; the status here shows the key the site offers.
        #[arg(long, value_name = "KEY", value_parser = parse_identity)]
        identity: Option<SiteId>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Take a site offline: its tunnels go down until it is online again.
    Offline {
        /// The site.
        site: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Set who changes the tunnel of a client to its server: its VLANs,
    /// mappings, the VLANs of that tunnel, breakouts, port forwards and
    /// online state.
    /// "server": only its server, "client": only the client, "both". Its
    /// address, its server and removing it stay with its server.
    ///
    /// Example: `wanderlan manage office both` lets "office" change its tunnel
    /// too.
    Manage {
        /// The site (a client).
        site: String,
        /// "server", "client" or "both"; without it: who does now.
        #[arg(value_parser = ["server", "client", "both"])]
        changes: Option<String>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Rename a site: this site always, a client of this site too.
    /// Everything that names it follows, on every site.
    ///
    /// Example: `wanderlan rename site5 lab`.
    Rename {
        /// The site.
        site: String,
        /// Its new name (a-z, 0-9 and -, at most 12 characters).
        new_name: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Make a site a server (connected with the other servers) or a client
    /// of another site (its only tunnel leads there).
    ///
    /// Its new tunnels run through WireGuard unless `--plain`: those of a
    /// site made a server to the other servers, the one of a site made a
    /// client to its server. A client that moves to another server keeps
    /// how its tunnel runs (`--plain` makes it plain).
    ///
    /// Examples: `wanderlan role office client hq`, `wanderlan role dc server`.
    Role {
        /// The site.
        site: String,
        /// "server" or "client".
        #[arg(value_parser = ["server", "client"])]
        role: String,
        /// For "client": its server, the site it is plugged into.
        #[arg(value_name = "SERVER")]
        uplink: Option<String>,
        /// Its new tunnels run in the clear, not through WireGuard.
        #[arg(long)]
        plain: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Set the own VLANs of a site: on its trunk and towards its own clients
    /// only, never towards its server. A site may always set its own.
    ///
    /// Example: `wanderlan own-vlans site2 50,60-70`, `wanderlan own-vlans site2 none`.
    #[command(name = "own-vlans")]
    OwnVlans {
        /// The site.
        site: String,
        /// VLANs, e.g. 50,60-70, or "none".
        vlans: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// The local internet breakout of VLANs of a client: their public IPv4
    /// and IPv6 destinations leave through that site's own uplink
    /// (masqueraded) instead of the tunnel to its server; private
    /// destinations and the exceptions still go through the tunnel. "off":
    /// all through the tunnel again. A server breaks out nothing (the
    /// gateways are there). Without arguments: the breakouts of this site.
    ///
    /// Examples: `wanderlan breakout office 10,20 on`,
    /// `wanderlan breakout office 20 on --uplink ens20 --except 203.0.113.0/24`,
    /// `wanderlan breakout office 20 off`,
    /// `wanderlan breakout --forget 20`.
    Breakout {
        /// The site (none: show the breakouts of this site).
        site: Option<String>,
        /// VLANs (in the network), e.g. 10,20 or 10-20.
        vlans: Option<String>,
        /// "on" or "off".
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
        /// The interface of that site the VLANs leave by; "auto": the one
        /// of its default route.
        #[arg(long)]
        uplink: Option<String>,
        /// Destinations that still go through the tunnel, e.g.
        /// 203.0.113.0/24,2001:db8::/32; "none": no exceptions.
        #[arg(long)]
        except: Option<String>,
        /// Whether the devices of the VLANs may open ports on the uplink
        /// themselves, so the internet reaches them there (UPnP and
        /// NAT-PMP, answered by the box; IPv4): "on" or "off".
        #[arg(long, value_parser = ["on", "off"])]
        upnp: Option<String>,
        /// With UPnP: NAT-PMP too ("on") or UPnP alone ("off", as --upnp on
        /// leaves it where UPnP was off; NAT-PMP takes the sender address on
        /// trust, UDP: one device can open a port to another).
        #[arg(long, value_parser = ["on", "off"])]
        natpmp: Option<String>,
        #[command(flatten)]
        check: Box<CheckArgs>,
        #[command(flatten)]
        forget: Box<ForgetArgs>,
        /// Print the breakouts of this site as JSON (without arguments).
        #[arg(
            long,
            conflicts_with_all = [
                "site", "uplink", "except", "upnp", "natpmp", "check", "check_mode",
                "check_silent", "check_remember", "check_outage", "check_wait", "check_gateway",
                "forget", "confirm", "dry_run", "timeout"
            ]
        )]
        json: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Limit the VLANs of the tunnel between two sites (on top of the VLANs
    /// both take part in), or lift the limit ("all"). "none": the tunnel
    /// carries no VLAN.
    ///
    /// Example: `wanderlan tunnel-vlans server2 server3 30-40`.
    #[command(name = "tunnel-vlans")]
    TunnelVlans {
        /// One end of the tunnel.
        site: String,
        /// The other end.
        other: String,
        /// VLANs, e.g. 30-40; "all" (no limit) or "none".
        vlans: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Let a tunnel run through WireGuard ("on") or in the clear ("off").
    ///
    /// One site: the tunnel of a client to its server; two sites: the tunnel
    /// between them (two servers, or a client and its server); `--all`:
    /// every tunnel this site may change (it names the others). Who may is
    /// who changes the tunnel otherwise: as the option of the client says
    /// (`wanderlan manage`), between servers every server.
    ///
    /// An encrypted tunnel needs UDP on the tunnel port + 1 (51823 by
    /// default) open at the end that listens: at the server of a client
    /// (the client connects, also from behind NAT), at both servers between
    /// servers. New tunnels are encrypted unless made with `--plain`
    /// (`wanderlan invite`, `wanderlan role`, `wanderlan site add`).
    ///
    /// Examples: `wanderlan encrypt natc1 on`, `wanderlan encrypt site2 site3 off`,
    /// `wanderlan encrypt --all on --confirm`.
    Encrypt {
        /// The site (a client: its tunnel to its server), or both ends of
        /// the tunnel; then "on" or "off". With --all only "on" or "off".
        #[arg(value_name = "SITE", num_args = 1..=3, required = true)]
        words: Vec<String>,
        /// Every tunnel this site may change.
        #[arg(long)]
        all: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Sites by hand: add one, remove one, or set its VLANs. A new site
    /// usually joins with an invitation instead (`wanderlan invite`).
    ///
    /// Examples: `wanderlan site add lab 10.8.0.5 --server hq --vlans 10,20`,
    /// `wanderlan site vlans lab default`, `wanderlan site remove lab`.
    Site {
        #[command(subcommand)]
        action: SiteAction,
    },
    /// Set the VLANs of the network: every site takes part in them unless
    /// it has VLANs of its own (`wanderlan site vlans`).
    ///
    /// Example: `wanderlan vlans native,10-50`, `wanderlan vlans all`.
    Vlans {
        /// VLANs, e.g. native,10-50, or "all" (every VLAN and the untagged
        /// traffic).
        vlans: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// VLAN mappings: a VLAN of the network (the source VLAN) has another
    /// ID on the trunk of one site (the mapped VLAN), or is untagged there
    /// ("native").
    ///
    /// Examples: `wanderlan map add lab 30 native`,
    /// `wanderlan map add office 20 120`, `wanderlan map del lab 30`.
    Map {
        #[command(subcommand)]
        action: MapAction,
    },
    /// The settings of this site: shown, or one of them changed. They change
    /// this site only; every site sets its own.
    ///
    /// Example: `wanderlan settings`, `wanderlan settings commit-timeout 2m`,
    /// `wanderlan settings control-port 52821 --confirm`,
    /// `wanderlan settings tunnel-mode hq nat`,
    /// `wanderlan settings tunnel-address hq 203.0.113.20`,
    /// `wanderlan settings loss-budget hq 1%`,
    /// `wanderlan settings relay-queue hq 10ms`,
    /// `wanderlan settings split-size hq off`,
    /// `wanderlan settings shape hq 90mbit`,
    /// `wanderlan settings lanes hq 3`,
    /// `wanderlan settings lanes-max hq 8`,
    /// `wanderlan settings storm-vlan 20 5000`,
    /// `wanderlan settings priority 20 voice`.
    Settings {
        /// The setting to change; without it all are shown.
        setting: Option<SettingName>,
        /// Its value, or "default" (the network's). For tunnel-mode,
        /// tunnel-address, loss-budget, relay-queue, split-size and lanes
        /// (and shape and lanes-..., for one tunnel): the site at the other
        /// end of the tunnel; for storm-vlan and priority: the VLAN.
        value: Option<String>,
        /// For tunnel-mode: nat or auto; for tunnel-address: an IP address
        /// or default; for loss-budget: a share such as 1%, auto or off;
        /// for relay-queue: auto, off, or milliseconds such as 25ms;
        /// for split-size: auto, off, or bytes such as 1452;
        /// for shape of one tunnel: auto, off, a rate such as 90mbit, or
        /// default (as the box); for lanes: 1 to 16 or auto; for lanes-...
        /// of one tunnel: its value or default (as the box);
        /// for storm-vlan: frames/s, off or default; for priority: voice,
        /// video, bulk or default (without it: shown).
        mode: Option<String>,
        /// Print all settings as JSON.
        #[arg(long, conflicts_with_all = ["setting", "confirm", "dry_run", "timeout"])]
        json: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// The trunk ports: of the tunnel to a site (a segment of its own on this
    /// site; "default": the default trunk again), or with this site's own
    /// name the ports of the default trunk. Several ports separated by
    /// commas are bridged like the ports of a switch.
    ///
    /// Example: `wanderlan trunk lab ens21,ens22`, `wanderlan trunk hq ens19,ens20`.
    Trunk {
        /// The site at the other end of the tunnel, or this site.
        site: String,
        /// Local interfaces (e.g. ens20 or ens20,ens21), or "default".
        interface: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Start a new network with this site as its first site, like the
    /// setup in `wanderlan`; other sites join with `wanderlan invite`.
    ///
    /// Example: `wanderlan new --trunk ens19 --confirm`.
    ///
    /// Only on an unconfigured site. With an IPv6 `--address` the network
    /// runs over IPv6.
    New {
        /// Name of this site (default: the host name).
        #[arg(long)]
        name: Option<String>,
        /// Its address in the transport network, IPv4 or IPv6 (default:
        /// that of a VPN interface, else another one, the one of the
        /// default route last).
        #[arg(long)]
        address: Option<IpAddr>,
        /// Interface carrying the VLANs (default: the only interface that
        /// carries neither the transport network nor the default route).
        #[arg(long)]
        trunk: Option<String>,
        /// VLANs of the network, e.g. native,10-50 (default: all of them and
        /// the untagged traffic).
        #[arg(long)]
        vlans: Option<String>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Join an existing network with an invitation.
    ///
    /// Run on a new site: `wanderlan join <address> <code>` as printed by
    /// `wanderlan invite` on any site of the network. From outside the LAN
    /// or VPN of the inviting site, give the public address of the router
    /// in front of it instead, which forwards its ports to it with the same
    /// numbers: this box then reaches that site there (`wanderlan settings
    /// tunnel-address`).
    ///
    /// Only on an unconfigured site. An IPv6 address with a port goes in
    /// brackets: `[2001:db8::1]:51821`.
    Join {
        /// Address of the site that created the invitation (`ip`,
        /// `ip:port`, or over IPv6 `[ip]:port`), or of the router in front
        /// of it that forwards its ports.
        target: String,
        /// The invitation code.
        code: String,
        /// Name of this site (default: the host name).
        #[arg(long)]
        name: Option<String>,
        /// Interface carrying the VLANs (default: the only interface that
        /// leads neither to the inviting site nor to the default route).
        #[arg(long)]
        trunk: Option<String>,
    },
    /// Remove everything wanderlan set up on this site: bridge, tunnels,
    /// rules, configuration and invitations. The site is unconfigured again.
    Reset {
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// The networks of this box: one box can take part in several
    /// networks, each with its own sites, identity and ports.
    Networks {
        #[command(subcommand)]
        action: Option<NetworksAction>,
    },
    /// The ports the devices opened at the breakouts of this site (UPnP,
    /// NAT-PMP), and closing them.
    Upnp {
        #[command(subcommand)]
        action: Option<UpnpAction>,
    },
    /// Port forwards of clients: a port of the uplink of a client leads to
    /// a device of one of its VLANs, as a router at home does it (also
    /// without a local breakout). Only clients forward ports; a server has
    /// the gateways. Without arguments: the forwards of the network.
    Forward {
        #[command(subcommand)]
        action: Option<ForwardAction>,
    },
    /// Addresses of this box itself in VLANs of the network: an interface
    /// per VLAN, reached through the tunnels and from the trunk like any
    /// device there (SSH and ping, unless set otherwise). With a VLAN
    /// gateway any routed network can reach it. Use --allow-from to
    /// restrict access. Without arguments: the interfaces of this box.
    Interface {
        #[command(subcommand)]
        action: Option<InterfaceAction>,
    },
    /// The changes of the network this site kept (its last 100 revisions):
    /// when each was confirmed here, how it came (made here and by whom,
    /// via a peer, a join, the files), which sites signed it and how many
    /// lines it changed. With a revision: what it changed.
    ///
    /// Example: `wanderlan history`, `wanderlan history 42`.
    History {
        /// Show what this revision changed against the one kept before it.
        revision: Option<u64>,
        /// Show the newest so many.
        #[arg(short = 'n', long, default_value_t = 20)]
        count: usize,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Take back the change that made a revision; the changes after it stay
    /// (refused where one of them changed the same part again, or where
    /// this site did not keep the revision before it). With --to: the
    /// whole network as it was at a revision (later changes and the sites
    /// added since go, sites removed since come back). Applied like every
    /// change: who may change what and the signatures count.
    ///
    /// Example: `wanderlan revert 42 --dry-run`, `wanderlan revert --to 41`.
    Revert {
        /// The revision whose change is taken back (`wanderlan history`
        /// lists them).
        #[arg(required_unless_present = "to", conflicts_with = "to")]
        revision: Option<u64>,
        /// Put the whole network back as it was at this revision.
        #[arg(long, value_name = "REVISION")]
        to: Option<u64>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Back up this box (as root): the identity, the confirmed
    /// configuration, the signatures and the invitations of every network
    /// it is part of, in a file encrypted with a passphrase (asked twice, or
    /// the first line of --passphrase-file). `wanderlan restore` puts it
    /// back.
    Backup {
        /// The file to write (default: wanderlan-<site>-<date>.backup here).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Read the passphrase from the first line of this file.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Put a backup back (as root): on a new box, or on this one after
    /// `wanderlan reset`. Its networks must not be configured here; they
    /// come back with the same identity and configuration, as after a
    /// restart.
    Restore {
        /// The file of `wanderlan backup`.
        file: PathBuf,
        /// The trunk of this box instead of the one in the backup (other
        /// hardware): INTERFACE where the backup holds one network, else
        /// NETWORK=INTERFACE for each network that takes another one
        /// (repeatable); trunks of single tunnels with ports this box does
        /// not have are dropped.
        #[arg(long, value_name = "[NETWORK=]INTERFACE")]
        trunk: Vec<String>,
        /// Read the passphrase from the first line of this file.
        #[arg(long, value_name = "FILE")]
        passphrase_file: Option<PathBuf>,
    },
    /// Write a support bundle: an archive with the status, the check, the
    /// log and the configuration of every network, the kernel, the
    /// interfaces, routes and rules of this box and the journal of the
    /// daemon; no keys. As root it holds more (the journal, nftables).
    Support {
        /// The file to write (default:
        /// wanderlan-support-<site>-<date>.tar.gz here).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// How a change is applied: the flags every command that changes the
/// configuration takes.
#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct ChangeArgs {
    /// Confirm the change right away.
    ///
    /// Except where the change attaches a trunk port that carries the
    /// addresses of the box, its default route or the tunnel packets (one
    /// is attached already where it is in a trunk of the confirmed
    /// configuration and a port of a bridge): then the change is applied
    /// and its countdown runs, with the reason, and the command still ends
    /// with exit code 0. Without `--confirm`, run `wanderlan confirm` within
    /// the commit timeout (or `--timeout`), else the change is rolled back.
    #[arg(long, conflicts_with = "dry_run")]
    pub confirm: bool,
    /// Only show what would change (the diff and what the check finds);
    /// nothing is applied.
    ///
    /// Exit code 1 if the daemon would refuse the change.
    #[arg(long, conflicts_with = "timeout")]
    pub dry_run: bool,
    /// Time to confirm, e.g. 60s (default: the commit timeout).
    #[arg(long, value_parser = times::parse_duration, conflicts_with = "confirm")]
    pub timeout: Option<Duration>,
    /// The identity a user confirms for a site with the change (`wanderlan
    /// online <site> --identity <key>`): no flag of its own.
    #[arg(skip)]
    pub identity: Option<api::SiteIdentity>,
}

/// The breakout check of `wanderlan breakout`: each one left out stays as
/// it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct CheckArgs {
    /// The breakout check: every new connection of the breakout passes at
    /// once, a test packet of the same device to the same destination goes
    /// through the tunnel and the firewall of the server site, and what
    /// that firewall refuses is cut. Where the test ends: "firewall" (TTL
    /// 1, at the gateway; only for pfSense and OPNsense, whose rules come
    /// before the TTL), "behind" (TTL 2, at the router behind it; any
    /// firewall), "destination" (a real attempt, the destination sees it)
    /// or "off" (the default).
    ///
    /// Set the firewall's Block rules to Reject: then it answers what it
    /// refuses, and wanderlan sees a refusal at once and unambiguously.
    #[arg(long, value_parser = ["firewall", "behind", "destination", "off"])]
    pub check: Option<String>,
    /// What a new connection does until the firewall has answered: "fast"
    /// (it passes at once and is cut shortly after when the firewall
    /// refuses it; while the server does not answer, everything passes
    /// untested; the default) or "strict" (its first packet waits in the
    /// box, one round through the tunnel; without a verdict nothing leaves,
    /// and while the server does not answer the breakout is closed for new
    /// connections). "strict" needs --check-gateway and goes neither with
    /// --upnp on nor with --check-silent allow.
    #[arg(long, value_parser = ["fast", "strict"])]
    pub check_mode: Option<String>,
    /// What a test without an answer means: "block" (refused, as a Block
    /// rule drops silently; the default) or "allow" (only an answer that
    /// refuses cuts).
    #[arg(long, value_parser = ["block", "allow"])]
    pub check_silent: Option<String>,
    /// How long a verdict holds for new connections of the same device to
    /// the same destination and port, 1 to 86400 seconds (default 60).
    #[arg(
        long,
        value_name = "SECONDS",
        value_parser = clap::value_parser!(u32).range(wide(BreakoutCheck::REMEMBER_RANGE))
    )]
    pub check_remember: Option<u32>,
    /// With --check-mode strict: how long after its last test a target the
    /// firewall let through still works while the server does not answer, 0
    /// to 86400 seconds (0: nothing new leaves any more as soon as it is
    /// away), or "default" (as long as --check-remember). It works only as
    /// long as the device still knows the address of its gateway, in the lab
    /// about 12 seconds after the outage began: nobody tells it that address
    /// while the server is away. As soon as the server answers again only
    /// --check-remember counts.
    #[arg(long, value_name = "SECONDS")]
    pub check_outage: Option<Outage>,
    /// How long a test waits for an answer, 100 to 10000 milliseconds
    /// (default 1000).
    #[arg(
        long,
        value_name = "MS",
        value_parser = clap::value_parser!(u32).range(wide(BreakoutCheck::WAIT_RANGE))
    )]
    pub check_wait: Option<u32>,
    /// The gateways of the VLAN at the server site whose firewall decides,
    /// with commas: addresses in the VLAN or MAC addresses, e.g. 10.20.0.1
    /// or, for a pair of firewalls, the shared address and those of both.
    /// The tests go to the first one, and only they answer. "none": the
    /// gateway each device uses (the default).
    #[arg(long, value_name = "GATEWAYS", value_parser = CheckGateway::parse)]
    pub check_gateway: Option<CheckGateway>,
}

impl CheckArgs {
    /// None of them is given.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// `--check-outage`: seconds, or `default` (as `--check-remember`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Outage(pub Option<u32>);

impl std::str::FromStr for Outage {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "default" {
            return Ok(Self(None));
        }
        let range = BreakoutCheck::OUTAGE_RANGE;
        match text.parse::<u32>() {
            Ok(secs) if range.contains(&secs) => Ok(Self(Some(secs))),
            _ => Err(format!(
                "neither \"default\" nor seconds from {} to {}",
                range.start(),
                range.end()
            )),
        }
    }
}

/// `wanderlan breakout --forget`: what the breakout checks of this box
/// remember.
#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct ForgetArgs {
    /// The breakout checks of these VLANs of this site forget their
    /// verdicts now, e.g. 20,30 or "all": after a change at the firewall,
    /// the next connection of every device is tested anew.
    #[arg(
        long,
        value_name = "VLANS",
        conflicts_with_all = [
            "site", "uplink", "except", "upnp", "natpmp", "check", "check_mode", "check_silent",
            "check_remember", "check_outage", "check_wait", "check_gateway", "confirm", "dry_run",
            "timeout"
        ]
    )]
    pub forget: Option<VlanSet>,
    /// With --forget: end the connections that run through these breakouts
    /// too (the devices open them again, then tested).
    #[arg(long, requires = "forget")]
    pub cut: bool,
}

/// A range of the configuration as clap's ranged parsers take it.
fn wide(range: std::ops::RangeInclusive<u32>) -> std::ops::RangeInclusive<i64> {
    i64::from(*range.start())..=i64::from(*range.end())
}

/// What `wanderlan forward` does.
#[derive(Debug, Subcommand)]
pub enum ForwardAction {
    /// List the forwards of the network, with how those of this site are
    /// (the default).
    List {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Forward a port (or a range) of the uplink of a client to a device
    /// of one of its VLANs, e.g. `wanderlan forward add office 20 tcp 443
    /// 10.20.0.5`, `wanderlan forward add office 20 both 27015-27030
    /// 10.20.0.7 --name games`, `wanderlan forward add office 20 tcp 2222
    /// 10.20.0.9:22 --from 198.51.100.0/24`.
    Add {
        /// The client.
        site: String,
        /// The VLAN of the device (in the network), or "native".
        vlan: String,
        /// "tcp", "udp" or "both".
        proto: String,
        /// The port at the uplink, or a range (8000-8010: the device gets
        /// the same ports).
        port: String,
        /// The device: 10.20.0.5, with another port 10.20.0.5:8443, IPv6
        /// [2001:db8::5]:8443 (IPv6 only with a breakout of the VLAN).
        device: String,
        /// What it is called (to switch or remove it by name).
        #[arg(long)]
        name: Option<String>,
        /// Only from these senders, e.g. 198.51.100.0/24,203.0.113.7;
        /// "any" (the default): from anyone.
        #[arg(long)]
        from: Option<String>,
        /// The interface of the client it comes in at; "auto" (the
        /// default): the uplink of the VLAN (that of its breakout, else the
        /// one of the default route).
        #[arg(long)]
        uplink: Option<String>,
        /// NAT reflection: the devices of the VLAN reach it by the public
        /// address too ("on", the default) or not ("off").
        #[arg(long, value_parser = ["on", "off"])]
        reflection: Option<String>,
        /// Add it switched off.
        #[arg(long)]
        off: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Remove a forward: its number in the list, or its name.
    Remove {
        /// The client.
        site: String,
        /// Its number (as listed) or its name.
        which: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Switch a forward on again.
    On {
        /// The client.
        site: String,
        /// Its number (as listed) or its name.
        which: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Switch a forward off (it stays in the list).
    Off {
        /// The client.
        site: String,
        /// Its number (as listed) or its name.
        which: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
}

/// What `wanderlan interface` does.
#[derive(Debug, Subcommand)]
pub enum InterfaceAction {
    /// List the interfaces with their addresses and how they are (the
    /// default).
    List {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Give this box an address in a VLAN, e.g. `wanderlan interface add
    /// 10` (DHCP), `wanderlan interface add 20 --ipv4 192.0.2.57/24`.
    Add {
        /// The VLAN (in the network), or "native".
        vlan: String,
        /// The site whose tunnel has a trunk of its own: the VLAN of that
        /// trunk.
        #[arg(long, value_name = "SITE")]
        tunnel: Option<String>,
        #[command(flatten)]
        settings: InterfaceArgs,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Change an interface; what is not given stays as it is. E.g.
    /// `wanderlan interface set 10 --allow ssh,ping,https`.
    Set {
        /// The VLAN (in the network), or "native".
        vlan: String,
        /// The site whose tunnel has a trunk of its own.
        #[arg(long, value_name = "SITE")]
        tunnel: Option<String>,
        #[command(flatten)]
        settings: InterfaceArgs,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Ask the DHCP server or the router of the VLAN for an address now.
    Renew {
        /// The VLAN (in the network), or "native".
        vlan: String,
        /// The site whose tunnel has a trunk of its own.
        #[arg(long, value_name = "SITE")]
        tunnel: Option<String>,
    },
    /// Remove an interface with its address.
    Remove {
        /// The VLAN (in the network), or "native".
        vlan: String,
        /// The site whose tunnel has a trunk of its own.
        #[arg(long, value_name = "SITE")]
        tunnel: Option<String>,
        #[command(flatten)]
        change: ChangeArgs,
    },
}

/// The settings of an interface of this box; each one left out stays as it
/// is (with `add`: the default).
#[derive(Debug, Clone, Default, PartialEq, Eq, clap::Args)]
pub struct InterfaceArgs {
    /// Its MAC address: "derived" (the default: computed from this box,
    /// the network and the VLAN, the same after a reinstallation),
    /// "random" (drawn once and kept) or an address of your own.
    #[arg(long)]
    pub mac: Option<String>,
    /// "dhcp" (the default), an address with its prefix such as
    /// 192.0.2.57/24, or "off".
    #[arg(long)]
    pub ipv4: Option<String>,
    /// The VLAN gateway for replies beyond the subnet. "auto" uses the
    /// gateway from DHCP.
    #[arg(long)]
    pub gateway: Option<String>,
    /// "off" (the default), "slaac" (from the router of the VLAN), or an
    /// address with its prefix.
    #[arg(long)]
    pub ipv6: Option<String>,
    /// As --gateway, "auto": the router that advertises itself.
    #[arg(long)]
    pub gateway6: Option<String>,
    /// Additional networks for new connections from this box through the
    /// gateway, e.g. 198.51.100.0/24. Defaults to "none".
    #[arg(long)]
    pub routes: Option<String>,
    /// New connections of this box to everywhere else leave through the
    /// gateway too ("on") or by the uplink as before ("off", the default).
    /// The tunnels always stay on the uplink.
    #[arg(long, value_parser = ["on", "off"])]
    pub default_route: Option<String>,
    /// DNS servers for --dns-domains; "none": those of DHCP.
    #[arg(long)]
    pub dns: Option<String>,
    /// The domains these DNS servers are asked for (needs
    /// systemd-resolved); "none" (the default): they are only shown.
    #[arg(long)]
    pub dns_domains: Option<String>,
    /// What the VLAN reaches on this box: ssh, ping, http, https, snmp, or
    /// ports such as tcp/8443 or udp/5000-5010; "none": nothing. Default:
    /// ssh,ping.
    #[arg(long)]
    pub allow: Option<String>,
    /// Only from these addresses or networks; "none" (the default): from
    /// everyone this box answers.
    #[arg(long)]
    pub allow_from: Option<String>,
}

impl InterfaceArgs {
    /// What was given, by its key in `local.toml`.
    pub fn given(&self) -> Vec<(&'static str, &str)> {
        let all = [
            &self.mac,
            &self.ipv4,
            &self.gateway,
            &self.ipv6,
            &self.gateway6,
            &self.routes,
            &self.default_route,
            &self.dns,
            &self.dns_domains,
            &self.allow,
            &self.allow_from,
        ];
        wanderlan_core::config::BOX_KEYS
            .into_iter()
            .zip(all)
            .filter_map(|(key, text)| Some((key, text.as_deref()?)))
            .collect()
    }
}

/// What `wanderlan upnp` does.
#[derive(Debug, Subcommand)]
pub enum UpnpAction {
    /// List the ports, their devices and whether those are there (the
    /// default).
    List {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Close a port (`wanderlan upnp close 44 tcp 18080`) or every port of
    /// a device (`wanderlan upnp close 44 10.44.0.3`). A device that still
    /// wants one asks for it again; for good: `--upnp off`.
    Close {
        /// The VLAN of the breakout.
        vlan: u16,
        /// `tcp` or `udp`, or the address of a device.
        what: String,
        /// The port outside (with `tcp` or `udp`).
        port: Option<u16>,
    },
}

/// What `wanderlan networks` does.
#[derive(Debug, Subcommand)]
pub enum NetworksAction {
    /// List the networks (the default).
    List {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add a network, unconfigured: then `wanderlan --net <name>` (the
    /// setup wizard starts it) or `wanderlan --net <name> join ...`.
    Add {
        /// Its name: lowercase letters, digits and -.
        name: String,
    },
    /// Reset a network on this box and remove it.
    Remove {
        /// Its name.
        name: String,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
    },
}

/// Rules for the site that joins with a new invitation.
#[derive(Debug, clap::Args)]
pub struct RuleArgs {
    /// Name of the new site (default: its host name). The name of an
    /// existing site lets a box at its address take that site over once its
    /// box no longer answers (it was reset), with its rules and its role:
    /// then without other rules.
    #[arg(long)]
    name: Option<String>,
    /// VLANs of the new site, e.g. native,10-50 (default: the network's).
    #[arg(long)]
    vlans: Option<String>,
    /// Source VLAN for the untagged traffic of the new site.
    #[arg(long)]
    native: Option<u16>,
    /// Mapping SOURCE:MAPPED, e.g. 30:130: source VLAN 30 is VLAN 130 on the
    /// new site's trunk (repeatable).
    #[arg(long = "map", value_name = "SOURCE:MAPPED", value_parser = parse_translation)]
    maps: Vec<api::Translation>,
    /// Who changes the tunnel of the new site later (its VLANs, mappings,
    /// breakouts, port forwards, online state): "server" (only this site,
    /// the default), "client" (only the new site) or "both".
    #[arg(long, value_parser = ["server", "client", "both"])]
    changes: Option<String>,
    /// How long the invitation is valid, e.g. 2h or 7d, or "never" (until
    /// it is used or deleted). Default: 24h.
    #[arg(long, value_name = "DURATION", value_parser = parse_validity)]
    valid: Option<u64>,
    /// The tunnel of the new site runs in the clear, not through WireGuard
    /// (in a LAN, for full speed); `wanderlan encrypt` switches it later.
    #[arg(long)]
    plain: bool,
}

impl RuleArgs {
    pub(super) fn into_rules(self) -> SiteRules {
        SiteRules {
            name: self.name,
            vlans: self.vlans,
            native: self.native,
            translations: self.maps,
            changes: self.changes.as_deref().and_then(|c| c.parse().ok()),
            valid_secs: self.valid,
            plain: self.plain,
            ..SiteRules::default()
        }
    }
}

/// The identity of a box as `wanderlan status` shows it there (decoded:
/// written back in its one form).
pub fn parse_identity(text: &str) -> Result<SiteId, String> {
    text.parse::<SiteId>()
        .ok()
        .filter(|id| !id.is_provisional() && wanderlan_core::xeddsa::is_key(id.as_bytes()))
        .ok_or_else(|| format!("\"{text}\" is not the identity of a box (44 characters of base64, as `wanderlan status` shows it there)"))
}

/// `never` (0) or a duration of at least a minute, in seconds.
pub fn parse_validity(text: &str) -> Result<u64, String> {
    if text.trim() == "never" {
        return Ok(0);
    }
    let d = times::parse_duration(text.trim())
        .map_err(|e| format!("\"{text}\" is not a duration like 2h or 7d, nor \"never\": {e}"))?;
    if d < Duration::from_secs(60) {
        return Err(format!("\"{text}\" is shorter than a minute"));
    }
    Ok(d.as_secs())
}

/// `SOURCE:MAPPED`: the source VLAN first, as everywhere.
fn parse_translation(text: &str) -> Result<api::Translation, String> {
    let (shared, local) = text
        .split_once(':')
        .ok_or_else(|| format!("\"{text}\" is not SOURCE:MAPPED, e.g. 30:130"))?;
    let vid = |v: &str| {
        v.trim()
            .parse::<u16>()
            .ok()
            .filter(|v| (1..=4094).contains(v))
            .ok_or_else(|| format!("\"{v}\" is not a VLAN ID (1-4094)"))
    };
    Ok(api::Translation {
        local: vid(local)?,
        shared: vid(shared)?,
    })
}

/// What `wanderlan site` does.
#[derive(Debug, Subcommand)]
pub enum SiteAction {
    /// Add a site by hand, managed by this site: online with the key of its
    /// box (--identity), else offline until that key is confirmed
    /// (`wanderlan online <name> --identity <key>`).
    Add {
        /// Its name (a-z, 0-9 and -, at most 12 characters).
        name: String,
        /// The address the other sites reach it at, IPv4 or IPv6 (a server:
        /// as the other servers).
        address: IpAddr,
        /// The site it is a client of (its only tunnel leads there); "none":
        /// a server. Default: this site.
        #[arg(long)]
        server: Option<String>,
        /// Its VLANs, e.g. 10,20; default: those of the network.
        #[arg(long)]
        vlans: Option<String>,
        /// Its tunnel runs in the clear, not through WireGuard (a server:
        /// its tunnels to the other servers).
        #[arg(long)]
        plain: bool,
        /// The identity of its box: the key `wanderlan status` shows on that
        /// box (44 characters). Without it the site starts offline, and no
        /// key is taken for it until a user confirms one.
        #[arg(long, value_name = "KEY", value_parser = parse_identity)]
        identity: Option<SiteId>,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Remove a site with its VLAN mappings and the limits and encryption
    /// of its tunnels (with its clients only with --with-clients).
    #[command(alias = "rm", alias = "delete")]
    Remove {
        /// The site.
        name: String,
        /// Remove its clients (and theirs) with it: a server that is gone
        /// for good; they join again as new sites.
        #[arg(long)]
        with_clients: bool,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Set the VLANs of a site; "default": those of the network.
    Vlans {
        /// The site.
        name: String,
        /// VLANs, e.g. 10,20 or native,30-40, or "default".
        vlans: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Set the address a site is reached at in the transport network (its
    /// server decides; a server: every server).
    ///
    /// The tunnel of a client runs over IPv4 or IPv6 as its address is one
    /// of IPv4 or IPv6. A site moved to the other one keeps the address it
    /// had as its second one while a client of it needs that.
    Address {
        /// The site.
        name: String,
        /// Its address in the transport network (e.g. the VPN), IPv4 or
        /// IPv6.
        address: IpAddr,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Set the second address of a site, for its clients over the other
    /// family: IPv6 for a site at an IPv4 address, IPv4 for one at an IPv6
    /// address; "none": it has one address.
    ///
    /// A server gets it by itself when the first box joins over that family.
    /// The servers reach each other at their first address. Every server of
    /// the network needs wanderlan 1.5.4 or later.
    #[command(name = "second-address")]
    SecondAddress {
        /// The site.
        name: String,
        /// Its address of the other family, or "none".
        address: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
}

/// What `wanderlan map` does.
#[derive(Debug, Subcommand)]
pub enum MapAction {
    /// Add a mapping, or change the mapped VLAN of a source VLAN.
    Add {
        /// The client whose trunk uses another VLAN ID (the end of its
        /// tunnel; a server has the VLANs of the network).
        site: String,
        /// The VLAN in the network (one of the VLANs of the site).
        #[arg(value_parser = clap::value_parser!(u16).range(1..=4094))]
        source: u16,
        /// Its ID on the trunk of the site, or "native" (untagged there).
        mapped: String,
        #[command(flatten)]
        change: ChangeArgs,
    },
    /// Delete the mapping of a source VLAN at a site.
    #[command(alias = "delete", alias = "remove", alias = "rm")]
    Del {
        /// The site.
        site: String,
        /// The source VLAN of the mapping.
        #[arg(value_parser = clap::value_parser!(u16).range(1..=4094))]
        source: u16,
        #[command(flatten)]
        change: ChangeArgs,
    },
}

/// What `wanderlan invite` does.
#[derive(Debug, Subcommand)]
pub enum InviteAction {
    /// List the open invitations of this site.
    List {
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Delete an open invitation.
    Delete {
        /// The code.
        code: String,
    },
}

/// A setting of this site (`wanderlan settings <name> <value>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SettingName {
    /// Time to confirm a change on this site (10s to 1h).
    CommitTimeout,
    /// How often this site measures the path MTU (at least 10s).
    MtuCheck,
    /// A fixed TCP MSS on this site's tunnels (536-1460).
    Mss,
    /// UDP and TCP port of this site's daemon.
    ControlPort,
    /// UDP port of this site's tunnels.
    TunnelPort,
    /// Spread the receive work of the interfaces the tunnel packets come in
    /// by over the cores (RPS): off, on, or auto (default, local load).
    RpsTransport,
    /// Spread the receive work of the trunk ports over the cores (RPS): off,
    /// on, or auto (default, local load).
    RpsTrunk,
    /// Spread the frames of the tunnel interfaces over the cores after they
    /// are unpacked (RPS; the flows inside a tunnel through NAT or an
    /// encrypted tunnel): off, on, or auto (default, local load).
    RpsTunnel,
    /// Which tunnel packets skip connection tracking: clients (the client
    /// tunnels of a site with clients), all (on a server every tunnel), off.
    SkipConntrack,
    /// Where IPv4 packets too large for the path are split: auto (by this
    /// box towards the peers whose path loses fragments, else the tunnel
    /// packets outside; over IPv6 always by this box), inside (by this box
    /// towards every peer), outside. A tunnel with several lanes splits
    /// them by this box or between the boxes with each of the three.
    Fragments,
    /// What this box sends into a tunnel at most, counted as IP packets on
    /// the path: off, auto, or a rate such as 90mbit; for every tunnel, or
    /// with a site for the one to it: `<site> 90mbit`, `<site> auto`,
    /// `<site> off`, `<site> default` (as the box). On an encrypted tunnel
    /// it holds over all lanes and for everything in it, the lane relay
    /// too, and auto learns the rate in running traffic: just below the
    /// one above which the path drops, and no limit until it knows it. On a
    /// plain tunnel (and an encrypted one with priority) it is a shaper
    /// (cake), and auto takes 90 % of what a speed test or calibration
    /// measured towards the peer. Several tunnels share the upload of the
    /// box: with rates of your own, keep their sum below it.
    Shape,
    /// The fast path of the local breakouts of this box (a flowtable): on
    /// (established connections skip connection tracking, routing and the
    /// firewall of the box) or off.
    BreakoutFastpath,
    /// The mode of the breakout checks on this box: network (as each VLAN
    /// says it there) or strict (every check of this box holds a new
    /// connection until the firewall at the server site has answered). A
    /// box can only be stricter than the network. A VLAN whose check has no
    /// check_gateway, or with UPnP, stays in the tunnel with it.
    BreakoutCheckMode,
    /// How long after its last test a target the firewall allowed still
    /// counts while the server is away, with a strict breakout check:
    /// network (check_outage of each VLAN) or seconds, 0 to 86400 (0: every
    /// new connection is refused then). A box can only shorten the time of
    /// the network. It works only as long as the device still knows the
    /// address of its gateway, in the lab about 12 seconds after the outage
    /// began.
    BreakoutCheckOutage,
    /// How long the connections of the local breakouts of this box outlive
    /// a stop of wanderlan, so that a restart or an update does not end
    /// them: seconds, 0 to 60 (60), or off. Until the next start nothing of
    /// them passes; after that time nothing of them is left.
    BreakoutKeep,
    /// Whether the kernel hurries while wanderlan stops and removes what it
    /// made: auto (/sys/kernel/rcu_expedited, a setting of the whole box, is
    /// 1 for that second, then as before) or off (it is left alone, and a
    /// stop takes longer; with several networks off in one of them is
    /// enough).
    FastStop,
    /// The spanning tree messages of the switches that the tunnels pass on:
    /// auto (a switch that names a worse root than one on another port, as
    /// after a restart of a box, waits until it heard the better one, at
    /// most 10 s, so that no switch blocks its port for that) or pass
    /// (every message goes through at once).
    SpanningTree,
    /// The TCP congestion control of this box itself, not of the devices
    /// behind it: bbr (in place of the kernel's own default, cubic) or
    /// system (the box's own).
    TcpCongestion,
    /// The name of the bridge of the default trunk (br0; another where this
    /// box has a br0 of its own; at most 15 characters). A new name makes a
    /// new bridge: the trunk and the tunnels are off a bridge for a moment.
    Bridge,
    /// The most broadcast and multicast frames per second of a VLAN into
    /// each tunnel (the rest is dropped): off, or e.g. 1000.
    Storm,
    /// The limit of one VLAN instead of that of every VLAN: `<vlan>
    /// <frames/s>`, `<vlan> off` (none), `<vlan> default`.
    StormVlan,
    /// From how many broadcast and multicast frames a second through a port
    /// the loop guard shuts it down while addresses move there: auto (1000,
    /// in a VLAN with a storm limit half of it where that is less), off (it
    /// only warns), or a number.
    LoopGuard,
    /// When a port the loop guard shut down comes up again on its own: auto
    /// (after a minute, then twice as long each time, up to an hour), never
    /// (only with `wanderlan unblock` or a confirmed change), or a time such
    /// as 5m (10s to 7days), always the same.
    LoopGuardReturn,
    /// Whether other users of this box are kept from the tunnels: on (only
    /// root sends to the inner addresses and binds a port of wanderlan) or
    /// off (with several networks once each of them has off).
    UserGuard,
    /// Whether ICMP messages that a packet was too big are dropped where they
    /// would lower the path MTU of wanderlan's packets below what this box
    /// measured: on, or off (every such message counts, also a forged one).
    PmtuGuard,
    /// How many connections the lane relay of this box carries for one peer
    /// at once at most: auto (what the open files of the box allow, shared
    /// among the peers) or a number (16 to 1000000). The lower number of the
    /// two boxes counts. New ones beyond it go through the tunnel unsplit.
    RelayShare,
    /// Whether the lane relay opens a connection to a server at this site
    /// only where the server answers to the MAC of the device that asked:
    /// on, or off (a device can use the address of another one of its VLAN;
    /// for routers with a shared address that need the speed of all lanes).
    RelayMacCheck,
    /// Whether the lane relay lets the congestion control of a connection
    /// begin anew where BBR holds a lane at a low rate after losses in the
    /// first seconds: auto, or off (such a lane is left to the kernel). For
    /// what this box sends; the other box has its own setting.
    RelayFreshStart,
    /// The class of a VLAN in the shaper of the tunnels (with shape):
    /// `<vlan> voice`, `video`, `bulk`, or `default` (best effort).
    Priority,
    /// How this box's tunnel to a site runs: `<site> nat` always through
    /// NAT (one answered flow from tunnel port to tunnel port), `<site>
    /// auto` direct where the other end is reached, else through NAT (a
    /// client tunnel direct where its server reaches the client, between
    /// servers direct). An encrypted tunnel is one WireGuard flow either
    /// way: there it counts only once the tunnel is plain.
    TunnelMode,
    /// Where this box reaches a site instead of at its address in the
    /// network: `<site> <address>` (e.g. the public address of a router in
    /// front of it that forwards its ports with the same numbers), `<site>
    /// default` its address in the network again. Only for its server or
    /// another server, in the family of the tunnel there; never synced.
    TunnelAddress,
    /// The share of retransmitted segments the tunnel to a site may have:
    /// `<site> 1%` (0.1 % to 10 %), `<site> auto` (1 %), `<site> off`
    /// (only measured). The pacer of the tunnel holds its TCP to it.
    LossBudget,
    /// The queue the lane relay's connections to a site may keep at the
    /// narrowest point of the path, a trade of rate for round trip:
    /// `<site> auto` (the box's default: `WANDERLAN_LANE_RELAY_QUEUE_MS`,
    /// else 10 ms; latency first: a ping beside a transfer waits less, at a
    /// small cost in rate), `<site> off` (no cap, the most rate, and that
    /// ping waits: throughput first), `<site> 25ms` (1 to 1000 ms: as auto,
    /// with a queue of your own). It caps what this box sends; set it at
    /// both ends for both ways.
    RelayQueue,
    /// How large the packets are into which this box cuts what does not fit
    /// the path to a site (UDP, not TCP), as IP packets on the path: `<site>
    /// auto` (the default: as large as arrives in order there, measured: some
    /// providers cut full packets out of sight, and their parts come out of
    /// order), `<site> off` (as large as the path takes), `<site> 1452` (1280
    /// to 1500 bytes). It is about what this box sends.
    SplitSize,
    /// The WireGuard lane count for this box or one tunnel. Use `auto`
    /// (the default) or a fixed number from `1` to `16`. Use `<site> auto`
    /// to override a fixed box and `<site> default` to inherit the box.
    /// A fixed choice at either end applies in both directions. Two fixed
    /// choices use the lower number. With 1.5.0 or older at most four
    /// lanes are available.
    Lanes,
    /// The least lanes auto goes down to (2 to 16; 2 where nothing is set):
    /// `<n>` for every tunnel without a fixed number, `<site> <n>` for the
    /// one to a site, `default` (as the box, or the default).
    LanesMin,
    /// The most lanes a tunnel without a fixed number gets (2 to 16; as many
    /// as both boxes can where nothing is set): `<n>`, or `<site> <n>`.
    /// Never more than the other end allows.
    LanesMax,
    /// The lanes auto starts with: cores (the smaller usable count,
    /// up to 8) or 2 to 16: `<value>`, or `<site> <value>`.
    LanesStart,
    /// Whether auto takes more lanes than cores only while no core is full:
    /// on or off: `<value>`, or `<site> <value>`.
    LanesCpu,
    /// When auto tests again: auto (after 30 minutes, then twice as long each
    /// time up to 8 hours), a time such as 30m, or never (the first result
    /// stays): `<value>`, or `<site> <value>`.
    LanesRetest,
    /// The gain from which on auto keeps more lanes (3% to 100%; 10% where
    /// nothing is set): `<value>`, or `<site> <value>`.
    LanesGain,
}

/// Whether a command line (without the program) that clap refuses is
/// `wanderlan check`: its first word that is neither an option nor the
/// value of `--socket` or `--net`. `Some(json)`: it is, with `--json` or
/// not.
pub fn check_line(args: &[String]) -> Option<bool> {
    let mut words = args.iter().map(String::as_str);
    let mut command = None;
    while let Some(word) = words.next() {
        match word {
            "--socket" | "--net" => {
                words.next();
            }
            "--" => {
                command = words.next();
                break;
            }
            w if w.starts_with('-') => {}
            w => {
                command = Some(w);
                break;
            }
        }
    }
    (command == Some("check")).then(|| args.iter().any(|a| a == "--json"))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn a_refused_command_line_of_check_is_told_apart() {
        let line =
            |words: &[&str]| -> Vec<String> { words.iter().map(|w| w.to_string()).collect() };
        let wrong = line(&["check", "--timeout", "soon"]);
        assert!(
            Args::try_parse_from(
                std::iter::once("wanderlan").chain(wrong.iter().map(String::as_str))
            )
            .is_err()
        );
        assert_eq!(check_line(&wrong), Some(false));
        assert_eq!(
            check_line(&line(&["--socket", "/run/x", "check", "--json", "-x"])),
            Some(true)
        );
        assert_eq!(
            check_line(&line(&["--net=lab", "check", "--bogus"])),
            Some(false)
        );
        // A network or a socket called "check" is not the command.
        assert_eq!(
            check_line(&line(&["--net", "check", "status", "--bogus"])),
            None
        );
        assert_eq!(check_line(&line(&["status", "check"])), None);
        assert_eq!(check_line(&line(&["--bogus"])), None);
    }

    fn parse(args: &[&str]) -> Option<Command> {
        Args::try_parse_from(std::iter::once("wanderlan").chain(args.iter().copied()))
            .map(|a| a.command)
            .unwrap_or_else(|e| panic!("{args:?}: {e}"))
    }

    #[test]
    fn all_rps_paths_accept_auto_on_off_and_default() {
        for (name, setting) in [
            ("rps-transport", SettingName::RpsTransport),
            ("rps-trunk", SettingName::RpsTrunk),
            ("rps-tunnel", SettingName::RpsTunnel),
        ] {
            for mode in ["auto", "on", "off", "default"] {
                assert!(matches!(
                    parse(&["settings", name, mode, "--confirm"]),
                    Some(Command::Settings { setting: Some(s), value: Some(v), .. })
                        if s == setting && v == mode
                ));
            }
        }
    }

    #[test]
    fn the_site_vlan_and_map_commands_parse() {
        Args::command().debug_assert();
        assert!(matches!(
            parse(&["site", "add", "lab", "10.8.0.5", "--server", "hq", "--vlans", "10,20"]),
            Some(Command::Site { action: SiteAction::Add { name, server: Some(s), vlans: Some(_), .. } })
                if name == "lab" && s == "hq"
        ));
        assert!(matches!(
            parse(&["site", "rm", "lab", "--confirm"]),
            Some(Command::Site {
                action: SiteAction::Remove {
                    change: ChangeArgs { confirm: true, .. },
                    ..
                }
            })
        ));
        assert!(matches!(
            parse(&["vlans", "10-20", "--dry-run"]),
            Some(Command::Vlans {
                change: ChangeArgs { dry_run: true, .. },
                ..
            })
        ));
        assert!(matches!(
            parse(&["apply", "--confirm"]),
            Some(Command::Apply {
                change: ChangeArgs { confirm: true, .. },
                ..
            })
        ));
        assert!(matches!(
            parse(&["map", "add", "lab", "30", "native"]),
            Some(Command::Map {
                action: MapAction::Add { source: 30, .. }
            })
        ));
        assert!(matches!(
            parse(&["vlans", "all"]),
            Some(Command::Vlans { .. })
        ));
        assert!(matches!(
            parse(&["breakout", "--json"]),
            Some(Command::Breakout { json: true, .. })
        ));
        assert!(matches!(
            parse(&["interface", "set", "10", "--default-route", "on", "--allow", "ssh"]),
            Some(Command::Interface { action: Some(InterfaceAction::Set { settings, .. }) })
                if settings.given() == [("default_route", "on"), ("allow", "ssh")]
        ));
        assert!(matches!(
            parse(&[
                "breakout", "office", "20", "on", "--check", "behind", "--check-silent", "allow",
                "--check-remember", "300", "--check-wait", "2000", "--check-gateway",
                "10.20.0.1,fe80::1"
            ]),
            Some(Command::Breakout { check, .. }) if *check == CheckArgs {
                check: Some("behind".into()),
                check_silent: Some("allow".into()),
                check_remember: Some(300),
                check_wait: Some(2000),
                check_gateway: CheckGateway::parse("10.20.0.1, fe80::1").ok(),
                ..CheckArgs::default()
            }
        ));
        for (text, secs) in [("0", Some(0)), ("600", Some(600)), ("default", None)] {
            assert!(matches!(
                parse(&[
                    "breakout", "office", "20", "on", "--check-mode", "strict", "--check-outage",
                    text
                ]),
                Some(Command::Breakout { check, .. })
                    if check.check_mode.as_deref() == Some("strict")
                        && check.check_outage == Some(Outage(secs))
            ));
        }
        assert!(matches!(
            parse(&["breakout", "--forget", "20,30"]),
            Some(Command::Breakout { forget, .. })
                if !forget.cut && forget.forget.as_ref().is_some_and(|v| v.contains(30))
        ));
        assert!(matches!(
            parse(&["breakout", "--forget", "all", "--cut"]),
            Some(Command::Breakout { forget, .. })
                if forget.cut && forget.forget.as_ref().is_some_and(VlanSet::is_all)
        ));
        assert!(matches!(
            parse(&["encrypt", "natc1", "site3", "on", "--confirm"]),
            Some(Command::Encrypt { words, all: false, change: ChangeArgs { confirm: true, .. } })
                if words == ["natc1", "site3", "on"]
        ));
        assert!(matches!(
            parse(&["encrypt", "--all", "off"]),
            Some(Command::Encrypt { all: true, .. })
        ));
        for wrong in [
            &["site", "add", "lab", "lab.example"][..],
            &["map", "del", "lab", "5000"],
            // The daemon measures at most 10 s (perf: 30 s); 0 is none.
            &["speedtest", "lab", "--seconds", "60"],
            &["speedtest", "lab", "--seconds", "0"],
            &["perf", "--seconds", "31"],
            // A dry run applies nothing to confirm.
            &["vlans", "all", "--dry-run", "--confirm"],
            &["online", "lab", "--dry-run", "--timeout", "2m"],
            &["online", "lab", "--confirm", "--timeout", "2m"],
            // --json only shows; it changes nothing.
            &["breakout", "--json", "--upnp", "on"],
            &["breakout", "--json", "--confirm"],
            &["breakout", "--json", "--check", "firewall"],
            &["breakout", "office", "20", "on", "--check", "ttl"],
            &["breakout", "office", "20", "on", "--check-silent", "drop"],
            &["breakout", "office", "20", "on", "--check-remember", "0"],
            &["breakout", "office", "20", "on", "--check-wait", "99"],
            &["breakout", "office", "20", "on", "--check-mode", "slow"],
            &["breakout", "office", "20", "on", "--check-outage", "86401"],
            // --forget changes no setting, and --cut belongs to it.
            &["breakout", "office", "20", "on", "--forget", "20"],
            &["breakout", "--forget", "20", "--check-mode", "strict"],
            &["breakout", "--forget", "20", "--json"],
            &["breakout", "--cut"],
            &["settings", "--json", "--dry-run"],
            &["encrypt"],
            &["encrypt", "a", "b", "c", "on"],
            &["interface", "add"],
            &["interface", "set", "10", "--default-route", "yes"],
        ] {
            assert!(
                Args::try_parse_from(std::iter::once("wanderlan").chain(wrong.iter().copied()))
                    .is_err(),
                "{wrong:?}"
            );
        }
    }

    #[test]
    fn an_identity_is_read_in_its_one_form() {
        let key = "YeWr6CBY3LsKwD4DLOsL/LX5AT0Fc0ICaFOYuETS1DQ=";
        let id = parse_identity(key).unwrap();
        assert_eq!(id.to_string(), key);
        assert!(parse_identity("YeWr6CBY3LsKwD4DLOsL/LX5AT0Fc0ICaFOYuETS1DR=").is_err());
        assert!(parse_identity("office").is_err());
        assert!(parse_identity(&SiteId::provisional("lab").to_string()).is_err());
        let args = Args::try_parse_from(["wanderlan", "online", "lab", "--identity", key]).unwrap();
        assert!(matches!(
            args.command,
            Some(Command::Online { identity: Some(i), .. }) if i == id
        ));
    }

    /// docs/cli.md names every command, its subcommands and their flags;
    /// the flags of the changes (`--confirm`, `--dry-run`, `--timeout`) in
    /// the paragraph that names the commands taking them.
    #[test]
    fn the_command_reference_names_every_command_and_flag() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cli.md");
        let doc = std::fs::read_to_string(&path).expect("docs/cli.md");
        let shared = doc
            .split("\n\n")
            .find(|p| p.contains("`--dry-run` applies nothing"))
            .expect("the paragraph on the flags of the changes")
            .replace('\n', " ");
        let mut missing = Vec::new();
        let args = Args::command();
        for long in args.get_arguments().filter_map(clap::Arg::get_long) {
            if !doc.contains(&format!("--{long}")) {
                missing.push(format!("--{long}"));
            }
        }
        let flags = |c: &clap::Command, top: &str, rows: &str, missing: &mut Vec<String>| {
            let changes = c.get_arguments().any(|a| a.get_long() == Some("dry-run"));
            for long in c.get_arguments().filter_map(clap::Arg::get_long) {
                let found = if changes && ["confirm", "dry-run", "timeout"].contains(&long) {
                    shared.contains(&format!("`{top}`"))
                } else {
                    rows.contains(&format!("--{long}"))
                };
                if !found {
                    missing.push(format!("{} --{long}", c.get_name()));
                }
            }
        };
        for sub in args.get_subcommands() {
            let top = sub.get_name();
            let rows: Vec<&str> = doc
                .lines()
                .filter(|l| l.contains(&format!("`wanderlan {top}")))
                .collect();
            let rows = rows.join("\n");
            if rows.is_empty() {
                missing.push(format!("wanderlan {top}"));
                continue;
            }
            flags(sub, top, &rows, &mut missing);
            for action in sub.get_subcommands() {
                if !rows.contains(action.get_name()) {
                    missing.push(format!("wanderlan {top} {}", action.get_name()));
                }
                flags(action, top, &rows, &mut missing);
            }
        }
        assert!(missing.is_empty(), "docs/cli.md lacks {missing:#?}");
    }
}
