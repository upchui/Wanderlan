//! What limits the throughput of this box (`wanderlan perf`), and the load
//! of its cores during a speed test.
//!
//! Watched for a few seconds: the share of each core spent on network work
//! (softirq, and with traffic through WireGuard the other kernel time, where
//! its workers run), idle, in hard interrupts and waiting for the hypervisor
//! (steal, all from `/proc/stat`), the backlogs of the cores
//! (`/proc/net/softnet_stat`), the requeues of the root qdiscs of the cards
//! below the transport and the trunks (a full send queue), the drops of the
//! transport, trunk and tunnel interfaces, the tunnel packets split outside
//! and put together (IP fragments, `/proc/net/snmp`, `/proc/net/snmp6`),
//! the TCP segments of the box itself and the tunnel
//! traffic (as the tunnel interfaces count it, a bundle of segments once,
//! and as WireGuard does, every datagram). Looked at once: the receive
//! queues of the NICs the traffic comes in at, what the network cards take
//! over of the tunnel packets (`offload`), the path MTU to the peers,
//! connection tracking, bridge netfilter, the packet sockets for all
//! protocols (`/proc/net/packet`) and the CPU type of a VM.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use wanderlan_core::api::{Finding, FindingLevel, Perf};
use wanderlan_core::config::{ConntrackSkip, RpsMode, format_rate};
use wanderlan_core::mtu;
use wanderlan_core::sys::linux::LinuxSystem;
use wanderlan_core::sys::shape::{Owner, QdiscCounts, ShapeOps as _, ShapeState};

use crate::offload;
use crate::tuning;

/// A core busy (neither idle nor waiting for I/O) at least this share of
/// its time carries all it can. In the VMs of a lab (4 vCPUs, one queue
/// per network device, one encrypted tunnel) the receiving core that
/// limited four flows was 85-92 % busy, as a VM idles a little between
/// rounds; with the transfer reversed the decrypting site's receiving core
/// sat at 81-87 % in runs that were alike, limiting or nearly so. Where
/// losses in the host limited one flow, the receiving core was at most 79 %
/// busy, and the busiest core of a sending site never more than 71 %. The
/// other cores have room where they are less busy than this on average.
const SATURATED: u32 = 85;
/// A core busy at least this share of its time, with network work most of
/// it, nearly limits: a hint, not a problem, as such a core in the lab
/// (above) went from one side of [`SATURATED`] to the other from run to run,
/// and from one window of 3 s to the next.
const NEARLY_SATURATED: u32 = 80;
/// A core whose network work takes at least this share of its time is busy
/// with the network: where it is saturated, it limits the throughput, and
/// advice that holds only under load (the receive queues, what the cards
/// take over) is a hint only from here on.
const BUSY_CORE: u32 = 50;
/// Tunnel packets per second below which the load says little.
const LITTLE_TRAFFIC: u64 = 2000;
/// WireGuard packets per second (sent and received, every datagram) from
/// which the load says something as well, and the other kernel time of the
/// cores counts as network work: [`LITTLE_TRAFFIC`] in WireGuard's own
/// unit, as the tunnel interfaces count 3 to 12 times fewer packets for the
/// same traffic (a bundle of segments once).
const WIREGUARD_TRAFFIC: u64 = 10_000;
/// A core that waits at least this share for the hypervisor (steal) loses
/// throughput.
const STEAL: u32 = 5;
/// What helps where the hypervisor gives the time of the vCPUs to others.
const STEAL_FIX: &str = "fewer busy VMs on the host, the vCPUs pinned to host cores of their own (Proxmox: CPU affinity), no CPU limit on this VM";
/// A core spending at least this share in hard interrupts is worth naming.
const BUSY_IRQ: u32 = 10;
/// The TCP segments of the box itself, in percent of the tunnel packets,
/// from which it is an endpoint worth naming.
const ENDPOINT: u64 = 30;
/// Packets an interface drops in the window, each way, that count as lost
/// only above this (and above one in a thousand it received or sent): the
/// kernel counts frames no protocol takes as dropped too (LLDP on a bridge
/// port, unknown ethertypes), and a tunnel interface what WireGuard refuses
/// below it (to a peer without an endpoint yet, as a server's to a client
/// before its first handshake, or while a peer is replaced), a few now and
/// then, on an idle box too.
const DROPPED: u64 = 10;
/// IP fragments per 100 packets of the tunnels from which split packets
/// are worth naming. The fragment test after each path MTU measurement
/// sends a full frame without DF to each peer whose path is smaller: two
/// fragments made here for this box's test, two put together for the
/// peer's (three tries where the path loses them); DNS answers and
/// forwarded packets add a few. At the traffic of [`Rates::loaded`] (20
/// per second watched) they stay below.
const FRAGMENTS_PERCENT: u64 = 1;
/// Packets that could not be put together in the window from which their
/// loss is worth naming: the fragment test of a peer whose path loses all
/// but the first fragment (what the test finds out) fails here once per
/// try, three times per measurement, half a minute later, on an idle box
/// too.
const REASM_FAILS: u64 = 10;
/// TCP segments sent again in the window from which they count as losses
/// (and at least one in a thousand sent).
const RETRANSMITS: u64 = 10;
/// Requeues per second of a card's root qdisc from which its send queue
/// counts as full (with [`REQUEUES_PER_MILLE`]): a few bursts on a quiet
/// card stay below.
const REQUEUES: u64 = 100;
/// Requeues per 1000 packets a virtio card sent from which its send queue
/// counts as full: a queue that stands in front of the card, not one that
/// fills in bursts (below 1 in 1000). Virtio counts a bundle of segments
/// once, as the qdisc does; most other drivers count every segment.
const REQUEUES_PER_MILLE: u64 = 5;
/// The protocol of a packet socket for all protocols (`ETH_P_ALL`).
const ETH_P_ALL: u16 = 3;
/// Packets per second an interface sends from which a packet socket for
/// all protocols on it is worth naming: the kernel copies each of them for
/// it, about 0.5 µs per copy in the VMs of a lab (7 % of the busy time of
/// the core that sent 58 000 per second, 39 % busy), so 20 000 cost about
/// 1 % of a core. As the interface counts them: a card that segments
/// counts every segment, while the kernel copies a bundle once.
const TAP_TX: u64 = 20_000;
/// Flags a generic CPU type of a VM lacks that cost per packet: PCID and
/// INVPCID spare flushing the TLB at every system call and interrupt under
/// PTI, AES-NI and AVX speed up the crypto.
const CPU_FLAGS: [&str; 4] = ["pcid", "invpcid", "aes", "avx"];
/// The model names of the generic CPU types of QEMU (qemu64, kvm64), in
/// lower case.
const GENERIC_CPUS: [&str; 7] = [
    "qemu virtual cpu",
    "common kvm processor",
    "common 32-bit kvm processor",
    "qemu64",
    "qemu32",
    "kvm64",
    "kvm32",
];

/// Clock ticks of one core: all, hard interrupts, network work (softirq),
/// the other kernel time (system: system calls, kernel threads such as
/// WireGuard's workers), time the hypervisor gave to others (steal) and
/// time it had nothing to do (idle and waiting for I/O).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Ticks {
    total: u64,
    irq: u64,
    softirq: u64,
    system: u64,
    steal: u64,
    idle: u64,
}

impl Ticks {
    /// What was counted since `before`.
    fn since(self, before: Self) -> Self {
        Self {
            total: self.total.saturating_sub(before.total),
            irq: self.irq.saturating_sub(before.irq),
            softirq: self.softirq.saturating_sub(before.softirq),
            system: self.system.saturating_sub(before.system),
            steal: self.steal.saturating_sub(before.steal),
            idle: self.idle.saturating_sub(before.idle),
        }
    }
}

impl std::ops::Add for Ticks {
    type Output = Self;

    fn add(self, other: Self) -> Self {
        Self {
            total: self.total + other.total,
            irq: self.irq + other.irq,
            softirq: self.softirq + other.softirq,
            system: self.system + other.system,
            steal: self.steal + other.steal,
            idle: self.idle + other.idle,
        }
    }
}

impl std::iter::Sum for Ticks {
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::default(), |sum, t| sum + t)
    }
}

/// What each core spent while watching, in clock ticks
/// ([`CpuTimes::since`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Load(BTreeMap<u32, Ticks>);

/// Time per core, in clock ticks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CpuTimes(BTreeMap<u32, Ticks>);

/// Whether local receive work has room to spread. Count only CPUs that
/// RPS can use. System time includes unrelated tasks and is not evidence
/// of a receive bottleneck.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReceiveLoad {
    pub pressure: bool,
    pub constrained: bool,
    pub two_cores: bool,
}

impl CpuTimes {
    /// A complete, monotonic sample on every eligible core. Invalid samples
    /// must never look like idle time or a saturated CPU.
    pub fn receive_since(&self, before: &Self, cores: &BTreeSet<usize>) -> Option<ReceiveLoad> {
        if cores.len() < 2 || !self.0.keys().eq(before.0.keys()) {
            return None;
        }
        let two = cores.len() == 2;
        let mut hot = false;
        let mut idle = 0;
        let mut stolen = false;
        for cpu in cores {
            let id = u32::try_from(*cpu).ok()?;
            let new = self.0.get(&id)?;
            let old = before.0.get(&id)?;
            if new.total <= old.total
                || new.idle < old.idle
                || new.softirq < old.softirq
                || new.steal < old.steal
            {
                return None;
            }
            let t = new.since(*old);
            if t.idle.saturating_add(t.softirq).saturating_add(t.steal) > t.total {
                return None;
            }
            let free = percent(t.idle, t.total);
            let work = percent(t.softirq, t.total);
            idle = idle.max(free);
            stolen |= percent(t.steal, t.total) >= STEAL;
            hot |= if two {
                free <= 5 && work >= 90
            } else {
                free <= 100 - SATURATED && work >= BUSY_CORE
            };
        }
        Some(ReceiveLoad {
            pressure: hot && idle >= if two { 80 } else { 40 } && !stolen,
            constrained: stolen || idle < if two { 25 } else { 15 },
            two_cores: two,
        })
    }

    /// Now, from `/proc/stat`.
    pub fn now() -> Self {
        std::fs::read_to_string("/proc/stat")
            .map(|s| Self::parse(&s))
            .unwrap_or_default()
    }

    /// From the text of `/proc/stat`: the lines `cpuN user nice system idle
    /// iowait irq softirq steal …`.
    pub fn parse(text: &str) -> Self {
        let mut out = BTreeMap::new();
        for line in text.lines() {
            let mut parts = line.split_whitespace();
            let Some(cpu) = parts
                .next()
                .and_then(|c| c.strip_prefix("cpu"))
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let Some(values) = parts
                .take(8)
                .map(|v| v.parse::<u64>().ok())
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if values.len() < 7 {
                continue;
            }
            let ticks = Ticks {
                total: values.iter().sum(),
                irq: values[5],
                softirq: values[6],
                system: values[2],
                steal: values.get(7).copied().unwrap_or(0),
                idle: values[3] + values[4],
            };
            out.insert(cpu, ticks);
        }
        Self(out)
    }

    /// Of each core since `before`: its number, the share of its time it was
    /// busy and that of the kernel's work in it (interrupts, softirqs, its
    /// threads; %).
    pub fn shares_since(&self, before: &Self) -> Vec<(u32, u32, u32)> {
        let share = |part: u64, all: u64| u32::try_from(part * 100 / all).unwrap_or(100);
        let cores = self.since(before).0.into_iter();
        cores
            .filter(|(_, t)| t.total > 0)
            .map(|(cpu, t)| {
                let busy = t.total.saturating_sub(t.idle);
                let kernel = t.irq + t.softirq + t.system;
                (cpu, share(busy, t.total), share(kernel, t.total))
            })
            .collect()
    }

    /// The busiest core since `before` (its number and its share of network
    /// work in percent) and the share of all cores.
    pub fn busiest_since(&self, before: &Self) -> Option<(u32, u32, u32)> {
        self.most_since(before, |t| t.softirq)
    }

    /// What each core spent since `before`.
    fn since(&self, before: &Self) -> Load {
        Load(
            self.0
                .iter()
                .filter_map(|(cpu, now)| Some((*cpu, now.since(*before.0.get(cpu)?))))
                .collect(),
        )
    }

    /// The core with the largest share of `what` since `before` (its number
    /// and the share in percent) and the share of all cores.
    fn most_since(&self, before: &Self, what: fn(&Ticks) -> u64) -> Option<(u32, u32, u32)> {
        let mut most: Option<(u32, u32)> = None;
        let (mut part, mut total) = (0u64, 0u64);
        for (cpu, now) in &self.0 {
            let Some(then) = before.0.get(cpu) else {
                continue;
            };
            let dt = now.total.saturating_sub(then.total);
            let dp = what(now).saturating_sub(what(then));
            if dt == 0 {
                continue;
            }
            part += dp;
            total += dt;
            let share = u32::try_from(dp * 100 / dt).unwrap_or(100);
            if most.is_none_or(|(_, m)| share > m) {
                most = Some((*cpu, share));
            }
        }
        let (cpu, share) = most?;
        Some((
            cpu,
            share,
            u32::try_from(part * 100 / total.max(1)).unwrap_or(100),
        ))
    }
}

/// Per core: the packets dropped because its backlog was full and the
/// times its network work ran out of budget (`time_squeeze`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Softnet(BTreeMap<u32, (u32, u32)>);

impl Softnet {
    /// Now, from `/proc/net/softnet_stat`.
    fn now() -> Self {
        std::fs::read_to_string("/proc/net/softnet_stat")
            .map(|s| Self::parse(&s))
            .unwrap_or_default()
    }

    /// One line per online core, in hex: processed, dropped, time_squeeze,
    /// …; the 13th column is the core.
    fn parse(text: &str) -> Self {
        let mut out = BTreeMap::new();
        for line in text.lines() {
            let columns: Vec<u32> = line
                .split_whitespace()
                .map_while(|c| u32::from_str_radix(c, 16).ok())
                .collect();
            if let Some(&cpu) = columns.get(12) {
                out.insert(cpu, (columns[1], columns[2]));
            }
        }
        Self(out)
    }

    /// The cores with drops or squeezes since `before`: core, dropped,
    /// squeezed (the counters have 32 bits and wrap).
    fn since(&self, before: &Self) -> Vec<(u32, u32, u32)> {
        self.0
            .iter()
            .filter_map(|(cpu, (dropped, squeezed))| {
                let (d0, s0) = before.0.get(cpu)?;
                let (d, s) = (dropped.wrapping_sub(*d0), squeezed.wrapping_sub(*s0));
                (d > 0 || s > 0).then_some((*cpu, d, s))
            })
            .collect()
    }
}

/// The counters of `/proc/net/snmp` and `/proc/net/snmp6` (without IPv6
/// only the former).
fn snmp() -> BTreeMap<String, u64> {
    ["/proc/net/snmp", "/proc/net/snmp6"]
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .flat_map(|text| parse_snmp(&text))
        .collect()
}

/// Pairs of lines `Ip: <names>` and `Ip: <values>` (`/proc/net/snmp`), as
/// `Ip.<name>`, and lines `<name> <value>` (`/proc/net/snmp6`).
fn parse_snmp(text: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    let mut names: Option<(&str, &str)> = None;
    for line in text.lines() {
        if let Some((group, rest)) = line.split_once(':') {
            match names.take() {
                Some((g, n)) if g == group => {
                    for (name, value) in n.split_whitespace().zip(rest.split_whitespace()) {
                        if let Ok(value) = value.parse() {
                            out.insert(format!("{group}.{name}"), value);
                        }
                    }
                }
                _ => names = Some((group, rest)),
            }
        } else if let [name, value] = line.split_whitespace().collect::<Vec<_>>()[..]
            && let Ok(value) = value.parse()
        {
            out.insert(name.to_string(), value);
        }
    }
    out
}

/// The counters of an interface `perf` compares (`statistics/*`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Link {
    rx: u64,
    tx: u64,
    rx_dropped: u64,
    tx_dropped: u64,
    /// Missed by the card (`rx_missed_errors`, `rx_fifo_errors`): its ring
    /// was full.
    missed: u64,
}

impl Link {
    /// Those of interface `name` now (none: it is not there).
    fn now(name: &str) -> Option<Self> {
        let read = |what: &str| {
            std::fs::read_to_string(format!("/sys/class/net/{name}/statistics/{what}"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
        };
        let or_zero = |what: &str| read(what).unwrap_or(0);
        Some(Self {
            rx: read("rx_packets")?,
            tx: or_zero("tx_packets"),
            rx_dropped: or_zero("rx_dropped"),
            tx_dropped: or_zero("tx_dropped"),
            missed: or_zero("rx_missed_errors") + or_zero("rx_fifo_errors"),
        })
    }

    /// What was counted since `before`.
    fn since(self, before: Self) -> Self {
        Self {
            rx: self.rx.saturating_sub(before.rx),
            tx: self.tx.saturating_sub(before.tx),
            rx_dropped: self.rx_dropped.saturating_sub(before.rx_dropped),
            tx_dropped: self.tx_dropped.saturating_sub(before.tx_dropped),
            missed: self.missed.saturating_sub(before.missed),
        }
    }

    /// The incoming packets dropped that count as lost (see [`DROPPED`]);
    /// those the backlog of a core dropped are among them on the card they
    /// came in on.
    fn rx_lost(self) -> u64 {
        if self.rx_dropped > DROPPED.max(self.rx / 1000) {
            self.rx_dropped
        } else {
            0
        }
    }

    /// The outgoing packets dropped that count as lost (see [`DROPPED`]).
    fn tx_lost(self) -> u64 {
        if self.tx_dropped > DROPPED.max(self.tx / 1000) {
            self.tx_dropped
        } else {
            0
        }
    }

    /// The packets it lost: see [`Link::rx_lost`], [`Link::tx_lost`].
    fn lost(self) -> u64 {
        self.rx_lost() + self.tx_lost() + self.missed
    }
}

/// The counters of the interfaces `names` now (of those that are there).
fn links_now(names: &BTreeSet<String>) -> BTreeMap<String, Link> {
    names
        .iter()
        .filter_map(|n| Some((n.clone(), Link::now(n)?)))
        .collect()
}

/// What was counted between `before` and `now`, of the interfaces in both.
fn links_since(
    now: BTreeMap<String, Link>,
    before: &BTreeMap<String, Link>,
) -> BTreeMap<String, Link> {
    now.into_iter()
        .filter_map(|(n, now)| {
            let before = *before.get(&n)?;
            Some((n, now.since(before)))
        })
        .collect()
}

/// A card below the transport or a trunk, whose send queue `perf` watches
/// ([`send_queue_findings`]).
#[derive(Debug, Clone, Default)]
struct SendQueue {
    /// Its interface.
    nic: String,
    /// A virtio device of a VM.
    virtio: bool,
    /// Its send queues.
    queues: u32,
    /// The encrypted tunnels that left by it and carried traffic while
    /// watching ([`active_tunnels`]). WireGuard sends each from one worker,
    /// on a core picked by the number of its peer: XPS (virtio sets it,
    /// many drivers with several queues do) ties that core to one send
    /// queue, so more of them spread several tunnels, never one.
    tunnels: usize,
    /// It carries more than encrypted tunnels, which more send queues
    /// spread: a trunk is above it, a plain tunnel that carried traffic
    /// leaves by it, or it counted clearly more packets than WireGuard (the
    /// return trip, an endpoint, a breakout).
    other: bool,
    /// What its root qdisc counted when the watching began.
    before: QdiscCounts,
    /// And when it ended.
    after: QdiscCounts,
    /// The packets it sent meanwhile, as it counts them: virtio a bundle of
    /// segments (GSO) once, as the qdisc does, most other drivers every
    /// segment.
    sent: u64,
}

/// The tunnels that leave by each card (`cards`: card → peers) and carried
/// at least `floor` packets while watching (`carried`, by peer), as
/// (encrypted, plain): a peer that is configured but idle or down does not
/// count.
fn active_tunnels(
    cards: &BTreeMap<String, Vec<String>>,
    encrypted: &BTreeSet<String>,
    carried: impl Fn(&String) -> u64,
    floor: u64,
) -> BTreeMap<String, (usize, usize)> {
    cards
        .iter()
        .map(|(nic, peers)| {
            let active = peers.iter().filter(|p| carried(p) >= floor);
            let secret = active.clone().filter(|p| encrypted.contains(*p)).count();
            (nic.clone(), (secret, active.count() - secret))
        })
        .collect()
}

/// What a counter of 32 bits (those of a qdisc) counted from `before` to
/// `now`, across a wrap of the low 32 bits; `None` where those went back by
/// less than half their range: the qdisc was made anew meanwhile and counts
/// from 0 again. A drop by more than half reads as counted forward (made
/// anew after at least 2^31: the plausibility of the count must catch it).
fn counted32(before: u64, now: u64) -> Option<u64> {
    let low = |v: u64| u32::try_from(v & u64::from(u32::MAX)).unwrap_or_default();
    let counted = low(now).wrapping_sub(low(before));
    (counted <= u32::MAX / 2).then_some(u64::from(counted))
}

/// The cards whose send queue was full while watching (`seconds`): the
/// qdisc took a packet out, but the card would not take it (its ring was
/// full, or the host of a VM did not drain it), and put it back
/// (`requeues`), at least [`REQUEUES`] per second, and on a virtio card
/// [`REQUEUES_PER_MILLE`] of the packets it sent (both count a bundle of
/// segments once; other drivers count every segment sent, so there the
/// rate alone counts). More requeues than packets sent are no count: a
/// packet put back goes out once the card takes packets again (it is
/// seldom put back twice), so the qdisc was made anew meanwhile, or a
/// queue of an `mq` (which sums those of its queues). Its drops and
/// overlimits are named with it: CoDel drops where the card is the
/// bottleneck, which is its job. More queues are named only where the card
/// has fewer than `cpus`. `by_test`: what is said where a speed test ran
/// meanwhile, which sends more than the way takes on purpose.
fn send_queue_findings(
    cards: &[SendQueue],
    seconds: u32,
    cpus: u32,
    by_test: &str,
) -> Vec<Finding> {
    cards
        .iter()
        .filter_map(|c| {
            let requeues = counted32(c.before.requeues, c.after.requeues)?;
            if requeues < REQUEUES * u64::from(seconds.max(1))
                || requeues > c.sent
                || c.virtio && requeues * 1000 < REQUEUES_PER_MILLE * c.sent
            {
                return None;
            }
            let nic = &c.nic;
            // In the unit of the qdisc only where the card counts the same.
            let mut what = Vec::new();
            if c.virtio {
                what.push(format!(
                    "{} per 1000 packets the card counted",
                    requeues * 1000 / c.sent.max(1)
                ));
            }
            if let Some(drops) = counted32(c.before.drops, c.after.drops).filter(|d| *d > 0) {
                what.push(format!("its qdisc dropped {drops}"));
            }
            if let Some(over) =
                counted32(c.before.overlimits, c.after.overlimits).filter(|o| *o > 0)
            {
                what.push(format!("over its limit {over} times"));
            }
            let what = if what.is_empty() {
                String::new()
            } else {
                format!(" ({})", what.join("; "))
            };
            // WireGuard sends a tunnel from one worker on one core: one
            // send queue where XPS ties that core to one (virtio does), one
            // vhost thread of the host.
            let spread = c.other || c.tunnels != 1;
            let more = spread && c.queues < cpus;
            let note = match (c.tunnels, c.virtio) {
                (0, _) => String::new(),
                (1, true) => " for the other flows, which move to other queue pairs and vhost threads (the encrypted tunnel stays on one: WireGuard sends it from one worker on one core)".to_string(),
                (1, false) => " for the other flows (the encrypted tunnel stays on one where XPS ties the core of WireGuard's worker to a queue, as many drivers set it)".to_string(),
                (n, _) => format!(
                    " (the {n} encrypted tunnels may spread over them: each is sent by one worker, on a core picked by the number of its peer)"
                ),
            };
            let ring = format!(
                "a larger transmit ring: `ethtool -g {nic}` shows the largest, `ethtool -G {nic} tx <that>` sets it"
            );
            let fix = match (c.virtio, more) {
                (true, true) => format!(
                    "in Proxmox \"Multiqueue\" = {cpus} on this network device (a send queue, and a vhost thread of the host, per vCPU){note}; the vhost thread of this queue may lack CPU time on the host (`top -H` there: vhost-<pid>); the transmit ring of the tap backend stays at 256"
                ),
                (true, false) => format!(
                    "the host drains this queue too slowly: its vhost thread may lack CPU time (`top -H` on the host: vhost-<pid> of the VM; a host core of its own helps){}; the transmit ring of the tap backend stays at 256",
                    if spread {
                        ""
                    } else {
                        "; an encrypted tunnel stays on one send queue whatever \"Multiqueue\" says, as WireGuard sends it from one worker on one core"
                    }
                ),
                (false, true) => {
                    format!("{ring}; more queues: `ethtool -L {nic} combined {cpus}`{note}")
                }
                (false, false) if !spread && c.queues < cpus => format!(
                    "{ring}; more queues (`ethtool -L {nic} combined {cpus}`) spread one encrypted tunnel only where no XPS map ties the core of WireGuard's worker, which sends it, to one of them"
                ),
                (false, false) => ring,
            };
            Some(Finding {
                level: FindingLevel::Hint,
                text: format!(
                    "{nic} could not send as fast as the box handed it packets: its send queue was full {requeues} times while watching{what}{by_test}"
                ),
                fix: Some(fix),
            })
        })
        .collect()
}

/// A packet socket of `/proc/net/packet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PacketSocket {
    /// Its protocol ([`ETH_P_ALL`]: all).
    proto: u16,
    /// The interface it is bound to (0: all).
    ifindex: u32,
    /// It gets packets (its hook is in place).
    running: bool,
    /// Its inode (`socket:[N]` in `/proc/<pid>/fd`).
    inode: u64,
}

/// The packet sockets in the text of `/proc/net/packet`: `sk RefCnt Type
/// Proto Iface R Rmem User Inode`, the protocol in hex.
fn packet_sockets(text: &str) -> Vec<PacketSocket> {
    text.lines()
        .filter_map(|line| {
            let columns: Vec<&str> = line.split_whitespace().collect();
            let &[_, _, _, proto, ifindex, running, _, _, inode, ..] = columns.as_slice() else {
                return None;
            };
            Some(PacketSocket {
                proto: u16::from_str_radix(proto, 16).ok()?,
                ifindex: ifindex.parse().ok()?,
                running: running == "1",
                inode: inode.parse().ok()?,
            })
        })
        .collect()
}

/// The packet sockets for all protocols on one interface that copy what
/// the box sends where it sends much (see [`taps`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tap {
    /// Their inodes.
    inodes: Vec<u64>,
    /// The interface they are bound to; `None`: all of them.
    iface: Option<String>,
    /// The interface that sent the most of those they copy, and its packets
    /// per second.
    busiest: (String, u64),
}

/// The packet sockets for all protocols for which the kernel copies every
/// packet an interface sends (`dev_queue_xmit_nit`, before the packet goes
/// to the card; not for one that ignores outgoing packets, which
/// `/proc/net/packet` does not show), where that sent at least [`TAP_TX`]
/// per second (`sent`: interface index → name and packets per second, the
/// transport and the trunks with their cards), by interface: those of one
/// fanout group (the workers of one program) share one copy, and
/// `/proc/net/packet` shows each of them as a socket of its own. One on all
/// interfaces sees every one of them; those come last. Those of this
/// process (`own`) are left out: its taps ignore what the box sends.
fn taps(
    sockets: &[PacketSocket],
    own: &BTreeSet<u64>,
    sent: &BTreeMap<u32, (String, u64)>,
) -> Vec<Tap> {
    let mut by_iface: BTreeMap<(bool, u32), Vec<u64>> = BTreeMap::new();
    for s in sockets
        .iter()
        .filter(|s| s.proto == ETH_P_ALL && s.running && !own.contains(&s.inode))
    {
        by_iface
            .entry((s.ifindex == 0, s.ifindex))
            .or_default()
            .push(s.inode);
    }
    by_iface
        .into_iter()
        .filter_map(|((all, ifindex), inodes)| {
            let busiest = if all {
                sent.values().max_by_key(|(_, rate)| *rate)?
            } else {
                sent.get(&ifindex)?
            };
            (busiest.1 >= TAP_TX).then(|| Tap {
                inodes,
                iface: (!all).then(|| busiest.0.clone()),
                busiest: busiest.clone(),
            })
        })
        .collect()
}

/// What `perf` says of `taps`, with the programs that hold them where they
/// are known (`owners`: inode → program).
fn tap_findings(taps: &[Tap], owners: &BTreeMap<u64, String>) -> Vec<Finding> {
    taps.iter()
        .map(|t| {
            let (card, rate) = &t.busiest;
            let mut known: Vec<&str> = t
                .inodes
                .iter()
                .filter_map(|i| owners.get(i).map(String::as_str))
                .collect();
            let unknown = known.len() < t.inodes.len();
            known.sort_unstable();
            known.dedup();
            let place = t.iface.as_deref().unwrap_or("all interfaces");
            // PACKET_IGNORE_OUTGOING spares the copies; a fanout group has
            // one hook, which hands each packet to one of its sockets.
            let (sockets, copies, unless) = match t.inodes.len() {
                1 => (
                    format!(
                        "{} holds a packet socket for all protocols on {place}",
                        known.first().copied().unwrap_or("A program")
                    ),
                    "for it",
                    "unless the socket ignores outgoing packets",
                ),
                n => (
                    format!("{n} packet sockets for all protocols are on {place}"),
                    "for each, but once for all the sockets of a fanout group (the workers of one program, which `perf` cannot tell from separate programs)",
                    "unless they ignore outgoing packets",
                ),
            };
            let unless = format!("{unless} (/proc/net/packet does not show that)");
            let text = if t.iface.is_some() {
                format!(
                    "{sockets}, which sent {rate} packets/s while watching: the kernel copies every packet the box sends there {copies}, {unless}"
                )
            } else {
                format!(
                    "{sockets} ({card} sent {rate} packets/s while watching): the kernel copies every packet the box sends, on every interface (a tunnel packet up to three times), {copies}, {unless}"
                )
            };
            let on = t
                .iface
                .as_ref()
                .map_or_else(String::new, |iface| format!(" on {iface}"));
            let (it, programs) = if t.inodes.len() == 1 {
                ("it is", "the program")
            } else {
                ("one is", "the programs")
            };
            let held = match (t.inodes.len(), known.is_empty()) {
                (1, _) | (_, true) => String::new(),
                _ => format!("; held by {}", known.join(", ")),
            };
            let name = if unknown {
                format!("; `ss -0 -p` names {programs}")
            } else {
                String::new()
            };
            Finding {
                level: FindingLevel::Hint,
                text,
                fix: Some(format!(
                    "if {it} a DHCP client: a static address{on}, or a DHCP client that keeps no such socket once it has its address{held}{name}"
                )),
            }
        })
        .collect()
}

/// The inodes of the sockets in the directory `fd` of a process
/// (`socket:[N]`).
fn socket_inodes(fd: &Path) -> BTreeSet<u64> {
    std::fs::read_dir(fd)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let link = std::fs::read_link(e.path()).ok()?;
                    link.to_str()?
                        .strip_prefix("socket:[")?
                        .strip_suffix(']')?
                        .parse()
                        .ok()
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The programs that hold the sockets `inodes`, as `name (pid N)`, of the
/// processes this one may look at (in the unit of the daemon only itself:
/// `ProtectProc=invisible`, no `CAP_SYS_PTRACE`).
fn socket_owners(inodes: &BTreeSet<u64>) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    if inodes.is_empty() {
        return out;
    }
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return out;
    };
    for p in processes.filter_map(Result::ok) {
        let Some(pid) = p.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        for inode in socket_inodes(&p.path().join("fd")) {
            if inodes.contains(&inode) {
                let comm = std::fs::read_to_string(p.path().join("comm")).unwrap_or_default();
                out.entry(inode)
                    .or_insert_with(|| format!("{} (pid {pid})", comm.trim()));
            }
        }
    }
    out
}

/// The index of interface `name`, where it is there.
fn ifindex(name: &str) -> Option<u32> {
    std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// True where interface `name` polls in kernel threads (threaded NAPI:
/// WireGuard by default from Linux 6.16 on, or set by hand), whose time
/// counts as other kernel time; else in softirq.
fn threaded(name: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{name}/threaded"))
        .is_ok_and(|v| !matches!(v.trim(), "" | "0"))
}

/// What the tunnels carried per second while watching: their packets as the
/// tunnel interfaces count them (a bundle of segments, GRO or GSO, once),
/// and the datagrams WireGuard received and sent (every one).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Rates {
    tunnel: u64,
    wg_rx: u64,
    wg_tx: u64,
}

impl Rates {
    /// WireGuard's datagrams, both ways.
    fn wireguard(self) -> u64 {
        self.wg_rx + self.wg_tx
    }

    /// Enough traffic for the load to say something: [`LITTLE_TRAFFIC`]
    /// tunnel packets, or [`WIREGUARD_TRAFFIC`] of WireGuard's (an
    /// encrypting sender counts few bundles for many datagrams).
    fn loaded(self) -> bool {
        self.tunnel >= LITTLE_TRAFFIC || self.through_wireguard()
    }

    /// Enough through WireGuard that its workers count: the other kernel
    /// time of the cores is network work then.
    fn through_wireguard(self) -> bool {
        self.wireguard() >= WIREGUARD_TRAFFIC
    }
}

impl std::fmt::Display for Rates {
    /// The tunnel packets per second, with WireGuard's where it carried
    /// any.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} tunnel packets/s", self.tunnel)?;
        match self.wireguard() {
            0 => Ok(()),
            wg => write!(f, ", a bundle counted once; WireGuard {wg} packets/s"),
        }
    }
}

/// The packets the interfaces lost, without the `backlog` drops of the
/// cores (counted there already, softnet_stat names them; each also counts
/// at the card it came in on, which one is not known).
fn link_lost(links: &BTreeMap<String, Link>, backlog: u64) -> u64 {
    let rx: u64 = links.values().map(|l| l.rx_lost()).sum();
    let rest: u64 = links.values().map(|l| l.tx_lost() + l.missed).sum();
    rx.saturating_sub(backlog) + rest
}

/// What `perf` says of the IP fragments this box made (`made`) and that
/// came in to be put together (`joined`) while watching, against the
/// packets of the tunnels: as the tunnel interfaces count them (`tunnel`, a
/// bundle once) or WireGuard's datagrams (`wireguard`, every one: those are
/// what is split of an encrypted tunnel), the more of the two. Only with
/// traffic through the tunnels (`loaded`), not while a speed test runs
/// (`testing`: it splits its full frames on purpose), and from
/// [`FRAGMENTS_PERCENT`] on; a problem from one in ten.
fn fragment_finding(
    made: u64,
    joined: u64,
    (tunnel, wireguard): (u64, u64),
    loaded: bool,
    testing: bool,
) -> Option<Finding> {
    let fragments = made + joined;
    let packets = tunnel.max(wireguard);
    if testing || !loaded || fragments == 0 || fragments * 100 < packets * FRAGMENTS_PERCENT {
        return None;
    }
    let wg = if wireguard > 0 {
        format!(", WireGuard packets: {wireguard}")
    } else {
        String::new()
    };
    Some(Finding {
        level: if fragments * 10 > packets {
            FindingLevel::Problem
        } else {
            FindingLevel::Hint
        },
        text: format!(
            "{made} IP fragments made and {joined} put together while watching (tunnel packets: {tunnel}{wg})"
        ),
        fix: Some("a larger transport MTU (see the path MTU of the peers)".into()),
    })
}

/// `part` of `total` in percent (rounded down).
fn percent(part: u64, total: u64) -> u32 {
    u32::try_from(part * 100 / total.max(1)).unwrap_or(100)
}

/// A core's share of network work in percent: its softirq, and the other
/// kernel time where that counts (see [`Load::network`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Work {
    softirq: u32,
    kernel: u32,
}

impl Work {
    /// Of `softirq` and `kernel` ticks in `total`; both together from the
    /// ticks, so that the parts add up to [`Work::share`].
    fn of(softirq: u64, kernel: u64, total: u64) -> Self {
        let softirq_share = percent(softirq, total);
        Self {
            softirq: softirq_share,
            kernel: percent(softirq + kernel, total).saturating_sub(softirq_share),
        }
    }

    /// Both together.
    fn share(self) -> u32 {
        self.softirq + self.kernel
    }
}

/// What the other cores did on average while watching (see
/// [`Load::network`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Others {
    /// How busy they were (neither idle nor waiting for I/O), in percent.
    busy: u32,
    /// Their network work.
    work: Work,
    /// The share of their time the hypervisor gave to others (steal), in
    /// percent.
    steal: u32,
}

/// The network work of the cores while watching (see [`Load::network`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Network {
    /// The core judged: the busiest of those (nearly) saturated with
    /// network work, else the one with the most network work.
    cpu: u32,
    /// Its network work.
    work: Work,
    /// The share of its time it was busy (neither idle nor waiting for
    /// I/O), in percent. Steal counts: a core the host starves is
    /// saturated for the network too.
    busy: u32,
    /// The network work of all cores.
    all: Work,
    /// The other cores (none: there is no other).
    others: Option<Others>,
}

/// One core while watching (see [`Load::network`]).
#[derive(Debug, Clone, Copy)]
struct Core {
    cpu: u32,
    ticks: Ticks,
    work: Work,
    busy: u32,
}

impl Load {
    /// The network work of the cores: their softirq, with `kernel` also
    /// their other kernel time, where WireGuard's workers encrypt, decrypt
    /// and send (system calls of programs count there too, so only with
    /// traffic through WireGuard). The core judged is the busiest of those
    /// whose network work takes most of their time ([`BUSY_CORE`]) and
    /// that are (nearly) saturated ([`NEARLY_SATURATED`]), of two as busy
    /// the one with more network work: a core shared by the network and a
    /// program may limit beside one with more network work and time left.
    /// Where none is, the one with the most network work.
    fn network(&self, kernel: bool) -> Option<Network> {
        let counted = |t: &Ticks| (t.softirq, if kernel { t.system } else { 0 });
        let work = |t: &Ticks| {
            let (softirq, system) = counted(t);
            Work::of(softirq, system, t.total)
        };
        let busy = |t: &Ticks| percent(t.total.saturating_sub(t.idle), t.total);
        let cores: Vec<Core> = self
            .0
            .iter()
            .filter(|(_, t)| t.total > 0)
            .map(|(cpu, t)| Core {
                cpu: *cpu,
                ticks: *t,
                work: work(t),
                busy: busy(t),
            })
            .collect();
        // The first of equals.
        let judged = cores
            .iter()
            .filter(|c| c.work.share() >= BUSY_CORE && c.busy >= NEARLY_SATURATED)
            .reduce(|a, b| {
                if (b.busy, b.work.share()) > (a.busy, a.work.share()) {
                    b
                } else {
                    a
                }
            })
            .or_else(|| {
                cores.iter().reduce(|a, b| {
                    if b.work.share() > a.work.share() {
                        b
                    } else {
                        a
                    }
                })
            })?;
        let all: Ticks = cores.iter().map(|c| c.ticks).sum();
        let others: Ticks = cores
            .iter()
            .filter(|c| c.cpu != judged.cpu)
            .map(|c| c.ticks)
            .sum();
        Some(Network {
            cpu: judged.cpu,
            work: judged.work,
            busy: judged.busy,
            all: work(&all),
            others: (others.total > 0).then(|| Others {
                busy: busy(&others),
                work: work(&others),
                steal: percent(others.steal, others.total),
            }),
        })
    }
}

/// What spreads the work of an encrypted tunnel after the unpacking, with
/// the setting `rps_tunnel`.
fn rps_tunnel_fix(rps_tunnel: RpsMode) -> &'static str {
    match rps_tunnel {
        RpsMode::Off => {
            "`wanderlan settings rps-tunnel auto` uses local receive and CPU load to spread work after unpacking"
        }
        RpsMode::On => "rps-tunnel = on spreads the work after the unpacking already",
        RpsMode::Auto => "rps-tunnel = auto follows local receive and CPU load after unpacking",
    }
}

/// What [`cores_finding`] goes by besides the load.
#[derive(Debug, Clone, Copy)]
struct Setup {
    /// The cores RPS may use.
    cpus: u32,
    /// The setting `rps_tunnel`.
    rps_tunnel: RpsMode,
    /// WireGuard takes each tunnel's packets in in a kernel thread
    /// (threaded NAPI, see [`threaded`]); else in softirq, on one of the
    /// cores that decrypt.
    threaded: bool,
}

/// What the cores did while watching (`network`, as [`Load::network`]
/// counts it: with the other kernel time where WireGuard carried
/// [`WIREGUARD_TRAFFIC`]): whether one core limits the throughput, the CPU
/// or the host. A core limits where its network work takes most of its
/// time ([`BUSY_CORE`]) and it is saturated ([`SATURATED`]; from
/// [`NEARLY_SATURATED`] on, a hint that it nearly does). With it the CPU
/// limits where the other cores are as busy, mostly with network work, and
/// the host where it takes most of their time (steal). Else one core does,
/// whether the others have room or programs keep them busy: network work
/// that more queues or RPS move there runs in softirq, ahead of programs.
/// `rates`: what the tunnels carried (with WireGuard's direction).
fn cores_finding(network: &Network, rates: Rates, setup: Setup) -> Finding {
    let Setup {
        cpus,
        rps_tunnel,
        threaded,
    } = setup;
    let wireguard = rates.through_wireguard();
    let Network {
        cpu,
        work,
        busy,
        all,
        others,
    } = *network;
    let (share, all_share, idle) = (work.share(), all.share(), 100 - busy.min(100));
    let parts = |w: Work| {
        if wireguard {
            format!(
                " ({} % softirq, {} % other kernel time: WireGuard's workers; system calls of programs count here too)",
                w.softirq, w.kernel
            )
        } else {
            String::new()
        }
    };
    if !rates.loaded() {
        return Finding {
            level: FindingLevel::Ok,
            text: format!(
                "Little tunnel traffic while watching ({rates}), busiest core {cpu} at {share} % network work: the load says little"
            ),
            fix: Some(format!(
                "watch during a transfer between devices behind the trunks (what the box does as router), or `wanderlan speedtest <site>` in another shell (all cores: {all_share} %)"
            )),
        };
    }
    if share < BUSY_CORE || busy < NEARLY_SATURATED {
        return Finding {
            level: FindingLevel::Ok,
            text: format!(
                "Network work: busiest core {cpu} at {share} %{}, {idle} % idle; all {cpus} cores {all_share} % ({rates})",
                parts(work)
            ),
            fix: None,
        };
    }
    let (level, limits) = if busy >= SATURATED {
        (FindingLevel::Problem, "limits")
    } else {
        (FindingLevel::Hint, "nearly limits")
    };
    let with_rates = if rates.wireguard() > 0 {
        format!(" ({rates})")
    } else {
        String::new()
    };
    let plain = "a plain tunnel where the way between the sites is private (`wanderlan encrypt <site> off`), or a faster CPU";
    let cpu_fix = if wireguard {
        format!("WireGuard's crypto runs on every core: {plain}")
    } else {
        "a faster CPU; what the cards take over (below) spares it".to_string()
    };
    let Some(others) = others.filter(|_| cpus > 1) else {
        return Finding {
            level,
            text: format!(
                "The one core spends {share} % on network work{} and is only {idle} % idle{with_rates}: the CPU {limits} the throughput",
                parts(work)
            ),
            fix: Some(cpu_fix),
        };
    };
    let others_idle = 100 - others.busy.min(100);
    let crowded = others.busy >= SATURATED;
    // Every core is busy with the network.
    if crowded && others.work.share() >= BUSY_CORE {
        return Finding {
            level,
            text: format!(
                "All {cpus} cores are busy, with {all_share} % network work on average{}; core {cpu} is only {idle} % idle, the others {others_idle} % on average{with_rates}: the CPU {limits} the throughput",
                parts(all)
            ),
            fix: Some(cpu_fix),
        };
    }
    // The host takes the time of the others.
    if crowded && others.steal * 2 >= others.busy {
        return Finding {
            level,
            text: format!(
                "Core {cpu} spends {share} % on network work{} and is only {idle} % idle, while the other cores lose {} % of their time to the hypervisor's steal{with_rates}: the host {limits} the throughput",
                parts(work),
                others.steal
            ),
            fix: Some(STEAL_FIX.to_string()),
        };
    }
    // One core: the others have room, or programs keep them busy.
    let multiqueue = format!(
        "in a Proxmox VM \"Multiqueue\" = {cpus} on the network devices (Hardware → Network Device → Advanced)"
    );
    // Which way WireGuard carried most: it sends each tunnel from one
    // worker, and takes it in on one queue.
    let receives = rates.wg_rx > rates.wg_tx;
    let fix = match (wireguard, work.kernel > work.softirq, receives) {
        (true, true, false) => format!(
            "WireGuard sends each tunnel's packets from one worker on one core, which more queues do not spread (system calls of a program that sends from this box count there too): {plain}"
        ),
        // In a kernel thread WireGuard's receiving counts as other kernel
        // time, and RPS of the tunnel interfaces moves what follows it.
        (true, true, true) if threaded => format!(
            "WireGuard takes each tunnel's packets in on one core, in a kernel thread (threaded NAPI, the default from Linux 6.16 on; system calls of a program that receives on this box count there too): {}; or {plain}",
            rps_tunnel_fix(rps_tunnel)
        ),
        // In softirq it does not, and it decrypts on every core: what
        // leads is a program.
        (true, true, true) => format!(
            "WireGuard decrypts on every core and receives in softirq here (no threaded NAPI, the default before Linux 6.16), so other kernel time that leads on one core is mostly the system calls of a program that receives on this box: an endpoint costs the box twice, measure from a device behind the trunk; or {plain}"
        ),
        // WireGuard sends a peer's packets from one port to one port: the
        // card takes them on one queue whatever their number, and its core
        // takes them in. RPS of the tunnel interfaces moves only what
        // follows WireGuard, which runs where it hands the packets on (one
        // of the cores that decrypt, or its thread).
        (true, false, true) => format!(
            "an encrypted tunnel comes in as one flow, on one receive queue: the core of that queue takes it in (the driver, GRO, WireGuard) and decrypts a share like every core. More queues move the other flows of that queue (the trunks, the return trip, more tunnels): {multiqueue}; an endpoint belongs on a device behind the trunk; RPS of the transport moves the rest of the intake to one other core, under local load (`rps-transport = auto`); or {plain}; for what follows WireGuard (the bridge, the trunk), {}",
            rps_tunnel_fix(rps_tunnel)
        ),
        _ => format!("more receive queues: {multiqueue}; see the queues below"),
    };
    let besides = if crowded {
        format!(
            "the other cores are busy too, but spend only {} % on network work on average, the rest on programs",
            others.work.share()
        )
    } else {
        format!("the other cores are {others_idle} % idle on average")
    };
    Finding {
        level,
        text: format!(
            "Core {cpu} spends {share} % on network work{} and is only {idle} % idle, while {besides}{with_rates}: one core {limits} the throughput",
            parts(work)
        ),
        fix: Some(fix),
    }
}

/// What helps a tunnel through NAT that carries most of the tunnel packets,
/// with the setting `rps_tunnel`.
fn nat_fix(rps_tunnel: RpsMode) -> String {
    let direct = "a client its server reaches from outside (a public address, a forwarded UDP port) runs the tunnel `direct`, with a port per flow, which also spreads the unpacking";
    match rps_tunnel {
        RpsMode::Off => format!(
            "`wanderlan settings rps-tunnel auto` (local receive and CPU load) or `on`: RPS on the tunnel interfaces spreads the flows inside once they are unpacked (neither more queues nor RPS on the transport can, the unpacking itself stays on that core); {direct}"
        ),
        mode => format!(
            "rps-tunnel = {} can spread the flows inside once they are unpacked; the unpacking itself stays on that core: {direct}",
            mode.as_str()
        ),
    }
}

/// Direct tunnels (`direct`: their peers) that leave by an interface
/// without Ethernet or a card of its own (`underlay`: WireGuard, tun, PPP,
/// an xfrm interface): a flow per inner connection and direction, each one
/// way. One hint per such interface, which it names: compare with `nat`.
fn direct_over_vpn(underlay: &[offload::Underlay], direct: &BTreeSet<String>) -> Vec<Finding> {
    underlay
        .iter()
        .filter_map(|u| {
            let offload::Kind::Vpn { driver, .. } = &u.kind else {
                return None;
            };
            let peers: Vec<&String> = u.peers.iter().filter(|p| direct.contains(*p)).collect();
            let first = peers.first()?;
            let names: Vec<String> = peers.iter().map(|p| format!("\"{p}\"")).collect();
            let interface = if driver.is_empty() {
                u.interface.clone()
            } else {
                format!("{} ({driver})", u.interface)
            };
            let (tunnel, s) = if peers.len() == 1 {
                ("tunnel", "s")
            } else {
                ("tunnels", "")
            };
            Some(Finding {
                level: FindingLevel::Hint,
                text: format!(
                    "The {tunnel} to {} run{s} direct and leave{s} by {interface}: a source port per inner connection, each flow one way and never answered; {} may carry one flow from tunnel port to tunnel port faster",
                    names.join(", "),
                    u.interface,
                ),
                fix: Some(format!(
                    "compare with `wanderlan settings tunnel-mode {first} nat` (always through NAT, one answered flow from tunnel port to tunnel port; between two servers on both) and `wanderlan speedtest {first}`; `auto` sets it back"
                )),
            })
        })
        .collect()
}

/// The value of `/proc/sys/net/core/<name>`, if it can be read.
fn net_core(name: &str) -> Option<u64> {
    std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
}

/// What `net.core.netdev_max_backlog` should be raised to: 4096, or twice
/// what it is where that is more already.
fn more_backlog() -> u64 {
    net_core("netdev_max_backlog").map_or(4096, |now| (now * 2).max(4096))
}

/// What lets a round of network work take more: `net.core.netdev_budget`
/// (packets) at least 600 or twice what it is, and
/// `net.core.netdev_budget_usecs` twice what it is (never less: its default
/// is two clock ticks, 8000 µs with HZ=250; left out where it cannot be
/// read), as a `sysctl` command.
fn more_budget(packets: Option<u64>, usecs: Option<u64>) -> String {
    let packets = packets.map_or(600, |now| (now * 2).max(600));
    let usecs = usecs.map_or_else(String::new, |now| {
        format!(" net.core.netdev_budget_usecs={}", now * 2)
    });
    format!("sysctl -w net.core.netdev_budget={packets}{usecs}")
}

/// `core 1`, `cores 0, 2`.
fn cores(list: &[u32]) -> String {
    let numbers: Vec<String> = list.iter().map(u32::to_string).collect();
    match numbers.as_slice() {
        [one] => format!("core {one}"),
        _ => format!("cores {}", numbers.join(", ")),
    }
}

/// The model name and the flags of the first CPU in `/proc/cpuinfo`.
fn cpu_flags(cpuinfo: &str) -> (&str, BTreeSet<&str>) {
    let field = |key: &str| {
        cpuinfo
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                (k.trim() == key).then(|| v.trim())
            })
            .unwrap_or_default()
    };
    (
        field("model name"),
        field("flags").split_whitespace().collect(),
    )
}

/// A VM (`hypervisor` flag) whose CPU type hides features of the host that
/// cost per packet: a generic model (qemu64, kvm64), or no PCID while the
/// kernel isolates its page tables (PTI, from the `meltdown` file of the
/// vulnerabilities).
fn vm_cpu(cpuinfo: &str, meltdown: &str) -> Option<Finding> {
    let (model, flags) = cpu_flags(cpuinfo);
    if !flags.contains("hypervisor") {
        return None;
    }
    let missing: Vec<&str> = CPU_FLAGS
        .into_iter()
        .filter(|f| !flags.contains(f))
        .collect();
    let lower = model.to_lowercase();
    let generic = GENERIC_CPUS.iter().any(|m| lower.contains(m));
    let tlb = meltdown.contains("PTI") && !flags.contains("pcid");
    if missing.is_empty() || !(generic || tlb) {
        return None;
    }
    Some(Finding {
        level: FindingLevel::Hint,
        text: format!(
            "The CPU of this VM (\"{model}\") lacks {}: {}",
            missing.join(", "),
            if tlb {
                "with PTI every system call and interrupt flushes the TLB, which costs per packet"
            } else {
                "a generic CPU type that hides features of the host"
            }
        ),
        fix: Some(format!(
            "in Proxmox CPU type `host` (Hardware → Processors → Type){}",
            if missing.contains(&"aes") {
                ", at least x86-64-v2-AES"
            } else {
                ""
            }
        )),
    })
}

/// A NIC with one receive queue, as [`queue_finding`] judges it.
#[derive(Debug, Clone, Default)]
struct QueueCase {
    /// The NIC (a real one, see `tuning::real_nics`).
    nic: String,
    /// The setting of RPS that applies to it: `rps-transport` or
    /// `rps-trunk`.
    key: &'static str,
    /// Its value.
    setting: RpsMode,
    /// What the calibration keeps for it (`auto`).
    calibrated: Option<tuning::Calibrated>,
    /// Why the setting cannot take effect, if it cannot.
    not_applied: Option<String>,
    /// RPS is set (by anyone).
    rps_set: bool,
    /// A virtio device of a VM.
    virtio: bool,
    /// An encrypted tunnel leaves by it.
    encrypted: bool,
    /// The setting `rps_tunnel`, which spreads an encrypted tunnel after
    /// the unpacking.
    rps_tunnel: RpsMode,
    /// The cores without its interrupts, where the calibration keeps RPS
    /// on without them.
    without_irq: Option<BTreeSet<usize>>,
}

/// More receive queues for the NIC of `q`, after `lead`; for a card an
/// encrypted tunnel leaves by, that they do not spread that tunnel.
fn more_queues(q: &QueueCase, cpus: u32, lead: &str) -> String {
    let how = if q.virtio {
        format!(
            "it is a virtio device of a VM, in Proxmox \"Multiqueue\" = {cpus} on it (Hardware → Network Device → Advanced)"
        )
    } else {
        format!("in a Proxmox VM \"Multiqueue\" = {cpus} on this network device")
    };
    let encrypted = if q.encrypted {
        "; an encrypted tunnel stays on one queue: WireGuard sends it from one port to one port"
    } else {
        ""
    };
    format!("{lead}: {how}{encrypted}")
}

/// What a NIC with one receive queue for several cores gets: what RPS does
/// there as set (and measured), and more queues. A speed test runs between
/// the boxes and never crosses a trunk, so it cannot judge `rps-trunk`. A
/// hint while the tunnels carry traffic and a core is busy with the
/// network (`loaded`), otherwise an ok line with the same words.
fn queue_finding(q: &QueueCase, cpus: u32, loaded: bool) -> Finding {
    let (nic, key) = (&q.nic, q.key);
    let multiqueue = more_queues(q, cpus, "more queues");
    let (text, fix) = match (q.setting, &q.calibrated, &q.not_applied) {
        (_, _, Some(why)) => (
            format!(
                "{nic}: one receive queue; {key} = {} cannot take effect: {why}",
                q.setting.as_str()
            ),
            multiqueue,
        ),
        (RpsMode::Auto, Some(c), None) => {
            let d = c.decision;
            let rps = match (d.rps, &q.without_irq) {
                (tuning::Rps::NoIrq, Some(cores)) => {
                    let cores: Vec<String> = cores.iter().map(ToString::to_string).collect();
                    format!("{} ({})", d.rps.words(), cores.join(","))
                }
                _ => d.rps.words().to_string(),
            };
            (
                format!(
                    "{nic}: one receive queue; RPS {rps} as measured ({key} = auto) over {} tunnel(s), the last {} min ago ({})",
                    d.tunnels,
                    c.ago.as_secs() / 60,
                    crate::speedtest::summary(&d.rates)
                ),
                multiqueue,
            )
        }
        (RpsMode::Auto, None, None) => (
            format!(
                "{nic}: one receive queue; RPS {} ({key} = auto, local receive and CPU load)",
                if q.rps_set { "on" } else { "off" }
            ),
            multiqueue,
        ),
        (RpsMode::On, _, None) if key == "rps-trunk" => (
            format!(
                "{nic}: one receive queue; RPS on ({key} = on): the cores share the work of the frames from the trunk"
            ),
            more_queues(q, cpus, "more queues spread it in the card itself"),
        ),
        // RPS sends a flow to one core: an encrypted tunnel, from port to
        // port, to one.
        (RpsMode::On, _, None) => (
            format!(
                "{nic}: one receive queue; RPS on ({key} = on): the cores share the flows of the tunnel packets that come in, each flow on one core{}",
                if q.encrypted {
                    " (an encrypted tunnel is one flow)"
                } else {
                    ""
                }
            ),
            if q.encrypted {
                format!(
                    "`wanderlan settings {key} auto` follows local receive and CPU load; for an encrypted tunnel {}; {multiqueue}",
                    rps_tunnel_fix(q.rps_tunnel)
                )
            } else {
                format!(
                    "`wanderlan settings {key} auto` follows local receive and CPU load; {multiqueue}"
                )
            },
        ),
        (RpsMode::Off, _, None) if q.rps_set => (
            format!(
                "{nic}: one receive queue; RPS is set, not by wanderlan ({key} = off leaves it as it is)"
            ),
            multiqueue,
        ),
        (RpsMode::Off, _, None) => (
            format!("{nic}: one receive queue for {cpus} cores; RPS off ({key} = off)"),
            if key == "rps-trunk" {
                format!(
                    "{multiqueue}; or `wanderlan settings {key} on` (the cores share the work of the frames from the trunk; a speed test between the boxes does not cross the trunk, a transfer between devices behind the trunks shows it)"
                )
            } else {
                format!(
                    "{multiqueue}; or `wanderlan settings {key} auto` (local receive and CPU load)"
                )
            },
        ),
    };
    Finding {
        level: if loaded {
            FindingLevel::Hint
        } else {
            FindingLevel::Ok
        },
        text,
        fix: Some(fix),
    }
}

/// What `perf` looks at besides the counters.
#[derive(Debug, Clone, Default)]
pub struct Input {
    /// The trunk ports.
    pub trunks: Vec<String>,
    /// The interfaces the tunnel packets leave and come in by.
    pub underlay: Vec<String>,
    /// The same, with the peers whose tunnels leave by each (what the
    /// network cards take over).
    pub underlay_peers: BTreeMap<String, Vec<String>>,
    /// The tunnel port of this box (that of its VXLAN sockets).
    pub tunnel_port: u16,
    /// The tunnel interfaces.
    pub tunnels: Vec<String>,
    /// Peer → its tunnel interface.
    pub peer_tunnels: BTreeMap<String, String>,
    /// The tunnels through NAT (one outer source port), interface → peer.
    pub nat_tunnels: BTreeMap<String, String>,
    /// The peers whose tunnels run direct (a source port per flow).
    pub direct_peers: BTreeSet<String>,
    /// Peer → measured path MTU.
    pub pmtu: BTreeMap<String, u16>,
    /// The peers whose tunnels run over IPv6.
    pub over_ipv6: BTreeSet<String>,
    /// The peers whose tunnels run inside WireGuard.
    pub encrypted: BTreeSet<String>,
    /// The WireGuard devices of those tunnels.
    pub wireguard: Vec<String>,
    /// Connection tracking is loaded.
    pub conntrack: bool,
    /// The tunnel packets skip it.
    pub notrack: bool,
    /// The warning about bridge netfilter, if it is on.
    pub bridge_netfilter: Option<String>,
    /// The settings `rps_transport`, `rps_trunk` and `rps_tunnel`.
    pub rps_transport: RpsMode,
    /// See `rps_transport`.
    pub rps_trunk: RpsMode,
    /// See `rps_transport`.
    pub rps_tunnel: RpsMode,
    /// The setting `skip_conntrack`.
    pub skip_conntrack: ConntrackSkip,
    /// The system to read the root qdiscs from (what they counted, the
    /// shapers).
    pub sys: Option<LinuxSystem>,
    /// With the setting `shape` on: the tunnels.
    pub shapers: Option<Vec<crate::shaping::Tunnel>>,
}

/// The root qdiscs (what they counted, the shapers), and the interface
/// index of each of `names` (the cards below the transport and the trunks,
/// the tunnels with the setting `shape` on).
async fn read_shapes(
    sys: Option<&LinuxSystem>,
    names: &BTreeSet<String>,
) -> Option<(ShapeState, BTreeMap<String, u32>)> {
    let state = sys?.shape_state().await;
    let indexes = names
        .iter()
        .filter_map(|n| Some((n.clone(), ifindex(n)?)))
        .collect();
    Some((state, indexes))
}

/// What the shapers of the tunnels did while watching (`before`, `after`:
/// [`read_shapes`]), or why a tunnel has none.
fn shaper_findings(
    tunnels: &[crate::shaping::Tunnel],
    (before, indexes): &(ShapeState, BTreeMap<String, u32>),
    (after, _): &(ShapeState, BTreeMap<String, u32>),
) -> Vec<Finding> {
    let mut out = Vec::new();
    for t in tunnels {
        let index = indexes.get(&t.port).copied();
        let status = t.status(after, index);
        let counts = |s: &ShapeState| {
            index
                .and_then(|i| s.roots.get(&i))
                .filter(|r| r.owner() == Owner::Cake)
                .map(|r| r.counts)
        };
        let tunnel = format!("Tunnel to \"{}\" ({})", t.peer, t.port);
        match (status.rate_bps, counts(before), counts(after)) {
            (Some(bps), Some(a), Some(b)) => {
                let drops = b.drops.saturating_sub(a.drops);
                let marks = b
                    .ecn_marks
                    .zip(a.ecn_marks)
                    .map(|(b, a)| b.saturating_sub(a));
                let what = match marks {
                    _ if drops == 0 && marks.unwrap_or(0) == 0 => {
                        "nothing dropped or marked".to_string()
                    }
                    Some(marks) => format!("{drops} packets dropped, {marks} marked with ECN"),
                    None => format!("{drops} packets dropped (ECN marks not known)"),
                };
                out.push(Finding {
                    level: FindingLevel::Ok,
                    text: format!(
                        "{tunnel}: shaped to {} (cake, shape = {}); while watching {what}",
                        format_rate(bps),
                        t.setting
                    ),
                    fix: None,
                });
            }
            _ => out.push(Finding {
                level: FindingLevel::Hint,
                text: format!(
                    "{tunnel}: no shaper (shape = {}): {}",
                    t.setting,
                    status.note.unwrap_or_default()
                ),
                fix: None,
            }),
        }
    }
    out
}

/// Watches for `seconds` and says what it found.
pub async fn run(input: Input, seconds: u32) -> Perf {
    let names: BTreeSet<String> = input
        .underlay
        .iter()
        .chain(&input.trunks)
        .chain(&input.tunnels)
        .cloned()
        .collect();
    // The NICs below a VLAN interface or bond of the transport: their queues
    // and RPS are what counts (see `tuning::real_nics`).
    let mut underlay: Vec<String> = input
        .underlay
        .iter()
        .flat_map(|n| tuning::real_nics(n))
        .collect();
    underlay.sort();
    underlay.dedup();
    // Those of the trunks the same way.
    let mut trunk_nics: Vec<String> = input
        .trunks
        .iter()
        .flat_map(|n| tuning::real_nics(n))
        .collect();
    trunk_nics.sort();
    trunk_nics.dedup();
    // Their send queues: a VLAN interface or bond has no qdisc of its own.
    let cards: BTreeSet<String> = underlay.iter().chain(&trunk_nics).cloned().collect();
    // Counted for their rates only, never judged for drops: the WireGuard
    // devices (one drops what waits for a peer that is offline, on an idle
    // box too) and the packets the cards send.
    let counted: BTreeSet<String> = input.wireguard.iter().chain(&cards).cloned().collect();
    let qdiscs: BTreeSet<String> = cards
        .iter()
        .cloned()
        .chain(input.shapers.iter().flatten().map(|t| t.port.clone()))
        .collect();
    // The TCP of a speed test runs between the boxes themselves.
    let tests0 = crate::speedtest::tests();
    let shapes0 = read_shapes(input.sys.as_ref(), &qdiscs).await;
    let (cpu0, softnet0, snmp0) = (CpuTimes::now(), Softnet::now(), snmp());
    let (links0, counted0) = (links_now(&names), links_now(&counted));
    // What the network cards take over, read while watching (it may wait
    // for a card's answer).
    let peers = input.underlay_peers.clone();
    let offloads = tokio::task::spawn_blocking(move || offload::gather(&peers));
    tokio::time::sleep(Duration::from_secs(u64::from(seconds))).await;
    let offloads = offloads.await.unwrap_or_default();
    let shapes1 = read_shapes(input.sys.as_ref(), &qdiscs).await;
    let tests1 = crate::speedtest::tests();
    let testing = tests0.0 || tests1.0 || tests0.1 != tests1.1;
    let (cpu1, softnet1, snmp1) = (CpuTimes::now(), Softnet::now(), snmp());
    // What was counted while watching.
    let links = links_since(links_now(&names), &links0);
    let counted = links_since(links_now(&counted), &counted0);
    let delta = |key: &str| {
        let at = |snmp: &BTreeMap<String, u64>| snmp.get(key).copied().unwrap_or(0);
        at(&snmp1).saturating_sub(at(&snmp0))
    };
    let carried = |tunnel: &String| links.get(tunnel).map_or(0, |l| l.rx + l.tx);
    let tunnel_packets: u64 = input.tunnels.iter().map(carried).sum();
    // WireGuard's packets both ways, every datagram.
    let wireguard_packets: u64 = input
        .wireguard
        .iter()
        .filter_map(|n| counted.get(n))
        .map(|l| l.rx + l.tx)
        .sum();
    let mut findings = Vec::new();
    let cpus = u32::try_from(tuning::online_cpus()).unwrap_or(1);
    let per_second = tunnel_packets / u64::from(seconds.max(1));
    let wireguard = |of: fn(&Link) -> u64| {
        input
            .wireguard
            .iter()
            .map(|n| counted.get(n).map_or(0, of))
            .sum::<u64>()
            / u64::from(seconds.max(1))
    };
    let rates = Rates {
        tunnel: per_second,
        wg_rx: wireguard(|l| l.rx),
        wg_tx: wireguard(|l| l.tx),
    };
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let virtio: BTreeSet<&String> = underlay
        .iter()
        .chain(&trunk_nics)
        .filter(|n| offload::driver(n).as_deref() == Some("virtio_net"))
        .collect();
    let vm = cpu_flags(&cpuinfo).1.contains("hypervisor") || !virtio.is_empty();

    // The cores.
    let network = cpu1.since(&cpu0).network(rates.through_wireguard());
    let setup = Setup {
        cpus,
        rps_tunnel: input.rps_tunnel,
        threaded: input.wireguard.iter().any(|n| threaded(n)),
    };
    findings.extend(network.map(|n| cores_finding(&n, rates, setup)));
    // Advice that holds only under load waits for traffic and a core busy
    // with it.
    let busy = network.is_some_and(|n| n.work.share() >= BUSY_CORE);
    let loaded = rates.loaded() && busy;
    if let Some((cpu, share, all)) = cpu1.most_since(&cpu0, |t| t.steal)
        && share >= STEAL
    {
        findings.push(Finding {
            level: FindingLevel::Problem,
            text: format!(
                "Core {cpu} waited {share} % of the time for the hypervisor while watching (steal; all cores {all} %): it gives the vCPUs of this VM to others"
            ),
            fix: Some(STEAL_FIX.into()),
        });
    }
    if let Some((cpu, share, all)) = cpu1.most_since(&cpu0, |t| t.irq)
        && share >= BUSY_IRQ
    {
        findings.push(Finding {
            level: FindingLevel::Hint,
            text: format!("Core {cpu} spends {share} % in hard interrupts (all cores {all} %)"),
            fix: Some(format!(
                "more queues spread them (in a Proxmox VM \"Multiqueue\" = {cpus}); in a VM every interrupt is costly, and RPS adds interrupts between the cores"
            )),
        });
    }

    // The backlogs of the cores.
    let backlog_to = more_backlog();
    let backlog = softnet1.since(&softnet0);
    let dropped: u64 = backlog.iter().map(|(_, d, _)| u64::from(*d)).sum();
    let squeezed: u64 = backlog.iter().map(|(_, _, s)| u64::from(*s)).sum();
    let link_lost = link_lost(&links, dropped);
    // The frames of a speed test are more than the way takes, on purpose:
    // what is dropped meanwhile is no problem of the box.
    let (drop_level, by_test) = if testing {
        (
            FindingLevel::Hint,
            " (a speed test ran meanwhile: its frames are more than the way takes, on purpose)",
        )
    } else {
        (FindingLevel::Problem, "")
    };
    if dropped > 0 {
        let at: Vec<u32> = backlog
            .iter()
            .filter(|(_, d, _)| *d > 0)
            .map(|(c, _, _)| *c)
            .collect();
        findings.push(Finding {
            level: drop_level,
            text: format!(
                "{dropped} packets dropped while watching because the backlog of {} was full (softnet_stat){by_test}",
                cores(&at)
            ),
            fix: Some(format!(
                "`sysctl -w net.core.netdev_max_backlog={backlog_to}`, and the work on more cores (more queues, RPS)"
            )),
        });
    }
    // Under load a round runs out of time now and then anyway: worth naming
    // where packets are lost.
    if squeezed > 0 && dropped + link_lost > 0 {
        let at: Vec<u32> = backlog
            .iter()
            .filter(|(_, _, s)| *s > 0)
            .map(|(c, _, _)| *c)
            .collect();
        findings.push(Finding {
            level: FindingLevel::Hint,
            text: format!(
                "The network work of {} ran out of budget {squeezed} times while watching (time_squeeze): more packets waited than one round may take",
                cores(&at)
            ),
            fix: Some(format!(
                "`{}` lets a round take more; more cores (queues) take load off",
                more_budget(net_core("netdev_budget"), net_core("netdev_budget_usecs"))
            )),
        });
    }

    // The receive queues, and what the settings say (and measured). A NIC
    // that carries several paths gets the same precedence as in tuning.
    let mut nics: Vec<(&String, RpsMode, &'static str)> = underlay
        .iter()
        .map(|n| (n, input.rps_transport, "rps-transport"))
        .chain(trunk_nics.iter().map(|n| (n, input.rps_trunk, "rps-trunk")))
        .collect();
    nics.sort_by_key(|(name, mode, _)| (*name, std::cmp::Reverse(tuning::rank(*mode))));
    nics.dedup_by(|a, b| a.0 == b.0);
    // The cards an encrypted tunnel leaves by: more queues do not spread it.
    let encrypted_nics: BTreeSet<String> = input
        .underlay_peers
        .iter()
        .filter(|(_, peers)| peers.iter().any(|p| input.encrypted.contains(p)))
        .flat_map(|(nic, _)| tuning::real_nics(nic))
        .collect();
    for (nic, setting, key) in nics {
        let Ok(queues) = tuning::rx_queues(nic) else {
            continue;
        };
        let n = queues.len();
        if n > 1 || cpus < 2 {
            findings.push(Finding {
                level: FindingLevel::Ok,
                text: format!("{nic}: {n} receive queues"),
                fix: None,
            });
            continue;
        }
        let not_applied = match setting {
            RpsMode::Off => None,
            _ if tuning::mode(nic) == setting => None,
            _ => tuning::cannot(nic),
        };
        let calibrated = tuning::calibrated(nic);
        // Without the IRQ cores: which they are.
        let without_irq = calibrated
            .as_ref()
            .filter(|c| c.decision.rps == tuning::Rps::NoIrq)
            .and_then(|_| tuning::without_irq(nic).ok());
        let case = QueueCase {
            nic: nic.clone(),
            key,
            setting,
            calibrated,
            not_applied,
            rps_set: tuning::rps_set(nic),
            virtio: virtio.contains(nic),
            encrypted: encrypted_nics.contains(nic),
            rps_tunnel: input.rps_tunnel,
            without_irq,
        };
        findings.push(queue_finding(&case, cpus, loaded));
    }

    // A tunnel has its own RX queue after unpacking. Its setting may
    // differ from the transport's even when both are automatic.
    for nic in &input.tunnels {
        let mode = input.rps_tunnel;
        let actual = if tuning::rps_set(nic) { "on" } else { "off" };
        let reason = match mode {
            RpsMode::Off => "system setting".to_string(),
            _ if tuning::mode(nic) != mode => tuning::cannot(nic).unwrap_or_default(),
            RpsMode::Auto if tuning::calibrated(nic).is_some() => "manual calibration".into(),
            RpsMode::Auto => "local receive and CPU load".into(),
            RpsMode::On => "fixed".into(),
        };
        findings.push(Finding {
            level: FindingLevel::Ok,
            text: format!(
                "{nic}: RPS {actual} (rps-tunnel = {}, {reason})",
                mode.as_str()
            ),
            fix: None,
        });
    }

    // What the network cards take over of the tunnel packets: the advice
    // concerns the tunnels of `peers`, loaded where they carried traffic
    // themselves (an encrypted tunnel beside plain ones does not count).
    let tunnels_loaded = |peers: &[String]| {
        if peers.is_empty() {
            return loaded;
        }
        let packets: u64 = peers
            .iter()
            .filter_map(|p| input.peer_tunnels.get(p))
            .map(carried)
            .sum();
        busy && packets / u64::from(seconds.max(1)) >= LITTLE_TRAFFIC
    };
    findings.extend(offload::findings(
        &offloads,
        offload::kernel(),
        input.tunnel_port,
        &input.encrypted,
        tunnels_loaded,
    ));
    findings.extend(direct_over_vpn(&offloads, &input.direct_peers));

    // A tunnel through NAT is one UDP flow: one receive queue, one core.
    if per_second >= LITTLE_TRAFFIC
        && let Some((peer, packets)) = input
            .nat_tunnels
            .iter()
            .map(|(tunnel, peer)| (peer, carried(tunnel)))
            .max_by_key(|(_, packets)| *packets)
        && packets * 2 > tunnel_packets
    {
        findings.push(Finding {
            level: FindingLevel::Hint,
            text: format!(
                "The tunnel with \"{peer}\" runs through NAT and carried {} % of the tunnel packets: they all have one outer source port, so the receiving box takes them on one receive queue and one core",
                packets * 100 / tunnel_packets.max(1)
            ),
            fix: Some(nat_fix(input.rps_tunnel)),
        });
    }

    // Drops of the interfaces.
    let incoming = if dropped > 0 {
        "incoming (with those of the backlogs above that came in here)"
    } else {
        "incoming"
    };
    for (nic, l) in &links {
        if l.lost() == 0 {
            continue;
        }
        let parts: Vec<String> = [
            (l.rx_lost(), incoming),
            (l.tx_lost(), "outgoing"),
            (l.missed, "missed by the card (its ring was full)"),
        ]
        .into_iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
        findings.push(Finding {
            level: drop_level,
            text: format!(
                "{nic} dropped packets while watching: {}{by_test}",
                parts.join(", ")
            ),
            fix: Some(if l.missed > 0 {
                format!(
                    "a larger receive ring (`ethtool -G {nic} rx <n>`, the most in `ethtool -g {nic}`) and more queues"
                )
            } else {
                format!(
                    "`sysctl -w net.core.netdev_max_backlog={backlog_to}`, and the work on more cores (more queues, RPS)"
                )
            }),
        });
    }

    // Full send queues of the cards below the transport and the trunks.
    if let (Some((before, indexes)), Some((after, _))) = (&shapes0, &shapes1) {
        // The peers whose tunnels leave by each card, and of those the
        // tunnels that carried traffic while watching.
        let mut by_card: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (nic, peers) in &input.underlay_peers {
            for card in tuning::real_nics(nic) {
                by_card
                    .entry(card)
                    .or_default()
                    .extend(peers.iter().cloned());
            }
        }
        let floor = LITTLE_TRAFFIC * u64::from(seconds.max(1));
        let active = active_tunnels(
            &by_card,
            &input.encrypted,
            |p| input.peer_tunnels.get(p).map_or(0, carried),
            floor,
        );
        // What the root qdisc is (none: the kernel's default).
        let root =
            |s: &ShapeState, index: &u32| s.roots.get(index).map(|r| (r.kind.clone(), r.handle));
        let queues: Vec<SendQueue> = cards
            .iter()
            .filter_map(|nic| {
                let index = indexes.get(nic)?;
                // Another one put in place meanwhile counts from 0.
                if root(before, index) != root(after, index) {
                    return None;
                }
                let (tunnels, plain) = active.get(nic).copied().unwrap_or_default();
                // What it counted beyond WireGuard's packets is other
                // traffic (the return trip, an endpoint, a breakout).
                let link = counted.get(nic).copied().unwrap_or_default();
                let beyond = (link.rx + link.tx).saturating_sub(wireguard_packets);
                Some(SendQueue {
                    nic: nic.clone(),
                    virtio: virtio.contains(nic),
                    queues: tuning::tx_queues(nic)
                        .map_or(1, |q| u32::try_from(q.len()).unwrap_or(u32::MAX)),
                    tunnels,
                    other: plain > 0
                        || beyond >= floor && beyond * 4 >= wireguard_packets
                        || trunk_nics.contains(nic),
                    before: *before.queues.get(index)?,
                    after: *after.queues.get(index)?,
                    sent: link.tx,
                })
            })
            .collect();
        findings.extend(send_queue_findings(&queues, seconds, cpus, by_test));
    }

    // Packet sockets for all protocols, which cost a copy of every packet
    // the box sends: on the transport, a trunk or a card below them, or on
    // all interfaces. Those of this process before and after reading the
    // list (a tap may open or close meanwhile).
    let sent: BTreeMap<u32, (String, u64)> = input
        .underlay
        .iter()
        .chain(&input.trunks)
        .chain(&cards)
        .filter_map(|n| {
            let tx = links.get(n).or_else(|| counted.get(n))?.tx;
            Some((ifindex(n)?, (n.clone(), tx / u64::from(seconds.max(1)))))
        })
        .collect();
    let mut own = socket_inodes(Path::new("/proc/self/fd"));
    let sockets = packet_sockets(&std::fs::read_to_string("/proc/net/packet").unwrap_or_default());
    own.extend(socket_inodes(Path::new("/proc/self/fd")));
    let costly = taps(&sockets, &own, &sent);
    let owners = socket_owners(&costly.iter().flat_map(|t| t.inodes.clone()).collect());
    findings.extend(tap_findings(&costly, &owners));

    // Split outside.
    let made = delta("Ip.FragCreates") + delta("Ip6FragCreates");
    let joined = delta("Ip.ReasmReqds") + delta("Ip6ReasmReqds");
    for (peer, pmtu) in &input.pmtu {
        let encap = mtu::Encap {
            family: if input.over_ipv6.contains(peer) {
                mtu::Family::V6
            } else {
                mtu::Family::V4
            },
            wireguard: input.encrypted.contains(peer),
        };
        // The largest packet that fits (through WireGuard with its
        // padding), where a full one does not.
        let Some(fits) = encap.inner_limit(*pmtu) else {
            continue;
        };
        findings.push(Finding {
            level: FindingLevel::Hint,
            text: format!(
                "Path MTU to \"{peer}\" is {pmtu}: packets over {fits} bytes are split in two {} (TCP is clamped below that, UDP such as streaming or games is split)",
                if encap.family.is_v6() {
                    "by this box (no router splits IPv6)"
                } else {
                    "outside"
                }
            ),
            fix: Some(format!(
                "a transport MTU of at least {} where it can be had (on a LAN: jumbo frames on the switch, the Proxmox bridge and the VM network device)",
                encap.probe_max()
            )),
        });
    }
    findings.extend(fragment_finding(
        made,
        joined,
        (tunnel_packets, wireguard_packets),
        rates.loaded(),
        testing,
    ));
    let failed = delta("Ip.ReasmFails") + delta("Ip6ReasmFails");
    if failed >= REASM_FAILS && rates.loaded() {
        let timed_out = delta("Ip.ReasmTimeout") + delta("Ip6ReasmTimeout");
        findings.push(Finding {
            level: drop_level,
            text: format!(
                "Putting fragments together failed {failed} times while watching ({timed_out} timed out: a part never came), and those packets are lost{by_test}"
            ),
            fix: Some(
                "a larger transport MTU, so that nothing is split (see the path MTU of the peers)"
                    .into(),
            ),
        });
    }

    // An endpoint on the box itself.
    let segments = delta("Tcp.InSegs") + delta("Tcp.OutSegs");
    if !testing && per_second >= LITTLE_TRAFFIC && segments * 100 > tunnel_packets * ENDPOINT {
        findings.push(Finding {
            level: FindingLevel::Hint,
            text: format!(
                "This box itself sent and received {segments} TCP segments while watching ({tunnel_packets} tunnel packets): an iperf3 or other endpoint on the box costs it twice, as router and as endpoint of every segment"
            ),
            fix: Some("measure from a device behind the trunk".into()),
        });
    }

    // Connection tracking and bridge netfilter.
    if input.conntrack {
        let skip = input.skip_conntrack.as_str();
        findings.push(if input.notrack {
            Finding {
                level: FindingLevel::Ok,
                text: format!(
                    "Connection tracking is loaded; tunnel packets skip it (skip-conntrack = {skip})"
                ),
                fix: None,
            }
        } else {
            Finding {
                level: FindingLevel::Hint,
                text: format!(
                    "Connection tracking looks at every tunnel packet (skip-conntrack = {skip})"
                ),
                fix: Some(
                    "on a server `wanderlan settings skip-conntrack all` spares it (its firewall must then accept the tunnel port by port)".into(),
                ),
            }
        });
    }
    if let Some(warning) = input.bridge_netfilter {
        findings.push(Finding {
            level: FindingLevel::Problem,
            text: warning,
            fix: None,
        });
    }

    // The shapers of the tunnels.
    if let (Some(tunnels), Some(before), Some(after)) = (&input.shapers, &shapes0, &shapes1) {
        findings.extend(shaper_findings(tunnels, before, after));
    }

    // The VM, and what was lost.
    let meltdown = std::fs::read_to_string("/sys/devices/system/cpu/vulnerabilities/meltdown")
        .unwrap_or_default();
    findings.extend(vm_cpu(&cpuinfo, &meltdown));
    let retransmits = delta("Tcp.RetransSegs");
    let mut lost = Vec::new();
    if link_lost > 0 {
        lost.push(format!("{link_lost} dropped at the interfaces"));
    }
    if dropped > 0 {
        lost.push(format!("{dropped} at the backlog"));
    }
    if retransmits >= RETRANSMITS && retransmits * 1000 >= delta("Tcp.OutSegs") {
        lost.push(format!("{retransmits} TCP segments of this box sent again"));
    }
    // (Lost to a speed test: neither CUBIC nor the end devices.)
    if !lost.is_empty() && !testing {
        findings.push(Finding {
            level: FindingLevel::Hint,
            text: format!(
                "Packets were lost while watching ({}): TCP with CUBIC (the default) slows down hard at each loss",
                lost.join(", ")
            ),
            fix: Some(format!(
                "the senders (the end devices, not wanderlan) can use BBR, which does not: `sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr`{}",
                if input.shapers.is_none() {
                    "; where a buffer on the way overflows (retransmits in bursts, e.g. a VM on a busy host), `wanderlan settings shape auto` and a `wanderlan speedtest <site>` put a shaper slightly below the tunnel's capacity: the queue is then in this box, where cake drops early and per flow"
                } else {
                    ""
                }
            )),
        });
        if vm {
            findings.push(Finding {
                level: FindingLevel::Hint,
                text: "This box is a VM: packets are often dropped at the tap device of the host already, which it does not see".into(),
                fix: Some(format!(
                    "on the Proxmox host `ip -s link show tap<vmid>i<n>` (TX drops there: the guest did not take them in time); a receive ring of 1024 (`qm showcmd <vmid> --pretty | grep rx_queue_size`), \"Multiqueue\" = {cpus}, CPU type host"
                )),
            });
        }
    }
    findings.sort_by_key(|f| f.level);
    Perf {
        seconds,
        findings,
        offloads: offload::summary(&offloads, input.tunnel_port),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_busiest_core_and_the_steal_are_read() {
        let before = CpuTimes::parse(
            "cpu  10 0 10 100 0 0 10 0 0 0\ncpu0 5 0 5 50 0 0 0 0 0 0\ncpu1 5 0 5 50 0 0 10 0 0 0\nintr 1",
        );
        let after = CpuTimes::parse(
            "cpu  10 0 10 100 0 0 10 0 0 0\ncpu0 5 0 5 130 0 0 10 10 0 0\ncpu1 5 0 15 50 0 0 100 0 0 0\n",
        );
        // cpu0: 10 of 100 ticks network work and 10 stolen, cpu1: 90 of 100
        // and 10 of other kernel time (system).
        assert_eq!(after.busiest_since(&before), Some((1, 90, 50)));
        assert_eq!(after.most_since(&before, |t| t.steal), Some((0, 10, 5)));
        let cpu1 = after.since(&before).0[&1];
        assert_eq!((cpu1.total, cpu1.softirq, cpu1.system), (100, 90, 10));
        // softnet_stat: the core in the 13th column, the counters wrap.
        let softnet = |dropped: &str, squeezed: &str| {
            Softnet::parse(&format!(
                "0000ff00 {dropped} {squeezed} 0 0 0 0 0 0 0 0 0 00000000\n00000010 00000000 00000000 0 0 0 0 0 0 0 0 0 00000002\n"
            ))
        };
        let (s0, s1) = (
            softnet("ffffffff", "00000001"),
            softnet("00000001", "00000004"),
        );
        assert_eq!(s1.since(&s0), [(0, 2, 3)]);
    }

    /// One core that limits is told from a CPU that does by how busy the
    /// cores are (neither idle nor waiting for I/O), and with traffic
    /// through WireGuard its workers count as network work (the other
    /// kernel time of `/proc/stat`). Windows of a Proxmox lab (4 vCPUs, one
    /// queue per network device, one encrypted tunnel), in its clock ticks.
    #[test]
    fn the_cores_are_judged_by_their_idle_time() {
        // Per core: user nice system idle iowait irq softirq steal.
        let network = |cores: &[[u64; 8]], kernel: bool| {
            let stat = |of: &dyn Fn(&[u64; 8]) -> String| -> String {
                cores
                    .iter()
                    .enumerate()
                    .map(|(cpu, t)| format!("cpu{cpu} {} 0 0\n", of(t)))
                    .collect()
            };
            let before = stat(&|_| "0 0 0 0 0 0 0 0".to_string());
            let after = stat(&|t| t.map(|v| v.to_string()).join(" "));
            CpuTimes::parse(&after)
                .since(&CpuTimes::parse(&before))
                .network(kernel)
                .unwrap()
        };
        let receiving = Rates {
            tunnel: 50_779,
            wg_rx: 109_953,
            wg_tx: 12_355,
        };
        let sending = Rates {
            tunnel: 17_799,
            wg_rx: 12_313,
            wg_tx: 109_919,
        };
        let text = |f: &Finding| format!("{} → {}", f.text, f.fix.as_deref().unwrap_or_default());
        // Linux 6.12, as in the lab: WireGuard receives in softirq.
        let setup = Setup {
            cpus: 4,
            rps_tunnel: RpsMode::Off,
            threaded: false,
        };
        // The receiving site at four flows (8 s), the iperf3 server on the
        // box: core 3 takes the one receive queue and limits, while the
        // others have a third of their time left. It takes the tunnel in
        // and decrypts a share: more queues for the other flows of that
        // queue lead, RPS of the tunnel interfaces comes last.
        let site1 = [
            [6, 0, 303, 268, 0, 0, 184, 1],
            [9, 0, 324, 299, 0, 0, 140, 1],
            [7, 0, 274, 210, 0, 0, 283, 0],
            [6, 0, 97, 98, 0, 0, 631, 0],
        ];
        let found = cores_finding(&network(&site1, true), receiving, setup);
        assert_eq!(found.level, FindingLevel::Problem);
        assert_eq!(
            found.text,
            "Core 3 spends 87 % on network work (75 % softirq, 12 % other kernel time: WireGuard's workers; system calls of programs count here too) and is only 12 % idle, while the other cores are 34 % idle on average (50779 tunnel packets/s, a bundle counted once; WireGuard 122308 packets/s): one core limits the throughput"
        );
        let fix = found.fix.unwrap_or_default();
        assert!(
            fix.starts_with("an encrypted tunnel comes in as one flow, on one receive queue: the core of that queue takes it in")
                && fix.contains("\"Multiqueue\" = 4")
                && fix.contains("`rps-transport = auto`")
                && fix.ends_with(rps_tunnel_fix(RpsMode::Off)),
            "{fix}"
        );
        let fix = cores_finding(
            &network(&site1, true),
            receiving,
            Setup {
                rps_tunnel: RpsMode::On,
                ..setup
            },
        )
        .fix
        .unwrap_or_default();
        assert!(
            fix.contains("rps-tunnel = on") && !fix.contains("wanderlan settings"),
            "{fix}"
        );
        // Without traffic through WireGuard only the softirq counts: still
        // one core, more queues.
        let found = cores_finding(
            &network(&site1, false),
            Rates {
                tunnel: 50_779,
                ..Rates::default()
            },
            setup,
        );
        assert_eq!(
            text(&found),
            "Core 3 spends 75 % on network work and is only 12 % idle, while the other cores are 34 % idle on average: one core limits the throughput → more receive queues: in a Proxmox VM \"Multiqueue\" = 4 on the network devices (Hardware → Network Device → Advanced); see the queues below"
        );
        // The same with the iperf3 server moved to core 1 (its system calls
        // count as other kernel time), in two runs of 8 s and in 3 s of a
        // third: core 3 limits, though the others are busier.
        let moved = [
            [
                [5, 0, 253, 263, 0, 0, 269, 0],
                [20, 0, 486, 142, 0, 0, 130, 0],
                [0, 0, 333, 253, 1, 0, 188, 0],
                [0, 0, 31, 98, 0, 0, 712, 1],
            ],
            [
                [0, 0, 284, 282, 0, 0, 245, 0],
                [17, 0, 503, 138, 0, 0, 134, 0],
                [3, 0, 330, 247, 1, 0, 209, 1],
                [0, 0, 34, 126, 0, 0, 697, 0],
            ],
            [
                [5, 0, 129, 87, 0, 0, 72, 0],
                [4, 0, 125, 89, 0, 0, 71, 0],
                [4, 0, 129, 62, 0, 0, 99, 1],
                [0, 0, 23, 30, 0, 0, 254, 0],
            ],
        ];
        for cores in &moved {
            let found = cores_finding(&network(cores, true), receiving, setup);
            assert!(
                found.level == FindingLevel::Problem
                    && found.text.starts_with("Core 3 spends")
                    && found.text.ends_with("one core limits the throughput"),
                "{found:?}"
            );
        }
        // One flow: core 3 at 74 % with a quarter of its time idle, where
        // losses in the host limited. Nothing to fix.
        let one_flow = [
            [3, 0, 171, 456, 1, 0, 152, 0],
            [1, 0, 155, 486, 1, 0, 134, 0],
            [2, 0, 187, 456, 0, 0, 124, 0],
            [4, 0, 59, 218, 0, 0, 566, 0],
        ];
        let one_flow_rates = Rates {
            tunnel: 17_794,
            wg_rx: 58_165,
            wg_tx: 2_141,
        };
        let found = cores_finding(&network(&one_flow, true), one_flow_rates, setup);
        assert_eq!(found.level, FindingLevel::Ok);
        assert!(
            found.text.starts_with(
                "Network work: busiest core 3 at 73 % (66 % softirq, 7 % other kernel time"
            ) && found.text.contains("), 26 % idle; all 4 cores 48 %"),
            "{}",
            found.text
        );
        // The sending site at four flows: not bound by a core (its send
        // queue was full), its busiest core with WireGuard's workers.
        let site2 = [
            [0, 0, 114, 381, 0, 0, 336, 1],
            [0, 0, 224, 457, 1, 0, 121, 1],
            [1, 0, 360, 307, 0, 0, 118, 1],
            [0, 0, 250, 439, 0, 0, 108, 0],
        ];
        let found = cores_finding(&network(&site2, true), sending, setup);
        assert_eq!(found.level, FindingLevel::Ok, "{found:?}");
        assert!(
            found.text.starts_with(
                "Network work: busiest core 2 at 60 % (14 % softirq, 46 % other kernel time"
            ) && found.text.contains("), 40 % idle; all 4 cores 50 % (17799 tunnel packets/s, a bundle counted once; WireGuard 122232 packets/s)"),
            "{}",
            found.text
        );
        let found = cores_finding(
            &network(&site2, false),
            Rates {
                tunnel: 17_799,
                ..Rates::default()
            },
            setup,
        );
        assert_eq!(
            found.text,
            "Network work: busiest core 0 at 40 %, 46 % idle; all 4 cores 21 % (17799 tunnel packets/s)"
        );
        // One core busy with other kernel time: where the box sends,
        // WireGuard's worker, which more queues do not spread; where it
        // receives in softirq, a program on the box; where it receives in a
        // kernel thread, WireGuard, and RPS after it may help.
        let worker = [
            [0, 0, 62, 10, 0, 0, 28, 0],
            [0, 0, 10, 70, 0, 0, 20, 0],
            [0, 0, 10, 70, 0, 0, 20, 0],
            [0, 0, 10, 70, 0, 0, 20, 0],
        ];
        let fix = cores_finding(&network(&worker, true), sending, setup)
            .fix
            .unwrap_or_default();
        assert!(
            fix.starts_with("WireGuard sends each tunnel's packets from one worker on one core")
                && !fix.contains("Multiqueue"),
            "{fix}"
        );
        let fix = cores_finding(&network(&worker, true), receiving, setup)
            .fix
            .unwrap_or_default();
        assert!(
            fix.starts_with("WireGuard decrypts on every core and receives in softirq here")
                && fix.contains("measure from a device behind the trunk")
                && !fix.contains("rps-tunnel")
                && fix.contains("`wanderlan encrypt <site> off`"),
            "{fix}"
        );
        let threaded = Setup {
            threaded: true,
            ..setup
        };
        let fix = cores_finding(&network(&worker, true), receiving, threaded)
            .fix
            .unwrap_or_default();
        assert!(
            fix.starts_with(
                "WireGuard takes each tunnel's packets in on one core, in a kernel thread"
            ) && fix.contains("`wanderlan settings rps-tunnel auto`"),
            "{fix}"
        );
        // Every core busy with the crypto: the CPU limits.
        let crypto = [[0, 0, 40, 10, 0, 0, 50, 0]; 4];
        let found = cores_finding(&network(&crypto, true), sending, setup);
        assert!(
            found.text.starts_with(
                "All 4 cores are busy, with 90 % network work on average (50 % softirq, 40 % other kernel time"
            ) && found.text.contains(
                "; core 0 is only 10 % idle, the others 10 % on average (17799 tunnel packets/s"
            ) && found.text.ends_with("the CPU limits the throughput"),
            "{}",
            found.text
        );
        assert!(
            found
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("`wanderlan encrypt <site> off`")),
            "{found:?}"
        );
        // So the one core of a box with one.
        let found = cores_finding(
            &network(&crypto[..1], true),
            sending,
            Setup { cpus: 1, ..setup },
        );
        assert!(
            found
                .text
                .starts_with("The one core spends 90 % on network work")
                && found.text.ends_with("the CPU limits the throughput"),
            "{}",
            found.text
        );
        // Busy cores with half their time left are no limit.
        let half = [
            [0, 0, 20, 30, 0, 0, 50, 0],
            [0, 0, 21, 49, 0, 0, 30, 0],
            [0, 0, 21, 49, 0, 0, 30, 0],
            [0, 0, 21, 49, 0, 0, 30, 0],
        ];
        let found = cores_finding(&network(&half, true), sending, setup);
        assert_eq!(found.level, FindingLevel::Ok, "{found:?}");
        // A core shared by the network and a program limits beside one
        // with more network work and time left, and programs on the other
        // cores leave room for the network work that more queues move
        // there: one core, not the CPU.
        let programs = [
            [0, 0, 0, 30, 0, 0, 70, 0],
            [40, 0, 0, 5, 0, 0, 55, 0],
            [95, 0, 0, 5, 0, 0, 0, 0],
            [95, 0, 0, 5, 0, 0, 0, 0],
        ];
        let found = cores_finding(
            &network(&programs, false),
            Rates {
                tunnel: 50_779,
                ..Rates::default()
            },
            setup,
        );
        assert_eq!(
            (found.level, found.text.as_str()),
            (
                FindingLevel::Problem,
                "Core 1 spends 55 % on network work and is only 5 % idle, while the other cores are busy too, but spend only 23 % on network work on average, the rest on programs: one core limits the throughput"
            )
        );
        // The decrypting site with the transfer reversed: its receiving
        // core at 81-87 % from run to run nearly limits at 83 %.
        let reversed = [
            [0, 0, 245, 336, 0, 0, 221, 1],
            [0, 0, 276, 400, 0, 0, 87, 1],
            [0, 0, 303, 315, 0, 0, 143, 1],
            [0, 0, 39, 137, 0, 0, 655, 1],
        ];
        let decrypting = Rates {
            tunnel: 22_106,
            wg_rx: 122_622,
            wg_tx: 9_570,
        };
        let found = cores_finding(&network(&reversed, true), decrypting, setup);
        assert!(
            found.level == FindingLevel::Hint
                && found.text.starts_with("Core 3 spends 83 % on network work")
                && found
                    .text
                    .ends_with("one core nearly limits the throughput"),
            "{found:?}"
        );
        // Little traffic, as on an idle box: an ok line that says so.
        let idle = Rates {
            tunnel: 422,
            wg_rx: 4,
            wg_tx: 4,
        };
        let found = cores_finding(&network(&site2, idle.through_wireguard()), idle, setup);
        assert_eq!(found.level, FindingLevel::Ok);
        assert!(
            found.text.starts_with(
                "Little tunnel traffic while watching (422 tunnel packets/s, a bundle counted once; WireGuard 8 packets/s)"
            ) && found.text.ends_with("the load says little"),
            "{}",
            found.text
        );
        // An encrypting sender counts few bundles for many datagrams.
        assert!(
            Rates {
                tunnel: 1500,
                wg_rx: 600,
                wg_tx: 14_000,
            }
            .loaded()
        );
    }

    #[test]
    fn the_counters_of_snmp_and_snmp6_are_read() {
        let snmp = "Ip: Forwarding DefaultTTL InReceives ReasmTimeout ReasmReqds ReasmFails FragCreates\nIp: 1 64 100 2 7 3 12\nIcmp: InMsgs\nIcmp: 0\nTcp: RtoMin MaxConn InSegs OutSegs RetransSegs\nTcp: 200 -1 500 400 9\n";
        let counters = parse_snmp(snmp);
        assert_eq!(counters.get("Ip.FragCreates"), Some(&12));
        assert_eq!(counters.get("Ip.ReasmFails"), Some(&3));
        assert_eq!(counters.get("Tcp.RetransSegs"), Some(&9));
        assert_eq!(counters.get("Tcp.MaxConn"), None);
        let snmp6 =
            parse_snmp("Ip6InReceives                   	20\nIp6ReasmFails                   	4\n");
        assert_eq!(snmp6.get("Ip6ReasmFails"), Some(&4));
    }

    #[test]
    fn a_tunnel_through_nat_is_helped_by_rps_of_the_tunnels() {
        let off = nat_fix(RpsMode::Off);
        assert!(
            off.contains("`wanderlan settings rps-tunnel auto`"),
            "{off}"
        );
        for mode in [RpsMode::On, RpsMode::Auto] {
            let set = nat_fix(mode);
            assert!(!set.contains("wanderlan settings"), "{set}");
            assert!(
                set.contains(&format!("rps-tunnel = {}", mode.as_str())),
                "{set}"
            );
        }
    }

    /// A speed test never crosses a trunk, and in a VM with one queue
    /// `rps-trunk = on` carried 1120 instead of 788 Mbit/s with four flows:
    /// nothing advises turning RPS off.
    #[test]
    fn the_receive_queue_findings_give_no_wrong_advice() {
        let case = |key, setting| QueueCase {
            nic: "ens19".into(),
            key,
            setting,
            virtio: true,
            rps_tunnel: RpsMode::Off,
            ..QueueCase::default()
        };
        let all = |f: &Finding| format!("{} {}", f.text, f.fix.as_deref().unwrap_or_default());
        // (a) A trunk with RPS on, under load.
        let trunk = queue_finding(&case("rps-trunk", RpsMode::On), 4, true);
        assert_eq!(trunk.level, FindingLevel::Hint);
        assert!(
            trunk
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("\"Multiqueue\" = 4")),
            "{trunk:?}"
        );
        assert!(
            !all(&trunk).contains("off") && !all(&trunk).contains("speedtest"),
            "{trunk:?}"
        );
        // (b) RPS set by someone else.
        let others = queue_finding(
            &QueueCase {
                rps_set: true,
                ..case("rps-trunk", RpsMode::Off)
            },
            4,
            true,
        );
        assert!(others.text.contains("not by wanderlan"), "{others:?}");
        assert!(!all(&others).contains("costs more"), "{others:?}");
        for key in ["rps-transport", "rps-trunk"] {
            for (rps_set, expected) in [(true, "RPS on"), (false, "RPS off")] {
                let auto = queue_finding(
                    &QueueCase {
                        rps_set,
                        ..case(key, RpsMode::Auto)
                    },
                    2,
                    true,
                );
                assert!(
                    auto.text.contains(expected) && auto.text.contains("local receive"),
                    "{auto:?}"
                );
                assert!(!all(&auto).contains("tune"), "{auto:?}");
            }
        }
        // (c) rps-transport on: auto follows the local load.
        let transport = queue_finding(&case("rps-transport", RpsMode::On), 4, true);
        assert!(
            transport
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("`wanderlan settings rps-transport auto`")),
            "{transport:?}"
        );
        assert!(!all(&transport).contains("costs more"), "{transport:?}");
        // A trunk with RPS off: a transfer between devices behind the
        // trunks shows what it does, not a speed test.
        let off = queue_finding(&case("rps-trunk", RpsMode::Off), 4, true);
        assert!(
            off.fix
                .as_deref()
                .is_some_and(|f| f.contains("`wanderlan settings rps-trunk on`")
                    && f.contains("a transfer between devices behind the trunks")),
            "{off:?}"
        );
        // (d) An idle box: the same words, nothing to fix.
        let idle = queue_finding(&case("rps-trunk", RpsMode::On), 4, false);
        assert_eq!(idle.level, FindingLevel::Ok);
        assert_eq!((&idle.text, &idle.fix), (&trunk.text, &trunk.fix));
        // (e) More queues do not spread an encrypted tunnel.
        let encrypted = queue_finding(
            &QueueCase {
                nic: "ens18".into(),
                encrypted: true,
                ..case("rps-transport", RpsMode::Off)
            },
            4,
            true,
        );
        assert!(
            encrypted
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("an encrypted tunnel stays on one queue")),
            "{encrypted:?}"
        );
        assert!(
            !all(&transport).contains("encrypted"),
            "only where one leaves: {transport:?}"
        );
        // (f) rps-transport on where an encrypted tunnel comes in: RPS
        // gives that one flow one core; rps-tunnel spreads it after the
        // unpacking.
        let one_flow = queue_finding(
            &QueueCase {
                encrypted: true,
                ..case("rps-transport", RpsMode::On)
            },
            4,
            true,
        );
        assert!(
            one_flow
                .text
                .ends_with("each flow on one core (an encrypted tunnel is one flow)")
                && one_flow
                    .fix
                    .as_deref()
                    .is_some_and(|f| f.starts_with("`wanderlan settings rps-transport auto`")
                        && f.contains("`wanderlan settings rps-tunnel auto`")),
            "{one_flow:?}"
        );
    }

    #[test]
    fn a_direct_tunnel_by_an_interface_without_ethernet_is_told_about_nat() {
        let underlay = |interface: &str, kind, peers: &[&str]| offload::Underlay {
            interface: interface.into(),
            peers: peers.iter().map(|p| (*p).to_string()).collect(),
            kind,
            upper_tso: None,
        };
        let vpn = |driver: &str| offload::Kind::Vpn {
            driver: driver.into(),
            l3: true,
        };
        let all = [
            underlay("ipsec0", vpn(""), &["dc", "office"]),
            underlay("wg0", vpn("wireguard"), &["lab"]),
            underlay("eth0", offload::Kind::Virtual, &["home"]),
        ];
        // office runs through NAT already, home goes by Ethernet.
        let direct: BTreeSet<String> = ["dc", "lab", "home"].map(String::from).into();
        let found = direct_over_vpn(&all, &direct);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[0]
                .text
                .starts_with("The tunnel to \"dc\" runs direct and leaves by ipsec0:"),
            "{}",
            found[0].text
        );
        assert!(
            found[0]
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("`wanderlan settings tunnel-mode dc nat`")),
            "{:?}",
            found[0].fix
        );
        assert!(found[1].text.contains("leaves by wg0 (wireguard):"));
        // It names the interface, not a kind of transport.
        for f in &found {
            let all = format!("{} {}", f.text, f.fix.as_deref().unwrap_or_default());
            assert!(!all.contains("VPN") && !all.contains("IPsec"), "{all}");
        }
        assert!(direct_over_vpn(&all, &BTreeSet::new()).is_empty());
    }

    #[test]
    fn a_generic_cpu_type_of_a_vm_is_named() {
        let cpuinfo = |model: &str, flags: &str| {
            format!(
                "processor\t: 0\nmodel name\t: {model}\nflags\t\t: fpu sse2 {flags}\n\nprocessor\t: 1\n"
            )
        };
        let qemu = cpuinfo("QEMU Virtual CPU version 2.5+", "hypervisor lahf_lm");
        let found = vm_cpu(&qemu, "Mitigation: PTI\n").map(|f| f.text);
        assert_eq!(
            found.as_deref(),
            Some(
                "The CPU of this VM (\"QEMU Virtual CPU version 2.5+\") lacks pcid, invpcid, aes, avx: with PTI every system call and interrupt flushes the TLB, which costs per packet"
            )
        );
        // AMD: no PTI, but still a generic type.
        assert!(vm_cpu(&qemu, "Not affected\n").is_some());
        let host = cpuinfo(
            "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
            "pcid invpcid aes avx avx2 hypervisor",
        );
        assert_eq!(vm_cpu(&host, "Mitigation: PTI\n"), None);
        // Not a VM.
        let bare = cpuinfo("QEMU Virtual CPU version 2.5+", "lahf_lm");
        assert_eq!(vm_cpu(&bare, "Mitigation: PTI\n"), None);
    }

    /// What the shapers dropped and marked while watching, or why a tunnel
    /// has none.
    #[test]
    fn the_shapers_are_watched() {
        use wanderlan_core::config::Shape;
        use wanderlan_core::sys::shape::{CAKE_HANDLE, RootQdisc};
        let tunnel = |port: &str, peer: &str| crate::shaping::Tunnel {
            port: port.into(),
            peer: peer.into(),
            setting: Shape::Auto,
            measured: None,
            lifted: false,
            hint: format!("`wanderlan speedtest {peer}`"),
        };
        let cake = |drops, marks| RootQdisc {
            kind: "cake".into(),
            handle: CAKE_HANDLE,
            rate: Some(12_500_000),
            overhead: Some(54),
            diffserv: None,
            fq: None,
            counts: QdiscCounts {
                drops,
                ecn_marks: Some(marks),
                ..QdiscCounts::default()
            },
        };
        let state = |drops, marks| ShapeState {
            roots: [(4, cake(drops, marks))].into(),
            ..ShapeState::default()
        };
        let indexes: BTreeMap<String, u32> = [("vxa".to_string(), 4)].into();
        let tunnels = [tunnel("vxa", "a"), tunnel("vxb", "b")];
        let found = shaper_findings(
            &tunnels,
            &(state(10, 5), indexes.clone()),
            &(state(13, 9), indexes),
        );
        let texts: Vec<&str> = found.iter().map(|f| f.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Tunnel to \"a\" (vxa): shaped to 100mbit (cake, shape = auto); while watching 3 packets dropped, 4 marked with ECN",
                "Tunnel to \"b\" (vxb): no shaper (shape = auto): not measured yet (`wanderlan speedtest b`)",
            ]
        );
    }

    /// A card whose send queue was full while watching: the requeues of
    /// its root qdisc. The uplink of the sending site of a Proxmox lab
    /// (virtio, one queue, only an encrypted tunnel leaves by it) over 10 s.
    #[test]
    fn a_full_send_queue_is_named() {
        let card = |nic: &str, virtio: bool, requeues: u64, drops: u64, sent: u64| SendQueue {
            nic: nic.into(),
            virtio,
            queues: 1,
            tunnels: 0,
            other: true,
            before: QdiscCounts {
                requeues: 1000,
                drops: 5,
                ..QdiscCounts::default()
            },
            after: QdiscCounts {
                requeues: 1000 + requeues,
                drops: 5 + drops,
                ..QdiscCounts::default()
            },
            sent,
        };
        let encrypted = |c: SendQueue, other: bool| SendQueue {
            tunnels: 1,
            other,
            ..c
        };
        let fix = |found: &[Finding]| {
            found
                .first()
                .and_then(|f| f.fix.clone())
                .unwrap_or_default()
        };
        // Four flows: 12660 requeues, about 1.1 million packets sent. The
        // encrypted tunnel stays on one send queue: the host's side helps.
        let ens18 = encrypted(card("ens18", true, 12_660, 2, 1_120_000), false);
        let found = send_queue_findings(std::slice::from_ref(&ens18), 10, 4, "");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].level, found[0].text.as_str()),
            (
                FindingLevel::Hint,
                "ens18 could not send as fast as the box handed it packets: its send queue was full 12660 times while watching (11 per 1000 packets the card counted; its qdisc dropped 2)"
            )
        );
        let only = fix(&found);
        assert!(
            only.starts_with("the host drains this queue too slowly: its vhost thread")
                && only.contains("whatever \"Multiqueue\" says")
                && !only.contains("\"Multiqueue\" = 4"),
            "{only}"
        );
        // A trunk, a plain tunnel or other traffic on the card too: more
        // queues spread those.
        let mixed = fix(&send_queue_findings(
            &[encrypted(ens18.clone(), true)],
            10,
            4,
            "",
        ));
        assert!(
            mixed.starts_with("in Proxmox \"Multiqueue\" = 4")
                && mixed.contains("for the other flows")
                && mixed.contains("vhost"),
            "{mixed}"
        );
        // Of the encrypted tunnels by a card those that carried traffic
        // count: two spread over more queues, each from its own worker.
        let peers = |p: &[&str]| p.iter().map(ToString::to_string).collect::<Vec<_>>();
        let by_card = BTreeMap::from([
            ("ens18".to_string(), peers(&["a", "b", "c", "d"])),
            ("ens19".to_string(), peers(&["e"])),
        ]);
        let secret: BTreeSet<String> = ["a", "b", "c", "e"].map(String::from).into();
        let carried = |p: &String| match p.as_str() {
            "a" => 500_000,
            "b" => 30_000,
            _ => 12,
        };
        assert_eq!(
            active_tunnels(&by_card, &secret, carried, 20_000),
            BTreeMap::from([("ens18".to_string(), (2, 0)), ("ens19".to_string(), (0, 0))])
        );
        let two = fix(&send_queue_findings(
            &[SendQueue {
                tunnels: 2,
                ..ens18.clone()
            }],
            10,
            4,
            "",
        ));
        assert!(
            two.starts_with("in Proxmox \"Multiqueue\" = 4")
                && two.contains("the 2 encrypted tunnels may spread over them"),
            "{two}"
        );
        // "Multiqueue" set already: the host's side.
        let set = fix(&send_queue_findings(
            &[SendQueue {
                queues: 4,
                ..card("ens19", true, 12_660, 0, 1_120_000)
            }],
            10,
            4,
            "",
        ));
        assert!(
            set.starts_with("the host drains this queue too slowly") && !set.contains("Multiqueue"),
            "{set}"
        );
        let trunk = fix(&send_queue_findings(
            &[card("ens19", true, 12_660, 0, 1_120_000)],
            10,
            4,
            "",
        ));
        assert!(
            trunk.starts_with("in Proxmox \"Multiqueue\" = 4") && !trunk.contains("encrypted"),
            "{trunk}"
        );
        // A speed test meanwhile fills the narrowest queue on purpose.
        let found = send_queue_findings(
            std::slice::from_ref(&ens18),
            10,
            4,
            " (a speed test ran meanwhile)",
        );
        assert!(
            found.first().is_some_and(|f| f
                .text
                .ends_with("its qdisc dropped 2) (a speed test ran meanwhile)")),
            "{found:?}"
        );
        // One flow (569 of 636019, in bursts), an idle card and a virtio
        // card whose packets were not counted: nothing.
        assert!(
            send_queue_findings(
                &[
                    card("ens18", true, 569, 0, 636_019),
                    card("ens19", true, 0, 0, 12),
                    card("ens20", true, 12_660, 0, 0)
                ],
                10,
                4,
                ""
            )
            .is_empty()
        );
        // A card of a box that is no VM counts every segment it sends, many
        // per requeue: the rate alone counts. A larger ring, and more
        // queues only for what they spread.
        let found = send_queue_findings(&[card("eth0", false, 12_660, 0, 40_000_000)], 10, 4, "");
        assert!(
            found.first().is_some_and(|f| f
                .text
                .ends_with("its send queue was full 12660 times while watching")),
            "{found:?}"
        );
        let more = fix(&found);
        assert!(
            more.contains("`ethtool -G eth0 tx <that>`")
                && more.contains("`ethtool -L eth0 combined 4`"),
            "{more}"
        );
        let one = fix(&send_queue_findings(
            &[encrypted(card("eth0", false, 12_660, 0, 40_000_000), false)],
            10,
            4,
            "",
        ));
        assert!(
            one.contains("`ethtool -G eth0 tx <that>`")
                && one.contains("spread one encrypted tunnel only where no XPS map ties"),
            "{one}"
        );
        // The counters have 32 bits and wrap.
        let wrapped = SendQueue {
            before: QdiscCounts {
                requeues: u64::from(u32::MAX) - 99,
                ..QdiscCounts::default()
            },
            after: QdiscCounts {
                requeues: 12_560,
                ..QdiscCounts::default()
            },
            ..ens18.clone()
        };
        let found = send_queue_findings(&[wrapped], 10, 4, "");
        assert!(
            found
                .first()
                .is_some_and(|f| f.text.contains("full 12660 times")),
            "{found:?}"
        );
        // A qdisc made anew meanwhile counts from 0 again: no count, also
        // after 2^31 and more on the old one (more requeues than packets
        // sent).
        let anew = SendQueue {
            before: QdiscCounts {
                requeues: 3_000_000_000,
                drops: 40,
                ..QdiscCounts::default()
            },
            after: QdiscCounts {
                requeues: 300,
                ..QdiscCounts::default()
            },
            ..ens18
        };
        assert!(send_queue_findings(&[anew], 10, 4, "").is_empty());
    }

    /// The packet sockets for all protocols that copy what the box sends
    /// (dhcpcd's on the uplink of a Proxmox lab), by interface (two on the
    /// trunk, as the workers of one program in a fanout group would be);
    /// the daemon's own taps ignore it.
    #[test]
    fn packet_sockets_for_all_protocols_are_found() {
        let text = "\
sk               RefCnt Type Proto  Iface R Rmem   User   Inode
0000000076fc274b 3      3    0003   2     1 0      0      6024
0000000011111111 3      3    0806   2     1 0      0      6100
0000000022222222 3      3    0003   2     0 0      0      6200
0000000033333333 3      3    0003   0     1 0      0      6300
0000000044444444 3      3    0003   3     1 0      0      6400
0000000055555555 3      3    0003   3     1 0      0      6500
0000000066666666 3      3    0003   3     1 0      0      6600
";
        let sockets = packet_sockets(text);
        assert_eq!(sockets.len(), 7);
        assert_eq!(
            sockets[0],
            PacketSocket {
                proto: ETH_P_ALL,
                ifindex: 2,
                running: true,
                inode: 6024
            }
        );
        // The daemon's tap on the trunk (6400), the uplink sending 58 000
        // packets/s.
        let own: BTreeSet<u64> = [6400].into();
        let sent: BTreeMap<u32, (String, u64)> = [
            (2, ("ens18".to_string(), 58_000)),
            (3, ("ens19".to_string(), 30_000)),
        ]
        .into();
        let found = taps(&sockets, &own, &sent);
        let inodes: Vec<&[u64]> = found.iter().map(|t| t.inodes.as_slice()).collect();
        assert_eq!(inodes, [&[6024][..], &[6500, 6600], &[6300]]);
        assert_eq!(found[2].iface, None);
        assert_eq!(found[2].busiest, ("ens18".to_string(), 58_000));
        let owners: BTreeMap<u64, String> = [(6024, "dhcpcd (pid 777)".to_string())].into();
        let texts = tap_findings(&found, &owners);
        assert_eq!(
            texts[0].text,
            "dhcpcd (pid 777) holds a packet socket for all protocols on ens18, which sent 58000 packets/s while watching: the kernel copies every packet the box sends there for it, unless the socket ignores outgoing packets (/proc/net/packet does not show that)"
        );
        assert!(
            texts[0]
                .fix
                .as_deref()
                .is_some_and(|f| f.contains("a static address on ens18") && !f.contains("ss -0")),
            "{:?}",
            texts[0]
        );
        assert!(
            texts[1].text.starts_with(
                "2 packet sockets for all protocols are on ens19, which sent 30000 packets/s while watching: the kernel copies every packet the box sends there for each, but once for all the sockets of a fanout group"
            ) && texts[1]
                .fix
                .as_deref()
                .is_some_and(|f| f.ends_with("`ss -0 -p` names the programs")),
            "{:?}",
            texts[1]
        );
        assert!(
            texts[2]
                .text
                .starts_with("A program holds a packet socket for all protocols on all interfaces")
                && texts[2]
                    .fix
                    .as_deref()
                    .is_some_and(|f| f.contains("`ss -0 -p`")),
            "{:?}",
            texts[2]
        );
        // Little sent, below 1 % of a core: nothing.
        let quiet: BTreeMap<u32, (String, u64)> = [
            (2, ("ens18".to_string(), 15_000)),
            (3, ("ens19".to_string(), 300)),
        ]
        .into();
        assert!(taps(&sockets, &own, &quiet).is_empty());
    }

    #[test]
    fn a_round_gets_more_never_less() {
        // HZ=250: two clock ticks are 8000 µs; 4000 would be one.
        assert_eq!(
            more_budget(Some(300), Some(8000)),
            "sysctl -w net.core.netdev_budget=600 net.core.netdev_budget_usecs=16000"
        );
        assert_eq!(
            more_budget(Some(1000), Some(2000)),
            "sysctl -w net.core.netdev_budget=2000 net.core.netdev_budget_usecs=4000"
        );
        assert_eq!(
            more_budget(None, None),
            "sysctl -w net.core.netdev_budget=600"
        );
    }

    #[test]
    fn the_drops_of_the_backlogs_count_once() {
        let link = |rx_dropped, tx_dropped| Link {
            rx: 100_000,
            rx_dropped,
            tx_dropped,
            ..Link::default()
        };
        // 1000 in the backlog of a core, counted at eth0 too; vxb dropped
        // 300 of its own coming in and 20 going out.
        let links: BTreeMap<String, Link> = [
            ("eth0".to_string(), link(1000, 0)),
            ("vxb".to_string(), link(300, 20)),
        ]
        .into();
        assert_eq!(link_lost(&links, 1000), 320);
        assert_eq!(links["vxb"].lost(), 320, "not hidden by the backlog");
        // A few now and then are no loss: frames no protocol takes, what
        // WireGuard refuses before a handshake.
        assert_eq!(link(10, 0).rx_lost(), 0);
        assert_eq!(link(0, 2).lost(), 0);
    }

    /// Split packets count against the traffic of the tunnels: not the
    /// fragment tests of the path MTU measurements on an idle site or beside
    /// a transfer (the capture in the docs), nor a speed test's full frames;
    /// an encrypted tunnel in WireGuard's datagrams (a window of a Proxmox
    /// lab).
    #[test]
    fn fragments_count_against_the_traffic_of_the_tunnels() {
        let level = |made, joined, packets, loaded, testing| {
            fragment_finding(made, joined, packets, loaded, testing).map(|f| f.level)
        };
        assert_eq!(level(0, 4, (0, 0), false, false), None);
        assert_eq!(level(2, 0, (10_735, 0), true, false), None);
        assert_eq!(level(20_000, 20_000, (10_000, 0), true, true), None);
        assert_eq!(
            level(300, 0, (10_735, 0), true, false),
            Some(FindingLevel::Hint)
        );
        assert_eq!(
            level(2_000, 0, (10_735, 0), true, false),
            Some(FindingLevel::Problem)
        );
        // 2 % of WireGuard's datagrams, 21 % of what the tunnel interface
        // counted.
        assert_eq!(
            level(20_000, 0, (93_249, 991_513), true, false),
            Some(FindingLevel::Hint)
        );
    }
}
