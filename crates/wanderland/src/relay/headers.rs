//! The legs' packets without the MPTCP option
//! ([`wanderlan_core::sys::headers`]): what the relay's task does for the
//! programs of the WireGuard devices at every tick ([`Follow::tick`]).
//!
//! - **The peers.** Those whose OK to a hello says that they restore such
//!   packets ([`relay::HELLO_HEADERS`]) are given to the reconcile, which
//!   puts the programs and the ranges of the allowed IPs in place, and
//!   takes them away for a peer that says so no more (a daemon that was
//!   downgraded, or has it turned off, answers the next hello without).
//! - **The MTU of the legs' routes.** A packet of a leg may be
//!   [`headers::ROOM`] bytes larger only where every one of them loses its
//!   option on the way out. So the routes to a peer have the larger MTU only
//!   while everything is in place here, and every established subflow to the
//!   peer is known to both boxes' programs (the peer's stamps say so in
//!   every packet, the table of the programs shows it): looked at in every
//!   tick, back at the first that does not hold. Three things bound what a
//!   tick may miss: the programs lower the MSS of a SYN without a stamp; a
//!   subflow whose programs count nothing while its socket sends is not
//!   taken as one of them (the programs are gone); and large packets that
//!   leave whole all the same take the larger MTU away for [`HOLD_LARGE`].
//! - **A lane without an answer.** Data that gets no answer is sent again
//!   whole after half a second (the programs of the peer may be gone), and
//!   has to fit then. So the lane of a subflow whose data waits over a whole
//!   tick gets the plain MTU, and that lane only: the subflows of the others
//!   have routes of their own, and what the peer answers there shows that
//!   its programs restore. (Not so where all that waits fits into one packet
//!   whole, a few bytes on a line that is full and loses many: nothing of it
//!   can be too large.) Where nothing of the peer was heard on any lane
//!   since the last tick, that is not shown, and all of them get it. A lane
//!   has the larger MTU again with the first data the peer acknowledges
//!   there; not before [`HOLD_SILENT`] where it fell so soon after it last
//!   rose (a line with many losses, or one that comes and goes: each change
//!   costs a subflow a block, see the next).
//! - **A path that gets smaller.** A subflow learns the MTU of its route
//!   only as it sends: its next packets are still as large as the old one
//!   allowed, and the kernel fragments them to the new one (it is locked).
//!   A fragment keeps the option (among packets without it the programs drop
//!   it, and TCP sends the block again in the new size). So the routes have
//!   the MTU without the room for it first, for [`HOLD`], to which a fragment
//!   fits the path; the warm legs, which may not send before that ends, are
//!   dialed anew.
//!   (A leg of a connection that is silent for as long loses its first
//!   packets once, where the path loses fragments.)
//! - **The warm legs** that stood before the programs were in place at both
//!   ends are closed and dialed anew, so that the next splits get legs the
//!   programs know ([`Follow::stale`]); seldom, and less often the less it
//!   helps, but at once when the first subflow goes without the option both
//!   ways: the peer restores now.
//! - **The table**: the entries whose subflow has no socket any more go.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use wanderlan_core::relay;
use wanderlan_core::sys::headers::{self, Key};

use super::subflows::Subflow;

/// The first subflows of a leg, one per lane: those with ports the programs
/// know, whose routes have an MTU of their own.
const LANES: usize = relay::SUBFLOWS_OLD as usize;

/// After the larger MTU was taken away, it does not come back before this.
const HOLD: Duration = Duration::from_secs(5);
/// The same after a lane without an answer, where the peer acknowledges
/// nothing on it, and where it came back less than this before (a line with
/// many losses has such too).
const HOLD_SILENT: Duration = Duration::from_secs(30);
/// The same after large packets left whole.
const HOLD_LARGE: Duration = Duration::from_secs(600);
/// So many large blocks that leave whole within a tick are too many. (One
/// or two may.)
const LARGE_MAX: u64 = 16;
/// So many per subflow do not count among them where it sent as many
/// segments again: after a silence it sends its first one again whole, at
/// most this often in a tick (its timer doubles).
const LARGE_AGAIN: u64 = 3;
/// The largest IPv4 and TCP header: what waits and is less than the plain MTU
/// by this fits whole, with every option.
const HEADERS_MOST: u16 = 20 + 60;
/// A socket that had this many bytes acknowledged since the last tick sent:
/// its programs must have counted something.
const MOVED: u64 = 100_000;
/// The first wait until warm legs are dialed anew for the programs, and the
/// longest between two such times.
const RENEW_MIN: Duration = Duration::from_secs(3);
const RENEW_MAX: Duration = Duration::from_secs(600);
/// How often the table is compared with the sockets.
const SWEEP_EVERY: Duration = Duration::from_secs(10);

/// Why the packets of a peer's legs are not larger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Why {
    /// This box does not restore them ([`headers::missing`]).
    Here(String),
    /// The peer does not.
    Peer,
    /// It has not answered a hello yet.
    Unasked,
    /// The programs or the allowed IPs are not in place yet.
    NotInPlace,
    /// No subflow to it is established.
    NoSubflow,
    /// So many of its subflows go whole (known to the programs of one end
    /// only, or of none).
    Whole(usize),
    /// The programs do not see what the sockets send.
    Unseen,
    /// The data of so many subflows got no answer for a tick: sent again
    /// whole, it has to fit.
    Silent(usize),
    /// That was so on another lane, and nothing was heard of the peer since.
    Unheard,
    /// That was so again soon after it was over.
    Again,
    /// Large packets left whole: not before a while.
    Large,
    /// The path just got smaller.
    Smaller,
    /// The table was not read.
    Table,
}

impl std::fmt::Display for Why {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Here(why) => f.write_str(why),
            Self::Peer => f.write_str("the peer does not take them: 1.3.31 or older, or off there"),
            Self::Unasked => f.write_str("the peer has not answered yet"),
            Self::NotInPlace => f.write_str("the programs are not in place yet"),
            Self::NoSubflow => f.write_str("no leg yet"),
            Self::Whole(n) => write!(
                f,
                "{n} subflow{} began without it",
                if *n == 1 { "" } else { "s" }
            ),
            Self::Unseen => f.write_str("the programs do not see the legs' packets"),
            Self::Silent(n) => write!(
                f,
                "{n} subflow{} got no answer for a second",
                if *n == 1 { "" } else { "s" }
            ),
            Self::Unheard => f.write_str("the peer was not heard for a second"),
            Self::Again => {
                f.write_str("its data got no answer twice in a short time, tried again in a while")
            }
            Self::Large => f.write_str("large packets left with it, tried again in a while"),
            Self::Smaller => f.write_str("the path just got smaller"),
            Self::Table => f.write_str("the table of the programs cannot be read"),
        }
    }
}

/// The ports of a subflow: this box's, the peer's.
type Ports = (u16, u16);

/// What a socket and its entry had moved at the last tick.
#[derive(Debug, Clone, Copy)]
struct Moved {
    /// The bytes acknowledged, the segments sent again.
    acked: u64,
    retrans: u32,
    /// The packets the programs counted.
    counted: u64,
}

/// How the larger MTU of a lane was taken away.
#[derive(Debug)]
struct Fell {
    why: Why,
    /// It does not come back before this,
    until: Instant,
    /// but for data that the peer acknowledges on the lane.
    early: bool,
}

/// One of the lanes of a peer's legs: the routes of one of their first
/// subflows.
#[derive(Debug, Default)]
struct Lane {
    /// They have the larger MTU.
    raised: bool,
    fell: Option<Fell>,
    /// When it came back after a silence.
    rose: Option<Instant>,
    /// The subflows on it whose data got no answer for a tick, with the
    /// bytes acknowledged until then: until there are more.
    silent: BTreeMap<Ports, u64>,
    /// The peer acknowledged data on it since the last of these.
    carries: bool,
    /// The subflows on it at the last tick.
    subflows: usize,
    /// Why not, as the status shows it.
    why: Option<Why>,
}

/// A peer.
#[derive(Debug, Default)]
struct Peer {
    lanes: [Lane; LANES],
    /// The MTU without the room, as asked for at the last tick.
    mtu: Option<u16>,
    /// The MSS the programs lower a SYN without a stamp to, as set.
    mss: Option<u16>,
    /// What moved until the last tick, by the ports of the subflow.
    moved: BTreeMap<Ports, Moved>,
    /// The subflows whose data had no answer at the last tick, with when it
    /// was sent.
    waits: BTreeMap<Ports, u64>,
    /// When a packet of it that shows that it restores came in last (ns, as
    /// in the table).
    heard_ns: u64,
    /// The large blocks that left whole until the last tick, by the ports of
    /// the subflow.
    whole_large: BTreeMap<Ports, u64>,
    /// Why not on any lane, whatever the lanes say.
    why: Option<Why>,
    /// Since when everything is in place; the next time its warm legs may
    /// be dialed anew, and the wait after that.
    placed: Option<Instant>,
    renew: Option<(Instant, Duration)>,
    /// A subflow of it went without the option both ways at the last tick.
    restores: bool,
}

/// What a tick finds of a peer in the table and the sockets.
#[derive(Debug, Default, PartialEq, Eq)]
struct Found {
    /// The subflows established; those of them that do not go without the
    /// option both ways; those the programs do not see.
    all: usize,
    whole: usize,
    unseen: usize,
    /// A lane has a subflow whose data waits for an answer since before the
    /// last tick, and had none at that.
    out: bool,
    /// The peer was heard since the last tick, on any lane, and restores.
    heard: bool,
    /// The large blocks that left whole since the last tick on the lanes
    /// with the larger MTU, without those of [`LARGE_AGAIN`].
    large: u64,
}

/// Whether the packets of the legs to a peer are larger
/// ([`Follow::state`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// They are on every lane that carries something: on all but those out,
    /// whose data gets no answer.
    pub short: bool,
    /// Why not, or on which lanes not and why.
    pub why: Option<String>,
    /// They are on this lane.
    pub lanes: [bool; LANES],
}

/// The state of the task.
#[derive(Debug, Default)]
pub struct Follow {
    peers: BTreeMap<Ipv4Addr, Peer>,
    /// The entries that had no socket at the last sweep, and when that was.
    lost: BTreeSet<Key>,
    swept: Option<Instant>,
    /// What could not be read, as logged.
    told: Option<String>,
}

/// What the tick reads: the established subflows of this box, and the
/// table of the programs (read after them: the programs see a SYN before
/// its socket is established). `None`: not read.
#[derive(Debug, Default)]
pub struct Sample {
    pub sockets: Option<Vec<Subflow>>,
    pub table: Option<BTreeMap<Key, headers::Subflow>>,
}

/// What the task gives for a peer: the MTU its routes would have without
/// this, and what its last OK to a hello said (`None`: none came yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Asked {
    pub mtu: u16,
    pub takes: Option<bool>,
}

impl Follow {
    /// Reads what a tick needs (`own`: the box's inner address).
    pub fn sample(&mut self, own: Ipv4Addr) -> Sample {
        let Some(maps) = headers::made_header_maps() else {
            return Sample::default();
        };
        let sockets = super::subflows::dump(own).map_err(|e| e.to_string());
        let table = maps.subflows();
        let error = [sockets.as_ref().err(), table.as_ref().err()]
            .into_iter()
            .flatten()
            .next()
            .cloned();
        if error != self.told {
            if let Some(why) = &error {
                warn!("Lane relay: the subflows of its legs are not read: {why}");
            }
            self.told = error;
        }
        Sample {
            sockets: sockets.ok(),
            table: table.ok(),
        }
    }

    /// One tick: the MTU of the routes to each of `asked`, per lane. `in_place`:
    /// the peers for whom everything is in the kernel
    /// ([`headers::in_place`]); `missing`: why this box does not restore
    /// ([`headers::missing`]); `set_mss` sets what a SYN of the peer without
    /// a stamp may announce at most, whether that worked.
    pub fn tick(
        &mut self,
        now: Instant,
        asked: &BTreeMap<Ipv4Addr, Asked>,
        in_place: &BTreeSet<Ipv4Addr>,
        missing: Option<&str>,
        sample: &Sample,
        mut set_mss: impl FnMut(Ipv4Addr, u16) -> bool,
    ) -> BTreeMap<Ipv4Addr, relay::LegMtus> {
        self.peers.retain(|p, _| asked.contains_key(p));
        let mut out = BTreeMap::new();
        for (peer, want) in asked {
            let p = self.peers.entry(*peer).or_default();
            let fits = want.mtu.saturating_sub(HEADERS_MOST);
            let found = p.look(*peer, sample, fits.into());
            let placed = in_place.contains(peer);
            if !placed {
                p.placed = None;
                p.renew = None;
            } else if p.placed.is_none() {
                p.placed = Some(now);
                p.renew = Some((now + RENEW_MIN, RENEW_MIN * 4));
            }
            let smaller = p.mtu.replace(want.mtu).is_some_and(|m| want.mtu < m);
            let restores = found.as_ref().is_some_and(|f| f.all > f.whole);
            let begins = restores && !std::mem::replace(&mut p.restores, restores);
            if placed && (smaller || begins) {
                p.renew = Some((now, RENEW_MIN * 4));
            }
            let mut why = match (missing, want.takes, &found) {
                (Some(m), _, _) => Some(Why::Here(m.to_string())),
                (_, None, _) => Some(Why::Unasked),
                (_, Some(false), _) => Some(Why::Peer),
                _ if !placed => Some(Why::NotInPlace),
                _ if smaller => Some(Why::Smaller),
                (_, _, None) => Some(Why::Table),
                (_, _, Some(f)) if f.unseen > 0 => Some(Why::Unseen),
                (_, _, Some(f)) if f.whole > 0 => Some(Why::Whole(f.whole)),
                (_, _, Some(f)) if f.all == 0 => Some(Why::NoSubflow),
                (_, _, Some(f)) if f.large > LARGE_MAX => Some(Why::Large),
                _ => None,
            };
            match (&why, &found) {
                (Some(why), _) => p.fall(now, *peer, want.mtu, why),
                (None, Some(f)) => p.fall_silent(now, *peer, want.mtu, f),
                (None, None) => {}
            }
            if smaller {
                p.hold_smaller(now);
            }
            if placed {
                // What the packets of a subflow that stays whole may be.
                let mss = want.mtu.saturating_sub(40);
                if p.mss != Some(mss) {
                    p.mss = set_mss(*peer, mss).then_some(mss);
                }
                if p.mss.is_none() && why.is_none() {
                    why = Some(Why::Table);
                }
            } else {
                p.mss = None;
            }
            if why.is_none() {
                p.rise(now, *peer, want.mtu, found.is_some_and(|f| f.heard));
            }
            p.explain(why);
            let short = relay::leg_mtu_short(want.mtu);
            let mtu = |l: &Lane| if l.raised { short } else { want.mtu };
            out.insert(*peer, p.lanes.each_ref().map(mtu));
        }
        out
    }

    /// The warm legs (dialed here) to close, by their peer, so that they are
    /// dialed anew: those with one of `sample`'s subflows that go whole, or
    /// count with a larger MTU than the path has now, given back as that
    /// subflow's own port; only while all is in place, and not too often.
    pub fn stale(
        &mut self,
        now: Instant,
        sample: &Sample,
    ) -> BTreeMap<Ipv4Addr, BTreeSet<(u16, u16)>> {
        let mut out: BTreeMap<Ipv4Addr, BTreeSet<(u16, u16)>> = BTreeMap::new();
        let (Some(sockets), Some(table)) = (&sample.sockets, &sample.table) else {
            return out;
        };
        for (peer, p) in &mut self.peers {
            let Some((at, wait)) = p.renew.filter(|(at, _)| *at <= now) else {
                continue;
            };
            let most = p.mtu.map_or(u32::MAX, |m| relay::leg_mtu_short(m).into());
            let ports: BTreeSet<(u16, u16)> = sockets
                .iter()
                .filter(|s| s.peer == *peer && (!goes_short(table, s) || s.pmtu > most))
                .map(|s| s.ports)
                .collect();
            if ports.is_empty() {
                // (Looked at again: the peer's programs may come later.)
                p.renew = Some((now + RENEW_MIN, RENEW_MIN * 4));
                continue;
            }
            p.renew = Some((at.max(now) + wait, (wait * 2).min(RENEW_MAX)));
            out.insert(*peer, ports);
        }
        out
    }

    /// The entries whose subflow has had no socket for two sweeps, with
    /// those `sockets` has in any state but closed (`None`: not due, or not
    /// read).
    pub fn sweep(
        &mut self,
        now: Instant,
        table: Option<&BTreeMap<Key, headers::Subflow>>,
        sockets: impl FnOnce() -> std::io::Result<BTreeSet<(Ipv4Addr, u16, u16)>>,
    ) -> Vec<Key> {
        let Some(table) = table.filter(|_| {
            self.swept
                .is_none_or(|at| now.saturating_duration_since(at) >= SWEEP_EVERY)
        }) else {
            return Vec::new();
        };
        self.swept = Some(now);
        if table.is_empty() {
            self.lost.clear();
            return Vec::new();
        }
        let Ok(sockets) = sockets() else {
            return Vec::new();
        };
        let lost: BTreeSet<Key> = table
            .keys()
            .filter(|k| !sockets.contains(&(k.peer, k.local, k.remote)))
            .copied()
            .collect();
        let gone: Vec<Key> = lost.intersection(&self.lost).copied().collect();
        self.lost = lost
            .difference(&gone.iter().copied().collect())
            .copied()
            .collect();
        if !gone.is_empty() {
            debug!(
                "Lane relay: {} entries of closed subflows removed from the programs' table",
                gone.len()
            );
        }
        gone
    }

    /// Whether the packets of the legs to `peer` are larger, else why not
    /// (`None`: the peer is not one of the relay's).
    pub fn state(&self, peer: Ipv4Addr) -> Option<State> {
        let p = self.peers.get(&peer)?;
        let lanes = p.lanes.each_ref().map(|l| l.raised);
        if let Some(why) = &p.why {
            return Some(State {
                short: false,
                why: Some(why.to_string()),
                lanes,
            });
        }
        // (A lane without a subflow says nothing.)
        let used = || (0u8..).zip(&p.lanes).filter(|(_, l)| l.subflows > 0);
        let out = |l: &Lane| l.why.as_ref().is_some_and(Why::silence) && !l.carries;
        let mut whys: Vec<(&Why, Vec<u8>)> = Vec::new();
        for (n, why) in used().filter_map(|(n, l)| Some((n, l.why.as_ref()?))) {
            match whys.iter_mut().find(|(w, _)| *w == why) {
                Some((_, on)) => on.push(n),
                None => whys.push((why, vec![n])),
            }
        }
        let why = match whys.as_slice() {
            [] => None,
            [(why, on)] if on.len() == used().count() => Some(why.to_string()),
            _ => Some(
                whys.iter()
                    .map(|(why, on)| format!("{}: {why}", lanes_text(on)))
                    .collect::<Vec<_>>()
                    .join("; "),
            ),
        };
        Some(State {
            short: used().any(|(_, l)| l.raised) && used().all(|(_, l)| l.raised || out(l)),
            why,
            lanes,
        })
    }
}

/// `lanes` (from 0) as the texts have them: "lane 4", "lanes 1, 2".
fn lanes_text(lanes: &[u8]) -> String {
    let numbers: Vec<String> = lanes
        .iter()
        .map(|l| wanderlan_core::lanes::number(*l).to_string())
        .collect();
    let s = if lanes.len() == 1 { "" } else { "s" };
    format!("lane{s} {}", numbers.join(", "))
}

/// The same after "to a peer", where they are not all of them.
fn on_lanes(lanes: &[u8]) -> String {
    if lanes.len() == LANES {
        return String::new();
    }
    format!(" on {}", lanes_text(lanes))
}

/// The packets of the subflow go without the option both ways, as the table
/// of the programs has it.
fn goes_short(table: &BTreeMap<Key, headers::Subflow>, s: &Subflow) -> bool {
    table
        .get(&key(s))
        .is_some_and(|entry| entry.ready && entry.peer)
}

fn key(s: &Subflow) -> Key {
    Key {
        peer: s.peer,
        local: s.ports.0,
        remote: s.ports.1,
    }
}

impl Why {
    /// Its data got no answer: over with one that comes.
    fn silence(&self) -> bool {
        matches!(self, Self::Silent(_) | Self::Unheard | Self::Again)
    }
}

impl Peer {
    /// What `sample` says of `peer` (`None`: it was not read). So many bytes
    /// of data `fits` a packet whole with the plain MTU.
    fn look(&mut self, peer: Ipv4Addr, sample: &Sample, fits: u64) -> Option<Found> {
        let (Some(sockets), Some(table)) = (&sample.sockets, &sample.table) else {
            self.moved.clear();
            self.waits.clear();
            return None;
        };
        let sockets: BTreeMap<Ports, &Subflow> = sockets
            .iter()
            .filter(|s| s.peer == peer)
            .map(|s| (s.ports, s))
            .collect();
        let mut found = Found::default();
        for l in &mut self.lanes {
            l.subflows = 0;
            // (Until more is acknowledged. What came in alone does not end
            // it: a path may be gone in one direction. A number that went
            // down is that of another socket with these ports.)
            l.silent.retain(|ports, acked| {
                let s = sockets.get(ports);
                s.is_some_and(|s| s.acked == *acked && s.unacked > 0)
            });
        }
        let was_out = self.lanes.each_ref().map(|l| !l.silent.is_empty());
        let mut moved = BTreeMap::new();
        let mut waits = BTreeMap::new();
        let mut again = BTreeMap::new();
        let mut heard_ns = self.heard_ns;
        for s in sockets.values() {
            let short = goes_short(table, s);
            found.all += 1;
            found.whole += usize::from(!short);
            let before = self.moved.get(&s.ports);
            let lane = self.lanes.get_mut(usize::from(s.lane));
            let retrans = s
                .retrans
                .saturating_sub(before.map_or(0, |before| before.retrans));
            again.insert(s.ports, u64::from(retrans));
            let Some(e) = table.get(&key(s)) else {
                continue;
            };
            let counted = e
                .sent
                .wrapping_add(e.whole)
                .wrapping_add(e.acks)
                .wrapping_add(e.restored)
                .wrapping_add(e.restored_acks);
            let acked = before.map_or(0, |before| s.acked.saturating_sub(before.acked));
            if acked >= MOVED && before.is_some_and(|before| before.counted == counted) {
                found.unseen += 1;
            }
            moved.insert(
                s.ports,
                Moved {
                    acked: s.acked,
                    retrans: s.retrans,
                    counted,
                },
            );
            if short {
                heard_ns = heard_ns.max(e.heard_ns);
            }
            let Some(lane) = lane else {
                continue;
            };
            lane.subflows += 1;
            lane.carries |= short && acked > 0;
            // (Where nothing is on its way, nothing is sent again.)
            if e.unanswered() && s.unacked > 0 {
                waits.insert(s.ports, e.sent_ns);
                let before = self.whole_large.get(&s.ports);
                let large = s.flight > fits || before.is_some_and(|n| e.whole_large > *n);
                if large && self.waits.get(&s.ports) == Some(&e.sent_ns) {
                    lane.silent.entry(s.ports).or_insert(s.acked);
                }
            }
        }
        for (l, was_out) in self.lanes.iter_mut().zip(was_out) {
            if !was_out && !l.silent.is_empty() {
                l.carries = false;
                found.out = true;
            }
        }
        found.heard = heard_ns > self.heard_ns;
        self.heard_ns = heard_ns;
        self.moved = moved;
        self.waits = waits;
        let mut whole_large = BTreeMap::new();
        for (k, e) in table.iter().filter(|(k, _)| k.peer == peer) {
            let ports = (k.local, k.remote);
            let before = self.whole_large.get(&ports).copied().unwrap_or(0);
            let large = e.whole_large.saturating_sub(before);
            let again = again.get(&ports).copied().unwrap_or(0).min(LARGE_AGAIN);
            let raised = relay::subflow_of_ports(k.local, k.remote)
                .and_then(|lane| self.lanes.get(usize::from(lane)))
                .is_some_and(|l| l.raised);
            if raised {
                found.large += large.saturating_sub(again);
            }
            whole_large.insert(ports, e.whole_large);
        }
        self.whole_large = whole_large;
        Some(found)
    }

    /// Takes the larger MTU away from every lane, for `why`: the plain one is
    /// `mtu`.
    fn fall(&mut self, now: Instant, peer: Ipv4Addr, mtu: u16, why: &Why) {
        let large = *why == Why::Large;
        let mut fell = false;
        for l in &mut self.lanes {
            let raised = std::mem::take(&mut l.raised);
            fell |= raised;
            match why {
                // (A peer without a leg now keeps nothing that could be too
                // large: no reason to wait, nor to say so.)
                Why::NoSubflow => {}
                _ if raised || large => {
                    l.fell = Some(Fell {
                        why: why.clone(),
                        until: now + if large { HOLD_LARGE } else { HOLD },
                        early: false,
                    });
                }
                // (A daemon that started anew says nothing of a lane.)
                Why::Unasked => {}
                _ => {
                    if let Some(f) = &mut l.fell {
                        f.early = false;
                    }
                }
            }
        }
        if large {
            warn!(
                "Lane relay: large packets to {peer} left with their MPTCP option though both boxes take them without: the legs' MTU back to {mtu} for {} min",
                HOLD_LARGE.as_secs() / 60
            );
        } else if fell && *why != Why::NoSubflow {
            info!("Lane relay: the legs' MTU to {peer} back to {mtu}: {why}");
        }
    }

    /// Takes it away from the lanes whose data gets no answer; where nothing
    /// was heard of the peer since the last tick as a lane goes out, from all.
    fn fall_silent(&mut self, now: Instant, peer: Ipv4Addr, mtu: u16, found: &Found) {
        let unheard = found.out && !found.heard;
        let silent = self.lanes.iter().map(|l| l.silent.len()).sum();
        let mut fell = Vec::new();
        for (n, l) in (0u8..).zip(&mut self.lanes) {
            let why = match l.silent.len() {
                0 if unheard => Why::Unheard,
                0 => continue,
                n => Why::Silent(n),
            };
            if !std::mem::take(&mut l.raised) {
                continue;
            }
            fell.push(n);
            l.carries = false;
            l.fell = Some(Fell {
                why,
                until: now + HOLD_SILENT,
                early: l
                    .rose
                    .is_none_or(|at| now.saturating_duration_since(at) >= HOLD_SILENT),
            });
        }
        if !fell.is_empty() {
            info!(
                "Lane relay: the legs' MTU to {peer}{} back to {mtu}: {}",
                on_lanes(&fell),
                Why::Silent(silent)
            );
        }
    }

    /// The path just got smaller: no lane has the larger MTU before
    /// [`HOLD`].
    fn hold_smaller(&mut self, now: Instant) {
        let until = now + HOLD;
        for l in &mut self.lanes {
            match &mut l.fell {
                Some(f) if f.until >= until => f.early = false,
                f => {
                    *f = Some(Fell {
                        why: Why::Smaller,
                        until,
                        early: false,
                    });
                }
            }
        }
    }

    /// Gives it to the lanes that may have it, as nothing speaks against the
    /// peer, which was `heard` since the last tick or not.
    fn rise(&mut self, now: Instant, peer: Ipv4Addr, mtu: u16, heard: bool) {
        let mut rose = Vec::new();
        for (n, l) in (0u8..).zip(&mut self.lanes) {
            if l.raised || !l.silent.is_empty() {
                continue;
            }
            if let Some(f) = &l.fell {
                let shown = l.carries || heard && f.why == Why::Unheard;
                if f.until > now && !(f.early && shown) {
                    continue;
                }
                if f.why.silence() {
                    l.rose = Some(now);
                }
            }
            l.fell = None;
            l.raised = true;
            rose.push(n);
        }
        if !rose.is_empty() {
            info!(
                "Lane relay: the packets of the legs to {peer}{} go without the MPTCP option both ways: MTU {} (with it {mtu})",
                on_lanes(&rose),
                relay::leg_mtu_short(mtu)
            );
        }
    }

    /// What the status says of it after a tick: `why` for all lanes, or what
    /// each says.
    fn explain(&mut self, why: Option<Why>) {
        for l in &mut self.lanes {
            l.why = match (&why, &l.fell) {
                _ if l.raised => None,
                (Some(why), _) => Some(why.clone()),
                _ if !l.silent.is_empty() => Some(Why::Silent(l.silent.len())),
                (None, Some(f)) if f.why.silence() && !f.early => Some(Why::Again),
                (None, Some(f)) => Some(f.why.clone()),
                (None, None) => Some(Why::NotInPlace),
            };
        }
        self.why = why;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: Ipv4Addr = Ipv4Addr::new(240, 1, 2, 3);
    const MTU: u16 = 1440;
    const SHORT: u16 = 1468;

    fn socket(local: u16, acked: u64) -> Subflow {
        Subflow {
            peer: PEER,
            lane: 0,
            ports: (local, relay::PORT_FIRST),
            acked,
            received: 0,
            min_rtt_us: 0,
            rtt_us: 0,
            sent_ms: 0,
            pmtu: SHORT.into(),
            doublings: 0,
            unacked: 10,
            flight: 14_000,
            retrans: 0,
            again: 0,
            token: 0,
        }
    }

    fn entry(ready: bool, peer: bool, sent: u64, whole_large: u64) -> headers::Subflow {
        headers::Subflow {
            ready,
            peer,
            sent,
            whole_large,
            ..headers::Subflow::default()
        }
    }

    fn sample(of: &[(u16, u64, Option<headers::Subflow>)]) -> Sample {
        Sample {
            sockets: Some(of.iter().map(|(p, acked, _)| socket(*p, *acked)).collect()),
            table: Some(
                of.iter()
                    .filter_map(|(p, acked, e)| Some((key(&socket(*p, *acked)), (*e)?)))
                    .collect(),
            ),
        }
    }

    struct Run {
        follow: Follow,
        now: Instant,
        takes: Option<bool>,
        placed: bool,
        missing: Option<&'static str>,
        mtu: u16,
        mss: Vec<u16>,
    }

    impl Run {
        fn new() -> Self {
            Self {
                follow: Follow::default(),
                now: Instant::now(),
                takes: Some(true),
                placed: true,
                missing: None,
                mtu: MTU,
                mss: Vec::new(),
            }
        }

        /// The MTU a tick a second later gives, on every lane the same.
        fn tick(&mut self, s: &Sample) -> u16 {
            let [mtu, more @ ..] = self.lanes(s);
            assert_eq!(more, [mtu; LANES - 1]);
            mtu
        }

        /// The MTU of each lane that a tick a second later gives.
        fn lanes(&mut self, s: &Sample) -> relay::LegMtus {
            self.now += Duration::from_secs(1);
            let asked = [(
                PEER,
                Asked {
                    mtu: self.mtu,
                    takes: self.takes,
                },
            )]
            .into();
            let placed = self.placed.then_some(PEER).into_iter().collect();
            let mss = &mut self.mss;
            self.follow
                .tick(self.now, &asked, &placed, self.missing, s, |_, m| {
                    mss.push(m);
                    true
                })[&PEER]
        }

        /// Why not, on all lanes or on the first.
        fn why(&self) -> Option<Why> {
            let p = &self.follow.peers[&PEER];
            p.why.clone().or_else(|| p.lanes[0].why.clone())
        }

        fn state(&self) -> State {
            self.follow.state(PEER).unwrap()
        }
    }

    /// Everything on every lane.
    fn all() -> State {
        State {
            short: true,
            why: None,
            lanes: [true; LANES],
        }
    }

    /// Only with everything in place and every subflow known at both ends;
    /// the bound of the MSS is set first.
    #[test]
    fn the_mtu_grows_only_where_every_subflow_goes_short() {
        let good = entry(true, true, 10, 0);
        let mut r = Run::new();
        assert_eq!(r.tick(&sample(&[])), MTU);
        assert_eq!((r.why(), r.mss.clone()), (Some(Why::NoSubflow), vec![1400]));
        assert_eq!(r.tick(&sample(&[(1, 0, Some(good))])), SHORT);
        assert_eq!((r.why(), r.state()), (None, all()));
        // One that is not in the table, one the peer does not know, one
        // this box cannot restore: back at once.
        for bad in [
            None,
            Some(entry(true, false, 10, 0)),
            Some(entry(false, true, 10, 0)),
        ] {
            let mut r = Run::new();
            assert_eq!(r.tick(&sample(&[(1, 0, Some(good))])), SHORT);
            let with = sample(&[(1, 0, Some(good)), (2, 0, bad)]);
            assert_eq!(r.tick(&with), MTU);
            assert_eq!(r.why(), Some(Why::Whole(1)));
            // Not again before the hold ends.
            assert_eq!(r.tick(&sample(&[(1, 0, Some(good))])), MTU);
            r.now += HOLD;
            assert_eq!(r.tick(&sample(&[(1, 0, Some(good))])), SHORT);
        }
    }

    #[test]
    fn the_mtu_falls_with_what_it_needs() {
        let s = sample(&[(1, 0, Some(entry(true, true, 10, 0)))]);
        type Change = fn(&mut Run);
        let change: [(Change, Why); 5] = [
            (|r| r.placed = false, Why::NotInPlace),
            (|r| r.takes = Some(false), Why::Peer),
            (|r| r.takes = None, Why::Unasked),
            (|r| r.missing = Some("off"), Why::Here("off".into())),
            (|_| (), Why::Table),
        ];
        for (change, why) in change {
            let mut r = Run::new();
            assert_eq!(r.tick(&s), SHORT);
            change(&mut r);
            let after = if why == Why::Table {
                Sample::default()
            } else {
                sample(&[(1, 0, Some(entry(true, true, 10, 0)))])
            };
            assert_eq!(r.tick(&after), MTU);
            assert_eq!(r.why(), Some(why));
        }
    }

    /// The programs are gone: the socket sends, its entry stands still.
    #[test]
    fn programs_that_see_nothing_count_as_gone() {
        let e = |n| Some(entry(true, true, n, 0));
        let mut r = Run::new();
        assert_eq!(r.tick(&sample(&[(1, 0, e(5))])), SHORT);
        assert_eq!(r.tick(&sample(&[(1, 9_000_000, e(90))])), SHORT);
        // (Little was sent: it says nothing.)
        assert_eq!(r.tick(&sample(&[(1, 9_010_000, e(90))])), SHORT);
        assert_eq!(r.tick(&sample(&[(1, 19_000_000, e(90))])), MTU);
        assert_eq!(r.why(), Some(Why::Unseen));
    }

    /// Data without an answer over a whole tick: what is sent again whole
    /// has to fit. Over with the first that is acknowledged.
    #[test]
    fn a_subflow_without_an_answer_takes_the_mtu_away() {
        let at = |sent_ns, heard_ns, acked| {
            let e = headers::Subflow {
                sent_ns,
                heard_ns,
                ..entry(true, true, 5, 0)
            };
            sample(&[(1, acked, Some(e))])
        };
        let mut r = Run::new();
        assert_eq!(r.tick(&at(5, 3, 1)), SHORT);
        assert_eq!(r.tick(&at(9, 8, 2)), SHORT, "other data");
        assert_eq!(r.tick(&at(9, 10, 3)), SHORT, "answered");
        assert_eq!(r.tick(&at(12, 10, 3)), SHORT);
        assert_eq!(r.tick(&at(12, 10, 3)), MTU);
        assert_eq!(r.why(), Some(Why::Silent(1)));
        assert_eq!(r.tick(&at(12, 10, 3)), MTU);
        // Something came in, but not the answer to what waits (the path may
        // be gone in one direction): the peer is there, that lane is not.
        assert_eq!(r.lanes(&at(12, 13, 3)), [MTU, SHORT, SHORT, SHORT]);
        assert_eq!(r.lanes(&at(14, 13, 3)), [MTU, SHORT, SHORT, SHORT]);
        assert_eq!(r.why(), Some(Why::Silent(1)));
        assert_eq!(r.tick(&at(14, 15, 4)), SHORT);
        assert_eq!((r.why(), r.state()), (None, all()));
    }

    /// What was sent again after its answer was on the way gets none, and
    /// needs none: nothing is sent again.
    #[test]
    fn a_subflow_with_nothing_on_its_way_waits_for_nothing() {
        let e = headers::Subflow {
            sent_ns: 12,
            heard_ns: 10,
            ..entry(true, true, 5, 0)
        };
        let mut s = sample(&[(1, 7, Some(e))]);
        s.sockets.as_mut().unwrap()[0].unacked = 0;
        let mut r = Run::new();
        for _ in 0..5 {
            assert_eq!(r.tick(&s), SHORT);
        }
        // The same where that is seen only after it counted as waiting, and
        // where another socket took the ports.
        for (acked, unacked) in [(7, 0), (0, 10)] {
            let mut r = Run::new();
            s.sockets.as_mut().unwrap()[0].unacked = 10;
            assert_eq!(r.tick(&s), SHORT);
            assert_eq!(r.tick(&s), MTU);
            let mut next = sample(&[(1, acked, Some(entry(true, true, 5, 0)))]);
            next.sockets.as_mut().unwrap()[0].unacked = unacked;
            assert_eq!(r.lanes(&next)[0], MTU);
            assert!(r.follow.peers[&PEER].lanes[0].silent.is_empty());
            r.now += HOLD_SILENT;
            assert_eq!(r.tick(&next), SHORT);
        }
    }

    /// A few bytes that wait on a full line that loses many (the control
    /// connection of a test, say) fit whole: nothing changes, however long
    /// they wait. It does as more waits than fits, or as something large left
    /// whole all the same.
    #[test]
    fn what_fits_whole_needs_no_room() {
        const FITS: u64 = MTU as u64 - 80;
        let at = |flight, whole_large| {
            let e = headers::Subflow {
                sent_ns: 12,
                heard_ns: 10,
                ..entry(true, true, 5, whole_large)
            };
            let mut s = sample(&[(1, 7, Some(e))]);
            s.sockets.as_mut().unwrap()[0].flight = flight;
            s
        };
        for more in [at(FITS + 1, 3), at(300, 4), at(u64::MAX, 3)] {
            let mut r = Run::new();
            for _ in 0..20 {
                assert_eq!(r.tick(&at(300, 3)), SHORT);
                assert_eq!(r.tick(&at(FITS, 3)), SHORT);
            }
            assert_eq!(r.state(), all());
            assert_eq!(r.tick(&more), MTU);
            assert_eq!(r.why(), Some(Why::Silent(1)));
        }
    }

    /// Two boxes with legs over four lanes, a second at a time, as the
    /// sockets and the tables of both show them.
    struct Line {
        ns: u64,
        /// By the lane, for the way from the first box to the second and
        /// back: nothing gets through.
        cut: [[bool; LANES]; 2],
        subflows: Vec<Both>,
    }

    /// A subflow at both boxes.
    struct Both {
        lane: u8,
        port: u16,
        ends: [End; 2],
    }

    #[derive(Clone, Copy, Default)]
    struct End {
        /// Data waits for it to send all the time.
        sends: bool,
        acked: u64,
        retrans: u32,
        entry: headers::Subflow,
    }

    impl Line {
        /// `legs` legs with a subflow on each lane: which box sends on which.
        fn new(legs: u16, sends: [[bool; LANES]; 2]) -> Self {
            let end = |sends| End {
                sends,
                entry: entry(true, true, 1, 0),
                ..End::default()
            };
            let of = |leg: u16| {
                (0u8..4).map(move |lane| Both {
                    lane,
                    port: 1000 + leg,
                    ends: [0, 1].map(|b: usize| end(sends[b][usize::from(lane)])),
                })
            };
            Self {
                ns: 0,
                cut: [[false; LANES]; 2],
                subflows: (0..legs).flat_map(of).collect(),
            }
        }

        fn step(&mut self) {
            self.ns += 1_000_000_000;
            for s in &mut self.subflows {
                let goes = [0, 1].map(|b: usize| !self.cut[b][usize::from(s.lane)]);
                let sends = s.ends.map(|e| e.sends);
                for (b, end) in s.ends.iter_mut().enumerate() {
                    let o = 1 - b;
                    let e = &mut end.entry;
                    let answered = sends[b] && goes[b] && goes[o];
                    if answered || sends[o] && goes[o] {
                        e.heard_ns = self.ns;
                    }
                    if answered {
                        end.acked += 1_000_000;
                        e.sent += 100;
                        e.sent_ns = self.ns - 1;
                    } else if sends[b] {
                        end.retrans += 1;
                        if e.unanswered() {
                            // (Whole now, after more than half a second.)
                            e.whole += 1;
                            e.whole_large += 1;
                        } else {
                            e.sent_ns = self.ns + 1;
                        }
                    }
                }
            }
        }

        /// What box `b` reads.
        fn sample(&self, b: usize) -> Sample {
            let of = |s: &Both| {
                let e = &s.ends[b];
                let socket = Subflow {
                    lane: s.lane,
                    ports: (s.port, relay::PORT_FIRST + u16::from(s.lane)),
                    unacked: if e.sends { 10 } else { 0 },
                    retrans: e.retrans,
                    ..socket(s.port, e.acked)
                };
                (socket, e.entry)
            };
            let both: Vec<_> = self.subflows.iter().map(of).collect();
            Sample {
                table: Some(both.iter().map(|(s, e)| (key(s), *e)).collect()),
                sockets: Some(both.into_iter().map(|(s, _)| s).collect()),
            }
        }

        /// A second passes: the MTU of each lane at both boxes.
        fn tick(&mut self, boxes: &mut [Run; 2]) -> [relay::LegMtus; 2] {
            self.step();
            let samples = [self.sample(0), self.sample(1)];
            let [a, b] = boxes;
            [a.lanes(&samples[0]), b.lanes(&samples[1])]
        }

        /// So many seconds with the same MTUs at both boxes.
        fn stays(&mut self, boxes: &mut [Run; 2], ticks: u32, want: [relay::LegMtus; 2]) {
            for n in 0..ticks {
                assert_eq!(self.tick(boxes), want, "tick {n}");
            }
        }
    }

    const EVERY: [bool; LANES] = [true; LANES];
    const NONE: [bool; LANES] = [false; LANES];
    /// The last lane.
    const LAST: [bool; LANES] = [false, false, false, true];
    const WHOLE_LAST: relay::LegMtus = [SHORT, SHORT, SHORT, MTU];

    fn boxes() -> [Run; 2] {
        [Run::new(), Run::new()]
    }

    /// A lane that is out takes the room from its own subflows only, from the
    /// second tick after it (one shows that data waits, the next that it
    /// still does) until the first after it is back: whatever direction is
    /// gone, at the box that sends; the other one sends nothing that waits.
    #[test]
    fn a_lane_that_is_out_leaves_the_others_as_they_are() {
        for cut in [[LAST, NONE], [NONE, LAST], [LAST, LAST]] {
            let mut line = Line::new(3, [EVERY, NONE]);
            let mut r = boxes();
            line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
            line.cut = cut;
            line.stays(&mut r, 1, [[SHORT; LANES]; 2]);
            line.stays(&mut r, 40, [WHOLE_LAST, [SHORT; LANES]]);
            let out = "lane 4: 3 subflows got no answer for a second";
            assert_eq!(
                r[0].state(),
                State {
                    short: true,
                    why: Some(out.into()),
                    lanes: [true, true, true, false],
                }
            );
            assert_eq!(r[1].state(), all());
            line.cut = [NONE, NONE];
            line.stays(&mut r, 60, [[SHORT; LANES]; 2]);
            assert_eq!(r[0].state(), all());
        }
    }

    /// Where both send, the box whose data still arrives hears nothing on the
    /// lane any more; the other hears the peer's data there, so what it
    /// sends again goes without the option and needs no room.
    #[test]
    fn a_lane_gone_in_one_direction_with_data_both_ways() {
        let mut line = Line::new(2, [EVERY, EVERY]);
        let mut r = boxes();
        line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
        line.cut = [LAST, NONE];
        line.stays(&mut r, 1, [[SHORT; LANES]; 2]);
        line.stays(&mut r, 40, [[SHORT; LANES], WHOLE_LAST]);
        assert_eq!(r[0].state(), all());
        line.cut = [NONE, NONE];
        line.stays(&mut r, 10, [[SHORT; LANES]; 2]);
        // In both directions both hear nothing there.
        line.cut = [LAST, LAST];
        line.stays(&mut r, 1, [[SHORT; LANES]; 2]);
        line.stays(&mut r, 10, [WHOLE_LAST, WHOLE_LAST]);
    }

    /// Lanes without data stay too where another one shows that the peer is
    /// there.
    #[test]
    fn lanes_without_data_stay_while_the_peer_is_heard() {
        let mut line = Line::new(2, [[true, false, false, true], NONE]);
        let mut r = boxes();
        line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
        line.cut = [LAST, NONE];
        line.stays(&mut r, 1, [[SHORT; LANES]; 2]);
        line.stays(&mut r, 10, [WHOLE_LAST, [SHORT; LANES]]);
    }

    /// The whole peer is gone (it restarts, or lost its power): no lane may
    /// keep what only its programs could take, those without data neither.
    /// Its new legs decide what holds then.
    #[test]
    fn a_peer_that_is_gone_takes_the_mtu_from_every_lane() {
        for sends in [EVERY, LAST] {
            let start = || {
                let mut line = Line::new(2, [sends, NONE]);
                let mut r = boxes();
                line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
                line.cut = [EVERY, EVERY];
                line.step();
                assert_eq!(r[0].tick(&line.sample(0)), SHORT);
                for _ in 0..20 {
                    line.step();
                    assert_eq!(r[0].tick(&line.sample(0)), MTU);
                }
                assert!(!r[0].state().short);
                (line, r)
            };
            // The path was gone, not the peer: back on the lanes that
            // carry data with that, on the others as it is heard.
            let (mut line, mut r) = start();
            line.cut = [NONE, NONE];
            line.step();
            assert_eq!(r[0].tick(&line.sample(0)), SHORT);
            // It started anew: its kernel knows no leg of before, the new
            // ones are known to both boxes' programs from their first packet.
            let (_, mut r) = start();
            assert_eq!(r[0].tick(&sample(&[])), MTU);
            assert_eq!(r[0].why(), Some(Why::NoSubflow));
            let mut line = Line::new(2, [EVERY, NONE]);
            line.ns = 60_000_000_000;
            line.step();
            let last = r[0].lanes(&line.sample(0))[3];
            assert_eq!(last, MTU, "nothing acknowledged yet");
            line.step();
            assert_eq!(r[0].tick(&line.sample(0)), SHORT);
            // The same, but it does not restore any more.
            let (_, mut r) = start();
            assert_eq!(r[0].tick(&sample(&[])), MTU);
            let mut line = Line::new(2, [EVERY, NONE]);
            line.ns = 60_000_000_000;
            for s in &mut line.subflows {
                s.ends[0].entry.peer = false;
            }
            for _ in 0..90 {
                line.step();
                assert_eq!(r[0].tick(&line.sample(0)), MTU);
                assert_eq!(r[0].why(), Some(Why::Whole(8)));
            }
        }
    }

    /// The peer says itself that it does not restore any more (its packets
    /// have no stamp): on all lanes at once, though one was out.
    #[test]
    fn a_peer_that_stops_to_restore_takes_the_mtu_from_every_lane() {
        let mut line = Line::new(1, [EVERY, NONE]);
        let mut r = boxes();
        line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
        line.cut = [LAST, NONE];
        line.stays(&mut r, 1, [[SHORT; LANES]; 2]);
        line.stays(&mut r, 5, [WHOLE_LAST, [SHORT; LANES]]);
        line.subflows[1].ends[0].entry.peer = false;
        line.step();
        assert_eq!(r[0].tick(&line.sample(0)), MTU);
        assert_eq!(r[0].why(), Some(Why::Whole(1)));
        // The lane that was out does not come back alone after that.
        line.cut = [NONE, NONE];
        line.subflows[1].ends[0].entry.peer = true;
        line.step();
        assert_eq!(r[0].tick(&line.sample(0)), MTU);
    }

    /// A lane that comes and goes: at once after the first time, then only
    /// after a while; the status says that it carries data with the option.
    #[test]
    fn a_lane_that_comes_and_goes_waits() {
        let mut line = Line::new(1, [EVERY, NONE]);
        let mut r = boxes();
        line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
        let out = [WHOLE_LAST, [SHORT; LANES]];
        let again = |line: &mut Line, r: &mut [Run; 2]| {
            line.cut = [LAST, NONE];
            line.stays(r, 1, [[SHORT; LANES]; 2]);
            line.stays(r, 4, out);
            line.cut = [NONE, NONE];
        };
        again(&mut line, &mut r);
        line.stays(&mut r, 10, [[SHORT; LANES]; 2]);
        again(&mut line, &mut r);
        // (Of the 30 s since it fell, 3 are over.)
        line.stays(&mut r, 26, out);
        assert_eq!(
            r[0].state(),
            State {
                short: false,
                why: Some(format!("lane 4: {}", Why::Again)),
                lanes: [true, true, true, false],
            }
        );
        line.stays(&mut r, 31, [[SHORT; LANES]; 2]);
        again(&mut line, &mut r);
        line.stays(&mut r, 10, [[SHORT; LANES]; 2]);
    }

    /// A lane whose subflows are gone comes back after a while, or with the
    /// first data of a new one there.
    #[test]
    fn a_lane_without_its_subflows_comes_back() {
        for joins in [false, true] {
            let mut line = Line::new(1, [EVERY, NONE]);
            let mut r = boxes();
            line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
            line.cut = [LAST, NONE];
            line.stays(&mut r, 1, [[SHORT; LANES]; 2]);
            line.stays(&mut r, 5, [WHOLE_LAST, [SHORT; LANES]]);
            let lane = line.subflows.pop().unwrap();
            line.stays(&mut r, 5, [WHOLE_LAST, [SHORT; LANES]]);
            assert_eq!(r[0].state().why, None, "no subflow there");
            if joins {
                line.cut = [NONE, NONE];
                line.subflows.push(Both { port: 2000, ..lane });
                line.stays(&mut r, 1, [WHOLE_LAST, [SHORT; LANES]]);
                line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
            } else {
                line.stays(&mut r, 20, [WHOLE_LAST, [SHORT; LANES]]);
                line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
            }
        }
    }

    /// Many legs with data for a lane that is out: what each sends again
    /// whole is no sign of programs that do not work.
    #[test]
    fn what_waits_on_a_lane_that_is_out_does_not_count_as_large() {
        let mut line = Line::new(100, [EVERY, NONE]);
        let mut r = boxes();
        line.stays(&mut r, 5, [[SHORT; LANES]; 2]);
        for _ in 0..3 {
            line.cut = [LAST, NONE];
            // (Whole already before the tick that sees that it waits.)
            for s in line.subflows.iter_mut().filter(|s| s.lane == 3) {
                s.ends[0].entry.whole_large += 1;
                s.ends[0].retrans += 1;
            }
            line.stays(&mut r, 1, [[SHORT; LANES]; 2]);
            line.stays(&mut r, 2, [WHOLE_LAST, [SHORT; LANES]]);
            line.cut = [NONE, NONE];
            line.stays(&mut r, 40, [[SHORT; LANES]; 2]);
        }
        // Whole blocks of a subflow count but for a few, whatever it sent
        // again.
        let e = &mut line.subflows[0].ends[0];
        e.entry.whole_large += LARGE_AGAIN + LARGE_MAX + 1;
        e.retrans += 100;
        line.step();
        assert_eq!(r[0].tick(&line.sample(0)), MTU);
        assert_eq!(r[0].why(), Some(Why::Large));
        assert!(!r[0].state().short);
    }

    #[test]
    fn large_packets_that_leave_whole_take_the_mtu_away_for_long() {
        let e = |large| Some(entry(true, true, 5, large));
        let mut r = Run::new();
        assert_eq!(r.tick(&sample(&[(1, 0, e(500))])), SHORT);
        assert_eq!(r.tick(&sample(&[(1, 0, e(500 + LARGE_MAX))])), SHORT);
        assert_eq!(r.tick(&sample(&[(1, 0, e(501 + 2 * LARGE_MAX))])), MTU);
        assert_eq!(r.why(), Some(Why::Large));
        r.now += HOLD * 2;
        assert_eq!(r.tick(&sample(&[(1, 0, e(501 + 2 * LARGE_MAX))])), MTU);
        assert_eq!(r.why(), Some(Why::Large));
        r.now += HOLD_LARGE;
        assert_eq!(r.tick(&sample(&[(1, 0, e(501 + 2 * LARGE_MAX))])), SHORT);
    }

    /// Legs from before the programs are dialed anew, less and less often.
    #[test]
    fn legs_from_before_the_programs_are_renewed() {
        let mut r = Run::new();
        let s = sample(&[(1, 0, None), (2, 0, Some(entry(true, true, 1, 0)))]);
        let mut at = Vec::new();
        for tick in 0..60 {
            r.tick(&s);
            let stale = r.follow.stale(r.now, &s);
            if let Some(ports) = stale.get(&PEER) {
                assert_eq!(
                    ports.iter().copied().collect::<Vec<_>>(),
                    [(1, relay::PORT_FIRST)]
                );
                at.push(tick);
            }
        }
        // (At once where one goes short: the peer restores.)
        assert_eq!(at, [0, 12, 36]);
        let whole = sample(&[(1, 0, None), (2, 0, Some(entry(true, false, 1, 0)))]);
        let mut r = Run::new();
        let mut at = Vec::new();
        for tick in 0..60 {
            let s = if tick < 50 { &whole } else { &s };
            r.tick(s);
            if !r.follow.stale(r.now, s).is_empty() {
                at.push(tick);
            }
        }
        assert_eq!(at, [3, 15, 39, 50]);
        // Nothing while the programs are not in place.
        let mut r = Run::new();
        r.placed = false;
        for _ in 0..60 {
            r.tick(&s);
            assert!(r.follow.stale(r.now, &s).is_empty());
        }
    }

    /// The path gets smaller: what a subflow sends next is fragmented, and
    /// a fragment keeps the option. The plain MTU first, then the larger
    /// one; the legs that count with the old one are dialed anew at once.
    #[test]
    fn a_smaller_path_gets_the_plain_mtu_first() {
        const LESS: u16 = 1432;
        let short = relay::leg_mtu_short(LESS);
        let mut s = sample(&[
            (1, 0, Some(entry(true, true, 10, 0))),
            (2, 0, Some(entry(true, true, 10, 0))),
        ]);
        s.sockets.as_mut().unwrap()[1].pmtu = short.into();
        let mut r = Run::new();
        assert_eq!(r.tick(&s), SHORT);
        assert!(r.follow.stale(r.now, &s).is_empty());
        r.mtu = LESS;
        assert_eq!(r.tick(&s), LESS);
        assert_eq!(r.why(), Some(Why::Smaller));
        let old: BTreeSet<_> = [(1, relay::PORT_FIRST)].into();
        assert_eq!(r.follow.stale(r.now, &s), [(PEER, old)].into());
        assert_eq!(r.tick(&s), LESS);
        assert!(r.follow.stale(r.now, &s).is_empty(), "not at every tick");
        r.now += HOLD;
        assert_eq!(r.tick(&s), short);
        assert_eq!(r.why(), None);
        // Larger again: nothing is too large for it.
        r.mtu = MTU;
        assert_eq!(r.tick(&s), SHORT);
        // While the MTU is the plain one anyway, it stays so for as long.
        let mut r = Run::new();
        assert_eq!(r.tick(&sample(&[])), MTU);
        r.mtu = LESS;
        assert_eq!(r.tick(&s), LESS);
        assert_eq!(r.tick(&s), LESS);
        r.now += HOLD;
        assert_eq!(r.tick(&s), short);
    }

    #[test]
    fn entries_without_a_socket_go_at_the_second_sweep() {
        let mut f = Follow::default();
        let s = sample(&[
            (1, 0, Some(entry(true, true, 1, 0))),
            (2, 0, Some(entry(true, true, 1, 0))),
        ]);
        let table = s.table.as_ref();
        let one: BTreeSet<_> = [(PEER, 1, relay::PORT_FIRST)].into();
        let now = Instant::now();
        assert!(f.sweep(now, table, || Ok(one.clone())).is_empty());
        // (Not due yet; not read.)
        let soon = now + Duration::from_secs(1);
        assert!(f.sweep(soon, table, || panic!("not due")).is_empty());
        let later = now + SWEEP_EVERY;
        let gone = f.sweep(later, table, || Ok(one.clone()));
        assert_eq!(gone.iter().map(|k| k.local).collect::<Vec<_>>(), [2]);
    }
}
