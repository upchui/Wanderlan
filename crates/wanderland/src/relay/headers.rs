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
//!   option on the way out. So the route to a peer has the larger MTU only
//!   while everything is in place here, and every established subflow to the
//!   peer is known to both boxes' programs (the peer's stamps say so in
//!   every packet, the table of the programs shows it): looked at in every
//!   tick, back at the first that does not hold. Three things bound what a
//!   tick may miss: the programs lower the MSS of a SYN without a stamp; a
//!   subflow whose programs count nothing while its socket sends is not
//!   taken as one of them (the programs are gone), nor is one whose data
//!   gets no answer (those of the peer may be gone: what is sent again goes
//!   whole, and has to fit); and large packets that leave whole all the
//!   same take the larger MTU away for [`HOLD_LARGE`].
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

/// After the larger MTU was taken away, it does not come back before this.
const HOLD: Duration = Duration::from_secs(5);
/// The same after a subflow without an answer (a line with many losses has
/// such too).
const HOLD_SILENT: Duration = Duration::from_secs(30);
/// The same after large packets left whole.
const HOLD_LARGE: Duration = Duration::from_secs(600);
/// So many large blocks that leave whole within a tick are too many. (One
/// or two may: a packet sent again after a long silence.)
const LARGE_MAX: u64 = 16;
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
            Self::Large => f.write_str("large packets left with it, tried again in a while"),
            Self::Smaller => f.write_str("the path just got smaller"),
            Self::Table => f.write_str("the table of the programs cannot be read"),
        }
    }
}

/// What a socket and its entry had moved at the last tick: the bytes
/// acknowledged, the packets the programs counted.
type Moved = (u64, u64);

/// A peer.
#[derive(Debug, Default)]
struct Peer {
    /// Its routes have the larger MTU.
    raised: bool,
    /// The MTU without that, as asked for at the last tick.
    mtu: Option<u16>,
    /// Not before this.
    hold: Option<Instant>,
    /// The last hold is one of [`HOLD_LARGE`].
    large: bool,
    /// The MSS the programs lower a SYN without a stamp to, as set.
    mss: Option<u16>,
    /// What moved until the last tick, by the ports of the subflow.
    moved: BTreeMap<(u16, u16), Moved>,
    /// The subflows whose data had no answer at the last tick, with when it
    /// was sent.
    waits: BTreeMap<(u16, u16), u64>,
    /// The large blocks that left whole until the last tick.
    whole_large: u64,
    /// Why not, as the status shows it.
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
    /// Those whose data waits for an answer since before the last tick.
    silent: usize,
    /// The large blocks that left whole since the last tick.
    large: u64,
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

    /// One tick: the MTU of the routes to each of `asked`. `in_place`: the
    /// peers for whom everything is in the kernel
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
    ) -> BTreeMap<Ipv4Addr, u16> {
        self.peers.retain(|p, _| asked.contains_key(p));
        let mut out = BTreeMap::new();
        for (peer, want) in asked {
            let p = self.peers.entry(*peer).or_default();
            let found = p.look(*peer, sample);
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
                (_, _, Some(f)) if f.silent > 0 => Some(Why::Silent(f.silent)),
                (_, _, Some(f)) if p.raised && f.large > LARGE_MAX => Some(Why::Large),
                _ => None,
            };
            if p.raised
                && let Some(why) = &why
            {
                // (A peer without a leg now keeps nothing that could be too
                // large: no reason to wait, nor to say so.)
                p.raised = false;
                p.large = *why == Why::Large;
                if p.large {
                    p.hold = Some(now + HOLD_LARGE);
                    warn!(
                        "Lane relay: large packets to {peer} left with their MPTCP option though both boxes take them without: the legs' MTU back to {} for {} min",
                        want.mtu,
                        HOLD_LARGE.as_secs() / 60
                    );
                } else if *why != Why::NoSubflow {
                    let silent = matches!(why, Why::Silent(_));
                    p.hold = Some(now + if silent { HOLD_SILENT } else { HOLD });
                    info!(
                        "Lane relay: the legs' MTU to {peer} back to {}: {why}",
                        want.mtu
                    );
                }
            }
            if smaller {
                p.hold = p.hold.max(Some(now + HOLD));
            }
            if why.is_none() && p.hold.is_some_and(|until| until > now) {
                why = Some(if p.large { Why::Large } else { Why::NotInPlace });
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
            let raised = relay::leg_mtu_short(want.mtu);
            if why.is_none() && !p.raised {
                p.raised = true;
                info!(
                    "Lane relay: the packets of the legs to {peer} go without the MPTCP option both ways: MTU {raised} (with it {})",
                    want.mtu
                );
            }
            out.insert(*peer, if p.raised { raised } else { want.mtu });
            p.why = why;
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

    /// Whether the legs to `peer` go without the option both ways, else why
    /// not (`None`: the peer is not one of the relay's).
    pub fn state(&self, peer: Ipv4Addr) -> Option<Result<(), Why>> {
        let p = self.peers.get(&peer)?;
        Some(match (&p.why, p.raised) {
            (None, true) => Ok(()),
            (Some(why), _) => Err(why.clone()),
            (None, false) => Err(Why::NotInPlace),
        })
    }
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

impl Peer {
    /// What `sample` says of `peer` (`None`: it was not read).
    fn look(&mut self, peer: Ipv4Addr, sample: &Sample) -> Option<Found> {
        let (Some(sockets), Some(table)) = (&sample.sockets, &sample.table) else {
            self.moved.clear();
            self.waits.clear();
            return None;
        };
        let mut found = Found::default();
        let mut moved = BTreeMap::new();
        let mut waits = BTreeMap::new();
        for s in sockets.iter().filter(|s| s.peer == peer) {
            found.all += 1;
            found.whole += usize::from(!goes_short(table, s));
            if let Some(e) = table.get(&key(s)) {
                let counted = e
                    .sent
                    .wrapping_add(e.whole)
                    .wrapping_add(e.acks)
                    .wrapping_add(e.restored)
                    .wrapping_add(e.restored_acks);
                if let Some((acked, before)) = self.moved.get(&s.ports)
                    && s.acked.saturating_sub(*acked) >= MOVED
                    && counted == *before
                {
                    found.unseen += 1;
                }
                moved.insert(s.ports, (s.acked, counted));
                if e.unanswered() {
                    found.silent += usize::from(self.waits.get(&s.ports) == Some(&e.sent_ns));
                    waits.insert(s.ports, e.sent_ns);
                }
            }
        }
        self.moved = moved;
        self.waits = waits;
        let large = table
            .iter()
            .filter(|(k, _)| k.peer == peer)
            .map(|(_, e)| e.whole_large)
            .fold(0u64, u64::wrapping_add);
        // (Less than before: entries went.)
        found.large = large.saturating_sub(self.whole_large);
        self.whole_large = large;
        Some(found)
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

        /// The MTU a tick a second later gives.
        fn tick(&mut self, s: &Sample) -> u16 {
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

        fn why(&self) -> Option<Why> {
            self.follow.state(PEER).and_then(Result::err)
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
        assert_eq!((r.why(), r.follow.state(PEER)), (None, Some(Ok(()))));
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
    /// has to fit.
    #[test]
    fn a_subflow_without_an_answer_takes_the_mtu_away() {
        let at = |sent_ns, heard_ns| {
            let e = headers::Subflow {
                sent_ns,
                heard_ns,
                ..entry(true, true, 5, 0)
            };
            sample(&[(1, 0, Some(e))])
        };
        let mut r = Run::new();
        assert_eq!(r.tick(&at(5, 3)), SHORT);
        assert_eq!(r.tick(&at(9, 8)), SHORT, "other data");
        assert_eq!(r.tick(&at(9, 10)), SHORT, "answered");
        assert_eq!(r.tick(&at(12, 10)), SHORT);
        assert_eq!(r.tick(&at(12, 10)), MTU);
        assert_eq!(r.why(), Some(Why::Silent(1)));
        r.now += HOLD * 2;
        assert_eq!(r.tick(&at(12, 13)), MTU);
        r.now += HOLD_SILENT;
        assert_eq!(r.tick(&at(12, 13)), SHORT);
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
