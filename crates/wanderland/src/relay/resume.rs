//! The legs go on as soon as the path is back after a short outage.
//!
//! An outage of the internet connection of one of the boxes takes all four
//! subflows of a leg at once. Each waits for its retransmission timer then,
//! which doubles with every try: after 3 s without the path the next try is
//! up to 4 s away, and the transfer stood for 3 to 11 s on a real line whose
//! outages were of about 3 s. (MPTCP does not help: it gives nothing to a
//! subflow that itself has data on its way, and all have.)
//!
//! While legs are busy the daemon probes the peer five times a second
//! ([`super::cap`] wants that anyway). So it knows within a fifth of a
//! second, and a round trip, that the path carries packets again
//! ([`Paths::answered`]): a probe was answered after all those sent in the
//! [`SILENT`] before it were not. Then every subflow to the peer that waits
//! with a doubled timer tries again as if it had not doubled
//! ([`wanderlan_core::sys::resume`]): at once, as its plain timer (200 to
//! 300 ms) ran out long ago. For [`AGAIN`] after that each further answer
//! looks once more, for a try that was lost.
//!
//! On a path that is congested and not gone nothing changes: there, some of
//! the probes come through. Random loss takes three of them in a row very
//! rarely, and what follows then is one segment per waiting subflow, none
//! sooner than its plain timer lets it.
//!
//! # One lane of several
//!
//! Where only one lane is gone, the probes go on over another and say
//! nothing of it, and the connections go on over the other lanes. The
//! subflows on it wait for their timers, up to two minutes after the lane is
//! back, and it carries nothing for as long (nor has the room of its packets,
//! [`super::headers`]). Nothing but such a subflow can tell that it is back:
//! so once a second one of them tries, the one that waited longest
//! ([`Lanes`]), one segment on a lane that carries nothing. As soon as the
//! peer acknowledges data there, all that wait on it try again.
//!
//! What makes them try again is a message of the box to itself, which a
//! firewall of the box may drop. Then they wait for their timers, as without
//! all this: the kernel does not count the messages as taken
//! ([`wanderlan_core::sys::resume::taken`]), the log says so once, and the
//! outage does not count in the status ([`Outages`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use wanderlan_core::sys::resume::Resume;

use super::subflows::Subflow;

/// The path was gone where the probes sent in this time before one that was
/// answered were not: three in a row (one every 200 ms). A shorter outage
/// leaves a subflow at its first doubling, half a second at most.
pub const SILENT: Duration = Duration::from_millis(500);
/// How long after the path is back each answer looks for subflows that wait.
pub const AGAIN: Duration = Duration::from_secs(1);
/// Probes further apart than this had a pause between them (nobody to
/// probe): what was asked before it says nothing of the path now.
const PAUSE: Duration = Duration::from_secs(1);
/// The probes without an answer kept per peer (a minute of them; of more the
/// oldest stays, which tells how long the path was gone).
const ASKED_MAX: usize = 300;
/// How long after the messages the kernel surely has them.
pub const HEARD_AFTER: Duration = Duration::from_millis(50);
/// The log tells of the outages of the path to a peer this often at most
/// (the others at debug): a path that loses a third of its packets looks
/// gone now and then.
const TELL: Duration = Duration::from_secs(60);
/// A leg backlogged this long in a tick (of a second) is busy: its peer is
/// probed.
const BUSY: Duration = Duration::from_millis(100);

/// What the probes tell of the path to one peer.
#[derive(Debug, Default)]
struct Path {
    /// When the probes were sent that are not answered, nor any after them,
    /// the oldest first.
    asked: VecDeque<Instant>,
    /// Until when it is just back.
    back: Option<Instant>,
}

/// What an answer says of the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    /// Nothing new.
    Goes,
    /// It is back, after the probes of this long went unanswered.
    Back(Duration),
    /// It came back within [`AGAIN`].
    JustBack,
}

/// The paths to the peers whose legs are busy.
#[derive(Debug, Default)]
pub struct Paths {
    /// The peers to probe: with a busy leg or a subflow that waits.
    watched: BTreeSet<Ipv4Addr>,
    paths: BTreeMap<Ipv4Addr, Path>,
    /// By split: how long its leg was backlogged in all at the last tick
    /// (ns).
    backlog: BTreeMap<u64, u64>,
}

impl Paths {
    /// After a tick: the splits that run (id, peer, backlog in all in ns)
    /// and the peers with a subflow that waits with a doubled timer.
    pub fn tick(
        &mut self,
        legs: impl Iterator<Item = (u64, Ipv4Addr, u64)>,
        waiting: BTreeSet<Ipv4Addr>,
    ) {
        let busy = u64::try_from(BUSY.as_nanos()).unwrap_or(u64::MAX);
        let before = std::mem::take(&mut self.backlog);
        self.watched = waiting;
        for (id, peer, ns) in legs {
            let was = before.get(&id).copied().unwrap_or(0);
            if ns.saturating_sub(was) >= busy {
                self.watched.insert(peer);
            }
            self.backlog.insert(id, ns);
        }
    }

    /// The peers to probe now.
    pub fn watched(&self) -> impl Iterator<Item = Ipv4Addr> {
        self.watched.iter().copied()
    }

    /// The peers probed now (`probed`): a probe to each is sent. Those not
    /// among them are forgotten, and what was asked before a [`PAUSE`] (a
    /// pause says nothing of the path).
    pub fn asked(&mut self, now: Instant, probed: &BTreeSet<Ipv4Addr>) {
        self.paths.retain(|peer, _| probed.contains(peer));
        for peer in probed {
            let p = self.paths.entry(*peer).or_default();
            if p.asked
                .back()
                .is_some_and(|last| now.duration_since(*last) > PAUSE)
            {
                p.asked.clear();
            }
            if p.asked.len() >= ASKED_MAX {
                p.asked.remove(1);
            }
            p.asked.push_back(now);
        }
    }

    /// The probe of `peer` sent at `sent` was answered, now.
    pub fn answered(&mut self, now: Instant, peer: Ipv4Addr, sent: Instant) -> Answer {
        let Some(p) = self.paths.get_mut(&peer) else {
            return Answer::Goes;
        };
        // (Those sent before it are lost, or late by more than it.)
        let first = p.asked.front().copied().filter(|a| *a < sent);
        while p.asked.front().is_some_and(|a| *a <= sent) {
            p.asked.pop_front();
        }
        let gone = first.map_or(Duration::ZERO, |f| sent.saturating_duration_since(f));
        if gone >= SILENT {
            p.back = Some(now + AGAIN);
            return Answer::Back(gone);
        }
        if p.back.is_some_and(|until| now < until) {
            return Answer::JustBack;
        }
        p.back = None;
        Answer::Goes
    }
}

/// A subflow of a lane that is gone doubled its timer this often: it waits
/// for longer than half a second.
const GONE: u8 = 2;

/// A lane that carries nothing while others do.
#[derive(Debug, Clone, Copy)]
struct Out {
    since: Instant,
    /// It carried again at the last tick.
    back: bool,
}

/// The subflows of one lane to try again after a tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retry {
    pub peer: Ipv4Addr,
    pub lane: u8,
    /// The lane is just back, after so long.
    pub back: Option<Duration>,
    pub subflows: Vec<Subflow>,
}

/// The lanes that are gone while others to the same peer are not.
#[derive(Debug, Default)]
pub struct Lanes {
    out: BTreeMap<(Ipv4Addr, u8), Out>,
    /// The bytes acknowledged of each subflow at the last tick.
    acked: BTreeMap<(Ipv4Addr, (u16, u16)), u64>,
}

impl Lanes {
    /// After a tick with the subflows `sample`: those to try again now. Of a
    /// lane that is out one, of one just back every one that waits, once
    /// more at the next tick.
    pub fn tick(&mut self, now: Instant, sample: &[Subflow]) -> Vec<Retry> {
        let mut carried: BTreeSet<(Ipv4Addr, u8)> = BTreeSet::new();
        let mut waiting: BTreeMap<(Ipv4Addr, u8), Vec<Subflow>> = BTreeMap::new();
        let mut acked = BTreeMap::new();
        for s in sample {
            let key = (s.peer, s.ports);
            if self.acked.get(&key).is_some_and(|before| s.acked > *before) {
                carried.insert((s.peer, s.lane));
            }
            acked.insert(key, s.acked);
            if s.doublings > 0 {
                waiting.entry((s.peer, s.lane)).or_default().push(*s);
            }
        }
        self.acked = acked;
        self.out.retain(|lane, _| waiting.contains_key(lane));
        let mut tries = Vec::new();
        for ((peer, lane), mut subflows) in waiting {
            let at = (peer, lane);
            let carries = carried.contains(&at);
            let mut back = None;
            match self.out.get(&at).copied() {
                // (Once more: a try may have been lost.)
                Some(out) if out.back => {
                    self.out.remove(&at);
                }
                Some(out) if carries => {
                    self.out.insert(at, Out { back: true, ..out });
                    back = Some(now.saturating_duration_since(out.since));
                }
                None if carries => continue,
                out => {
                    let others = carried.iter().any(|(p, l)| *p == peer && *l != lane);
                    let gone = subflows.iter().any(|s| s.doublings >= GONE);
                    if out.is_none() {
                        if !gone || !others {
                            continue;
                        }
                        let since = now;
                        self.out.insert(at, Out { since, back: false });
                    }
                    // (One that tried has the fewest doublings again: each
                    // has its turn.)
                    subflows.sort_by_key(|s| std::cmp::Reverse(s.doublings));
                    subflows.truncate(1);
                }
            }
            tries.push(Retry {
                peer,
                lane,
                back,
                subflows,
            });
        }
        tries
    }
}

/// What the resume did to the subflows to one peer since the start.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Outages {
    /// The outages after which waiting subflows went on at once.
    pub count: u64,
    /// How long the last of them took.
    pub last: Duration,
    /// When the log told of one last.
    told: Option<Instant>,
}

impl Outages {
    /// After an outage of `gone` the waiting subflows went on, now: whether
    /// the log tells of it.
    pub fn over(&mut self, now: Instant, gone: Duration) -> bool {
        self.count += 1;
        self.last = gone;
        let tell = self
            .told
            .is_none_or(|told| now.saturating_duration_since(told) >= TELL);
        if tell {
            self.told = Some(now);
        }
        tell
    }
}

/// The subflows that were made to try again as the path came back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tried {
    pub peer: Ipv4Addr,
    /// How long the path was gone.
    pub gone: Duration,
    /// How many subflows.
    pub subflows: usize,
    /// What the kernel had taken before
    /// ([`wanderlan_core::sys::resume::taken`]).
    pub before: Option<u64>,
}

impl Tried {
    /// Whether the kernel took a message since, where it has taken `now` in
    /// all by then (where that is not to be read: it did).
    pub fn heard(&self, now: Option<u64>) -> bool {
        match (self.before, now) {
            (Some(before), Some(now)) => now > before,
            _ => true,
        }
    }
}

/// The peers with a subflow of `sample` that waits with a doubled timer.
pub fn waiting(sample: &[Subflow]) -> BTreeSet<Ipv4Addr> {
    sample
        .iter()
        .filter(|s| s.doublings > 0)
        .map(|s| s.peer)
        .collect()
}

/// The subflows from `own` to `peer` in `sample` that wait with a doubled
/// timer try again: how many. An error where the kernel refuses, or a
/// firewall (`PermissionDenied`).
pub fn resume(
    kernel: &Resume,
    own: Ipv4Addr,
    peer: Ipv4Addr,
    sample: &[Subflow],
) -> std::io::Result<usize> {
    let mut n = 0;
    for s in sample.iter().filter(|s| s.peer == peer && s.doublings > 0) {
        let (from, to) = (
            SocketAddrV4::new(own, s.ports.0),
            SocketAddrV4::new(peer, s.ports.1),
        );
        n += usize::from(kernel.resume(from, to, s.doublings)?);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 2);
    const OTHER: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 3);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// Probes every 200 ms from 0 to `until`, answered after `rtt` where
    /// `there` says so of the time they were sent: what each answer said
    /// (by the time the probe was sent, in ms).
    fn run(until: u64, rtt: u64, there: impl Fn(u64) -> bool) -> Vec<(u64, Answer)> {
        let t0 = Instant::now();
        let mut p = Paths::default();
        let peers = BTreeSet::from([PEER]);
        let mut out = Vec::new();
        for t in 0..until {
            if t >= rtt && (t - rtt).is_multiple_of(200) && there(t - rtt) {
                let a = p.answered(t0 + ms(t), PEER, t0 + ms(t - rtt));
                if a != Answer::Goes {
                    out.push((t - rtt, a));
                }
            }
            if t.is_multiple_of(200) {
                p.asked(t0 + ms(t), &peers);
            }
        }
        out
    }

    #[test]
    fn a_path_is_back_with_the_first_answer_after_an_outage() {
        // Gone from 1 s to 4 s: the probes of 1.0 to 3.8 s.
        let gone = |t| !(1000..4000).contains(&t);
        for rtt in [20, 60, 450] {
            let got = run(7000, rtt, gone);
            assert_eq!(got[0], (4000, Answer::Back(ms(3000))), "{rtt}");
            // (Each answer of the second after it looks again.)
            assert!(got[1..].iter().all(|(_, a)| *a == Answer::JustBack));
            assert_eq!(got.len(), 5, "{rtt}: {got:?}");
        }
    }

    #[test]
    fn lost_probes_here_and_there_are_no_outage() {
        assert_eq!(run(20_000, 60, |_| true), vec![]);
        // (Every other one, two of three.)
        assert_eq!(run(20_000, 60, |t| t.is_multiple_of(400)), vec![]);
        assert_eq!(run(20_000, 60, |t| t.is_multiple_of(600)), vec![]);
        // (A round trip longer than an outage is none.)
        assert_eq!(run(20_000, 900, |_| true), vec![]);
    }

    #[test]
    fn a_pause_of_the_probes_is_no_outage() {
        let t0 = Instant::now();
        let mut p = Paths::default();
        let peers = BTreeSet::from([PEER]);
        p.asked(t0, &peers);
        // (Nobody to probe for 5 s.)
        p.asked(t0 + ms(200), &BTreeSet::new());
        p.asked(t0 + ms(5000), &peers);
        assert_eq!(p.answered(t0 + ms(5050), PEER, t0 + ms(5000)), Answer::Goes);
        // An answer of a peer no longer probed.
        assert_eq!(p.answered(t0 + ms(5050), OTHER, t0), Answer::Goes);
        // The same where nothing was asked for anybody meanwhile, and the
        // last probe before was lost.
        p.asked(t0 + ms(5200), &peers);
        p.asked(t0 + ms(9000), &peers);
        assert_eq!(p.answered(t0 + ms(9050), PEER, t0 + ms(9000)), Answer::Goes);
    }

    #[test]
    fn a_long_outage_keeps_its_first_probe() {
        let got = run(300_000, 60, |t| !(1000..200_000).contains(&t));
        assert_eq!(got[0], (200_000, Answer::Back(ms(199_000))));
    }

    #[test]
    fn the_log_tells_of_an_outage_a_minute_at_most() {
        let t0 = Instant::now();
        let mut o = Outages::default();
        assert!(o.over(t0, ms(3000)));
        assert!(!o.over(t0 + ms(59_000), ms(1000)));
        assert!(o.over(t0 + ms(60_000), ms(2000)));
        // (Every one counts.)
        assert_eq!((o.count, o.last), (3, ms(2000)));
    }

    #[test]
    fn messages_the_kernel_did_not_count_were_dropped() {
        let t = Tried {
            peer: PEER,
            gone: ms(3000),
            subflows: 4,
            before: Some(7),
        };
        assert!(t.heard(Some(8)));
        assert!(!t.heard(Some(7)));
        // (Not to be read: nothing is claimed.)
        assert!(t.heard(None));
        assert!(Tried { before: None, ..t }.heard(Some(7)));
    }

    fn subflow(peer: Ipv4Addr, lane: u8, port: u16, acked: u64, doublings: u8) -> Subflow {
        Subflow {
            peer,
            lane,
            ports: (port, wanderlan_core::relay::PORT_FIRST + u16::from(lane)),
            acked,
            received: 0,
            min_rtt_us: 0,
            rtt_us: 0,
            sent_ms: 0,
            pmtu: 0,
            doublings,
            unacked: 1,
            flight: 1000,
            retrans: 0,
            again: 0,
            token: 0,
        }
    }

    /// What a tick tries: by lane, whether it is back, the ports.
    fn tried(retries: &[Retry]) -> Vec<(u8, Option<Duration>, Vec<u16>)> {
        let ports = |r: &Retry| r.subflows.iter().map(|s| s.ports.0).collect();
        retries.iter().map(|r| (r.lane, r.back, ports(r))).collect()
    }

    #[test]
    fn of_a_lane_that_is_gone_one_subflow_a_second_tries() {
        let t0 = Instant::now();
        let mut lanes = Lanes::default();
        // Lane 0 carries at each tick, three subflows wait on lane 3.
        let mut at = |n: u64, waits: &[(u16, u64, u8)]| {
            let mut sample = vec![subflow(PEER, 0, 1, 1000 * (n + 1), 0)];
            let of = |(port, acked, doublings): &(u16, u64, u8)| {
                subflow(PEER, 3, *port, *acked, *doublings)
            };
            sample.extend(waits.iter().map(of));
            tried(&lanes.tick(t0 + ms(1000 * n), &sample))
        };
        assert_eq!(at(0, &[(1, 5, 0), (2, 5, 0), (3, 5, 0)]), vec![]);
        // One doubling is nothing yet.
        assert_eq!(at(1, &[(1, 5, 1), (2, 5, 1), (3, 5, 1)]), vec![]);
        // The one that waits longest; then the others, as that one starts
        // anew.
        assert_eq!(
            at(2, &[(1, 5, 2), (2, 5, 3), (3, 5, 2)]),
            [(3, None, vec![2])]
        );
        assert_eq!(
            at(3, &[(1, 5, 3), (2, 5, 1), (3, 5, 2)]),
            [(3, None, vec![1])]
        );
        assert_eq!(
            at(4, &[(1, 5, 1), (2, 5, 1), (3, 5, 1)]),
            [(3, None, vec![1])]
        );
        // The first has its answer: the lane is back, all others try, once
        // more at the next tick, then nobody.
        assert_eq!(
            at(5, &[(1, 9, 0), (2, 5, 2), (3, 5, 2)]),
            [(3, Some(ms(3000)), vec![2, 3])]
        );
        assert_eq!(
            at(6, &[(1, 12, 0), (2, 7, 0), (3, 5, 1)]),
            [(3, None, vec![3])]
        );
        assert_eq!(at(7, &[(1, 15, 0), (2, 9, 0), (3, 5, 1)]), vec![]);
    }

    #[test]
    fn a_lane_that_carries_or_a_path_that_is_gone_is_left_alone() {
        let t0 = Instant::now();
        // A subflow waits on a lane that carries another one (losses).
        let mut lanes = Lanes::default();
        for n in 0..5 {
            let sample = [
                subflow(PEER, 0, 1, 1000 * n, 0),
                subflow(PEER, 3, 1, 1000 * n, 0),
                subflow(PEER, 3, 2, 5, 3),
            ];
            assert_eq!(lanes.tick(t0 + ms(1000 * n), &sample), vec![]);
        }
        // Nothing gets through on any lane (the probes tell when it is
        // back), or on those to another peer only.
        let mut lanes = Lanes::default();
        for n in 0..5 {
            let sample = [
                subflow(PEER, 0, 1, 5, 3),
                subflow(PEER, 3, 1, 5, 3),
                subflow(OTHER, 1, 1, 1000 * n, 0),
            ];
            assert_eq!(lanes.tick(t0 + ms(1000 * n), &sample), vec![]);
        }
    }

    /// The connections may be idle by the time the lane is back: it is tried
    /// on. Without a subflow that waits it is forgotten.
    #[test]
    fn a_lane_that_is_gone_is_tried_until_nobody_waits() {
        let t0 = Instant::now();
        let mut lanes = Lanes::default();
        let mut at = |n: u64, busy: u64, waits: bool| {
            let mut sample = vec![subflow(PEER, 0, 1, busy, 0)];
            if waits {
                sample.push(subflow(PEER, 3, 1, 5, 4));
            }
            lanes.tick(t0 + ms(1000 * n), &sample).len()
        };
        assert_eq!(at(0, 1, true), 0);
        assert_eq!(at(1, 2, true), 1);
        for n in 2..20 {
            assert_eq!(at(n, 2, true), 1);
        }
        assert_eq!(at(20, 2, false), 0);
        assert_eq!(at(21, 2, true), 0, "nothing goes elsewhere now");
    }

    #[test]
    fn peers_with_a_busy_leg_or_a_waiting_subflow_are_probed() {
        let mut p = Paths::default();
        let watched = |p: &Paths| p.watched().collect::<Vec<_>>();
        p.tick([(1, PEER, 0)].into_iter(), BTreeSet::new());
        assert!(watched(&p).is_empty());
        p.tick([(1, PEER, 400_000_000)].into_iter(), BTreeSet::new());
        assert_eq!(watched(&p), [PEER]);
        // (No more backlog since.)
        p.tick([(1, PEER, 400_000_000)].into_iter(), BTreeSet::new());
        assert!(watched(&p).is_empty());
        p.tick(std::iter::empty(), BTreeSet::from([OTHER]));
        assert_eq!(watched(&p), [OTHER]);
    }
}
