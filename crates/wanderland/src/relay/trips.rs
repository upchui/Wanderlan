//! The round trip of the path to each peer lately, for the buffers of its
//! legs ([`super::memory::need_rtt`]).
//!
//! The floor of the lanes says too little for them: a real line had one of
//! 33 ms, pings of 60 ms without load, and 70 to 170 beside four downloads.
//! A leg whose buffer went by twice the floor had less on the way than its
//! own rate needed, so it got slower, so its buffer got smaller: three of
//! four fell from 20 to 3 to 6 Mbit/s, until the other box's window said
//! more (see `stale_send_of`).
//!
//! It is the mean of the daemon's probes over the last seconds ([`OVER`]).
//! Both boxes size by it, the one that sends and the one that receives, so
//! both have to know it: the caps ask every 200 ms, but only at the box that
//! sends. So each box asks once a second ([`ASK_EVERY`]) while the legs to
//! a peer move much, whichever way. They average at different moments: the
//! one that sends takes the less of the last two means, the one that
//! receives the more ([`Mean`]), so it has the room first.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// The time over which the round trips are averaged: a probe counts by the
/// time since the one before it, however often they come.
const OVER: Duration = Duration::from_secs(4);
/// How often the round trip is asked for while the legs move much.
const ASK_EVERY: Duration = Duration::from_secs(1);
/// What a leg moves in a tick (a second) at least to move much: less needs
/// no more than the least buffer on any path up to some 200 ms.
const MUCH: u64 = super::memory::JOIN_BYTES;

/// The mean round trip of a path at the last two ticks (µs): the less and
/// the more of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mean {
    pub least: u32,
    pub most: u32,
}

/// What is known of the path to a peer.
#[derive(Debug, Default)]
struct Trip {
    /// The mean lately, and when the last answer of it came.
    mean: Option<(Duration, Instant)>,
    /// Most recent unfiltered reply. A moving mean spans two lane counts.
    last: Option<(Instant, Duration)>,
    /// The mean at the last tick and at the one before it (µs).
    ticks: Option<[u32; 2]>,
    /// When it was asked for last.
    asked: Option<Instant>,
}

/// The round trip of the later one of two answers, where it came within
/// `lately`.
pub fn newest(
    one: Option<(Instant, Duration)>,
    other: Option<(Instant, Duration)>,
    lately: Duration,
) -> Option<Duration> {
    let (at, rtt) = one.into_iter().chain(other).max_by_key(|(at, _)| *at)?;
    (at.elapsed() < lately).then_some(rtt)
}

/// The round trips of the paths to the peers.
#[derive(Debug, Default)]
pub struct Trips {
    peers: BTreeMap<Ipv4Addr, Trip>,
    /// What each leg moved so far, at the last tick.
    moved: HashMap<u64, u64>,
    /// The peers whose legs moved much in it.
    busy: BTreeSet<Ipv4Addr>,
}

impl Trips {
    /// A probe of `peer` was answered at `at` and took `rtt`. (One that is
    /// known already, or came before one that is, says nothing.)
    pub fn answered(&mut self, peer: Ipv4Addr, at: Instant, rtt: Duration) {
        let trip = self.peers.entry(peer).or_default();
        let mean = match trip.mean {
            None => rtt,
            Some((_, last)) if at <= last => return,
            Some((mean, last)) => {
                let kept = (-(at - last).as_secs_f64() / OVER.as_secs_f64()).exp();
                mean.mul_f64(kept) + rtt.mul_f64(1.0 - kept)
            }
        };
        trip.mean = Some((mean, at));
        trip.last = Some((at, rtt));
    }

    /// The unfiltered reply for comparisons of adjacent lane counts.
    pub fn last(&self, peer: Ipv4Addr) -> Option<(Instant, Duration)> {
        self.peers.get(&peer)?.last
    }

    /// The legs at a tick: the id of each, its peer and what it moved so
    /// far, both ways.
    pub fn tick(&mut self, legs: impl Iterator<Item = (u64, Ipv4Addr, u64)>) {
        let before = std::mem::take(&mut self.moved);
        self.busy.clear();
        for (id, peer, bytes) in legs {
            if bytes.saturating_sub(before.get(&id).copied().unwrap_or(0)) >= MUCH {
                self.busy.insert(peer);
            }
            self.moved.insert(id, bytes);
        }
        for trip in self.peers.values_mut() {
            if let Some((mean, _)) = trip.mean {
                let now = u32::try_from(mean.as_micros()).unwrap_or(u32::MAX);
                trip.ticks = Some([now, trip.ticks.map_or(now, |[last, _]| last)]);
            }
        }
    }

    /// Whether the legs to any peer moved much in the last tick.
    pub fn busy(&self) -> bool {
        !self.busy.is_empty()
    }

    /// The peers to ask at `now`.
    pub fn wanted(&self, now: Instant) -> impl Iterator<Item = Ipv4Addr> {
        let due = move |at: Instant| now.saturating_duration_since(at) >= ASK_EVERY;
        self.busy
            .iter()
            .filter(move |peer| {
                self.peers.get(*peer).is_none_or(|t| {
                    t.asked.is_none_or(due) && t.mean.is_none_or(|(_, last)| due(last))
                })
            })
            .copied()
    }

    /// `peer` is asked at `now`.
    pub fn asked(&mut self, peer: Ipv4Addr, now: Instant) {
        self.peers.entry(peer).or_default().asked = Some(now);
    }

    /// The mean round trip of the path to `peer` at the last two ticks
    /// (`None`: no probe was answered yet).
    pub fn mean(&self, peer: Ipv4Addr) -> Option<Mean> {
        let [now, before] = self.peers.get(&peer)?.ticks?;
        Some(Mean {
            least: now.min(before),
            most: now.max(before),
        })
    }

    /// Only the peers `keep` are known from now on.
    pub fn keep(&mut self, keep: &BTreeSet<Ipv4Addr>) {
        self.peers.retain(|peer, _| keep.contains(peer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 2);
    const OTHER: Ipv4Addr = Ipv4Addr::new(240, 0, 0, 3);

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// The mean now (ms).
    fn mean(t: &Trips) -> u128 {
        t.peers[&PEER].mean.unwrap().0.as_millis()
    }

    #[test]
    fn the_later_answer_says_what_the_path_takes_now() {
        let at = |ago: u64| Instant::now().checked_sub(ms(ago)).unwrap();
        let (new, old) = (Some((at(100), ms(200))), Some((at(4_000), ms(30))));
        assert_eq!(newest(new, old, ms(5_000)), Some(ms(200)));
        assert_eq!(newest(old, new, ms(5_000)), Some(ms(200)));
        assert_eq!(newest(old, None, ms(5_000)), Some(ms(30)));
        assert_eq!(newest(None, old, ms(3_000)), None, "too long ago");
        assert_eq!(newest(None, None, ms(5_000)), None);
    }

    #[test]
    fn the_mean_follows_the_path_however_often_it_is_asked() {
        let t0 = Instant::now();
        // Without load every 5 s; then under load every 200 ms at one box,
        // every second at the other: both know the same after a while.
        for every in [200, 1000] {
            let mut t = Trips::default();
            for i in 0..4 {
                t.answered(PEER, t0 + ms(5000 * i), ms(60));
            }
            assert_eq!(mean(&t), 60);
            let from = t0 + ms(15_000);
            for i in 1..=(12_000 / every) {
                // (Between 80 and 160.)
                let rtt = if i % 2 == 0 { 80 } else { 160 };
                t.answered(PEER, from + ms(every * i), ms(rtt));
            }
            assert!((108..=128).contains(&mean(&t)), "{every}: {}", mean(&t));
        }
        // One late answer among many is no other path.
        let mut t = Trips::default();
        for i in 0..50 {
            t.answered(PEER, t0 + ms(200 * i), ms(60));
        }
        t.answered(PEER, t0 + ms(10_000), ms(900));
        assert!(mean(&t) < 110, "{}", mean(&t));
        // The last probe again (the daemon tells it at every tick), and one
        // from before it: nothing new.
        let was = mean(&t);
        t.answered(PEER, t0 + ms(10_000), ms(900));
        t.answered(PEER, t0 + ms(9_000), ms(900));
        assert_eq!(mean(&t), was);
        assert_eq!(t.last(PEER), Some((t0 + ms(10_000), ms(900))));
    }

    #[test]
    fn a_peer_is_asked_once_a_second_while_its_legs_move_much() {
        let t0 = Instant::now();
        let mut t = Trips::default();
        let wanted = |t: &Trips, at| t.wanted(t0 + ms(at)).collect::<Vec<_>>();
        t.tick([(1, PEER, 0), (2, OTHER, 0)].into_iter());
        assert!(wanted(&t, 0).is_empty());
        t.tick([(1, PEER, MUCH), (2, OTHER, MUCH - 1)].into_iter());
        assert_eq!(wanted(&t, 0), [PEER]);
        t.asked(PEER, t0);
        // (Also where no answer comes.)
        assert!(wanted(&t, 900).is_empty());
        assert_eq!(wanted(&t, 1000), [PEER]);
        // Not where the caps ask anyway.
        t.answered(PEER, t0 + ms(1000), ms(60));
        assert!(wanted(&t, 1100).is_empty());
        // It rests: what it moved before does not count.
        t.tick([(1, PEER, MUCH), (2, OTHER, 9 * MUCH)].into_iter());
        assert_eq!(wanted(&t, 9000), [OTHER]);
        t.tick(std::iter::empty());
        assert!(wanted(&t, 9000).is_empty());
    }

    #[test]
    fn the_sender_takes_the_less_of_two_means_and_the_receiver_the_more() {
        let t0 = Instant::now();
        let mut t = Trips::default();
        let tick = |t: &mut Trips| t.tick(std::iter::empty());
        tick(&mut t);
        assert!(t.mean(PEER).is_none(), "no probe was answered yet");
        t.answered(PEER, t0, ms(60));
        tick(&mut t);
        let mean = |t: &Trips| t.mean(PEER).unwrap();
        let (first, more) = (60_000, mean(&t));
        assert_eq!((more.least, more.most), (first, first));
        // It gets longer: the receiver goes by that at once.
        t.answered(PEER, t0 + ms(1000), ms(160));
        tick(&mut t);
        let more = mean(&t);
        assert!(more.least == first && more.most > 80_000, "{more:?}");
        // And stays so: both.
        tick(&mut t);
        assert_eq!(mean(&t).least, more.most);
        // Shorter again: the sender at once.
        t.answered(PEER, t0 + ms(9000), ms(60));
        tick(&mut t);
        assert!(mean(&t).least < 75_000 && mean(&t).most == more.most);
        t.keep(&BTreeSet::from([OTHER]));
        assert!(t.mean(PEER).is_none());
    }
}
