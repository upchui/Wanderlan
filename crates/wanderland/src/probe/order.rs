//! Up to which size the packets to a peer keep their order.
//!
//! Some paths take a packet of the full path MTU and still cut it on the
//! way, out of sight: a provider that carries IPv4 inside IPv6 has room for
//! 1460 of 1500 bytes and puts the rest into a second fragment. What puts
//! the parts together again hands them on out of order: on such a line one
//! full packet in ten came behind the one sent after it, whatever the rate
//! and the gap between them, and none of up to 1452 bytes. A binary search
//! with DF ([`wanderlan_core::mtu`]) sees nothing of it: they all arrive.
//!
//! So after the path MTU this measures the order: [`GROUPS`] times
//! [`GROUP`] probes of one size leave at once, and the peer answers them as
//! they come. The answers are small and keep that order. Where the largest
//! size of a tunnel packet arrives mixed, a search over the sizes below it
//! ([`STEP`] apart, down to [`BELOW`] less) finds the largest that does
//! not. Where the smallest of them is mixed too, the size is not the cause,
//! and nothing is concluded.
//!
//! Only the packets with pieces of larger ones follow the size
//! ([`wanderlan_core::desired::split_size`]), so only a tunnel that has some
//! is measured, and only where its setting asks for it.
//!
//! One size is tested per turn of the prober, so that the round trips go on
//! meanwhile: one turn where all is well, up to five else. It is
//! measured again where the path MTU or the address of the peer is another
//! one, where a measurement is asked for, and every [`AGAIN`].

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};

use wanderlan_core::mtu;

use super::{Outcome, Sizer};

/// The probes that leave at once, and how often: few enough for a slow
/// uplink (four full packets take 48 ms at 1 Mbit/s), and about seven come
/// late in total where one in ten does.
const GROUP: usize = 4;
const GROUPS: usize = 24;
/// So many late ones are no chance; so many of all may be.
const MIXED: usize = 5;
const CHANCE: usize = 1;
/// The least answers that say a size keeps its order.
const ANSWERS: usize = GROUP * GROUPS * 3 / 4;
/// WireGuard fills its packets up to a multiple of this: sizes between two
/// of them do not occur.
const STEP: u16 = mtu::WIREGUARD_PADDING_MULTIPLE;
/// How far below the largest size it looks (bytes). Every step makes the
/// headers weigh more: at the last one 0.4 % of the rate of full frames.
const BELOW: u16 = 6 * STEP;
/// A size whose test says nothing clear is tested so often, this long after
/// one another.
const TRIES: u8 = 3;
const PAUSE: Duration = Duration::from_secs(10);
/// How long a result holds on a path that looks the same, and how long
/// after a search that found nothing clear the next one begins.
const AGAIN: Duration = Duration::from_secs(6 * 3600);
const UNCLEAR: Duration = Duration::from_secs(600);

/// What the probes of one size said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Said {
    Keeps,
    Mixes,
    Unclear,
}

/// What is known of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kept {
    /// Packets of the path MTU keep their order.
    All,
    /// Those up to this size do (IP packets), larger ones do not.
    UpTo(u16),
    /// The order does not hang on the size.
    None,
}

impl Kept {
    /// The largest size that keeps the order, where that of the path does
    /// not.
    pub fn size(self) -> Option<u16> {
        match self {
            Self::UpTo(size) => Some(size),
            Self::All | Self::None => None,
        }
    }
}

/// The path a result is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Path {
    to: IpAddr,
    pmtu: u16,
    encap: mtu::Encap,
}

/// The search over the sizes of one path.
#[derive(Debug, Clone, Copy)]
struct Search {
    /// The largest size a tunnel packet has there.
    top: u16,
    /// The largest size known to keep the order, the smallest known not to.
    keeps: Option<u16>,
    mixes: Option<u16>,
    unclear: u8,
}

impl Search {
    fn new(path: Path) -> Self {
        // (WireGuard: headers of 60 or 80 bytes before a multiple of 16.)
        let over = if path.encap.wireguard {
            let headers = path.encap.family.ip_udp() + mtu::WIREGUARD;
            path.pmtu.saturating_sub(headers) % STEP
        } else {
            0
        };
        Self {
            top: path.pmtu - over,
            keeps: None,
            mixes: None,
            unclear: 0,
        }
    }

    /// The size to test now; `None`: the search is over.
    fn next(&self) -> Option<u16> {
        let least = self.top.saturating_sub(BELOW);
        match (self.keeps, self.mixes) {
            (None, None) => Some(self.top),
            (None, Some(m)) => (m > least).then_some(least),
            (Some(k), Some(m)) => {
                let steps = (m - k) / STEP;
                (steps > 1).then(|| k + steps / 2 * STEP)
            }
            (Some(_), None) => None,
        }
    }

    fn found(&self) -> Kept {
        match (self.keeps, self.mixes) {
            (Some(k), Some(_)) => Kept::UpTo(k),
            (Some(_), None) => Kept::All,
            (None, _) => Kept::None,
        }
    }
}

/// Up to which size the packets to one peer keep their order.
#[derive(Debug, Default)]
pub(super) struct Order {
    path: Option<Path>,
    search: Option<Search>,
    kept: Option<Kept>,
    /// When the next search begins on the same path.
    next: Option<Instant>,
    /// Until when no size is tested, after a test that said nothing clear.
    pause: Option<Instant>,
}

impl Order {
    /// The path is this one now. Another one than before is searched at
    /// once (what was found on the one before stays until then).
    pub(super) fn path(&mut self, to: IpAddr, pmtu: u16, encap: mtu::Encap, now: Instant) {
        let path = Path { to, pmtu, encap };
        if self.path != Some(path) {
            self.path = Some(path);
            self.again();
        }
        if self.search.is_none() && self.next.is_none_or(|t| now >= t) {
            self.search = Some(Search::new(path));
        }
    }

    /// Searches from the start with the next turn.
    pub(super) fn again(&mut self) {
        self.search = None;
        self.next = None;
        self.pause = None;
    }

    /// The size to test now.
    pub(super) fn next(&self, now: Instant) -> Option<u16> {
        if self.pause.is_some_and(|until| now < until) {
            return None;
        }
        self.search.and_then(|s| s.next())
    }

    /// What the test of `size` said: the new result where it is another one.
    pub(super) fn tell(&mut self, size: u16, said: Said, now: Instant) -> Option<Kept> {
        let search = self.search.as_mut()?;
        match said {
            Said::Keeps => search.keeps = Some(size),
            Said::Mixes => search.mixes = Some(size),
            Said::Unclear => {
                search.unclear += 1;
                self.pause = now.checked_add(PAUSE);
                if search.unclear >= TRIES {
                    // (What was found before stays.)
                    self.search = None;
                    self.next = now.checked_add(UNCLEAR);
                }
                return None;
            }
        }
        search.unclear = 0;
        if search.next().is_some() {
            return None;
        }
        let kept = search.found();
        self.search = None;
        self.next = now.checked_add(AGAIN);
        (self.kept.replace(kept) != Some(kept)).then_some(kept)
    }
}

/// How many of these came after one sent later (`None`: no answer; else its
/// number among the answers).
fn late(answers: &[Option<u64>]) -> usize {
    let mut first = u64::MAX;
    answers
        .iter()
        .rev()
        .flatten()
        .filter(|at| {
            let late = **at > first;
            first = first.min(**at);
            late
        })
        .count()
}

impl Sizer<'_> {
    /// Whether probes of `size` that leave at once arrive in their order.
    pub(super) async fn order(self, size: u16) -> Said {
        let (mut came, mut behind) = (0, 0);
        for n in 1..=GROUPS {
            let answers = self.group(size).await;
            came += answers.iter().flatten().count();
            behind += late(&answers);
            if behind >= MIXED {
                return Said::Mixes;
            }
            // (Too many lost for an answer.)
            if n * GROUP - came > GROUP * GROUPS - ANSWERS {
                return Said::Unclear;
            }
        }
        if behind <= CHANCE {
            Said::Keeps
        } else {
            Said::Unclear
        }
    }

    /// [`GROUP`] probes of `size` at once: the number of the answer each got.
    async fn group(self, size: u16) -> [Option<u64>; GROUP] {
        let mut answers = [None; GROUP];
        let mut open: Vec<_> = (0..GROUP)
            .map(|i| {
                let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed);
                let nth = async move {
                    let (outcome, nth) = super::probe_nth(
                        self.shared,
                        self.name,
                        self.target,
                        size,
                        self.timeout,
                        self.flags,
                        seq,
                        false,
                    )
                    .await;
                    nth.filter(|_| matches!(outcome, Outcome::Answered(..)))
                };
                (i, Box::pin(nth))
            })
            .collect();
        // (In turn, so they leave in this order.)
        std::future::poll_fn(|cx| {
            open.retain_mut(|(i, probe)| match probe.as_mut().poll(cx) {
                Poll::Ready(nth) => {
                    answers[*i] = nth;
                    false
                }
                Poll::Pending => true,
            });
            if open.is_empty() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        answers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The most turns a search takes where every test is clear.
    const TURNS: usize = 5;
    const HOME: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 7));

    fn encap(family: mtu::Family) -> mtu::Encap {
        mtu::Encap {
            family,
            wireguard: true,
        }
    }

    /// Searches where sizes above `limit` arrive mixed: the result and the
    /// sizes tested.
    fn search(o: &mut Order, limit: u16, now: Instant) -> (Option<Kept>, Vec<u16>) {
        let (mut found, mut sizes) = (None, vec![]);
        while let Some(size) = o.next(now) {
            sizes.push(size);
            assert!(sizes.len() <= TURNS, "{sizes:?}");
            let said = if size > limit {
                Said::Mixes
            } else {
                Said::Keeps
            };
            found = o.tell(size, said, now).or(found);
        }
        (found, sizes)
    }

    #[test]
    fn the_largest_size_that_keeps_its_order_is_found() {
        let now = Instant::now();
        for (family, pmtu, limit, kept) in [
            // A path that keeps it: one test.
            (mtu::Family::V4, 1500, 1500, Kept::All),
            // IPv4 inside IPv6, that inside PPPoE, a little less.
            (mtu::Family::V4, 1500, 1460, Kept::UpTo(1452)),
            (mtu::Family::V4, 1500, 1452, Kept::UpTo(1452)),
            (mtu::Family::V4, 1500, 1451, Kept::UpTo(1436)),
            (mtu::Family::V4, 1492, 1452, Kept::UpTo(1452)),
            (mtu::Family::V4, 1500, 1499, Kept::UpTo(1484)),
            (mtu::Family::V4, 1500, 1404, Kept::UpTo(1404)),
            // Headers of 80 bytes: other sizes.
            (mtu::Family::V6, 1500, 1460, Kept::UpTo(1456)),
            // Below that, or whatever the size: nothing to gain.
            (mtu::Family::V4, 1500, 1403, Kept::None),
            (mtu::Family::V4, 1500, 0, Kept::None),
        ] {
            let mut o = Order::default();
            o.path(HOME, pmtu, encap(family), now);
            let (found, sizes) = search(&mut o, limit, now);
            assert_eq!(found, Some(kept), "{pmtu} {limit}: {sizes:?}");
            let headers = family.ip_udp() + mtu::WIREGUARD;
            assert!(sizes.iter().all(|s| s % 16 == headers % 16 && *s <= pmtu));
            assert!(kept != Kept::All || sizes.len() == 1);
        }
    }

    #[test]
    fn it_is_measured_again_on_another_path_and_after_some_hours() {
        let start = Instant::now();
        let v4 = encap(mtu::Family::V4);
        let mut o = Order::default();
        o.path(HOME, 1500, v4, start);
        assert_eq!(search(&mut o, 1460, start).0, Some(Kept::UpTo(1452)));
        // The same path: nothing more to do, and later the same result
        // again is no news.
        o.path(HOME, 1500, v4, start + Duration::from_secs(60));
        assert_eq!(o.next(start + Duration::from_secs(60)), None);
        let later = start + AGAIN;
        o.path(HOME, 1500, v4, later);
        assert_eq!(search(&mut o, 1460, later).0, None);
        // The peer is elsewhere, or a measurement is asked for: at once.
        o.path("198.51.100.7".parse().unwrap(), 1500, v4, later);
        assert_eq!(search(&mut o, 1500, later).0, Some(Kept::All));
        o.again();
        o.path("198.51.100.7".parse().unwrap(), 1500, v4, later);
        assert_eq!(o.next(later), Some(1500));
    }

    #[test]
    fn a_test_that_says_nothing_clear_changes_nothing() {
        let now = Instant::now();
        let v4 = encap(mtu::Family::V4);
        let mut o = Order::default();
        o.path(HOME, 1500, v4, now);
        assert_eq!(search(&mut o, 1460, now).0, Some(Kept::UpTo(1452)));
        o.again();
        o.path(HOME, 1500, v4, now);
        let mut now = now;
        for _ in 0..TRIES {
            o.path(HOME, 1500, v4, now);
            assert_eq!(o.next(now), Some(1500));
            assert_eq!(o.tell(1500, Said::Unclear, now), None);
            assert_eq!(o.next(now), None, "not at once again");
            now += PAUSE;
        }
        o.path(HOME, 1500, v4, now);
        assert_eq!((o.next(now), o.kept), (None, Some(Kept::UpTo(1452))));
        // Again soon, not only after hours.
        now += UNCLEAR;
        o.path(HOME, 1500, v4, now);
        assert_eq!(o.next(now), Some(1500));
    }

    #[test]
    fn what_came_after_a_later_one_is_late() {
        assert_eq!(late(&[Some(1), Some(2), Some(3), Some(4)]), 0);
        assert_eq!(late(&[Some(2), Some(1), Some(3), Some(4)]), 1);
        assert_eq!(late(&[Some(3), Some(1), Some(2), Some(4)]), 1);
        assert_eq!(late(&[Some(4), Some(3), Some(2), Some(1)]), 3);
        // One that was lost says nothing.
        assert_eq!(late(&[Some(1), None, Some(2), None]), 0);
        assert_eq!(late(&[None, Some(2), None, Some(1)]), 1);
        assert_eq!(late(&[None; 4]), 0);
    }
}
