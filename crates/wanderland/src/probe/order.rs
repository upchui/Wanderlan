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
//! meanwhile: one turn where all is well, about five else. A turn that does
//! not decide (few came late, or many were lost on a full line) is not
//! wasted: the next one of the same size adds to it. The result is measured
//! again where the path MTU or the address of the peer is another one, where
//! a measurement is asked for, and every [`AGAIN`]; it stays in use until
//! another one is found, also over a start of the daemon ([`load`]).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path as FilePath;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::time::{Duration, Instant};

use wanderlan_core::api::{OrderFound, OrderStatus};
use wanderlan_core::identity::SiteId;
use wanderlan_core::mtu;

use super::{Outcome, Sizer};

/// The probes that leave at once, and how often: few enough for a slow
/// uplink (four full packets take 48 ms at 1 Mbit/s), and about seven come
/// late in total where one in ten does.
const GROUP: usize = 4;
const GROUPS: usize = 24;
/// A size mixes where so many came late and they are more than this share of
/// the answers (one in `MIXED_OF`); it keeps the order where no more than one
/// in `KEPT_OF` did. Between the two it is tested on, until [`ENOUGH`]
/// answers: so few are not worth smaller packets. (Of 6 % late packets three
/// turns find 98 of 100 times that they mix, of 10 % one turn nearly always.)
const MIXED: u32 = 5;
const MIXED_OF: u32 = 50;
const KEPT_OF: u32 = 100;
const ENOUGH: u32 = 400;
/// The probes of one turn, and how many of them may be lost: with more it
/// ends, and the line gets a pause.
const TURN: u32 = 96;
const _: () = assert!(TURN as usize == GROUP * GROUPS);
const LOST: u32 = TURN / 4;
/// The least answers that say a size keeps its order.
const ANSWERS: u32 = TURN - LOST;
/// WireGuard fills its packets up to a multiple of this: sizes between two
/// of them do not occur.
const STEP: u16 = mtu::WIREGUARD_PADDING_MULTIPLE;
/// How far below the largest size it looks (bytes). Every step makes the
/// headers weigh more: at the last one 0.4 % of the rate of full frames.
const BELOW: u16 = 6 * STEP;
/// How long nothing is tested after a turn that lost too many: at first, and
/// twice as long after each more in a row, up to the second.
const PAUSE: Duration = Duration::from_secs(10);
const PAUSE_MAX: Duration = Duration::from_secs(600);
/// How long a result holds on a path that looks the same.
const AGAIN: Duration = Duration::from_secs(6 * 3600);

/// The probes of one size: how many were sent, how many answered, and how
/// many of those came after one sent later.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Count {
    pub(super) sent: u32,
    pub(super) came: u32,
    pub(super) late: u32,
}

impl Count {
    fn and(self, more: Self) -> Self {
        Self {
            sent: self.sent + more.sent,
            came: self.came + more.came,
            late: self.late + more.late,
        }
    }

    fn lost(self) -> u32 {
        self.sent - self.came
    }

    fn says(self) -> Said {
        if self.late >= MIXED && self.late * MIXED_OF >= self.came {
            Said::Mixes
        } else if self.came >= ANSWERS && (self.late * KEPT_OF <= self.came || self.came >= ENOUGH)
        {
            Said::Keeps
        } else {
            Said::Unclear
        }
    }
}

/// What the probes of one size said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Keeps,
    Mixes,
    Unclear,
}

/// What a turn led to, for the log and the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Told {
    /// Of this size it is known: another one is next.
    Next { mixes: bool, count: Count },
    /// Not clear yet; tested on after this long.
    Unclear { count: Count, pause: Duration },
    /// The search is over (`new`: with another result than before).
    Found { kept: Kept, count: Count, new: bool },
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

/// The sizes of [`Kept::UpTo`] found in an earlier run, by peer (nothing
/// where the file is missing or unreadable): in use until this run found
/// its own. Where the path is another one meanwhile, or keeps the order,
/// that costs a few bytes per packet for as long as the first search takes.
pub fn load(path: &FilePath) -> BTreeMap<SiteId, u16> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Keeps them in `path` for the next start (removes the file where there is
/// none).
pub fn save(path: &FilePath, sizes: &BTreeMap<SiteId, u16>) -> anyhow::Result<()> {
    if sizes.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    crate::files::write_atomic(path, &serde_json::to_string_pretty(sizes)?)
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
    /// The probes of the size under test.
    count: Count,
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
            count: Count::default(),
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
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Order {
    path: Option<Path>,
    search: Option<Search>,
    kept: Option<Kept>,
    /// When the last search ended.
    found_at: Option<Instant>,
    /// When the next search begins on the same path.
    next: Option<Instant>,
    /// Until when no size is tested, and how many turns in a row lost too
    /// many.
    pause: Option<Instant>,
    lossy: u32,
}

impl Order {
    /// The path is this one now. Another one than before is searched at
    /// once (what was found on the one before stays until then). Returns
    /// whether a search begins.
    pub(super) fn path(&mut self, to: IpAddr, pmtu: u16, encap: mtu::Encap, now: Instant) -> bool {
        let path = Path { to, pmtu, encap };
        if self.path != Some(path) {
            self.path = Some(path);
            self.again();
        }
        let begins = self.search.is_none() && self.next.is_none_or(|t| now >= t);
        if begins {
            self.search = Some(Search::new(path));
        }
        begins
    }

    /// Searches from the start with the next turn.
    pub(super) fn again(&mut self) {
        self.search = None;
        self.next = None;
        self.pause = None;
        self.lossy = 0;
    }

    /// The size to test now, and what its probes said so far.
    pub(super) fn next(&self, now: Instant) -> Option<(u16, Count)> {
        if self.pause.is_some_and(|until| now < until) {
            return None;
        }
        let search = self.search?;
        Some((search.next()?, search.count))
    }

    /// The probes of one more turn with `size` ended so.
    pub(super) fn tell(&mut self, size: u16, turn: Count, now: Instant) -> Option<Told> {
        let search = self.search.as_mut()?;
        let count = search.count.and(turn);
        let mixes = match count.says() {
            Said::Mixes => true,
            Said::Keeps => false,
            Said::Unclear => {
                search.count = count;
                let pause = if turn.lost() > LOST {
                    self.lossy += 1;
                    (PAUSE * (1 << (self.lossy - 1).min(6))).min(PAUSE_MAX)
                } else {
                    self.lossy = 0;
                    Duration::ZERO
                };
                self.pause = now.checked_add(pause);
                return Some(Told::Unclear { count, pause });
            }
        };
        if mixes {
            search.mixes = Some(size);
        } else {
            search.keeps = Some(size);
        }
        search.count = Count::default();
        self.lossy = 0;
        if search.next().is_some() {
            return Some(Told::Next { mixes, count });
        }
        let kept = search.found();
        self.search = None;
        self.found_at = Some(now);
        self.next = now.checked_add(AGAIN);
        let new = self.kept.replace(kept) != Some(kept);
        Some(Told::Found { kept, count, new })
    }

    /// What the status says of it.
    pub(super) fn status(&self, now: Instant) -> OrderStatus {
        let count = self.search.map_or(Count::default(), |s| s.count);
        OrderStatus {
            found: self.kept.map(|kept| match kept {
                Kept::All => OrderFound::All,
                Kept::UpTo(_) => OrderFound::UpTo,
                Kept::None => OrderFound::None,
            }),
            found_secs: self
                .found_at
                .map(|at| now.saturating_duration_since(at).as_secs()),
            testing: self.search.and_then(|s| s.next()),
            answers: count.came,
            late: count.late,
            lost: count.lost(),
            next_secs: self
                .pause
                .map(|until| until.saturating_duration_since(now).as_secs())
                .filter(|s| *s > 0),
        }
    }
}

/// How many of these came after one sent later (`None`: no answer; else its
/// number among the answers).
fn late(answers: &[Option<u64>]) -> u32 {
    let mut first = u64::MAX;
    let mut late = 0;
    for at in answers.iter().rev().flatten() {
        late += u32::from(*at > first);
        first = first.min(*at);
    }
    late
}

impl Sizer<'_> {
    /// One turn of probes of `size` that leave [`GROUP`] at once, after
    /// those of the turns `before`. It ends early where they are enough, or
    /// too many are lost.
    pub(super) async fn order(self, size: u16, before: Count) -> Count {
        let mut turn = Count::default();
        for _ in 0..GROUPS {
            let answers = self.group(size).await;
            for answer in &answers {
                turn.sent += 1;
                turn.came += u32::from(answer.is_some());
            }
            turn.late += late(&answers);
            if turn.lost() > LOST || before.and(turn).says() == Said::Mixes {
                break;
            }
        }
        turn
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

    /// A whole turn in which so many came late, or were lost.
    fn turn(late: u32, lost: u32) -> Count {
        Count {
            sent: TURN,
            came: TURN - lost,
            late,
        }
    }

    /// The size tested next.
    fn size(o: &Order, now: Instant) -> Option<u16> {
        o.next(now).map(|(size, _)| size)
    }

    /// Searches where sizes above `limit` arrive mixed: the result, whether
    /// it is new, and the sizes tested.
    fn search(o: &mut Order, limit: u16, now: Instant) -> (Kept, bool, Vec<u16>) {
        let mut sizes = vec![];
        while let Some(size) = size(o, now) {
            sizes.push(size);
            assert!(sizes.len() <= TURNS, "{sizes:?}");
            let late = if size > limit { 8 } else { 0 };
            if let Some(Told::Found { kept, new, .. }) = o.tell(size, turn(late, 0), now) {
                return (kept, new, sizes);
            }
        }
        panic!("nothing found: {sizes:?}")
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
            assert!(o.path(HOME, pmtu, encap(family), now));
            let (found, new, sizes) = search(&mut o, limit, now);
            assert_eq!((found, new), (kept, true), "{pmtu} {limit}: {sizes:?}");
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
        assert!(o.path(HOME, 1500, v4, start));
        let (kept, new, _) = search(&mut o, 1460, start);
        assert_eq!((kept, new), (Kept::UpTo(1452), true));
        // The same path: nothing more to do, and later the same result
        // again is no news.
        let soon = start + Duration::from_secs(60);
        assert!(!o.path(HOME, 1500, v4, soon));
        assert_eq!(o.next(soon), None);
        let later = start + AGAIN;
        assert!(o.path(HOME, 1500, v4, later));
        let (kept, new, _) = search(&mut o, 1460, later);
        assert_eq!((kept, new), (Kept::UpTo(1452), false));
        // The peer is elsewhere, or a measurement is asked for: at once.
        let elsewhere = "198.51.100.7".parse().unwrap();
        assert!(o.path(elsewhere, 1500, v4, later));
        let (kept, new, _) = search(&mut o, 1500, later);
        assert_eq!((kept, new), (Kept::All, true));
        o.again();
        assert!(o.path(elsewhere, 1500, v4, later));
        assert_eq!(size(&o, later), Some(1500));
    }

    /// A turn that does not decide is added to the next: at once where only
    /// few came late, after a pause that grows where many were lost. What
    /// was found before stays meanwhile.
    #[test]
    fn turns_that_say_nothing_clear_add_up() {
        let mut now = Instant::now();
        let v4 = encap(mtu::Family::V4);
        let mut o = Order::default();
        o.path(HOME, 1500, v4, now);
        assert_eq!(search(&mut o, 1460, now).0, Kept::UpTo(1452));
        o.again();
        o.path(HOME, 1500, v4, now);
        let count = turn(3, 0);
        assert_eq!(
            o.tell(1500, count, now),
            Some(Told::Unclear {
                count,
                pause: Duration::ZERO
            })
        );
        assert_eq!(o.next(now), Some((1500, count)));
        let said = o.status(now);
        assert_eq!(
            (said.found, said.testing),
            (Some(OrderFound::UpTo), Some(1500))
        );
        assert_eq!((said.answers, said.late, said.next_secs), (96, 3, None));
        // A full line: the turn ends early.
        let lossy = Count {
            sent: 40,
            came: 15,
            late: 0,
        };
        let mut sum = count;
        for pause in [10, 20, 40, 80, 160, 320, 600, 600] {
            sum = sum.and(lossy);
            let pause = Duration::from_secs(pause);
            let told = o.tell(1500, lossy, now);
            assert_eq!(told, Some(Told::Unclear { count: sum, pause }));
            assert_eq!(o.status(now).next_secs, Some(pause.as_secs()));
            o.path(HOME, 1500, v4, now);
            assert_eq!(o.next(now), None, "not at once again");
            now += pause;
            o.path(HOME, 1500, v4, now);
            assert_eq!(size(&o, now), Some(1500));
        }
        assert_eq!(o.kept, Some(Kept::UpTo(1452)));
        // Three and four late ones of 312 are enough.
        let sum = sum.and(turn(4, 0));
        assert_eq!((sum.came, sum.late), (312, 7));
        assert_eq!(
            o.tell(1500, turn(4, 0), now),
            Some(Told::Next {
                mixes: true,
                count: sum
            })
        );
        // The next size begins from nothing.
        assert_eq!(o.next(now), Some((1404, Count::default())));
    }

    #[test]
    fn few_late_ones_do_not_make_a_size_mixed() {
        let says = |sent, came, late| Count { sent, came, late }.says();
        assert_eq!(says(96, 96, 0), Said::Keeps);
        assert_eq!(says(96, 72, 0), Said::Keeps);
        assert_eq!(says(96, 71, 0), Said::Unclear);
        assert_eq!(says(96, 96, 1), Said::Unclear);
        assert_eq!(says(192, 192, 1), Said::Keeps);
        assert_eq!(says(40, 40, 5), Said::Mixes);
        assert_eq!(says(288, 288, 5), Said::Unclear);
        assert_eq!(says(288, 288, 6), Said::Mixes);
        // One in seventy, for good.
        assert_eq!(says(384, 384, 6), Said::Unclear);
        assert_eq!(says(480, 480, 7), Said::Keeps);
    }

    #[test]
    fn the_sizes_are_kept_for_the_next_start() {
        let dir = std::env::temp_dir().join(format!("wl-order-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("packet-order.json");
        assert!(load(&file).is_empty());
        let sizes = BTreeMap::from([(SiteId::from_bytes([3; 32]), 1452)]);
        save(&file, &sizes).unwrap();
        assert_eq!(load(&file), sizes);
        save(&file, &BTreeMap::new()).unwrap();
        assert!(!file.exists());
        save(&file, &BTreeMap::new()).unwrap();
        std::fs::write(&file, "{\"x\": ").unwrap();
        assert!(load(&file).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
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
