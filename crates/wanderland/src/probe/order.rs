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
//! That few of a size came late says little: a cut packet changes places
//! with the one right behind it, and on a busy line that is mostly one of
//! somebody else, so only one in fifty is seen late instead of one in ten.
//! So probes of the largest size leave between those of the size under test
//! ([`Test::control`]), and that one keeps its order only where the others
//! come late at the same time ([`SURE`]). Where that cannot be told the
//! smaller size is taken: too small costs next to nothing, too large is
//! worse than no size at all.
//!
//! These probes leave without DF, as the tunnel packets do. With it, one
//! that met a path smaller for a moment would bring back a "packet too big",
//! and the kernel would keep that size for the peer for ten minutes, however
//! soon the path is as before. What the path takes is for the search with DF
//! to say.
//!
//! Only the packets with pieces of larger ones follow the size
//! ([`wanderlan_core::desired::split_size`]), so only a tunnel that has some
//! is measured, and only where its setting asks for it.
//!
//! One size is tested per turn of the prober, so that the round trips go on
//! meanwhile: one turn where all is well, about eight else. A turn that does
//! not decide (few came late, or many were lost on a full line) is not
//! wasted: the next one of the same size adds to it. The smallest size is in
//! use as soon as the largest is known to arrive mixed and nothing speaks
//! against the small one, and then each larger one that keeps the order.
//! What was found is checked soon after ([`CHECKS`]), and measured again where
//! the path MTU or the address of the peer is another one, where a
//! measurement is asked for, and every [`AGAIN`]; it stays in use until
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
/// The largest size mixes where so many came late and they are more than this
/// share of the answers (one in `MIXED_OF`); it keeps the order where no more
/// than one in `KEPT_OF` did. Between the two it is tested on, and after
/// [`ENOUGH`] answers the smaller sizes are. (Of 6 % late packets three turns
/// find 98 of 100 times that they mix, of 10 % one turn nearly always.) Where a
/// smaller size is in use it goes only for that many answers with no more than
/// one late: on a busy line a single turn may well see none.
const MIXED: u32 = 5;
const MIXED_OF: u32 = 50;
const KEPT_OF: u32 = 100;
const ENOUGH: u32 = 400;
/// A smaller size keeps the order where so many of the largest came late
/// beside it, and this many more for each late one of its own: where it mixed
/// as they do, that would be chance once in 250 times. It mixes where
/// [`MIXED`] came late, at least half as many as of those.
const SURE: u32 = 8;
const SURE_MORE: u32 = 4;
/// The answers after which a size that did not say either is not worth more
/// probes: the smaller one is taken.
const DOUBT: u32 = 6 * TURN;
/// The probes of one size in one turn, and how many of all may be lost: with
/// more it ends, and the line gets a pause.
const TURN: u32 = 96;
const _: () = assert!(TURN as usize == GROUP * GROUPS);
const LOST: u32 = TURN / 4;
/// The least answers that say something of a size.
const ANSWERS: u32 = TURN - LOST;
/// How long a turn goes on at most where the round trips take long: the
/// prober does nothing else meanwhile.
const LONGEST: Duration = Duration::from_secs(5);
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
/// How long a result holds on a path that looks the same, and before that the
/// pauses after which the size in use is tested once more: what a busy line
/// hid shows once it is quiet.
const AGAIN: Duration = Duration::from_secs(6 * 3600);
const CHECKS: [Duration; 3] = [
    Duration::from_secs(60),
    Duration::from_secs(600),
    Duration::from_secs(3600),
];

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

    /// The answers of a group of probes.
    fn add(&mut self, answers: &[Option<u64>]) {
        for answer in answers {
            self.sent += 1;
            self.came += u32::from(answer.is_some());
        }
        self.late += late(answers);
    }
}

/// The probes of the size under test, and those of the largest one that left
/// between them (none where that is the one under test).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Test {
    pub(super) size: Count,
    pub(super) control: Count,
}

impl Test {
    fn and(self, more: Self) -> Self {
        Self {
            size: self.size.and(more.size),
            control: self.control.and(more.control),
        }
    }

    fn lost(self) -> u32 {
        self.size.lost() + self.control.lost()
    }

    /// Of the largest size (`used`: a smaller one is in use).
    fn of_top(self, used: bool) -> Said {
        let Count { came, late, .. } = self.size;
        let (least, one_in) = if used {
            (ENOUGH, ENOUGH)
        } else {
            (ANSWERS, KEPT_OF)
        };
        if late >= MIXED && late * MIXED_OF >= came {
            Said::Mixes
        } else if came >= least && late * one_in <= came {
            Said::Keeps
        } else if came >= ENOUGH {
            // (In doubt a smaller one.)
            Said::Mixes
        } else {
            Said::Unclear
        }
    }

    /// Of a smaller one, by what the largest does at the same time.
    fn of_smaller(self) -> Said {
        let (late, top) = (self.size.late, self.control);
        if late >= MIXED && late * 2 >= top.late {
            Said::Mixes
        } else if top.late >= SURE + SURE_MORE * late {
            Said::Keeps
        } else if top.came >= ENOUGH && top.late * ENOUGH <= top.came {
            Said::AllKeep
        } else if self.size.came >= DOUBT {
            Said::Doubt
        } else {
            Said::Unclear
        }
    }

    /// Nothing speaks against the size so far.
    fn seems_fine(self) -> bool {
        self.size.came >= ANSWERS && self.size.late * SURE_MORE <= self.control.late
    }
}

/// What the probes of one size said.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Keeps,
    Mixes,
    /// So does the largest by now.
    AllKeep,
    /// Not to be told on this line.
    Doubt,
    Unclear,
}

/// What a turn led to, for the log and the controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Told {
    /// Of this size it is known: another one is next.
    Next { mixes: bool, test: Test },
    /// Not clear yet; tested on after this long.
    Unclear { test: Test, pause: Duration },
    /// The search is over (`new`: with another result than the last one).
    Found { kept: Kept, test: Test, new: bool },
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
    /// A size that kept the order before, tested first of the smaller ones.
    guess: Option<u16>,
    /// The largest size known to keep the order, the smallest known not to.
    keeps: Option<u16>,
    mixes: Option<u16>,
    /// The probes of the size under test.
    test: Test,
}

impl Search {
    /// Over all of them, where packets of up to `used` are in use.
    fn new(path: Path, used: Option<u16>) -> Self {
        // (WireGuard: headers of 60 or 80 bytes before a multiple of 16.)
        let over = if path.encap.wireguard {
            let headers = path.encap.family.ip_udp() + mtu::WIREGUARD;
            path.pmtu.saturating_sub(headers) % STEP
        } else {
            0
        };
        let top = path.pmtu - over;
        let sizes = top.saturating_sub(BELOW)..top;
        Self {
            top,
            guess: used.filter(|size| sizes.contains(size) && (top - size).is_multiple_of(STEP)),
            keeps: None,
            mixes: None,
            test: Test::default(),
        }
    }

    /// Only whether the size in use still keeps the order.
    fn check(path: Path, used: Option<u16>) -> Self {
        let all = Self::new(path, used);
        Self {
            mixes: all.guess.map(|size| size + STEP),
            ..all
        }
    }

    fn least(&self) -> u16 {
        self.top.saturating_sub(BELOW)
    }

    /// The size to test now; `None`: the search is over.
    fn next(&self) -> Option<u16> {
        match (self.keeps, self.mixes) {
            (None, None) => Some(self.top),
            (None, Some(m)) => self
                .guess
                .filter(|size| *size < m)
                .or((m > self.least()).then_some(self.least())),
            (Some(k), Some(m)) => {
                let steps = (m - k) / STEP;
                (steps > 1).then(|| k + steps / 2 * STEP)
            }
            (Some(_), None) => None,
        }
    }

    /// The size whose probes leave between those of `size`.
    fn control(&self, size: u16) -> Option<u16> {
        (size < self.top).then_some(self.top)
    }

    /// What `test` says of the size tested now.
    fn says(&self, test: Test) -> Said {
        let Some(size) = self.next() else {
            return Said::Unclear;
        };
        if size == self.top {
            return test.of_top(self.guess.is_some());
        }
        match test.of_smaller() {
            // (In doubt the smaller one: the last that kept the order, or the
            // smallest of all. The one in use goes only where more of it came
            // late than chance does.)
            Said::Doubt if self.keeps.is_some() => Said::Mixes,
            Said::Doubt
                if size > self.least() && test.size.late * SURE_MORE > test.control.late =>
            {
                Said::Mixes
            }
            Said::Doubt => Said::Keeps,
            said => said,
        }
    }

    /// The size that is in use while the search goes on.
    fn meanwhile(&self) -> Option<u16> {
        self.mixes?;
        self.keeps
            .or_else(|| self.next().filter(|_| self.test.seems_fine()))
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
    /// What is in use, also while a search goes on.
    kept: Option<Kept>,
    /// What the last search ended with, when, and how many ended on this path.
    found: Option<Kept>,
    found_at: Option<Instant>,
    times: usize,
    /// When the next search begins on the same path.
    next: Option<Instant>,
    /// Until when no size is tested, and how many turns in a row lost too
    /// many.
    pause: Option<Instant>,
    lossy: u32,
}

/// What [`Order::path`] began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Begins {
    /// A search over all sizes.
    Search,
    /// A check of what was found.
    Check,
}

impl Order {
    /// The path is this one now. Another one than before is searched at
    /// once (what was found on the one before stays until then). `used`: the
    /// size in use from an earlier run.
    pub(super) fn path(
        &mut self,
        to: IpAddr,
        pmtu: u16,
        encap: mtu::Encap,
        used: Option<u16>,
        now: Instant,
    ) -> Option<Begins> {
        let path = Path { to, pmtu, encap };
        if self.path != Some(path) {
            self.path = Some(path);
            self.again();
        }
        if self.search.is_some() || self.next.is_some_and(|t| now < t) {
            return None;
        }
        let used = self.kept.map_or(used, Kept::size);
        let begins = if (1..=CHECKS.len()).contains(&self.times) {
            Begins::Check
        } else {
            Begins::Search
        };
        self.search = Some(match begins {
            Begins::Search => Search::new(path, used),
            Begins::Check => Search::check(path, used),
        });
        Some(begins)
    }

    /// Searches from the start with the next turn.
    pub(super) fn again(&mut self) {
        self.search = None;
        self.times = 0;
        self.next = None;
        self.pause = None;
        self.lossy = 0;
    }

    /// What is in use.
    pub(super) fn kept(&self) -> Option<Kept> {
        self.kept
    }

    /// The size to test now, and the one whose probes leave between its own.
    pub(super) fn next(&self, now: Instant) -> Option<(u16, Option<u16>)> {
        if self.pause.is_some_and(|until| now < until) {
            return None;
        }
        let search = self.search?;
        let size = search.next()?;
        Some((size, search.control(size)))
    }

    /// With the probes of `turn` the turn is over: enough is known, or too
    /// many were lost.
    fn over(&self, turn: Test) -> bool {
        turn.lost() > LOST
            || self
                .search
                .is_some_and(|search| match search.says(search.test.and(turn)) {
                    Said::Unclear => false,
                    // (A whole turn says it of the largest.)
                    Said::Keeps => turn.control.sent > 0,
                    _ => true,
                })
    }

    /// The probes of one more turn with `size` ended so.
    pub(super) fn tell(&mut self, size: u16, turn: Test, now: Instant) -> Option<Told> {
        let search = self.search.as_mut()?;
        let test = search.test.and(turn);
        let mixes = match search.says(test) {
            Said::Mixes => true,
            Said::Keeps => false,
            Said::AllKeep => {
                (search.keeps, search.mixes) = (Some(search.top), None);
                false
            }
            Said::Unclear | Said::Doubt => {
                search.test = test;
                let pause = if turn.lost() > LOST {
                    self.lossy += 1;
                    (PAUSE * (1 << (self.lossy - 1).min(6))).min(PAUSE_MAX)
                } else {
                    self.lossy = 0;
                    Duration::ZERO
                };
                self.pause = now.checked_add(pause);
                self.kept = search.meanwhile().map(Kept::UpTo).or(self.kept);
                return Some(Told::Unclear { test, pause });
            }
        };
        if mixes {
            search.mixes = Some(size);
        } else if search.keeps != Some(search.top) {
            search.keeps = Some(size);
        }
        search.test = Test::default();
        self.lossy = 0;
        if search.next().is_some() {
            self.kept = search.meanwhile().map(Kept::UpTo).or(self.kept);
            return Some(Told::Next { mixes, test });
        }
        let kept = search.found();
        self.search = None;
        let new = self.found.replace(kept) != Some(kept);
        self.kept = Some(kept);
        self.found_at = Some(now);
        // (Also where it is another one: a line that says something else every
        // time would be measured without end.)
        self.times += 1;
        let pause = CHECKS.get(self.times - 1).copied().unwrap_or(AGAIN);
        self.next = now.checked_add(pause);
        Some(Told::Found { kept, test, new })
    }

    /// What the status says of it.
    pub(super) fn status(&self, now: Instant) -> OrderStatus {
        let count = self.search.map_or(Count::default(), |s| s.test.size);
        OrderStatus {
            found: self.found.map(|kept| match kept {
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
    /// One turn of the test that `order` has now: probes of its size that
    /// leave [`GROUP`] at once, and those of the control in turn with them. It
    /// ends early where they are enough, or too many are lost.
    pub(super) async fn order(self, order: &Order, size: u16, control: Option<u16>) -> Test {
        let began = Instant::now();
        let mut turn = Test::default();
        for _ in 0..GROUPS {
            turn.size.add(&self.group(size).await);
            if let Some(top) = control {
                turn.control.add(&self.group(top).await);
            }
            if order.over(turn) || began.elapsed() >= LONGEST {
                break;
            }
        }
        turn
    }

    /// [`GROUP`] probes of `size` at once, without DF: the number of the
    /// answer each got.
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
                        true,
                        None,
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

    fn count(came: u32, late: u32, lost: u32) -> Count {
        Count {
            sent: came + lost,
            came,
            late,
        }
    }

    /// A whole turn in which so many of the size came late, and so many of
    /// the largest one between them.
    fn turn(late: u32, top: Option<u32>) -> Test {
        Test {
            size: count(TURN, late, 0),
            control: top.map_or(Count::default(), |late| count(TURN, late, 0)),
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
        while let Some((size, control)) = o.next(now) {
            sizes.push(size);
            assert!(sizes.len() <= 2 * TURNS, "{sizes:?}");
            let late = |size: u16| if size > limit { 9 } else { 0 };
            let test = turn(late(size), control.map(late));
            if let Some(Told::Found { kept, new, .. }) = o.tell(size, test, now) {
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
            let begins = o.path(HOME, pmtu, encap(family), None, now);
            assert_eq!(begins, Some(Begins::Search));
            let (found, new, sizes) = search(&mut o, limit, now);
            assert_eq!((found, new), (kept, true), "{pmtu} {limit}: {sizes:?}");
            assert_eq!(o.kept(), Some(kept));
            assert!(sizes.len() <= TURNS, "{sizes:?}");
            let headers = family.ip_udp() + mtu::WIREGUARD;
            assert!(sizes.iter().all(|s| s % 16 == headers % 16 && *s <= pmtu));
            assert!(kept != Kept::All || sizes.len() == 1);
        }
    }

    /// What was found is checked a minute after, then later and later, and
    /// searched anew after some hours; on another path at once.
    #[test]
    fn it_is_checked_and_measured_again() {
        let start = Instant::now();
        let v4 = encap(mtu::Family::V4);
        let mut o = Order::default();
        let mut now = start;
        o.path(HOME, 1500, v4, None, now);
        let (kept, new, _) = search(&mut o, 1460, now);
        assert_eq!((kept, new), (Kept::UpTo(1452), true));
        for (pause, begins, tested) in [
            (CHECKS[0], Begins::Check, vec![1452]),
            (CHECKS[1], Begins::Check, vec![1452]),
            (CHECKS[2], Begins::Check, vec![1452]),
            (AGAIN, Begins::Search, vec![1500, 1452, 1468]),
            (AGAIN, Begins::Search, vec![1500, 1452, 1468]),
        ] {
            let soon = now + pause - Duration::from_secs(1);
            assert_eq!(o.path(HOME, 1500, v4, None, soon), None);
            assert_eq!(o.next(soon), None);
            now += pause;
            assert_eq!(o.path(HOME, 1500, v4, None, now), Some(begins));
            // (Of the largest it takes far more to give a smaller one up.)
            let mut sizes = vec![];
            while let Some((size, control)) = o.next(now) {
                sizes.push(size);
                let late = |size: u16| if size > 1460 { 9 } else { 0 };
                let told = o.tell(size, turn(late(size), control.map(late)), now);
                if let Some(Told::Found { kept, new, .. }) = told {
                    assert_eq!((kept, new), (Kept::UpTo(1452), false));
                }
            }
            assert_eq!(sizes, tested, "{pause:?}");
        }
        // A size that a busy line let pass shows at the check, and the one
        // below is found. That one is checked later on.
        let mut o = Order::default();
        o.path(HOME, 1500, v4, None, now);
        assert_eq!(search(&mut o, 1470, now).0, Kept::UpTo(1468));
        now += CHECKS[0];
        o.path(HOME, 1500, v4, None, now);
        let (kept, new, sizes) = search(&mut o, 1460, now);
        assert_eq!((kept, new), (Kept::UpTo(1452), true));
        assert_eq!(sizes, [1468, 1404, 1436, 1452]);
        assert_eq!(o.path(HOME, 1500, v4, None, now + CHECKS[0]), None);
        let begins = o.path(HOME, 1500, v4, None, now + CHECKS[1]);
        assert_eq!(begins, Some(Begins::Check));
        // The peer is elsewhere, or a measurement is asked for: at once. A
        // smaller size goes only after several turns without a late one.
        let elsewhere = "198.51.100.7".parse().unwrap();
        let begins = o.path(elsewhere, 1500, v4, None, now);
        assert_eq!(begins, Some(Begins::Search));
        let (kept, new, sizes) = search(&mut o, 1500, now);
        assert_eq!((kept, new), (Kept::All, true));
        assert_eq!(sizes, [1500; 5]);
        o.again();
        let begins = o.path(elsewhere, 1500, v4, None, now);
        assert_eq!(begins, Some(Begins::Search));
        assert_eq!(size(&o, now), Some(1500));
    }

    /// The size an earlier run used is tested first of the smaller ones, and
    /// one that does not fit this path is not.
    #[test]
    fn a_size_in_use_is_tested_first() {
        let now = Instant::now();
        let v4 = encap(mtu::Family::V4);
        for (used, sizes) in [
            (1452, vec![1500, 1452, 1468]),
            (1420, vec![1500, 1420, 1452, 1468]),
            (1500, vec![1500, 1404, 1452, 1468]),
            (1440, vec![1500, 1404, 1452, 1468]),
            (1388, vec![1500, 1404, 1452, 1468]),
        ] {
            let mut o = Order::default();
            o.path(HOME, 1500, v4, Some(used), now);
            let found = search(&mut o, 1460, now);
            assert_eq!(found, (Kept::UpTo(1452), true, sizes), "{used}");
        }
    }

    /// A turn that does not decide is added to the next: at once where only
    /// few came late, after a pause that grows where many were lost. What
    /// was found before stays meanwhile.
    #[test]
    fn turns_that_say_nothing_clear_add_up() {
        let mut now = Instant::now();
        let v4 = encap(mtu::Family::V4);
        let mut o = Order::default();
        o.path(HOME, 1500, v4, None, now);
        assert_eq!(search(&mut o, 1460, now).0, Kept::UpTo(1452));
        o.again();
        o.path(HOME, 1500, v4, None, now);
        let test = turn(3, None);
        assert_eq!(
            o.tell(1500, test, now),
            Some(Told::Unclear {
                test,
                pause: Duration::ZERO
            })
        );
        assert_eq!(o.next(now), Some((1500, None)));
        let said = o.status(now);
        assert_eq!(
            (said.found, said.testing),
            (Some(OrderFound::UpTo), Some(1500))
        );
        assert_eq!((said.answers, said.late, said.next_secs), (96, 3, None));
        // A full line: the turn ends early.
        let lossy = Test {
            size: count(15, 0, 25),
            control: Count::default(),
        };
        let mut sum = test;
        for pause in [10, 20, 40, 80, 160, 320, 600, 600] {
            sum = sum.and(lossy);
            let pause = Duration::from_secs(pause);
            let told = o.tell(1500, lossy, now);
            assert_eq!(told, Some(Told::Unclear { test: sum, pause }));
            assert_eq!(o.status(now).next_secs, Some(pause.as_secs()));
            o.path(HOME, 1500, v4, None, now);
            assert_eq!(o.next(now), None, "not at once again");
            now += pause;
            o.path(HOME, 1500, v4, None, now);
            assert_eq!(size(&o, now), Some(1500));
        }
        assert_eq!(o.kept(), Some(Kept::UpTo(1452)));
        // Three and four late ones of 312 are enough.
        let sum = sum.and(turn(4, None));
        assert_eq!((sum.size.came, sum.size.late), (312, 7));
        assert_eq!(
            o.tell(1500, turn(4, None), now),
            Some(Told::Next {
                mixes: true,
                test: sum
            })
        );
        // The next size begins from nothing, with the largest beside it.
        assert_eq!(o.next(now), Some((1452, Some(1500))));
        assert_eq!(o.status(now).answers, 0);
    }

    /// The smallest size is in use as soon as nothing speaks against it, and
    /// each larger one once it is known to keep the order.
    #[test]
    fn a_smaller_size_is_in_use_before_the_search_is_over() {
        let now = Instant::now();
        let mut o = Order::default();
        o.path(HOME, 1500, encap(mtu::Family::V4), None, now);
        o.tell(1500, turn(9, None), now);
        assert_eq!((size(&o, now), o.kept()), (Some(1404), None));
        // As many late ones as of the largest: not this one.
        let mut other = o;
        other.tell(1404, turn(3, Some(4)), now);
        assert_eq!((size(&other, now), other.kept()), (Some(1404), None));
        o.tell(1404, turn(0, Some(2)), now);
        assert_eq!(o.kept(), Some(Kept::UpTo(1404)));
        assert_eq!(size(&o, now), Some(1404), "still tested");
        o.tell(1404, turn(0, Some(6)), now);
        assert_eq!(size(&o, now), Some(1452));
        o.tell(1452, turn(0, Some(5)), now);
        assert_eq!(o.kept(), Some(Kept::UpTo(1404)), "not known yet");
        o.tell(1452, turn(0, Some(5)), now);
        assert_eq!(o.kept(), Some(Kept::UpTo(1452)));
        assert_eq!(size(&o, now), Some(1468));
        assert_eq!(o.status(now).found, None);
    }

    #[test]
    fn a_size_keeps_the_order_only_where_the_largest_does_not() {
        let top = |came, late, used| {
            let test = Test {
                size: count(came, late, 0),
                control: Count::default(),
            };
            test.of_top(used)
        };
        assert_eq!(top(96, 0, false), Said::Keeps);
        assert_eq!(top(71, 0, false), Said::Unclear);
        assert_eq!(top(96, 1, false), Said::Unclear);
        assert_eq!(top(192, 1, false), Said::Keeps);
        assert_eq!(top(40, 5, false), Said::Mixes);
        assert_eq!(top(288, 5, false), Said::Unclear);
        assert_eq!(top(288, 6, false), Said::Mixes);
        assert_eq!(top(480, 7, false), Said::Mixes, "in doubt");
        assert_eq!(top(480, 4, false), Said::Keeps);
        // With a smaller one in use.
        assert_eq!(top(384, 0, true), Said::Unclear);
        assert_eq!(top(480, 1, true), Said::Keeps);
        assert_eq!(top(480, 2, true), Said::Mixes, "in doubt");

        let smaller = |late, came, of_top| {
            let test = Test {
                size: count(came, late, 0),
                control: count(came, of_top, 0),
            };
            test.of_smaller()
        };
        // Nothing late says nothing where nothing of the largest is, either.
        assert_eq!(smaller(0, 192, 0), Said::Unclear);
        assert_eq!(smaller(0, 96, 7), Said::Unclear);
        assert_eq!(smaller(0, 96, 8), Said::Keeps);
        // What let 1468 bytes pass on a busy line where 1452 was right.
        assert_eq!(smaller(1, 121, 3), Said::Unclear);
        assert_eq!(smaller(1, 200, 12), Said::Keeps);
        assert_eq!(smaller(5, 96, 7), Said::Mixes);
        assert_eq!(smaller(5, 192, 12), Said::Unclear);
        assert_eq!(smaller(3, DOUBT, 10), Said::Doubt);
        assert_eq!(smaller(0, 480, 1), Said::AllKeep);
    }

    /// Chances that do not hang on the clock.
    struct Chance(u64);

    impl Chance {
        fn is(&mut self, share: f64) -> bool {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            #[allow(clippy::cast_precision_loss)]
            let at = (self.0 >> 11) as f64 / (1u64 << 53) as f64;
            at < share
        }
    }

    /// A path that cuts packets above `cut`: one in `swaps` of those changes
    /// places with the packet behind it, which is one of somebody else in
    /// `busy` of the cases; whatever the size `noise` come late, and `lost`
    /// are lost.
    #[derive(Clone, Copy)]
    struct Line {
        cut: u16,
        swaps: f64,
        busy: f64,
        noise: f64,
        lost: f64,
    }

    impl Line {
        fn group(self, size: u16, chance: &mut Chance) -> [Option<u64>; GROUP] {
            let mut at: Vec<usize> = (0..GROUP).collect();
            for i in 0..GROUP - 1 {
                let cut = size > self.cut && chance.is(self.swaps) && !chance.is(self.busy);
                if cut || chance.is(self.noise) {
                    at.swap(i, i + 1);
                }
            }
            let mut answers = [None; GROUP];
            for (nth, probe) in at.into_iter().enumerate() {
                answers[probe] = (!chance.is(self.lost)).then_some(nth as u64);
            }
            answers
        }
    }

    /// What a run on such a line gives, over `secs`: what is in use at the
    /// end, after how long the first size was, and for how long one was that
    /// the path cuts.
    fn run(line: Line, used: Option<u16>, seed: u64, secs: u64) -> (Option<Kept>, u64, u64) {
        let mut chance = Chance(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut o = Order::default();
        let start = Instant::now();
        let (mut first, mut wrong, mut probes) = (secs, 0, 0);
        for at in (0..secs).step_by(7) {
            let now = start + Duration::from_secs(at);
            o.path(HOME, 1500, encap(mtu::Family::V4), used, now);
            if let Some((size, control)) = o.next(now) {
                let mut turn = Test::default();
                for _ in 0..GROUPS {
                    turn.size.add(&line.group(size, &mut chance));
                    if let Some(top) = control {
                        turn.control.add(&line.group(top, &mut chance));
                    }
                    if o.over(turn) {
                        break;
                    }
                }
                probes += turn.size.sent + turn.control.sent;
                o.tell(size, turn, now);
            }
            if let Some(size) = o.kept().and_then(Kept::size) {
                first = first.min(at);
                wrong += if size > line.cut { 7 } else { 0 };
            }
        }
        assert!(probes < 120 * TURN, "{probes} probes");
        (o.kept(), first, wrong)
    }

    /// On a quiet line and on a busy one, with and without what comes late
    /// anyway: the right size soon, and never for long one that the path cuts.
    #[test]
    fn a_busy_line_does_not_pass_for_one_that_keeps_the_order() {
        let quiet = Line {
            cut: 1460,
            swaps: 0.1,
            busy: 0.0,
            noise: 0.0,
            lost: 0.0,
        };
        let busy = Line { busy: 0.7, ..quiet };
        let noisy = Line {
            noise: 0.005,
            lost: 0.02,
            ..busy
        };
        for (name, line, exact, soon) in [
            ("quiet", quiet, 195, 14),
            ("busy", busy, 170, 60),
            ("noisy", noisy, 60, 60),
        ] {
            let (mut right, mut firsts, mut wrong, mut longest) = (0, vec![], 0, 0);
            for seed in 1..=200 {
                let (kept, first, cut) = run(line, None, seed, 3600);
                let size = kept.and_then(Kept::size);
                right += u32::from(size == Some(1452));
                firsts.push(first);
                wrong += u32::from(cut > 0);
                longest = longest.max(cut);
            }
            firsts.sort_unstable();
            println!(
                "{name}: {right} of 200 end with 1452, a size in use after {} s (nine of ten {} s), {wrong} with one that is cut, at most {longest} s",
                firsts[100], firsts[180]
            );
            assert!(right >= exact, "{name}: {right}");
            assert!(firsts[100] <= soon, "{name}: {}", firsts[100]);
            assert!(wrong <= 8, "{name}: {wrong}");
        }
        // Nothing is made of a path that keeps the order, nor of one that
        // mixes whatever the size.
        for (name, line, kept) in [
            ("whole", Line { cut: 1500, ..noisy }, Kept::All),
            ("mixes", Line { cut: 0, ..quiet }, Kept::None),
        ] {
            let runs = (1..=200).map(|seed| run(line, None, seed, 3600));
            let as_is = runs.filter(|(k, ..)| *k == Some(kept)).count();
            println!("{name}: {as_is} of 200 end with {kept:?}");
            assert!(as_is >= 180, "{name}: {as_is}");
        }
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
