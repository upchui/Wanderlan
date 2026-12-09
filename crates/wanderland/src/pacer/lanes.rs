//! The lanes of a tunnel in the pacer: a law per lane beside the tunnel's.
//!
//! A tunnel with WireGuard lanes runs a [`Law`](super::law::Law) per lane
//! for that lane's path (its FIFO, its share of a router's spread by hash)
//! and the tunnel's law, as on every tunnel, over the sum of the lanes for
//! the links they share (the access links of both boxes). A connection
//! takes the smaller room and the slower pacing of its lane and its tunnel
//! (the programs, `sys/win.rs`). Each law grows its window only where its
//! window bound the ACKs: the two levels need no other coupling for their
//! windows. This module is the rest, pure, per tick:
//!
//! - **Which law takes a loss** ([`Coord::split`]). Over the last second,
//!   per lane L: l_L its retransmissions (less D-SACKs), s_L its
//!   segments, p_L = Σ l_L / Σ s_L, busy_L where it sent enough for the
//!   budget to be a share of it (the law's `enough`). A device's CUBIC
//!   that overflows its path's FIFO falls below every window after each
//!   loss, so busy asks for no allowance.
//!
//!   | Second | Row | The tunnel law | Lane law L |
//!   |---|---|---|---|
//!   | ≥ 2 busy lanes, each busy p_L > budget / 2, the busy sum over the budget | shared | Σ l_L | 0 |
//!   | a busy lane over the budget otherwise (one busy lane among them) | path | 0 | l_L |
//!   | no busy lane over the budget | quiet | Σ l_tun,L | l_L − l_tun,L |
//!
//!   Loss on one lane while the others stay within the budget is its path:
//!   its law takes the edge and its cap stops the loss; the tunnel's window
//!   stays for the shared link. Loss on every busy lane at once is a link
//!   they share: the tunnel law takes it and the lane laws hold. With one
//!   busy lane the two cannot be told apart: the lane's law takes it, and
//!   the tunnel learns the shared link from shared seconds only. Below the
//!   budget each loss counts where the window that bound its connection
//!   is (l_tun,L: the connections the tunnel's window bound), as on a
//!   tunnel without lanes. The BPF cut of the tunnel's probe counts only
//!   the retransmissions of connections the tunnel bound; the tunnel law
//!   takes it but in a path second, and after one the programs cut no
//!   more until a second is no path one (a lane's own path is no edge of
//!   the tunnel's: else its law kept probing against a window it did not
//!   know was cut, or took a lane's edge for its own). Lane laws have no cut: they end a
//!   probe on a tick's loss over its budget.
//! - **One probe at a time** ([`holds`]). A lane's probe during the
//!   tunnel's would pass the shared edge and be misplaced, so at most one
//!   law of a tunnel probes or tests its knee; the others hold
//!   ([`TickIn::hold`](super::law::TickIn::hold)). A start (STARTUP,
//!   SEEDED) counts only while its window binds the senders. With none
//!   running, the law whose probe is due first is free (the tunnel's on a
//!   tie); while that is far off, the laws take turns of [`TURN_TICKS`]
//!   for their knee tests.
//! - **A lane busy alone** ([`Split::alone`]). Its law takes every loss
//!   over the budget, so its window alone holds its connections: the
//!   daemon lifts the tunnel's window above the room the lane's leaves,
//!   with no cap at the tunnel's edge. A tunnel's window that bound them
//!   too could only stay where it was: its probes stalled at the lane's
//!   window and met no loss, and the lane's probe could not pass the
//!   tunnel's edge. So the tunnel's law holds its probes and takes no turn
//!   meanwhile, and takes the edge the lane's law measured as its own where
//!   that is higher (the links the lanes share carried it): else a second
//!   busy lane met the tunnel's window at its old edge.
//! - **The tunnel's share where lanes bind** ([`fill`]). A connection on a
//!   narrow lane takes only what its lane gives, so the tunnel's share per
//!   connection and its pacing are what the lane-bound connections leave,
//!   shared by the others.

use std::collections::VecDeque;

use super::law::{Phase, TickOut};

/// The ticks of the rolling second.
pub const SECOND_TICKS: usize = 10;

/// A law's probe that is due later than this (s) leaves the turn to the
/// laws in order, for their knee tests.
const DUE_SOON: f64 = 2.0;

/// The ticks of a turn while no probe is due soon.
pub const TURN_TICKS: u64 = 20;

/// What one lane's counters gave in a tick.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LaneIn {
    /// Retransmissions of controlled connections, less their D-SACKs.
    pub lost: u64,
    /// Their part of connections the tunnel's window bound.
    pub lost_tun: u64,
    /// Every retransmission, less the D-SACKed ones.
    pub lost_all: u64,
    /// Segments sent for the first time.
    pub sent: u64,
}

/// How a second's losses are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// No busy lane lost over the budget.
    Quiet,
    /// Every busy lane lost: the links they share.
    Shared,
    /// Some lanes lost alone: their paths.
    Path,
}

/// The losses of a tick per law: (controlled, all), and which lanes were
/// busy over the second.
#[derive(Clone, Debug, PartialEq)]
pub struct Split {
    pub row: Row,
    pub tunnel: (u64, u64),
    pub lanes: Vec<(u64, u64)>,
    pub busy: Vec<bool>,
}

impl Split {
    /// The tunnel law takes the BPF cut of its probe: but in a second
    /// whose losses are the lanes' own paths, where the programs cut no
    /// more either (the daemon clears [`CF_CUT`](wanderlan_core::sys::pacer::CF_CUT)
    /// until a second is no such one).
    pub fn cut(&self) -> bool {
        self.row != Row::Path
    }

    /// The lane that was busy alone over the second: its law takes every
    /// loss over the budget (a path row), the tunnel's none.
    pub fn alone(&self) -> Option<usize> {
        let mut busy = (0..self.busy.len()).filter(|&l| self.busy[l]);
        match (busy.next(), busy.next()) {
            (Some(l), None) => Some(l),
            _ => None,
        }
    }
}

/// The rolling second of a tunnel's lanes.
#[derive(Clone, Debug, Default)]
pub struct Coord {
    second: VecDeque<Vec<LaneIn>>,
}

impl Coord {
    /// The tick's losses per law, on the second that ends with `now` (one
    /// entry per lane), for a loss `budget` (a share) and the law's
    /// `cut_min0` (the segments of the budget a second must hold to be
    /// judged).
    pub fn split(&mut self, now: &[LaneIn], budget: f64, cut_min0: u64) -> Split {
        if self.second.back().is_some_and(|t| t.len() != now.len()) {
            self.second.clear();
        }
        self.second.push_back(now.to_vec());
        while self.second.len() > SECOND_TICKS {
            self.second.pop_front();
        }
        let n = now.len();
        let mut lost = vec![0_u64; n];
        let mut sent = vec![0_u64; n];
        for t in &self.second {
            for (l, x) in t.iter().enumerate() {
                lost[l] += x.lost_all;
                sent[l] += x.sent;
            }
        }
        let busy: Vec<usize> = (0..n)
            .filter(|&l| budget * f(sent[l]) >= f(cut_min0))
            .collect();
        let p = |l: usize| f(lost[l]) / f(sent[l].max(1));
        let (bl, bs) = busy
            .iter()
            .fold((0, 0), |(a, b), &l| (a + lost[l], b + sent[l]));
        let row = if busy.len() >= 2
            && busy.iter().all(|&l| p(l) > budget / 2.0)
            && f(bl) / f(bs.max(1)) > budget
        {
            Row::Shared
        } else if busy.iter().any(|&l| p(l) > budget) {
            Row::Path
        } else {
            Row::Quiet
        };
        let sum = |g: &dyn Fn(&LaneIn) -> u64| now.iter().map(g).sum::<u64>();
        let (tunnel, lanes) = match row {
            Row::Shared => (
                (sum(&|x| x.lost), sum(&|x| x.lost_all)),
                now.iter()
                    .map(|x| (0, x.lost_all.saturating_sub(x.lost)))
                    .collect(),
            ),
            Row::Path => (
                (0, sum(&|x| x.lost_all.saturating_sub(x.lost))),
                now.iter().map(|x| (x.lost, x.lost_all)).collect(),
            ),
            Row::Quiet => (
                (
                    sum(&|x| x.lost_tun.min(x.lost)),
                    sum(&|x| x.lost_all.saturating_sub(x.lost - x.lost_tun.min(x.lost))),
                ),
                now.iter()
                    .map(|x| {
                        let own = x.lost - x.lost_tun.min(x.lost);
                        (own, x.lost_all.saturating_sub(x.lost_tun.min(x.lost)))
                    })
                    .collect(),
            ),
        };
        Split {
            row,
            tunnel,
            lanes,
            busy: (0..n).map(|l| busy.contains(&l)).collect(),
        }
    }
}

/// What [`holds`] needs of a law's last tick: whether its probe or knee
/// test runs, when its next probe is due (s), and whether its window bound
/// the senders (a law starts a probe only then).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Turn {
    pub running: bool,
    pub t_probe: f64,
    pub bound: bool,
}

impl Turn {
    /// The turn of a law that said `o` to a tick: bound as the law itself
    /// reads it for the start of its probe ([`TickOut::bound`]: its peak in
    /// flight at its window, or most ACKs at its allowance). On the share
    /// of ACKs alone, a law whose window bound senders with few ACKs at the
    /// edge counted as unbound here: another law had the turn, and the
    /// law held its due probe. A law that stepped aside is never bound (it
    /// writes no window): its stale probe, the first due, held every other
    /// law's.
    /// A start (STARTUP, SEEDED) runs only while its window binds: one
    /// whose senders stay below it (the lanes' windows bind them) holds no
    /// other law. A tunnel law's STARTUP held every lane law for as long as
    /// it ran, also where a lane's window held the senders below it: with
    /// one busy lane the losses are that lane's, so the STARTUP never met
    /// its own, and the lane's probe never came. On a real line one
    /// connection ran at the lane's first edge for minutes (33-38 Mbit/s,
    /// STARTUP at 4.6 MB beside it).
    pub fn of(o: &TickOut) -> Self {
        let bound = o.bound;
        Self {
            running: o.knee_test
                || matches!(o.phase, Phase::Refill | Phase::Up)
                || (matches!(o.phase, Phase::Startup | Phase::Seeded) && bound),
            t_probe: o.t_probe,
            bound,
        }
    }
}

/// Which laws of a tunnel hold this tick, from what each said the tick
/// before (`None`: none yet; the tunnel's first): the one whose probe or
/// knee test runs goes on and the others hold; with none running, of the
/// laws whose window binds the one whose probe is due first is free (the
/// earlier law on a tie), or, while no such probe is due within
/// `DUE_SOON`, the laws in turns of [`TURN_TICKS`] from `tick` (a law
/// whose window binds nothing would else hold the others for good).
pub fn holds(before: &[Option<Turn>], t: f64, tick: u64) -> Vec<bool> {
    let n = before.len();
    let running = before.iter().position(|o| o.is_some_and(|o| o.running));
    let free = running.unwrap_or_else(|| {
        let due = |l: usize| {
            before[l]
                .filter(|o| o.bound)
                .map_or(f64::INFINITY, |o| o.t_probe)
        };
        let first = (0..n).fold(0, |a, l| if due(l) < due(a) { l } else { a });
        #[allow(clippy::cast_possible_truncation)]
        if due(first) - t > DUE_SOON && n > 0 {
            (tick / TURN_TICKS % n as u64) as usize
        } else {
            first
        }
    });
    (0..n).map(|l| l != free).collect()
}

/// A lane at the fill: the share of its ACKs its own window bound over
/// those the tunnel's did (`bound`), its mean in flight, its delivery
/// rate (bytes/s) and its connections at an allowance.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LaneLoad {
    pub bound: bool,
    pub inflight: f64,
    pub rate: f64,
    pub n_bulk: u64,
}

/// The tunnel's share per connection and the rate it paces each at
/// (bytes/s) from its window `w`, its bandwidth `b` and its connections at
/// an allowance `n_bulk`: what the lanes whose own window binds leave,
/// shared by the connections the tunnel's window binds. Never below the
/// share of a tunnel without lanes (`w / n_bulk`, `b / n_bulk`): a lane's
/// load read high leaves the others no less than that.
pub fn fill(w: f64, b: f64, n_bulk: u64, lanes: &[LaneLoad]) -> (f64, f64) {
    let (mut f_l, mut r_l, mut n_l) = (0.0, 0.0, 0);
    for x in lanes.iter().filter(|x| x.bound) {
        f_l += x.inflight;
        r_l += x.rate;
        n_l += x.n_bulk;
    }
    let all = f(n_bulk.max(1));
    let n_t = f(n_bulk.saturating_sub(n_l).max(1));
    (
        ((w - f_l) / n_t).max(w / all),
        ((b - r_l) / n_t).max(b / all),
    )
}

#[allow(clippy::cast_precision_loss)]
fn f(x: u64) -> f64 {
    x as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lane(lost: u64, lost_tun: u64, sent: u64) -> LaneIn {
        LaneIn {
            lost,
            lost_tun,
            lost_all: lost,
            sent,
        }
    }

    #[test]
    fn loss_on_every_busy_lane_is_the_tunnel_s_and_on_one_the_lane_s() {
        let mut c = Coord::default();
        let s = c.split(&[lane(10, 0, 500), lane(8, 0, 400)], 0.01, 3);
        assert_eq!(s.row, Row::Shared);
        assert_eq!(s.tunnel, (18, 18));
        assert_eq!(s.lanes, vec![(0, 0), (0, 0)]);
        assert!(s.cut());

        let mut c = Coord::default();
        let s = c.split(&[lane(10, 4, 500), lane(0, 0, 400)], 0.01, 3);
        assert_eq!(s.row, Row::Path);
        assert_eq!(s.tunnel, (0, 0));
        assert_eq!(s.lanes, vec![(10, 10), (0, 0)]);
        assert!(!s.cut());

        // One busy lane: its path, its law alone.
        let mut c = Coord::default();
        let s = c.split(&[lane(10, 10, 500), lane(0, 0, 0)], 0.01, 3);
        assert_eq!(s.row, Row::Path);
        assert_eq!(s.lanes[0], (10, 10));
        assert_eq!(s.alone(), Some(0));
        let mut c = Coord::default();
        let s = c.split(&[lane(0, 0, 500), lane(0, 0, 400)], 0.01, 3);
        assert_eq!(s.alone(), None);
    }

    #[test]
    fn below_the_budget_a_loss_counts_where_its_window_bound_it() {
        let mut c = Coord::default();
        let s = c.split(&[lane(2, 1, 1000), lane(1, 0, 1000)], 0.01, 3);
        assert_eq!(s.row, Row::Quiet);
        assert_eq!(s.tunnel, (1, 1));
        assert_eq!(s.lanes, vec![(1, 1), (1, 1)]);
    }

    #[test]
    fn the_second_decides_not_the_tick() {
        let mut c = Coord::default();
        for _ in 0..9 {
            c.split(&[lane(0, 0, 100), lane(0, 0, 100)], 0.01, 3);
        }
        // 12 of 1000 on lane 0 over the second: over the budget; lane 1
        // none: the path of lane 0.
        let s = c.split(&[lane(12, 0, 100), lane(0, 0, 100)], 0.01, 3);
        assert_eq!(s.row, Row::Path);
        // A lane that sends too little for the budget is not busy.
        let mut c = Coord::default();
        let s = c.split(&[lane(12, 0, 1000), lane(3, 0, 100)], 0.01, 3);
        assert_eq!(s.row, Row::Path);
    }

    fn out(running: bool, t_probe: f64) -> Option<Turn> {
        Some(Turn {
            running,
            t_probe,
            bound: true,
        })
    }

    #[test]
    fn one_law_of_a_tunnel_probes_at_a_time() {
        let (a, b, c) = (out(false, 30.0), out(true, 20.0), out(false, 12.0));
        assert_eq!(holds(&[a, b, c], 10.0, 0), vec![true, false, true]);
        // None running: the first due; the tunnel's on a tie.
        let b = out(false, 20.0);
        assert_eq!(holds(&[a, b, c], 10.0, 0), vec![true, true, false]);
        let a = out(false, 12.0);
        assert_eq!(holds(&[a, b, c], 10.0, 0), vec![false, true, true]);
        // All far off: turns.
        assert_eq!(holds(&[a, b, c], 1.0, TURN_TICKS), vec![true, false, true]);
        assert_eq!(holds(&[None, None], 0.0, 0), vec![false, true]);
        // The first due binds nothing: the next.
        let a = Some(Turn {
            bound: false,
            ..a.unwrap()
        });
        assert_eq!(holds(&[a, b, c], 10.0, 0), vec![true, true, false]);
    }

    #[test]
    fn a_lane_that_binds_leaves_the_rest_to_the_others() {
        let lanes = [
            LaneLoad {
                bound: true,
                inflight: 100e3,
                rate: 10e6,
                n_bulk: 1,
            },
            LaneLoad {
                bound: false,
                inflight: 300e3,
                rate: 30e6,
                n_bulk: 2,
            },
        ];
        let (fair, rate) = fill(500e3, 50e6, 3, &lanes);
        assert!((fair - 200e3).abs() < 1.0);
        assert!((rate - 20e6).abs() < 1.0);
        // Without lanes that bind: today's share.
        let (fair, rate) = fill(500e3, 50e6, 3, &[LaneLoad::default()]);
        assert!((fair - 500e3 / 3.0).abs() < 1.0);
        assert!((rate - 50e6 / 3.0).abs() < 1.0);
    }
}
