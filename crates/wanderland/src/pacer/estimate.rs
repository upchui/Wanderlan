//! What the counters of a tunnel tell, tick by tick: the estimators of the
//! prototype of the controller (`Estimator.update` of `ctl3.py`): the rate,
//! the bandwidth, the round trip, the data in flight, the losses, who
//! sends, the rate of the line and the cut of a probe.
//!
//! Every tick the thread reads the counters the programs of the tunnel keep
//! ([`TunStat`]) and takes the deltas from the read before; they wrap at
//! 64 bits as the counters do. The first read only keeps the values. The
//! lowest RTT and the highest in flight come from the slot of the epoch the
//! programs used in the tick (the one written last): they reset it when
//! they see a new epoch.

use std::collections::VecDeque;
use std::fmt;

use wanderlan_core::sys::pacer::{CUT_TAG, RTT_UNIT_NS, TunStat, TunState};

/// The ticks of the bandwidth: B̂ is the highest rate of the last ten that
/// saw no loss and did not follow one.
const BHAT_TICKS: usize = 10;
/// The gain of the smoothed RTT, an EWMA of the means of the ticks.
const RS_GAIN: f64 = 1.0 / 8.0;
/// The window of the lowest RTT (ns).
const RMIN_WIN_NS: u64 = 10_000_000_000;
/// The window of the shares the status shows (ns).
const WIN60_NS: u64 = 60_000_000_000;
/// The ticks of the losses of the last second.
const L1_TICKS: usize = 10;
/// The window of the highest bandwidth, the rate of the line without a
/// speed test (ns).
const LINE_HOUR_NS: u64 = 3_600_000_000_000;
/// The rate of the line without a speed test is this x the highest
/// bandwidth. A connection's segments past its lead limit leave at the
/// rate of the line for the rest of its round: the clump an ACK-clocked
/// sender sends at once behind a line that delivers in slots (16 ms at
/// 100 Mbit/s, 200 KB) adds a fifth of itself to the queue at the line at
/// 1.25 x (40 KB, a FIFO of 64 KB holds it), a third at 1.5 x (67 KB), 90 %
/// at 1 Gbit/s. It stays above the pace the bandwidth gives a connection
/// (1.1 x B̂, `bhat_npk`), as a cap paces a window over 0.8 R̂s, and a
/// bandwidth below the line grows by as much per tick: what leaves at
/// 1.25 x B̂ arrives at that rate where the line has room.
pub const LINE_K: f64 = 1.25;
/// The rate of the line at least without a speed test, until the law of
/// the tunnel found an edge (bytes/s: 1 Gbit/s). The bandwidth alone made
/// the first tick of a slow start the line: the drain at the line rate and
/// the floor of the ramp held a delay line. Once the senders reached the
/// edge, the bandwidth is the line's.
pub const LINE_DEFAULT: f64 = 125e6;
/// Seconds per unit of the times of the RTT samples.
#[allow(clippy::cast_precision_loss)]
const RTT_UNIT_S: f64 = RTT_UNIT_NS as f64 / 1e9;

/// Who sends through a tunnel, as far as its pacer cares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Class {
    /// Every connection that sends is one of the box itself, and its TCP is
    /// BBR.
    Free,
    /// Devices behind the box send too, or the box with another TCP.
    #[default]
    Cubic,
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Free => "free",
            Self::Cubic => "cubic",
        })
    }
}

/// The cut of a probe the programs made (from [`TunState`]), as read in
/// the tick after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cut {
    /// The generation it was made in.
    pub generation: u32,
    /// The tunnel's in flight then (bytes).
    pub inflight: u64,
}

/// What one tick tells of a tunnel (times in s, rates in bytes/s, `0.0`
/// for an RTT: none).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Estimates {
    /// The time of the read (`CLOCK_MONOTONIC`).
    pub t: f64,
    /// The time since the read before.
    pub dt: f64,
    /// The rate of the tick: bytes delivered (`r`).
    pub r: f64,
    /// The bandwidth (`B̂`).
    pub bhat: f64,
    /// The smoothed RTT (`R̂s`).
    pub rs: f64,
    /// The mean RTT of the tick.
    pub rtt_mean: f64,
    /// The lowest RTT of the tick.
    pub rtt_min: f64,
    /// The lowest RTT of the last 10 s (`R_min`).
    pub r_min: f64,
    /// In flight, the mean over the ACKs of the tick (`F`, bytes; without
    /// ACKs the sum the programs keep, less the bias).
    pub f: f64,
    /// In flight, the highest of the tick (`F_pk`).
    pub f_pk: f64,
    /// The sum in flight the programs keep, less the bias.
    pub inflight: i64,
    /// Connections that sent new data in the tick (`n_act`).
    pub n_act: u64,
    /// ... of them of the box itself (`n_own`).
    pub n_own: u64,
    /// ... of them at their allowance (`n_bulk`; none while the pacer only
    /// measures).
    pub n_bulk: u64,
    /// Retransmissions of the connections the box rewrites less their
    /// D-SACKs (`L`; none while it only measures).
    pub l: u64,
    /// ... over the last second.
    pub l_1s: u64,
    /// Segments sent again less those reported twice, as a share of the
    /// segments sent, over 60 s.
    pub loss_60s: f64,
    /// ... since the tunnel is measured.
    pub loss_all: f64,
    /// Who sends ([`Class`]).
    pub class: Class,
    /// ACKs, new data or retransmissions went through in the tick.
    pub busy: bool,
    /// The rate of the line (`C_line`, [`Estimator::c_line`]).
    pub c_line: f64,
    /// What is free of it for one connection (`C_free`).
    pub c_free: f64,
    /// The share of the tick's ACKs from connections at their allowance
    /// (`None`: no ACK).
    pub at_allow: Option<f64>,
    /// The counter of the retransmissions of the controlled connections
    /// (not a delta).
    pub retrans_ctl: u64,
    /// Segments sent again, D-SACKs and segments with new data in the
    /// tick.
    pub retrans: u64,
    pub dsack: u64,
    pub sent_segs: u64,
    /// The cut of the probe, in the tick after the programs made it.
    pub cut: Option<Cut>,
}

/// The counts of a tick, or of the ticks of the last 60 s.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    /// Segments sent again.
    pub retrans: u64,
    /// Segments the receivers reported twice (D-SACK).
    pub dsack: u64,
    /// Segments with new data.
    pub sent: u64,
    /// First sightings after a gap (lost or reordered before the box).
    pub late: u64,
    /// Bytes of frames that are no TCP.
    pub nontcp_bytes: u64,
    /// TCP payload, the box's own and forwarded.
    pub tcp_bytes: u64,
}

impl Counts {
    fn add(&mut self, other: &Self) {
        self.retrans = self.retrans.saturating_add(other.retrans);
        self.dsack = self.dsack.saturating_add(other.dsack);
        self.sent = self.sent.saturating_add(other.sent);
        self.late = self.late.saturating_add(other.late);
        self.nontcp_bytes = self.nontcp_bytes.saturating_add(other.nontcp_bytes);
        self.tcp_bytes = self.tcp_bytes.saturating_add(other.tcp_bytes);
    }

    /// The share of the segments sent again that were lost: less those
    /// reported twice (they had arrived). First sightings are no loss of
    /// the tunnel.
    #[allow(clippy::cast_precision_loss)]
    fn loss(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        self.retrans.saturating_sub(self.dsack) as f64 / self.sent as f64
    }
}

/// The estimators of one tunnel.
#[derive(Debug, Default)]
pub struct Estimator {
    /// The counters as read last, and when (ns).
    prev: Option<(TunStat, u64)>,
    /// The rates of the last ticks, each with whether it saw no loss and
    /// did not follow one.
    rwin: VecDeque<(f64, bool)>,
    /// The tick before saw a loss.
    loss_prev: bool,
    bhat: f64,
    rs: f64,
    /// The lowest RTT of the ticks of the last 10 s that had one: when.
    rmins: VecDeque<(u64, f64)>,
    /// The counts of the ticks of the last 60 s: when.
    hist: VecDeque<(u64, Counts)>,
    /// `L` of the last ticks.
    l1: VecDeque<u64>,
    /// The counts since the tunnel is measured.
    total: Counts,
    class: Class,
    /// The rate of the line from the speed test (bytes/s of TCP payload).
    pub line: Option<f64>,
    /// The bandwidths of the last hour, one per 10 s at most: when (ns).
    bhat_hour: VecDeque<(u64, f64)>,
    /// The bandwidth at the last edge the law of the tunnel found (`None`:
    /// it found none yet with a bandwidth known).
    edge_bhat: Option<f64>,
    /// When the last cut was made (ns): each is read once.
    last_cut_ns: u64,
}

impl Estimator {
    /// One tick at `now` (ns): `st` the counters, `epoch` the one the
    /// programs used since the read before, `bias` what their sum in flight
    /// has too much, `box_cc` the TCP congestion control of the box. `None`
    /// for the first read.
    #[allow(clippy::cast_precision_loss)]
    pub fn update(
        &mut self,
        now: u64,
        st: &TunStat,
        epoch: u32,
        bias: i64,
        box_cc: &str,
    ) -> Option<Estimates> {
        let (prev, then) = self.prev.replace((*st, now))?;
        let dt = (now.saturating_sub(then) as f64 / 1e9).max(1e-6);
        let d = |field: fn(&TunStat) -> u64| field(st).wrapping_sub(field(&prev));
        let r = d(|s| s.delivered) as f64 / dt;
        let loss = d(|s| s.retrans_ctl) > 0;
        if self.rwin.len() == BHAT_TICKS {
            self.rwin.pop_front();
        }
        self.rwin.push_back((r, !loss && !self.loss_prev));
        self.loss_prev = loss;
        if let Some(best) = self
            .rwin
            .iter()
            .filter(|(_, ok)| *ok)
            .map(|(r, _)| *r)
            .reduce(f64::max)
        {
            self.bhat = best;
        }
        // The RTT: the mean of the tick from the sums, its lowest from the
        // slot of the epoch (the programs fill it until the next write).
        let (ep, slot_min, slot_fmax) = if epoch & 1 == 0 {
            (st.ep0, st.rtt_min0, st.fmax0)
        } else {
            (st.ep1, st.rtt_min1, st.fmax1)
        };
        let here = ep == u64::from(epoch);
        let rtt_cnt = d(|s| s.rtt_cnt);
        let rtt_mean = if rtt_cnt > 0 {
            d(|s| s.rtt_sum) as f64 * RTT_UNIT_S / rtt_cnt as f64
        } else {
            0.0
        };
        let rtt_min = if here && slot_min != u64::MAX {
            slot_min as f64 * RTT_UNIT_S
        } else {
            0.0
        };
        if rtt_mean > 0.0 {
            self.rs = if self.rs > 0.0 {
                self.rs + RS_GAIN * (rtt_mean - self.rs)
            } else {
                rtt_mean
            };
        }
        if rtt_min > 0.0 {
            self.rmins.push_back((now, rtt_min));
        }
        while self
            .rmins
            .front()
            .is_some_and(|(t, _)| t.saturating_add(RMIN_WIN_NS) < now)
        {
            self.rmins.pop_front();
        }
        let r_min = self
            .rmins
            .iter()
            .map(|(_, x)| *x)
            .reduce(f64::min)
            .unwrap_or(0.0);
        // In flight: the mean over the ACKs of the tick (signed values
        // summed), its peak from the slot.
        let fcnt = d(|s| s.fcnt);
        let inflight = st.inflight.saturating_sub(bias);
        let f = if fcnt > 0 {
            d(|s| s.fsum).cast_signed() as f64 / fcnt as f64
        } else {
            inflight.max(0) as f64
        };
        let f_pk = if here && fcnt > 0 {
            slot_fmax as f64
        } else {
            f
        };
        let l = d(|s| s.retrans_ctl).saturating_sub(d(|s| s.dsack_ctl));
        if self.l1.len() == L1_TICKS {
            self.l1.pop_front();
        }
        self.l1.push_back(l);
        let counts = Counts {
            retrans: d(|s| s.retrans_segs),
            dsack: d(|s| s.dsack_segs),
            sent: d(|s| s.sent_segs),
            late: d(|s| s.late_segs),
            nontcp_bytes: d(|s| s.nontcp_bytes),
            tcp_bytes: d(|s| s.own_bytes).saturating_add(d(|s| s.fwd_bytes)),
        };
        self.hist.push_back((now, counts));
        while self
            .hist
            .front()
            .is_some_and(|(t, _)| t.saturating_add(WIN60_NS) < now)
        {
            self.hist.pop_front();
        }
        self.total.add(&counts);
        // The bandwidths of the last hour, for the rate of the line.
        if self.bhat > 0.0
            && self
                .bhat_hour
                .back()
                .is_none_or(|(at, b)| now.saturating_sub(*at) >= 10_000_000_000 || self.bhat > *b)
        {
            self.bhat_hour.push_back((now, self.bhat));
        }
        while self
            .bhat_hour
            .front()
            .is_some_and(|(at, _)| at.saturating_add(LINE_HOUR_NS) < now)
        {
            self.bhat_hour.pop_front();
        }
        let c_line = self.c_line();
        let n_act = d(|s| s.act);
        let n_own = d(|s| s.act_own);
        let acks = d(|s| s.acks);
        // (Kept while no connection sends.)
        if n_act > 0 {
            self.class = if n_own == n_act && box_cc == "bbr" {
                Class::Free
            } else {
                Class::Cubic
            };
        }
        Some(Estimates {
            t: now as f64 / 1e9,
            dt,
            r,
            bhat: self.bhat,
            rs: self.rs,
            rtt_mean,
            rtt_min,
            r_min,
            f,
            f_pk,
            inflight,
            n_act,
            n_own,
            n_bulk: d(|s| s.bulk),
            l,
            l_1s: self.l1.iter().sum(),
            loss_60s: self.window().loss(),
            loss_all: self.total.loss(),
            class: self.class,
            busy: acks > 0 || d(|s| s.sent) > 0 || counts.retrans > 0,
            c_line,
            c_free: (c_line - r).max(c_line / n_act.max(1) as f64),
            at_allow: (acks > 0).then(|| (d(|s| s.lim_acks) as f64 / acks as f64).min(1.0)),
            retrans_ctl: st.retrans_ctl,
            retrans: counts.retrans,
            dsack: counts.dsack,
            sent_segs: counts.sent,
            cut: None,
        })
    }

    /// The law of the tunnel found the edge in the tick read last: the
    /// senders reached it (a loss at it, or they filled the window there).
    /// The bandwidths measure the line from then on, and the one then
    /// stands for it as long as no later edge replaces it, as the law keeps
    /// its edge: after an hour without traffic the next transfer's first
    /// ticks are no line. An edge without a bandwidth (no tick of the last
    /// ten delivered without loss) counts from the next one.
    pub fn edge(&mut self) {
        if self.bhat > 0.0 {
            self.edge_bhat = Some(self.bhat);
        }
    }

    /// The rate of the line (`C_line`): the speed test's; without one
    /// [`LINE_K`] x the highest bandwidth of the last hour and the one at
    /// the law's last edge, at least [`LINE_DEFAULT`] until the law found
    /// an edge.
    pub fn c_line(&self) -> f64 {
        if let Some(line) = self.line.filter(|l| *l > 0.0) {
            return line;
        }
        let best = self
            .bhat_hour
            .iter()
            .map(|(_, b)| *b)
            .fold(self.edge_bhat.unwrap_or(0.0), f64::max);
        let line = LINE_K * best;
        if self.edge_bhat.is_some() {
            line
        } else {
            line.max(LINE_DEFAULT)
        }
    }

    /// The cut of the probe the programs made in `generation` (the one
    /// written last), once: `state` as read in this tick.
    pub fn cut(&mut self, state: &TunState, generation: u32) -> Option<Cut> {
        let tag = u32::try_from(state.cut >> 32).unwrap_or(0);
        if tag != generation ^ CUT_TAG || state.cut_ns == 0 || state.cut_ns == self.last_cut_ns {
            return None;
        }
        self.last_cut_ns = state.cut_ns;
        Some(Cut {
            generation,
            inflight: state.cut_inflight,
        })
    }

    /// TCP moved through the tunnel since the read before: `st` has other
    /// data sent, ACKs or retransmissions (an idle tunnel, read once a
    /// second, gets a whole tick at once: a transfer that began would run
    /// up to a second without its law).
    pub fn moved(&self, st: &TunStat) -> bool {
        self.prev.as_ref().is_some_and(|(prev, _)| {
            st.sent != prev.sent || st.acks != prev.acks || st.retrans_segs != prev.retrans_segs
        })
    }

    /// The counts of the last 60 s.
    pub fn window(&self) -> Counts {
        let mut sum = Counts::default();
        for (_, counts) in &self.hist {
            sum.add(counts);
        }
        sum
    }
}

/// Counters as the programs would have made them, tick by tick (the `Sim`
/// of the prototype's tests).
#[cfg(test)]
pub(super) mod sim {
    use super::*;

    /// The MSS of the segments.
    pub const MSS: u64 = 1448;

    /// What goes through in a tick (times in s).
    #[derive(Debug, Clone, Default)]
    pub struct Traffic {
        pub delivered: u64,
        pub sent_segs: u64,
        pub retrans: u64,
        pub retrans_ctl: u64,
        pub dsack: u64,
        pub dsack_ctl: u64,
        pub late: u64,
        pub rtts: Vec<f64>,
        pub fl: Vec<i64>,
        pub act: u64,
        pub act_own: u64,
        pub bulk: u64,
        pub inflight: Option<i64>,
        pub own: u64,
        pub nontcp: u64,
        /// ACKs of connections at their allowance.
        pub lim_acks: u64,
    }

    /// The counters of one tunnel.
    #[derive(Debug, Clone)]
    pub struct Sim {
        pub stat: TunStat,
    }

    impl Default for Sim {
        fn default() -> Self {
            Self {
                stat: TunStat {
                    rtt_min0: u64::MAX,
                    rtt_min1: u64::MAX,
                    ..TunStat::default()
                },
            }
        }
    }

    impl Sim {
        /// The counters after a tick in `epoch` with `t`.
        pub fn tick(&mut self, epoch: u32, t: &Traffic) -> TunStat {
            let s = &mut self.stat;
            s.delivered += t.delivered;
            s.sent_segs += t.sent_segs;
            s.sent += t.sent_segs * MSS;
            s.retrans_segs += t.retrans;
            s.retrans_ctl += t.retrans_ctl;
            s.dsack_segs += t.dsack;
            s.dsack_ctl += t.dsack_ctl;
            s.late_segs += t.late;
            s.act += t.act;
            s.act_own += t.act_own;
            s.bulk += t.bulk;
            s.own_bytes += t.own;
            s.fwd_bytes += t.sent_segs * MSS - t.own.min(t.sent_segs * MSS);
            s.nontcp_bytes += t.nontcp;
            s.acks += if t.fl.is_empty() {
                u64::from(t.delivered > 0)
            } else {
                t.fl.len() as u64
            };
            s.lim_acks += t.lim_acks;
            let (ep, min, max, fmax) = if epoch & 1 == 0 {
                (&mut s.ep0, &mut s.rtt_min0, &mut s.rtt_max0, &mut s.fmax0)
            } else {
                (&mut s.ep1, &mut s.rtt_min1, &mut s.rtt_max1, &mut s.fmax1)
            };
            if *ep != u64::from(epoch) {
                *ep = u64::from(epoch);
                *min = u64::MAX;
                *max = 0;
                *fmax = 0;
            }
            for rtt in &t.rtts {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let units = (rtt / RTT_UNIT_S) as u64;
                s.rtt_sum += units;
                s.rtt_cnt += 1;
                *min = (*min).min(units);
                *max = (*max).max(units);
            }
            for f in &t.fl {
                s.fsum = s.fsum.wrapping_add(f.cast_unsigned());
                s.fcnt += 1;
                *fmax = (*fmax).max(*f);
            }
            if let Some(inflight) = t.inflight {
                s.inflight = inflight;
            }
            *s
        }
    }
}

#[cfg(test)]
mod tests {
    use super::sim::{Sim, Traffic};
    use super::*;

    /// The start of the ticks (ns).
    const T0: u64 = 1_000_000_000_000;
    /// A tick (ns).
    const TICK: u64 = 100_000_000;

    /// An estimator, its counters, and the epoch the programs use.
    struct Run {
        est: Estimator,
        sim: Sim,
        epoch: u32,
        now: u64,
        cc: &'static str,
    }

    impl Run {
        /// The first read done (at `T0`).
        fn new(cc: &'static str) -> Self {
            let mut run = Self {
                est: Estimator::default(),
                sim: Sim::default(),
                epoch: 1,
                now: T0,
                cc,
            };
            let st = run.sim.tick(run.epoch, &Traffic::default());
            assert_eq!(run.est.update(T0, &st, run.epoch, 0, cc), None);
            run.epoch = 2;
            run
        }

        /// A tick with `t`: the programs count in the epoch written last,
        /// then the daemon reads and writes the next.
        fn tick(&mut self, t: &Traffic) -> Estimates {
            let st = self.sim.tick(self.epoch, t);
            self.now += TICK;
            let e = self.est.update(self.now, &st, self.epoch, 0, self.cc);
            self.epoch += 1;
            e.expect("a tick after the first read")
        }

        fn ticks(&mut self, n: usize, t: &Traffic) -> Estimates {
            let mut last = None;
            for _ in 0..n {
                last = Some(self.tick(t));
            }
            last.expect("at least one tick")
        }
    }

    fn near(a: f64, b: f64, tolerance: f64) -> bool {
        (a - b).abs() <= tolerance
    }

    /// The values of `t_estimators` of the prototype: 10 ticks at
    /// 100 Mbit/s, RTT 20 and 30 ms, in flight 300 and 400 KB; a loss and
    /// the tick after it stay out of B̂.
    #[test]
    fn estimates_as_the_prototype() {
        let mut run = Run::new("cubic");
        let e = run.ticks(
            10,
            &Traffic {
                delivered: 1_250_000,
                sent_segs: 860,
                rtts: vec![0.020, 0.030],
                fl: vec![300_000, 400_000],
                act: 2,
                bulk: 1,
                ..Traffic::default()
            },
        );
        assert!(near(e.r, 12.5e6, 1.0), "r = delivered / dt: {}", e.r);
        assert!(near(e.bhat, 12.5e6, 1.0), "B̂: {}", e.bhat);
        assert!(near(e.rtt_mean, 0.025, 1e-4) && near(e.rtt_min, 0.020, 1e-4));
        assert!(near(e.rs, 0.025, 1e-4), "R̂s: {}", e.rs);
        assert!(near(e.r_min, 0.020, 1e-4));
        assert_eq!((e.f, e.f_pk), (350_000.0, 400_000.0));
        assert_eq!((e.n_act, e.n_bulk, e.class), (2, 1, Class::Cubic));
        // A controlled retransmission, and the tick after it.
        for retrans_ctl in [1, 0] {
            run.tick(&Traffic {
                delivered: 2_500_000,
                retrans_ctl,
                retrans: retrans_ctl,
                rtts: vec![0.03],
                fl: vec![1],
                ..Traffic::default()
            });
        }
        assert!(near(run.est.bhat, 12.5e6, 1.0), "B̂ without the loss");
        let e = run.tick(&Traffic {
            delivered: 2_500_000,
            rtts: vec![0.03],
            fl: vec![1],
            ..Traffic::default()
        });
        assert!(near(e.bhat, 25e6, 1.0), "the next tick raises B̂");
        assert_eq!((e.l, e.l_1s), (0, 1));
        assert_eq!(run.est.l1.iter().rev().nth(2), Some(&1));
        // R̂s moves by an eighth towards the mean of the tick.
        assert!(near(
            e.rs,
            0.025 + (0.03 - 0.025) * (1.0 - 0.875_f64.powi(3)),
            1e-4
        ));
        // A B̂ of ten ticks: one without traffic keeps it.
        let e = run.tick(&Traffic::default());
        assert!(near(e.bhat, 25e6, 1.0) && e.r == 0.0 && !e.busy);
    }

    /// The first read keeps the values; the deltas wrap at 64 bits, the sum
    /// in flight is signed; without ACKs F is the sum less the bias.
    #[test]
    fn deltas_wrap_and_in_flight_is_signed() {
        let mut est = Estimator::default();
        let mut st = TunStat {
            delivered: u64::MAX - 999,
            fsum: 10,
            ..TunStat::default()
        };
        assert_eq!(est.update(T0, &st, 1, 0, "cubic"), None);
        st.delivered = 500;
        // Two ACKs of -100 and -300 (the sum of the programs ran below
        // zero: an eviction it did not see yet).
        st.fsum = 10u64.wrapping_sub(400);
        st.fcnt = 2;
        let e = est.update(T0 + TICK, &st, 1, 0, "cubic").unwrap();
        assert!(near(e.r, 15_000.0, 1e-6));
        assert_eq!(e.f, -200.0);
        // No ACKs: the sum less the bias, never below zero; F_pk the same.
        st.inflight = 9_000;
        let e = est.update(T0 + 2 * TICK, &st, 2, 1_000, "cubic").unwrap();
        assert_eq!((e.f, e.f_pk, e.inflight), (8_000.0, 8_000.0, 8_000));
        let e = est.update(T0 + 3 * TICK, &st, 3, 10_000, "cubic").unwrap();
        assert_eq!((e.f, e.inflight), (0.0, -1_000));
        // Not a second since the read before: dt is no zero.
        let e = est.update(T0 + 3 * TICK, &st, 4, 0, "cubic").unwrap();
        assert_eq!(e.dt, 1e-6);
    }

    /// The lowest RTT and the peak in flight only from the slot of the
    /// epoch of the tick, `u64::MAX` none; R_min forgets after 10 s.
    #[test]
    fn the_slot_of_the_epoch_and_rtt_min() {
        let mut run = Run::new("cubic");
        let busy = |rtt: f64| Traffic {
            delivered: 1000,
            rtts: vec![rtt],
            fl: vec![5_000],
            ..Traffic::default()
        };
        let e = run.tick(&busy(0.010));
        assert!(near(e.rtt_min, 0.010, 1e-5) && e.f_pk == 5_000.0);
        // The programs filled the slot of another epoch (a write lost): the
        // slot of this one is stale, its minimum and peak are not used.
        let st = run.sim.tick(run.epoch + 2, &busy(0.005));
        run.now += TICK;
        let e = run.est.update(run.now, &st, run.epoch, 0, "cubic").unwrap();
        assert_eq!((e.rtt_min, e.f_pk), (0.0, e.f));
        assert!(near(e.r_min, 0.010, 1e-5), "R_min keeps the last 10 s");
        run.epoch += 3;
        // A slot of this epoch without a sample.
        let e = run.tick(&Traffic {
            fl: vec![7_000],
            ..Traffic::default()
        });
        assert_eq!(e.rtt_min, 0.0);
        assert_eq!(e.f_pk, 7_000.0);
        // 10 s on, the 10 ms are forgotten.
        for _ in 0..100 {
            run.tick(&busy(0.020));
        }
        let e = run.tick(&busy(0.020));
        assert!(near(e.r_min, 0.020, 1e-5), "R_min: {}", e.r_min);
    }

    /// The values of `t_loss_shares` of the prototype: 20 retransmissions,
    /// 5 D-SACKs and 2000 segments in 20 ticks; first sightings are never a
    /// loss. The 60 s forget what the total keeps.
    #[test]
    fn loss_shares_as_the_prototype() {
        let mut run = Run::new("cubic");
        let mut e = None;
        for i in 0..20 {
            e = Some(run.tick(&Traffic {
                delivered: 100_000,
                sent_segs: 100,
                retrans: if i % 2 == 1 { 2 } else { 0 },
                dsack: u64::from(i % 4 == 1),
                late: 3,
                ..Traffic::default()
            }));
        }
        let e = e.unwrap();
        assert!(near(e.loss_60s, 15.0 / 2000.0, 1e-12));
        assert!(near(e.loss_all, 15.0 / 2000.0, 1e-12));
        assert_eq!(e.l, 0);
        let w = run.est.window();
        assert_eq!((w.retrans, w.dsack, w.sent, w.late), (20, 5, 2000, 60));
        // A minute of segments without loss (the window holds the ticks of
        // the last 60 s and the one at its start).
        let e = run.ticks(
            601,
            &Traffic {
                sent_segs: 100,
                ..Traffic::default()
            },
        );
        assert_eq!(e.loss_60s, 0.0);
        assert!(near(e.loss_all, 15.0 / 62_100.0, 1e-12));
        assert_eq!(run.est.window().sent, 60_100);
    }

    /// The values of `t_class_free` of the prototype: free while every
    /// connection that sends is the box's own and its TCP is BBR; kept
    /// while none sends.
    #[test]
    fn the_class_is_free_only_for_the_box_with_bbr() {
        let mut run = Run::new("bbr");
        let own = |act, act_own| Traffic {
            delivered: 1,
            act,
            act_own,
            ..Traffic::default()
        };
        assert_eq!(run.ticks(2, &own(2, 2)).class, Class::Free);
        assert_eq!(run.tick(&own(3, 2)).class, Class::Cubic);
        assert_eq!(run.tick(&own(0, 0)).class, Class::Cubic);
        assert_eq!(run.tick(&own(1, 1)).class, Class::Free);
        assert_eq!(run.tick(&own(0, 0)).class, Class::Free);
        run.cc = "cubic";
        assert_eq!(run.tick(&own(1, 1)).class, Class::Cubic);
    }

    /// `rate` (bytes/s) through the tunnel by one connection, RTT 20 ms.
    fn at(rate: u64) -> Traffic {
        Traffic {
            delivered: rate / 10,
            rtts: vec![0.020],
            fl: vec![(rate / 50).cast_signed()],
            act: 1,
            bulk: 1,
            ..Traffic::default()
        }
    }

    /// Without a speed test the line is 1 Gbit/s at least until the law
    /// found its edge (one without a bandwidth known yet does not count),
    /// then 1.25 x the highest bandwidth of the last hour and the one at
    /// the edge, which stands for the line after an hour without traffic.
    /// A speed test's rate stays.
    #[test]
    fn the_line_is_measured_once_the_law_found_its_edge() {
        let mut run = Run::new("cubic");
        run.est.edge();
        let e = run.ticks(10, &at(12_500_000));
        assert!(near(e.bhat, 12.5e6, 1.0), "B̂: {}", e.bhat);
        assert_eq!((e.c_line, e.c_free), (LINE_DEFAULT, LINE_DEFAULT));
        run.est.edge();
        let e = run.tick(&at(12_500_000));
        assert!(near(e.c_line, 15.625e6, 1.0), "1.25 x B̂: {}", e.c_line);
        assert!(near(e.c_free, e.c_line, 1e-6), "one connection");
        let e = run.tick(&at(20_000_000));
        assert!(near(e.c_line, 25e6, 1.0), "a higher B̂: {}", e.c_line);
        // Idle, an hour later a trickle: the bandwidths of the hour are
        // gone, the edge's is the line.
        assert_eq!(run.ticks(10, &Traffic::default()).bhat, 0.0);
        run.now += LINE_HOUR_NS;
        let e = run.ticks(20, &at(10_000));
        assert!(near(e.bhat, 10_000.0, 1e-6), "B̂: {}", e.bhat);
        assert!(near(e.c_line, 15.625e6, 1.0), "the edge's: {}", e.c_line);
        // A speed test, below the floor too.
        run.est.line = Some(5e6);
        assert_eq!(run.tick(&at(12_500_000)).c_line, 5e6);
        let mut run = Run::new("cubic");
        run.est.line = Some(5e6);
        assert_eq!(run.tick(&at(12_500_000)).c_line, 5e6);
    }

    /// A line faster than 1 Gbit/s: 1.25 x B̂ before the edge too. Once the
    /// law found its edge at 2 Gbit/s on a line of 10 Gbit/s, what leaves
    /// at the line's rate arrives at it: B̂ grows by a quarter per tick, to
    /// the line in 8 ticks.
    #[test]
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn a_fast_line_grows_by_a_quarter_per_tick() {
        const LINE: f64 = 1.25e9;
        let mut run = Run::new("cubic");
        let e = run.ticks(10, &at(250_000_000));
        assert!(near(e.c_line, 312.5e6, 1.0), "{}", e.c_line);
        run.est.edge();
        let mut c_line = e.c_line;
        for tick in 1..=8 {
            let e = run.tick(&at(c_line.min(LINE) as u64));
            let bhat = (250e6 * LINE_K.powi(tick)).min(LINE);
            assert!(near(e.bhat, bhat, 1e3), "tick {tick}: B̂ {}", e.bhat);
            c_line = e.c_line;
        }
        assert!(near(c_line, LINE_K * LINE, 1e3), "{c_line}");
    }
}
