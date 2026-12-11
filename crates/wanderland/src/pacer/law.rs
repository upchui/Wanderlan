//! The control law of the pacer of a tunnel: from what the programs of the
//! tunnel counted in a tick (100 ms), how much the tunnel may have in
//! flight (`W`), and when to probe for more. A port of the law of the
//! prototype of the controller (`law3.py`: DESIGN 1.4 with the review's
//! changes and the rules the emulation of a real line forced), as it runs
//! there by default, with the prototype's later change for the box's own
//! BBR: the edge of its STARTUP is half the in flight at its loss. Its
//! variants for the experiments (the design read literally, the edge of
//! every probe from the start of its loss episode, a softer headroom
//! after a lowered window) are left out, and so are the loss shares it
//! keeps for its status: the daemon's estimators have them. Stepping
//! aside (DESIGN 1.7) differs, as the law controls no connection while it
//! measures only: it counts every retransmission less the D-SACKed ones,
//! not only those of the connections it controls (else a tunnel that
//! stepped aside would never act again), and while it measures only, a
//! queue counts without connections at their allowance (else only a
//! tick that lost more than the budget brought it back, which the loss
//! events of a CUBIC upload on a fast line never are); and only in a LAN:
//! a law on a tunnel in no LAN ([`TickIn::stay`]) acts as long as it runs
//! (DESIGN 1.7 meant the step aside for fast tunnels in a LAN; the
//! prototype paced every tunnel all along, and after a step aside the next
//! transfer left unpaced). And the cruise of the box's own BBR probes
//! where all its retransmissions over a second are more than the budget
//! while those it counts are not (a bbr under 0.8 x a window that no
//! longer binds it: law3 cruised on beside its loss). And a start of the
//! cubic class (STARTUP or SEEDED) that loses while fq is on the way to
//! the tunnel ([`TickIn::pace_soon`]) sets no edge: the prototype paced
//! every tunnel from the start, and the bursts of an unpaced slow start
//! lose far below the edge. And the first probe after STARTUP's
//! provisional edge comes early and grows fast (see `early_due`): law3
//! waited for its schedule (the cubic class's 10 s and more) and grew
//! 1.5 % per tick, 25 % at a time, so an edge that a slow start set far
//! below the line held the senders there for 10 s and more. And the
//! senders fill W (UP grows it, the cubic class's cruise loss brings the
//! probe forward) also where most ACKs of the tick come from connections
//! at their allowance (see `filled`): law3 read only the in flight sampled
//! at the ACKs, which ACKs that cover several segments leave further below
//! W than its slack at a small window, and no probe grew it there. And
//! where the senders change class after the law's start, the new class's
//! first probe is due within its first interval, and the start of its
//! senders is no cruise loss of the free class (see `switched`): law3 kept
//! the old class's next probe (the cubic class's, up to a minute away),
//! and took the losses of a bbr's STARTUP for a cruise that lost more
//! than the budget, whose W_lo held the box's bbr at a quarter of the
//! line until that probe. And a handful of segments moves nothing (see
//! `enough` and `above_floor`): a loss share counts only where the last
//! second (or the stretch it covers) carried enough segments that the
//! budget is a share of them at all, a share of one tick only where that
//! tick lost cut_min segments, and an edge comes only from an in flight
//! above the least window; STARTUP counts the senders' own loss only in
//! ticks above it. law3 took a share of one or two segments for a loss
//! over the budget and set the edge from what was in flight then, at
//! least the least window: on a near-idle tunnel (keepalives, a connection
//! that retries into a dead host, 7 segments sent again for each one sent
//! anew) the edge became 0.98 x 4 MSS, and a law in a LAN that stepped
//! aside acted again at that window.
//! And the cubic class's cruise has a W_lo too
//! (see `cubic_lo`): a second whose counted retransmissions are more than
//! the budget brings W to just below the in flight at which they
//! happened, at most to 0.7 x W per such second. law3's cubic class
//! answered a cruise loss only where W bound the senders (it brought the
//! probe forward), and a device's CUBIC that overflowed the line below W
//! lost 2.4 % of a download until a probe that never started. And the
//! cubic class's next probe is due where W held its senders for T0
//! without loss over the budget (see `held_due`): law3 kept its schedule,
//! up to a minute away where the probes had found the same edge, and a
//! seed below the line held a download at the seed for 12.7 s. And a due
//! probe (SEEDED's hold at the seed too) starts where W binds the senders
//! as UP judges it, by the tick's peak in flight or the ACKs at the
//! allowance (see `bound_now`; never while the law stepped aside): law3
//! read the ACKs at the allowance alone, and where the ACKs of a sender W
//! bound came in bunches, a probe due since a W_lo never started in 15
//! minutes. And W_lo does not outlive its senders: it goes after a second
//! without a transfer (see `lo_expire`), and the cubic class's probe is
//! due T0 after the last W_lo where W_lo binds them (see `lo_due`; not in
//! the competition mode, where W_lo is the yield). law3 cleared it only
//! at the next REFILL, and short uploads that a W_lo held ran at it for
//! as long as that probe did not come.
//!
//! Like BBRv3 it keeps an upper bound of the window, `W_hi` (inflight_hi:
//! 0.98 x the data in flight when a probe ended on loss), a lower one,
//! `W_lo` (inflight_lo: from a second of the cruise that lost more than
//! the budget), and on lines with a deep FIFO a knee (`W_knee`: the
//! window below which the rate falls). The tunnel cruises at the least of
//! them less a headroom `h`, and probes now and then: back up to the edge
//! (REFILL), then 1.5 % per tick (UP) until the losses pass the budget of
//! the probe (the programs cut it within the round: the BPF cut) or the
//! window ran 25 % past the old edge without loss.
//!
//! Who sends decides how it probes: the box's own BBR alone (class
//! `free`) probes every 2.5 s against the tunnel's budget per round; a
//! device behind the box with CUBIC (class `cubic`) loses 30 % of its
//! window at each loss event, so its probes come 10 s and more apart
//! (longer as the window grows: the time CUBIC needs to recover), and
//! with at most 1 % of loss. Beside an outside upload (the edge falls and
//! stays low after the free class gave way for a while) the free class
//! yields: 15 % of headroom and probes further apart (competition).
//!
//! Units: bytes of TCP payload, seconds, bytes per second. The caller owns
//! the clock ([`TickIn::t`]); nothing here blocks, reads files or touches
//! the kernel, so the same law runs at the speed of a test.

use std::collections::VecDeque;

use wanderlan_core::sys::pacer::{
    PH_CRUISE, PH_DOWN, PH_MEASURE, PH_REFILL, PH_SEEDED, PH_STARTUP, PH_UP,
};

use super::estimate::Class;

/// A GSO/GRO unit fq releases whole (bytes).
const GSO_MAX: f64 = 65536.0;
const INF: f64 = f64::INFINITY;
/// How long the law keeps the ticks of a probe (s): a probe that grows W is
/// over sooner, while STARTUP and a seed last until the first loss, on a
/// tunnel that carries little for weeks.
const PTICKS_KEEP: f64 = 60.0;

/// The constants of the law (those of `law3.Params`).
#[derive(Debug, Clone, PartialEq)]
pub struct Params {
    /// The nominal tick the probe steps assume (s).
    pub tick: f64,
    /// The headroom of the cubic class.
    pub h_cubic: f64,
    /// ... of the free class.
    pub h_free: f64,
    /// ... of the free class in the competition mode.
    pub h_comp: f64,
    /// The yield test: h_comp this long (at least 4 tau_rec).
    pub comp_yield: f64,
    /// The edge after the yield lower than before by this share (at least
    /// comp_k x the spread of the edges): someone took the room.
    pub comp_thr: f64,
    pub comp_k: f64,
    /// A failed test waits this long, doubling up to comp_quiet_max.
    pub comp_quiet0: f64,
    pub comp_quiet_max: f64,
    /// The competition mode ends after this at the latest.
    pub comp_max: f64,
    /// No test in the first minute of a tunnel (seed, first probes, b).
    pub comp_start: f64,
    /// A test waits this many times its yield after the start and the last.
    pub comp_duty: f64,
    /// b: the least rate of the blocks of this length in the cruises of
    /// the last bg_win.
    pub bg_block: f64,
    /// W_hi: this x the data in flight when a probe ended on loss.
    pub hi_factor: f64,
    /// A new edge below this x the old one counts after a second probe.
    pub hi_floor: f64,
    /// The cruise keeps at most this share of the edge's queue as margin.
    pub edge_frac: f64,
    /// Two edges within this share are the same.
    pub same_edge: f64,
    /// UP: the window grows by this share per tick.
    pub up_frac: f64,
    /// UP ends without loss this far past the old edge.
    pub up_end: f64,
    /// REFILL goes back up to this x the old edge.
    pub refill_to: f64,
    /// Its steps start at this share of the window.
    pub refill_frac: f64,
    /// The senders use the window: in flight at least this share of it
    /// (or most ACKs at the allowance, see `filled`).
    pub f_full: f64,
    /// ... in UP less this many MSS (the in flight is sampled at ACKs).
    pub up_slack: f64,
    /// The loss share of a probe of the cubic class at most.
    pub pb_cubic_max: f64,
    /// The cut of a probe: at least cut_min0 + cut_min_b x b x its age.
    pub cut_min0: u64,
    pub cut_min_b: f64,
    /// UP without growth this long (the senders below the window): DOWN.
    pub up_stall: f64,
    /// UP goes past up_end while the rate grew this share of the window.
    pub up_follow: f64,
    /// The early probe (the first after STARTUP's provisional edge) is due
    /// once the senders lost nothing for this long (s, at least win_rtts
    /// RTTs) ...
    pub fast_after: f64,
    /// ... and its UP grows by a step that doubles each round, at most
    /// this share of the window per round.
    pub fast_cap: f64,
    /// The probe intervals (s): the cubic class from T0 doubling to Tmax,
    /// at least k_T0 and k_Tmax x tau_rec.
    pub t0_cubic: f64,
    pub tmax_cubic: f64,
    pub t0_free: f64,
    pub tmax_free: f64,
    pub tmax_comp: f64,
    /// A random spread of the intervals (+-).
    pub t_rand: f64,
    pub k_t0: f64,
    pub k_tmax: f64,
    pub k_tcomp: f64,
    /// The windows of B^, the W_lo rule, b and R_min (s).
    pub bhat_win: f64,
    pub lo_win: f64,
    pub bg_win: f64,
    pub rmin_win: f64,
    /// The cubic class's W_lo comes down at most to this share of W per
    /// second that lost more than the budget (BBRv3's beta).
    pub lo_step: f64,
    /// W_lo goes after the tunnel carried no transfer for this long (s, at
    /// least win_rtts RTTs; see `lo_expire`).
    pub lo_idle: f64,
    /// Windows of at least this many RTTs.
    pub win_rtts: f64,
    /// The seed: REFILL after this long at it (s).
    pub seed_hold: f64,
    /// ... unless the rate is this share of the line.
    pub seed_full: f64,
    /// Without an edge: this x the line rate x the RTT.
    pub seed_bdp: f64,
    /// An edge older than this is no seed (s).
    pub seed_age: f64,
    /// STARTUP starts at this many MSS.
    pub startup_w: f64,
    /// ... and grows by min(2^(dt/R), this) per tick.
    pub startup_gmax: f64,
    /// The free class's STARTUP edge: the in flight at its loss / this
    /// (1: the in flight as it is).
    pub startup_free_div: f64,
    /// The rate trigger: blocks of this length (s).
    pub trig_block: f64,
    pub trig_rise: f64,
    pub trig_allow: f64,
    pub trig_min_blocks: usize,
    pub trig_k: f64,
    pub trig_floor: f64,
    /// The knee test: the window x knee_step for knee_ticks ticks.
    pub knee_step: f64,
    pub knee_ticks: i64,
    pub knee_pass: f64,
    pub knee_passes: u32,
    pub knee_set: f64,
    pub knee_gap: f64,
    pub knee_desc_gap: f64,
    pub knee_fail_gap: f64,
    pub knee_quiet: f64,
    pub knee_age: f64,
    pub knee_up: f64,
    pub knee_gain: f64,
    pub knee_rises: u32,
    /// The knee test aimed by the round trip (`knee`): its step from the
    /// share of the smoothed RTT that is no queue (R_base / R^s x
    /// knee_aim_margin, within knee_step_min and knee_step_max; above the
    /// latter no test runs), its verdict on the mean rate of
    /// knee_meas_ticks ticks after its first round trip against that of
    /// the knee_r0_ticks cruise ticks before it, one pass enough where its
    /// RTT fell by half the queue it took away, a fail that blocks only
    /// the windows below 1.25 x its own, the knee knee_set x the least
    /// window that passed, the quiet before a test up to knee_quiet_loss x
    /// the budget lost and knee_quiet_allow of its ticks at the allowance.
    /// Off: the prototype's test (`Params::prototype_knee`).
    pub knee_aim: bool,
    pub knee_aim_margin: f64,
    pub knee_step_min: f64,
    pub knee_step_max: f64,
    pub knee_meas_ticks: i64,
    pub knee_r0_ticks: usize,
    pub knee_quiet_loss: f64,
    pub knee_quiet_allow: f64,
    pub knee_floor_up: f64,
    /// R_base: the least RTT of the last knee_base_win seconds (TCP's, and
    /// the tunnel's probes, [`TickIn::rtt_probe`]).
    pub knee_base_win: f64,
    /// The lead limit while ramping (s).
    pub lead_ramp: f64,
    /// The lead limit at the cap: 2 R within these (s).
    pub lead_lo: f64,
    pub lead_hi: f64,
    /// No shrink of a cap this long after its allowance (s), at least
    /// bbr's ProbeRTT and 2 R.
    pub hold: f64,
    pub probe_rtt_mode: f64,
    /// fq's limits at least.
    pub fq_limit_min: u32,
    pub fq_flow_min: u32,
    /// Stepping aside (DESIGN 1.7): act only after a loss over the budget
    /// or a queue within the last aside_after seconds (but in no LAN:
    /// [`TickIn::stay`]).
    pub step_aside: bool,
    pub aside_after: f64,
    /// A queue: the smoothed RTT above the least by this (s) or share.
    pub queue_min: f64,
    pub queue_frac: f64,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            tick: 0.1,
            h_cubic: 0.05,
            h_free: 0.02,
            h_comp: 0.15,
            comp_yield: 20.0,
            comp_thr: 0.05,
            comp_k: 2.5,
            comp_quiet0: 60.0,
            comp_quiet_max: 1800.0,
            comp_max: 1800.0,
            comp_start: 60.0,
            comp_duty: 2.0,
            bg_block: 5.0,
            hi_factor: 0.98,
            hi_floor: 0.85,
            edge_frac: 0.5,
            same_edge: 0.03,
            up_frac: 0.015,
            up_end: 1.25,
            refill_to: 0.99,
            refill_frac: 0.005,
            f_full: 0.97,
            up_slack: 2.0,
            pb_cubic_max: 0.01,
            cut_min0: 3,
            cut_min_b: 3.0,
            up_stall: 1.0,
            up_follow: 0.5,
            fast_after: 1.0,
            fast_cap: 0.0625,
            t0_cubic: 10.0,
            tmax_cubic: 60.0,
            t0_free: 2.5,
            tmax_free: 2.5,
            tmax_comp: 20.0,
            t_rand: 0.2,
            k_t0: 1.5,
            k_tmax: 8.0,
            k_tcomp: 4.0,
            bhat_win: 1.0,
            lo_win: 1.0,
            bg_win: 60.0,
            rmin_win: 10.0,
            lo_step: 0.7,
            lo_idle: 1.0,
            win_rtts: 10.0,
            seed_hold: 1.0,
            seed_full: 0.95,
            seed_bdp: 0.9,
            seed_age: 3600.0,
            startup_w: 32.0,
            startup_gmax: 16.0,
            startup_free_div: 2.0,
            trig_block: 3.0,
            trig_rise: 0.10,
            trig_allow: 0.8,
            trig_min_blocks: 4,
            trig_k: 1.3,
            trig_floor: 0.02,
            knee_step: 0.8,
            knee_ticks: 2,
            knee_pass: 0.97,
            knee_passes: 2,
            knee_set: 1.05,
            knee_gap: 60.0,
            knee_desc_gap: 1.0,
            knee_fail_gap: 600.0,
            knee_quiet: 2.0,
            knee_age: 3600.0,
            knee_up: 1.15,
            knee_gain: 1.03,
            knee_rises: 2,
            knee_aim: true,
            knee_aim_margin: 1.05,
            knee_step_min: 0.6,
            knee_step_max: 0.92,
            knee_meas_ticks: 3,
            knee_r0_ticks: 5,
            knee_quiet_loss: 0.5,
            knee_quiet_allow: 0.8,
            knee_floor_up: 1.25,
            knee_base_win: 600.0,
            lead_ramp: 0.003,
            lead_lo: 0.020,
            lead_hi: 0.200,
            hold: 1.0,
            probe_rtt_mode: 0.2,
            fq_limit_min: 10_000,
            fq_flow_min: 1_000,
            step_aside: false,
            aside_after: 600.0,
            queue_min: 0.005,
            queue_frac: 0.5,
        }
    }
}

impl Params {
    /// The params of the prototype's knee test (`law3.py`): a step to 0.8 x
    /// W judged by the rate of its last tick against the 2 ticks before,
    /// three passes in a row 3 s apart for the first knee at 0.9 x the
    /// window before the step, a fail that blocks every test for 60 s
    /// doubling to 10 min. The records of the prototype were made with it.
    #[cfg(test)]
    pub fn prototype_knee() -> Self {
        Self {
            knee_passes: 3,
            knee_set: 0.9,
            knee_desc_gap: 3.0,
            knee_aim: false,
            ..Self::default()
        }
    }
}

/// What the programs of the tunnel counted in a tick (deltas over the
/// tick unless said otherwise; `law3.TickIn`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct TickIn {
    /// The end of the tick (monotonic, s).
    pub t: f64,
    /// Its length (s).
    pub dt: f64,
    /// Payload bytes delivered.
    pub delivered: f64,
    /// The mean in flight of the tunnel over the tick.
    pub inflight: f64,
    /// Its peak in the tick.
    pub inflight_pk: f64,
    /// The in flight at the read (0: not known).
    pub inflight_now: f64,
    /// RTT samples of the tick (s), their number and the least.
    pub rtt_sum: f64,
    pub rtt_cnt: u64,
    pub rtt_min: f64,
    /// Segments sent for the first time.
    pub sent_segs: u64,
    /// Retransmitted segments of controlled connections, and their
    /// D-SACKed ones.
    pub retrans_ctl: u64,
    pub dsack_ctl: u64,
    /// Every retransmission, and the D-SACKed ones.
    pub retrans_all: u64,
    pub dsack_all: u64,
    /// The counter of the controlled retransmissions (not a delta).
    pub retrans_ctl_abs: u64,
    /// Connections at their allowance.
    pub n_bulk: u64,
    /// The share of the tick's ACKs from connections at their allowance.
    pub at_allow: f64,
    /// The BPF cut of the probe: the generation it fired in and the in
    /// flight then (none: `None`).
    pub cut_gen: Option<u32>,
    pub cut_inflight: f64,
    /// Every active connection is the box's own, with BBR.
    pub free: bool,
    /// fq paces the tunnel soon: it is asked for and not in place yet (for
    /// a few seconds at most), or began to pace a few round trips ago at
    /// most (what left before may still be lost and sent again). Not in
    /// `law3.TickIn`: the prototype paced every tunnel from the start.
    pub pace_soon: bool,
    /// The tunnel is in no LAN: its law does not step aside. Not in
    /// `law3.TickIn`: the prototype paced every tunnel all along.
    pub stay: bool,
    /// Start no probe and no knee test (one that runs goes on): another law
    /// of the same tunnel probes or tests (the lanes of a tunnel probe one
    /// at a time), or a trial of the lanes' ports runs.
    pub hold: bool,
    /// The round trip of the tunnel's own probes (s; 0: none): a part of
    /// the knee test's R_base (a probe behind a queue only raises it).
    pub rtt_probe: f64,
}

/// A phase of the law.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Stepped aside: measuring only.
    Measure,
    /// The first probe without a seed: the window doubles per round.
    Startup,
    /// The first probe from a seed.
    Seeded,
    /// Back up to the edge.
    Refill,
    /// Above it, 1.5 % per tick.
    Up,
    /// Down after the probe, to the cruise.
    Down,
    /// At the target.
    Cruise,
}

impl Phase {
    /// Its number in the control of the programs (`PH_*`).
    pub fn code(self) -> u32 {
        match self {
            Self::Measure => PH_MEASURE,
            Self::Startup => PH_STARTUP,
            Self::Seeded => PH_SEEDED,
            Self::Refill => PH_REFILL,
            Self::Up => PH_UP,
            Self::Down => PH_DOWN,
            Self::Cruise => PH_CRUISE,
        }
    }

    /// Its name, as the log and the status say it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Measure => "MEASURE",
            Self::Startup => "STARTUP",
            Self::Seeded => "SEEDED",
            Self::Refill => "REFILL",
            Self::Up => "UP",
            Self::Down => "DOWN",
            Self::Cruise => "CRUISE",
        }
    }

    /// A probe: the BPF cut is armed.
    pub fn probes(self) -> bool {
        matches!(self, Self::Seeded | Self::Startup | Self::Refill | Self::Up)
    }
}

/// The competition mode of the free class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comp {
    Off,
    /// Yielding, to see whether someone takes the room.
    Test,
    On,
}

/// What the law decided in a tick (`law3.TickOut`, the parts the daemon
/// uses).
#[derive(Debug, Clone, PartialEq)]
pub struct TickOut {
    /// The tunnel's in-flight target (allow), and per connection at its
    /// allowance.
    pub w: f64,
    pub fair: f64,
    pub phase: Phase,
    /// W bound the senders in this tick (see `filled`): where its probe is
    /// due, the law starts it only then. Never while it stepped aside (not
    /// `act`): the programs write no window then.
    pub bound: bool,
    /// Bumped at REFILL and DOWN.
    pub generation: u32,
    /// Act: rewrite windows, write departure times (not: stepped aside).
    pub act: bool,
    /// The tick lost more than the budget as the step aside counts it (see
    /// `Law::lost_now`): what has fq pace a tunnel in a LAN for a while.
    pub lost: bool,
    /// The BPF cut: segments since `retrans_at_gen` that end the probe,
    /// and what the allowance falls to then (a share of the in flight).
    pub cut_segs: u64,
    pub retrans_at_gen: u64,
    pub h_cut: f64,
    /// Growth per acked byte.
    pub grow_k: f64,
    /// The cap hold, the lead limits at the cap and while ramping (s).
    pub hold: f64,
    pub lead_max: f64,
    pub lead_ramp: f64,
    /// What fq needs: packets in all, and of one flow.
    pub fq_limit: u32,
    pub fq_flow_limit: u32,
    /// The bounds, for the status and the log.
    pub w_hi: Option<f64>,
    pub w_lo: Option<f64>,
    pub w_knee: Option<f64>,
    pub h: f64,
    pub class: Class,
    pub competition: bool,
    /// The background loss of the cruise (segments per s).
    pub b: f64,
    /// The probe interval, and when the next probe is due.
    pub interval: f64,
    pub t_probe: f64,
    /// A knee test runs.
    pub knee_test: bool,
    /// The probes since the start.
    pub probes: u64,
    /// What happened in this tick, in words (the phases it entered among
    /// them).
    pub events: Vec<String>,
}

/// The random numbers of the probe schedule (xorshift64): the same
/// sequence in the tests of the port as in the runs of `law3.py` they
/// compare with.
#[derive(Debug, Clone)]
pub struct Rng(u64);

impl Rng {
    /// From `seed` (0: a fixed one).
    pub fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// In [0, 1).
    #[allow(clippy::cast_precision_loss)]
    fn random(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 * (1.0 / 9_007_199_254_740_992.0)
    }

    /// In [a, b) (`random.uniform`).
    fn uniform(&mut self, a: f64, b: f64) -> f64 {
        a + (b - a) * self.random()
    }
}

/// How a law starts: the MSS, the budget, the clock, the line and the
/// round trip where known, the seed (the last edge and its age), its first
/// generation and the counter of the controlled retransmissions then.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Start {
    pub mss: f64,
    /// The loss budget (a share: 0.005 is 0.5 %).
    pub budget: f64,
    pub t0: f64,
    /// The line rate from the speed test (TCP payload, B/s).
    pub c_line_test: Option<f64>,
    /// The round trip of the tunnel (s).
    pub probe_rtt: Option<f64>,
    /// The last edge of the tunnel, and how old it is (s).
    pub last_w_hi: Option<f64>,
    pub last_w_hi_age: Option<f64>,
    /// The generation of its first probe, and `stat.retrans_ctl` then
    /// (where its cut counts from): 0 and 0 for the first law of a
    /// tunnel. A law after one before goes on after that one's generations,
    /// from the counter as it is: the programs keep the cut of a probe by
    /// its generation, and the counter of the tunnel.
    pub generation: u32,
    pub retrans_abs: u64,
}

/// A tick of the ones that hold the last second (and the knee test's
/// two): what the W_lo rule, the knee test and the rate before UP read;
/// besides the controlled retransmissions (`l`) all of them, less the
/// D-SACKed ones (`lall`); the mean in flight and its peak (`pk`).
#[derive(Debug, Clone, Copy)]
struct Win1 {
    t: f64,
    l: u64,
    lall: u64,
    sent: u64,
    f: f64,
    pk: f64,
    at_allow: f64,
    r: f64,
    /// The mean RTT of the tick (0: no sample).
    rtt: f64,
}

/// A knee test: the window before it, the rate then, ticks left, whether
/// it saw loss, the least in flight during it; the aimed test also its
/// window, the RTT before it, the ticks of its first round trip (not
/// judged) and the sums of the rate and the RTT of the ticks after.
#[derive(Debug, Clone, Copy)]
struct KneeTest {
    w: f64,
    r0: f64,
    left: i64,
    loss: bool,
    fmin: f64,
    wt: f64,
    rtt0: f64,
    skip: i64,
    r_sum: f64,
    r_n: f64,
    rtt_sum: f64,
    rtt_n: f64,
}

/// The law of one tunnel.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct Law {
    p: Params,
    mss: f64,
    /// The loss budget (a share); may change while it runs.
    pub budget: f64,
    rng: Rng,
    c_test: Option<f64>,
    /// The smoothed RTT: the probe's at first, then an EWMA of the ticks.
    rs: Option<f64>,
    t: f64,
    t_start: f64,
    // The estimators.
    f: f64,
    f_pk_prev: f64,
    rtt_win: VecDeque<(f64, f64)>,
    r_min: Option<f64>,
    rates: VecDeque<(f64, f64)>,
    after_loss: bool,
    bhat: f64,
    bh_hour: VecDeque<(i64, f64)>,
    c_line: f64,
    win1: VecDeque<Win1>,
    /// The segments sent in each tick of the last second (10 RTTs at
    /// least): what the tunnel carried, never cleared (see `enough`).
    sent1: VecDeque<(f64, u64)>,
    /// The mean rate of the last cruise (set at REFILL).
    cr_rate: f64,
    b: f64,
    cls: Class,
    // The model.
    w_hi: Option<f64>,
    w_hi_low: Option<f64>,
    w_lo: f64,
    w_knee: Option<f64>,
    r_knee: Option<f64>,
    t_knee: f64,
    /// UPs in a row that ended above the knee's rate.
    knee_rises: u32,
    comp: Comp,
    comp_ref: Option<f64>,
    /// Test: when the yield ends; on: when the next check is.
    comp_t: f64,
    comp_quiet_until: f64,
    comp_quiet: f64,
    last_edge: Option<f64>,
    /// |ln(edge / edge before)| outside competition (the last 12).
    dlog: VecDeque<f64>,
    comp_half: f64,
    comp_y: f64,
    comp_sched_until: f64,
    comp_seen: Vec<f64>,
    comp_on_since: f64,
    last_was_loss: bool,
    edges_hist: VecDeque<f64>,
    edge_found: bool,
    /// When this law measured W_hi as it is (its clock), and the bandwidth
    /// then: the seed of the next start (none: no W_hi, or the seed's).
    edge_t: Option<f64>,
    edge_bhat: f64,
    /// This tick lost more than the budget (`lost_now`).
    lost: bool,
    bg_blocks: VecDeque<(f64, f64, f64)>,
    bg_cur: [f64; 2],
    /// (t, L, F_pk) of the ticks since the last change of the generation,
    /// the last [`PTICKS_KEEP`] of them.
    pticks: VecDeque<(f64, u64, f64)>,
    /// UP: its rates, the window and the rate when it began, the most in
    /// flight, its retransmissions (all, less D-SACKs) and segments.
    up_r: Vec<f64>,
    up_w0: f64,
    up_r0: f64,
    up_fmax: f64,
    up_rall: u64,
    up_sent: u64,
    /// STARTUP's retransmissions, all of them.
    st_raw: u64,
    /// W_hi is STARTUP's (an overshoot): no probe set it yet.
    hi_prov: bool,
    /// The next probe is the early one (STARTUP set a provisional edge).
    fast_due: bool,
    /// The probe that runs is the early one.
    fast: bool,
    /// The last tick with a retransmission (all of them, less D-SACKs).
    t_lossy: f64,
    /// The early probe's step.
    up_inc: f64,
    /// The in flight when the probe began.
    w_start: f64,
    generation: u32,
    retrans_abs: u64,
    retrans_at_gen: u64,
    /// stat.retrans_ctl at the end of the last 2 ticks.
    rabs_hist: VecDeque<u64>,
    /// Segments sent per second in the last tick.
    sent_rate: f64,
    prev_hi: Option<f64>,
    refill_k: i32,
    t_probe_start: f64,
    t_phase: f64,
    seed_since: Option<f64>,
    seed_rsum: f64,
    seed_dt: f64,
    up_grew_t: f64,
    w_base: Option<f64>,
    // The statistics of the cruise (rate trigger, knee test).
    cr_t0: f64,
    cr_blocks: Vec<(f64, f64)>,
    cr_acc: [f64; 4],
    blk_var: Option<f64>,
    knee_next: f64,
    knee_passn: u32,
    knee_desc: bool,
    knee_back: f64,
    kt: Option<KneeTest>,
    /// The aimed knee test: the highest test window that failed (none
    /// after knee_fail_gap), when, and when the last test ended.
    knee_floor: Option<f64>,
    knee_floor_t: f64,
    knee_last: f64,
    /// Aimed tests that failed in a row (the second sets the floor).
    knee_failn: u32,
    /// The least RTT per 10 s of the last knee_base_win (TCP's samples and
    /// the probes'): R_base.
    base_hist: VecDeque<(i64, f64)>,
    /// The probes since the start.
    probes: u64,
    // Stepping aside.
    act: bool,
    need_t: f64,
    phase: Phase,
    w: f64,
    /// The probe interval.
    interval: f64,
    t_probe: f64,
    /// The first probe of the class the senders turned to while the law
    /// cruised is due by then (INF: none; see `switched`).
    t_due: f64,
    /// The free class's cruise loss over the budget counts the data sent
    /// after this (a switch into the class: its senders' start; -INF: all).
    lo_from: f64,
    /// The cubic class: since when the senders fill W in SEEDED and the
    /// cruise (none: they do not), and the controlled retransmissions and
    /// the segments sent since (see `held`).
    held_since: Option<f64>,
    held_l: u64,
    held_s: u64,
    /// W bound the senders in this tick (`bound_now`).
    bound: bool,
    /// When W_lo was set last, and the last tick whose senders had more
    /// than the least window in flight (see `lo_expire`).
    lo_t: f64,
    busy_t: f64,
}

/// A value of Python's truth: neither none nor zero.
fn truthy(v: Option<f64>) -> Option<f64> {
    v.filter(|x| *x != 0.0)
}

/// The sum of floats as Python's `sum` makes it (from 3.12 on: Neumaier's
/// compensated sum), so that the port computes what the prototype did.
fn psum(values: impl IntoIterator<Item = f64>) -> f64 {
    let mut it = values.into_iter();
    let Some(mut sum) = it.next() else {
        return 0.0;
    };
    let mut c = 0.0;
    for x in it {
        let t = sum + x;
        if sum.abs() >= x.abs() {
            c += (sum - t) + x;
        } else {
            c += (x - t) + sum;
        }
        sum = t;
    }
    if c != 0.0 && c.is_finite() {
        sum += c;
    }
    sum
}

/// `v // w` of Python for floats.
fn floordiv(v: f64, w: f64) -> f64 {
    let m = v % w;
    let mut div = (v - m) / w;
    if m != 0.0 && ((w < 0.0) != (m < 0.0)) {
        div -= 1.0;
    }
    if div != 0.0 {
        let floor = div.floor();
        if div - floor > 0.5 {
            floor + 1.0
        } else {
            floor
        }
    } else {
        0.0_f64.copysign(v / w)
    }
}

/// The median (`None`: no value).
fn median(values: &[f64]) -> Option<f64> {
    let mut v = values.to_vec();
    v.sort_by(f64::total_cmp);
    let n = v.len();
    match n {
        0 => None,
        _ if n % 2 == 1 => Some(v[n / 2]),
        _ => Some(0.5 * (v[n / 2 - 1] + v[n / 2])),
    }
}

/// The Student t quantile 0.99865 (one-sided 3 sigma) for `df` degrees of
/// freedom: the value of the table at the largest df it holds that is at
/// most `df` (on the safe side), 3.0 from 1000 on.
fn t3(df: usize) -> f64 {
    const T3: [(usize, f64); 18] = [
        (1, 235.78),
        (2, 19.21),
        (3, 9.22),
        (4, 6.62),
        (5, 5.51),
        (6, 4.90),
        (7, 4.53),
        (8, 4.28),
        (9, 4.09),
        (10, 3.96),
        (12, 3.76),
        (15, 3.59),
        (20, 3.42),
        (25, 3.33),
        (30, 3.27),
        (40, 3.20),
        (60, 3.13),
        (120, 3.06),
    ];
    if df >= 1000 {
        return 3.0;
    }
    T3.iter()
        .take_while(|(k, _)| *k <= df)
        .last()
        .map_or(T3[0].1, |(_, v)| *v)
}

/// `int(math.ceil(x))`.
#[allow(clippy::cast_possible_truncation)]
fn ceil(x: f64) -> i64 {
    x.ceil() as i64
}

/// A count as a float.
#[allow(clippy::cast_precision_loss)]
fn float(n: u64) -> f64 {
    n as f64
}

impl Law {
    /// A law that starts at `start` (`Law3.__init__`): SEEDED at the last
    /// edge of the tunnel less the headroom where it is under an hour old
    /// and above the least window (4 MSS: an edge at it is no seed, see
    /// `seed_ok`), else at 0.9 x the line x the RTT where both are known;
    /// else STARTUP at 32 MSS.
    pub fn new(p: Params, start: Start, rng: Rng) -> Self {
        let t0 = start.t0;
        let c_test = truthy(start.c_line_test);
        let mut law = Self {
            mss: start.mss,
            budget: start.budget,
            rng,
            c_test,
            rs: start.probe_rtt,
            t: t0,
            t_start: t0,
            f: 0.0,
            f_pk_prev: 0.0,
            rtt_win: VecDeque::new(),
            r_min: None,
            rates: VecDeque::new(),
            after_loss: false,
            bhat: 0.0,
            bh_hour: VecDeque::new(),
            c_line: c_test.unwrap_or(0.0),
            win1: VecDeque::new(),
            sent1: VecDeque::new(),
            cr_rate: 0.0,
            b: 0.0,
            cls: Class::Cubic,
            w_hi: None,
            w_hi_low: None,
            w_lo: INF,
            w_knee: None,
            r_knee: None,
            t_knee: 0.0,
            knee_rises: 0,
            comp: Comp::Off,
            comp_ref: None,
            comp_t: -INF,
            comp_quiet_until: -INF,
            comp_quiet: p.comp_quiet0,
            last_edge: None,
            dlog: VecDeque::new(),
            comp_half: -INF,
            comp_y: p.comp_yield,
            comp_sched_until: -INF,
            comp_seen: Vec::new(),
            comp_on_since: -INF,
            last_was_loss: false,
            edges_hist: VecDeque::new(),
            edge_found: false,
            edge_t: None,
            edge_bhat: 0.0,
            lost: false,
            bg_blocks: VecDeque::new(),
            bg_cur: [0.0; 2],
            pticks: VecDeque::new(),
            up_r: Vec::new(),
            up_w0: 0.0,
            up_r0: 0.0,
            up_fmax: 0.0,
            up_rall: 0,
            up_sent: 0,
            st_raw: 0,
            hi_prov: false,
            fast_due: false,
            fast: false,
            t_lossy: -INF,
            up_inc: 0.0,
            w_start: 0.0,
            generation: start.generation,
            retrans_abs: start.retrans_abs,
            retrans_at_gen: start.retrans_abs,
            rabs_hist: VecDeque::new(),
            sent_rate: 0.0,
            prev_hi: None,
            refill_k: 0,
            t_probe_start: t0,
            t_phase: t0,
            seed_since: None,
            seed_rsum: 0.0,
            seed_dt: 0.0,
            up_grew_t: t0,
            w_base: None,
            cr_t0: t0,
            cr_blocks: Vec::new(),
            cr_acc: [0.0; 4],
            blk_var: None,
            knee_next: t0 + p.knee_quiet,
            knee_passn: 0,
            knee_desc: false,
            knee_back: p.knee_gap,
            kt: None,
            knee_floor: None,
            knee_floor_t: -INF,
            knee_last: -INF,
            knee_failn: 0,
            base_hist: VecDeque::new(),
            probes: 0,
            act: true,
            need_t: t0,
            phase: Phase::Startup,
            w: 0.0,
            interval: 0.0,
            t_probe: INF,
            t_due: INF,
            lo_from: -INF,
            held_since: None,
            held_l: 0,
            held_s: 0,
            bound: false,
            lo_t: t0,
            busy_t: t0,
            p,
        };
        // The seed.
        let mut w0 = None;
        if let Some(w_hi) = truthy(start.last_w_hi)
            && start.last_w_hi_age.unwrap_or(0.0) < law.p.seed_age
            && w_hi > law.floor()
        {
            law.w_hi = Some(w_hi);
            w0 = Some((1.0 - law.h()) * w_hi);
        } else if let (Some(line), Some(rtt)) = (c_test, truthy(start.probe_rtt)) {
            w0 = Some(law.p.seed_bdp * line * rtt);
        }
        match truthy(w0) {
            Some(w0) => {
                law.phase = Phase::Seeded;
                law.w = w0.max(law.floor());
            }
            None => {
                law.phase = Phase::Startup;
                law.w = law.p.startup_w * law.mss;
            }
        }
        law.interval = law.t0();
        law
    }

    /// The seed of the next start: the edge this law measured, the
    /// bandwidth then, and how long ago (s, on the law's clock: a seed ages
    /// from its edge, not from when it was kept). None before the law
    /// measured an edge (one it started from is the seed's own), nor where
    /// the edge says nothing about the line (`seed_ok`).
    pub fn seed(&self) -> Option<(f64, f64, f64)> {
        let (w_hi, at) = (self.w_hi?, self.edge_t?);
        let bhat = self.edge_bhat;
        Self::seed_ok(&self.p, self.mss, w_hi, bhat).then(|| (w_hi, bhat, (self.t - at).max(0.0)))
    }

    /// An edge `w_hi` measured at the bandwidth `bhat` is worth a start at
    /// `mss`: it lies above the least window (4 MSS; an in flight at that
    /// floor, all that a tunnel that carries a few segments has, made 0.98
    /// x 4 MSS), and the tunnel delivered a segment per tick at least then
    /// (no transfer set an edge at 0 or a few bytes per second).
    pub fn seed_ok(p: &Params, mss: f64, w_hi: f64, bhat: f64) -> bool {
        w_hi > 4.0 * mss && bhat >= mss / p.tick
    }

    /// The programs cut this generation for a loss that was not the law's
    /// (a lane's path took it): a new generation, which that cut caps no
    /// more, its count from the retransmissions as they are. Nothing else
    /// changes: the law met no loss.
    pub fn cut_not_ours(&mut self) {
        self.set_gen();
    }

    /// The seed it starts from is no edge of its own path, as STARTUP's is
    /// none (a lane's law from the tunnel's edge): provisional, and its
    /// first probe is the early one (`early_due`, `fast_step`). A lane law
    /// from a low edge of the tunnel's grew 1.5 % per tick in its first
    /// probe: one connection over four lanes took 15 s to the line, and
    /// ran at 72 Mbit/s for a 20 s run on a line that carried 141.
    pub fn provisional(&mut self) {
        if self.phase == Phase::Seeded && self.w_hi.is_some() {
            self.hi_prov = true;
            self.fast_due = true;
        }
    }

    /// The links of the tunnel carried `w` in flight within the budget (the
    /// edge a lane's law measured while its lane was busy alone): its edge
    /// is that at least, from a start or a cruise on (a probe that runs
    /// finds its own). Its window bound nothing meanwhile, and its edge
    /// stayed where it was: once a second lane got busy, the tunnel's
    /// window held both at that stale edge, and its probes 10 s and more
    /// apart climbed from there 1.5 % per tick.
    pub fn edge_at_least(&mut self, w: f64) {
        if !self.act
            || !matches!(self.phase, Phase::Seeded | Phase::Cruise)
            || self.w_hi.is_some_and(|hi| hi >= w)
            || !self.above_floor(w)
        {
            return;
        }
        self.w_hi = Some(w);
        self.w_hi_low = None;
        self.hi_prov = false;
        self.measured();
        let target = if self.phase == Phase::Seeded {
            (1.0 - self.h()) * w
        } else {
            self.target()
        };
        if target > self.w {
            self.set_w(target);
        }
    }

    // ---------------------------------------------------------------- helpers

    fn rs(&self) -> f64 {
        truthy(self.rs).unwrap_or(0.03)
    }

    /// The least window: 4 MSS.
    fn floor(&self) -> f64 {
        4.0 * self.mss
    }

    /// An in flight `f` above the least window: one at it or below is all
    /// that a tunnel that carries a few segments has in flight (keepalives,
    /// a connection that retries into a dead host), whose loss says nothing
    /// about the line, and where a window could not hold the senders any
    /// lower. The edge from it was 0.98 x 4 MSS, the window the floor, for
    /// good (no probe starts while no sender is at its allowance).
    fn above_floor(&self, f: f64) -> bool {
        f > self.floor()
    }

    /// The segments the tunnel sent in the last second (10 RTTs at least).
    fn sent_1s(&self) -> u64 {
        self.sent1.iter().map(|(_, n)| n).sum()
    }

    /// A loss share against `share` rests on enough data: the `sent`
    /// segments it is a share of hold cut_min0 segments of the budget.
    /// With fewer, any count of losses that is one at all (cut_min) is over
    /// the budget, and the share says nothing that the count does not: a
    /// near-idle tunnel "lost more than the budget" in every tick with a
    /// retransmission (the evidence: 13 segments sent in a minute, one of
    /// them again; 7 sent again for each one sent anew). At 1 % that is
    /// 300 segments in a second (3.5 Mbit/s at an MSS of 1448), at 0.5 %
    /// 600; the rules of a tick take the segments of the last second, whose
    /// tick shares a CUBIC loss event or a cut of the probe still decides
    /// alone (3 of 512 segments in the record `budget`).
    fn enough(&self, share: f64, sent: u64) -> bool {
        share * float(sent) >= float(self.p.cut_min0)
    }

    /// The tick lost more than the budget, as the step aside counts it (and
    /// the daemon, which has fq pace a tunnel in a LAN for a while after):
    /// `lall` (every segment sent again, less the D-SACKed ones) at least
    /// cut_min, more than the budget's share of the tick's segments, on
    /// enough data (`enough`) and from an in flight above the floor
    /// (`above_floor`). law3 took any share over the budget: one segment of
    /// one.
    fn lost_now(&self, x: &TickIn, lall: u64) -> bool {
        lall >= self.cut_min(Some(x.dt))
            && x.sent_segs > 0
            && float(lall) / float(x.sent_segs) > self.budget
            && self.enough(self.budget, self.sent_1s())
            && self.above_floor(self.f_pk_prev.max(x.inflight_pk))
    }

    /// W_hi was measured now: the time and the bandwidth of the seed.
    fn measured(&mut self) {
        self.edge_t = Some(self.t);
        self.edge_bhat = self.bhat;
    }

    /// A window of at least win_rtts RTTs.
    fn win(&self, base: f64) -> f64 {
        base.max(self.p.win_rtts * self.rs())
    }

    fn h(&self) -> f64 {
        match self.cls {
            Class::Free if self.competing() => self.p.h_comp,
            Class::Free => self.p.h_free,
            Class::Cubic => self.p.h_cubic,
        }
    }

    fn competing(&self) -> bool {
        self.cls == Class::Free && self.comp != Comp::Off
    }

    /// The threshold of the yield test: the median of |change| of the
    /// edges as a robust sigma; the test compares two medians of 3-5
    /// edges, whose difference has about 0.6 x the sigma of one change.
    fn comp_thr(&self) -> f64 {
        let sig = if self.dlog.len() >= 3 {
            let mut v: Vec<f64> = self.dlog.iter().copied().collect();
            v.sort_by(f64::total_cmp);
            v[v.len() / 2] / 0.6745
        } else {
            0.0
        };
        self.p.comp_thr.max(self.p.comp_k * 0.6 * sig)
    }

    /// How long a CUBIC sender needs after a probe's loss (its window x
    /// 0.7) to be back at the cubic class's cruise cap (0.931 of the loss
    /// in flight): the mean of the cases with and without fast convergence
    /// (`tcp_cubic.c`), bounded by the Reno-friendly growth of 0.53 packets
    /// per RTT. 650 packets at 40 ms: 7 s.
    fn tau_rec(&self) -> f64 {
        let w = truthy(self.w_hi).unwrap_or(self.w);
        let n = (w / self.mss).max(4.0);
        let cap = (1.0 - self.p.h_cubic) * self.p.hi_factor;
        let third = 1.0 / 3.0;
        let t_nofc = (0.3 * n / 0.4).powf(third) - ((1.0 - cap) * n / 0.4).powf(third);
        let t_fc = (0.15 * n / 0.4).powf(third) + ((cap - 0.85).max(0.0) * n / 0.4).powf(third);
        let t_reno = (cap - 0.7) * n / 0.53 * self.rs();
        (0.5 * (t_nofc + t_fc)).min(t_reno)
    }

    fn t0(&self) -> f64 {
        match self.cls {
            Class::Free => self.p.t0_free,
            Class::Cubic => self.p.t0_cubic.max(self.p.k_t0 * self.tau_rec()),
        }
    }

    fn tmax(&self) -> f64 {
        match self.cls {
            Class::Free if self.competing() => {
                self.p.tmax_comp.max(self.p.k_tcomp * self.tau_rec())
            }
            Class::Free => self.p.tmax_free,
            Class::Cubic => self.p.tmax_cubic.max(self.p.k_tmax * self.tau_rec()),
        }
    }

    /// The loss share a probe may cost: the budget; at most 1 % in the
    /// cubic class (each loss event cuts a CUBIC sender to 0.7 x).
    fn p_b(&self) -> f64 {
        match self.cls {
            Class::Free => self.budget,
            Class::Cubic => self.budget.min(self.p.pb_cubic_max),
        }
    }

    /// 3 + 3 x b x span: a probe never ends on the background alone. Span
    /// is the probe's age for the BPF cut; a rule of one tick counts the
    /// background of its tick (the probe's age made the cruise rule of the
    /// cubic class ever harder to meet as the cruise went on).
    fn cut_min(&self, span: Option<f64>) -> u64 {
        let span = span.unwrap_or_else(|| (self.t - self.t_probe_start).max(0.0));
        let extra = ceil(self.p.cut_min_b * self.b * span);
        self.p.cut_min0 + u64::try_from(extra).unwrap_or(0)
    }

    /// The free class's cut counts a loss share over the last two ticks.
    fn window_cut(&self) -> bool {
        self.cls == Class::Free && self.phase.probes()
    }

    fn cut_segs(&self) -> u64 {
        if self.window_cut() {
            // A loss share over the last 1-2 ticks, as BBRv3's loss_thresh
            // per round (the count since the generation ended the free
            // class's probes at the first loss event whatever the budget).
            // The send rate is at least the best delivery rate: after a
            // tick of bbr's ProbeRTT the cut was 3 segments, and the first
            // burst after it cut the probe at 0.7 BDP.
            let span = 2.0 * self.p.tick;
            let rate = self.sent_rate.max(self.bhat / self.mss);
            let share = ceil(self.p_b() * rate * span);
            return self
                .cut_min(Some(span))
                .max(u64::try_from(share).unwrap_or(0));
        }
        let mut wc = self.w;
        if self.phase == Phase::Startup {
            // STARTUP's window runs ahead of the senders (11 x per tick at
            // 28 ms): p_b x W made the cut 28 segments, and a CUBIC
            // device's loss events went on for 103 s. One window is what
            // is in flight.
            wc = self.w.min(self.f_pk_prev.max(self.f).max(self.floor()));
        }
        let share = ceil(self.p_b() * wc / self.mss);
        self.cut_min(None).max(u64::try_from(share).unwrap_or(0))
    }

    /// Where the BPF cut counts from: the counter at the last change of
    /// the generation, or (the free class's cut) at the start of the last
    /// tick.
    fn cut_base(&self) -> u64 {
        if self.window_cut() && self.rabs_hist.len() == 2 {
            return self.retrans_at_gen.max(self.rabs_hist[0]);
        }
        self.retrans_at_gen
    }

    /// The mean delivery rate of the last second x R_min, or 0.
    fn bdp_est(&self) -> f64 {
        match truthy(self.r_min) {
            Some(r_min) if !self.win1.is_empty() => {
                psum(self.win1.iter().map(|e| e.r)) / float(self.win1.len() as u64) * r_min
            }
            _ => 0.0,
        }
    }

    /// The target of the cruise: min(W_hi x (1 - h), W_lo, W_knee).
    fn target(&self) -> f64 {
        let mut hi = match self.w_hi {
            Some(w_hi) => w_hi * (1.0 - self.h()),
            None => truthy(self.w_base).unwrap_or(self.w),
        };
        if let Some(w_hi) = self.w_hi
            && !self.competing()
        {
            // The margin below the edge E (W_hi / 0.98) is at most
            // edge_frac of E's queue part E - BDP: where the buffer is
            // under about 8 % of the BDP, 0.98 x (1 - h) x E put the cruise
            // below the BDP (85-90 % of the line).
            let e = w_hi / self.p.hi_factor;
            let bdp = self.bdp_est();
            if 0.0 < bdp && bdp < e {
                hi = hi.max(w_hi.min(bdp + (1.0 - self.p.edge_frac) * (e - bdp)));
            }
        }
        let mut w = hi.min(self.w_lo);
        if let Some(knee) = self.w_knee {
            w = w.min(knee);
        }
        w.max(self.floor())
    }

    fn rand(&mut self) -> f64 {
        let (a, b) = (1.0 - self.p.t_rand, 1.0 + self.p.t_rand);
        self.rng.uniform(a, b)
    }

    /// Starts a yield test where one may start (the free class only).
    fn comp_mark(&mut self, ev: &mut Vec<String>, reference: Option<f64>) {
        if self.cls != Class::Free {
            return;
        }
        let p = &self.p;
        let y = p.comp_yield.max(4.0 * self.tau_rec());
        // A test waits comp_duty x its yield after the start and after the
        // last test (a yield of 133 s at 10 Gbit/s x 80 ms made the tests
        // half of the first minutes).
        if self.t < self.comp_sched_until
            || self.t - self.t_start < p.comp_start.max(p.comp_duty * y)
        {
            return;
        }
        if self.comp == Comp::Off
            && self.t >= self.comp_quiet_until
            && self.t - self.t_start >= p.comp_start
        {
            self.comp = Comp::Test;
            self.comp_ref = reference.or(self.last_edge);
            self.comp_y = y;
            self.comp_t = self.t + y;
            self.comp_half = self.t + y / 2.0;
            self.comp_seen.clear();
            ev.push("competition test".into());
        }
    }

    /// The yield test's decisions, at every probe that ended on loss.
    fn comp_edge(&mut self, new: f64, ev: &mut Vec<String>) {
        if self.cls != Class::Free {
            return;
        }
        let t = self.t;
        let thr = self.comp_thr();
        if self.comp == Comp::Off && self.edges_hist.len() >= 3 {
            // A test also without a cause, on its schedule: a CUBIC upload
            // that starves beside the tunnel changes neither the edge nor
            // the loss enough to be a cause. Its reference: the median of
            // the last 3 edges.
            let last3: Vec<f64> = self
                .edges_hist
                .iter()
                .rev()
                .take(3)
                .rev()
                .copied()
                .collect();
            self.comp_mark(ev, median(&last3));
        }
        if self.comp == Comp::Test && t >= self.comp_half {
            self.comp_seen.push(new);
        }
        if self.comp == Comp::Test && t >= self.comp_t {
            // Someone took the room: the median edge of the yield's second
            // half lies below the reference.
            let med = median(&self.comp_seen);
            let reference = truthy(self.comp_ref);
            match (med, reference) {
                (Some(med), Some(reference)) if med < (1.0 - thr) * reference => {
                    self.comp = Comp::On;
                    self.comp_on_since = t;
                    self.comp_t = t + self
                        .p
                        .comp_yield
                        .max(4.0 * self.tau_rec())
                        .max(3.0 * self.tmax());
                    self.comp_seen.clear();
                    self.comp_quiet = self.p.comp_quiet0;
                    ev.push("competition on".into());
                }
                _ => {
                    self.comp = Comp::Off;
                    self.comp_quiet_until = t + self.comp_quiet;
                    self.comp_sched_until = t + self.comp_quiet.max(self.p.comp_duty * self.comp_y);
                    self.comp_quiet = (2.0 * self.comp_quiet).min(self.p.comp_quiet_max);
                    ev.push("competition test failed".into());
                }
            }
        } else if self.comp == Comp::On {
            // The mode ends when the median edge of a whole period is back
            // near the reference (the room is free again), or after
            // comp_max.
            self.comp_seen.push(new);
            if t >= self.comp_t {
                let med = median(&self.comp_seen).unwrap_or(new);
                self.comp_seen.clear();
                self.comp_t = t + self
                    .p
                    .comp_yield
                    .max(4.0 * self.tau_rec())
                    .max(3.0 * self.tmax());
                let back = truthy(self.comp_ref).is_some_and(|r| med >= (1.0 - thr / 2.0) * r);
                if back || t - self.comp_on_since > self.p.comp_max {
                    self.comp = Comp::Off;
                    self.comp_quiet_until = t + self.p.comp_quiet0;
                    ev.push("competition off".into());
                }
            }
        }
    }

    fn set_gen(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.retrans_at_gen = self.retrans_abs;
        self.pticks.clear();
    }

    fn reset_cruise(&mut self) {
        self.cr_t0 = self.t;
        self.cr_blocks.clear();
        self.cr_acc = [0.0; 4];
    }

    fn set_w(&mut self, w: f64) {
        if (w - self.w).abs() > 0.01 * self.w.max(1.0) && self.phase == Phase::Cruise {
            self.reset_cruise();
        }
        self.w = w;
    }

    // ---------------------------------------------------------------- the edge

    /// W_hi from a probe that ended on loss: 0.98 x the in flight; a fall
    /// below 0.85 x the old one counts after a second probe confirms it
    /// (within 3 %), until then 0.85 x the old one.
    fn set_edge(&mut self, f_loss: f64, ev: &mut Vec<String>) {
        let new = self.p.hi_factor * f_loss;
        let mut old = self.w_hi;
        let prov = self.hi_prov && self.cls == Class::Free;
        self.hi_prov = false;
        if prov {
            // STARTUP's W_hi came from a slow start's overshoot (bbr
            // doubling per RTT past the overflow): the first probe's edge
            // replaces it as is. The 0.85 floor held it for 10 s and W_hi
            // came down 2 % per probe. The box's bbr only: a device's CUBIC
            // leaves its slow start near the edge (HyStart).
            old = None;
            ev.push("STARTUP's edge replaced".into());
        }
        match old {
            Some(old) if new < self.p.hi_floor * old => {
                if let Some(low) = self.w_hi_low
                    && (new - low).abs() <= self.p.same_edge * low
                {
                    self.w_hi = Some(new);
                    self.w_hi_low = None;
                    ev.push("edge confirmed low".into());
                } else {
                    self.w_hi_low = Some(new);
                    self.w_hi = Some(self.p.hi_floor * old);
                    ev.push("edge low, held at 0.85".into());
                }
            }
            _ => {
                self.w_hi = Some(new);
                self.w_hi_low = None;
            }
        }
        self.measured();
        let mut reference = self.prev_hi.or(old);
        if prov {
            // No change against STARTUP's (no yield test, no spread).
            reference = None;
        }
        if let Some(r) = reference
            && r > 0.0
        {
            let d = (new / r).ln();
            // The design's cause starts a yield test; the change from probe
            // to probe outside competition gives its threshold (the 3 %
            // rule fired on a third of the probes, as often as beside an
            // outside upload: it cannot tell them apart).
            self.comp_edge(new, ev);
            if !self.competing()
                && self.last_edge.is_some()
                && self.last_was_loss
                && self.t - self.t_start >= 10.0
            {
                if self.dlog.len() == 12 {
                    self.dlog.pop_front();
                }
                self.dlog.push_back(d.abs());
            }
            if new < (1.0 - self.p.same_edge) * r {
                self.comp_mark(ev, Some(new));
            }
        }
        self.last_edge = Some(new);
        self.last_was_loss = true;
        self.edge_found = true;
        if !self.competing() {
            if self.edges_hist.len() == 5 {
                self.edges_hist.pop_front();
            }
            self.edges_hist.push_back(new);
        }
        let same = reference.is_some_and(|r| (new - r).abs() <= self.p.same_edge * r);
        if self.cls == Class::Free && self.comp == Comp::On {
            // In the competition mode the free class probes every Tmax:
            // beside a CUBIC sawtooth the edge never repeats within 3 %,
            // so T stayed at 2.5 s and each probe cut the other flow again.
            self.interval = self.tmax();
        } else if same {
            self.interval = (2.0 * self.interval).min(self.tmax());
        } else {
            self.interval = self.t0();
        }
    }

    // ---------------------------------------------------------------- phases

    fn enter(&mut self, phase: Phase, ev: &mut Vec<String>) {
        self.phase = phase;
        self.t_phase = self.t;
        ev.push(phase.name().into());
    }

    fn down(&mut self, ev: &mut Vec<String>) {
        self.fast = false;
        self.set_gen();
        self.enter(Phase::Down, ev);
        self.w = self.target();
    }

    fn refill(&mut self, ev: &mut Vec<String>) {
        self.fast = self.fast_due && self.hi_prov;
        self.fast_due = false;
        if self.fast {
            ev.push("early probe".into());
        }
        self.w_start = if self.f_pk_prev != 0.0 {
            self.f_pk_prev
        } else {
            self.w
        };
        // The mean rate of the cruise that ends here (the trigger's blocks
        // and the one in progress; no knee-test ticks).
        let a = self.cr_acc;
        let n = self.cr_blocks.len();
        let tt = float(n as u64) * self.p.trig_block + a[1];
        self.cr_rate = if tt > 0.0 {
            (psum(self.cr_blocks.iter().map(|(m, _)| *m)) * self.p.trig_block + a[0]) / tt
        } else {
            0.0
        };
        self.set_gen();
        self.w_lo = INF;
        self.t_due = INF;
        self.prev_hi = Some(self.w_hi.unwrap_or(self.w));
        self.refill_k = 0;
        self.t_probe_start = self.t;
        self.kt = None;
        self.enter(Phase::Refill, ev);
        self.probes += 1;
    }

    fn cruise(&mut self, ev: &mut Vec<String>) {
        self.enter(Phase::Cruise, ev);
        let mut interval = self.interval;
        if self.knee_rises > 0 && self.w_knee.is_some() {
            // A rise above the knee waits for the next UP to confirm it:
            // that UP comes after T0_free (10 RTTs), not T0 (the cubic
            // class's 10 s and more doubled the time a faster line stayed
            // capped).
            interval = interval.min(self.p.t0_free.max(self.p.win_rtts * self.rs()));
        }
        self.t_probe = self.t + interval * self.rand();
        self.t_due = INF;
        self.reset_cruise();
        self.knee_next = self.knee_next.max(self.t + self.p.knee_quiet);
    }

    /// When the next probe is due: the cruise's schedule, or the first
    /// probe of the class the senders turned to where that is sooner.
    fn next_probe(&self) -> f64 {
        self.t_probe.min(self.t_due)
    }

    /// The senders turned to the other class (`cls` is theirs now) after
    /// the law's start: the new class's schedule starts. law3 set only its
    /// interval, which the next cruise takes: a switch while the law
    /// cruised left the old class's next probe due, and the new senders
    /// waited for it, up to a minute after a cubic class's probes found
    /// the same edge (`interval` doubles to Tmax), under whatever bound
    /// held them. In the emulation a device's CUBIC upload ended in a cruise
    /// whose next probe was due in 45.8 s; the box's bbr began an upload
    /// 21 s before that probe, its STARTUP lost in its first second, the
    /// free class's cruise loss took that second (with the idle ticks
    /// before the switch, in flight 0) for a cruise that lost more than the
    /// budget: W_lo 253 KB, then a yield test from it and 194 KB at its
    /// next loss event, on a line of about 600 KB of BDP. bbr ran at
    /// 31-39 Mbit/s until the probe, at 139-153 after it.
    ///
    /// So a switch while the law cruises makes the new class's first probe
    /// due by its first interval from now: T0 (the free class's 2.5 s, the
    /// cubic class's 10 s and more), at least 10 RTTs; in the free class's
    /// competition mode its Tmax, the spacing that spares the CUBIC upload
    /// it yields to. A switch back before it replaces it, so a device's
    /// CUBIC that pauses for a tick beside the box's bbr (the class is
    /// free for that tick) keeps the cubic class's spacing. The probe
    /// starts as any (the senders at their allowance), and its REFILL
    /// clears W_lo: a W_lo of the old class's senders holds no longer
    /// than it. A switch in a probe or its DOWN needs no more: the probe
    /// runs under the new class, and the cruise after it takes the new
    /// class's interval.
    ///
    /// And a switch into the free class keeps the start of its senders out
    /// of the cruise loss over the budget for its T0 (at least 10 RTTs):
    /// that rule's second holds data sent from then on. bbr's STARTUP
    /// overshoots and loses within its first rounds, and the mean in
    /// flight of a second that holds its ramp (and the idle ticks before)
    /// is no window the cruise could hold: as W_lo it held bbr at a
    /// fraction of the line, as a cause it started a yield test that cost
    /// 15 % for half a minute. The probe due by then finds where the line
    /// lost. The competition mode's W_lo per loss event stays (the yield
    /// beside an outside upload, the record `competition`), and so does
    /// the cubic class's cruise loss, which brings the probe forward.
    ///
    /// The other ways were worse. W_lo cleared at the switch: the cubic
    /// class never sets one, so a switch into the free class has none of
    /// the old senders' (the evidence's came after it); and at a switch
    /// into the cubic class it would drop the competition's yield at
    /// every tick a device's TCP sends beside the box's bbr (a switch for
    /// that tick and back). The early probe of STARTUP's provisional edge
    /// as the first one: it waits for a second without loss, which the new
    /// senders' start postpones, has no end but a loss (each one cuts a
    /// CUBIC device's window by 30 %), and finds an edge from far below,
    /// while the edge of the old class's probes is the line's, which the
    /// new senders share: a regular probe tests it.
    fn switched(&mut self) {
        if matches!(self.phase, Phase::Startup | Phase::Seeded | Phase::Measure) {
            return;
        }
        if self.phase == Phase::Cruise {
            let first = if self.cls == Class::Free && self.comp == Comp::On {
                self.tmax()
            } else {
                self.t0()
            };
            self.t_due = self.t + self.win(first);
        }
        if self.cls == Class::Free {
            self.lo_from = self.t + self.win(self.t0());
        }
    }

    /// The in flight at which a probe ended on loss, or none: the BPF cut
    /// of this generation, or a tick with L >= cut_min and L / sent > p_b
    /// on enough data (`enough`). Its callers set an edge from it only
    /// above the floor (`above_floor`).
    fn probe_loss(&self, x: &TickIn, l: u64) -> Option<f64> {
        let mut hit = None;
        if x.cut_gen == Some(self.generation) && x.cut_inflight != 0.0 {
            hit = Some(x.cut_inflight.max(self.f_pk_prev));
        } else if l >= self.cut_min(Some(x.dt))
            && x.sent_segs > 0
            && float(l) / float(x.sent_segs) > self.p_b()
            && self.enough(self.p_b(), self.sent_1s())
        {
            hit = Some(self.prev_pk(x).max(self.floor()));
        }
        if let Some(h) = hit
            && self.cls == Class::Free
            && !self.pticks.is_empty()
        {
            // The free class's edge is the highest in flight of the probe:
            // bbr's in flight swings with its gain cycle, its loss comes at
            // the top of a 1.25 round while the cut fires a round later; on
            // 64 KB buffers the edge came out 3-5 % low.
            let top = self
                .pticks
                .iter()
                .map(|(_, _, fpk)| *fpk)
                .fold(f64::NEG_INFINITY, f64::max);
            hit = Some(h.max(top));
        }
        if self.fast
            && let Some(h) = hit
        {
            // The early probe's last step can be fast_cap x W, four times
            // UP's, and the in flight at its loss up to a step past the
            // edge: the edge is the middle of the step that crossed it,
            // from the in flight a round before the loss episode began
            // (BBRv3 takes inflight_hi from where its loss rate crossed the
            // threshold, between the in flight before and after the lost
            // packet). In the record `competition` the box's bbr lost at
            // 6.7 % past the line's edge, and a cruise 2 % below the edge
            // from that lost in every tick.
            let start = self.episode_f();
            if start < h {
                hit = Some(0.5 * (start + h));
            }
        }
        hit
    }

    /// The in flight when the loss episode that ended the probe began
    /// (law3's `_episode_F`, which law3 tried as the edge of every probe):
    /// the shortest run of the probe's last ticks that holds cut_min0 +
    /// cut_min_b x b x its length of segments is the episode; its data
    /// left about one R^s before its first tick, at the peak in flight of
    /// that tick (before the probe's first: the in flight it began from).
    /// Infinite where no run holds them.
    fn episode_f(&self) -> f64 {
        let Some(&(t_end, _, _)) = self.pticks.back() else {
            return INF;
        };
        let mut acc = 0.0;
        let mut first = None;
        for (i, (t, l, _)) in self.pticks.iter().enumerate().rev() {
            acc += float(*l);
            let span = t_end - t + self.p.tick;
            if acc >= float(self.p.cut_min0) + self.p.cut_min_b * self.b * span {
                first = Some(i);
                break;
            }
        }
        let Some(first) = first else {
            return INF;
        };
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let back = ((self.rs() / self.p.tick).round_ties_even() as usize).max(1);
        first
            .checked_sub(back)
            .map_or(self.w_start, |j| self.pticks[j].2)
    }

    /// The previous tick's peak in flight; in the law's first tick this
    /// tick's (a loss in the first tick set W_hi = 4 MSS, and the probes
    /// took 60 s to grow back).
    fn prev_pk(&self, x: &TickIn) -> f64 {
        if self.f_pk_prev > 0.0 {
            return self.f_pk_prev;
        }
        x.inflight_pk.max(x.inflight)
    }

    /// The highest peak in flight of this probe's ticks up to the first one
    /// with counted loss (its data left about one RTT earlier).
    fn first_loss_f(&self) -> Option<f64> {
        let mut best: f64 = 0.0;
        for (_, l, fpk) in &self.pticks {
            best = best.max(*fpk);
            if *l > 0 {
                return Some(best);
            }
        }
        None
    }

    /// The senders filled W in this tick: the in flight `f` the caller
    /// compares (UP and the start of a probe, `bound`: the tick's peak, at
    /// least the mean; the cruise loss: the mean) is at least f_full x W
    /// less `slack` (law3's test), or most of the tick's ACKs came from
    /// connections at their allowance (their sender reached the edge the
    /// programs set, within 2 segments, in that round or the one before),
    /// as law3's start of a probe read it alone.
    ///
    /// The in flight is sampled at ACKs, after their bytes left: a sender
    /// the window binds peaks an ACK below W, 2 segments for a delayed
    /// ACK, 4 and more behind a receiver's GRO or a line that delivers in
    /// slots. At a small window that is more than the 3 % and 2 segments
    /// law3 allows: at 50 segments with 4 per ACK the peak sat 4 segments
    /// below a sum in flight that was W to the byte, and no probe grew W
    /// (a download held at 12 Mbit/s on a line of 100 for 40 s). The share
    /// at the allowance holds at any window and whatever an ACK covers,
    /// and no sender that leaves W unfilled raises it: an app that sends
    /// less and a bbr that paces below W stay short of the edge, and a
    /// connection that died sends no ACKs (its stale in flight stays in
    /// the sums).
    fn filled(&self, x: &TickIn, f: f64, slack: f64) -> bool {
        f >= self.p.f_full * self.w - slack || x.at_allow >= 0.5
    }

    /// W bound the senders in this tick, as UP judges it (`filled`: the
    /// tick's peak in flight `f_pk` within f_full x W less up_slack
    /// segments, or most ACKs at the allowance): what a due probe (the
    /// cruise's, SEEDED's hold at the seed) waits for, and what the lanes
    /// take for a law whose window binds ([`TickOut::bound`]). law3 started
    /// a probe on the share of ACKs at the allowance alone.
    ///
    /// That share misses senders the window binds where too few of their
    /// ACKs find them at the edge the programs set: on a real line a
    /// device's CUBIC uploads of 10 s each, a few seconds apart, ran into
    /// W after a W_lo (the peak in flight 0.97-0.996 x W in every run, the
    /// rate about W / RTT over a standing queue, no loss), and the probe,
    /// due since the W_lo, never started in 15 minutes and 30 runs: neither
    /// its REFILL, which clears W_lo, nor UP, which reads the peak, came.
    /// A connection whose ACKs come in bunches, or whose sender holds a
    /// send back for a larger burst or paces itself, can be more than 2
    /// segments short of the edge at most of its ACKs; its peak in flight
    /// shows that W held it all the same.
    ///
    /// Only while the law acts: one that stepped aside writes no window,
    /// and its W binds nothing, however close the senders' in flight comes
    /// to it. Its W and its next probe are those of the cruise it left
    /// (MEASURE schedules none), so a lane law aside whose senders ran at
    /// 0.97 x that W read as bound, its stale probe the first due: the
    /// lanes gave it the turn in every tick, and held the due probes and
    /// knee tests of every other law of the tunnel, the acting one's too
    /// (`lanes::holds`). law3's share of ACKs at the allowance was 0 there
    /// (no allowance).
    fn bound_now(&self, x: &TickIn, f_pk: f64) -> bool {
        self.act && self.filled(x, f_pk, self.p.up_slack * self.mss)
    }

    /// The run of ticks in which W holds the senders of the cubic class: in
    /// SEEDED and the cruise, no knee test running, the senders fill W as
    /// UP judges it (`bound`). It counts the controlled retransmissions `l`
    /// and the segments sent; a tick that does not hold them ends it (see
    /// `held_due`).
    fn held(&mut self, x: &TickIn, l: u64) {
        let held = self.cls == Class::Cubic
            && matches!(self.phase, Phase::Seeded | Phase::Cruise)
            && self.kt.is_none()
            && self.bound;
        if !held {
            self.held_since = None;
            return;
        }
        if self.held_since.is_none() {
            self.held_since = Some(self.t - x.dt);
            (self.held_l, self.held_s) = (0, 0);
        }
        self.held_l += l;
        self.held_s += x.sent_segs;
    }

    /// The cubic class's next probe is due where W held its senders for
    /// T0 (at least 10 RTTs) and they lost no more than the budget then:
    /// they use all W gives them, and the next probe was up to Tmax away
    /// (the interval doubles while the probes find the same edge). law3
    /// kept that schedule: on a WAN tunnel a device's download held at the
    /// window of a seed below the line (67 Mbit/s on a line of about 90)
    /// for 12.7 s without a probe, and after probes that found the same
    /// edge a line that got faster stayed unused for up to a minute. A
    /// CUBIC sender that W held for T0 recovered from the last probe's loss
    /// (T0 is at least 1.5 tau_rec), so the probe costs it no more than
    /// the schedule's after T0 did. A run that lost more than the budget
    /// starts again (its loss brings the probe forward where it binds W,
    /// see `cruise_tick`). Not in law3; no record meets it (their cruises
    /// of the cubic class hold the senders for 10 s nowhere: knee tests
    /// end the runs, or the probes come before).
    fn held_due(&mut self, ev: &mut Vec<String>) {
        let Some(since) = self.held_since else {
            return;
        };
        let t = self.t;
        if t - since < self.win(self.t0()) - 1e-9 {
            return;
        }
        if float(self.held_l) > self.budget * float(self.held_s) {
            self.held_since = Some(t);
            (self.held_l, self.held_s) = (0, 0);
            return;
        }
        if self.next_probe() > t {
            self.t_probe = t;
            ev.push(format!("held at W for {:.1} s: probe", t - since));
        }
    }

    /// The cubic class's cruise loss over the budget, as BBRv3's
    /// inflight_lo: over a full second of this cruise (the data sent after
    /// DOWN, or after its last W_lo) whose controlled retransmissions are
    /// more than the budget of what it sent, at least cut_min0 of them and
    /// enough sent for the budget to allow cut_min0, W_lo comes down to
    /// (1 - h) x 0.98 x the in flight at which they happened (as the free
    /// class's: just below it), or 1 - their share of it where that is less
    /// (the line carried no more of it): per tick that lost, the higher peak
    /// of it and the tick before (the data left about a round trip before
    /// it was sent again), weighted by its losses. Not below lo_step x W
    /// (one step per such second, as BBRv3's beta) nor the BDP of the last
    /// second's mean rate x R_min (a window that keeps the line busy). The
    /// next REFILL clears it, as the free class's; the cruise loss at W
    /// still brings that probe forward.
    ///
    /// A device's CUBIC whose in flight stays below W fills the line's
    /// queue and overflows it below W: on a WAN tunnel 2.4 % of a download
    /// (budget 1 %) sent again, the in flight below W between probes, and
    /// law3's cubic class answers a cruise loss only where W binds (it
    /// brings the probe forward). Its losses inflate b, the background
    /// that the cut of a probe must pass (3 + 3 x b x the probe's age), so
    /// the probes found no edge below and the cruise lost on.
    ///
    /// It cuts no CUBIC sender more than its own loss did: at a loss event
    /// a sender cuts its window to 0.7 x what it had in flight, below
    /// 0.931 x that; W binds it only once it grew back above W_lo, just
    /// below where it lost, and holds it there instead of letting it
    /// overflow again. Beside an upload outside the tunnel the overflows
    /// cost each CUBIC flow a few segments per loss event, under the
    /// budget over a second (law3's review: no W_lo for the cubic class,
    /// as one of every loss event starved a device beside an outside
    /// CUBIC): it does not fire there. Where the overflows lose more than
    /// the budget (a sender outside that ignores loss), the device yields
    /// just below its own loss point until the next probe, at least the
    /// BDP of its rate.
    fn cubic_lo(&mut self, w1: &[Win1], ev: &mut Vec<String>) {
        let l1: u64 = w1.iter().map(|e| e.l).sum();
        let s1: u64 = w1.iter().map(|e| e.sent).sum();
        let least = float(self.p.cut_min0);
        if float(l1) < least
            || self.budget * float(s1) < least
            || float(l1) <= self.budget * float(s1)
        {
            return;
        }
        let (mut sum, mut n, mut before) = (0.0, 0.0, None::<f64>);
        for e in w1 {
            if e.l > 0 {
                let at = before.map_or(e.pk, |pk| pk.max(e.pk));
                sum += float(e.l) * at;
                n += float(e.l);
            }
            before = Some(e.pk);
        }
        let f_loss = sum / n;
        let keep = ((1.0 - self.h()) * self.p.hi_factor).min(1.0 - float(l1) / float(s1));
        let floor = (self.p.lo_step * self.w)
            .max(self.bdp_est())
            .max(4.0 * self.mss);
        let lo = (keep * f_loss).max(floor);
        if lo >= self.w {
            return;
        }
        self.w_lo = self.w_lo.min(lo);
        self.lo_t = self.t;
        ev.push("W_lo".into());
        let target = self.target();
        self.set_w(target);
        self.win1.clear();
        self.held_since = None;
    }

    /// W_lo goes with its senders: once the tunnel carried no transfer
    /// (nothing above the least window in flight; `f_pk` this tick's peak)
    /// for lo_idle (1 s, at least 10 RTTs). The cruise (and DOWN) takes the
    /// target without it at once. Not in the competition mode: there W_lo
    /// is the yield beside an outside upload, which the mode keeps while
    /// that upload is there. (A W_lo that binds senders still sending goes
    /// at its probe: see `lo_due`.)
    ///
    /// A W_lo is where the senders of its second lost: a bound on them, not
    /// on the line (that is W_hi, from the probes). law3 cleared it only at
    /// the next REFILL (BBRv3 resets inflight_lo at each probe, and its
    /// lower bounds last a round of probing), so where that probe did not
    /// come, W_lo held every later transfer below the edge: on a real line
    /// a device's CUBIC uploads of 10 s each, 3-10 s apart, met seven W_lo
    /// in four minutes (the slow starts of some of them lost more than the
    /// budget), down to 0.45 x the edge, and every upload after them ran
    /// at that window for more than 15 minutes (100-140 Mbit/s, 160-200 at
    /// a window of 1.8 MB earlier that day).
    ///
    /// After a second without a transfer the senders of that W_lo have
    /// ended or start anew: a Linux sender idle for longer than its RTO
    /// (200 ms and more) restarts from a part of its window (RFC 5681's
    /// restart after idle, `tcp_slow_start_after_idle`, on by default),
    /// and the slow start of a new transfer is no loss of the old one. The
    /// gaps between the uploads of a test are longer than that, a pause of
    /// a sender within its transfer mostly shorter. A new transfer that
    /// loses more than the budget sets W_lo again within its second, at
    /// least lo_step x W, as before.
    ///
    /// The time without a transfer runs up to this tick, whose own in
    /// flight counts after it: the first tick of the next transfer ends a
    /// gap too. The daemon ticks an idle tunnel once a second after 10 idle
    /// ticks (`IDLE_TICKS` in pacer.rs), the 10th of them about a second
    /// after the last busy one, short of lo_idle about half the time, and
    /// its next tick is the first of the next transfer where that starts
    /// within the second. Where that tick took its own in flight first,
    /// W_lo carried over gaps of 1-2 s.
    fn lo_expire(&mut self, f_pk: f64, ev: &mut Vec<String>) {
        let idle = self.t - self.busy_t >= self.win(self.p.lo_idle) - 1e-9;
        if self.above_floor(f_pk) {
            self.busy_t = self.t;
        }
        if self.w_lo == INF || self.competing() || !idle {
            return;
        }
        self.w_lo = INF;
        ev.push("W_lo gone (idle)".into());
        if matches!(self.phase, Phase::Cruise | Phase::Down) {
            let target = self.target();
            self.set_w(target);
        }
    }

    /// The cubic class's probe is due T0 (at least 10 RTTs) after its last
    /// W_lo, in the first tick from then on in which W binds the senders
    /// (`bound`: W_lo holds them; it starts in that tick), and its REFILL
    /// clears W_lo, as BBRv3 resets inflight_lo at each probe. A W_lo that
    /// binds no sender makes no probe due: idle, it goes (`lo_expire`), and
    /// the next transfer meets no probe for it. The
    /// probe a cruise loss brings forward comes only where the senders
    /// filled W at the loss (a CUBIC that overflows a queue below W sets
    /// W_lo without), and `held_due` only after T0 of a run at W: uploads
    /// shorter than T0 that W_lo held met neither, and the schedule's probe
    /// was up to Tmax away (a minute and more). After T0 without a new
    /// W_lo the senders that lost have recovered (T0 is at least the time
    /// CUBIC needs after a loss). W_lo is not dropped at T0 instead: the
    /// senders it held grew back over the edge that had moved down and
    /// overflowed it again, every T0, where the probe finds the new edge.
    /// A sender that keeps losing more than the budget sets W_lo again
    /// with each such second, which puts the probe off again. The free
    /// class probes every 2.5 s, below W too where it loses
    /// (`cruise_tick`), and in its competition mode W_lo is the yield.
    ///
    /// Nothing while the competition mode is on or tested (`comp`, which a
    /// switch of class keeps; `competing` reads the free class only): its
    /// W_lo is the yield, and a tick of the cubic class beside the box's
    /// own bbr (a device that sends a little) made the probe due at once
    /// where the yield was T0 old. Its REFILL dropped the yield, Tmax_comp
    /// before the mode's next probe. A switch that lasts has the cubic
    /// class's first probe T0 on (`switched`), whose REFILL clears W_lo.
    fn lo_due(&mut self, ev: &mut Vec<String>) {
        if self.w_lo == INF || self.cls != Class::Cubic || self.comp != Comp::Off || !self.bound {
            return;
        }
        let t = self.t;
        if t - self.lo_t < self.win(self.t0()) - 1e-9 || self.next_probe() <= t {
            return;
        }
        self.t_probe = t;
        ev.push(format!("W_lo {:.1} s old: probe", t - self.lo_t));
    }

    // ---------------------------------------------------------------- the tick

    /// One tick: what the programs counted in it, and what they are to do.
    #[allow(clippy::too_many_lines)]
    pub fn tick(&mut self, x: &TickIn) -> TickOut {
        let mut ev = Vec::new();
        let t = x.t;
        let dt = x.dt.max(1e-4);
        self.t = t;
        if x.retrans_all.saturating_sub(x.dsack_all) > 0 {
            self.t_lossy = t;
        }
        if x.retrans_ctl_abs != 0 {
            self.retrans_abs = x.retrans_ctl_abs;
        }
        if self.rabs_hist.len() == 2 {
            self.rabs_hist.pop_front();
        }
        self.rabs_hist.push_back(self.retrans_abs);
        self.sent_rate = float(x.sent_segs) / dt;
        // The estimators.
        let r = x.delivered / dt;
        let l = x.retrans_ctl.saturating_sub(x.dsack_ctl);
        let f = x.inflight;
        let f_pk = x.inflight_pk.max(f);
        self.f = f;
        if x.rtt_cnt > 0 {
            let rm = x.rtt_sum / float(x.rtt_cnt);
            self.rs = Some(match self.rs {
                None => rm,
                Some(rs) => rs + (rm - rs) / 8.0,
            });
            let sample = if x.rtt_min > 0.0 { x.rtt_min } else { rm };
            self.rtt_win.push_back((t, sample));
        }
        while self
            .rtt_win
            .front()
            .is_some_and(|(at, _)| *at < t - self.p.rmin_win)
        {
            self.rtt_win.pop_front();
        }
        if !self.rtt_win.is_empty() {
            self.r_min = Some(self.rtt_win.iter().map(|(_, v)| *v).fold(INF, f64::min));
        }
        let tick_rtt = if x.rtt_cnt > 0 {
            x.rtt_sum / float(x.rtt_cnt)
        } else {
            0.0
        };
        self.note_base(x, tick_rtt);
        let clean = l == 0 && !self.after_loss;
        self.after_loss = l > 0;
        if clean && x.delivered > 0.0 {
            self.rates.push_back((t, r));
        }
        let bw = self.win(self.p.bhat_win);
        while self.rates.front().is_some_and(|(at, _)| *at <= t - bw) {
            self.rates.pop_front();
        }
        if !self.rates.is_empty() {
            self.bhat = self
                .rates
                .iter()
                .map(|(_, v)| *v)
                .fold(f64::NEG_INFINITY, f64::max);
        }
        #[allow(clippy::cast_possible_truncation)]
        let minute = floordiv(t, 60.0) as i64;
        match self.bh_hour.back_mut() {
            Some((m, v)) if *m == minute => {
                if self.bhat > *v {
                    *v = self.bhat;
                }
            }
            _ => self.bh_hour.push_back((minute, self.bhat)),
        }
        while self.bh_hour.front().is_some_and(|(m, _)| *m < minute - 60) {
            self.bh_hour.pop_front();
        }
        let hour = self
            .bh_hour
            .iter()
            .map(|(_, v)| *v)
            .fold(f64::NEG_INFINITY, f64::max);
        self.c_line = self.c_test.unwrap_or(0.0).max(hour);
        self.win1.push_back(Win1 {
            t,
            l,
            lall: x.retrans_all.saturating_sub(x.dsack_all),
            sent: x.sent_segs,
            f,
            pk: f_pk,
            at_allow: x.at_allow,
            r,
            rtt: tick_rtt,
        });
        let lw = self.win(self.p.lo_win).max(self.p.knee_quiet);
        while self.win1.front().is_some_and(|e| e.t <= t - lw) {
            self.win1.pop_front();
        }
        self.sent1.push_back((t, x.sent_segs));
        let sw = self.win(self.p.lo_win);
        while self.sent1.front().is_some_and(|(at, _)| *at <= t - sw) {
            self.sent1.pop_front();
        }
        let cls = if x.free { Class::Free } else { Class::Cubic };
        if cls != self.cls {
            self.cls = cls;
            self.interval = self.t0();
            ev.push(format!("class {cls}"));
            self.switched();
        }
        // Stepping aside (DESIGN 1.7). Unlike law3, the loss of every
        // connection counts: no connection is controlled while the law
        // measures only, so retrans_ctl stays 0 and a tunnel that stepped
        // aside would never act again (and a queue counts then without
        // connections at their allowance, see `need`).
        self.lost = self.lost_now(x, x.retrans_all.saturating_sub(x.dsack_all));
        if self.p.step_aside {
            self.need(x, &mut ev);
        }
        self.bound = self.bound_now(x, f_pk);
        self.held(x, l);
        self.lo_expire(f_pk, &mut ev);
        // The phases.
        let phase = self.phase;
        if phase.probes() {
            self.pticks.push_back((t, l, f_pk));
            while self
                .pticks
                .front()
                .is_some_and(|(at, _, _)| *at <= t - PTICKS_KEEP)
            {
                self.pticks.pop_front();
            }
        }
        match phase {
            Phase::Measure => {}
            Phase::Seeded => self.seeded(x, r, l, &mut ev),
            Phase::Startup => self.startup(x, l, f_pk, dt, &mut ev),
            Phase::Refill => self.refill_tick(x, l, &mut ev),
            Phase::Up => self.up(x, r, l, f, &mut ev),
            Phase::Down => {
                if f_pk <= 1.02 * self.w
                    || t - self.t_phase >= (2.0 * self.p.tick).max(2.0 * self.rs())
                {
                    self.cruise(&mut ev);
                }
            }
            Phase::Cruise => self.cruise_tick(x, r, l, f, dt, &mut ev),
        }
        self.f_pk_prev = f_pk;
        self.out(x, ev)
    }

    /// DESIGN 1.7's step aside: act only where the path shows loss over
    /// the budget or a queue; step aside after aside_after without either.
    /// While it acts, a queue counts where the senders are at their
    /// allowance (the window binds them: the queue is the tunnel's own);
    /// while it measures only, no sender is (the programs rewrite no
    /// window), and a queue counts as it is. Else only a tick that lost
    /// more than the budget brought it back, which a loss event of a CUBIC
    /// upload on a fast line never is (about 3 segments: 0.35 % of a tick
    /// at 100 Mbit/s), and the queue it fills stayed.
    ///
    /// A tunnel in no LAN (`stay`) always needs it: once its law stepped
    /// aside, its fq went, and the next transfer left unpaced, without a
    /// window: its slow start lost its bursts far below the edge, which
    /// became W_hi, and the probes 10 s and more apart climbed back from
    /// there. A law that stepped aside in a LAN acts again in no LAN from
    /// what is in flight, as on a queue: the loss of that tick was not
    /// paced, and sets no edge.
    ///
    /// The loss is the tick's as `lost_now` counts it: at least cut_min
    /// segments, on enough data, from an in flight above the floor; and a
    /// queue counts only above the floor too. law3 took one segment sent
    /// again of one sent anew for a loss over the budget: a tunnel in a LAN
    /// that carried 13 segments in a minute acted again at once, its edge
    /// 0.98 x 4 MSS and its window the floor, which capped the next
    /// transfer. A window at the floor holds no sender lower than a few
    /// segments in flight are anyway; it only caps those that come next.
    fn need(&mut self, x: &TickIn, ev: &mut Vec<String>) {
        let p = &self.p;
        let f = self.f_pk_prev.max(x.inflight_pk);
        let queue = self.above_floor(f)
            && match (self.rs, self.r_min) {
                (Some(rs), Some(r_min)) => {
                    (!self.act || x.at_allow >= 0.5)
                        && rs - r_min > p.queue_min.max(p.queue_frac * r_min)
                }
                _ => false,
            };
        if self.lost || queue || x.stay {
            self.need_t = self.t;
            if !self.act {
                self.act = true;
                ev.push("act".into());
                let f = f.max(self.floor());
                self.w = f;
                self.w_base = Some(f);
                if self.lost && !x.stay {
                    self.w_hi = Some(self.p.hi_factor * f);
                    self.measured();
                }
                self.down(ev);
            }
        } else if self.act && self.t - self.need_t > p.aside_after {
            self.act = false;
            self.kt = None;
            self.fast_due = false;
            self.enter(Phase::Measure, ev);
        }
    }

    fn seeded(&mut self, x: &TickIn, r: f64, l: u64, ev: &mut Vec<String>) {
        if let Some(fl) = self.probe_loss(x, l) {
            let unpaced = x.pace_soon && self.cls == Class::Cubic;
            if !unpaced && self.above_floor(fl) {
                self.set_edge(fl, ev);
                self.down(ev);
                return;
            }
            // As in STARTUP: a device's slow start before fq paces the
            // tunnel lost its bursts far below the edge (a seed from the
            // speed test has no edge to hold W_hi at 0.85 of), and a loss
            // at the floor is no edge either. No edge: the seed holds, from
            // a new generation (the programs' cut of the old one caps the
            // window no more), its hold from the next tick at the allowance
            // without loss.
            ev.push(if unpaced {
                "SEEDED loss before pacing".into()
            } else {
                "SEEDED loss at the floor".into()
            });
            self.set_gen();
            self.seed_since = None;
            return;
        }
        // The seed holds the senders (`bound`: law3 read the ACKs at the
        // allowance alone).
        if self.bound && l == 0 {
            if self.seed_since.is_none() {
                self.seed_since = Some(self.t - x.dt);
                self.seed_rsum = 0.0;
                self.seed_dt = 0.0;
            }
            self.seed_rsum += r * x.dt;
            self.seed_dt += x.dt;
        } else {
            self.seed_since = None;
        }
        if let Some(since) = self.seed_since
            && self.t - since >= self.win(self.p.seed_hold) - 1e-9
        {
            let rmean = self.seed_rsum / self.seed_dt.max(1e-9);
            if self.c_line != 0.0 && rmean >= self.p.seed_full * self.c_line {
                self.w_base = Some(self.w);
                ev.push("seed full".into());
                self.cruise(ev);
            } else if !x.hold {
                // (While another law of the tunnel probes, this one's
                // probe waits: the seed holds on.)
                self.refill(ev);
            }
        }
    }

    /// The edge of a STARTUP that ended on loss with `f_loss` in flight:
    /// for the free class half of it, at least 4 MSS. bbr's STARTUP (gain
    /// 2.89) sees its loss about a round after the queue overflowed: its
    /// peaks were 1.5-2 x the edges the probes found, and the first cruise
    /// at 0.98 x such a peak lost 1300-2200 segments in its first second
    /// (its budget check waits for a full second, and bbr's in flight
    /// under 0.8 x its cap keeps them out of the counted loss). Half the
    /// peak is the in flight a round earlier, where the overflow began
    /// (BBRv3 takes inflight_hi from the in flight when the lost packet
    /// was sent). The edge stays provisional: the first probe's replaces
    /// it.
    fn startup_edge(&self, f_loss: f64) -> f64 {
        if self.cls == Class::Free && self.p.startup_free_div > 1.0 {
            return (f_loss / self.p.startup_free_div).max(self.floor());
        }
        f_loss
    }

    fn startup(&mut self, x: &TickIn, l: u64, f_pk: f64, dt: f64, ev: &mut Vec<String>) {
        // A device's slow start before fq paces the tunnel sends each round
        // as a burst at the speed of the box, and a small buffer on the way
        // drops it far below the edge. CUBIC leaves its slow start there;
        // as the edge, that held it until probes 10 s and more apart found
        // the line. Such a loss sets no edge, and STARTUP goes on (law3
        // never met it: the prototype paced from the start). The box's own
        // bbr paces itself.
        let unpaced = x.pace_soon && self.cls == Class::Cubic;
        if let Some(fl) = self.probe_loss(x, l) {
            if !unpaced && self.above_floor(fl) {
                let f = self.startup_edge(fl);
                self.set_edge(f, ev);
                self.hi_prov = true;
                self.fast_due = true;
                self.down(ev);
                return;
            }
            self.startup_no_edge(unpaced, ev);
        } else if self.startup_loss(x, f_pk, unpaced, ev) {
            return;
        }
        let g = 2.0_f64.powf(dt / self.rs()).min(self.p.startup_gmax);
        // The in flight now too: a flow that starts in a tick has its first
        // window out and no ACK yet (F_pk 0), and W stayed at 32 MSS for 3
        // rounds: bbr left its STARTUP at 17 Mbit/s.
        let f_pk = f_pk.max(x.inflight_now);
        self.w = self.w.max(g * f_pk);
    }

    /// A loss of STARTUP that sets no edge: the cubic class's before the
    /// pacing came (`unpaced`), or one whose in flight was at the floor.
    /// STARTUP goes on from a new generation (the programs' cut of the old
    /// one caps the window no more), its count from 0.
    fn startup_no_edge(&mut self, unpaced: bool, ev: &mut Vec<String>) {
        ev.push(if unpaced {
            "STARTUP loss before pacing".into()
        } else {
            "STARTUP loss at the floor".into()
        });
        self.st_raw = 0;
        self.set_gen();
    }

    /// STARTUP's exit on the senders' own loss (`unpaced`: none, see
    /// `startup`): whether it ended.
    fn startup_loss(&mut self, x: &TickIn, f_pk: f64, unpaced: bool, ev: &mut Vec<String>) -> bool {
        // The senders' own loss ends STARTUP. W runs ahead of the senders
        // here, so a CUBIC device past its slow start is below 0.8 x its
        // cap and its losses never count in retrans_ctl: STARTUP lasted
        // 18-100 s. Before the first edge there is nothing to protect from
        // the background: every retransmission the box sends counts. But
        // only in ticks whose peak in flight is above the floor: a tick at
        // it (a tunnel that carries a few segments) begins the count anew.
        // law3 added up what a near-idle tunnel sent again for as long as
        // its STARTUP lasted (minutes, hours), and its edge was 0.98 x
        // 4 MSS; and a transfer after it ended STARTUP in its first tick.
        if self.above_floor(f_pk) {
            self.st_raw += x.retrans_all.saturating_sub(x.dsack_all);
        } else {
            self.st_raw = 0;
        }
        if self.st_raw < self.cut_segs() {
            return false;
        }
        if unpaced {
            self.startup_no_edge(true, ev);
            return false;
        }
        let f_loss = if self.cls == Class::Free {
            self.prev_pk(x).max(f_pk)
        } else {
            self.prev_pk(x).max(x.inflight_pk / 2.0)
        };
        if !self.above_floor(f_loss) {
            self.startup_no_edge(false, ev);
            return false;
        }
        ev.push("STARTUP loss".into());
        // A sender in its slow start sees its loss about a round after the
        // path began to drop, its flight doubled by then: half this tick's
        // peak is where the path dropped. The previous tick's peak alone
        // was a connection's first window when it lost in its second tick
        // (a law already running for smaller connections): the edge 30 KB,
        // and 10-30 s at 6 Mbit/s. So the in flight at the free class's
        // loss is this tick's peak, at least the previous tick's, and
        // `startup_edge` halves it. (law3 halves the previous tick's peak
        // alone: half a first window where the loss came in the second
        // tick, and 4 MSS where a law already running met it in a
        // transfer's first.)
        let f = if self.cls == Class::Free {
            self.startup_edge(f_loss)
        } else {
            f_loss
        };
        self.set_edge(f, ev);
        self.hi_prov = true;
        self.fast_due = true;
        self.down(ev);
        true
    }

    /// A probe that ended on loss at `fl` in flight: the edge from it where
    /// that is above the floor (`above_floor`; a probe whose senders had a
    /// few segments in flight found nothing), and DOWN from a new
    /// generation either way (the programs' cut of the old one would cap
    /// the window).
    fn probe_end(&mut self, fl: f64, ev: &mut Vec<String>) {
        if self.above_floor(fl) {
            self.set_edge(fl, ev);
        } else {
            ev.push("probe loss at the floor".into());
        }
        self.down(ev);
    }

    fn refill_tick(&mut self, x: &TickIn, l: u64, ev: &mut Vec<String>) {
        if let Some(fl) = self.probe_loss(x, l) {
            self.probe_end(fl, ev);
            return;
        }
        let mut goal = self.p.refill_to * self.prev_hi.unwrap_or(self.w);
        if let Some(knee) = self.w_knee {
            // With a knee known the probe starts at the knee and UP tests
            // the rate above it, instead of refilling the whole buffer.
            goal = goal.min(knee.max(self.w));
        }
        if self.w < goal {
            let base = self.mss.max(self.p.refill_frac * self.w);
            self.w = (self.w + base * 2.0_f64.powi(self.refill_k)).min(goal);
            self.refill_k += 1;
        }
        if self.w >= goal {
            self.enter(Phase::Up, ev);
            self.up_grew_t = self.t;
            self.up_inc = self.mss.max(self.p.up_frac * self.w);
            self.up_r.clear();
            let rr: Vec<f64> = self.win1.iter().rev().take(3).rev().map(|e| e.r).collect();
            self.up_w0 = self.w;
            self.up_r0 = if rr.is_empty() {
                0.0
            } else {
                psum(rr.iter().copied()) / float(rr.len() as u64)
            };
            self.up_fmax = 0.0;
            self.up_rall = 0;
            self.up_sent = 0;
        }
    }

    /// The early probe is due: the first probe after STARTUP's provisional
    /// edge (either exit, either class), once the senders lost nothing for
    /// fast_after, at least win_rtts RTTs. Their recovery from STARTUP's
    /// loss is over then (its retransmissions would count towards the
    /// probe's cut and end it at once); it starts as any probe, where the
    /// senders are at their allowance. law3 probed first on its schedule
    /// (the cubic class's T0, 10 s +- 20 % and more) and UP grew 1.5 % per
    /// tick, 25 % at a time: where a slow start lost early, at a third of
    /// the BDP, and the window bound the CUBIC device from then on, its
    /// first probe came 8 s after the loss and the edge was the line's
    /// after 18 s (the test's model; the box's own bbr, probing every
    /// 2.5 s, after 16 s from an eighth of the line). The early probe's UP
    /// grows fast (`fast_step`) and has no end without loss: it ends as any
    /// probe at its loss, the BPF cut or a tick over p_b (the edge from the
    /// middle of its last step, see `probe_loss`), or at its stall. Every
    /// later probe is the regular one.
    fn early_due(&self) -> bool {
        self.fast_due && self.hi_prov && self.t - self.t_lossy >= self.win(self.p.fast_after) - 1e-9
    }

    /// The early probe's step: W grows by `up_inc`, which starts at UP's
    /// step (1.5 % of W) and doubles each round (at most once a tick: W
    /// changes once a tick), up to fast_cap x W per round, as BBRv3's
    /// PROBE_UP doubles its increment each round; W grows only where the
    /// senders filled it, as in UP. The cap holds what the probe has in
    /// flight past the edge before the cut acts to one step, at most 6 %
    /// of W (a regular probe's 1.5 %); STARTUP once more would overshoot as
    /// far as STARTUP did. From a third of the line the edge is about 20
    /// steps away; an edge that STARTUP got right the probe crosses in its
    /// second or third step (3 or 6 % of W).
    fn fast_step(&mut self) {
        self.w += self.up_inc;
        let k = (self.p.tick / self.rs()).min(1.0);
        self.up_inc = self
            .mss
            .max(self.p.up_frac * self.w)
            .max((self.up_inc * 2.0_f64.powf(k)).min(self.p.fast_cap * k * self.w));
    }

    #[allow(clippy::too_many_lines)]
    fn up(&mut self, x: &TickIn, r: f64, l: u64, f: f64, ev: &mut Vec<String>) {
        if let Some(fl) = self.probe_loss(x, l) {
            self.probe_end(fl, ev);
            return;
        }
        // The early probe has no end without loss: it goes on as long as
        // the senders fill W.
        if !self.fast
            && let Some(prev_hi) = self.prev_hi
            && self.w >= self.p.up_end * prev_hi
        {
            if self.up_r.len() >= 3 && self.up_r0 > 0.0 && !self.competing() {
                let rm = psum(self.up_r[self.up_r.len() - 3..].iter().copied()) / 3.0;
                if rm >= self.up_r0 * (1.0 + self.p.up_follow * (self.w / self.up_w0 - 1.0)) {
                    // The rate followed W, the path has room: UP goes on
                    // instead of stopping and waiting T0 for the next probe
                    // (behind the reverse queue of an asymmetric line the
                    // window it needs was 2 x the seed: 3 probes and 35 s).
                    self.prev_hi = Some(self.w);
                    self.up_w0 = self.w;
                    self.up_r0 = rm;
                    self.up_r.clear();
                    ev.push("UP extended".into());
                    return;
                }
            }
            self.w_hi = Some(self.w);
            self.w_hi_low = None;
            self.hi_prov = false;
            self.last_was_loss = false;
            self.measured();
            // A probe without loss disturbed no CUBIC sender: the next one
            // need not wait tau_rec; the free class's T0, at least 10 RTTs.
            self.interval = self
                .t0()
                .min(self.p.t0_free.max(self.p.win_rtts * self.rs()));
            ev.push("edge raised".into());
            self.down(ev);
            return;
        }
        self.up_r.push(r);
        let last3 = &self.up_r[self.up_r.len().saturating_sub(3)..];
        let rm = psum(last3.iter().copied()) / float(last3.len() as u64);
        if let (Some(knee), Some(r_knee)) = (self.w_knee, truthy(self.r_knee)) {
            // Against the rate when this UP began and the mean rate of the
            // cruise before it as well: a 3-5 % dip of noise in r_knee
            // dropped a good knee. One verdict per UP, at knee_up x the
            // knee, and the knee goes only after knee_rises UPs in a row
            // above the reference (a 3-tick mean beat it by 3 % on noise).
            let reference = r_knee.max(self.up_r0).max(self.cr_rate);
            if self.w >= self.p.knee_up * knee && self.up_r.len() >= 3 {
                if rm < self.p.knee_gain * reference {
                    self.knee_rises = 0;
                    ev.push("knee holds".into());
                    self.down(ev);
                    return;
                }
                self.knee_rises += 1;
                if self.knee_rises < self.p.knee_rises {
                    ev.push("knee holds (rate above it once)".into());
                    self.down(ev);
                    return;
                }
                self.knee_rises = 0;
                self.w_knee = None;
                self.knee_floor = None;
                ev.push("knee dropped (rate above it)".into());
            }
        }
        // The tick's peak shows whether the senders use W: a bbr capped
        // near its BDP averages 0.97 x the cap. It is sampled at ACKs, after
        // the acked bytes left: a window-limited sender peaks a delayed ACK
        // (2 MSS) below W, and an ACK that covers more further below
        // (`filled`: then most ACKs are at the allowance). The same test
        // grows the early probe and stalls both.
        let fu = f.max(x.inflight_pk);
        self.up_fmax = self.up_fmax.max(fu);
        self.up_rall += x.retrans_all.saturating_sub(x.dsack_all);
        self.up_sent += x.sent_segs;
        let slack = self.p.up_slack * self.mss;
        if self.filled(x, fu, slack) {
            if self.fast {
                self.fast_step();
            } else {
                self.w += self.mss.max(self.p.up_frac * self.w);
            }
            self.up_grew_t = self.t;
        } else if self.t - self.up_grew_t >= self.win(self.p.up_stall) {
            ev.push("UP stalled".into());
            let span = (self.t - self.t_probe_start).max(0.0);
            let since = i128::from(self.retrans_abs) - i128::from(self.retrans_at_gen);
            let above = ceil(self.p.cut_min_b * self.b * span).max(1);
            if self.cls == Class::Cubic && since >= i128::from(above) {
                // A loss above the background's share but below cut_segs
                // stopped the senders: a CUBIC device cuts its window at
                // one loss event (about 3 segments on a drop-tail FIFO)
                // while the cut needs 4-5. W_hi stayed 5-8 % above the edge
                // and the cruise lost every few seconds. Not below
                // STARTUP's edge in the early probe: senders that did not
                // follow W (a CUBIC device still growing back after
                // STARTUP's loss) lost on their way, not at the edge. Nor
                // from an in flight at the floor.
                if let Some(fl) = truthy(self.first_loss_f())
                    && (!self.fast || self.p.hi_factor * fl > self.w_hi.unwrap_or(0.0))
                    && self.above_floor(fl)
                {
                    self.set_edge(fl, ev);
                    ev.push("edge from the stall".into());
                    self.down(ev);
                    return;
                }
            }
            if self.cls == Class::Free
                && self.above_floor(self.up_fmax)
                && float(self.up_rall)
                    >= float(self.p.cut_min0).max(self.budget * float(self.up_sent))
                && self.enough(self.budget, self.up_sent)
            {
                // The box's bbr stopped below W by itself and lost more
                // than the budget on the way: its own in flight found the
                // edge, and its losses never reached retrans_ctl (below 0.8
                // x its cap a connection is not counted). Where UP carried
                // enough segments for that share, from above the floor: a
                // near-idle box's keepalives and what it sent again brought
                // the edge down to 0.98 x their in flight in two probes.
                let fmax = self.up_fmax;
                self.set_edge(fmax, ev);
                ev.push("edge from the lossy stall".into());
                self.down(ev);
                return;
            }
            // Neither from what senders with a few segments in flight
            // reached (above the floor only).
            if self.up_fmax > self.w_hi.unwrap_or(0.0) && self.above_floor(self.up_fmax) {
                // The senders reached up_fmax without loss: keep it as the
                // edge (a bbr that paces itself below the cap never let UP
                // reach up_end, and W stayed at the seed: 93 % of the line).
                self.w_hi = Some(self.up_fmax);
                self.w_hi_low = None;
                self.hi_prov = false;
                self.last_was_loss = false;
                self.measured();
                ev.push("edge raised to the stall".into());
            } else if self.hi_prov && self.cls == Class::Free && self.above_floor(self.up_fmax) {
                // The box's bbr stopped below STARTUP's provisional W_hi by
                // itself and filled nothing above up_fmax: that is the first
                // measured value (the cruise at 0.98 x STARTUP's never bound
                // bbr, whose own probes lost 0.7 %). A CUBIC device that
                // stalls is still growing back after a cut: not its edge.
                self.w_hi = Some(self.up_fmax);
                self.w_hi_low = None;
                self.hi_prov = false;
                self.last_was_loss = false;
                self.measured();
                ev.push("STARTUP's edge replaced by the stall".into());
            }
            self.down(ev);
        }
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    fn cruise_tick(&mut self, x: &TickIn, r: f64, l: u64, f: f64, dt: f64, ev: &mut Vec<String>) {
        let t = self.t;
        if self.early_due() {
            self.t_probe = self.t_probe.min(t);
        }
        if self.kt.is_none() {
            self.bg_cur[0] += float(l);
            self.bg_cur[1] += dt;
            if self.bg_cur[1] >= self.p.bg_block - 1e-9 {
                self.bg_blocks
                    .push_back((t, self.bg_cur[0], self.bg_cur[1]));
                self.bg_cur = [0.0; 2];
            }
        }
        while self
            .bg_blocks
            .front()
            .is_some_and(|(at, _, _)| *at <= t - self.p.bg_win)
        {
            self.bg_blocks.pop_front();
        }
        // b: the least rate of the 5 s blocks of cruise in the last 60 s
        // (before the first block: the block so far, from 1 s on). The
        // plain mean counted the cruise's own edge losses as background:
        // cut_min grew to 30-190 segments and the next probe overshot.
        self.b = if self.bg_blocks.is_empty() {
            if self.bg_cur[1] >= 1.0 {
                self.bg_cur[0] / self.bg_cur[1]
            } else {
                0.0
            }
        } else {
            self.bg_blocks
                .iter()
                .map(|(_, l, d)| l / d)
                .fold(INF, f64::min)
        };
        let lw = self.win(self.p.lo_win);
        // The W_lo window holds data sent after DOWN only: this cruise.
        let w1: Vec<Win1> = self
            .win1
            .iter()
            .filter(|e| e.t > t - lw && e.t > self.t_phase)
            .copied()
            .collect();
        let l1: u64 = w1.iter().map(|e| e.l).sum();
        let s1: u64 = w1.iter().map(|e| e.sent).sum();
        #[allow(clippy::cast_possible_truncation)]
        let n_full = (lw / self.p.tick).round_ties_even() as i64 - 1;
        let full = i64::try_from(w1.len()).unwrap_or(i64::MAX) >= n_full;
        if self.cls == Class::Free {
            // Over a full second (after a W_lo the next one waited for a
            // single tick, whose losses were sent before the cut). The mean
            // in flight both tests that W bound the senders at the loss and
            // gives W_lo, so it stays law3's test, not `filled`: the share
            // at the allowance would pass where ACKs that cover several
            // segments hold the mean far below W (0.72 W at 50 segments with
            // ACKs in 16 ms slots), and W_lo would come out that far too low.
            let comp_lo = self.competing()
                && self.kt.is_none()
                && w1.len() >= 2
                && l >= self.cut_min(Some(dt))
                && f >= self.p.f_full * self.w;
            // The loss over the budget: a full second of what was sent
            // after the start of the senders of a switch into the class
            // (`switched`).
            let lo: Vec<Win1> = w1.iter().filter(|e| e.t > self.lo_from).copied().collect();
            let l_lo: u64 = lo.iter().map(|e| e.l).sum();
            let s_lo: u64 = lo.iter().map(|e| e.sent).sum();
            let full_lo = i64::try_from(lo.len()).unwrap_or(i64::MAX) >= n_full;
            let fm = if lo.is_empty() {
                0.0
            } else {
                psum(lo.iter().map(|e| e.f)) / float(lo.len() as u64)
            };
            if comp_lo {
                // In the competition mode and its test every loss event of
                // the cruise lowers W_lo, as BBRv3's inflight_lo: beside an
                // outside CUBIC the overflows split by window share.
                self.w_lo = self.w_lo.min((1.0 - self.h()) * self.p.hi_factor * f);
                self.lo_t = t;
                ev.push("W_lo".into());
                let target = self.target();
                self.set_w(target);
                self.win1.clear();
            } else if full_lo
                && s_lo > 0
                && float(l_lo) / float(s_lo) > self.budget
                && self.kt.is_none()
                && self.enough(self.budget, s_lo)
                && self.above_floor(fm)
            {
                // The box's own bbr sets its in flight itself (below W): a
                // loss share over the budget sets W_lo from it whether the
                // senders filled W or not (it lost 1.8 % at 0.79 W, and W
                // never bound it). On enough data, and from above the floor
                // (a few segments in flight are no bound: see `enough`,
                // `above_floor`).
                self.w_lo = self.w_lo.min((1.0 - self.h()) * self.p.hi_factor * fm);
                self.lo_t = t;
                self.comp_mark(ev, Some(self.p.hi_factor * fm));
                ev.push("W_lo".into());
                if let Some(w_hi) = self.w_hi
                    && !self.competing()
                    && self.p.hi_factor * fm < w_hi
                {
                    // The cruise below W_hi lost more than the budget: the
                    // edge is below W_hi, and the next probe would find it
                    // only from above (8 probes and 25 s of cruises that
                    // lost until W_lo after an edge 18 % too high). W_hi
                    // comes down to 0.98 x the second's mean in flight (the
                    // floor 0.85 x the old edge; none for STARTUP's).
                    let mut new = self.p.hi_factor * fm;
                    if !self.hi_prov {
                        new = new.max(self.p.hi_floor * w_hi);
                    }
                    self.w_hi = Some(new.max(self.floor()));
                    self.w_hi_low = None;
                    self.hi_prov = false;
                    self.measured();
                    ev.push("edge from W_lo".into());
                }
                let target = self.target();
                self.set_w(target);
                self.win1.clear();
            }
            if s1 > 0 && float(l1) / float(s1) > self.budget / 4.0 && self.comp != Comp::On {
                self.interval = self.t0();
            }
        } else if self.kt.is_none() {
            if l >= self.cut_min(Some(dt)) && self.filled(x, f, 0.0) {
                // The edge moved: probe soon (where W bound the senders, as
                // UP judges it: ACKs that cover several segments, or come
                // in slots, hold the mean in flight below 0.97 x W).
                self.interval = self.t0();
                let tp = t + self.interval * self.rand();
                if tp < self.next_probe() {
                    self.t_probe = tp;
                    ev.push(format!("cruise loss: probe at {tp:.1}"));
                }
            }
            if full {
                self.cubic_lo(&w1, ev);
            }
            self.held_due(ev);
            self.lo_due(ev);
        }
        self.trigger(x, r, dt, ev);
        self.knee(x, r, l, ev);
        if self.w_knee.is_some() && t - self.t_knee > self.p.knee_age {
            self.w_knee = None;
            self.knee_rises = 0;
            self.knee_floor = None;
            ev.push("knee aged out".into());
            let target = self.target();
            self.set_w(target);
        }
        // The box's own bbr below 0.8 x its cap (a W that no longer binds
        // it: an edge from before the line got slower) loses more than the
        // budget unseen: a connection's retransmissions are counted only
        // at 0.8 x its cap, and its ACKs are not at its allowance, so
        // neither the W_lo rule nor a probe came, and the cruise lost 3 %
        // for good where the line dropped to 60 %. Over a second that lost
        // more than the budget in all it probes all the same (unlike law3):
        // UP's lossy stall sets the edge from bbr's own peak, and W binds
        // it from then on. W_lo stays with the controlled losses (L-F1:
        // the background never moves it). On enough data: the keepalives
        // of a near-idle box and what it sent again started a probe every
        // 2.5 s.
        let lossy = self.cls == Class::Free
            && full
            && s1 > 0
            && float(l1) / float(s1) <= self.budget
            && float(w1.iter().map(|e| e.lall).sum::<u64>()) / float(s1) > self.budget
            && self.enough(self.budget, s1);
        // A due probe starts where W binds the senders (`bound`), or the
        // box's own bbr loses more than the budget below it.
        if t >= self.next_probe() && (self.bound || lossy) && self.kt.is_none() && !x.hold {
            self.refill(ev);
        }
    }

    /// A faster line: two 3 s means of r in a row above the mean of this
    /// cruise's earlier blocks by 10 % and by more than 3 standard errors
    /// (a Student t factor for the few blocks), the senders at their
    /// allowance in 80 % of the ticks.
    fn trigger(&mut self, x: &TickIn, r: f64, dt: f64, ev: &mut Vec<String>) {
        if self.kt.is_some() {
            return;
        }
        let a = &mut self.cr_acc;
        a[0] += r * dt;
        a[1] += dt;
        a[2] += 1.0;
        a[3] += if x.at_allow >= 0.5 { 1.0 } else { 0.0 };
        if a[1] < self.p.trig_block - 1e-9 {
            return;
        }
        let block = (a[0] / a[1], a[3] / a[2].max(1.0));
        self.cr_blocks.push(block);
        self.cr_acc = [0.0; 4];
        let bl = &self.cr_blocks;
        let n_bl = bl.len();
        if n_bl >= 2 && bl[n_bl - 2].0 > 0.0 {
            // The line's block-to-block variation over all cruises.
            let v = (bl[n_bl - 1].0 / bl[n_bl - 2].0 - 1.0).powi(2) / 2.0;
            self.blk_var = Some(match self.blk_var {
                None => v,
                Some(old) => old + (v - old) / 16.0,
            });
        }
        if n_bl < 2 + self.p.trig_min_blocks {
            return;
        }
        // Against the mean of this cruise's earlier blocks, with the
        // standard error of the difference of the two means: the first
        // block as the reference and a plain 3 SD fired on noise in 14 % of
        // the cruises.
        let hist: Vec<f64> = bl[..n_bl - 2].iter().map(|(m, _)| *m).collect();
        let n = hist.len();
        let nf = float(n as u64);
        let mu = psum(hist.iter().copied()) / nf;
        let sd = (psum(hist.iter().map(|v| (v - mu).powi(2))) / (nf - 1.0)).sqrt();
        // This cruise's few blocks underestimate the spread by chance: at
        // least the long-run spread of the line.
        let sd = sd
            .max(self.p.trig_floor * mu)
            .max(self.blk_var.unwrap_or(0.0).sqrt() * mu);
        let last = [bl[n_bl - 2], bl[n_bl - 1]];
        // (Blocks of an idle tunnel all have the rate 0.)
        let den = sd * (0.5 + 1.0 / nf).sqrt();
        let z = if den > 0.0 {
            (psum(last.iter().map(|(m, _)| *m)) / 2.0 - mu) / den
        } else {
            0.0
        };
        // 1.3 x: adjacent blocks correlate and the rate's noise is skewed
        // upward; with 1.0 x the test still fired in 10 % of the cruises.
        let ok = z > self.p.trig_k * t3(n - 1)
            && last
                .iter()
                .all(|(m, _)| *m >= (1.0 + self.p.trig_rise) * mu)
            && last.iter().all(|(_, al)| *al >= self.p.trig_allow);
        if n_bl > 40 {
            self.cr_blocks.remove(0);
        }
        if ok {
            self.t_probe = self.t;
            ev.push("rate trigger".into());
            self.knee_floor = None;
            if self.w_knee.is_some() {
                self.w_knee = None;
                self.knee_rises = 0;
                ev.push("knee dropped (trigger)".into());
            }
            self.reset_cruise();
        }
    }

    /// The knee test: the aimed one, or the prototype's (`knee_aim` off).
    fn knee(&mut self, x: &TickIn, r: f64, l: u64, ev: &mut Vec<String>) {
        if self.p.knee_aim {
            self.knee_aimed(x, r, l, ev);
        } else {
            self.knee_prototype(x, r, l, ev);
        }
    }

    /// The prototype's descending knee test: W x 0.8 for a few ticks; it
    /// passes if the rate of the last tick is at least 0.97 x the mean of
    /// the 2 ticks before. The first knee needs 3 passes in a row, 3 s
    /// apart; after it each pass steps W_knee down by 10 %; a fail ends the
    /// descent; descents at most once per 60 s, after a fail 60 s doubling
    /// to 10 min.
    fn knee_prototype(&mut self, x: &TickIn, r: f64, l: u64, ev: &mut Vec<String>) {
        let t = self.t;
        if let Some(mut k) = self.kt {
            k.left -= 1;
            if l > 0 {
                k.loss = true;
            }
            k.fmin = k.fmin.min(x.inflight);
            if k.left > 0 {
                self.kt = Some(k);
                return;
            }
            self.kt = None;
            self.w = k.w;
            if k.fmin < 0.5 * self.p.knee_step * k.w {
                // The senders left the window during the test (bbr's
                // ProbeRTT): no verdict, test again soon.
                ev.push("knee test void".into());
                self.knee_next = t + self.p.knee_desc_gap.max(20.0 * self.rs());
                return;
            }
            let passed = !k.loss && r >= self.p.knee_pass * k.r0;
            if passed {
                self.knee_passn += 1;
                self.knee_back = self.p.knee_gap;
                let need = if self.knee_desc {
                    1
                } else {
                    self.p.knee_passes
                };
                if self.knee_passn >= need {
                    let knee = self.p.knee_set * k.w;
                    self.w_knee = Some(knee);
                    self.r_knee = Some(k.r0);
                    self.t_knee = t;
                    self.knee_rises = 0;
                    self.knee_desc = true;
                    ev.push(format!("knee {knee:.0}"));
                    let target = self.target();
                    self.set_w(target);
                } else {
                    ev.push(format!("knee pass {}", self.knee_passn));
                }
                self.knee_next = t + self.p.knee_desc_gap.max(20.0 * self.rs());
            } else {
                ev.push("knee fail".into());
                if self.knee_desc {
                    self.knee_next = t + self.p.knee_gap;
                } else {
                    // 60 s after a first fail, doubling to 10 min: one
                    // noisy fail held a deep FIFO at 2.9 BDP for 10 min.
                    self.knee_next = t + self.knee_back;
                    self.knee_back = (2.0 * self.knee_back).min(self.p.knee_fail_gap);
                }
                self.knee_passn = 0;
                self.knee_desc = false;
            }
            return;
        }
        if x.hold || t < self.knee_next || t - self.cr_t0 < self.p.knee_quiet {
            return;
        }
        // Not before a probe found the edge by loss (the first test ran at
        // the seed, failed, and the next one waited 10 min).
        if !self.edge_found {
            return;
        }
        let ticks = self
            .p
            .knee_ticks
            .max(ceil(2.0 * self.rs() / self.p.tick) + 1);
        let recent: Vec<Win1> = self
            .win1
            .iter()
            .filter(|e| e.t > t - self.p.knee_quiet)
            .copied()
            .collect();
        #[allow(clippy::cast_possible_truncation)]
        let quiet_ticks = (self.p.knee_quiet / self.p.tick) as i64;
        if i64::try_from(recent.len()).unwrap_or(i64::MAX) < quiet_ticks - 1 {
            return;
        }
        if recent
            .iter()
            .any(|e| e.l > 0 || e.at_allow < self.p.trig_allow)
        {
            return;
        }
        if recent.len() < 2 {
            return;
        }
        let r0 = (recent[recent.len() - 1].r + recent[recent.len() - 2].r) / 2.0;
        if r0 <= 0.0 {
            return;
        }
        self.kt = Some(KneeTest {
            w: self.w,
            r0,
            left: ticks,
            loss: false,
            fmin: INF,
            wt: self.p.knee_step * self.w,
            rtt0: 0.0,
            skip: 0,
            r_sum: 0.0,
            r_n: 0.0,
            rtt_sum: 0.0,
            rtt_n: 0.0,
        });
        self.w *= self.p.knee_step;
        // A due test postpones the probe (the free class's 2-3 s cruises
        // left no room for one).
        #[allow(clippy::cast_precision_loss)]
        let until = t + ticks as f64 * self.p.tick + 0.5;
        self.t_probe = self.t_probe.max(until);
        ev.push("knee test".into());
    }

    /// Keeps the least RTT of the tick (`rtt`, its mean; the least sample
    /// where the programs have one) and of the tunnel's probes per 10 s for
    /// R_base.
    fn note_base(&mut self, x: &TickIn, rtt: f64) {
        let mut least = INF;
        if x.rtt_cnt > 0 {
            least = if x.rtt_min > 0.0 { x.rtt_min } else { rtt };
        }
        if x.rtt_probe > 0.0 {
            least = least.min(x.rtt_probe);
        }
        let t = self.t;
        #[allow(clippy::cast_possible_truncation)]
        let slot = floordiv(t, 10.0) as i64;
        if least < INF {
            match self.base_hist.back_mut() {
                Some((at, v)) if *at == slot => *v = v.min(least),
                _ => self.base_hist.push_back((slot, least)),
            }
        }
        #[allow(clippy::cast_possible_truncation)]
        let oldest = slot - (self.p.knee_base_win / 10.0) as i64;
        while self.base_hist.front().is_some_and(|(at, _)| *at < oldest) {
            self.base_hist.pop_front();
        }
    }

    /// R_base: the least RTT of the last knee_base_win (TCP's and the
    /// probes'), or none.
    fn r_base(&self) -> Option<f64> {
        let least = self
            .base_hist
            .iter()
            .map(|(_, v)| *v)
            .chain(truthy(self.r_min))
            .fold(INF, f64::min);
        (least < INF && least > 0.0).then_some(least)
    }

    /// The aimed knee test (DESIGN of the lanes, §4B.3): the knee is found
    /// by the rate, never computed; the round trip only aims the step and
    /// shortens the proof.
    ///
    /// On a line with a deep FIFO the cruise sat at 0.93 x the loss edge,
    /// the BDP plus the FIFO: 30-50 ms of standing queue on a real line of
    /// 100 Mbit/s and 18 ms, where in 8 runs of 30 s the prototype's test
    /// never set a knee. Its step of 0.8 x W from 2.8 BDP needed three
    /// passes 3 s apart, each after 2 s of a cruise without a single
    /// retransmission and all of its ticks at the allowance, each judged on
    /// one tick against two (a line that grants in bursts varies by more
    /// than the 3 % allowed), and one fail at the BDP blocked every later
    /// test for 60 s doubling to 10 min, whatever W the probes brought back.
    ///
    /// Here the test window is W x (R_base / R^s) x knee_aim_margin within
    /// knee_step_min and knee_step_max: the share of the round trip that is
    /// no queue, a margin above it (R^s the mean RTT of the ticks before
    /// the test). Where that is above knee_step_max no test runs (no queue
    /// worth one); on a line that schedules its sending time, whose RTT
    /// under load is below the idle one, R_base is the loaded one and no
    /// test runs either. The test lasts its first round trip and
    /// knee_meas_ticks ticks after, and passes where the mean rate of those
    /// ticks is knee_pass x that of the knee_r0_ticks cruise ticks before.
    /// A pass whose RTT fell by half the queue it took away ((W - W') / r0)
    /// sets the knee at once; else knee_passes in a row do. The knee is
    /// knee_set x the least window that passed, and each pass of the
    /// descent after it aims the next step from the RTT then, knee_desc_gap
    /// apart, until the aim says there is no queue left. A fail is tried
    /// again knee_desc_gap later; a second in a row sets the floor of the
    /// knee: no test window at or below it (knee_set x it at least), and
    /// the back-off after it holds only while W is under knee_floor_up x
    /// it. A test with loss or whose senders left the window is void.
    #[allow(clippy::too_many_lines)]
    fn knee_aimed(&mut self, x: &TickIn, r: f64, l: u64, ev: &mut Vec<String>) {
        let t = self.t;
        if let Some(mut k) = self.kt {
            k.left -= 1;
            if l > 0 {
                k.loss = true;
            }
            k.fmin = k.fmin.min(x.inflight);
            if k.skip > 0 {
                k.skip -= 1;
            } else {
                k.r_sum += r;
                k.r_n += 1.0;
                if x.rtt_cnt > 0 {
                    k.rtt_sum += x.rtt_sum / float(x.rtt_cnt);
                    k.rtt_n += 1.0;
                }
            }
            if k.left > 0 {
                self.kt = Some(k);
                return;
            }
            self.kt = None;
            self.w = k.w;
            self.knee_last = t;
            if k.loss || k.r_n == 0.0 || k.fmin < 0.5 * k.wt {
                // A loss (not the test's: a smaller window loses nothing)
                // or senders that left the window (bbr's ProbeRTT): no
                // verdict, test again soon.
                ev.push("knee test void".into());
                self.knee_next = t + self.p.knee_desc_gap.max(20.0 * self.rs());
                return;
            }
            let rate = k.r_sum / k.r_n;
            if rate >= self.p.knee_pass * k.r0 {
                self.knee_failn = 0;
                let queue = (k.w - k.wt) / k.r0;
                let agreed =
                    k.rtt_n > 0.0 && k.rtt0 > 0.0 && k.rtt0 - k.rtt_sum / k.rtt_n >= 0.5 * queue;
                self.knee_passn += 1;
                self.knee_back = self.p.knee_gap;
                let need = if self.knee_desc || agreed {
                    1
                } else {
                    self.p.knee_passes
                };
                if self.knee_passn >= need {
                    let knee = (self.p.knee_set * k.wt).min(k.w);
                    self.w_knee = Some(knee);
                    self.r_knee = Some(k.r0);
                    self.t_knee = t;
                    self.knee_rises = 0;
                    self.knee_desc = true;
                    self.knee_passn = 0;
                    ev.push(format!("knee {knee:.0}"));
                    let target = self.target();
                    self.set_w(target);
                } else {
                    ev.push(format!("knee pass {}", self.knee_passn));
                }
                self.knee_next = t + self.p.knee_desc_gap;
            } else if self.knee_failn == 0 {
                // One fail may be the line's noise (a line that grants in
                // bursts varies by more than 3 % over a few ticks): the
                // same step again soon, and the second fail counts.
                self.knee_failn = 1;
                ev.push("knee fail once".into());
                self.knee_next = t + self.p.knee_desc_gap;
            } else {
                ev.push("knee fail".into());
                self.knee_failn = 0;
                self.knee_floor = Some(self.knee_floor.map_or(k.wt, |f| f.max(k.wt)));
                self.knee_floor_t = t;
                if self.knee_desc {
                    self.knee_next = t + self.p.knee_gap;
                } else {
                    self.knee_next = t + self.knee_back;
                    self.knee_back = (2.0 * self.knee_back).min(self.p.knee_fail_gap);
                }
                self.knee_passn = 0;
                self.knee_desc = false;
            }
            return;
        }
        if x.hold {
            return;
        }
        if self.knee_floor.is_some() && t - self.knee_floor_t > self.p.knee_fail_gap {
            self.knee_floor = None;
        }
        let quiet = if self.knee_desc {
            self.p.knee_desc_gap
        } else {
            self.p.knee_quiet
        };
        // A fail blocks only the windows near its own: once W is well above
        // it, a test is due again (its step lands above the failed one).
        let above_fail = !self.knee_desc
            && self
                .knee_floor
                .is_some_and(|f| self.w >= self.p.knee_floor_up * f)
            && t >= self.knee_last + self.p.knee_quiet;
        if (t < self.knee_next && !above_fail) || t - self.cr_t0 < quiet {
            return;
        }
        // An edge to stand on: one a probe found, or the seed's.
        if !self.edge_found && self.w_hi.is_none() {
            return;
        }
        let recent: Vec<Win1> = self
            .win1
            .iter()
            .filter(|e| e.t > t - quiet)
            .copied()
            .collect();
        #[allow(clippy::cast_possible_truncation)]
        let quiet_ticks = (quiet / self.p.tick).round_ties_even() as i64;
        let n = recent.len();
        if n < 2 || i64::try_from(n).unwrap_or(i64::MAX) < quiet_ticks - 1 {
            return;
        }
        // Quiet: a bursty line loses a segment now and then below its edge,
        // and a CUBIC sender climbs back under W after each loss event.
        let lq: u64 = recent.iter().map(|e| e.l).sum();
        let sq: u64 = recent.iter().map(|e| e.sent).sum();
        if float(lq) > self.p.knee_quiet_loss * self.budget * float(sq) {
            return;
        }
        let at = recent
            .iter()
            .filter(|e| e.at_allow >= self.p.trig_allow)
            .count();
        if float(at as u64) < self.p.knee_quiet_allow * float(n as u64) {
            return;
        }
        let before = &recent[n - self.p.knee_r0_ticks.clamp(1, n)..];
        let r0 = psum(before.iter().map(|e| e.r)) / float(before.len() as u64);
        if r0 <= 0.0 {
            return;
        }
        let rtts: Vec<f64> = before.iter().map(|e| e.rtt).filter(|v| *v > 0.0).collect();
        let rtt0 = if rtts.is_empty() {
            0.0
        } else {
            psum(rtts.iter().copied()) / float(rtts.len() as u64)
        };
        let Some(base) = self.r_base() else {
            return;
        };
        let srtt = if rtt0 > 0.0 { rtt0 } else { self.rs() };
        let aim = base / srtt * self.p.knee_aim_margin;
        let mut wt = self.w * aim.clamp(self.p.knee_step_min, self.p.knee_step_max);
        if let Some(f) = self.knee_floor {
            wt = wt.max(self.p.knee_set * f);
        }
        if aim > self.p.knee_step_max || wt > self.p.knee_step_max * self.w || wt < self.floor() {
            // No queue worth a test (or none above the failed window): the
            // descent is over.
            self.knee_desc = false;
            return;
        }
        let skip = ceil(srtt / self.p.tick).max(1);
        let ticks = skip + self.p.knee_meas_ticks;
        self.kt = Some(KneeTest {
            w: self.w,
            r0,
            left: ticks,
            loss: false,
            fmin: INF,
            wt,
            rtt0,
            skip,
            r_sum: 0.0,
            r_n: 0.0,
            rtt_sum: 0.0,
            rtt_n: 0.0,
        });
        self.w = wt;
        // A due test postpones the probe.
        #[allow(clippy::cast_precision_loss)]
        let until = t + ticks as f64 * self.p.tick + 0.5;
        self.t_probe = self.t_probe.max(until);
        ev.push("knee test".into());
    }

    // ---------------------------------------------------------------- outputs

    fn out(&self, x: &TickIn, events: Vec<String>) -> TickOut {
        let p = &self.p;
        let rs = self.rs();
        // A GSO unit at the line rate on top of the lead limits (never
        // longer than lead_hi: without a speed test the line is B^, a few
        // kB/s in the first ticks of a trickle, and a unit of seconds
        // overflowed the lead of the programs).
        let unit_t = if self.c_line == 0.0 {
            0.0
        } else {
            (GSO_MAX / self.c_line).min(p.lead_hi)
        };
        let lead_max = (2.0 * rs).max(p.lead_lo).min(p.lead_hi) + unit_t;
        let lead_ramp = p.lead_ramp + unit_t;
        let hold = p.hold.max(p.probe_rtt_mode + 2.0 * rs);
        let n = x.n_bulk.max(1);
        let w = self.w;
        let whi = truthy(self.w_hi).unwrap_or(w);
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let packets = |bytes: f64| (bytes / self.mss) as u32;
        let mut fq_flow = p.fq_flow_min.max(packets(1.5 * whi));
        if self.c_line != 0.0 {
            fq_flow = fq_flow.max(packets(self.c_line * lead_max));
        }
        let fq_limit = p
            .fq_limit_min
            .max(packets(whi).saturating_mul(3))
            .max(fq_flow);
        TickOut {
            w,
            fair: w / float(n),
            phase: self.phase,
            bound: self.bound,
            generation: self.generation,
            act: self.act,
            lost: self.lost,
            cut_segs: self.cut_segs(),
            retrans_at_gen: self.cut_base(),
            h_cut: (1.0 - self.h()) * p.hi_factor,
            grow_k: 1.0,
            hold,
            lead_max,
            lead_ramp,
            fq_limit,
            fq_flow_limit: fq_flow,
            w_hi: self.w_hi,
            w_lo: (self.w_lo < INF).then_some(self.w_lo),
            w_knee: self.w_knee,
            h: self.h(),
            class: self.cls,
            competition: self.competing(),
            b: self.b,
            interval: self.interval,
            t_probe: self.next_probe(),
            knee_test: self.kt.is_some(),
            probes: self.probes,
            events,
        }
    }
}

#[cfg(test)]
mod tests;
