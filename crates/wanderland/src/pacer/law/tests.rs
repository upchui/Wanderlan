//! The port against the prototype. `law3.py` ran on models of a line (a
//! FIFO with a buffer, a device's CUBIC or the box's own bbr, the BPF cut
//! emulated as in its own smoke run, a little noise) and recorded what it
//! was given and what it decided, tick by tick: `fixtures/*.json`. It ran
//! with the prototype's later change, the box's own bbr takes half the in
//! flight at the loss of its STARTUP as its edge (at the senders' own loss
//! the peak of that tick, at least the previous tick's: `competition`
//! meets it in its second tick), and the port's four changes: stepping
//! aside counts every retransmission less the D-SACKs, a device's STARTUP
//! that ends on the senders' own loss keeps at least half the peak in
//! flight of that tick as its edge, one that loses while fq is on the way
//! sets no edge (no record has `pace_soon`: the prototype paced from the
//! start), and the first probe after STARTUP's provisional edge comes
//! early and grows fast, its edge from the middle of its last step
//! (`start` and `competition` meet it, a second after STARTUP's loss). And
//! the senders fill W also where most ACKs of a tick are at the allowance
//! (no record meets it: the recorder's model has them there only where
//! the in flight is 0.97 x the window). And a switch of the class after
//! the law's start starts the new class's schedule (no record meets it:
//! the free records switch in their first tick, in STARTUP or SEEDED).
//! And the cubic class's cruise sets W_lo over a second that lost more
//! than the budget (`aside` meets it: its cruise after it acted lost 68 %
//! of what it sent, at 8 x the line's edge, and W comes down by steps of
//! 0.7 x until the probe that loss brought forward), and its next probe is
//! due where W held its senders for T0 without that loss (no record meets
//! it: knee tests or earlier probes end the runs). And a due probe starts
//! where W binds the senders by their peak in flight too (the recorder's
//! model has the ACKs at the allowance where the in flight, its peak too,
//! is 0.97 x W: the records start theirs in the same ticks), W_lo goes
//! after a second without a transfer, and the cubic class's probe is due
//! T0 after its last W_lo where W_lo binds the senders (no record meets
//! either).
//! The inputs are short decimals, so the port is given the very same
//! doubles; the random numbers of the probe schedule come from the same
//! xorshift.
//! The port must decide the same in every tick: the phase, the generation,
//! acting, the cut and its baseline, fq's limits and the events exactly,
//! the windows and times within the rounding of the record.
//!
//! The scenarios: the start of a device's CUBIC from nothing (STARTUP and
//! the probes after it), a line that drops to 60 % under the box's own bbr
//! (the cruise loses more than the budget: W_lo, the edge from it), the
//! probes and the knee of a FIFO of 2 BDP (seeded from the speed test), an
//! outside upload beside the box's bbr (the yield test and the competition
//! mode, with its times shortened), and stepping aside (a tunnel without
//! loss or queue measures only, a loss over the budget makes it act).
//!
//! Where the port decides otherwise on purpose, the records never meet the
//! case, and tests of their own show it: a queue makes a law that stepped
//! aside act again, a law on a tunnel in no LAN does not step aside (no
//! record has `stay`), the model of `budget` at 1 %, where the box's bbr
//! stays under 0.8 x a window that no longer binds it, is held to the
//! budget, and a device's slow start that loses before the pacing sets no
//! edge (from STARTUP or a seed). The early probe has tests of its own on
//! the recorder's model in a closed loop: an edge far below the line, a
//! right one (and in a LAN), the box's bbr, senders that do not follow it,
//! and a small window whose ACKs cover 4 segments each; an app that sends
//! less than W in UP does not grow it. The switch of the class has tests
//! on that model with senders that change: the box's bbr after a device's
//! CUBIC upload, a device's CUBIC after the box's bbr in the competition
//! mode, a device's CUBIC that pauses for a tick. A handful of segments
//! moves nothing (a loss share on enough data only, an edge only from above
//! the least window): every loss over the budget in the records rests on
//! 2500 segments a second and more, at an in flight of 33 MSS and more.
//! Tests of a near-idle tunnel show it: its STARTUP sets no edge, the box's
//! bbr keeps the edge it found, a law aside in a LAN stays aside; and the
//! seed is the edge a law measured, aging from then.
//! The cubic class's
//! cruise W_lo and its probe after T0 at W have tests on that model: a
//! line whose queue overflows below the edge, a seed far below the line.
//! So have the start of a due probe, the end of W_lo and the probe after
//! it, with uploads a few seconds apart: senders whose ACKs come in
//! bunches, a W_lo after a second without a transfer (the daemon's idle
//! ticks short of it, the next upload's first tick ending it), a W_lo T0
//! old (not the competition mode's yield over a tick of the cubic class),
//! and a law that stepped aside, which holds no other law's probe.

use serde_json::Value;

use super::*;

/// The params of the record (the daemon's, with its overrides).
fn params(overrides: &Value) -> Params {
    let mut p = Params::prototype_knee();
    for (key, value) in overrides.as_object().unwrap() {
        let number = || value.as_f64().unwrap();
        match key.as_str() {
            "step_aside" => p.step_aside = value.as_bool().unwrap(),
            "aside_after" => p.aside_after = number(),
            "comp_start" => p.comp_start = number(),
            "comp_yield" => p.comp_yield = number(),
            "comp_quiet0" => p.comp_quiet0 = number(),
            other => panic!("no override for {other}"),
        }
    }
    p
}

/// `a` within the rounding of the record (`tolerance`) of `b`.
fn near(a: f64, b: f64, tolerance: f64) -> bool {
    (a - b).abs() <= tolerance + 1e-9 * b.abs()
}

/// An optional value of the record (-1: none) is `got`.
fn same_option(got: Option<f64>, want: &Value) -> bool {
    let want = want.as_f64().unwrap();
    match got {
        None => want == -1.0,
        Some(got) => near(got, want, 1e-3),
    }
}

/// Replays the record `json` and compares every tick.
#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn replay(name: &str, json: &str) {
    let doc: Value = serde_json::from_str(json).unwrap();
    let start = &doc["start"];
    let field = |key: &str| start.get(key).and_then(Value::as_f64);
    let mut law = Law::new(
        params(&doc["params"]),
        Start {
            mss: field("mss").unwrap(),
            budget: field("budget").unwrap(),
            t0: 0.0,
            c_line_test: field("c_line_test"),
            probe_rtt: field("probe_rtt"),
            last_w_hi: field("last_w_hi"),
            last_w_hi_age: field("last_w_hi_age"),
            generation: 0,
            retrans_abs: 0,
        },
        Rng::new(doc["seed"].as_u64().unwrap()),
    );
    let dt = doc["dt"].as_f64().unwrap();
    let free = doc["free"].as_bool().unwrap();
    let n_bulk = doc["n_bulk"].as_u64().unwrap();
    let events = doc["events"].as_object().unwrap();
    let ticks = doc["ticks"].as_array().unwrap();
    let outs = doc["outs"].as_array().unwrap();
    assert_eq!(ticks.len(), outs.len());
    for (i, (row, want)) in ticks.iter().zip(outs).enumerate() {
        let k = i + 1;
        let f = |j: usize| row[j].as_f64().unwrap();
        let n = |j: usize| row[j].as_u64().unwrap();
        let x = TickIn {
            t: k as f64 / 10.0,
            dt,
            delivered: f(0),
            inflight: f(1),
            inflight_pk: f(2),
            inflight_now: f(1),
            rtt_sum: f(3),
            rtt_cnt: 1,
            rtt_min: f(3),
            sent_segs: n(4),
            retrans_ctl: n(5),
            dsack_ctl: 0,
            retrans_all: n(6),
            dsack_all: 0,
            retrans_ctl_abs: n(7),
            n_bulk,
            at_allow: f(8),
            cut_gen: u32::try_from(row[9].as_i64().unwrap()).ok(),
            cut_inflight: f(10),
            free,
            pace_soon: false,
            stay: false,
            hold: false,
            rtt_probe: 0.0,
        };
        let o = law.tick(&x);
        let w = |j: usize| want[j].as_f64().unwrap();
        let u = |j: usize| want[j].as_u64().unwrap();
        let at = format!("{name}, tick {k} (t {:.1})", x.t);
        assert!(near(o.w, w(0), 1e-3), "{at}: W {} != {}", o.w, w(0));
        assert_eq!(u64::from(o.phase.code()), u(1), "{at}: phase {:?}", o.phase);
        assert_eq!(u64::from(o.generation), u(2), "{at}: generation");
        assert_eq!(u64::from(o.act), u(3), "{at}: act");
        assert_eq!(o.cut_segs, u(4), "{at}: cut_segs");
        assert_eq!(o.retrans_at_gen, u(5), "{at}: retrans_at_gen");
        assert!(near(o.h_cut, w(6), 1e-8), "{at}: h_cut {}", o.h_cut);
        assert_eq!(u64::from(o.fq_limit), u(7), "{at}: fq limit");
        assert_eq!(u64::from(o.fq_flow_limit), u(8), "{at}: fq flow_limit");
        assert!(
            near(o.lead_max, w(9), 1e-8),
            "{at}: lead_max {}",
            o.lead_max
        );
        assert!(near(o.hold, w(10), 1e-8), "{at}: hold {}", o.hold);
        assert!(same_option(o.w_hi, &want[11]), "{at}: W_hi {:?}", o.w_hi);
        assert!(same_option(o.w_lo, &want[12]), "{at}: W_lo {:?}", o.w_lo);
        assert!(
            same_option(o.w_knee, &want[13]),
            "{at}: W_knee {:?}",
            o.w_knee
        );
        assert_eq!(u64::from(o.competition), u(14), "{at}: competition");
        let said = events
            .get(&k.to_string())
            .map_or("", |v| v.as_str().unwrap());
        assert_eq!(o.events.join(", "), said, "{at}: events");
        assert!(near(o.fair, o.w / n_bulk.max(1) as f64, 1e-9));
    }
}

#[test]
fn the_start_as_the_prototype() {
    replay("start", include_str!("fixtures/start.json"));
}

#[test]
fn a_loss_over_the_budget_as_the_prototype() {
    replay("budget", include_str!("fixtures/budget.json"));
}

#[test]
fn probes_and_the_knee_as_the_prototype() {
    replay("probe", include_str!("fixtures/probe.json"));
}

#[test]
fn the_competition_mode_as_the_prototype() {
    replay("competition", include_str!("fixtures/competition.json"));
}

#[test]
fn stepping_aside_as_the_prototype() {
    replay("aside", include_str!("fixtures/aside.json"));
}

/// A law that stepped aside acts again on a queue, unlike law3.py: while
/// it measures only, no connection is at its allowance (the programs
/// rewrite no window), and the queue counts without one. Else only a tick
/// that lost more than the budget brought it back, and a CUBIC upload that
/// fills a deep buffer on a fast line loses less in any tick (a loss event
/// of 3 segments is 0.35 % of a tick at 100 Mbit/s).
#[test]
fn a_queue_makes_a_law_that_stepped_aside_act_again() {
    let params = Params {
        step_aside: true,
        aside_after: 5.0,
        ..Params::default()
    };
    let start = Start {
        mss: 1448.0,
        budget: 0.01,
        probe_rtt: Some(0.02),
        ..Start::default()
    };
    let mut law = Law::new(params, start, Rng::new(1));
    // Tick `k` of an upload of 100 Mbit/s at `rtt`, `at_allow` of its ACKs
    // from connections at their allowance, a loss event of CUBIC in it
    // where `lossy`.
    let tick = |k: u32, rtt: f64, at_allow: f64, lossy: bool| TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: 1_250_000.0,
        inflight: 250_000.0,
        inflight_pk: 250_000.0,
        inflight_now: 250_000.0,
        rtt_sum: rtt,
        rtt_cnt: 1,
        rtt_min: rtt,
        sent_segs: 863,
        retrans_all: if lossy { 3 } else { 0 },
        n_bulk: 1,
        at_allow,
        ..TickIn::default()
    };
    // No loss and no queue for 5 s: it measures only.
    for k in 1..=60 {
        law.tick(&tick(k, 0.02, 1.0, false));
    }
    assert!(!law.act);
    assert_eq!(law.phase, Phase::Measure);
    // Its connections at no allowance now; a loss event alone is under
    // the budget.
    for k in 61..=80 {
        let o = law.tick(&tick(k, 0.02, 0.0, k == 70));
        assert!(!o.act, "tick {k}: {:?}", o.events);
    }
    // The upload fills the buffer: 60 ms of queue.
    let acted = (81..=90).find_map(|k| {
        let o = law.tick(&tick(k, 0.08, 0.0, false));
        o.act.then_some((k, o.events))
    });
    let (k, events) = acted.expect("it acts again");
    assert!(k <= 83, "after {} ticks of the queue", k - 80);
    assert_eq!(
        events.first().map(String::as_str),
        Some("act"),
        "{events:?}"
    );
}

/// A law on a tunnel in no LAN (`stay`) does not step aside: without loss
/// or a queue it acts on, so its fq stays and the next transfer leaves
/// paced. One that stepped aside in a LAN (its round trip not known yet,
/// say) acts again in its first tick in no LAN, and the loss of that tick
/// (nothing paced it) sets no edge.
#[test]
fn a_law_in_no_lan_does_not_step_aside() {
    let params = Params {
        step_aside: true,
        aside_after: 5.0,
        ..Params::default()
    };
    let start = Start {
        mss: 1448.0,
        budget: 0.01,
        probe_rtt: Some(0.02),
        ..Start::default()
    };
    let tick = |k: u32, lost: u64, stay: bool| TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: 1_250_000.0,
        inflight: 250_000.0,
        inflight_pk: 250_000.0,
        inflight_now: 250_000.0,
        rtt_sum: 0.02,
        rtt_cnt: 1,
        rtt_min: 0.02,
        sent_segs: 863,
        retrans_all: lost,
        n_bulk: 1,
        at_allow: 1.0,
        stay,
        ..TickIn::default()
    };
    let mut law = Law::new(params.clone(), start, Rng::new(1));
    for k in 1..=100 {
        let o = law.tick(&tick(k, 0, true));
        assert!(o.act, "tick {k}: {:?}", o.events);
    }
    let mut law = Law::new(params, start, Rng::new(1));
    for k in 1..=60 {
        law.tick(&tick(k, 0, false));
    }
    assert_eq!(law.phase, Phase::Measure);
    let o = law.tick(&tick(61, 100, true));
    assert!(o.act);
    assert_eq!(o.events.first().map(String::as_str), Some("act"));
    assert_eq!(o.w_hi, None, "{:?}", o.events);
}

/// A law already in STARTUP for a small connection, then a download whose
/// slow start loses in its second tick (seen in the emulation: 11 segments
/// lost 0.2 s in, at 130-250 KB in flight). The edge is half the peak of
/// that tick, not the download's first window of the tick before (the edge
/// was 30 KB, and the download crawled at 6 Mbit/s for 10 s).
#[test]
fn a_slow_start_that_loses_in_its_second_tick_keeps_half_its_peak() {
    let start = Start {
        mss: 1448.0,
        budget: 0.01,
        probe_rtt: Some(0.03),
        ..Start::default()
    };
    let mut law = Law::new(Params::default(), start, Rng::new(1));
    let tick = |k: u32, peak: f64, sent: u64, lost: u64| TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: peak,
        inflight: peak / 2.0,
        inflight_pk: peak,
        inflight_now: peak,
        rtt_sum: 0.03,
        rtt_cnt: 1,
        rtt_min: 0.03,
        sent_segs: sent,
        retrans_all: lost,
        ..TickIn::default()
    };
    // A control connection for 5 s: a few hundred bytes in flight.
    for k in 1..=50 {
        let o = law.tick(&tick(k, 600.0, 1, 0));
        assert_eq!(o.phase, Phase::Startup, "tick {k}: {:?}", o.events);
    }
    // The download's first tick: its first windows, no loss.
    let o = law.tick(&tick(51, 30_000.0, 25, 0));
    assert_eq!(o.phase, Phase::Startup, "{:?}", o.events);
    // Its second: 250 KB at the peak, 12 segments sent again.
    let o = law.tick(&tick(52, 250_000.0, 180, 12));
    assert!(
        o.events.iter().any(|e| e == "STARTUP loss"),
        "{:?}",
        o.events
    );
    let w_hi = o.w_hi.expect("an edge");
    assert!(w_hi >= 0.98 * 125_000.0 - 1.0, "W_hi {w_hi}");
}

/// The box's own bbr ends its STARTUP at 1.5-2 x the edge (its gain 2.89,
/// and a round before it sees its loss): the edge is half the in flight
/// at the loss, at both of STARTUP's exits. At the BPF cut that is the
/// probe's peak; at the senders' own loss the peak of that tick, at least
/// the previous tick's (that alone, halved, was half a first window where
/// a law already running met the loss in a transfer's second tick). A
/// device's CUBIC keeps the cut's in flight, and at its own loss the
/// previous tick's peak, at least half that tick's.
#[test]
fn the_box_s_bbr_takes_half_the_in_flight_at_its_startup_loss_as_its_edge() {
    let start = Start {
        mss: 1448.0,
        budget: 0.01,
        probe_rtt: Some(0.02),
        ..Start::default()
    };
    // Tick `k` of a slow start at `peak`, `lost` segments sent again, the
    // BPF cut of generation 0 at `cut` in flight (0: none).
    let tick = |k: u32, peak: f64, lost: u64, cut: f64, free: bool| TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: peak,
        inflight: peak / 2.0,
        inflight_pk: peak,
        inflight_now: peak,
        rtt_sum: 0.02,
        rtt_cnt: 1,
        rtt_min: 0.02,
        sent_segs: 1000,
        retrans_all: lost,
        n_bulk: 1,
        at_allow: 1.0,
        cut_gen: (cut > 0.0).then_some(0),
        cut_inflight: cut,
        free,
        ..TickIn::default()
    };
    // The edge after ticks at `peaks`, the last of them losing `lost`
    // segments or cut at `cut`.
    let edge = |free: bool, peaks: &[f64], lost: u64, cut: f64| {
        let mut law = Law::new(Params::default(), start, Rng::new(1));
        let (last, before) = peaks.split_last().unwrap();
        for (k, peak) in (1..).zip(before) {
            let o = law.tick(&tick(k, *peak, 0, 0.0, free));
            assert_eq!(o.phase, Phase::Startup, "tick {k}: {:?}", o.events);
        }
        let k = u32::try_from(peaks.len()).unwrap();
        let o = law.tick(&tick(k, *last, lost, cut, free));
        assert_eq!(o.phase, Phase::Down, "{:?}", o.events);
        o.w_hi.expect("an edge")
    };
    let is = |got: f64, want: f64| assert!(near(got, want, 1.0), "W_hi {got}, not {want}");
    let slow_start = [400_000.0, 800_000.0, 900_000.0];
    is(edge(true, &slow_start, 200, 0.0), 0.98 * 450_000.0);
    is(edge(true, &slow_start, 0, 700_000.0), 0.98 * 450_000.0);
    is(edge(false, &slow_start, 200, 0.0), 0.98 * 800_000.0);
    is(edge(false, &slow_start, 0, 700_000.0), 0.98 * 800_000.0);
    // A control connection for 5 s, then a transfer that loses in its
    // second tick.
    let mut second = vec![600.0; 50];
    second.extend([30_000.0, 250_000.0]);
    is(edge(true, &second, 40, 0.0), 0.98 * 125_000.0);
}

/// A device's slow start that loses while fq is on the way to the tunnel
/// (`pace_soon`) lost its bursts, far below the edge: no edge, STARTUP
/// goes on from a new generation (the cut of the old one caps nothing),
/// at either exit; the first loss once paced sets the edge. The box's own
/// bbr paces itself: its loss sets the edge all the same.
#[test]
fn a_device_s_slow_start_that_loses_before_the_pacing_sets_no_edge() {
    let start = Start {
        mss: 1448.0,
        budget: 0.01,
        probe_rtt: Some(0.02),
        ..Start::default()
    };
    // Tick `k` at `peak` in flight, `lost` segments sent again, the BPF
    // cut of generation `cut` at the peak.
    let tick = |k: u32, peak: f64, lost: u64, cut: Option<u32>, soon: bool, free: bool| TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: peak,
        inflight: peak / 2.0,
        inflight_pk: peak,
        inflight_now: peak,
        rtt_sum: 0.02,
        rtt_cnt: 1,
        rtt_min: 0.02,
        sent_segs: 1000,
        retrans_all: lost,
        n_bulk: 1,
        at_allow: 1.0,
        cut_gen: cut,
        cut_inflight: if cut.is_some() { peak } else { 0.0 },
        free,
        pace_soon: soon,
        ..TickIn::default()
    };
    let mut law = Law::new(Params::default(), start, Rng::new(1));
    law.tick(&tick(1, 60_000.0, 0, None, true, false));
    let o = law.tick(&tick(2, 120_000.0, 20, None, true, false));
    assert_eq!(o.phase, Phase::Startup, "{:?}", o.events);
    assert_eq!(o.events, ["STARTUP loss before pacing"]);
    assert_eq!(o.generation, 1);
    assert!(o.w_hi.is_none());
    let o = law.tick(&tick(3, 200_000.0, 0, Some(1), true, false));
    assert_eq!(o.phase, Phase::Startup, "{:?}", o.events);
    assert_eq!(o.generation, 2);
    assert!(o.w_hi.is_none());
    // Paced: the loss near the edge sets it.
    law.tick(&tick(4, 400_000.0, 0, None, false, false));
    let o = law.tick(&tick(5, 500_000.0, 20, None, false, false));
    assert_eq!(o.phase, Phase::Down, "{:?}", o.events);
    let w_hi = o.w_hi.expect("an edge");
    assert!(near(w_hi, 0.98 * 400_000.0, 1.0), "W_hi {w_hi}");
    // The box's own bbr.
    let mut law = Law::new(Params::default(), start, Rng::new(1));
    law.tick(&tick(1, 60_000.0, 0, None, true, true));
    let o = law.tick(&tick(2, 120_000.0, 100, None, true, true));
    assert_eq!(o.phase, Phase::Down, "{:?}", o.events);
}

/// A start from a seed (from the file after a restart of the daemon, or
/// from a speed test) whose device's slow start loses while fq is on the
/// way sets no edge either: the seed holds, from a new generation. Paced,
/// the same loss sets the edge; the box's own bbr sets it as ever.
#[test]
fn a_seeded_start_that_loses_before_the_pacing_keeps_its_seed() {
    let file = Start {
        mss: 1448.0,
        budget: 0.01,
        probe_rtt: Some(0.02),
        last_w_hi: Some(2_500_000.0),
        last_w_hi_age: Some(600.0),
        ..Start::default()
    };
    let speed_test = Start {
        last_w_hi: None,
        last_w_hi_age: None,
        c_line_test: Some(125e6),
        ..file
    };
    // A slow start's tick: 150 kB in flight, 20 of 1000 segments sent
    // again (its connection at its allowance: counted).
    let lossy = |soon: bool, free: bool| TickIn {
        t: 0.1,
        dt: 0.1,
        delivered: 150_000.0,
        inflight: 75_000.0,
        inflight_pk: 150_000.0,
        inflight_now: 150_000.0,
        rtt_sum: 0.02,
        rtt_cnt: 1,
        rtt_min: 0.02,
        sent_segs: 1000,
        retrans_ctl: 20,
        retrans_all: 20,
        n_bulk: 1,
        at_allow: 1.0,
        free,
        pace_soon: soon,
        ..TickIn::default()
    };
    for start in [file, speed_test] {
        let mut law = Law::new(Params::default(), start, Rng::new(1));
        assert_eq!(law.phase, Phase::Seeded);
        let w = law.w;
        let o = law.tick(&lossy(true, false));
        assert_eq!(o.phase, Phase::Seeded, "{:?}", o.events);
        assert_eq!(o.events, ["SEEDED loss before pacing"]);
        assert_eq!((o.generation, o.w_hi), (1, start.last_w_hi));
        assert!(near(o.w, w, 1e-6), "W {} != {w}", o.w);
        for (soon, free) in [(false, false), (true, true)] {
            let mut law = Law::new(Params::default(), start, Rng::new(1));
            let o = law.tick(&lossy(soon, free));
            assert_eq!(o.phase, Phase::Down, "{:?}", o.events);
            assert_ne!(o.w_hi, start.last_w_hi);
        }
    }
}

/// The model of the record `budget` in a closed loop, as the prototype's
/// recorder runs it: the box's own bbr with 2 x the BDP of the line in
/// flight, whatever it loses; a FIFO of 125 kB at 100 Mbit/s and 20 ms
/// that drops to 60 % at 10 s; the window the programs hold it to, the
/// cut of a probe, the retransmissions of a connection counted only at
/// 0.8 x its cap. What the law decided in each of `ticks`, with the
/// segments sent and all those sent again.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::float_cmp
)]
fn bbr_on_a_line_that_drops(params: Params, budget: f64, ticks: u32) -> Vec<(TickOut, u64, u64)> {
    const MSS: f64 = 1448.0;
    let (r0, buf) = (0.02, 125e3);
    let params = Params {
        step_aside: true,
        ..params
    };
    let start = Start {
        mss: MSS,
        budget,
        probe_rtt: Some(r0),
        last_w_hi: Some(367_500.0),
        last_w_hi_age: Some(100.0),
        ..Start::default()
    };
    let mut law = Law::new(params, start, Rng::new(11));
    let mut noise = Rng::new(12_345);
    let round = |x: f64, digits: i32| (x * 10_f64.powi(digits)).round() / 10_f64.powi(digits);
    let mut c = 12.5e6;
    let (mut rabs, mut f_prev) = (0, 0.0_f64);
    let (mut cut, mut cut_pending) = (None::<f64>, None);
    let (mut generation, mut at_gen, mut segs, mut h_cut) = (law.generation, 0, 3, 0.93);
    let mut out = Vec::new();
    for k in 1..=ticks {
        if k == 100 {
            c = 7.5e6;
        }
        let mut w = if law.act { law.w } else { INF };
        if let Some(cut) = cut {
            w = w.min(cut);
        }
        let f = (2.0 * c * r0).min(w).trunc();
        let bdp = c * r0;
        let lost = ((f - bdp - buf).max(0.0) / MSS) as u64;
        let bg = u64::from(k % 37 == 0);
        let rate = c * (f / bdp).min(1.0) * (1.0 + 0.03 * (2.0 * noise.random() - 1.0));
        let delivered = (rate * 0.1).trunc();
        let rtt = round(r0 + (f - bdp).max(0.0) / c, 5);
        let sent = (delivered / MSS) as u64 + lost;
        let ctl = if law.act && f >= 0.8 * w { lost } else { 0 };
        rabs += ctl + bg;
        let mut at_allow = if w == INF {
            0.0
        } else if f >= 0.97 * w {
            1.0
        } else {
            round((f / w).min(1.0), 3)
        };
        if at_allow < 0.97 {
            at_allow = round(at_allow * 0.5, 3);
        }
        let (cut_gen, cut_inflight) = cut_pending
            .take()
            .map_or((None, 0.0), |(g, f)| (Some(g), f));
        if law.act && law.phase.probes() && cut.is_none() && rabs.saturating_sub(at_gen) >= segs {
            cut = Some((f * h_cut).trunc());
            cut_pending = Some((generation, f));
        }
        let pk = f.max(f_prev);
        let o = law.tick(&TickIn {
            t: f64::from(k) / 10.0,
            dt: 0.1,
            delivered,
            inflight: f,
            inflight_pk: pk,
            inflight_now: f,
            rtt_sum: rtt,
            rtt_cnt: 1,
            rtt_min: rtt,
            sent_segs: sent,
            retrans_ctl: ctl + bg,
            retrans_all: lost + bg,
            retrans_ctl_abs: rabs,
            n_bulk: 1,
            at_allow,
            cut_gen,
            cut_inflight,
            free: true,
            ..TickIn::default()
        });
        if o.generation != generation {
            generation = o.generation;
            (cut, cut_pending) = (None, None);
        }
        (at_gen, segs, h_cut) = (o.retrans_at_gen, o.cut_segs, o.h_cut);
        f_prev = f;
        out.push((o, sent, lost + bg));
    }
    out
}

/// The box's own bbr under a window that no longer binds it (its edge
/// from before the line got slower), at the budget of `auto`: bbr keeps
/// 2 x its BDP in flight, 0.8 x the window, and loses 3 % of what it
/// sends; none of it is counted (only at 0.8 x its cap), and its ACKs are
/// not at its allowance. The law probes all the same, UP's lossy stall
/// sets the edge from bbr's own in flight, and the window binds it again:
/// the second half loses no more than the budget (3.2 % without the
/// probe, as law3 runs it). With the prototype's knee test: the aimed one
/// finds the knee of the line before it drops (W 1.05 x the BDP and a
/// little), so the window binds bbr at the drop and the cruise's W_lo
/// answers its loss; the second half keeps the budget either way.
#[test]
fn the_box_s_bbr_under_a_stale_window_is_held_to_the_budget() {
    for (params, stale) in [(Params::prototype_knee(), true), (Params::default(), false)] {
        let ticks = bbr_on_a_line_that_drops(params, 0.01, 300);
        let said = |what: &str| {
            ticks
                .iter()
                .position(|(o, ..)| o.events.iter().any(|e| e == what))
                .map(|i| i + 1)
        };
        if stale {
            assert!(said("edge from the lossy stall").is_some_and(|k| k > 100));
        }
        let (sent, lost) = ticks[150..]
            .iter()
            .fold((0, 0), |(sent, lost), (_, s, l)| (sent + s, lost + l));
        assert!(
            float(lost) <= 0.01 * float(sent),
            "{lost} of {sent} sent again (stale {stale})"
        );
    }
}

/// A line of the recorder's model: a FIFO of `buf` bytes at `c` bytes/s
/// and a base RTT of `r0`. Until the senders' first loss it drops what is
/// in flight past `burst_at`: the rounds of a slow start overflowing a
/// small buffer on the way, below the edge. Each ACK covers `acked`
/// segments (a receiver's GRO, a line that delivers in slots): the
/// programs sample the in flight at an ACK after its bytes left, so the
/// mean and the peak of a tick are that far below the sum in flight (read
/// as it is at the end of the tick); 0 as in the recorder's model. In a
/// tick whose in flight passes its edge it drops `drop` of what it
/// delivers on top of what passed (the bursts of senders faster than the
/// line into its full queue); 0 as in the recorder's model.
#[derive(Clone, Copy)]
struct Line {
    c: f64,
    r0: f64,
    buf: f64,
    burst_at: f64,
    acked: f64,
    drop: f64,
}

impl Line {
    /// The in flight past which it drops.
    fn edge(self) -> f64 {
        self.c * self.r0 + self.buf
    }

    /// The segments it drops of a tick with `f` in flight that delivered
    /// `delivered` bytes, past `edge`.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn lost(self, f: f64, edge: f64, delivered: f64) -> u64 {
        if f <= edge {
            return 0;
        }
        ((f - edge) / MSS) as u64 + (self.drop * delivered / MSS) as u64
    }
}

/// The senders of the model.
#[derive(Clone, Copy, PartialEq)]
enum Senders {
    /// A device's CUBIC: its slow start doubles its window every tick from
    /// `iw` segments, a loss event takes 30 % of it, then it climbs `climb`
    /// of it per tick; a window that binds it holds it to 1.1 x the
    /// window, or, `kept`, leaves it as it is (Linux grows the cwnd only
    /// where it is the limit and never lowers it for the receive window).
    Cubic { iw: f64, climb: f64, kept: bool },
    /// The box's own bbr: its STARTUP doubles every tick up to 2 x its
    /// BDP, whatever it loses.
    Bbr,
}

/// A tick of the model: what the law decided, the in flight, the bytes
/// delivered, the segments sent and lost, whether the cut of the probe was
/// reported in it.
struct Tick {
    o: TickOut,
    f: f64,
    delivered: f64,
    sent: u64,
    lost: u64,
    cut: bool,
    /// The RTT of the tick (0: not reported).
    rtt: f64,
}

impl Tick {
    fn said(&self, what: &str) -> bool {
        self.o.events.iter().any(|e| e == what)
    }
}

const MSS: f64 = 1448.0;

/// The recorder's model in a closed loop for `ticks`, as
/// `bbr_on_a_line_that_drops` without noise: the window the programs hold
/// the senders to, the cut of a probe, the retransmissions of a connection
/// counted at 0.8 x its cap, and `stray(law)` segments lost before a tick
/// (off the edge: counted, not the line's).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn on_a_line(
    line: Line,
    senders: Senders,
    ticks: u32,
    mut stray: impl FnMut(&Law) -> u64,
) -> Vec<Tick> {
    let params = Params {
        step_aside: true,
        ..Params::default()
    };
    let start = Start {
        mss: MSS,
        budget: 0.01,
        probe_rtt: Some(line.r0),
        ..Start::default()
    };
    let mut law = Law::new(params, start, Rng::new(7));
    let bdp = line.c * line.r0;
    let free = senders == Senders::Bbr;
    let mut cwnd = match senders {
        Senders::Cubic { iw, .. } => iw * MSS,
        Senders::Bbr => 32.0 * MSS,
    };
    let below = line.acked * MSS;
    let (mut slow_start, mut burst, mut lost_prev) = (true, true, 0);
    let (mut rabs, mut f_prev) = (0, 0.0_f64);
    let (mut cut, mut cut_pending) = (None::<f64>, None);
    let (mut generation, mut at_gen, mut segs, mut h_cut) = (law.generation, 0, 3, 0.93);
    let mut out = Vec::new();
    for k in 1..=ticks {
        let mut w = if law.act { law.w } else { INF };
        if let Some(cut) = cut {
            w = w.min(cut);
        }
        let f = cwnd.min(w).trunc();
        let edge = if burst {
            line.burst_at.min(line.edge())
        } else {
            line.edge()
        };
        let delivered = (line.c * (f / bdp).min(1.0) * 0.1).trunc();
        let lost = line.lost(f, edge, delivered);
        burst &= lost == 0;
        let bg = stray(&law);
        let rtt = line.r0 + (f - bdp).max(0.0) / line.c;
        let bound = w < INF && f >= 0.97 * w;
        let ctl = if law.act && f >= 0.8 * w { lost } else { 0 } + bg;
        rabs += ctl;
        let mut at_allow = if w == INF {
            0.0
        } else if bound {
            1.0
        } else {
            (f / w).min(1.0)
        };
        if at_allow < 0.97 {
            at_allow *= 0.5;
        }
        let (cut_gen, cut_inflight) = cut_pending
            .take()
            .map_or((None, 0.0), |(g, f)| (Some(g), f));
        if law.act && law.phase.probes() && cut.is_none() && rabs.saturating_sub(at_gen) >= segs {
            cut = Some((f * h_cut).trunc());
            cut_pending = Some((generation, f));
        }
        let sent = (delivered / MSS) as u64 + lost + bg;
        let o = law.tick(&TickIn {
            t: f64::from(k) / 10.0,
            dt: 0.1,
            delivered,
            inflight: (f - below).max(0.0),
            inflight_pk: (f.max(f_prev) - below).max(0.0),
            inflight_now: f,
            rtt_sum: rtt,
            rtt_cnt: 1,
            rtt_min: rtt,
            sent_segs: sent,
            retrans_ctl: ctl,
            retrans_all: lost + bg,
            retrans_ctl_abs: rabs,
            n_bulk: 1,
            at_allow,
            cut_gen,
            cut_inflight,
            free,
            ..TickIn::default()
        });
        if o.generation != generation {
            generation = o.generation;
            (cut, cut_pending) = (None, None);
        }
        (at_gen, segs, h_cut) = (o.retrans_at_gen, o.cut_segs, o.h_cut);
        let lost = lost + bg;
        match senders {
            Senders::Cubic { climb, kept, .. } => {
                if lost > 0 && lost_prev == 0 {
                    cwnd *= 0.7;
                    slow_start = false;
                } else if slow_start {
                    cwnd *= 2.0;
                } else if !kept || cwnd < w {
                    cwnd += MSS.max(climb * cwnd);
                }
                if bound && !kept {
                    cwnd = cwnd.min(1.1 * w);
                }
            }
            Senders::Bbr => cwnd = (2.0 * cwnd).min(2.0 * bdp),
        }
        lost_prev = lost;
        f_prev = f;
        out.push(Tick {
            o,
            f,
            delivered,
            sent,
            lost,
            cut: cut_gen.is_some(),
            rtt,
        });
    }
    out
}

/// The first tick (from 0) that said `what`.
fn first(ticks: &[Tick], what: &str) -> usize {
    ticks
        .iter()
        .position(|tk| tk.said(what))
        .unwrap_or_else(|| panic!("no {what}"))
}

/// The first tick from `from` on whose edge is at least `edge`.
fn edge_at(ticks: &[Tick], from: usize, edge: f64) -> Option<usize> {
    (from..ticks.len()).find(|&i| ticks[i].o.w_hi.is_some_and(|w_hi| w_hi >= edge))
}

/// A device's slow start that lost early, at a third of the BDP (its
/// rounds overflowed a small buffer on the way), and the window binds its
/// CUBIC from then on (cwnd 1.5 x W; CUBIC keeps it, and its clock ran on:
/// it follows a larger window at once). The early probe comes a second
/// after the last loss, and the edge is the line's 3.9 s after STARTUP's
/// loss. On the schedule the first probe came 8.3 s after it, UP grew 25 %
/// at a time, and the edge was the line's after 18.3 s.
#[test]
fn an_edge_that_a_slow_start_set_far_below_the_line_is_replaced_within_seconds() {
    let line = Line {
        c: 12.5e6,
        r0: 0.028,
        buf: 70e3,
        burst_at: 120e3,
        acked: 0.0,
        drop: 0.0,
    };
    let senders = Senders::Cubic {
        iw: 10.0,
        climb: 0.5,
        kept: true,
    };
    let ticks = on_a_line(line, senders, 200, |_| 0);
    let lost = first(&ticks, "STARTUP loss");
    let w_hi = ticks[lost].o.w_hi.unwrap();
    assert!(w_hi < 0.35 * line.c * line.r0, "STARTUP's edge {w_hi}");
    assert!(
        ticks[lost + 2].f >= 0.97 * ticks[lost + 1].o.w,
        "the window binds"
    );
    let early = first(&ticks, "early probe");
    assert!(
        early - lost <= 12,
        "the early probe {early}, STARTUP's loss {lost}"
    );
    let found = edge_at(&ticks, lost, 0.9 * 0.98 * line.edge());
    assert!(
        found.is_some_and(|i| i - lost <= 50),
        "the edge {found:?}, STARTUP's loss {lost}"
    );
}

/// Where STARTUP's edge was right (the in flight a tick before the slow
/// start lost, 3 % below the line's edge), the early probe crosses the
/// edge in its third step and ends at its cut: it loses one step past the
/// edge (at most fast_cap x W) and the segments of the cut, here 5, as
/// many as the first probe on the schedule, 8 s after the loss, lost
/// without the change. Its edge comes from the middle of that step: from
/// the in flight at the cut alone it was 3.5 % above the line's in the
/// LAN (10 Gbit/s, 0.15 ms), where this one probe is all the change
/// costs.
#[test]
fn an_early_probe_over_a_right_edge_ends_at_its_cut() {
    let senders = Senders::Cubic {
        iw: 10.0,
        climb: 0.03,
        kept: false,
    };
    let fast_cap = Params::default().fast_cap;
    for line in [
        Line {
            c: 12.5e6,
            r0: 0.016,
            buf: 40e3,
            burst_at: INF,
            acked: 0.0,
            drop: 0.0,
        },
        Line {
            c: 1.25e9,
            r0: 0.000_15,
            buf: 52.5e3,
            burst_at: INF,
            acked: 0.0,
            drop: 0.0,
        },
    ] {
        let ticks = on_a_line(line, senders, 100, |_| 0);
        let lost = first(&ticks, "STARTUP loss");
        let w_hi = ticks[lost].o.w_hi.unwrap();
        let edge = 0.98 * line.edge();
        assert!(
            w_hi >= 0.94 * edge,
            "STARTUP's edge {w_hi}, the line's {edge}"
        );
        let early = first(&ticks, "early probe");
        assert!(
            early - lost <= 12,
            "the early probe {early}, STARTUP's loss {lost}"
        );
        let end = (early..ticks.len())
            .find(|&i| ticks[i].o.phase == Phase::Down)
            .unwrap();
        assert!(end - early <= 10, "the early probe from {early} to {end}");
        assert!(ticks[end].cut, "the early probe ended without its cut");
        let new = ticks[end].o.w_hi.unwrap();
        assert!(
            (0.95 * edge..=1.02 * edge).contains(&new),
            "its edge {new}, the line's {edge}"
        );
        let lost_probe: u64 = ticks[early..=end].iter().map(|tk| tk.lost).sum();
        let step = fast_cap * line.edge() / MSS;
        assert!(
            float(lost_probe) <= step.ceil() + 3.0,
            "{lost_probe} segments lost, a step {step}"
        );
        for i in early + 1..=end {
            let (w0, w1) = (ticks[i - 1].o.w, ticks[i].o.w);
            assert!(w1 <= w0 * (1.0 + fast_cap) + 1.0, "W {w0} to {w1}");
        }
    }
}

/// The box's own bbr whose STARTUP lost in its second tick (its round
/// overflowed a small buffer on the way): the edge is half the in flight
/// at that loss, an eighth of the line's. The early probe finds the line
/// 4.9 s after the loss; the regular ones (every 2.5 s, UP 1.5 % per tick
/// and 25 % at a time) took 16.2 s.
#[test]
fn the_box_s_bbr_finds_the_line_soon_after_an_early_startup_loss() {
    let line = Line {
        c: 12.5e6,
        r0: 0.02,
        buf: 125e3,
        burst_at: 80e3,
        acked: 0.0,
        drop: 0.0,
    };
    let ticks = on_a_line(line, Senders::Bbr, 250, |_| 0);
    let lost = first(&ticks, "STARTUP loss");
    let w_hi = ticks[lost].o.w_hi.unwrap();
    assert!(w_hi < 0.15 * line.edge(), "STARTUP's edge {w_hi}");
    let early = first(&ticks, "early probe");
    assert!(
        early - lost <= 12,
        "the early probe {early}, STARTUP's loss {lost}"
    );
    let found = edge_at(&ticks, lost, 0.9 * 0.98 * line.edge());
    assert!(
        found.is_some_and(|i| i - lost <= 60),
        "the edge {found:?}, STARTUP's loss {lost}"
    );
}

/// Senders that do not follow the early probe: a device's CUBIC that a
/// stray loss (2 segments, under the cut) cut to 0.7 in the probe's first
/// UP tick, and that climbs back 1 % per tick. W grows only where they
/// filled it, and after a second without growth the probe stalls: the
/// loss on their way sets no edge below STARTUP's (the stall of a regular
/// probe took 0.98 x the in flight before it: 3 % below), no W they never
/// filled becomes the edge, and the next probe comes on the schedule.
#[test]
fn senders_that_do_not_follow_the_early_probe_set_no_lower_edge() {
    let line = Line {
        c: 12.5e6,
        r0: 0.028,
        buf: 175e3,
        burst_at: 120e3,
        acked: 0.0,
        drop: 0.0,
    };
    let senders = Senders::Cubic {
        iw: 10.0,
        climb: 0.01,
        kept: false,
    };
    let mut done = false;
    let ticks = on_a_line(line, senders, 200, |law| {
        let now = !done && law.phase == Phase::Up;
        done |= now;
        u64::from(now) * 2
    });
    let lost = first(&ticks, "STARTUP loss");
    let w_hi = ticks[lost].o.w_hi.unwrap();
    let early = first(&ticks, "early probe");
    assert!(
        early - lost <= 12,
        "the early probe {early}, STARTUP's loss {lost}"
    );
    let stalled = first(&ticks, "UP stalled");
    let after = ticks[stalled].o.w_hi.unwrap();
    assert!(after >= w_hi, "the edge {after}, STARTUP's {w_hi}");
    let most = ticks[early..=stalled]
        .iter()
        .map(|tk| tk.f)
        .fold(w_hi, f64::max);
    assert!(after <= most, "the edge {after}, the most in flight {most}");
    assert!(
        ticks[stalled + 1..]
            .iter()
            .take(50)
            .all(|tk| tk.o.phase != Phase::Refill),
        "no probe right after"
    );
}

/// The download of the emulation whose probes never grew the window
/// (100 Mbit/s, 33 ms, a FIFO of 64 kB): its slow start lost at a sixth of
/// the line's edge (a round into a small buffer on the way), W about 50
/// segments; its CUBIC keeps a cwnd half as large again, the window binds
/// it, and each ACK covers 4 segments. The in flight sampled at the ACKs
/// peaks 4 segments below W, more than the 3 % and 2 segments of law3's
/// test at 50: UP stalled after a second without growing W, and the edge
/// was not the line's within 15 s (in the emulation the download held at
/// 12 Mbit/s for 40 s). With the ACKs at the allowance the early probe
/// grows W from a second after the loss, and the edge is 0.9 x the
/// line's 4.5 s after it.
#[test]
fn a_window_bound_sender_with_acks_of_4_segments_grows_a_small_window() {
    let line = Line {
        c: 12.5e6,
        r0: 0.033,
        buf: 64e3,
        burst_at: 120e3,
        acked: 4.0,
        drop: 0.0,
    };
    let senders = Senders::Cubic {
        iw: 14.0,
        climb: 0.5,
        kept: true,
    };
    let ticks = on_a_line(line, senders, 150, |_| 0);
    let lost = first(&ticks, "STARTUP loss");
    let w = ticks[lost].o.w;
    assert!(
        (45.0 * MSS..=55.0 * MSS).contains(&w),
        "W {} segments after STARTUP",
        w / MSS
    );
    assert!(
        ticks[lost + 2].f >= ticks[lost + 1].o.w.trunc(),
        "the window binds"
    );
    let early = first(&ticks, "early probe");
    assert!(
        early - lost <= 12,
        "the early probe {early}, STARTUP's loss {lost}"
    );
    let found = edge_at(&ticks, lost, 0.9 * 0.98 * line.edge());
    assert!(
        found.is_some_and(|i| i - lost <= 50),
        "the edge {found:?}, STARTUP's loss {lost}"
    );
}

/// An app that sends less than W: a download the window binds until the
/// probe (W about 50 segments, ACKs of 4 segments as in the test before),
/// then its server sends 3 segments less than the window of UP. Not at
/// its allowance (more than 2 segments below the edge the programs set),
/// the in flight at its ACKs 7 segments below W: W does not grow, though
/// the sum in flight it has is within law3's 3 % and 2 segments of W, and
/// UP stalls after a second without an edge from it.
#[test]
fn an_app_that_sends_less_than_the_window_does_not_grow_it() {
    let w_hi = 76_600.0;
    let start = Start {
        mss: MSS,
        budget: 0.01,
        probe_rtt: Some(0.033),
        last_w_hi: Some(w_hi),
        last_w_hi_age: Some(60.0),
        ..Start::default()
    };
    let mut law = Law::new(Params::default(), start, Rng::new(1));
    // Tick `k` with `sum` in flight and `at_allow` of its ACKs at the
    // allowance, each ACK 4 segments.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let tick = |k: u32, sum: f64, at_allow: f64| {
        let delivered = (sum / 0.033 * 0.1).trunc();
        TickIn {
            t: f64::from(k) / 10.0,
            dt: 0.1,
            delivered,
            inflight: sum - 4.0 * MSS,
            inflight_pk: sum - 4.0 * MSS,
            inflight_now: sum,
            rtt_sum: 0.033,
            rtt_cnt: 1,
            rtt_min: 0.033,
            sent_segs: (delivered / MSS) as u64,
            n_bulk: u64::from(at_allow >= 0.5),
            at_allow,
            ..TickIn::default()
        }
    };
    let mut k = 0;
    while law.phase != Phase::Up {
        k += 1;
        assert!(k < 300, "no probe");
        let w = law.w;
        law.tick(&tick(k, w, 1.0));
    }
    let w = law.w;
    let app = w - 3.0 * MSS;
    assert!(
        app >= Params::default().f_full * w - 2.0 * MSS,
        "within law3's slack"
    );
    let stalled = (1..=15).find_map(|i| {
        let o = law.tick(&tick(k + i, app, 0.0));
        assert!(o.w <= w, "W {} past {w}: {:?}", o.w, o.events);
        o.events.iter().any(|e| e == "UP stalled").then_some(o)
    });
    let o = stalled.expect("UP stalls");
    assert_eq!(o.w_hi, Some(w_hi), "{:?}", o.events);
}

/// The recorder's model as `on_a_line` (its law, without noise), for
/// `ticks`, on the line `line(k)` in tick `k`, from the last edge of the
/// tunnel 10 min ago where `seed` has one, with the senders of `plan`:
/// each `(tick, senders)` starts those senders at that tick from their
/// first window (the box's bbr from 10 segments), or with `None` stops
/// them (the tunnel idle, its class kept, as the estimator keeps it while
/// no connection sends). `before(k, law)` runs before tick `k` and says
/// how many segments were lost before it (counted, not the line's).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::float_cmp
)]
fn transfers(
    line: impl Fn(u32) -> Line,
    seed: Option<f64>,
    plan: &[(u32, Option<Senders>)],
    ticks: u32,
    before: impl FnMut(u32, &mut Law) -> u64,
) -> (Law, Vec<Tick>) {
    transfers_on(
        Params::default(),
        Extra::default(),
        line,
        seed,
        plan,
        ticks,
        before,
    )
}

/// What a line of [`transfers_on`] does besides [`Line`]: `jitter`, a
/// zero-mean deterministic +-share of each tick's delivery (a line that
/// grants in bursts), and `rtt_idle`, the RTT it reports while the in
/// flight is below its BDP, which may be above the loaded one (a line
/// that schedules its sending time). And how the programs see senders
/// the window binds, where `bunched` (none: as the recorder's model, every
/// ACK at the allowance, the in flight as it is).
#[derive(Clone, Copy, Default)]
struct Extra {
    jitter: f64,
    rtt_idle: Option<f64>,
    bunched: Option<Bunched>,
}

/// Senders the window binds as the programs see them where their ACKs
/// come in bunches (or the sender holds a send back for a larger burst):
/// the share of their ACKs that find them at the edge, and the mean and
/// the peak in flight at the ACKs as shares of the sum.
#[derive(Clone, Copy)]
struct Bunched {
    at_allow: f64,
    mean: f64,
    peak: f64,
}

/// [`transfers`] with the law's `params` (stepping aside on) and the
/// line's `extra`.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::float_cmp,
    clippy::too_many_lines
)]
fn transfers_on(
    params: Params,
    extra: Extra,
    line: impl Fn(u32) -> Line,
    seed: Option<f64>,
    plan: &[(u32, Option<Senders>)],
    ticks: u32,
    mut before: impl FnMut(u32, &mut Law) -> u64,
) -> (Law, Vec<Tick>) {
    let params = Params {
        step_aside: true,
        ..params
    };
    let mut noise = Rng::new(4242);
    let start = Start {
        mss: MSS,
        budget: 0.01,
        probe_rtt: Some(line(1).r0),
        last_w_hi: seed,
        last_w_hi_age: seed.map(|_| 600.0),
        ..Start::default()
    };
    let mut law = Law::new(params, start, Rng::new(7));
    let (mut senders, mut free) = (None, false);
    let mut cwnd = 0.0;
    let (mut slow_start, mut lost_prev) = (true, 0);
    let (mut rabs, mut f_prev) = (0, 0.0_f64);
    let (mut cut, mut cut_pending) = (None::<f64>, None);
    let (mut generation, mut at_gen, mut segs, mut h_cut) = (law.generation, 0, 3, 0.93);
    let mut out = Vec::new();
    for k in 1..=ticks {
        let line = line(k);
        let bdp = line.c * line.r0;
        let bg = before(k, &mut law);
        if let Some((_, s)) = plan.iter().find(|(at, _)| *at == k) {
            senders = *s;
            if let Some(s) = senders {
                free = s == Senders::Bbr;
                cwnd = match s {
                    Senders::Cubic { iw, .. } => iw * MSS,
                    Senders::Bbr => 10.0 * MSS,
                };
                (slow_start, lost_prev) = (true, 0);
            }
        }
        let mut w = if law.act { law.w } else { INF };
        if let Some(cut) = cut {
            w = w.min(cut);
        }
        let f = if senders.is_some() {
            cwnd.min(w).trunc()
        } else {
            0.0
        };
        let mut delivered = (line.c * (f / bdp).min(1.0) * 0.1).trunc();
        if extra.jitter > 0.0 {
            delivered = (delivered * (1.0 + extra.jitter * (2.0 * noise.random() - 1.0))).trunc();
        }
        let lost = line.lost(f, line.edge(), delivered);
        let rtt = match extra.rtt_idle {
            Some(idle) if f < bdp => idle,
            _ => line.r0 + (f - bdp).max(0.0) / line.c,
        };
        let bound = w < INF && f >= 0.97 * w;
        let ctl = if law.act && f >= 0.8 * w { lost } else { 0 } + bg;
        rabs += ctl;
        let mut at_allow = if w == INF || senders.is_none() {
            0.0
        } else if bound {
            1.0
        } else {
            (f / w).min(1.0)
        };
        if at_allow < 0.97 {
            at_allow *= 0.5;
        }
        let (mut mean, mut peak) = (f, f.max(f_prev));
        if let Some(b) = extra.bunched {
            if bound {
                at_allow = b.at_allow;
            }
            (mean, peak) = ((b.mean * mean).trunc(), (b.peak * peak).trunc());
        }
        let (cut_gen, cut_inflight) = cut_pending
            .take()
            .map_or((None, 0.0), |(g, f)| (Some(g), f));
        if law.act && law.phase.probes() && cut.is_none() && rabs.saturating_sub(at_gen) >= segs {
            cut = Some((f * h_cut).trunc());
            cut_pending = Some((generation, f));
        }
        let sent = (delivered / MSS) as u64 + lost + bg;
        let o = law.tick(&TickIn {
            t: f64::from(k) / 10.0,
            dt: 0.1,
            delivered,
            inflight: mean,
            inflight_pk: peak,
            inflight_now: f,
            rtt_sum: if senders.is_some() { rtt } else { 0.0 },
            rtt_cnt: u64::from(senders.is_some()),
            rtt_min: if senders.is_some() { rtt } else { 0.0 },
            sent_segs: sent,
            retrans_ctl: ctl,
            retrans_all: lost + bg,
            retrans_ctl_abs: rabs,
            n_bulk: u64::from(bound),
            at_allow,
            cut_gen,
            cut_inflight,
            free,
            ..TickIn::default()
        });
        if o.generation != generation {
            generation = o.generation;
            (cut, cut_pending) = (None, None);
        }
        (at_gen, segs, h_cut) = (o.retrans_at_gen, o.cut_segs, o.h_cut);
        let lost = lost + bg;
        match senders {
            Some(Senders::Cubic { climb, kept, .. }) => {
                if lost > 0 && lost_prev == 0 {
                    cwnd *= 0.7;
                    slow_start = false;
                } else if slow_start {
                    cwnd *= 2.0;
                } else if !kept || cwnd < w {
                    cwnd += MSS.max(climb * cwnd);
                }
                if bound && !kept {
                    cwnd = cwnd.min(1.1 * w);
                }
            }
            Some(Senders::Bbr) => cwnd = (2.0 * cwnd).min(2.0 * bdp),
            None => {}
        }
        lost_prev = lost;
        f_prev = f;
        out.push(Tick {
            o,
            f,
            delivered,
            sent,
            lost,
            cut: cut_gen.is_some(),
            rtt: if senders.is_some() { rtt } else { 0.0 },
        });
    }
    (law, out)
}

/// The emulation's line (about 145 Mbit/s, 33 ms), with a FIFO of a
/// quarter of its BDP (150 KB: the knee tests fail, no knee holds W).
const LINE_145: Line = Line {
    c: 18.125e6,
    r0: 0.033,
    buf: 150e3,
    burst_at: INF,
    acked: 0.0,
    drop: 0.0,
};

/// A device's CUBIC upload in the model.
const CUBIC: Senders = Senders::Cubic {
    iw: 10.0,
    climb: 0.03,
    kept: false,
};

/// The emulation of 750a529: a device's CUBIC upload, then 4 s without
/// TCP, then an upload of the box's own bbr through the same tunnel (the
/// class turns free). Here the cubic class's probes found the same edge
/// three times, the interval doubled to 60 s, and the upload ended 2 s
/// into a cruise whose next probe was 53 s after the switch. bbr's STARTUP
/// loses 40 segments in each of 5 ticks of its first second (counted):
/// in the first of them 8 % of what the last second sent, whose mean in
/// flight (with the idle ticks before the switch) was 22 KB. law3 took it
/// for a cruise that lost more than the budget: W_lo 21 KB and a yield
/// test at once, held until the old schedule's probe. Now the free class's
/// first probe comes 2.5 s after the switch, and the start sets no W_lo: W
/// stays where the line is (from that probe on less the yield test the
/// free class starts on its schedule, at 0.85 x the edge).
#[test]
fn the_box_s_bbr_after_a_device_s_cubic_upload_probes_on_the_free_class_s_schedule() {
    let switch = 840;
    let (_, ticks) = transfers_on(
        Params::prototype_knee(),
        Extra::default(),
        |_| LINE_145,
        None,
        &[(1, Some(CUBIC)), (801, None), (switch, Some(Senders::Bbr))],
        950,
        |k, _| 40 * u64::from((switch + 3..switch + 8).contains(&k)),
    );
    let at = |k: u32| &ticks[k as usize - 1];
    let t_switch = f64::from(switch) / 10.0;
    let before = &at(switch - 1).o;
    assert_eq!((before.phase, before.class), (Phase::Cruise, Class::Cubic));
    assert!(before.interval >= 40.0, "interval {}", before.interval);
    assert!(
        before.t_probe >= t_switch + 30.0,
        "the old schedule's probe at {}",
        before.t_probe
    );
    let w_hi = before.w_hi.unwrap();
    assert!(at(switch).said("class free"));
    for k in switch..switch + 100 {
        let o = &at(k).o;
        assert!(
            o.w >= 0.8 * w_hi,
            "{:.1} s: W {} under the edge {w_hi}: {:?}",
            f64::from(k) / 10.0,
            o.w,
            o.events
        );
        assert!(
            o.w_lo.is_none_or(|lo| lo >= 0.8 * w_hi),
            "{:.1} s: W_lo {:?}",
            f64::from(k) / 10.0,
            o.w_lo
        );
    }
    let probe = (switch..=switch + 100)
        .find(|&k| at(k).said("REFILL"))
        .expect("a probe");
    assert!(
        f64::from(probe - switch) / 10.0 <= Params::default().t0_free + 0.1,
        "the first probe {} s after the switch",
        f64::from(probe - switch) / 10.0
    );
    assert!(
        (switch..probe).all(|k| !at(k).said("competition test")),
        "no yield test from the start"
    );
}

/// The other way: the box's own bbr yields to an upload outside the
/// tunnel (the competition mode: probes 27 s apart, W_lo at each loss
/// event of its cruise), stops, and a second later a device's CUBIC
/// uploads through the tunnel (the class turns cubic) 5 s into a cruise
/// whose next probe was 21 s after the switch. The cubic class's first
/// probe comes 10 s (its T0) after the switch, and its REFILL clears the
/// W_lo of the box's bbr; law3 held the device there until the old
/// schedule's probe.
#[test]
fn a_device_s_cubic_after_the_box_s_bbr_probes_on_the_cubic_class_s_schedule() {
    let switch = 181;
    let mut lossy = None;
    let (_, ticks) = transfers_on(
        Params::prototype_knee(),
        Extra::default(),
        |_| LINE_145,
        None,
        &[(1, Some(Senders::Bbr)), (171, None), (switch, Some(CUBIC))],
        500,
        |k, law| {
            if k == 100 {
                // The yield test's verdict: someone took the room.
                law.comp = Comp::On;
                law.comp_on_since = law.t;
                law.comp_t = INF;
                law.comp_ref = law.w_hi;
            }
            // A loss event of the cruise at the window, in the competition
            // mode's schedule.
            let now = lossy.is_none()
                && law.comp == Comp::On
                && law.phase == Phase::Cruise
                && law.interval > 20.0
                && law.t - law.t_phase > 1.0;
            if now {
                lossy = Some(k);
            }
            20 * u64::from(now)
        },
    );
    let at = |k: u32| &ticks[k as usize - 1];
    let t_switch = f64::from(switch) / 10.0;
    let before = &at(switch - 1).o;
    assert_eq!(
        (before.phase, before.class, before.competition),
        (Phase::Cruise, Class::Free, true)
    );
    assert!(before.w_lo.is_some(), "W_lo of the yield");
    let o = &at(switch).o;
    assert!(at(switch).said("class cubic"));
    let t0 = o.interval;
    assert!(t0 >= Params::default().t0_cubic);
    assert!(
        before.t_probe >= t_switch + t0 + 5.0,
        "the old schedule's probe at {}",
        before.t_probe
    );
    let probe = (switch..=switch + 300)
        .find(|&k| at(k).said("REFILL"))
        .expect("a probe");
    let after = f64::from(probe - switch) / 10.0;
    assert!(
        after <= t0 + 0.2,
        "the first probe {after} s after the switch, T0 {t0}"
    );
    assert!((probe..probe + 100).all(|k| at(k).o.w_lo.is_none()));
}

/// A device's CUBIC that pauses for a tick beside the box's bbr: the
/// class is free for that tick, then cubic again. The free class's first
/// probe goes with it: the cubic class's cruise keeps its schedule (its
/// next probe 52 s away; one 10 s after the switch back is due at the
/// latest), not the free class's 2.5 s, which would cut the device's
/// CUBIC every time it paused.
#[test]
fn a_device_s_cubic_that_pauses_for_a_tick_keeps_the_cubic_class_s_schedule() {
    let (mut law, ticks) = transfers_on(
        Params::prototype_knee(),
        Extra::default(),
        |_| LINE_145,
        None,
        &[(1, Some(CUBIC))],
        840,
        |_, _| 0,
    );
    let last = &ticks.last().unwrap().o;
    assert_eq!(last.phase, Phase::Cruise);
    assert!(last.t_probe >= 120.0, "the next probe at {}", last.t_probe);
    let line = LINE_145;
    for k in 841..=930 {
        let f = law.w.trunc();
        let delivered = (line.c * (f / (line.c * line.r0)).min(1.0) * 0.1).trunc();
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let sent_segs = (delivered / MSS) as u64;
        let o = law.tick(&TickIn {
            t: f64::from(k) / 10.0,
            dt: 0.1,
            delivered,
            inflight: f,
            inflight_pk: f,
            inflight_now: f,
            rtt_sum: line.r0,
            rtt_cnt: 1,
            rtt_min: line.r0,
            sent_segs,
            retrans_ctl_abs: law.retrans_abs,
            n_bulk: 1,
            at_allow: 1.0,
            free: k == 850,
            ..TickIn::default()
        });
        assert_ne!(
            o.phase,
            Phase::Refill,
            "a probe at {:.1} s: {:?}",
            f64::from(k) / 10.0,
            o.events
        );
    }
}

/// The box's own bbr in the competition mode (its probes Tmax_comp apart,
/// 20 s and more), its W_lo the yield beside an outside upload, set more
/// than the cubic class's T0 ago. A device sends a little for a tick (the
/// class cubic for it) with the senders at W: the cubic class's probe
/// after its last W_lo (`lo_due`) was due at once, and its REFILL dropped
/// the yield long before the mode's next probe. The mode stays over the
/// switch, and so do the yield and the mode's schedule.
#[test]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn a_tick_of_the_cubic_class_keeps_the_yield_of_the_competition_mode() {
    let mut lossy = None;
    let (mut law, _) = transfers_on(
        Params::prototype_knee(),
        Extra::default(),
        |_| LINE_145,
        None,
        &[(1, Some(Senders::Bbr))],
        170,
        |k, law| {
            if k == 100 {
                // The yield test's verdict: someone took the room.
                law.comp = Comp::On;
                law.comp_on_since = law.t;
                law.comp_t = INF;
                law.comp_ref = law.w_hi;
            }
            // A loss event of the cruise at the window, in the competition
            // mode's schedule.
            let now = lossy.is_none()
                && law.comp == Comp::On
                && law.phase == Phase::Cruise
                && law.interval > 20.0
                && law.t - law.t_phase > 1.0;
            if now {
                lossy = Some(k);
            }
            20 * u64::from(now)
        },
    );
    assert!(lossy.is_some(), "no loss event in the mode");
    assert!(law.comp == Comp::On && law.phase == Phase::Cruise && law.w_lo < INF);
    let line = LINE_145;
    let mut switch = None;
    for k in 171..=400 {
        let t = f64::from(k) / 10.0;
        let t0 = law.p.t0_cubic.max(law.p.k_t0 * law.tau_rec());
        let now = switch.is_none()
            && law.phase == Phase::Cruise
            && law.kt.is_none()
            && law.w_lo < INF
            && t - law.lo_t >= t0 + 0.5;
        if now {
            switch = Some(k);
        }
        let f = law.w.trunc();
        let delivered = (line.c * (f / (line.c * line.r0)).min(1.0) * 0.1).trunc();
        let o = law.tick(&TickIn {
            t,
            dt: 0.1,
            delivered,
            inflight: f,
            inflight_pk: f,
            inflight_now: f,
            rtt_sum: line.r0,
            rtt_cnt: 1,
            rtt_min: line.r0,
            sent_segs: (delivered / MSS) as u64,
            retrans_ctl_abs: law.retrans_abs,
            n_bulk: 1,
            at_allow: 1.0,
            free: !now,
            ..TickIn::default()
        });
        let Some(s) = switch else { continue };
        assert!(
            o.phase != Phase::Refill && o.w_lo.is_some() && o.bound,
            "{:.1} s: {:?}",
            t,
            o.events
        );
        if k == s {
            assert!(
                o.events.iter().any(|e| e == "class cubic"),
                "{:?}",
                o.events
            );
        } else {
            assert!(o.competition, "{:?}", o.events);
            break;
        }
    }
    assert!(switch.is_some(), "W_lo gone before T0: a probe of the mode");
}

/// Tick `k` of a near-idle tunnel as the daemon saw one (13 segments sent
/// in a minute, 7 sent again for each one sent anew): a keepalive every
/// 2 s, one segment in flight at `rtt`; a connection that retries into a
/// dead host sends a segment again in 7 of every 20 ticks (the first with
/// the keepalive), three at once once a minute, and one of them comes back
/// D-SACKed now and then. Nothing is counted as controlled: no sender is
/// near a window.
fn near_idle(k: u32, mss: f64, rtt: f64) -> TickIn {
    let phase = k % 20;
    let sent = u64::from(phase == 0);
    let again = match phase {
        0 if k.is_multiple_of(600) => 3,
        0 | 4 | 7 | 10 | 13 | 16 | 19 => 1,
        _ => 0,
    };
    TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: 100.0 * float(sent),
        inflight: mss,
        inflight_pk: mss,
        inflight_now: mss,
        rtt_sum: rtt,
        rtt_cnt: 1,
        rtt_min: rtt,
        sent_segs: sent,
        retrans_all: again,
        dsack_all: u64::from(phase == 3),
        ..TickIn::default()
    }
}

/// A near-idle tunnel in no LAN (27 ms, an MSS of 1346) whose law is in
/// STARTUP: what it sends again never ends STARTUP, nothing sets an edge,
/// and there is no seed. law3 added it up until it was cut_segs (3), and
/// STARTUP's edge was 0.98 x 4 MSS (5276.32 bytes, as the daemon showed
/// it, with a seed of that edge at a bandwidth of 0).
#[test]
fn a_near_idle_tunnel_sets_no_edge_from_what_it_sends_again() {
    let mss = 1346.0;
    let start = Start {
        mss,
        budget: 0.01,
        probe_rtt: Some(0.027),
        ..Start::default()
    };
    let mut law = Law::new(Params::default(), start, Rng::new(1));
    for k in 1..=6000 {
        let o = law.tick(&TickIn {
            stay: true,
            ..near_idle(k, mss, 0.027)
        });
        assert_eq!(
            (o.phase, o.w_hi),
            (Phase::Startup, None),
            "{:.1} s: {:?}",
            f64::from(k) / 10.0,
            o.events
        );
    }
    assert_eq!(law.seed(), None);
}

/// A STARTUP without a loss has no end: for 10 min of it the law keeps the
/// ticks of the last minute alone, and the edge of the loss that ends it is
/// half the highest in flight of the box's bbr in that minute, not of the
/// transfer before (at 5 x as much in flight).
#[test]
fn a_startup_without_an_end_keeps_the_ticks_of_its_last_minute() {
    let start = Start {
        mss: MSS,
        budget: 0.01,
        probe_rtt: Some(0.027),
        ..Start::default()
    };
    let mut law = Law::new(Params::default(), start, Rng::new(1));
    let tick = |k: u32, f: f64, lost: u64| TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: 1000.0 * MSS,
        inflight: f,
        inflight_pk: f,
        inflight_now: f,
        rtt_sum: 0.027,
        rtt_cnt: 1,
        rtt_min: 0.027,
        sent_segs: 1000,
        retrans_ctl: lost,
        retrans_all: lost,
        n_bulk: 1,
        free: true,
        stay: true,
        ..TickIn::default()
    };
    for k in 1..=10 {
        law.tick(&tick(k, 500.0 * MSS, 0));
    }
    for k in 11..=6000 {
        let o = law.tick(&tick(k, 100.0 * MSS, 0));
        assert_eq!(o.phase, Phase::Startup, "{:?}", o.events);
    }
    assert!(
        (599..=601).contains(&law.pticks.len()),
        "{}",
        law.pticks.len()
    );
    let o = law.tick(&tick(6001, 100.0 * MSS, 50));
    assert_eq!(o.phase, Phase::Down, "{:?}", o.events);
    let w_hi = o.w_hi.expect("an edge");
    assert!((40.0 * MSS..=50.0 * MSS).contains(&w_hi), "{w_hi}");
}

/// The box's own bbr found the edge of the line, its transfer ended, and
/// the tunnel (in no LAN) carries what a near-idle box sends for 10 min:
/// the edge and the window stay, and no probe starts. law3's loss over the
/// budget in all retransmissions (more than the budget of 1 segment sent
/// anew) started a probe every few seconds, whose lossy stall took 0.98 x
/// the keepalive's in flight for the edge: held at 0.85 x the old one,
/// confirmed by the next probe.
#[test]
fn a_near_idle_tunnel_keeps_its_edge() {
    let (mut law, ticks) = transfers(
        |_| LINE_145,
        None,
        &[(1, Some(Senders::Bbr)), (301, None)],
        400,
        |_, _| 0,
    );
    let o = &ticks.last().unwrap().o;
    assert_eq!((o.phase, o.class), (Phase::Cruise, Class::Free));
    let (w_hi, w) = (o.w_hi.expect("an edge"), o.w);
    for k in 401..=6400 {
        let o = law.tick(&TickIn {
            free: true,
            stay: true,
            ..near_idle(k, MSS, LINE_145.r0)
        });
        let at = f64::from(k) / 10.0;
        assert_eq!(o.w_hi, Some(w_hi), "{at:.1} s: {:?}", o.events);
        assert!(near(o.w, w, 1e-6), "{at:.1} s: W {} != {w}", o.w);
        assert!(!o.phase.probes(), "{at:.1} s: {:?}", o.events);
    }
}

/// A law that stepped aside in a LAN (0.7 ms) on a tunnel that then
/// carries a few segments for a minute: none of it is a loss over the
/// budget (one segment sent again with one sent anew is less than cut_min;
/// three at once rest on a few segments, at the floor), and it stays
/// aside without an edge. law3 acted again at the first one: "act, DOWN,
/// CRUISE (W 5384, edge 5276)", a window at the floor that capped the next
/// transfer. A transfer that loses more than the budget brings it back.
#[test]
fn a_law_aside_in_a_lan_does_not_act_on_a_few_segments_sent_again() {
    let (mss, rtt) = (1346.0, 0.0007);
    let params = Params {
        step_aside: true,
        aside_after: 5.0,
        ..Params::default()
    };
    let start = Start {
        mss,
        budget: 0.01,
        probe_rtt: Some(rtt),
        ..Start::default()
    };
    let mut law = Law::new(params, start, Rng::new(1));
    let transfer = |k: u32, lost: u64| TickIn {
        t: f64::from(k) / 10.0,
        dt: 0.1,
        delivered: 125_000.0,
        inflight: 60_000.0,
        inflight_pk: 60_000.0,
        inflight_now: 60_000.0,
        rtt_sum: rtt,
        rtt_cnt: 1,
        rtt_min: rtt,
        sent_segs: 93,
        retrans_all: lost,
        n_bulk: 1,
        at_allow: 1.0,
        ..TickIn::default()
    };
    for k in 1..=60 {
        law.tick(&transfer(k, 0));
    }
    assert_eq!((law.phase, law.act), (Phase::Measure, false));
    for k in 61..=660 {
        let o = law.tick(&near_idle(k, mss, rtt));
        assert!(
            !o.act && !o.lost && o.w_hi.is_none(),
            "{:.1} s: {:?}",
            f64::from(k) / 10.0,
            o.events
        );
    }
    for k in 661..=664 {
        assert!(!law.tick(&transfer(k, 0)).act);
    }
    let o = law.tick(&transfer(665, 5));
    assert!(o.act && o.lost, "{:?}", o.events);
    assert_eq!(o.w_hi, Some(0.98 * 60_000.0));
}

/// The seed of a law is the edge it measured, the bandwidth then and how
/// long ago on its clock: none while its edge is the seed it started from
/// (that one stays as old as it was), and an hour later it is too old to
/// start from. A seed at the floor (4 MSS) is none: STARTUP. The daemon
/// stamped a seed anew at each save, and an edge never aged out.
#[test]
fn a_seed_is_the_measured_edge_and_ages_from_it() {
    let start = Start {
        mss: 1448.0,
        budget: 0.01,
        probe_rtt: Some(0.02),
        last_w_hi: Some(2_500_000.0),
        last_w_hi_age: Some(600.0),
        ..Start::default()
    };
    let mut law = Law::new(Params::default(), start, Rng::new(1));
    assert_eq!(law.phase, Phase::Seeded);
    let tick = |k: u32, dt: f64, lost: u64| TickIn {
        t: f64::from(k) / 10.0,
        dt,
        delivered: 150_000.0 * float(u64::from(dt < 1.0)),
        inflight: 75_000.0,
        inflight_pk: 150_000.0,
        inflight_now: 150_000.0,
        rtt_sum: 0.02,
        rtt_cnt: 1,
        rtt_min: 0.02,
        sent_segs: 1000,
        retrans_ctl: lost,
        retrans_all: lost,
        n_bulk: 1,
        at_allow: 1.0,
        ..TickIn::default()
    };
    for k in 1..=4 {
        law.tick(&tick(k, 0.1, 0));
        assert_eq!(law.seed(), None, "the seed's own edge");
    }
    let o = law.tick(&tick(5, 0.1, 20));
    assert_eq!(o.phase, Phase::Down, "{:?}", o.events);
    let (w_hi, bhat, age) = law.seed().expect("the edge it measured");
    assert_eq!((Some(w_hi), age), (o.w_hi, 0.0));
    assert!(near(bhat, 1.5e6, 1.0), "bhat {bhat}");
    // An hour without traffic, a tick a second.
    for s in 1..=3600 {
        law.tick(&TickIn {
            sent_segs: 0,
            retrans_ctl: 0,
            retrans_all: 0,
            inflight: 0.0,
            inflight_pk: 0.0,
            inflight_now: 0.0,
            rtt_cnt: 0,
            at_allow: 0.0,
            ..tick(5 + 10 * s, 1.0, 0)
        });
    }
    let (_, _, age) = law.seed().expect("the edge it measured");
    assert!(near(age, 3600.0, 1e-6), "age {age}");
    let again = Start {
        last_w_hi: Some(w_hi),
        last_w_hi_age: Some(age),
        ..start
    };
    assert_eq!(
        Law::new(Params::default(), again, Rng::new(1)).phase,
        Phase::Startup
    );
    let floor = Start {
        last_w_hi: Some(0.98 * 4.0 * 1448.0),
        ..start
    };
    assert_eq!(
        Law::new(Params::default(), floor, Rng::new(1)).phase,
        Phase::Startup
    );
}

/// A line whose queue overflows below the edge: a device's CUBIC upload
/// found the edge on a FIFO of 150 KB, then the FIFO holds 30 KB, and a
/// full FIFO drops a fifth of what it delivers in that tick on top (the
/// bursts of senders faster than the line). W (0.95 x the edge) is 1.15 x
/// the line's new edge: the device's CUBIC overflows the line below W,
/// cuts its window to 0.7 x and climbs back. law3 lost 1.7 % of what was
/// sent for 90 s (the budget 1 %) at 89 % of the line; the probe that
/// loss brought forward never started (the senders never filled W). The
/// cubic class's cruise sets W_lo just below where they lost: the minute
/// after loses 0.2 % at 99 % of the line, and the next probe clears W_lo
/// and leaves an edge below the line's new one. On the prototype's knee
/// test (the aimed one takes the cruise to the knee before the FIFO
/// shrinks, which the setup must not have); with the aimed one the minute
/// after keeps the budget and the rate too.
#[test]
fn a_line_whose_queue_overflows_below_the_edge_loses_no_more_than_the_budget() {
    let shrink = 600;
    let line = |k: u32| Line {
        buf: if k >= shrink { 30e3 } else { LINE_145.buf },
        drop: 0.2,
        ..LINE_145
    };
    let (_, aimed) = transfers(line, None, &[(1, Some(CUBIC))], 1300, |_, _| 0);
    let minute = &aimed[shrink as usize - 1..shrink as usize + 599];
    let lost: u64 = minute.iter().map(|tk| tk.lost).sum();
    let sent: u64 = minute.iter().map(|tk| tk.sent).sum();
    assert!(
        float(lost) <= 0.01 * float(sent),
        "aimed: {lost} of {sent} lost"
    );
    let share = share_of(minute, LINE_145.c);
    assert!(share >= 0.9, "aimed: {share} of the line");
    let (_, ticks) = transfers_on(
        Params::prototype_knee(),
        Extra::default(),
        line,
        None,
        &[(1, Some(CUBIC))],
        1300,
        |_, _| 0,
    );
    let at = |k: u32| &ticks[k as usize - 1];
    let before = &at(shrink - 1).o;
    assert_eq!(before.phase, Phase::Cruise);
    let edge = line(shrink).edge();
    assert!(
        edge < 0.95 * before.w,
        "the new edge {edge}, W {}",
        before.w
    );
    let lo = (shrink..shrink + 20)
        .find(|&k| at(k).said("W_lo"))
        .expect("W_lo");
    let w_lo = at(lo).o.w_lo.unwrap();
    assert!(
        w_lo >= Params::default().lo_step * at(lo - 1).o.w && w_lo < edge,
        "W_lo {w_lo}, W {}, the new edge {edge}",
        at(lo - 1).o.w
    );
    let minute = &ticks[shrink as usize - 1..shrink as usize + 599];
    let lost: u64 = minute.iter().map(|tk| tk.lost).sum();
    let sent: u64 = minute.iter().map(|tk| tk.sent).sum();
    let delivered: f64 = minute.iter().map(|tk| tk.delivered).sum();
    assert!(float(lost) <= 0.01 * float(sent), "{lost} of {sent} lost");
    assert!(
        delivered >= 0.9 * 60.0 * LINE_145.c,
        "{:.3} of the line",
        delivered / (60.0 * LINE_145.c)
    );
    let probe = (lo..lo + 300)
        .find(|&k| at(k).said("REFILL"))
        .expect("a probe");
    assert!(at(probe).o.w_lo.is_none(), "REFILL clears W_lo");
    let found = (probe..probe + 100)
        .find(|&k| at(k).said("DOWN"))
        .expect("an edge");
    let w_hi = at(found).o.w_hi.unwrap();
    assert!(
        w_hi < edge && w_hi >= 0.9 * edge,
        "the edge {w_hi}, the line's {edge}"
    );
}

/// A seed far below the line (the last edge 0.4 x the line's BDP, 10 min
/// old) and a device's CUBIC upload that its W holds, the schedule's next
/// probe a minute away (the interval at Tmax, as after probes that found
/// the same edge). The senders fill W without loss, so the probe comes T0
/// after they began to, and the edge is the line's 20 s after the start.
/// On the schedule the first probe came at 49.5 s and the edge was the
/// line's at 57.9 s: the upload had half the line for its first minute.
#[test]
fn a_seed_far_below_the_line_rises_by_a_probe_within_t0() {
    let bdp = LINE_145.c * LINE_145.r0;
    let (_, ticks) = transfers(
        |_| LINE_145,
        Some(0.4 * bdp),
        &[(1, Some(CUBIC))],
        300,
        |k, law| {
            if k == 1 {
                law.interval = law.tmax();
            }
            0
        },
    );
    let at = |k: u32| &ticks[k as usize - 1];
    let full = (1..=300)
        .find(|&k| at(k).said("seed full"))
        .expect("seed full");
    assert!(
        at(full).o.t_probe >= 40.0,
        "the schedule's probe at {}",
        at(full).o.t_probe
    );
    let w = at(full).o.w;
    let filled = (1..=300)
        .find(|&k| at(k).f >= 0.97 * w)
        .expect("the senders fill W");
    let refill = (1..=300).find(|&k| at(k).said("REFILL")).expect("a probe");
    assert!(
        at(refill)
            .o
            .events
            .iter()
            .any(|e| e.starts_with("held at W")),
        "the probe of the senders W held: {:?}",
        at(refill).o.events
    );
    let after = f64::from(refill - filled) / 10.0;
    assert!(
        after <= Params::default().t0_cubic + 0.2,
        "the probe {after} s after the senders filled W"
    );
    let edge = edge_at(&ticks, refill as usize, 0.9 * LINE_145.edge()).expect("the line's edge");
    assert!(edge < 200, "the line's edge in tick {}", edge + 1);
}

/// A plan of a device's CUBIC uploads of `on` ticks each from tick 1 on,
/// the gaps between them (ticks) in turn from `gaps`, up to tick `end`;
/// and the ticks in which they start.
fn uploads(on: u32, gaps: &[u32], end: u32) -> (Vec<(u32, Option<Senders>)>, Vec<u32>) {
    let (mut plan, mut starts) = (Vec::new(), Vec::new());
    let mut k = 1;
    for gap in gaps.iter().cycle() {
        if k + on > end {
            break;
        }
        plan.extend([(k, Some(CUBIC)), (k + on, None)]);
        starts.push(k);
        k += on + gap;
    }
    (plan, starts)
}

/// On a real line a device's CUBIC uploads of 10 s each, 3-10 s apart,
/// ran into W after a W_lo: their peak in flight 0.97-0.996 x W in every
/// run, the rate about W / RTT, no loss. As the programs saw them, few of
/// their ACKs found them at the allowance (here 3 of 10; the ACKs came in
/// bunches), and the mean in flight was 0.79 x the sum. law3 started a
/// due probe on the ACKs at the allowance alone: the probe, due since the
/// W_lo, never started, neither its REFILL (which clears W_lo) nor UP
/// came in 15 minutes and 30 runs. Here three of the first uploads lose
/// more than the budget in their cruise (W_lo), and over 15 minutes every
/// due probe starts in the first tick in which W binds the senders (their
/// peak in flight): the probes come on the schedule.
#[test]
fn a_due_probe_starts_where_w_binds_senders_whose_acks_come_in_bunches() {
    let extra = Extra {
        bunched: Some(Bunched {
            at_allow: 0.3,
            mean: 0.79,
            peak: 0.97,
        }),
        ..Extra::default()
    };
    let end = 9300;
    let (plan, starts) = uploads(100, &[30, 70, 45, 100, 55, 85, 40, 60], end);
    let (_, ticks) = transfers_on(
        Params::default(),
        extra,
        |_| LINE_145,
        None,
        &plan,
        end,
        |k, law| {
            if law.phase == Phase::Cruise && starts[2..5].iter().any(|s| s + 30 == k) {
                250
            } else {
                0
            }
        },
    );
    let at = |k: u32| &ticks[k as usize - 1];
    let lo = (1..=end).find(|&k| at(k).said("W_lo")).expect("W_lo");
    let mut due = 0;
    for k in lo + 1..=end {
        let before = &at(k - 1).o;
        let t = f64::from(k) / 10.0;
        if before.phase == Phase::Cruise
            && !before.knee_test
            && t >= before.t_probe
            && at(k).o.bound
        {
            assert!(
                at(k).said("REFILL"),
                "tick {k}: the probe due at {:.1}, W binds the senders: {:?}",
                before.t_probe,
                at(k).o.events
            );
            due += 1;
        }
    }
    let probes = (lo..=end).filter(|&k| at(k).said("REFILL")).count();
    assert!(
        due >= 10 && probes >= 10,
        "{probes} probes in 15 minutes, {due} of them on the schedule"
    );
}

/// The uploads of a test on a real line (10 s each, 3-10 s apart): the
/// slow starts of some of them overflowed a queue below W and lost more
/// than the budget, seven W_lo in four minutes, down to 0.45 x the edge,
/// and law3 held every upload after them there until the next probe, for
/// more than 15 minutes. Here the slow start of an upload loses 300
/// segments below W (W_lo 0.7 x W), the schedule's probe minutes away: a
/// second after the upload ended W_lo is gone, and the next upload runs
/// at the target without it. The next upload that loses as much sets it
/// again, and a pause of half a second within a transfer keeps it.
#[test]
fn a_w_lo_goes_after_a_second_without_a_transfer() {
    let plan = [
        (1, Some(CUBIC)),
        (300, None),
        (330, Some(CUBIC)),
        (430, None),
        (460, Some(CUBIC)),
        (560, None),
        (570, Some(CUBIC)),
        (620, None),
        (625, Some(CUBIC)),
        (700, None),
    ];
    let (_, ticks) = transfers(
        |_| LINE_145,
        None,
        &plan,
        720,
        |k, law| {
            if k == 300 {
                law.interval = law.tmax();
                law.t_probe = law.t + law.tmax();
            }
            if k == 334 || k == 574 { 300 } else { 0 }
        },
    );
    let at = |k: u32| &ticks[k as usize - 1];
    assert_eq!(at(299).o.phase, Phase::Cruise, "{:?}", at(299).o.events);
    let w = at(329).o.w;
    let lo = (330..340).find(|&k| at(k).said("W_lo")).expect("W_lo");
    let w_lo = at(lo).o.w_lo.expect("W_lo");
    assert!(w_lo < 0.75 * w, "W_lo {w_lo}, W {w}");
    // The first idle tick still has the last one's peak in flight.
    let gone = (430..460)
        .find(|&k| at(k).said("W_lo gone (idle)"))
        .expect("W_lo gone");
    assert_eq!(gone, 440, "W_lo gone in tick {gone}");
    assert!(at(gone - 1).o.w_lo.is_some() && at(gone).o.w_lo.is_none());
    assert!(near(at(gone).o.w, w, 1.0), "W {}, before {w}", at(gone).o.w);
    let peak = (460..560).map(|k| at(k).f).fold(0.0, f64::max);
    assert!(peak >= 0.97 * w, "the next upload at {peak}, W {w}");
    assert!(
        (460..570).all(|k| !at(k).said("REFILL")),
        "no probe brought it back"
    );
    let again = (570..580)
        .find(|&k| at(k).said("W_lo"))
        .expect("W_lo again");
    assert!(
        (again..640).all(|k| at(k).o.w_lo.is_some()),
        "W_lo kept over a pause of half a second"
    );
}

/// The cubic class's probe is due T0 after its last W_lo. The uploads of
/// a real line, 5 s each and half a second apart, the slow start of the
/// first lost more than the budget below W (W_lo 0.7 x W), and W_lo binds
/// them from then on; the schedule's probe a minute away. Neither the
/// cruise loss (the senders below W at the loss) nor a run at W for T0
/// (the uploads end before) made a probe due, and W_lo held the uploads
/// until the schedule's. Now the probe comes 10 s after the W_lo, in a
/// tick in which W_lo binds the senders, and its REFILL clears W_lo.
#[test]
fn a_probe_is_due_t0_after_the_last_w_lo() {
    let mut plan = vec![(1, Some(CUBIC)), (300, None)];
    let mut k = 305;
    while k + 50 <= 900 {
        plan.extend([(k, Some(CUBIC)), (k + 50, None)]);
        k += 55;
    }
    let (_, ticks) = transfers(
        |_| LINE_145,
        None,
        &plan,
        900,
        |k, law| {
            if k == 300 {
                law.interval = law.tmax();
                law.t_probe = law.t + law.tmax();
            }
            if k == 309 { 300 } else { 0 }
        },
    );
    let at = |k: u32| &ticks[k as usize - 1];
    assert_eq!(at(299).o.phase, Phase::Cruise, "{:?}", at(299).o.events);
    let lo = (305..315).find(|&k| at(k).said("W_lo")).expect("W_lo");
    let refill = (lo..=900).find(|&k| at(k).said("REFILL")).expect("a probe");
    let due = (lo..=refill)
        .find(|&k| at(k).o.events.iter().any(|e| e.ends_with("s old: probe")))
        .expect("the probe due after W_lo");
    let t0 = Params::default().t0_cubic;
    assert!(
        f64::from(due - lo) / 10.0 >= t0 - 0.05 && f64::from(refill - lo) / 10.0 <= t0 + 1.0,
        "W_lo in tick {lo}, the probe due in {due}, REFILL in {refill}"
    );
    assert!(at(refill).o.bound && at(refill).o.w_lo.is_none());
    assert!(
        (lo..refill).all(|k| at(k).o.w_lo.is_some()),
        "W_lo kept until the probe"
    );
}

/// The daemon ticks an idle tunnel once a second after 10 idle ticks, the
/// 10th of them about a second after the last busy one: here 0.9998 s (its
/// clock does not tick exactly every 100 ms), short of the second W_lo
/// waits for. The next upload starts 1.5 s after the last busy tick, and
/// its first tick is the daemon's next: W_lo goes in it, before the
/// upload's own in flight counts. Where that tick took its in flight
/// first, W_lo carried over every gap of 1-2 s whose 10th idle tick fell
/// short.
#[test]
fn a_w_lo_goes_where_the_next_transfer_ends_a_second_without_one() {
    let plan = [(1, Some(CUBIC)), (300, None), (330, Some(CUBIC))];
    let (mut law, ticks) = transfers(
        |_| LINE_145,
        None,
        &plan,
        345,
        |k, law| {
            if k == 300 {
                law.interval = law.tmax();
                law.t_probe = law.t + law.tmax();
            }
            if k == 334 { 300 } else { 0 }
        },
    );
    let last = ticks.last().unwrap();
    assert!(
        last.o.phase == Phase::Cruise && last.o.w_lo.is_some() && last.f > 4.0 * MSS,
        "{:?}",
        last.o.events
    );
    let t_busy = law.t;
    let mut t = t_busy;
    for i in 1..=10 {
        let at = t_busy + 0.1 * f64::from(i) - 2e-4;
        let o = law.tick(&TickIn {
            t: at,
            dt: at - t,
            ..TickIn::default()
        });
        t = at;
        assert!(o.w_lo.is_some(), "idle tick {i}: {:?}", o.events);
    }
    let f = 20.0 * MSS;
    let at = t_busy + 1.5;
    let o = law.tick(&TickIn {
        t: at,
        dt: at - t,
        delivered: f,
        inflight: f,
        inflight_pk: f,
        inflight_now: f,
        rtt_sum: LINE_145.r0,
        rtt_cnt: 1,
        rtt_min: LINE_145.r0,
        sent_segs: 20,
        ..TickIn::default()
    });
    assert!(
        o.events.iter().any(|e| e == "W_lo gone (idle)") && o.w_lo.is_none(),
        "{:?}",
        o.events
    );
    assert!(o.w > last.o.w, "W {}, with W_lo {}", o.w, last.o.w);
}

/// The helpers that mirror Python: `sum` (Neumaier's compensated sum from
/// 3.12 on), `//` of floats, the median, the t table.
#[test]
fn python_arithmetic() {
    assert_eq!(
        psum([0.1; 10]),
        1.0,
        "compensated: the naive sum is 0.9999999999999999"
    );
    assert_eq!(psum([1e100, 1.0, -1e100]), 1.0);
    assert_eq!(psum(std::iter::empty()), 0.0);
    assert_eq!(floordiv(119.99999999999999, 60.0), 1.0);
    assert_eq!(floordiv(120.0, 60.0), 2.0);
    assert_eq!(median(&[3.0, 1.0, 2.0]), Some(2.0));
    assert_eq!(median(&[4.0, 1.0, 2.0, 3.0]), Some(2.5));
    assert_eq!(median(&[]), None);
    assert_eq!(
        (t3(1), t3(11), t3(59), t3(999), t3(1000)),
        (235.78, 3.96, 3.20, 3.06, 3.0)
    );
    // The schedule's random numbers: xorshift64 from a fixed seed.
    let mut rng = Rng::new(0);
    let x = rng.uniform(0.8, 1.2);
    assert!((0.8..1.2).contains(&x));
    assert_ne!(Rng::new(1).next_u64(), Rng::new(2).next_u64());
}

/// The real line of 2026-12-08 as the model has it: about 100 Mbit/s up,
/// 18 ms, a deep FIFO (500 KB, a DOCSIS-like modem), a device's CUBIC.
const LINE_DEEP: Line = Line {
    c: 12.5e6,
    r0: 0.018,
    buf: 500e3,
    burst_at: INF,
    acked: 0.0,
    drop: 0.0,
};

/// ... that grants in bursts: 5 % of each tick's delivery up or down.
const BURSTS: Extra = Extra {
    jitter: 0.05,
    rtt_idle: None,
    bunched: None,
};

/// The median of the RTTs reported in `ticks`.
fn median_rtt(ticks: &[Tick]) -> f64 {
    let v: Vec<f64> = ticks.iter().map(|tk| tk.rtt).filter(|r| *r > 0.0).collect();
    median(&v).unwrap()
}

/// The bytes delivered in `ticks`, as a share of what `c` delivers then.
fn share_of(ticks: &[Tick], c: f64) -> f64 {
    let bytes: f64 = ticks.iter().map(|tk| tk.delivered).sum();
    bytes / (c * 0.1 * float(ticks.len() as u64))
}

/// A device's CUBIC on a deep FIFO that grants in bursts: the loss edge is
/// the BDP plus 500 KB, the cruise below it held 30-40 ms of queue on the
/// real line, and the prototype's knee test set no knee within 30 s there
/// (one tick against two decides, three passes in a row). The aimed test
/// steps by the share of the RTT that is queue, judges means, and one pass
/// whose RTT fell with the queue sets the knee: from 15 s on the median RTT
/// is within 3 ms of the idle 18 ms, W within 15 % of the BDP for most
/// ticks, at 97 % of the line.
#[test]
fn a_deep_fifo_line_cruises_at_its_knee() {
    let bdp = LINE_DEEP.c * LINE_DEEP.r0;
    let run = |params: Params, ticks| {
        transfers_on(
            params,
            BURSTS,
            |_| LINE_DEEP,
            None,
            &[(1, Some(CUBIC))],
            ticks,
            |_, _| 0,
        )
        .1
    };
    let before = run(Params::prototype_knee(), 300);
    assert!(
        before.iter().all(|tk| tk.o.w_knee.is_none()),
        "the prototype's test set a knee within 30 s"
    );
    assert!(median_rtt(&before[150..]) > 0.040, "the prototype's queue");
    let ticks = run(Params::default(), 600);
    let knee = first(&ticks, "knee test");
    assert!(knee < 100, "the first knee test at {knee}");
    let late = &ticks[150..];
    let rtt = median_rtt(late);
    assert!(rtt <= LINE_DEEP.r0 + 0.003, "median RTT {rtt}");
    let ws: Vec<f64> = late.iter().map(|tk| tk.o.w).collect();
    let w = median(&ws).unwrap();
    assert!(w <= 1.15 * bdp, "median W {w}, BDP {bdp}");
    let share = share_of(late, LINE_DEEP.c);
    assert!(share >= 0.97, "{share} of the line");
}

/// A first knee test that fails low (a dip of the line during it puts its
/// window's rate 40 % down) blocks no test at a window well above it: the
/// next one comes after the quiet of a cruise, not 60 s later, and its
/// step lands above the failed window.
#[test]
fn a_knee_test_that_failed_low_does_not_block_one_at_a_higher_window() {
    use std::cell::Cell;
    let dip = Cell::new(1.0);
    let failed = Cell::new(false);
    let line = |_| Line {
        c: LINE_DEEP.c * dip.get(),
        ..LINE_DEEP
    };
    let (_, ticks) = transfers_on(
        Params::default(),
        BURSTS,
        line,
        None,
        &[(1, Some(CUBIC))],
        400,
        |_, law| {
            let testing = law.kt.is_some() && !failed.get();
            dip.set(if testing { 0.6 } else { 1.0 });
            if law.kt.is_none() && dip.get() == 1.0 && law.knee_floor.is_some() {
                failed.set(true);
            }
            0
        },
    );
    let fail = first(&ticks, "knee fail");
    let floor = ticks[fail].o.w;
    let next = (fail + 1..ticks.len())
        .find(|&i| ticks[i].o.w_knee.is_some())
        .expect("a knee after the fail");
    assert!(next - fail <= 50, "the knee {next}, the fail {fail}");
    assert!(ticks[next].o.w >= 0.5 * floor, "W {}", ticks[next].o.w);
}

/// A line that schedules its sending time (the earlier finding: a least
/// RTT of 12.8 ms under load against 26.7 ms idle): a cap of the rate x
/// the least RTT would be far too small, and a step below the BDP reports
/// the idle RTT. R_base is the loaded RTT, the aim finds the queue above
/// it only, and no W below the rate x 12.8 ms comes of it: the line's rate.
#[test]
fn a_line_that_schedules_its_sending_keeps_its_rate() {
    let line = Line {
        c: 12.5e6,
        r0: 0.0128,
        buf: 300e3,
        burst_at: INF,
        acked: 0.0,
        drop: 0.0,
    };
    let extra = Extra {
        rtt_idle: Some(0.0267),
        ..Extra::default()
    };
    let (_, ticks) = transfers_on(
        Params::default(),
        extra,
        |_| line,
        None,
        &[(1, Some(CUBIC))],
        600,
        |_, _| 0,
    );
    let late = &ticks[150..];
    let share = share_of(late, line.c);
    assert!(share >= 0.97, "{share} of the line");
    let bdp = line.c * line.r0;
    for tk in late {
        if let Some(knee) = tk.o.w_knee {
            assert!(knee >= bdp, "knee {knee}, the rate x 12.8 ms {bdp}");
        }
    }
}

/// A shallow FIFO (a quarter of the BDP): the aimed tests find no queue
/// worth a step, or fail and bracket themselves; the rate stays within 3 %
/// of the prototype's.
#[test]
fn a_shallow_fifo_sets_no_knee_that_costs_rate() {
    let run = |params: Params| {
        transfers_on(
            params,
            Extra::default(),
            |_| LINE_145,
            None,
            &[(1, Some(CUBIC))],
            600,
            |_, _| 0,
        )
        .1
    };
    let before = share_of(&run(Params::prototype_knee())[150..], LINE_145.c);
    let after = share_of(&run(Params::default())[150..], LINE_145.c);
    assert!(
        after >= 0.97 * before,
        "{after} of the line, before {before}"
    );
}

// The lanes of a tunnel: a law per lane beside the tunnel's (pacer/lanes.rs).

use super::super::lanes::{Coord, LaneIn, Row, Split, Turn, holds};

/// A link that every lane of a tunnel passes (the access link of a box):
/// `c` bytes/s, a FIFO of `buf` bytes.
#[derive(Clone, Copy)]
struct Access {
    c: f64,
    buf: f64,
}

/// A lane of the model: its law (none on a tunnel with one lane), its
/// senders and their state, its ticks.
struct LaneRun {
    law: Option<Law>,
    senders: Option<Senders>,
    /// The class of its last senders (none yet: `None`).
    free: Option<bool>,
    cwnd: f64,
    slow_start: bool,
    lost_prev: u64,
    f_prev: f64,
    rabs: u64,
    ticks: Vec<Tick>,
}

/// A run of [`lanes_on_paths`]: the tunnel law and its ticks, the lanes,
/// the row of each tick's losses, and the laws that held in each tick
/// (the tunnel's first).
struct LanesRun {
    law: Law,
    ticks: Vec<Tick>,
    lanes: Vec<LaneRun>,
    rows: Vec<Row>,
    holds: Vec<Vec<bool>>,
}

impl LanesRun {
    /// The bytes lane `l` delivered in ticks `a..b` as a share of `c`.
    fn share(&self, l: usize, a: usize, b: usize, c: f64) -> f64 {
        share_of(&self.lanes[l].ticks[a..b], c)
    }
}

/// A lane's law: seeded with its path's edge from the trial (`seed`, its
/// score times its round trip), never in STARTUP.
fn lane_law(seed: f64, r0: f64, k: u32) -> Law {
    let start = Start {
        mss: MSS,
        budget: 0.01,
        probe_rtt: Some(r0),
        last_w_hi: Some(seed),
        last_w_hi_age: Some(600.0),
        t0: f64::from(k) / 10.0,
        ..Start::default()
    };
    Law::new(
        Params {
            step_aside: true,
            ..Params::default()
        },
        start,
        Rng::new(7 + u64::from(k)),
    )
}

/// [`transfers`] over a tunnel with lanes: `paths(k, l)` is lane l's path
/// in tick k, `access` a link they all pass in front of their paths,
/// `plan` starts (or with `None` stops) lane l's senders at tick k,
/// `seeds` the lanes' trial seeds (a lane law each where there are two
/// or more lanes), `seed` the tunnel law's, and `reroll` makes lane l's law
/// anew at tick k from a trial's seed (a new port: a new path). Each lane's
/// senders take the smaller of the room their lane's window and the
/// tunnel's leave (the tunnel's shared by the lanes' demands); where the
/// access link's demand passes c, each lane gets its share of c in
/// proportion to its demand, its queue adds to every lane's RTT, and its
/// losses fall on the lanes in proportion to their rates. The losses go to
/// the laws as [`Coord::split`] says, the holds as [`holds`] says, the
/// cut of the tunnel's probe counts the retransmissions of connections the
/// tunnel bound and reaches its law in shared seconds only. Without a
/// `seed` the tunnel law of two or more lanes starts from the sum of
/// theirs. With one lane:
/// [`transfers`] tick for tick.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::float_cmp,
    clippy::too_many_lines,
    clippy::too_many_arguments
)]
fn lanes_on_paths(
    paths: impl Fn(u32, usize) -> Line,
    access: Option<Access>,
    seed: Option<f64>,
    seeds: &[f64],
    plan: &[(u32, usize, Option<Senders>)],
    reroll: &[(u32, usize, f64)],
    ticks: u32,
) -> LanesRun {
    let n = seeds.len().max(1);
    let params = Params {
        step_aside: true,
        ..Params::default()
    };
    // The tunnel law of a tunnel with lanes starts from the lanes' seeds
    // where it has none: no STARTUP over lanes that bind.
    let seed = seed.or_else(|| (n > 1).then(|| seeds.iter().sum()));
    let start = Start {
        mss: MSS,
        budget: 0.01,
        probe_rtt: Some(paths(1, 0).r0),
        last_w_hi: seed,
        last_w_hi_age: seed.map(|_| 600.0),
        ..Start::default()
    };
    let mut law = Law::new(params, start, Rng::new(7));
    let mut lanes: Vec<LaneRun> = (0..n)
        .map(|l| LaneRun {
            law: (n > 1).then(|| lane_law(seeds[l], paths(1, l).r0, 0)),
            senders: None,
            free: None,
            cwnd: 0.0,
            slow_start: true,
            lost_prev: 0,
            f_prev: 0.0,
            rabs: 0,
            ticks: Vec::new(),
        })
        .collect();
    let mut coord = Coord::default();
    let mut rabs_tun = 0;
    let (mut cut, mut cut_pending) = (None::<f64>, None);
    let mut path_second = false;
    let (mut generation, mut at_gen, mut segs, mut h_cut) = (law.generation, 0, 3, 0.93);
    let (mut outs, mut turns): (Vec<TickOut>, Vec<Option<Turn>>) = (Vec::new(), vec![None; n + 1]);
    let (mut rows, mut held) = (Vec::new(), Vec::new());
    for k in 1..=ticks {
        for (l, lane) in lanes.iter_mut().enumerate() {
            if let Some((_, _, s)) = plan.iter().find(|(at, x, _)| *at == k && *x == l) {
                lane.senders = *s;
                if let Some(s) = *s {
                    lane.free = Some(s == Senders::Bbr);
                    lane.cwnd = match s {
                        Senders::Cubic { iw, .. } => iw * MSS,
                        Senders::Bbr => 10.0 * MSS,
                    };
                    (lane.slow_start, lane.lost_prev) = (true, 0);
                }
            }
            if let Some((_, _, s)) = reroll.iter().find(|(at, x, _)| *at == k && *x == l) {
                lane.law = Some(lane_law(*s, paths(k, l).r0, k));
                turns[l + 1] = None;
            }
        }
        let line: Vec<Line> = (0..n).map(|l| paths(k, l)).collect();
        let hold = if n > 1 {
            holds(&turns, f64::from(k) / 10.0, u64::from(k))
        } else {
            vec![false]
        };
        let mut w_t = if law.act { law.w } else { INF };
        if let Some(cut) = cut {
            w_t = w_t.min(cut);
        }
        let w_l: Vec<f64> = lanes
            .iter()
            .map(|x| {
                x.law
                    .as_ref()
                    .map_or(INF, |g| if g.act { g.w } else { INF })
            })
            .collect();
        // What each lane's senders would send under their lane's window,
        // then the tunnel's window shared by those demands.
        let want: Vec<f64> = (0..n)
            .map(|l| {
                if lanes[l].senders.is_some() {
                    lanes[l].cwnd.min(w_l[l])
                } else {
                    0.0
                }
            })
            .collect();
        let mut share = vec![INF; n];
        if w_t < INF {
            let mut order: Vec<usize> = (0..n).collect();
            order.sort_by(|a, b| want[*a].total_cmp(&want[*b]));
            let mut left = w_t;
            for (i, &l) in order.iter().enumerate() {
                let even = left / float((n - i) as u64);
                let others: f64 = (0..n).filter(|x| *x != l).map(|x| want[x]).sum();
                share[l] = if want.iter().sum::<f64>() > w_t {
                    even.max(want[l].min(even))
                } else {
                    w_t - others
                };
                left -= want[l].min(share[l]);
            }
        }
        // A lane whose law probes is not held by the tunnel's window: the
        // tunnel's control leaves it room up to its own (`lift`).
        for (l, lane) in lanes.iter().enumerate() {
            if lane
                .law
                .as_ref()
                .is_some_and(|g| matches!(g.phase, Phase::Refill | Phase::Up))
            {
                share[l] = share[l].max(w_l[l]);
            }
        }
        let alloc: Vec<f64> = (0..n).map(|l| w_l[l].min(share[l])).collect();
        let f: Vec<f64> = (0..n)
            .map(|l| {
                if lanes[l].senders.is_some() {
                    lanes[l].cwnd.min(alloc[l]).trunc()
                } else {
                    0.0
                }
            })
            .collect();
        let lane_bound: Vec<bool> = (0..n)
            .map(|l| w_l[l] < INF && w_l[l] <= share[l] && f[l] >= 0.97 * w_l[l])
            .collect();
        let tun_bound: Vec<bool> = (0..n)
            .map(|l| !lane_bound[l] && alloc[l] < INF && f[l] >= 0.97 * alloc[l])
            .collect();
        // The lines.
        let mut rate: Vec<f64> = (0..n)
            .map(|l| line[l].c * (f[l] / (line[l].c * line[l].r0)).min(1.0))
            .collect();
        let mut lost: Vec<u64> = vec![0; n];
        let mut rtt: Vec<f64> = (0..n)
            .map(|l| line[l].r0 + (f[l] - line[l].c * line[l].r0).max(0.0) / line[l].c)
            .collect();
        let demand: f64 = rate.iter().sum();
        let shared = access.filter(|a| demand > a.c);
        if let Some(a) = shared {
            for r in &mut rate {
                *r *= a.c / demand;
            }
            let q: f64 = (0..n).map(|l| (f[l] - rate[l] * line[l].r0).max(0.0)).sum();
            for l in 0..n {
                rtt[l] = line[l].r0 + q / a.c;
                if q > a.buf {
                    lost[l] = ((q - a.buf) / MSS * rate[l] / a.c) as u64;
                }
            }
        }
        let delivered: Vec<f64> = rate.iter().map(|r| (r * 0.1).trunc()).collect();
        if shared.is_none() {
            for l in 0..n {
                lost[l] = line[l].lost(f[l], line[l].edge(), delivered[l]);
            }
        }
        let w_ok = n > 1 || law.act;
        let ctl: Vec<u64> = (0..n)
            .map(|l| {
                if w_ok && alloc[l] < INF && f[l] >= 0.8 * alloc[l] {
                    lost[l]
                } else {
                    0
                }
            })
            .collect();
        let lost_tun: Vec<u64> = (0..n)
            .map(|l| if lane_bound[l] { 0 } else { ctl[l] })
            .collect();
        let sent: Vec<u64> = (0..n)
            .map(|l| (delivered[l] / MSS) as u64 + lost[l])
            .collect();
        let at_allow = |w: f64, f: f64, bound: bool, on: bool| {
            let a = if w == INF || !on {
                0.0
            } else if bound {
                1.0
            } else {
                (f / w).min(1.0)
            };
            if a < 0.97 { a * 0.5 } else { a }
        };
        let split = (n > 1).then(|| {
            let ins: Vec<LaneIn> = (0..n)
                .map(|l| LaneIn {
                    lost: ctl[l],
                    lost_tun: lost_tun[l],
                    lost_all: lost[l],
                    sent: sent[l],
                })
                .collect();
            coord.split(&ins, 0.01, 3)
        });
        if let Some(s) = &split {
            rows.push(s.row);
        }
        held.push(hold.clone());
        // The tunnel law.
        let on: Vec<bool> = lanes.iter().map(|x| x.senders.is_some()).collect();
        let ft: f64 = f.iter().sum();
        rabs_tun += lost_tun.iter().sum::<u64>();
        let (cut_gen, cut_inflight) = cut_pending
            .take()
            .map_or((None, 0.0), |(g, f)| (Some(g), f));
        let take_cut = split.as_ref().is_none_or(Split::cut);
        let path_before = std::mem::replace(&mut path_second, !take_cut);
        // (The programs cut no more after a path second.)
        if law.act
            && law.phase.probes()
            && cut.is_none()
            && !path_before
            && rabs_tun.saturating_sub(at_gen) >= segs
        {
            cut = Some((ft * h_cut).trunc());
            cut_pending = Some((generation, ft));
        }
        let (t_ctl, t_all) = split.as_ref().map_or((ctl[0], lost[0]), |s| s.tunnel);
        let tun_on = on.iter().any(|x| *x);
        let any_tun = tun_bound.iter().any(|x| *x);
        let rtt_on: Vec<f64> = (0..n).filter(|l| on[*l]).map(|l| rtt[l]).collect();
        let x = TickIn {
            t: f64::from(k) / 10.0,
            dt: 0.1,
            delivered: delivered.iter().sum(),
            inflight: ft,
            inflight_pk: (0..n).map(|l| f[l].max(lanes[l].f_prev)).sum(),
            inflight_now: ft,
            rtt_sum: rtt_on.iter().sum(),
            rtt_cnt: rtt_on.len() as u64,
            rtt_min: rtt_on.iter().copied().fold(INF, f64::min).min(INF),
            sent_segs: sent.iter().sum(),
            retrans_ctl: t_ctl,
            retrans_all: t_all,
            retrans_ctl_abs: rabs_tun,
            n_bulk: tun_bound.iter().filter(|x| **x).count() as u64,
            at_allow: if n == 1 {
                at_allow(w_t, f[0], tun_bound[0], on[0])
            } else if any_tun {
                let r: f64 = rate.iter().sum();
                (0..n)
                    .filter(|l| tun_bound[*l])
                    .map(|l| rate[l])
                    .sum::<f64>()
                    / r.max(1.0)
            } else {
                at_allow(w_t, ft, false, tun_on)
            },
            cut_gen: cut_gen.filter(|_| take_cut),
            cut_inflight,
            free: lanes.iter().any(|x| x.free.is_some())
                && lanes.iter().all(|x| x.free != Some(false)),
            hold: hold[0],
            ..TickIn::default()
        };
        let x = TickIn {
            rtt_min: if rtt_on.is_empty() { 0.0 } else { x.rtt_min },
            ..x
        };
        let o = law.tick(&x);
        if o.generation != generation {
            generation = o.generation;
            (cut, cut_pending) = (None, None);
        }
        (at_gen, segs, h_cut) = (o.retrans_at_gen, o.cut_segs, o.h_cut);
        turns[0] = Some(Turn::of(&o));
        outs.push(o.clone());
        // The lanes: their laws, their senders.
        for l in 0..n {
            let lane = &mut lanes[l];
            let lo = lane.law.as_mut().map(|g| {
                let (c, a) = split.as_ref().map_or((0, 0), |s| s.lanes[l]);
                lane.rabs += c;
                let x = TickIn {
                    t: f64::from(k) / 10.0,
                    dt: 0.1,
                    delivered: delivered[l],
                    inflight: f[l],
                    inflight_pk: f[l].max(lane.f_prev),
                    inflight_now: f[l],
                    rtt_sum: if on[l] { rtt[l] } else { 0.0 },
                    rtt_cnt: u64::from(on[l]),
                    rtt_min: if on[l] { rtt[l] } else { 0.0 },
                    sent_segs: sent[l],
                    retrans_ctl: c,
                    retrans_all: a,
                    retrans_ctl_abs: lane.rabs,
                    n_bulk: u64::from(lane_bound[l]),
                    at_allow: at_allow(w_l[l], f[l], lane_bound[l], on[l]),
                    free: lane.free == Some(true),
                    hold: hold[l + 1],
                    ..TickIn::default()
                };
                let o = g.tick(&x);
                turns[l + 1] = Some(Turn::of(&o));
                o
            });
            let bound = lane_bound[l] || tun_bound[l];
            let w = alloc[l];
            match lane.senders {
                Some(Senders::Cubic { climb, kept, .. }) => {
                    if lost[l] > 0 && lane.lost_prev == 0 {
                        lane.cwnd *= 0.7;
                        lane.slow_start = false;
                    } else if lane.slow_start {
                        lane.cwnd *= 2.0;
                    } else if !kept || lane.cwnd < w {
                        lane.cwnd += MSS.max(climb * lane.cwnd);
                    }
                    if bound && !kept {
                        lane.cwnd = lane.cwnd.min(1.1 * w);
                    }
                }
                Some(Senders::Bbr) => {
                    let bdp = line[l].c * line[l].r0;
                    lane.cwnd = (2.0 * lane.cwnd).min(2.0 * bdp);
                }
                None => {}
            }
            lane.lost_prev = lost[l];
            lane.f_prev = f[l];
            lane.ticks.push(Tick {
                o: lo.unwrap_or_else(|| o.clone()),
                f: f[l],
                delivered: delivered[l],
                sent: sent[l],
                lost: lost[l],
                cut: false,
                rtt: if on[l] { rtt[l] } else { 0.0 },
            });
        }
    }
    let ticks = outs
        .into_iter()
        .enumerate()
        .map(|(i, o)| {
            let ls = || lanes.iter().map(move |x| &x.ticks[i]);
            Tick {
                o,
                f: ls().map(|t| t.f).sum(),
                delivered: ls().map(|t| t.delivered).sum(),
                sent: ls().map(|t| t.sent).sum(),
                lost: ls().map(|t| t.lost).sum(),
                cut: false,
                rtt: ls().map(|t| t.rtt).fold(0.0, f64::max),
            }
        })
        .collect();
    LanesRun {
        law,
        ticks,
        lanes,
        rows,
        holds: held,
    }
}

/// A path of a lane: `mbit` Mbit/s, 25 ms, a FIFO of one BDP.
fn path(mbit: f64) -> Line {
    let c = mbit * 1e6 / 8.0;
    Line {
        c,
        r0: 0.025,
        buf: c * 0.025,
        burst_at: INF,
        acked: 0.0,
        drop: 0.0,
    }
}

/// The access link of the real line's client: 500 Mbit/s, a FIFO of one
/// BDP at 25 ms.
const ACCESS: Access = Access {
    c: 62.5e6,
    buf: 62.5e6 * 0.025,
};

/// The edge a law measured last (none: `None`).
fn edge_of(ticks: &[Tick]) -> Option<f64> {
    ticks.last().and_then(|t| t.o.w_hi)
}

/// T1: lanes on paths of 370 and 250 Mbit/s with nothing shared run each
/// at its path: the narrow one does not cap the wide one, the tunnel law
/// takes no edge from either, neither lane law collapses.
#[test]
fn two_lanes_of_different_room_without_a_shared_link_each_run_at_their_path() {
    let (a, b) = (path(370.0), path(250.0));
    let run = lanes_on_paths(
        |_, l| if l == 0 { a } else { b },
        None,
        None,
        &[a.c * a.r0, b.c * b.r0],
        &[(1, 0, Some(CUBIC)), (1, 1, Some(CUBIC))],
        &[],
        600,
    );
    for (l, x) in [a, b].iter().enumerate() {
        let share = run.share(l, 200, 600, x.c);
        let ws: Vec<(u64, u64)> = run.lanes[l].ticks[200..600]
            .iter()
            .step_by(40)
            .map(|t| (t.o.w as u64, t.f as u64))
            .collect();
        assert!(share >= 0.95, "lane {l}: {share} of its path: {ws:?}");
        let w_hi = edge_of(&run.lanes[l].ticks).unwrap_or(INF);
        assert!(w_hi >= 0.9 * x.c * x.r0, "lane {l}: edge {w_hi}");
    }
    assert!(
        run.rows.iter().all(|r| *r != Row::Shared),
        "a second read as shared"
    );
    let low = run.ticks[100..]
        .iter()
        .filter_map(|t| t.o.w_hi)
        .fold(INF, f64::min);
    assert!(low >= a.c * a.r0 + b.c * b.r0, "the tunnel's edge {low}");
}

/// T2: the same lanes behind the 500 Mbit/s access link they share: the
/// tunnel law finds the shared link and the lanes share it; their own laws
/// keep their paths' edges (or set none).
#[test]
fn two_lanes_behind_a_shared_link_share_it_and_keep_their_edges() {
    let (a, b) = (path(370.0), path(250.0));
    let run = lanes_on_paths(
        |_, l| if l == 0 { a } else { b },
        Some(ACCESS),
        None,
        &[a.c * a.r0, b.c * b.r0],
        &[(1, 0, Some(CUBIC)), (1, 1, Some(CUBIC))],
        &[],
        600,
    );
    let share = share_of(&run.ticks[200..600], ACCESS.c);
    assert!(share >= 0.95, "{share} of the access link");
    let bdp = ACCESS.c * 0.025;
    let w_hi = edge_of(&run.ticks).expect("the tunnel's edge");
    assert!(
        w_hi >= 0.9 * bdp && w_hi <= 1.1 * (bdp + ACCESS.buf),
        "the tunnel's edge {w_hi}, the access BDP {bdp}"
    );
    for (l, x) in [a, b].iter().enumerate() {
        let w_hi = edge_of(&run.lanes[l].ticks).unwrap_or(INF);
        assert!(w_hi >= 0.9 * x.c * x.r0, "lane {l}: edge {w_hi}");
    }
}

/// T3: T2 where lane 1's path falls to 120 Mbit/s at 30 s: its losses
/// are its path's (no second of them reads as shared), so the tunnel's
/// window stays, lane 0 gets most of what the access link leaves it, and lane 1
/// loses no more than about the budget (its senders' sawtooth on its own
/// FIFO: its law takes an edge where they lose more).
#[test]
fn one_bad_lane_takes_its_edge_alone() {
    let (a, b, c) = (path(370.0), path(250.0), path(120.0));
    let run = lanes_on_paths(
        |k, l| match (l, k) {
            (0, _) => a,
            (_, k) if k < 300 => b,
            _ => c,
        },
        Some(ACCESS),
        None,
        &[a.c * a.r0, b.c * b.r0],
        &[(1, 0, Some(CUBIC)), (1, 1, Some(CUBIC))],
        &[],
        600,
    );
    assert!(
        run.rows[300..].iter().all(|r| *r != Row::Shared),
        "a second of lane 1's losses read as shared"
    );
    let w0 = run.ticks[299].o.w;
    let low = run.ticks[300..].iter().map(|t| t.o.w).fold(INF, f64::min);
    assert!(low >= 0.9 * w0, "the tunnel's W {low} from {w0}");
    // 0.93 in the model: the tunnel's window, at the knee of the shared
    // link from before, is the sum of the lanes' mean in flight, and lane
    // 1's sawtooth takes lane 0's room at its peaks; the tunnel's probes
    // stall where lane 0 runs at its path then (a constant of §4.13).
    let share = run.share(0, 350, 600, a.c.min(ACCESS.c - c.c));
    assert!(share >= 0.9, "lane 0: {share}");
    let late = &run.lanes[1].ticks[350..];
    let lost: u64 = late.iter().map(|t| t.lost).sum();
    let sent: u64 = late.iter().map(|t| t.sent).sum();
    let p = float(lost) / float(sent);
    assert!(p <= 0.02, "lane 1 loses {p}");
    let share = run.share(1, 350, 600, c.c);
    assert!(share >= 0.9, "lane 1: {share} of its new path");
}

/// T4: a lane given a new port (a new path of 360 Mbit/s) at 20 s starts
/// from its trial's seed, not from the edge of its old path, and runs at
/// the new path within 5 s.
#[test]
fn a_rerolled_lane_starts_from_its_trial_not_its_old_seed() {
    let (a, b, d) = (path(370.0), path(250.0), path(360.0));
    let trial = d.c * d.r0;
    let run = lanes_on_paths(
        |k, l| match (l, k) {
            (0, _) => a,
            (_, k) if k < 200 => b,
            _ => d,
        },
        None,
        None,
        &[a.c * a.r0, b.c * b.r0],
        &[(1, 1, Some(CUBIC))],
        &[(200, 1, trial)],
        400,
    );
    let w_hi = run.lanes[1].ticks[199].o.w_hi.unwrap_or(INF);
    assert!(
        (w_hi - trial).abs() <= 0.05 * trial,
        "the new law's edge {w_hi}, the trial's {trial}"
    );
    let share = run.share(1, 250, 300, d.c);
    assert!(share >= 0.95, "lane 1 after the switch: {share}");
}

/// T5: one connection on one lane, the other idle, behind the access link
/// it does not fill: it runs as on a tunnel without lanes (its lane's law
/// is the law of its path), and the tunnel law sets no edge from it.
#[test]
fn one_connection_on_one_lane_runs_as_a_tunnel_without_lanes() {
    let (a, b) = (path(370.0), path(250.0));
    let run = lanes_on_paths(
        |_, l| if l == 0 { a } else { b },
        Some(ACCESS),
        None,
        &[a.c * a.r0, b.c * b.r0],
        &[(1, 0, Some(CUBIC))],
        &[],
        600,
    );
    let (_, alone) = transfers(|_| a, Some(a.c * a.r0), &[(1, Some(CUBIC))], 600, |_, _| 0);
    let (got, want) = (
        share_of(&run.lanes[0].ticks[200..], a.c),
        share_of(&alone[200..], a.c),
    );
    assert!((got - want).abs() <= 0.02, "{got} on a lane, {want} alone");
    let seed = run.ticks[0].o.w_hi.unwrap_or(0.0);
    assert!(
        run.ticks.iter().all(|t| t.o.w_hi.is_none_or(|w| w >= seed)),
        "the tunnel law took an edge"
    );
}

/// T6: the box's bbr on two lanes behind the access link: never two
/// probes of the tunnel at once, and each law still probes, its schedule
/// stretched by the others' turns to at most twice its interval per law
/// (the free class's 2.5 s to 15 s with a tunnel of two lanes).
#[test]
fn the_box_s_bbr_on_two_lanes_probes_on_one_schedule() {
    let (a, b) = (path(370.0), path(250.0));
    let run = lanes_on_paths(
        |_, l| if l == 0 { a } else { b },
        Some(ACCESS),
        Some(ACCESS.c * 0.025 + ACCESS.buf),
        &[a.c * a.r0, b.c * b.r0],
        &[(1, 0, Some(Senders::Bbr)), (1, 1, Some(Senders::Bbr))],
        &[],
        600,
    );
    let laws: Vec<&[Tick]> = std::iter::once(&run.ticks[..])
        .chain(run.lanes.iter().map(|x| &x.ticks[..]))
        .collect();
    let started = 50;
    for k in started..600 {
        let busy = laws
            .iter()
            .filter(|t| matches!(t[k].o.phase, Phase::Refill | Phase::Up) || t[k].o.knee_test)
            .count();
        assert!(busy <= 1, "{busy} laws probe at tick {k}");
    }
    for (i, t) in laws.iter().enumerate() {
        let refills: Vec<usize> = (started..600).filter(|&k| t[k].said("REFILL")).collect();
        assert!(refills.len() >= 2, "law {i}: probes at {refills:?}");
        // The laws take turns: a schedule stretches by the others' probes
        // and knee tests, to at most twice its interval per law.
        let interval = t[started..]
            .iter()
            .map(|x| x.o.interval)
            .fold(0.0, f64::max);
        let most = 2.0 * interval * float(laws.len() as u64) + 2.0;
        for g in refills.windows(2) {
            let gap = float((g[1] - g[0]) as u64) / 10.0;
            assert!(
                gap <= most,
                "law {i}: {gap} s between probes, interval {interval}"
            );
        }
    }
    assert!(
        run.holds
            .iter()
            .all(|h| h.iter().filter(|x| !**x).count() == 1)
    );
    let _ = run.law;
}

/// T7: a tunnel with one lane is a tunnel without lanes: the model with
/// one path and no access link is [`transfers`] tick for tick.
#[test]
fn lanes_one_is_today_s_law() {
    type Plan = Vec<(u32, Option<Senders>)>;
    let cases: [(Line, Option<f64>, Plan); 4] = [
        (LINE_145, None, vec![(1, Some(CUBIC))]),
        (LINE_DEEP, None, vec![(1, Some(CUBIC))]),
        (LINE_145, Some(400e3), vec![(1, Some(Senders::Bbr))]),
        (
            LINE_145,
            None,
            vec![(1, Some(CUBIC)), (150, None), (190, Some(Senders::Bbr))],
        ),
    ];
    for (i, (line, seed, plan)) in cases.iter().enumerate() {
        let (_, want) = transfers(|_| *line, *seed, plan, 400, |_, _| 0);
        let plan: Vec<(u32, usize, Option<Senders>)> =
            plan.iter().map(|(k, s)| (*k, 0, *s)).collect();
        let got = lanes_on_paths(|_, _| *line, None, *seed, &[], &plan, &[], 400);
        assert!(got.rows.is_empty() && got.lanes[0].law.is_none());
        for (k, (g, w)) in got.ticks.iter().zip(&want).enumerate() {
            assert!(
                g.o == w.o
                    && g.f == w.f
                    && g.delivered == w.delivered
                    && g.sent == w.sent
                    && g.lost == w.lost
                    && g.rtt == w.rtt,
                "case {i}, tick {k}: {:?} against {:?}",
                (g.f, g.delivered, g.lost, &g.o.events),
                (w.f, w.delivered, w.lost, &w.o.events)
            );
        }
        let _ = got.law;
    }
}

/// A law that stepped aside writes no window, and its W binds nothing. Its
/// W and its next probe are those it had when it stepped aside (MEASURE
/// schedules none): here a lane law whose senders came back after it
/// stepped aside, held by the tunnel's window at 0.98 x the lane's old W,
/// its next probe from before, long due. It read as bound, its probe the
/// first due: the lanes gave it the turn in every tick, and the tunnel
/// law, which acts, held its due probe and its knee tests for as long as
/// that lasted (and the other way round, a tunnel law aside held an
/// acting lane law). Now the acting law's probe starts once it is due,
/// whichever of the two comes first in the turns.
#[test]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn a_law_that_stepped_aside_holds_no_probe_of_a_law_that_acts() {
    let line = LINE_145;
    let bdp = line.c * line.r0;
    let (tunnel, ticks) = transfers(|_| line, None, &[(1, Some(CUBIC))], 300, |_, _| 0);
    assert_eq!(ticks.last().unwrap().o.phase, Phase::Cruise);
    for aside_first in [false, true] {
        let mut acting = tunnel.clone();
        acting.t_probe = acting.t + 8.0;
        let mut aside = lane_law(200e3, line.r0, 300);
        aside.p.aside_after = 5.0;
        aside.t_probe = 31.0;
        let (ia, ix) = if aside_first { (1, 0) } else { (0, 1) };
        let mut turns: Vec<Option<Turn>> = vec![None, None];
        let mut refill = None;
        for k in 301..=600_u32 {
            let t = f64::from(k) / 10.0;
            let hold = holds(&turns, t, u64::from(k));
            let f = acting.w.trunc();
            let delivered = (line.c * (f / bdp).min(1.0) * 0.1).trunc();
            let rtt = line.r0 + (f - bdp).max(0.0) / line.c;
            let o = acting.tick(&TickIn {
                t,
                dt: 0.1,
                delivered,
                inflight: f,
                inflight_pk: f,
                inflight_now: f,
                rtt_sum: rtt,
                rtt_cnt: 1,
                rtt_min: rtt,
                sent_segs: (delivered / MSS) as u64,
                retrans_ctl_abs: acting.retrans_abs,
                n_bulk: 1,
                at_allow: 1.0,
                hold: hold[ia],
                ..TickIn::default()
            });
            if o.events.iter().any(|e| e == "REFILL") {
                refill = Some(k);
                break;
            }
            turns[ia] = Some(Turn::of(&o));
            // The lane's senders: none until its law stepped aside, then
            // at 0.98 x its W, without a queue or loss.
            let on = !aside.act;
            let g = if on { (0.98 * aside.w).trunc() } else { 0.0 };
            let o = aside.tick(&TickIn {
                t,
                dt: 0.1,
                delivered: g * 0.1 / line.r0,
                inflight: g,
                inflight_pk: g,
                inflight_now: g,
                rtt_sum: if on { line.r0 } else { 0.0 },
                rtt_cnt: u64::from(on),
                rtt_min: if on { line.r0 } else { 0.0 },
                sent_segs: (g * 0.1 / line.r0 / MSS) as u64,
                hold: hold[ix],
                ..TickIn::default()
            });
            turns[ix] = Some(Turn::of(&o));
            assert!(
                k < 352 || (!o.act && o.t_probe < t),
                "{t:.1} s: {:?}",
                o.events
            );
        }
        let refill = refill.expect("the acting law's probe");
        assert!(
            f64::from(refill) / 10.0 <= 40.0,
            "its probe due at 38.0 s started at {:.1} s",
            f64::from(refill) / 10.0
        );
    }
}
