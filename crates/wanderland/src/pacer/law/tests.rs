//! The port against the prototype. `law3.py` ran on models of a line (a
//! FIFO with a buffer, a device's CUBIC or the box's own bbr, the BPF cut
//! emulated as in its own smoke run, a little noise) and recorded what it
//! was given and what it decided, tick by tick: `fixtures/*.json`. The
//! inputs are short decimals, so the port is given the very same doubles;
//! the random numbers of the probe schedule come from the same xorshift.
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

use serde_json::Value;

use super::*;

/// The params of the record (the daemon's, with its overrides).
fn params(overrides: &Value) -> Params {
    let mut p = Params::default();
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
