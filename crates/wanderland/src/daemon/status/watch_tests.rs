//! Controlled instants for the two callers of the same WireGuard watch.

use super::WatchAt;
use std::time::Duration;
use tokio::time::Instant;

const PERIOD: Duration = Duration::from_secs(1);
const STEP: Duration = Duration::from_nanos(1);

#[test]
fn early_calls_keep_the_original_deadline() {
    let start = Instant::now();
    let due = start + PERIOD;
    let mut watch = WatchAt::lanes(start, start, true, true);
    assert_eq!(watch.wake(), None);
    for now in [start + PERIOD / 2, due - STEP] {
        assert!(!watch.enter(now, false));
        assert_eq!(watch.wake(), Some(due));
    }
    assert!(!watch.enter(due - STEP, true));
    assert_eq!(watch.wake(), Some(due));
    assert!(watch.enter(due, true));
    assert_eq!(watch.wake(), None);
    assert!(!watch.enter(due, false));
}

#[test]
fn a_timer_cannot_start_an_unarmed_round() {
    let start = Instant::now();
    let mut watch = WatchAt::lanes(start, start, true, true);
    assert!(!watch.enter(start, true));
    assert_eq!(watch.wake(), None);
    assert!(!watch.enter(start + PERIOD, true));
    assert!(watch.enter(start + PERIOD, false));
    assert_eq!(watch.wake(), None);
}

#[test]
fn either_late_caller_can_win_only_once() {
    let start = Instant::now();
    let late = start + PERIOD * 3;
    for timer in [true, false] {
        let mut watch = WatchAt::lanes(start, start, true, true);
        assert!(!watch.enter(start + PERIOD - STEP, false));
        assert!(watch.enter(late, timer));
        assert!(!watch.enter(late, !timer));
        assert_eq!(watch.wake(), None);

        // The successful round sets a new deadline from the actual gate.
        watch = WatchAt::lanes(late, late + STEP, true, true);
        assert!(!watch.enter(late + STEP, !timer));
        assert_eq!(watch.wake(), timer.then_some(late + PERIOD));
        assert!(watch.enter(late + PERIOD, timer));
        assert_eq!(watch.wake(), None);
    }
}

#[test]
fn a_failed_read_keeps_the_regular_backoff() {
    let start = Instant::now();
    let gate = start + PERIOD + STEP;
    let retry = gate + Duration::from_secs(5);
    let mut watch = WatchAt::lanes(start, start, true, true);
    assert!(!watch.enter(start, false));
    assert!(watch.enter(gate, true));
    // On a link or base read error the caller returns without rescheduling.
    assert_eq!(watch, WatchAt::Regular(retry));
    assert!(!watch.enter(retry - STEP, false));
    assert_eq!(watch.wake(), None);
    assert!(!watch.enter(retry, true));
    assert!(watch.enter(retry, false));
}

#[test]
fn fixed_mixed_and_incomplete_batches_never_arm() {
    let start = Instant::now();
    let observed = start + PERIOD - STEP;
    for (any_auto, defer) in [(false, false), (false, true), (true, false)] {
        let mut watch = WatchAt::lanes(start, observed, any_auto, defer);
        let due = if any_auto {
            observed + PERIOD / 2
        } else {
            start + PERIOD
        };
        assert_eq!(watch, WatchAt::Regular(due));
        assert!(!watch.enter(due - STEP, false));
        assert_eq!(watch.wake(), None);
        assert!(!watch.enter(due, true));
        assert!(watch.enter(due, false));
    }
}

#[test]
fn slow_reads_preserve_half_a_period_after_observation() {
    let start = Instant::now();
    let half = PERIOD / 2;
    for (elapsed, wait) in [
        (half - STEP, PERIOD),
        (half, PERIOD),
        (half + STEP, PERIOD + STEP),
        (PERIOD - STEP, PERIOD + half - STEP),
        (PERIOD * 2, PERIOD * 2 + half),
    ] {
        let mut watch = WatchAt::lanes(start, start + elapsed, true, true);
        let due = start + wait;
        assert!(!watch.enter(due - STEP, false));
        assert_eq!(watch.wake(), Some(due));
        assert!(watch.enter(due, true));
        assert_eq!(watch.wake(), None);
    }
}
