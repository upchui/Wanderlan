//! The watch over wanderlan's tables of nftables: what another program
//! changed in them (`nft flush ruleset`, a restart of `nftables.service`, a
//! rule deleted or put in) is as it was at once, not with the next look of
//! whoever wrote it. One watch for
//! the box, from the start of the daemon on ([`nft_watch`]); it tells those
//! who write the tables ([`Looks`]): the networks (`ip wanderlan`, the
//! breakouts), the lane relay after them, the breakout check in both modes
//! and the box interfaces. Each compares what is there and writes what is
//! missing.
//!
//! A program that flushes all the time is not raced: after a few looks they
//! come [`EVERY`] so often ([`Pace`]), and the status names it
//! ([`problem`]). One that flushes less often than that is answered at once
//! each time.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::debug;
use wanderlan_core::sys::nft_watch::{self, Changed, Heard};

/// The least wait between two looks: what a program does in several
/// transactions gets few of them.
const GAP: Duration = Duration::from_millis(250);
/// How often a look is made for a program that never stops, and how many are
/// made at once before that (one more for each [`EVERY`] without a look).
const EVERY: Duration = Duration::from_secs(5);
const AT_ONCE: u32 = 6;
/// The tables are looked at this often without a watch.
const UNWATCHED: Duration = Duration::from_secs(30);
/// After this long without a change of another program the next is the first
/// again, for the log and the status.
const QUIET: Duration = Duration::from_secs(60);
/// This many looks in a row for a program that changes something: it
/// does so again and again.
const AGAIN: u32 = 5;
/// The wait until a watch that ended, or could not begin, is tried again.
const RESTART: Duration = Duration::from_secs(10);

/// When the tables are looked at after a change.
#[derive(Debug, Default)]
struct Pace {
    last: Option<Instant>,
    /// When all looks at once are to be had again: each one made puts it
    /// off by [`EVERY`].
    full: Option<Instant>,
    due: Option<Instant>,
}

impl Pace {
    /// Something changed: a look at once, or as soon as there may be one.
    fn heard(&mut self, now: Instant) {
        if self.due.is_some() {
            return;
        }
        let gap = self.last.map_or(now, |last| last + GAP);
        // (One is left while `full` is less than all but one away.)
        let left = self
            .full
            .and_then(|full| full.checked_sub(EVERY * (AT_ONCE - 1)))
            .unwrap_or(now);
        self.due = Some(now.max(gap).max(left));
    }

    /// True where a look is due at `now`: it is made.
    fn fire(&mut self, now: Instant) -> bool {
        if self.due.is_none_or(|due| now < due) {
            return false;
        }
        self.due = None;
        self.last = Some(now);
        self.full = Some(self.full.map_or(now, |full| full.max(now)) + EVERY);
        true
    }
}

/// What a program changes and how often, for the log and the status.
#[derive(Debug, Default)]
struct Meddler {
    /// What it changed since the last look.
    new: Option<Changed>,
    /// The looks in a row that something was changed before, and the last.
    looks: u32,
    last: Option<Instant>,
    /// What the status says while it goes on.
    problem: Option<String>,
}

impl Meddler {
    fn changed(&mut self, changed: Changed) {
        match &mut self.new {
            Some(new) => new.tables.extend(changed.tables),
            None => self.new = Some(changed),
        }
    }

    /// A look at `now`: whether something was changed before it, and what the
    /// log says of it (the first of a row only).
    fn look(&mut self, now: Instant) -> (bool, Option<String>) {
        let Some(changed) = self.new.take() else {
            return (false, None);
        };
        if !self.lately(now) {
            (self.looks, self.problem) = (0, None);
        }
        self.looks += 1;
        self.last = Some(now);
        let by = changed.by.map(|by| format!(" ({by})")).unwrap_or_default();
        let tables = names(&changed.tables);
        // (The same text while it goes on: a new one is a new event.)
        if self.looks >= AGAIN && self.problem.is_none() {
            self.problem = Some(format!(
                "another program{by} changes the rules of wanderlan in nftables again and again ({tables}); they come back up to {} s late",
                EVERY.as_secs()
            ));
        }
        let said = (self.looks == 1).then(|| {
            format!(
                "Another program changed the firewall{by}: {tables} {} rules again",
                if changed.tables.len() == 1 {
                    "has its"
                } else {
                    "have their"
                }
            )
        });
        (true, said)
    }

    /// Something was changed a short while ago.
    fn lately(&self, now: Instant) -> bool {
        self.last
            .is_some_and(|last| now.saturating_duration_since(last) < QUIET)
    }
}

/// The tables for a sentence.
fn names(tables: &BTreeSet<&'static str>) -> String {
    let names: Vec<&str> = tables.iter().copied().collect();
    let plural = if names.len() == 1 { "" } else { "s" };
    format!("the table{plural} {}", names.join(", "))
}

static MEDDLER: Mutex<Meddler> = Mutex::new(Meddler {
    new: None,
    looks: 0,
    last: None,
    problem: None,
});

fn meddler() -> std::sync::MutexGuard<'static, Meddler> {
    MEDDLER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The program that changes wanderlan's rules again and again, while it
/// does, for the status.
pub fn problem() -> Option<String> {
    let meddler = meddler();
    meddler
        .problem
        .clone()
        .filter(|_| meddler.lately(Instant::now()))
}

/// The looks so far: how many, the last one after something was changed, and
/// what was said last (with the look it was said at).
#[derive(Debug, Clone, Default)]
struct Told {
    looks: u64,
    changed: u64,
    said: (u64, Arc<str>),
}

static TOLD: LazyLock<watch::Sender<Told>> = LazyLock::new(|| watch::Sender::new(Told::default()));

/// A look that is due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// Another program changed the tables: what is there may lack rules, or
    /// have others, though its table is there. (Else changes were lost.)
    pub changed: bool,
    /// What the log says of it, once for each time.
    pub said: Option<Arc<str>>,
}

/// Tells one who writes tables when to look at them.
pub struct Looks {
    told: watch::Receiver<Told>,
    seen: Told,
}

/// Every look from now on.
pub fn looks() -> Looks {
    Looks::of(&TOLD)
}

impl Looks {
    fn of(told: &watch::Sender<Told>) -> Self {
        let told = told.subscribe();
        let seen = told.borrow().clone();
        Self { told, seen }
    }

    /// Waits for the next look (several that came meanwhile are one).
    pub async fn next(&mut self) -> Look {
        if self.told.changed().await.is_err() {
            // (Its sender never goes.)
            std::future::pending::<()>().await;
        }
        let now = self.told.borrow_and_update().clone();
        let before = std::mem::replace(&mut self.seen, now);
        let said = (self.seen.said.0 != before.said.0).then(|| Arc::clone(&self.seen.said.1));
        Look {
            changed: self.seen.changed != before.changed,
            said,
        }
    }
}

/// Starts the watch of the box. Where it cannot run, the looks of those who
/// write the tables do the rest; it is tried again. It never ends.
pub fn spawn() -> JoinHandle<()> {
    let (tell, heard) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        tokio::join!(listen(tell), look(heard));
    })
}

/// Hears the changes, for ever.
async fn listen(tell: mpsc::UnboundedSender<Heard>) {
    // The start needs no look: nothing is written yet.
    let mut first = true;
    loop {
        let begins = AtomicBool::new(true);
        let ended = nft_watch::watch(|what| {
            if !(begins.swap(false, Ordering::Relaxed) && first) {
                let _ = tell.send(what);
            }
        })
        .await;
        first = false;
        if let Err(e) = ended {
            debug!(
                "{e}; rules another program changes are as they were within {} s",
                UNWATCHED.as_secs()
            );
        }
        tokio::time::sleep(RESTART).await;
    }
}

/// Tells of the looks that are due, while changes may be heard.
async fn look(mut heard: mpsc::UnboundedReceiver<Heard>) {
    let mut pace = Pace::default();
    loop {
        let due = pace.due;
        tokio::select! {
            what = heard.recv() => match what {
                Some(what) => {
                    if let Heard::Changed(changed) = what {
                        meddler().changed(changed);
                    }
                    pace.heard(Instant::now());
                }
                None => return,
            },
            () = sleep_until(due) => {}
        }
        let now = Instant::now();
        if pace.fire(now) {
            let (changed, said) = meddler().look(now);
            tell_all(&TOLD, changed, said);
        }
    }
}

/// Tells everybody of a look.
fn tell_all(told: &watch::Sender<Told>, changed: bool, said: Option<String>) {
    told.send_modify(|t| {
        t.looks += 1;
        if changed {
            t.changed = t.looks;
        }
        if let Some(said) = said {
            t.said = (t.looks, said.into());
        }
    });
}

/// Waits until `at`, or forever.
async fn sleep_until(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(table: &'static str) -> Changed {
        Changed {
            tables: [table].into(),
            by: Some("nft".into()),
        }
    }

    /// The looks (in ms) where something changes every `every` ms for ten
    /// minutes.
    fn looks_of(pace: &mut Pace, start: Instant, every: u64) -> Vec<u64> {
        let mut looks = Vec::new();
        for ms in 0..600_000 {
            let now = start + Duration::from_millis(ms);
            if ms % every == 0 {
                pace.heard(now);
            }
            if pace.fire(now) {
                looks.push(ms);
            }
        }
        looks
    }

    #[test]
    fn a_program_that_flushes_all_the_time_is_not_raced() {
        let start = Instant::now();
        let mut pace = Pace::default();
        assert!(!pace.fire(start), "nothing heard");
        let looks = looks_of(&mut pace, start, 50);
        assert_eq!(
            looks[..9],
            [0, 250, 500, 750, 1000, 1250, 5000, 10_000, 15_000]
        );
        assert!(looks.len() < 130, "{}", looks.len());
        // After a quiet while the next one is answered at once again.
        let later = start + Duration::from_secs(640);
        pace.heard(later);
        assert!(pace.fire(later));
        pace.heard(later);
        assert!(!pace.fire(later));
        assert!(pace.fire(later + GAP));
    }

    /// (With waits that only grow, a program that flushes every 20 s would
    /// leave the box without its rules most of the time.)
    #[test]
    fn a_program_that_flushes_now_and_then_is_answered_at_once_each_time() {
        for every in [5000, 20_000, 61_000] {
            let looks = looks_of(&mut Pace::default(), Instant::now(), every);
            assert!(looks.iter().all(|ms| ms % every == 0), "{looks:?}");
            assert_eq!(
                looks.len(),
                usize::try_from(600_000_u64.div_ceil(every)).unwrap()
            );
        }
    }

    #[test]
    fn who_changes_rules_is_named_once_and_in_the_status_while_it_goes_on() {
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut meddler = Meddler::default();
        assert_eq!(meddler.look(start), (false, None), "changes lost");
        meddler.changed(changed("wanderlan"));
        meddler.changed(changed("wanderlan-box"));
        let (was, said) = meddler.look(start);
        assert!(was);
        assert_eq!(
            said.as_deref(),
            Some(
                "Another program changed the firewall (nft): the tables wanderlan, wanderlan-box have their rules again"
            )
        );
        for n in 1..u64::from(AGAIN) {
            assert_eq!(meddler.problem, None);
            meddler.changed(changed("wanderlan"));
            assert_eq!(meddler.look(at(n)), (true, None));
        }
        let problem = meddler.problem.clone().unwrap();
        assert!(problem.contains("(nft)") && problem.contains("the table wanderlan)"));
        meddler.changed(changed("wanderlan-box"));
        meddler.look(at(30));
        assert_eq!(meddler.problem, Some(problem), "one text while it goes on");
        assert!(meddler.lately(at(89)) && !meddler.lately(at(90)));
        // Later it is the first again.
        meddler.changed(changed("wanderlan"));
        assert!(meddler.look(at(200)).1.is_some());
        assert_eq!(meddler.problem, None);
    }

    /// Whoever was busy during several looks hears of one, with what all of
    /// them had.
    #[tokio::test]
    async fn looks_that_come_together_are_one() {
        let sender = watch::Sender::new(Told::default());
        let mut looks = Looks::of(&sender);
        tell_all(&sender, true, Some("said".into()));
        tell_all(&sender, false, None);
        let both = looks.next().await;
        assert!(both.changed);
        assert_eq!(both.said.as_deref(), Some("said"));
        tell_all(&sender, false, None);
        assert_eq!(
            looks.next().await,
            Look {
                changed: false,
                said: None
            }
        );
        let none = tokio::time::timeout(Duration::from_millis(20), looks.next());
        assert!(none.await.is_err());
        // One who begins later hears nothing of what was before.
        let mut late = Looks::of(&sender);
        let none = tokio::time::timeout(Duration::from_millis(20), late.next());
        assert!(none.await.is_err());
    }
}
