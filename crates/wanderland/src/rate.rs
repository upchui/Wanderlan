//! Token buckets for what anyone may ask of this daemon before it proves
//! who it is: per network of the source ([`crate::net::source_prefix`]),
//! per peer, and for all together. A bucket holds what its rate gives in
//! its period and fills at that rate; a table of them is bounded, and a
//! full one gives up buckets (those that filled up again first, which know
//! nothing a new one would not, else those unused longest), several at a
//! time so that the next new ones cost no pass over the table.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::net::{Prefix, source_prefix};

/// So many per period: what a bucket holds, and how fast it fills.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub n: u32,
    pub per: Duration,
}

impl Rate {
    pub const fn per_second(n: u32) -> Self {
        Self {
            n,
            per: Duration::from_secs(1),
        }
    }

    pub const fn per_minute(n: u32) -> Self {
        Self {
            n,
            per: Duration::from_secs(60),
        }
    }
}

/// One bucket: its tokens when it was last looked at.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn full(rate: Rate, now: Instant) -> Self {
        Self {
            tokens: f64::from(rate.n),
            at: now,
        }
    }

    /// Its tokens at `now`.
    fn level(&self, rate: Rate, now: Instant) -> f64 {
        let filled = now.saturating_duration_since(self.at).as_secs_f64() / rate.per.as_secs_f64()
            * f64::from(rate.n);
        (self.tokens + filled).min(f64::from(rate.n))
    }

    /// Sets its tokens at `now`; a time before the last one counts as that
    /// one (the bucket never goes back).
    fn set(&mut self, tokens: f64, now: Instant) {
        self.tokens = tokens;
        self.at = self.at.max(now);
    }
}

/// Buckets by key, at most `max` of them, all at one rate.
#[derive(Debug)]
pub struct Buckets<K> {
    rate: Rate,
    max: usize,
    map: HashMap<K, Bucket>,
}

impl<K: Hash + Eq + Copy> Buckets<K> {
    pub fn new(rate: Rate, max: usize) -> Self {
        Self {
            rate,
            max,
            map: HashMap::new(),
        }
    }

    /// Whether `key` has a token at `now` (none is taken).
    pub fn has(&self, key: &K, now: Instant) -> bool {
        self.map
            .get(key)
            .is_none_or(|b| b.level(self.rate, now) >= 1.0)
    }

    /// Takes a token of `key`: false where it has none.
    pub fn take(&mut self, key: K, now: Instant) -> bool {
        if !self.map.contains_key(&key) {
            self.make_room(now);
        }
        let rate = self.rate;
        let bucket = self
            .map
            .entry(key)
            .or_insert_with(|| Bucket::full(rate, now));
        let level = bucket.level(rate, now);
        if level < 1.0 {
            return false;
        }
        bucket.set(level - 1.0, now);
        true
    }

    /// Gives a token of `key` back (one taken for what turned out not to
    /// count).
    pub fn give_back(&mut self, key: K, now: Instant) {
        let rate = self.rate;
        if let Some(bucket) = self.map.get_mut(&key) {
            let level = (bucket.level(rate, now) + 1.0).min(f64::from(rate.n));
            bucket.set(level, now);
        }
    }

    /// Room for one more bucket, and for an eighth of the table more: a
    /// pass over all of them comes at most once in that many new ones (else
    /// anyone who sends from ever new sources would have each of its
    /// packets pay for one). Those full again go first, then those unused
    /// longest.
    fn make_room(&mut self, now: Instant) {
        if self.map.len() < self.max {
            return;
        }
        let rate = self.rate;
        let full = f64::from(rate.n);
        self.map.retain(|_, b| b.level(rate, now) < full);
        let room = (self.max / 8).max(1);
        let over = (self.map.len() + room).saturating_sub(self.max);
        if over == 0 {
            return;
        }
        let mut ats: Vec<Instant> = self.map.values().map(|b| b.at).collect();
        let (_, &mut cut, _) = ats.select_nth_unstable(over - 1);
        // Those before the cut, then of those at it as many as are missing.
        self.map.retain(|_, b| b.at >= cut);
        let mut left = (self.map.len() + room).saturating_sub(self.max);
        self.map.retain(|_, b| {
            if left > 0 && b.at == cut {
                left -= 1;
                return false;
            }
            true
        });
    }
}

/// Limits per network of the source address, at one or more prefixes
/// (each a table of [`Buckets`]), and for all together: a token counts
/// only where every one of them has one.
#[derive(Debug)]
pub struct SourceLimits {
    levels: Vec<(Prefix, Buckets<IpAddr>)>,
    all: Option<(Rate, Bucket)>,
}

impl SourceLimits {
    /// At most `max` networks per prefix are kept.
    pub fn new(levels: &[(Prefix, Rate)], all: Option<Rate>, max: usize) -> Self {
        let now = Instant::now();
        Self {
            levels: levels
                .iter()
                .map(|(prefix, rate)| (*prefix, Buckets::new(*rate, max)))
                .collect(),
            all: all.map(|rate| (rate, Bucket::full(rate, now))),
        }
    }

    /// Whether something from `from` may come at `now` (nothing taken).
    pub fn allows(&self, from: IpAddr, now: Instant) -> bool {
        self.all
            .as_ref()
            .is_none_or(|(rate, b)| b.level(*rate, now) >= 1.0)
            && self
                .levels
                .iter()
                .all(|(prefix, b)| b.has(&source_prefix(from, *prefix), now))
    }

    /// Takes a token for something from `from` at `now` from every bucket
    /// it counts in: false (none taken) where one has none.
    pub fn take(&mut self, from: IpAddr, now: Instant) -> bool {
        if !self.allows(from, now) {
            return false;
        }
        if let Some((rate, bucket)) = &mut self.all {
            let level = bucket.level(*rate, now);
            bucket.set(level - 1.0, now);
        }
        for (prefix, buckets) in &mut self.levels {
            buckets.take(source_prefix(from, *prefix), now);
        }
        true
    }

    /// Gives the tokens taken for something from `from` back.
    pub fn give_back(&mut self, from: IpAddr, now: Instant) {
        if let Some((rate, bucket)) = &mut self.all {
            let level = (bucket.level(*rate, now) + 1.0).min(f64::from(rate.n));
            bucket.set(level, now);
        }
        for (prefix, buckets) in &mut self.levels {
            buckets.give_back(source_prefix(from, *prefix), now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bucket_holds_its_rate_and_fills_at_it() {
        let mut b = Buckets::new(Rate::per_second(4), 16);
        let t0 = Instant::now();
        assert_eq!((0..6).filter(|_| b.take(1u8, t0)).count(), 4);
        assert!(!b.has(&1, t0));
        assert!(b.take(1, t0 + Duration::from_millis(250)));
        assert!(!b.take(1, t0 + Duration::from_millis(260)));
        // Another key has its own.
        assert!(b.take(2, t0));
        // Never more than it holds.
        let later = t0 + Duration::from_secs(60);
        assert_eq!((0..10).filter(|_| b.take(1, later)).count(), 4);
    }

    #[test]
    fn an_older_time_never_moves_a_bucket_back() {
        let mut b = Buckets::new(Rate::per_second(4), 16);
        let t0 = Instant::now();
        let later = t0 + Duration::from_secs(1);
        assert_eq!((0..3).filter(|_| b.take(1u8, later)).count(), 3);
        // A caller with an older time takes what is there, and the bucket
        // fills on from the later one.
        assert!(b.take(1, t0));
        assert!(!b.take(1, later + Duration::from_millis(100)));
        assert!(b.take(1, later + Duration::from_millis(260)));
    }

    /// A full table makes room for several new buckets at once (those
    /// unused longest go): the next ones cost no pass over all of them.
    #[test]
    fn a_full_table_makes_room_for_several_at_once() {
        let mut b = Buckets::new(Rate::per_minute(5), 64);
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        for key in 0..64u32 {
            assert!(b.take(key, at(u64::from(key))));
        }
        assert!(b.take(100, at(100)));
        assert_eq!(b.map.len(), 64 - 64 / 8 + 1);
        assert!((0..8).all(|key| !b.map.contains_key(&key)));
        assert!(b.map.contains_key(&8));
        // Room for the next ones without a pass.
        for key in 101..108 {
            assert!(b.take(key, at(101)));
        }
        assert_eq!(b.map.len(), 64);
    }

    #[test]
    fn a_full_table_gives_up_one_bucket_at_a_time() {
        let mut b = Buckets::new(Rate::per_second(5), 3);
        let t0 = Instant::now();
        let at = |ms| t0 + Duration::from_millis(ms);
        for (key, ms) in [(1u8, 0), (2, 10), (3, 20)] {
            assert!(b.take(key, at(ms)));
        }
        // The one unused longest goes; the others keep what they took.
        assert!(b.take(4, at(30)));
        assert_eq!(b.map.len(), 3);
        assert!(!b.map.contains_key(&1));
        // One full again goes first.
        assert!(b.take(5, at(215)));
        assert!(!b.map.contains_key(&2));
        assert!(b.map.contains_key(&3) && b.map.contains_key(&4));
    }

    #[test]
    fn limits_per_network_count_at_every_prefix_and_for_all() {
        let mut limits = SourceLimits::new(
            &[
                (Prefix::HOST, Rate::per_second(5)),
                (Prefix::SITE, Rate::per_second(20)),
            ],
            Some(Rate::per_second(30)),
            4096,
        );
        let t0 = Instant::now();
        // 5 per /64, from any of its addresses.
        let from = |net: u16, host: u16| IpAddr::from([0x2001, 0xdb8, 1, net, 0, 0, 0, host]);
        assert_eq!((0..8).filter(|i| limits.take(from(1, *i), t0)).count(), 5);
        // 20 per /48.
        let site = (2..10)
            .flat_map(|net| (0..5).map(move |host| (net, host)))
            .filter(|(net, host)| limits.take(from(*net, *host), t0))
            .count();
        assert_eq!(site, 15);
        // 30 in all.
        let others = (0..20u8)
            .filter(|d| limits.take(IpAddr::from([198, 51, 100, *d]), t0))
            .count();
        assert_eq!(others, 10);
        assert!(!limits.allows(IpAddr::from([203, 0, 113, 1]), t0));
    }

    #[test]
    fn a_token_given_back_counts_again_everywhere() {
        let mut limits = SourceLimits::new(
            &[
                (Prefix::HOST, Rate::per_minute(5)),
                (Prefix::SITE, Rate::per_minute(20)),
            ],
            Some(Rate::per_minute(5)),
            4096,
        );
        let t0 = Instant::now();
        let from = IpAddr::from([0x2001, 0xdb8, 1, 1, 0, 0, 0, 1]);
        assert_eq!((0..8).filter(|_| limits.take(from, t0)).count(), 5);
        limits.give_back(from, t0);
        assert!(limits.take(from, t0));
        assert!(!limits.allows(from, t0));
        // A minute later, all of them again, and never more.
        let later = t0 + Duration::from_secs(60);
        limits.give_back(from, later);
        assert_eq!((0..8).filter(|_| limits.take(from, later)).count(), 5);
    }
}
