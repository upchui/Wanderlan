//! Loop detection from bridge FDB updates.
//!
//! Split horizon makes the network itself loop-free, but a loop can still
//! form outside wanderlan's control, e.g. when the LANs of two sites are also
//! connected by another path. The symptom is a MAC address that keeps moving
//! between the trunk and a tunnel, or between two tunnels. [`LoopGuard`]
//! counts such moves per MAC/VLAN within a time window. One address that
//! moves again and again while the others stay put is most likely the same
//! MAC address at two sites (a cloned VM or container, two devices with the
//! same fixed address): a [`Finding::Suspect`], only a warning. In a loop
//! every address that sends a broadcast moves, and the frames that go round
//! add up: several addresses moving at once, or far more moves than a
//! network makes, are a [`Finding::Loop`].

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// Default observation window.
pub const WINDOW: Duration = Duration::from_secs(10);
/// Default number of moves of one address within the window that makes it
/// a suspect. A device roaming between sites moves its address a few times;
/// a loop or the same address at two sites moves it far more often.
pub const THRESHOLD: usize = 20;
/// Moves of one address within the window that count it as flapping for
/// [`LOOP_MACS`] (at most the threshold): more than a device that roams
/// between sites makes.
pub const LOOP_MOVES: usize = 5;
/// Addresses flapping at once (each at least [`LOOP_MOVES`] moves within
/// the window) that make a loop: in a loop every address that sends a
/// broadcast flaps within seconds, the same MAC address at two sites is one
/// address.
pub const LOOP_MACS: usize = 3;
/// Moves of all addresses of a bridge within the window that make a loop
/// (a storm), also of a single address: 100 a second on average, where a
/// network without a loop makes a few a minute and a broadcast that goes
/// round makes dozens a second, more with each further broadcast.
pub const STORM: usize = 1000;
/// The broadcast and multicast frames per second that must come in through
/// the port a loop is found at for the daemon to shut it down, where
/// nothing else is set ([`crate::config::LoopLimit`]; counted by
/// its program, [`crate::sys::hook::Count::Flood`]): a loop sends them round
/// as fast as its slowest link takes them, thousands a second even over a
/// tunnel of a few Mbit/s, where a LAN without one sends tens. Addresses
/// that move without such a storm (forged ones move like that too) only
/// give a warning.
pub const STORM_RATE: u64 = 1000;
/// After a loop was found, further findings are suppressed for this long so
/// that the remaining frames of the loop do not shut down more ports.
pub const HOLD_OFF: Duration = Duration::from_secs(30);
/// Where too few broadcasts came in through the port of a loop to shut it
/// down, it is looked at again after this long ([`LoopGuard::look_again`]):
/// a loop that only begins has few frames going round, and more with each
/// further broadcast.
pub const LOOK_AGAIN: Duration = Duration::from_secs(3);
/// A suspect address is reported again at most this often.
pub const SUSPECT_HOLD_OFF: Duration = Duration::from_secs(600);
/// An address not learned anew for this long is forgotten: the deletions
/// from the FDB that forget it ([`LoopGuard::forget`]) can be lost (a full
/// channel), and the tracks would only grow.
const IDLE: Duration = Duration::from_secs(600);
/// How often the idle addresses are looked for.
const PRUNE_EVERY: Duration = Duration::from_secs(60);
/// The most addresses tracked per bridge: a flood of new (forged) source
/// addresses would else grow the tracks without end. When it is reached,
/// the eighth seen longest ago goes (an address of a loop is seen all the
/// time); the count of the moves of all addresses ([`STORM`]) stays as it
/// was.
pub const MAX_TRACKS: usize = 1 << 16;

/// One observed move of a MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Move {
    /// When it happened.
    pub at: Instant,
    /// Port index the address was learned on before.
    pub from: u32,
    /// Port index it is learned on now.
    pub to: u32,
}

/// An address that moved too often.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopDetected {
    /// The flapping MAC address.
    pub mac: [u8; 6],
    /// Its VLAN.
    pub vlan: Option<u16>,
    /// Its last moves within the window, oldest first (at most the
    /// threshold).
    pub moves: Vec<Move>,
    /// The addresses of the bridge that flapped within the window (at
    /// least [`LOOP_MOVES`] moves each), this one included.
    pub flapping: usize,
    /// The moves of all addresses of the bridge within the window (at most
    /// [`STORM`]).
    pub total: usize,
}

/// What the guard found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// One address moved the threshold times within the window, with fewer
    /// than [`LOOP_MACS`] flapping: most likely the same MAC address at two
    /// sites. Only a warning, at most once per [`SUSPECT_HOLD_OFF`] per
    /// address.
    Suspect(LoopDetected),
    /// [`LOOP_MACS`] addresses flapped at once, or [`STORM`] moves: a loop.
    /// Its port is shut down.
    Loop(LoopDetected),
}

#[derive(Debug)]
struct Track {
    port: u32,
    /// The last moves (at most the threshold).
    moves: VecDeque<Move>,
    /// When it was learned last.
    seen: Instant,
}

/// An address in a VLAN.
type Key = ([u8; 6], Option<u16>);

/// Detects MAC flapping that involves tunnel ports.
#[derive(Debug)]
pub struct LoopGuard {
    window: Duration,
    threshold: usize,
    /// [`LOOP_MOVES`], at most the threshold.
    loop_moves: usize,
    macs: HashMap<Key, Track>,
    /// The addresses that flapped, with the oldest of their last
    /// [`LOOP_MOVES`] moves: they count while it is within the window.
    flapping: HashMap<Key, Instant>,
    /// When the counted moves of all addresses happened (at most
    /// [`STORM`]).
    recent: VecDeque<Instant>,
    /// The suspects reported, until when they are not reported again.
    warned: HashMap<Key, Instant>,
    quiet_until: Option<Instant>,
    /// When the idle addresses were last looked for.
    pruned_at: Option<Instant>,
}

impl Default for LoopGuard {
    fn default() -> Self {
        Self::new(WINDOW, THRESHOLD)
    }
}

impl LoopGuard {
    /// Creates a guard with the given window and threshold.
    pub fn new(window: Duration, threshold: usize) -> Self {
        let threshold = threshold.max(1);
        Self {
            window,
            threshold,
            loop_moves: LOOP_MOVES.min(threshold),
            macs: HashMap::new(),
            flapping: HashMap::new(),
            recent: VecDeque::new(),
            warned: HashMap::new(),
            quiet_until: None,
            pruned_at: None,
        }
    }

    /// Records that `mac` in `vlan` is now learned on `port`. `is_tunnel`
    /// tells whether a port is a tunnel; moves count if at least one
    /// of the two ports is a tunnel (trunk to tunnel, tunnel to tunnel).
    /// Returns what the move makes of it, if anything. Addresses not learned
    /// for a while are forgotten here.
    pub fn learned(
        &mut self,
        now: Instant,
        mac: [u8; 6],
        vlan: Option<u16>,
        port: u32,
        is_tunnel: impl Fn(u32) -> bool,
    ) -> Option<Finding> {
        let window = self.window;
        if self
            .pruned_at
            .is_none_or(|at| now.duration_since(at) >= PRUNE_EVERY)
        {
            self.pruned_at = Some(now);
            self.macs
                .retain(|_, track| now.duration_since(track.seen) < IDLE);
            self.warned.retain(|_, until| now < *until);
            self.flapping
                .retain(|_, at| now.duration_since(*at) <= window);
        }
        let key = (mac, vlan);
        if self.macs.len() >= MAX_TRACKS && !self.macs.contains_key(&key) {
            self.evict_oldest();
        }
        let track = self.macs.entry(key).or_insert(Track {
            port,
            moves: VecDeque::new(),
            seen: now,
        });
        track.seen = now;
        while track
            .moves
            .front()
            .is_some_and(|m| now.duration_since(m.at) > window)
        {
            track.moves.pop_front();
        }
        if track.port == port {
            return None;
        }
        let from = track.port;
        track.port = port;
        if !(is_tunnel(from) || is_tunnel(port)) {
            return None;
        }
        track.moves.push_back(Move {
            at: now,
            from,
            to: port,
        });
        // Only the last moves decide (also in a storm).
        while track.moves.len() > self.threshold {
            track.moves.pop_front();
        }
        while self
            .recent
            .front()
            .is_some_and(|at| now.duration_since(*at) > window)
            || self.recent.len() >= STORM
        {
            self.recent.pop_front();
        }
        self.recent.push_back(now);
        let flaps = track.moves.len() >= self.loop_moves;
        if flaps {
            self.flapping
                .insert(key, track.moves[track.moves.len() - self.loop_moves].at);
        }
        if self.quiet_until.is_some_and(|q| now < q) {
            return None;
        }
        let flapping = self
            .flapping
            .values()
            .filter(|at| now.duration_since(**at) <= window)
            .count();
        let total = self.recent.len();
        if (flaps && flapping >= LOOP_MACS) || total >= STORM {
            let moves: Vec<Move> = track.moves.drain(..).collect();
            self.recent.clear();
            self.quiet_until = Some(now + HOLD_OFF);
            return Some(Finding::Loop(LoopDetected {
                mac,
                vlan,
                moves,
                flapping,
                total,
            }));
        }
        if track.moves.len() < self.threshold
            || self.warned.get(&key).is_some_and(|until| now < *until)
        {
            return None;
        }
        self.warned.insert(key, now + SUSPECT_HOLD_OFF);
        Some(Finding::Suspect(LoopDetected {
            mac,
            vlan,
            moves: track.moves.iter().copied().collect(),
            flapping,
            total,
        }))
    }

    /// The loop found last did not shut its port down: findings count again
    /// from `at` on, not only after [`HOLD_OFF`].
    pub fn look_again(&mut self, at: Instant) {
        self.quiet_until = Some(at);
    }

    /// Forgets the eighth of the tracked addresses seen longest ago (and
    /// their flapping; the hold-off of the warnings stays).
    fn evict_oldest(&mut self) {
        let mut seen: Vec<Instant> = self.macs.values().map(|t| t.seen).collect();
        let at = seen.len() / 8;
        let (_, cut, _) = seen.select_nth_unstable(at);
        let cut = *cut;
        let mut evict = at + 1;
        self.macs.retain(|_, track| {
            let old = evict > 0 && track.seen <= cut;
            evict -= usize::from(old);
            !old
        });
        let macs = &self.macs;
        self.flapping.retain(|key, _| macs.contains_key(key));
    }

    /// Forgets an address (it was deleted from the FDB).
    pub fn forget(&mut self, mac: [u8; 6], vlan: Option<u16>) {
        self.macs.remove(&(mac, vlan));
    }

    /// Forgets everything (e.g. after the FDB was flushed).
    pub fn reset(&mut self) {
        self.macs.clear();
    }
}

/// Chooses the port to shut down for a detected loop: the tunnel port
/// involved that the address moved to most recently. The trunk is never
/// chosen; cutting the tunnel ends a loop between two sites' LANs.
pub fn choose_port(detected: &LoopDetected, is_tunnel: impl Fn(u32) -> bool) -> Option<u32> {
    let mut candidates: Vec<(usize, u32)> = Vec::new();
    for (i, m) in detected.moves.iter().enumerate() {
        for port in [m.from, m.to].into_iter().filter(|p| is_tunnel(*p)) {
            let recency = if port == m.to { 2 * i + 1 } else { 2 * i };
            match candidates.iter_mut().find(|c| c.1 == port) {
                Some(c) => c.0 = c.0.max(recency),
                None => candidates.push((recency, port)),
            }
        }
    }
    candidates.into_iter().max().map(|c| c.1)
}

/// Formats a MAC address.
pub fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const TRUNK: u32 = 1;
    const GT_A: u32 = 10;
    const GT_B: u32 = 11;

    fn tunnel(p: u32) -> bool {
        p >= 10
    }

    /// `mac` moves `n` times between `a` and `b` in VLAN 20, 10 ms apart
    /// from `start` on; what the guard found.
    fn flap(
        g: &mut LoopGuard,
        start: Instant,
        mac: [u8; 6],
        (a, b): (u32, u32),
        n: u64,
    ) -> Vec<Finding> {
        (0..=n)
            .filter_map(|i| {
                let port = if i % 2 == 0 { a } else { b };
                g.learned(
                    start + Duration::from_millis(i * 10),
                    mac,
                    Some(20),
                    port,
                    tunnel,
                )
            })
            .collect()
    }

    #[test]
    fn one_flapping_address_is_a_suspect() {
        // The same MAC address at the trunk and behind a tunnel: a warning
        // (once), no loop.
        let mut g = LoopGuard::default();
        let t = Instant::now();
        let found = flap(&mut g, t, MAC, (TRUNK, GT_A), 40);
        let [Finding::Suspect(suspect)] = &found[..] else {
            panic!("one suspect: {found:?}");
        };
        assert_eq!(suspect.moves.len(), THRESHOLD);
        assert_eq!(suspect.flapping, 1);
        assert_eq!(choose_port(suspect, tunnel), Some(GT_A));
        // Not again within the hold-off; after it, again.
        assert!(flap(&mut g, t + Duration::from_secs(60), MAC, (TRUNK, GT_A), 40).is_empty());
        let later = flap(
            &mut g,
            t + SUSPECT_HOLD_OFF + WINDOW,
            MAC,
            (TRUNK, GT_A),
            40,
        );
        assert!(matches!(&later[..], [Finding::Suspect(_)]), "{later:?}");
    }

    #[test]
    fn three_flapping_addresses_are_a_loop() {
        let mut g = LoopGuard::default();
        let t = Instant::now();
        let mac = |i: u8| [2, 0, 0, 0, 0, i];
        assert!(flap(&mut g, t, mac(1), (TRUNK, GT_A), 5).is_empty());
        assert!(flap(&mut g, t, mac(2), (GT_A, TRUNK), 5).is_empty());
        let found = flap(&mut g, t, mac(3), (TRUNK, GT_A), 5);
        let [Finding::Loop(found)] = &found[..] else {
            panic!("a loop: {found:?}");
        };
        assert_eq!((found.mac, found.flapping), (mac(3), 3));
        assert_eq!(choose_port(found, tunnel), Some(GT_A));
        // Hold-off: more flapping right afterwards is not reported again.
        assert!(
            flap(
                &mut g,
                t + Duration::from_secs(1),
                mac(4),
                (TRUNK, GT_B),
                30
            )
            .is_empty()
        );
    }

    #[test]
    fn a_storm_is_a_loop_once_and_keeps_only_what_is_needed() {
        let mut g = LoopGuard::new(Duration::from_secs(10), 5);
        let t = Instant::now();
        let mut found = Vec::new();
        for i in 0..3000u32 {
            let port = if i % 2 == 0 { GT_A } else { GT_B };
            found.extend(g.learned(t, MAC, Some(20), port, tunnel));
        }
        // A suspect at first, then the storm (the hold-off afterwards).
        assert!(
            matches!(&found[..], [Finding::Suspect(_), Finding::Loop(l)] if l.total == STORM),
            "{found:?}"
        );
        let kept = g
            .macs
            .values()
            .map(|track| track.moves.len())
            .max()
            .unwrap();
        assert!(kept <= 5, "{kept} moves kept");
        assert!(g.recent.len() <= STORM);
    }

    #[test]
    fn a_flood_of_addresses_keeps_the_tracks_capped_and_the_storm_counted() {
        let mut g = LoopGuard::new(Duration::from_secs(10), 1000);
        let t = Instant::now();
        let mac = |i: u32| {
            let b = i.to_be_bytes();
            [2, 1, b[0], b[1], b[2], b[3]]
        };
        // Half a storm of moves: 500 addresses move once each.
        for i in 0..500 {
            assert!(g.learned(t, mac(i), Some(20), GT_A, tunnel).is_none());
            assert!(g.learned(t, mac(i), Some(20), GT_B, tunnel).is_none());
        }
        // Then more new addresses than are tracked (forged ones, say).
        for i in 0..(1 << 16) + 5000 {
            g.learned(t, mac(1_000_000 + i), Some(20), TRUNK, tunnel);
        }
        assert!(g.macs.len() <= 1 << 16, "{} tracks", g.macs.len());
        // The moves before still count: the other half makes a storm.
        let found: Vec<Finding> = (0..500)
            .flat_map(|i| {
                let a = g.learned(t, mac(2000 + i), Some(20), GT_A, tunnel);
                let b = g.learned(t, mac(2000 + i), Some(20), GT_B, tunnel);
                a.into_iter().chain(b)
            })
            .collect();
        assert!(
            matches!(&found[..], [Finding::Loop(l)] if l.total == STORM),
            "{found:?}"
        );
    }

    #[test]
    fn the_default_threshold_ignores_a_few_moves() {
        let mut g = LoopGuard::default();
        let t = Instant::now();
        // A device that changes sites a few times (roaming, a duplicated MAC).
        for i in 0..10u32 {
            let port = if i % 2 == 0 { GT_A } else { GT_B };
            assert!(g.learned(t, MAC, Some(20), port, tunnel).is_none());
        }
    }

    #[test]
    fn single_move_is_not_a_loop() {
        let mut g = LoopGuard::default();
        let t = Instant::now();
        assert!(g.learned(t, MAC, Some(20), GT_A, tunnel).is_none());
        assert!(g.learned(t, MAC, Some(20), GT_B, tunnel).is_none());
        assert!(g.learned(t, MAC, Some(20), GT_B, tunnel).is_none());
    }

    #[test]
    fn moves_between_non_tunnel_ports_do_not_count() {
        let mut g = LoopGuard::new(Duration::from_secs(10), 2);
        let t = Instant::now();
        for i in 0..10u64 {
            let port = if i % 2 == 0 { TRUNK } else { 2 };
            assert!(g.learned(t, MAC, None, port, tunnel).is_none());
        }
    }

    #[test]
    fn old_moves_expire() {
        let mut g = LoopGuard::new(Duration::from_secs(1), 4);
        let t = Instant::now();
        g.learned(t, MAC, None, GT_A, tunnel);
        g.learned(t, MAC, None, GT_B, tunnel);
        g.learned(t, MAC, None, GT_A, tunnel);
        g.learned(t, MAC, None, GT_B, tunnel);
        let later = t + Duration::from_secs(5);
        assert!(g.learned(later, MAC, None, GT_A, tunnel).is_none());
    }

    #[test]
    fn idle_addresses_are_forgotten() {
        let mut g = LoopGuard::default();
        let t = Instant::now();
        let other = [2, 0, 0, 0, 0, 2];
        g.learned(t, MAC, Some(20), GT_A, tunnel);
        g.learned(t + Duration::from_secs(300), other, Some(20), GT_A, tunnel);
        assert_eq!(g.macs.len(), 2);
        // Eleven minutes after it was learned (its deletion from the FDB
        // lost): the first goes, the other one stays.
        g.learned(t + Duration::from_secs(660), other, Some(20), GT_B, tunnel);
        assert_eq!(
            g.macs.keys().copied().collect::<Vec<_>>(),
            [(other, Some(20))]
        );
    }

    #[test]
    fn chooses_the_most_recent_tunnel_never_the_trunk() {
        let t = Instant::now();
        let det = LoopDetected {
            mac: MAC,
            vlan: None,
            moves: vec![
                Move {
                    at: t,
                    from: GT_A,
                    to: GT_B,
                },
                Move {
                    at: t,
                    from: GT_B,
                    to: GT_A,
                },
            ],
            flapping: 1,
            total: 2,
        };
        // The port the address moved to last.
        assert_eq!(choose_port(&det, tunnel), Some(GT_A));
        // Only GT_B is a tunnel: GT_B, even though GT_A is more recent.
        assert_eq!(choose_port(&det, |p| p == GT_B), Some(GT_B));
        let trunk_only = LoopDetected {
            moves: vec![Move {
                at: t,
                from: TRUNK,
                to: TRUNK,
            }],
            ..det
        };
        assert_eq!(choose_port(&trunk_only, tunnel), None);
    }
}
