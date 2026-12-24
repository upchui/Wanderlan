//! Receive work spread over the CPUs (RPS), as the site's settings say:
//! `rps_transport` for the interfaces the tunnel packets come in by,
//! `rps_trunk` for the trunk ports, `rps_tunnel` for the tunnel interfaces
//! (`auto`, `on`, `off`).
//!
//! A NIC with one receive queue (a VM without multiqueue, many small boxes)
//! does all the work of what it receives on one core: unpacking the tunnel
//! packets, the bridge, tc, nftables. RPS hands the packets to the other
//! cores by their flow. On bare metal that can double the throughput; in a
//! VM every hand-off is an expensive interrupt (with two cores it cost a
//! third). Auto uses local receive counters and CPU time (see `passive`).
//! Only a manual `tune` measures off and on with a peer, including a third
//! choice excluding IRQ cores where available. Its result has precedence
//! while the measured tunnel is up. RPS is one setting of the NIC. Each
//! tunnel's measurement is kept, and the NIC
//! gets what all of them together speak for ([`choose`]: a setting only if
//! it brings clearly more in total than the one before it, and no tunnel
//! clearly less); a tunnel that is gone drops out. Only NICs with one
//! queue, on a box with more than one core, where nobody set RPS before;
//! the old value comes back when wanderlan stops, resets, or the setting
//! goes back to `off`.
//!
//! A tunnel interface (`vx…`) has one receive queue: its frames, once
//! unpacked, are handed on by `netif_receive_skb` of the GRO cells of the
//! VXLAN driver, where RPS of that queue applies. Each has one tunnel, so
//! its measurement is that of its peer alone. The uplinks clear the hash of
//! the tunnel packets for it (`wanderlan_core::sys::rehash`): else the
//! frames would keep that of their outer flow, one for a tunnel through NAT.
//! Its third setting leaves out the cores of the interrupts of the NICs its
//! tunnel packets come in by.
//!
//! RPS of a VLAN interface or a bond does nothing: their frames come in on
//! the real NIC (where RPS picks the core) and are only handed on to them
//! in `__netif_receive_skb_core`, without RPS. The settings for such a
//! transport go to the NICs below it ([`real_nics`]: the lower interfaces,
//! down to those that are neither).

mod passive;

pub use passive::observe;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use wanderlan_core::config::RpsMode;

use crate::logging::log_change;

/// Where the NICs are.
const NET: &str = "/sys/class/net";
/// The NICs whose RPS wanderlan may have changed, with their old values, in
/// the state directory ([`set_state_dir`]): put back by `wanderland
/// --cleanup` and at the start, if the daemon could not do it itself (a
/// crash, a kill).
const RECORD: &str = "rps-before";
/// The state directory where none is set.
const STATE_DIR: &str = "/var/lib/wanderlan";
/// The state directory of the daemon (`--state-dir`).
static STATE_DIR_SET: OnceLock<PathBuf> = OnceLock::new();
/// The record could not be written (said once, until it can again).
static RECORD_FAILED: AtomicBool = AtomicBool::new(false);

/// Keeps the records in `dir` (the daemon's `--state-dir`; also that of
/// [`crate::congestion`]), before anything is set or put back.
pub fn set_state_dir(dir: &Path) {
    let _ = STATE_DIR_SET.set(dir.to_path_buf());
}

/// Where the record is ([`RECORD`]).
fn record_path() -> PathBuf {
    state_file(RECORD)
}

/// A file of the box in the state directory ([`set_state_dir`]).
pub fn state_file(name: &str) -> PathBuf {
    STATE_DIR_SET
        .get()
        .map_or_else(|| Path::new(STATE_DIR).join(name), |dir| dir.join(name))
}
/// The boot the record belongs to (after a reboot the NICs start anew).
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
/// The online CPUs, e.g. `0-3,8`.
const CPUS_ONLINE: &str = "/sys/devices/system/cpu/online";
/// The CPUs kept free for other work (`isolcpus`), the same form.
const CPUS_ISOLATED: &str = "/sys/devices/system/cpu/isolated";
/// Where the interrupts are (`interrupts`, `irq/<n>/…`).
const PROC: &str = "/proc";

/// A setting of RPS of a NIC.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Rps {
    /// Off: the core that takes a frame from the NIC does all its work.
    #[default]
    Off,
    /// On: over every usable core.
    On,
    /// On, over the usable cores without those that take the interrupts of
    /// the NIC ([`irq_cpus`]; for a tunnel interface those of its
    /// transport). Only where that leaves some out and some in.
    NoIrq,
}

impl Rps {
    /// Its name in the protocol of the speed test.
    pub fn token(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::NoIrq => "noirq",
        }
    }

    /// In words.
    pub fn words(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::NoIrq => "on without IRQ cores",
        }
    }

    /// The setting of [`Rps::token`].
    pub fn parse(token: &str) -> Option<Self> {
        [Self::Off, Self::On, Self::NoIrq]
            .into_iter()
            .find(|r| r.token() == token)
    }
}

/// What one tunnel received through a NIC with each setting of RPS (bit/s;
/// for a NIC: together over its tunnels).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rates {
    /// With RPS off.
    pub off: u64,
    /// With RPS on.
    pub on: u64,
    /// With [`Rps::NoIrq`], where it was measured (for a NIC: by every one
    /// of its tunnels).
    pub noirq: Option<u64>,
}

impl Rates {
    /// With `rps`, where it was measured.
    pub fn of(&self, rps: Rps) -> Option<u64> {
        match rps {
            Rps::Off => Some(self.off),
            Rps::On => Some(self.on),
            Rps::NoIrq => self.noirq,
        }
    }

    /// The most of all.
    pub fn best(&self) -> u64 {
        self.off.max(self.on).max(self.noirq.unwrap_or(0))
    }
}

/// What wanderlan knows about one NIC whose RPS it may set.
#[derive(Debug, Clone)]
struct Nic {
    /// The `rps_cpus` file of its one receive queue.
    path: PathBuf,
    /// Its interface index: an interface of the same name made anew has
    /// another one (its old value is then that of the new one, see
    /// [`want`]).
    ifindex: u32,
    /// Its value before wanderlan touched it (no CPU).
    original: String,
    /// What the settings say for it.
    mode: RpsMode,
    /// Passive policy and last receive sample for this interface only.
    passive: passive::Policy,
    /// A setting for a measurement (`auto`).
    lease: Option<Lease>,
    /// A peer that held it for [`HOLD`], and until when it waits.
    rest: Option<(String, Instant)>,
    /// What each tunnel received through it, by peer (`auto`).
    tunnels: BTreeMap<String, Measured>,
    /// The NICs whose interrupts [`Rps::NoIrq`] stays away from: itself,
    /// for a tunnel interface the NICs of its transport.
    irq_from: Vec<String>,
    /// What [`Nic::apply`] wrote last.
    written: Option<String>,
}

/// What one tunnel received through a NIC with each setting.
#[derive(Debug, Clone, Copy)]
struct Measured {
    rates: Rates,
    at: Instant,
    /// The tunnel is up: only then it counts for the NIC (one that is down
    /// for a while keeps its measurement).
    up: bool,
}

/// RPS of a NIC set for the measurements of one calibration.
#[derive(Debug, Clone)]
struct Lease {
    rps: Rps,
    until: Instant,
    /// The peer the calibration is with: only it changes or ends the lease.
    peer: String,
    /// Since when it holds the NIC without a break.
    since: Instant,
}

/// How long one peer may hold the setting of a NIC for its measurements
/// without a break (a calibration with its tries takes a few minutes at
/// most); then it waits [`HOLD_REST`], and the others get their turn.
const HOLD: Duration = Duration::from_secs(600);
/// See [`HOLD`].
const HOLD_REST: Duration = Duration::from_secs(60);

/// What a NIC answers while another calibration measures on it.
pub const LEASED: &str = "is being measured with another peer";
/// Why a NIC is not measured where the setting is not `auto`.
pub const FIXED: &str = "is fixed by the setting";

impl Nic {
    /// RPS now: as the setting says, as measured, or for a measurement.
    fn rps(&self) -> Rps {
        match (&self.lease, self.mode) {
            (Some(lease), RpsMode::Auto) => lease.rps,
            (_, RpsMode::On) => Rps::On,
            (_, RpsMode::Off) => Rps::Off,
            (_, RpsMode::Auto) if self.follows_load() => self.passive.rps(),
            (_, RpsMode::Auto) => decision(self).rps,
        }
    }

    fn follows_load(&self) -> bool {
        self.mode == RpsMode::Auto && self.lease.is_none() && !self.tunnels.values().any(|m| m.up)
    }

    /// The value of `rps_cpus` for [`Nic::rps`]; [`Rps::NoIrq`] as
    /// [`Rps::On`] where the interrupts moved so that it would leave out
    /// none or every core.
    fn value(&self, name: &str) -> String {
        match self.rps() {
            Rps::Off => self.original.clone(),
            Rps::On => usable_mask(),
            Rps::NoIrq => noirq_cpus(&self.irq_from).map_or_else(
                |why| {
                    debug!("RPS of {name} over every core: {why}");
                    usable_mask()
                },
                |(cpus, _)| mask(&cpus),
            ),
        }
    }

    /// Sets `rps` for a measurement with `peer` until `lease` from `now`,
    /// or why not: another peer measures on it, or `peer` held it for
    /// [`HOLD`] (its lease ends, and it waits [`HOLD_REST`]).
    fn lease_to(
        &mut self,
        name: &str,
        peer: &str,
        rps: Rps,
        now: Instant,
        lease: Duration,
    ) -> Result<(), String> {
        let leased = || Err(format!("RPS of {name} {LEASED}"));
        if self
            .rest
            .as_ref()
            .is_some_and(|(p, until)| p == peer && *until > now)
        {
            return leased();
        }
        let since = match &self.lease {
            Some(l) if l.until > now && l.peer != peer => return leased(),
            Some(l) if l.until > now => l.since,
            _ => now,
        };
        if now.duration_since(since) >= HOLD {
            self.lease = None;
            self.rest = Some((peer.to_string(), now + HOLD_REST));
            return leased();
        }
        self.lease = Some(Lease {
            rps,
            until: now + lease,
            peer: peer.to_string(),
            since,
        });
        Ok(())
    }

    /// The measurement with `peer` ends without a result: its setting goes
    /// (not that of another one), what the tunnels measured before stays.
    fn forgo(&mut self, peer: &str) {
        if self.lease.as_ref().is_some_and(|l| l.peer == peer) {
            self.lease = None;
        }
    }

    /// Change the mask only if it is still our own. Sysfs may pad it
    /// with leading zeros or whole zero words when read back.
    fn set_mask(&mut self, value: String) -> Result<bool, String> {
        if !matches_mask(&self.path, self.written.as_deref()) {
            return Err(format!("{} changed outside wanderlan", self.path.display()));
        }
        if self.written.as_ref() == Some(&value) {
            return Ok(false);
        }
        write(&self.path, &value)?;
        self.written = Some(value);
        Ok(true)
    }

    /// True if the recovery record needs updating.
    fn apply(&mut self, name: &str) -> bool {
        self.set_mask(self.value(name)).unwrap_or_else(|e| {
            debug!("Cannot set RPS of {name}: {e}");
            false
        })
    }
}

/// Older recovery records did not include the mask that was set.
fn matches_mask(path: &Path, expected: Option<&str>) -> bool {
    let normalize = |s: &str| s.trim().trim_start_matches(['0', ',']).to_ascii_lowercase();
    expected.is_none_or(|written| {
        std::fs::read_to_string(path).is_ok_and(|current| normalize(written) == normalize(&current))
    })
}

/// A setting is kept only with at least this share (percent) of what the
/// one before it got, over all tunnels of a NIC: clearly more, not noise.
pub const CLEARLY_MORE: u64 = 110;
/// ... and no tunnel may get less than this share (percent).
const AT_LEAST: u64 = 90;

/// The setting of a NIC from what its tunnels received with each (bit/s):
/// on only if it got clearly more in total than off and no tunnel clearly
/// less; on without the IRQ cores only if every tunnel measured it and it
/// got clearly more than what is kept without it, and no tunnel clearly
/// less. Of two within the noise, the one that changes less stays.
pub fn choose(tunnels: &[Rates]) -> Rps {
    let better = |than: Rps, rps: Rps| {
        let (mut before, mut after) = (0u128, 0u128);
        for t in tunnels {
            let (Some(a), Some(b)) = (t.of(than), t.of(rps)) else {
                return false;
            };
            let (a, b) = (u128::from(a), u128::from(b));
            if b * 100 < a * u128::from(AT_LEAST) {
                return false;
            }
            before += a;
            after += b;
        }
        after > 0 && after * 100 >= before * u128::from(CLEARLY_MORE)
    };
    let mut kept = Rps::Off;
    for rps in [Rps::On, Rps::NoIrq] {
        if better(kept, rps) {
            kept = rps;
        }
    }
    kept
}

/// What a NIC keeps, from the measurements of its tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// Its setting.
    pub rps: Rps,
    /// The tunnels measured on it.
    pub tunnels: usize,
    /// What they received with each setting, together (bit/s; on without
    /// the IRQ cores where every one of them measured it).
    pub rates: Rates,
}

fn decision(entry: &Nic) -> Decision {
    let measured: Vec<Rates> = entry
        .tunnels
        .values()
        .filter(|m| m.up)
        .map(|m| m.rates)
        .collect();
    let sum = |rps: Rps| {
        measured
            .iter()
            .try_fold(0u64, |sum, r| r.of(rps).map(|bps| sum.saturating_add(bps)))
    };
    Decision {
        rps: if measured.is_empty() {
            entry.passive.rps()
        } else {
            choose(&measured)
        },
        tunnels: measured.len(),
        rates: Rates {
            off: sum(Rps::Off).unwrap_or(0),
            on: sum(Rps::On).unwrap_or(0),
            noirq: sum(Rps::NoIrq).filter(|_| !measured.is_empty()),
        },
    }
}

/// The NICs wanderlan looks after, and what each network of the box wants
/// for which NIC.
#[derive(Debug, Default)]
struct State {
    nics: BTreeMap<String, Nic>,
    wanted: BTreeMap<String, BTreeMap<String, RpsMode>>,
    /// By network: the transport interface the packets of each tunnel
    /// interface come in by.
    under: BTreeMap<String, BTreeMap<String, Transport>>,
    baseline: Option<passive::Baseline>,
    /// NICs that cannot be changed (several queues, set by someone else,
    /// `/sys` read-only), with why: said once.
    cannot: BTreeMap<String, String>,
}

/// How packets arrive for a tunnel. With WireGuard or a fixed outer
/// source port, the flows inside can be spread only after unpacking.
#[derive(Debug)]
pub struct Transport {
    pub name: String,
    pub single_flow: bool,
}

impl State {
    /// The NICs whose interrupts [`Rps::NoIrq`] of `nic` stays away from:
    /// for a tunnel interface those below its transport ([`real_nics`]),
    /// else `nic` itself.
    fn irq_from(&self, nic: &str) -> Vec<String> {
        self.under
            .values()
            .find_map(|under| under.get(nic))
            .map_or_else(
                || vec![nic.to_string()],
                |transport| real_nics(&transport.name),
            )
    }
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    let mut guard = STATE.lock().ok()?;
    Some(f(guard.get_or_insert_with(State::default)))
}

/// What network `network` wants: `mode` for each of `nics` (its transport
/// interfaces with `rps_transport`, its trunk ports with `rps_trunk`, its
/// tunnel interfaces with `rps_tunnel`; a VLAN interface or bond stands for
/// the NICs below it, [`real_nics`]). Several networks on one NIC: `on`
/// before `off` before `auto`. `under`: the transport interface the packets
/// of each tunnel interface come in by (the interrupts [`Rps::NoIrq`] of
/// the tunnel interface stays away from).
pub fn want(network: &str, nics: BTreeMap<String, RpsMode>, under: BTreeMap<String, Transport>) {
    let mut real: BTreeMap<String, RpsMode> = BTreeMap::new();
    for (name, mode) in nics {
        for nic in real_nics(&name) {
            let entry = real.entry(nic).or_insert(mode);
            if rank(mode) > rank(*entry) {
                *entry = mode;
            }
        }
    }
    let nics = real;
    with(|state| {
        let before: Vec<_> = state
            .nics
            .iter()
            .map(|(n, nic)| (n.clone(), nic.ifindex, nic.written.clone()))
            .collect();
        state.wanted.insert(network.to_string(), nics);
        state.under.insert(network.to_string(), under);
        let from: Vec<(String, Vec<String>)> = state
            .nics
            .keys()
            .map(|n| (n.clone(), state.irq_from(n)))
            .collect();
        for (name, from) in from {
            if let Some(nic) = state.nics.get_mut(&name) {
                nic.irq_from = from;
            }
        }
        let mut modes: BTreeMap<String, RpsMode> = BTreeMap::new();
        for wanted in state.wanted.values() {
            for (nic, mode) in wanted {
                let entry = modes.entry(nic.clone()).or_insert(*mode);
                if rank(*mode) > rank(*entry) {
                    *entry = *mode;
                }
            }
        }
        // A NIC that is gone: nothing to put back on it. One made anew (a
        // tunnel interface built again for another mode or port) keeps what
        // was measured and decided, and gets it again; its old value is
        // that of the new one.
        state.nics.retain(|name, nic| match ifindex(name) {
            Some(index) if index == nic.ifindex => true,
            Some(_) => match prepare(name) {
                Ok(new) => {
                    debug!("{name} was made anew: RPS of it as before");
                    nic.path = new.path;
                    nic.ifindex = new.ifindex;
                    nic.original = new.original;
                    nic.written = new.written;
                    nic.passive = passive::Policy::default();
                    nic.apply(name);
                    true
                }
                // (Said below, where it is wanted.)
                Err(_) => false,
            },
            None => {
                debug!("{name} is gone: RPS of it no longer looked after");
                false
            }
        });
        // Back to what it was where nothing wants RPS any more.
        let gone: Vec<String> = state
            .nics
            .keys()
            .filter(|n| modes.get(*n).is_none_or(|m| *m == RpsMode::Off))
            .cloned()
            .collect();
        for name in gone {
            if let Some(nic) = state.nics.remove(&name)
                && put_back(
                    &name,
                    &nic.path,
                    nic.ifindex,
                    &nic.original,
                    nic.written.as_deref(),
                )
            {
                log_change!("RPS of {name} back to how it was");
            }
        }
        // Why a NIC cannot be changed counts only while RPS is wanted on it.
        state
            .cannot
            .retain(|n, _| modes.get(n).is_some_and(|m| *m != RpsMode::Off));
        for (name, mode) in modes {
            if mode == RpsMode::Off {
                continue;
            }
            if let Some(nic) = state.nics.get_mut(&name) {
                if nic.mode != mode {
                    nic.mode = mode;
                    nic.passive = passive::Policy::default();
                    nic.lease = None;
                    nic.tunnels.clear();
                    nic.apply(&name);
                }
                continue;
            }
            match prepare(&name) {
                Ok(mut nic) => {
                    nic.mode = mode;
                    nic.irq_from = state.irq_from(&name);
                    nic.apply(&name);
                    if mode == RpsMode::On {
                        log_change!(
                            "Spreading the receive work of {name} over {} cores (RPS, as set)",
                            online_cpus()
                        );
                    }
                    state.cannot.remove(&name);
                    state.nics.insert(name, nic);
                }
                Err(why) => {
                    if state.cannot.get(&name) != Some(&why) {
                        info!("RPS of {name} stays as it is: {why}");
                        state.cannot.insert(name, why);
                    }
                }
            }
        }
        // Without the IRQ cores: after them where they moved (irqbalance)
        // or the transport of a tunnel interface changed.
        for (name, nic) in &mut state.nics {
            if nic.rps() == Rps::NoIrq && nic.written.as_deref() != Some(nic.value(name).as_str()) {
                nic.apply(name);
            }
        }
        if !state
            .nics
            .iter()
            .map(|(n, nic)| (n.clone(), nic.ifindex, nic.written.clone()))
            .eq(before)
        {
            save(state);
        }
    });
}

/// What network `network` wants, as it said last ([`want`]).
#[cfg(test)]
pub fn wanted(network: &str) -> BTreeMap<String, RpsMode> {
    with(|state| state.wanted.get(network).cloned().unwrap_or_default()).unwrap_or_default()
}

/// Which of two settings of one NIC wins: `on` before `off` before `auto`.
pub fn rank(mode: RpsMode) -> u8 {
    match mode {
        RpsMode::Auto => 0,
        RpsMode::Off => 1,
        RpsMode::On => 2,
    }
}

/// The calibration of a NIC as the diagnosis shows it.
#[derive(Debug, Clone)]
pub struct Calibrated {
    /// What it keeps.
    pub decision: Decision,
    /// How long ago the last of its tunnels was measured.
    pub ago: Duration,
}

/// Why RPS of `nic` (of every NIC below it, [`real_nics`]) cannot be
/// measured (switched for a measurement), if it cannot: the setting is not
/// `auto`, several receive queues, one core, set by someone else, `/sys`
/// read-only.
pub fn cannot(nic: &str) -> Option<String> {
    real_nics(nic).iter().find_map(|real| cannot_one(real))
}

fn cannot_one(nic: &str) -> Option<String> {
    with(|state| match state.nics.get(nic) {
        Some(n) if n.mode == RpsMode::Auto => None,
        Some(n) => Some(format!("RPS of {nic} {FIXED} ({})", n.mode.as_str())),
        None => Some(
            state
                .cannot
                .get(nic)
                .cloned()
                .unwrap_or_else(|| format!("RPS of {nic} {FIXED} (off)")),
        ),
    })
    .unwrap_or_else(|| Some("internal error".into()))
}

/// The mode the settings give `nic` (`off` if none; a real NIC, see
/// [`real_nics`]).
pub fn mode(nic: &str) -> RpsMode {
    with(|state| state.nics.get(nic).map_or(RpsMode::Off, |n| n.mode)).unwrap_or(RpsMode::Off)
}

/// The NIC as wanderlan may change it, or why not.
fn prepare(nic: &str) -> Result<Nic, String> {
    if online_cpus() < 2 {
        return Err("the box has one core".into());
    }
    let queues = rx_queues(nic).map_err(|e| format!("{nic}: {e}"))?;
    let [queue] = queues.as_slice() else {
        return Err(format!(
            "{nic} has {} receive queues (no need)",
            queues.len()
        ));
    };
    let path = queue.join("rps_cpus");
    let index = ifindex(nic).ok_or_else(|| format!("{nic} is gone"))?;
    let original = std::fs::read_to_string(&path).map_err(|e| format!("{nic}: {e}"))?;
    if !is_zero(&original) {
        return Err(format!(
            "RPS of {nic} was set by someone else ({})",
            original.trim()
        ));
    }
    // Check access without writing to every idle Auto queue.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| write_error(&path, &e))?;
    Ok(Nic {
        path,
        ifindex: index,
        original: original.clone(),
        mode: RpsMode::Off,
        passive: passive::Policy::default(),
        lease: None,
        rest: None,
        tunnels: BTreeMap::new(),
        irq_from: vec![nic.to_string()],
        written: Some(original),
    })
}

fn write(path: &Path, value: &str) -> Result<(), String> {
    std::fs::write(path, value).map_err(|e| write_error(path, &e))
}

fn write_error(path: &Path, e: &std::io::Error) -> String {
    if e.raw_os_error() == Some(libc::EROFS) {
        "/sys cannot be written here (a container?)".to_string()
    } else {
        format!("{}: {e}", path.display())
    }
}

/// Sets RPS of `nic` (of every NIC below it, [`real_nics`]) for a
/// measurement with `peer`, until `lease` ends (then back to what was
/// decided). Only with `auto`, and not while a calibration with another
/// peer measures on it; [`Rps::NoIrq`] only where [`without_irq`] has it.
pub fn try_setting(nic: &str, peer: &str, rps: Rps, lease: Duration) -> Result<(), String> {
    if let Some(why) = cannot(nic) {
        return Err(why);
    }
    if rps == Rps::NoIrq {
        without_irq(nic)?;
    }
    real_nics(nic)
        .iter()
        .try_for_each(|real| try_setting_one(real, peer, rps, lease))
}

fn try_setting_one(nic: &str, peer: &str, rps: Rps, lease: Duration) -> Result<(), String> {
    with(|state| {
        let entry = state.nics.get_mut(nic).ok_or("not looked after")?;
        let had = entry.lease.is_some();
        let result = entry.lease_to(nic, peer, rps, Instant::now(), lease);
        // Set, or a lease that ended: as it says now.
        if (result.is_ok() || (had && entry.lease.is_none())) && entry.set_mask(entry.value(nic))? {
            save(state);
        }
        result
    })
    .unwrap_or_else(|| Err("internal error".into()))
}

/// `peer` measures with RPS of `nic` (every NIC below it, [`real_nics`])
/// now (it holds its lease): what it measured with it may be kept.
pub fn leased(nic: &str, peer: &str) -> bool {
    let now = Instant::now();
    real_nics(nic).iter().all(|real| {
        with(|state| {
            state
                .nics
                .get(real)
                .and_then(|n| n.lease.as_ref())
                .is_some_and(|l| l.peer == peer && l.until > now)
        })
        .unwrap_or(false)
    })
}

/// The cores [`Rps::NoIrq`] of `nic` (of every NIC below it, [`real_nics`])
/// leaves out, or why it does not exist there (an interface without
/// interrupts of its own: a veth; or they go to every core or to none RPS
/// uses).
pub fn without_irq(nic: &str) -> Result<BTreeSet<usize>, String> {
    let mut cores = BTreeSet::new();
    for real in real_nics(nic) {
        let from = with(|state| state.nics.get(&real).map(|n| n.irq_from.clone()))
            .flatten()
            .ok_or_else(|| format!("RPS of {real} is not looked after"))?;
        cores.extend(noirq_cpus(&from)?.1);
    }
    Ok(cores)
}

/// What the tunnel to `peer` received through `nic` (every NIC below it,
/// [`real_nics`]) with each setting: kept with the others of the NIC, which
/// gets the setting all of them speak for (the measurement's own setting
/// ends). Only with `auto`. What the first of them decided.
pub fn record(nic: &str, peer: &str, rates: Rates) -> Result<Decision, String> {
    if let Some(why) = cannot(nic) {
        return Err(why);
    }
    let mut first = None;
    for real in real_nics(nic) {
        let decided = record_one(&real, peer, rates)?;
        first.get_or_insert(decided);
    }
    first.ok_or_else(|| "internal error".into())
}

fn record_one(nic: &str, peer: &str, rates: Rates) -> Result<Decision, String> {
    with(|state| {
        let entry = state.nics.get_mut(nic).ok_or("not looked after")?;
        entry.passive = passive::Policy::default();
        entry.tunnels.insert(
            peer.to_string(),
            Measured {
                rates,
                at: Instant::now(),
                up: true,
            },
        );
        // The measurement's own setting ends, not that of another one.
        if entry.lease.as_ref().is_some_and(|l| l.peer == peer) {
            entry.lease = None;
        }
        let changed = entry.apply(nic);
        let kept = decision(entry);
        if changed {
            save(state);
        }
        Ok(kept)
    })
    .unwrap_or_else(|| Err("internal error".into()))
}

/// A measurement of the tunnel to `peer` through `nic` (every NIC below
/// it, [`real_nics`]) that cannot tell the settings apart (see
/// `speedtest::inconclusive`): the measurement's own setting ends, and the
/// NIC keeps what its tunnels measured before (this one's too, where it
/// was measured before). What the first of them keeps.
pub fn forgo(nic: &str, peer: &str) -> Result<Decision, String> {
    if let Some(why) = cannot(nic) {
        return Err(why);
    }
    let mut first = None;
    for real in real_nics(nic) {
        let kept = forgo_one(&real, peer)?;
        first.get_or_insert(kept);
    }
    first.ok_or_else(|| "internal error".into())
}

fn forgo_one(nic: &str, peer: &str) -> Result<Decision, String> {
    with(|state| {
        let entry = state.nics.get_mut(nic).ok_or("not looked after")?;
        entry.forgo(peer);
        let changed = entry.apply(nic);
        let kept = decision(entry);
        if changed {
            save(state);
        }
        Ok(kept)
    })
    .unwrap_or_else(|| Err("internal error".into()))
}

/// The tunnels of a network now: those to `up` are up, those to `down`
/// down (their measurements count again when they come back), those to
/// `removed` are no longer configured (their measurements are gone), and
/// `carried` names the NICs the packets of a tunnel come in by now, where
/// that is known (its measurement leaves the NICs it moved away from; those
/// of other networks and of tunnels not named stay). Their NICs get the
/// setting the tunnels that are up speak for (local load without any).
pub fn tunnels(
    up: &BTreeSet<String>,
    down: &BTreeSet<String>,
    removed: &BTreeSet<String>,
    carried: &BTreeMap<String, BTreeSet<String>>,
) {
    with(|state| {
        let mut changed = false;
        for (name, nic) in &mut state.nics {
            let before = nic.rps();
            nic.follow(name, up, down, removed, carried);
            if nic.rps() != before {
                changed |= nic.apply(name);
            }
        }
        if changed {
            save(state);
        }
    });
}

impl Nic {
    /// What [`tunnels`] says of this NIC (`name`).
    fn follow(
        &mut self,
        name: &str,
        up: &BTreeSet<String>,
        down: &BTreeSet<String>,
        removed: &BTreeSet<String>,
        carried: &BTreeMap<String, BTreeSet<String>>,
    ) {
        self.tunnels.retain(|peer, _| {
            !removed.contains(peer) && carried.get(peer).is_none_or(|nics| nics.contains(name))
        });
        for (peer, measured) in &mut self.tunnels {
            if up.contains(peer) {
                measured.up = true;
            } else if down.contains(peer) {
                measured.up = false;
            }
        }
    }
}

/// Ends the settings for measurements whose time is up (every second).
pub fn expire_leases() {
    with(|state| {
        let now = Instant::now();
        let mut changed = false;
        for (name, nic) in &mut state.nics {
            if nic.lease.as_ref().is_some_and(|l| l.until <= now) {
                nic.lease = None;
                changed |= nic.apply(name);
            }
        }
        if changed {
            save(state);
        }
    });
}

/// The calibration of `nic` (a real NIC, see [`real_nics`]), for the
/// diagnosis.
pub fn calibrated(nic: &str) -> Option<Calibrated> {
    with(|state| {
        let entry = state.nics.get(nic)?;
        let last = entry
            .tunnels
            .values()
            .filter(|m| m.up)
            .map(|m| m.at)
            .max()?;
        Some(Calibrated {
            decision: decision(entry),
            ago: last.elapsed(),
        })
    })
    .flatten()
}

/// Puts back what wanderlan changed (when it stops or resets).
pub fn restore_all() {
    with(|state| {
        state.wanted.clear();
        state.under.clear();
        state.cannot.clear();
        for (name, nic) in std::mem::take(&mut state.nics) {
            put_back(
                &name,
                &nic.path,
                nic.ifindex,
                &nic.original,
                nic.written.as_deref(),
            );
        }
        save(state);
    });
}

/// Puts back the old value of one NIC, if it is still the same interface:
/// true if it was written.
fn put_back(name: &str, path: &Path, index: u32, original: &str, expected: Option<&str>) -> bool {
    if expected == Some(original) || !matches_mask(path, expected) {
        return false;
    }
    if ifindex(name) != Some(index) {
        debug!("{name} is gone or new: nothing to put back");
        return false;
    }
    match write(path, original) {
        Ok(()) => {
            debug!("RPS of {name} back to {}", original.trim());
            true
        }
        Err(e) => {
            debug!("Cannot put back RPS of {name}: {e}");
            false
        }
    }
}

/// The record of the NICs wanderlan looks after (see [`RECORD`]).
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct Record {
    boot_id: String,
    /// By name: the `rps_cpus` file, the interface index, the old value.
    nics: BTreeMap<String, (PathBuf, u32, String)>,
    /// Do not undo a later change by another administrator.
    #[serde(default)]
    written: BTreeMap<String, String>,
}

/// The boot the records belong to.
pub fn boot_id() -> String {
    std::fs::read_to_string(BOOT_ID)
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Writes the record of the NICs looked after now (removes it without
/// any).
fn save(state: &State) {
    let path = record_path();
    if state.nics.is_empty() {
        if let Err(e) = std::fs::remove_file(&path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            debug!("Cannot remove {}: {e}", path.display());
        }
        return;
    }
    let record = Record {
        boot_id: boot_id(),
        written: state
            .nics
            .iter()
            .filter_map(|(name, n)| Some((name.clone(), n.written.clone()?)))
            .collect(),
        nics: state
            .nics
            .iter()
            .map(|(name, n)| {
                (
                    name.clone(),
                    (n.path.clone(), n.ifindex, n.original.clone()),
                )
            })
            .collect(),
    };
    let written = serde_json::to_string_pretty(&record)
        .map_err(std::io::Error::other)
        .and_then(|text| wanderlan_core::sys::record::write(&path, text.as_bytes()));
    match written {
        // Without it, RPS stays as set after a crash, and the next start
        // takes it for set by someone else.
        Err(e) if !RECORD_FAILED.swap(true, Ordering::Relaxed) => warn!(
            "Cannot write {}: {e}; after a crash RPS would stay as wanderlan set it",
            path.display()
        ),
        Err(e) => debug!("Cannot write {}: {e}", path.display()),
        Ok(()) => RECORD_FAILED.store(false, Ordering::Relaxed),
    }
}

/// Puts back what an earlier run of the daemon changed and could not put
/// back itself (a crash, a kill): `wanderland --cleanup` and the start.
pub fn restore_recorded() {
    restore_from(&record_path(), &boot_id());
}

/// [`restore_recorded`] from the record at `path`, if it is one of the boot
/// `boot`.
fn restore_from(path: &Path, boot: &str) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    match serde_json::from_str::<Record>(&text) {
        // From another boot: the NICs started anew.
        Ok(record) if record.boot_id == boot => {
            for (name, (rps, index, original)) in &record.nics {
                if !is_rps_entry(name, rps, original) {
                    warn!("{}: entry for {name} ignored", path.display());
                    continue;
                }
                let written = record.written.get(name).map(String::as_str);
                if put_back(name, rps, *index, original, written) {
                    log_change!("RPS of {name} back to how it was (left by an earlier run)");
                }
            }
        }
        Ok(_) => {}
        Err(e) => debug!("{}: {e}", path.display()),
    }
    if let Err(e) = std::fs::remove_file(path) {
        debug!("Cannot remove {}: {e}", path.display());
    }
}

/// True if a recorded entry names the RPS file of a receive queue of the
/// interface `name` and holds a CPU mask. The record is not trusted beyond
/// that: older versions wrote it writable by the group.
fn is_rps_entry(name: &str, path: &Path, original: &str) -> bool {
    let Some(queue) = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|q| q.to_str())
    else {
        return false;
    };
    let is_rx = queue
        .strip_prefix("rx-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let mask = original.strip_suffix('\n').unwrap_or(original);
    is_rx
        && wanderlan_core::config::ifname_error(name).is_none()
        && path
            == Path::new(NET)
                .join(name)
                .join("queues")
                .join(queue)
                .join("rps_cpus")
        && (1..=1024).contains(&mask.len())
        && mask.bytes().all(|b| b.is_ascii_hexdigit() || b == b',')
}

/// The interface index of `nic`, if it is there.
fn ifindex(nic: &str) -> Option<u32> {
    ifindex_in(&Path::new(NET).join(nic))
}

fn ifindex_in(dir: &Path) -> Option<u32> {
    std::fs::read_to_string(dir.join("ifindex"))
        .ok()?
        .trim()
        .parse()
        .ok()
}

/// The NICs where RPS of `nic` takes effect: below a VLAN interface or a
/// bond (their `lower_*` in `/sys/class/net`, down to an interface that is
/// neither), else `nic` itself. RPS of a VLAN interface or bond does
/// nothing: the frames reach them only in `__netif_receive_skb_core` of
/// the NIC they came in on (`vlan_do_receive`, the `rx_handler` of the bond),
/// after its RPS. Where `/sys` does not show the lower ones (another network
/// namespace), `nic` itself.
pub fn real_nics(nic: &str) -> Vec<String> {
    real_nics_in(Path::new(NET), nic, 0)
}

fn real_nics_in(net: &Path, nic: &str, depth: u8) -> Vec<String> {
    let dir = net.join(nic);
    let kind = std::fs::read_to_string(dir.join("uevent")).unwrap_or_default();
    let stacked = kind
        .lines()
        .any(|l| l == "DEVTYPE=vlan" || l == "DEVTYPE=bond");
    if !stacked || depth > 4 {
        return vec![nic.to_string()];
    }
    let mut lower: Vec<String> = std::fs::read_dir(&dir)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .strip_prefix("lower_")
                        .map(ToString::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    lower.sort();
    if lower.is_empty() {
        return vec![nic.to_string()];
    }
    let mut out: Vec<String> = lower
        .iter()
        .flat_map(|l| real_nics_in(net, l, depth + 1))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// True if RPS of `nic` is set (by anyone).
pub fn rps_set(nic: &str) -> bool {
    std::fs::read_to_string(PathBuf::from(NET).join(nic).join("queues/rx-0/rps_cpus"))
        .is_ok_and(|v| !is_zero(&v))
}

/// The receive queues of `nic` (`queues/rx-*`).
pub fn rx_queues(nic: &str) -> std::io::Result<Vec<PathBuf>> {
    queues(&Path::new(NET).join(nic), "rx-")
}

/// The send queues of `nic` (`queues/tx-*`, those it uses).
pub fn tx_queues(nic: &str) -> std::io::Result<Vec<PathBuf>> {
    queues(&Path::new(NET).join(nic), "tx-")
}

/// The queues of `nic` whose names start with `prefix`.
fn queues(dir: &Path, prefix: &str) -> std::io::Result<Vec<PathBuf>> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir.join("queues"))?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(prefix))
        .map(|e| e.path())
        .collect();
    out.sort();
    Ok(out)
}

/// The CPUs RPS may use: those online, without those kept free for
/// other work (`isolcpus`).
pub fn usable_cpus() -> BTreeSet<usize> {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    let isolated = cpu_list(&read(CPUS_ISOLATED));
    cpu_list(&read(CPUS_ONLINE))
        .difference(&isolated)
        .copied()
        .collect()
}

/// The number of CPUs RPS may use.
pub fn online_cpus() -> usize {
    usable_cpus().len().max(1)
}

/// The CPUs in a list like `0-3,8`.
fn cpu_list(list: &str) -> BTreeSet<usize> {
    let mut cpus = BTreeSet::new();
    for part in list.trim().split(',').filter(|p| !p.is_empty()) {
        let (a, b) = part.split_once('-').unwrap_or((part, part));
        if let (Ok(a), Ok(b)) = (a.parse::<usize>(), b.parse::<usize>()) {
            cpus.extend(a..=b);
        }
    }
    cpus
}

/// True for a CPU mask without a CPU (`0`, `00000000,00000000`).
fn is_zero(mask: &str) -> bool {
    mask.trim().chars().filter(|c| *c != ',').all(|c| c == '0')
}

/// The RPS mask of the usable CPUs (for the diagnosis).
pub fn usable_mask() -> String {
    mask(&usable_cpus())
}

/// The cores [`Rps::NoIrq`] spreads over, and the IRQ cores of `cards` it
/// leaves out ([`irq_cpus`]); or why there is no such setting.
fn noirq_cpus(cards: &[String]) -> Result<(BTreeSet<usize>, BTreeSet<usize>), String> {
    let irq: BTreeSet<usize> = cards.iter().flat_map(|c| irq_cpus(c)).collect();
    let usable = usable_cpus();
    let (out, rest): (BTreeSet<usize>, BTreeSet<usize>) =
        usable.iter().partition(|cpu| irq.contains(cpu));
    let cards = cards.join(", ");
    if irq.is_empty() {
        Err(format!(
            "no interrupts of {cards} found (not a card of its own)"
        ))
    } else if rest.is_empty() {
        Err(format!("the interrupts of {cards} go to every core"))
    } else if out.is_empty() {
        Err(format!("the interrupts of {cards} go to no core RPS uses"))
    } else {
        Ok((rest, out))
    }
}

/// The cores that take the interrupts of the NIC `nic`: its NAPI poll runs
/// there, and without RPS all the work of what it receives. Its MSI
/// interrupts (`device/msi_irqs`), or without them the lines of
/// `/proc/interrupts` named after it (a card of the SoC, as on a Pi; a
/// virtio device by its own name, `virtio<n>-input.0`), each on the cores
/// of `/proc/irq/<n>/effective_affinity_list` (else `smp_affinity_list`).
/// One that came less than 1 % as often as the busiest of them does not
/// count (the link state, the configuration of virtio). None for an
/// interface without a device (a veth, a bridge, a tunnel), nor for a card
/// on USB (its interrupts are those of the USB controller).
pub fn irq_cpus(nic: &str) -> BTreeSet<usize> {
    irq_cpus_in(Path::new(NET), Path::new(PROC), nic)
}

fn irq_cpus_in(net: &Path, proc: &Path, nic: &str) -> BTreeSet<usize> {
    let device = net.join(nic).join("device");
    if !device.is_dir() {
        return BTreeSet::new();
    }
    let lines = interrupts(&std::fs::read_to_string(proc.join("interrupts")).unwrap_or_default());
    let mut irqs: Vec<u32> = std::fs::read_dir(device.join("msi_irqs"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|e| e.file_name().to_str()?.parse().ok())
                .collect()
        })
        .unwrap_or_default();
    if irqs.is_empty() {
        let mut names = vec![nic.to_string()];
        names.extend(
            std::fs::canonicalize(&device)
                .ok()
                .and_then(|d| Some(d.file_name()?.to_str()?.to_string()))
                .filter(|d| d.starts_with("virtio")),
        );
        irqs = lines
            .iter()
            .filter(|l| {
                l.names
                    .iter()
                    .any(|n| names.iter().any(|name| named_after(n, name)))
            })
            .map(|l| l.irq)
            .collect();
    }
    let count = |irq: u32| lines.iter().find(|l| l.irq == irq).map_or(0, |l| l.count);
    let busiest = irqs.iter().map(|i| count(*i)).max().unwrap_or(0);
    irqs.into_iter()
        .filter(|i| u128::from(count(*i)) * 100 >= u128::from(busiest))
        .flat_map(|irq| {
            let dir = proc.join("irq").join(irq.to_string());
            let read = |file: &str| {
                std::fs::read_to_string(dir.join(file))
                    .ok()
                    .map(|text| cpu_list(&text))
                    .filter(|cpus| !cpus.is_empty())
            };
            read("effective_affinity_list")
                .or_else(|| read("smp_affinity_list"))
                .unwrap_or_default()
        })
        .collect()
}

/// A line of `/proc/interrupts`: the number, how often it came (on all
/// cores together), and what follows (the chip, who takes it).
#[derive(Debug)]
struct Interrupt {
    irq: u32,
    count: u64,
    names: Vec<String>,
}

fn interrupts(text: &str) -> Vec<Interrupt> {
    let mut lines = text.lines();
    let cpus = lines
        .next()
        .map_or(0, |header| header.split_whitespace().count());
    lines
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let irq = parts.next()?.strip_suffix(':')?.parse().ok()?;
            let rest: Vec<&str> = parts.collect();
            let counts: Vec<u64> = rest
                .iter()
                .take(cpus)
                .map_while(|p| p.parse().ok())
                .collect();
            Some(Interrupt {
                irq,
                count: counts.iter().fold(0, |sum, c| sum.saturating_add(*c)),
                names: rest[counts.len()..]
                    .iter()
                    .map(|p| p.trim_end_matches(',').to_string())
                    .collect(),
            })
        })
        .collect()
}

/// True if `name` (in a line of `/proc/interrupts`) is that of the NIC or
/// device `of`, or of one of its queues (`eth0`, `eth0-rx-0`,
/// `virtio0-input.0`).
fn named_after(name: &str, of: &str) -> bool {
    name.strip_prefix(of)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['-', '_', ':', '.', '@']))
}

/// The mask of `cpus`, in groups of 32 bits as the kernel writes it (`fff`,
/// `ff,ffffffff`).
fn mask(cpus: &BTreeSet<usize>) -> String {
    let groups = cpus.last().map_or(1, |last| last / 32 + 1);
    let mut words = vec![0u32; groups];
    for cpu in cpus {
        words[cpu / 32] |= 1 << (cpu % 32);
    }
    let mut text = String::new();
    for (i, word) in words.iter().rev().enumerate() {
        if i == 0 {
            text.push_str(&format!("{word:x}"));
        } else {
            text.push_str(&format!(",{word:08x}"));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A record names the file it puts a value back into: only the RPS file
    /// of a receive queue of the named interface is taken from it.
    #[test]
    fn a_record_of_rps_puts_nothing_back_outside_the_queues_of_its_nic() {
        let dir = std::env::temp_dir().join(format!("wl-rps-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "kept").unwrap();
        let record = Record {
            boot_id: "boot".into(),
            nics: BTreeMap::from([("lo".to_string(), (target.clone(), 1, "changed".into()))]),
            written: BTreeMap::new(),
        };
        let path = dir.join(RECORD);
        std::fs::write(&path, serde_json::to_string(&record).unwrap()).unwrap();
        restore_from(&path, "boot");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_rps_files_of_receive_queues_count_as_entries_of_the_record() {
        let rps = |nic: &str, queue: &str| {
            Path::new(NET)
                .join(nic)
                .join("queues")
                .join(queue)
                .join("rps_cpus")
        };
        assert!(is_rps_entry("eth0", &rps("eth0", "rx-0"), "00000000\n"));
        assert!(is_rps_entry(
            "eth0.100",
            &rps("eth0.100", "rx-12"),
            "ff,00000003"
        ));
        for (name, path, original) in [
            ("eth0", rps("eth1", "rx-0"), "0"),
            ("eth0", rps("eth0", "tx-0"), "0"),
            ("eth0", rps("eth0", "rx-"), "0"),
            ("..", rps("..", "rx-0"), "0"),
            ("eth0", Path::new("/etc/ld.so.preload").to_path_buf(), "0"),
            ("eth0", rps("eth0", "rx-0"), "/lib/x.so"),
            ("eth0", rps("eth0", "rx-0"), ""),
        ] {
            assert!(
                !is_rps_entry(name, &path, original),
                "{name} {path:?} {original:?}"
            );
        }
    }

    #[test]
    fn recovery_accepts_old_records_and_respects_later_mask_changes() {
        let legacy = r#"{"boot_id":"boot","nics":{"eth0":["mask",5,"0"]}}"#;
        let mut record: Record = serde_json::from_str(legacy).unwrap();
        assert!(record.written.is_empty());
        record.written.insert("eth0".into(), "ff".into());
        let saved = serde_json::to_string(&record).unwrap();
        let read: Record = serde_json::from_str(&saved).unwrap();
        let path = std::env::temp_dir().join(format!("wl-rps-recovery-{}", std::process::id()));
        let expected = read.written.get("eth0").map(String::as_str);
        std::fs::write(&path, "00000000,000000ff\n").unwrap();
        assert!(matches_mask(&path, expected));
        std::fs::write(&path, "00000004\n").unwrap();
        assert!(!matches_mask(&path, expected));
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn masks_and_cpu_lists() {
        assert_eq!(mask(&cpu_list("0-3")), "f");
        assert_eq!(mask(&cpu_list("0-11")), "fff");
        assert_eq!(mask(&cpu_list("0-31")), "ffffffff");
        assert_eq!(mask(&cpu_list("0-39")), "ff,ffffffff");
        // Without the isolated ones.
        assert_eq!(mask(&cpu_list("2-3,8")), "10c");
        assert_eq!(cpu_list("0-3\n").len(), 4);
        assert_eq!(cpu_list("0-3,8,10-11").len(), 7);
        assert_eq!(cpu_list("").len(), 0);
        assert!(is_zero("0\n"));
        assert!(is_zero("00000000,00000000\n"));
        assert!(!is_zero("00000000,00000001"));
    }

    #[test]
    fn the_settings_of_a_vlan_or_bond_go_to_the_nics_below() {
        let net = std::env::temp_dir().join(format!("wl-tuning-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&net);
        let dev = |name: &str, kind: Option<&str>, lower: &[&str]| {
            let dir = net.join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let mut uevent = format!("INTERFACE={name}\n");
            if let Some(kind) = kind {
                uevent.push_str(&format!("DEVTYPE={kind}\n"));
            }
            std::fs::write(dir.join("uevent"), uevent).unwrap();
            for l in lower {
                std::fs::create_dir_all(dir.join(format!("lower_{l}"))).unwrap();
            }
        };
        dev("eth0", None, &[]);
        dev("eth1", None, &[]);
        dev("eth2", None, &[]);
        dev("bond0", Some("bond"), &["eth1", "eth2"]);
        dev("bond0.10", Some("vlan"), &["bond0"]);
        dev("eth0.100", Some("vlan"), &["eth0"]);
        dev("vmbr0", Some("bridge"), &["eth0"]);
        dev("vlan5", Some("vlan"), &[]);
        let real = |nic: &str| real_nics_in(&net, nic, 0);
        assert_eq!(real("eth0"), ["eth0"]);
        assert_eq!(real("eth0.100"), ["eth0"]);
        assert_eq!(real("bond0"), ["eth1", "eth2"]);
        assert_eq!(real("bond0.10"), ["eth1", "eth2"]);
        // A bridge takes RPS itself (its frames go through
        // netif_receive_skb again); one whose lower one is elsewhere stays.
        assert_eq!(real("vmbr0"), ["vmbr0"]);
        assert_eq!(real("vlan5"), ["vlan5"]);
        assert_eq!(real("gone"), ["gone"]);
        let _ = std::fs::remove_dir_all(&net);
    }

    #[test]
    fn a_nic_keeps_what_all_its_tunnels_speak_for() {
        let two = |off, on| Rates {
            off,
            on,
            noirq: None,
        };
        let three = |off, on, noirq| Rates {
            off,
            on,
            noirq: Some(noirq),
        };
        // Clearly more in total, none clearly less: on.
        assert_eq!(choose(&[two(1_000, 1_200), two(1_000, 1_050)]), Rps::On);
        // Within the noise in total: off.
        assert_eq!(choose(&[two(1_000, 1_050), two(1_000, 1_080)]), Rps::Off);
        // More in total, but one tunnel clearly less: off.
        assert_eq!(choose(&[two(1_000, 2_000), two(1_000, 800)]), Rps::Off);
        // Nothing measured, nothing arrived: off.
        assert_eq!(choose(&[]), Rps::Off);
        assert_eq!(choose(&[three(0, 0, 0)]), Rps::Off);
        // One tunnel alone: 10 % more.
        assert_eq!(choose(&[two(1_000, 1_100)]), Rps::On);
        assert_eq!(choose(&[two(1_400, 900)]), Rps::Off);
        // Without the IRQ cores: clearly more than on, or than off where on
        // did not help.
        assert_eq!(choose(&[three(1_000, 1_200, 1_400)]), Rps::NoIrq);
        assert_eq!(choose(&[three(1_000, 800, 1_150)]), Rps::NoIrq);
        // Within the noise of on: on stays (it changes less).
        assert_eq!(choose(&[three(1_000, 1_200, 1_250)]), Rps::On);
        assert_eq!(choose(&[three(1_000, 1_050, 1_080)]), Rps::Off);
        // One tunnel clearly less with it: what is kept without it.
        assert_eq!(
            choose(&[three(1_000, 1_200, 2_000), three(1_000, 1_200, 1_000)]),
            Rps::On
        );
        // Only where every tunnel measured it (an older peer did not).
        assert_eq!(
            choose(&[three(1_000, 1_200, 2_000), two(1_000, 1_200)]),
            Rps::On
        );
    }

    #[test]
    fn only_tunnels_that_are_up_count_and_a_lease_wins() {
        let at = Instant::now();
        let measured = |off, on, up| Measured {
            rates: Rates {
                off,
                on,
                noirq: None,
            },
            at,
            up,
        };
        let mut nic = Nic {
            path: PathBuf::new(),
            ifindex: 1,
            original: "0".into(),
            mode: RpsMode::Auto,
            passive: passive::Policy::default(),
            lease: None,
            rest: None,
            tunnels: BTreeMap::from([
                ("a".to_string(), measured(1_000, 2_000, true)),
                ("b".to_string(), measured(1_000, 500, false)),
            ]),
            irq_from: Vec::new(),
            written: None,
        };
        // b is down: a alone speaks for on.
        assert_eq!(nic.rps(), Rps::On);
        if let Some(b) = nic.tunnels.get_mut("b") {
            b.up = true;
        }
        assert_eq!(nic.rps(), Rps::Off);
        // A measurement sets it for a while, whatever was decided.
        nic.lease = Some(Lease {
            rps: Rps::NoIrq,
            until: at + Duration::from_secs(60),
            peer: "c".into(),
            since: at,
        });
        assert_eq!(nic.rps(), Rps::NoIrq);
        // Another peer waits while it lasts; then it may.
        let lease = Duration::from_secs(60);
        assert!(nic.lease_to("eth0", "d", Rps::On, at, lease).is_err());
        assert!(nic.lease_to("eth0", "c", Rps::On, at, lease).is_ok());
        let later = at + lease;
        assert!(nic.lease_to("eth0", "d", Rps::Off, later, lease).is_ok());
        // A measurement that could not tell the settings apart ends its
        // own lease only; what was measured before decides again.
        nic.forgo("c");
        assert_eq!(nic.rps(), Rps::Off, "d's lease stays");
        nic.forgo("d");
        assert!(nic.lease.is_none());
        assert_eq!(nic.tunnels.len(), 2, "the measurements before stay");
        if let Some(b) = nic.tunnels.get_mut("b") {
            b.up = false;
        }
        assert_eq!(nic.rps(), Rps::On, "as a alone measured it before");
    }

    #[test]
    fn a_tunnel_that_moved_leaves_the_card_it_came_in_by() {
        let measured = |off, on| Measured {
            rates: Rates {
                off,
                on,
                noirq: None,
            },
            at: Instant::now(),
            up: true,
        };
        let mut eth0 = Nic {
            path: PathBuf::new(),
            ifindex: 1,
            original: "0".into(),
            mode: RpsMode::Auto,
            passive: passive::Policy::default(),
            lease: None,
            rest: None,
            tunnels: BTreeMap::from([
                ("p".to_string(), measured(1_000, 2_000)),
                ("q".to_string(), measured(1_000, 950)),
                ("other".to_string(), measured(1_000, 1_000)),
            ]),
            irq_from: Vec::new(),
            written: None,
        };
        assert_eq!(eth0.rps(), Rps::On, "p speaks for it");
        let set = |names: &[&str]| -> BTreeSet<String> {
            names.iter().map(|n| (*n).to_string()).collect()
        };
        // p comes in by eth1 now; q still by eth0; `other` (of another
        // network) is not named.
        let carried = BTreeMap::from([
            ("p".to_string(), set(&["eth1", "vxp"])),
            ("q".to_string(), set(&["eth0", "vxq"])),
        ]);
        let none = BTreeSet::new();
        eth0.follow("eth0", &set(&["p", "q"]), &none, &none, &carried);
        assert_eq!(
            eth0.tunnels.keys().collect::<Vec<_>>(),
            ["other", "q"],
            "p left eth0"
        );
        assert_eq!(eth0.rps(), Rps::Off, "q alone keeps it off");
    }

    #[test]
    fn a_peer_holds_a_nic_for_a_while_only() {
        let at = Instant::now();
        let lease = Duration::from_secs(60);
        let mut nic = Nic {
            path: PathBuf::new(),
            ifindex: 1,
            original: "0".into(),
            mode: RpsMode::Auto,
            passive: passive::Policy::default(),
            lease: None,
            rest: None,
            tunnels: BTreeMap::new(),
            irq_from: Vec::new(),
            written: None,
        };
        // Renewed again and again: until HOLD, then the others' turn.
        let mut now = at;
        while now < at + HOLD {
            assert!(nic.lease_to("eth0", "c", Rps::On, now, lease).is_ok());
            now += Duration::from_secs(30);
        }
        let held = nic.lease_to("eth0", "c", Rps::On, now, lease);
        assert!(held.is_err_and(|e| e.contains(LEASED)));
        assert!(nic.lease.is_none(), "its lease ended");
        assert!(nic.lease_to("eth0", "c", Rps::Off, now, lease).is_err());
        assert!(nic.lease_to("eth0", "d", Rps::Off, now, lease).is_ok());
        // After its rest it may again.
        let rested = now + HOLD_REST + lease;
        assert!(nic.lease_to("eth0", "c", Rps::Off, rested, lease).is_ok());
    }

    #[test]
    fn the_cores_of_the_interrupts_of_a_card() {
        let root = std::env::temp_dir().join(format!("wl-irq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (net, proc) = (root.join("net"), root.join("proc"));
        let file = |path: PathBuf, text: &str| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        file(
            proc.join("interrupts"),
            "           CPU0       CPU1       CPU2       CPU3
  0:         45          0          0          0  IR-IO-APIC    2-edge      timer
 16:          0          0          0       9000  IR-IO-APIC   16-fasteoi   ehci_hcd:usb1, eth9
 24:          3          0          0          0  IR-PCI-MSI 1048576-edge      enp1s0
 25:          0     500000          0     400000  IR-PCI-MSI 1048577-edge      enp1s0-TxRx-0
 39:     800000          0          0          0     GICv2 189 Level     eth0
 40:          0          0     200000          0     GICv2 190 Level     eth0
 41:          0       7000          0          0     GICv2 191 Level     eth01
 50:          0          2          0          0  PCI-MSIX-0000:00:12.0  0-edge  virtio0-config
 51:          0          0          0      60000  PCI-MSIX-0000:00:12.0  1-edge  virtio0-input.0
NMI:          0          0          0          0   Non-maskable interrupts
",
        );
        for (irq, effective) in [("16", "3"), ("24", "0"), ("25", "1"), ("39", "0")] {
            file(
                proc.join(format!("irq/{irq}/effective_affinity_list")),
                &format!("{effective}\n"),
            );
        }
        // Without an effective affinity: the one set.
        file(proc.join("irq/40/smp_affinity_list"), "2\n");
        file(proc.join("irq/50/effective_affinity_list"), "0\n");
        file(proc.join("irq/51/effective_affinity_list"), "3\n");
        // MSI: the queue counts, not the vector of the link state.
        file(net.join("enp1s0/device/msi_irqs/24"), "msix");
        file(net.join("enp1s0/device/msi_irqs/25"), "msix");
        // A card of the SoC: its lines by name, not those of eth01.
        std::fs::create_dir_all(net.join("eth0/device")).unwrap();
        // A shared line names it too.
        std::fs::create_dir_all(net.join("eth9/device")).unwrap();
        // virtio by the name of its device, without its configuration.
        std::fs::create_dir_all(root.join("devices/virtio0")).unwrap();
        std::fs::create_dir_all(net.join("ens18")).unwrap();
        std::os::unix::fs::symlink(root.join("devices/virtio0"), net.join("ens18/device")).unwrap();
        // No device, no interrupts of its own (a veth).
        std::fs::create_dir_all(net.join("veth0")).unwrap();
        let cpus =
            |nic: &str| -> Vec<usize> { irq_cpus_in(&net, &proc, nic).into_iter().collect() };
        assert_eq!(cpus("enp1s0"), [1]);
        assert_eq!(cpus("eth0"), [0, 2]);
        assert_eq!(cpus("eth9"), [3]);
        assert_eq!(cpus("ens18"), [3]);
        assert!(cpus("veth0").is_empty());
        assert!(cpus("gone").is_empty());
        assert!(named_after("eth0-rx-0", "eth0") && !named_after("eth01", "eth0"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
