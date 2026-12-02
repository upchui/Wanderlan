//! Receive work spread over the CPUs (RPS), as the site's settings say:
//! `rps_transport` for the interfaces the tunnel packets come in by,
//! `rps_trunk` for the trunk ports, `rps_tunnel` for the tunnel interfaces
//! (`off`, `on`, and for the transport and the tunnels `auto`).
//!
//! A NIC with one receive queue (a VM without multiqueue, many small boxes)
//! does all the work of what it receives on one core: unpacking the tunnel
//! packets, the bridge, tc, nftables. RPS hands the packets to the other
//! cores by their flow. On bare metal that can double the throughput; in a
//! VM every hand-off is an expensive interrupt (with two cores it cost a
//! third). `auto` measures it (see `speedtest::calibrate`): both settings
//! with each peer, through its tunnel. A NIC carries the tunnels to several
//! peers and RPS is one setting of the NIC: each tunnel's measurement is
//! kept, and the NIC gets what all of them together speak for ([`choose`]:
//! on only if it brings clearly more in total and no tunnel clearly less);
//! a tunnel that is gone drops out. Only NICs with one queue, on a box with
//! more than one core, where nobody set RPS before; the old value comes
//! back when wanderlan stops, resets, or the setting goes back to `off`.
//!
//! A tunnel interface (`vx…`) has one receive queue: its frames, once
//! unpacked, are handed on by `netif_receive_skb` of the GRO cells of the
//! VXLAN driver, where RPS of that queue applies. Each has one tunnel, so
//! its measurement is that of its peer alone. The uplinks clear the hash of
//! the tunnel packets for it (`wanderlan_core::sys::rehash`): else the
//! frames would keep that of their outer flow, one for a tunnel through NAT.
//!
//! RPS of a VLAN interface or a bond does nothing: their frames come in on
//! the real NIC (where RPS picks the core) and are only handed on to them
//! in `__netif_receive_skb_core`, without RPS. The settings for such a
//! transport go to the NICs below it ([`real_nics`]: the lower interfaces,
//! down to those that are neither).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::{debug, info};
use wanderlan_core::config::RpsMode;

/// Where the NICs are.
const NET: &str = "/sys/class/net";
/// The NICs whose RPS wanderlan may have changed, with their old values:
/// put back by `wanderland --cleanup` and at the start, if the daemon could
/// not do it itself (a crash, a kill).
pub const RECORD: &str = "/var/lib/wanderlan/rps-before";
/// The boot the record belongs to (after a reboot the NICs start anew).
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";
/// The online CPUs, e.g. `0-3,8`.
const CPUS_ONLINE: &str = "/sys/devices/system/cpu/online";
/// The CPUs kept free for other work (`isolcpus`), the same form.
const CPUS_ISOLATED: &str = "/sys/devices/system/cpu/isolated";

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
    /// A setting for a measurement (`auto`).
    lease: Option<Lease>,
    /// What each tunnel received through it, by peer (`auto`).
    tunnels: BTreeMap<String, Measured>,
}

/// What one tunnel received through a NIC with RPS off and on (bit/s).
#[derive(Debug, Clone, Copy)]
struct Measured {
    off_bps: u64,
    on_bps: u64,
    at: Instant,
    /// The tunnel is up: only then it counts for the NIC (one that is down
    /// for a while keeps its measurement).
    up: bool,
}

/// RPS of a NIC set for the measurements of one calibration.
#[derive(Debug, Clone)]
struct Lease {
    on: bool,
    until: Instant,
    /// The peer the calibration is with: only it changes or ends the lease.
    peer: String,
}

/// What a NIC answers while another calibration measures on it.
pub const LEASED: &str = "is being measured with another peer";
/// Why a NIC is not measured where the setting is not `auto`.
pub const FIXED: &str = "is fixed by the setting";

impl Nic {
    /// RPS on now: as the setting says, as measured, or for a measurement.
    fn on(&self) -> bool {
        match (&self.lease, self.mode) {
            (Some(lease), RpsMode::Auto) => lease.on,
            (_, RpsMode::On) => true,
            (_, RpsMode::Off) => false,
            (_, RpsMode::Auto) => decision(self).on,
        }
    }

    /// Writes what [`Nic::on`] says.
    fn apply(&self, name: &str) {
        let value = if self.on() {
            usable_mask()
        } else {
            self.original.clone()
        };
        if let Err(e) = write(&self.path, &value) {
            debug!("Cannot set RPS of {name}: {e}");
        }
    }
}

/// RPS stays on only with at least this share (percent) of what off got,
/// over all tunnels of a NIC: clearly more, not noise.
pub const CLEARLY_MORE: u64 = 110;
/// ... and no tunnel may get less than this share (percent).
const AT_LEAST: u64 = 90;

/// The setting of a NIC from what its tunnels received with RPS off and on
/// (bit/s): on only if clearly more in total, and no tunnel clearly less.
pub fn choose(tunnels: &[(u64, u64)]) -> bool {
    let off: u128 = tunnels.iter().map(|(off, _)| u128::from(*off)).sum();
    let on: u128 = tunnels.iter().map(|(_, on)| u128::from(*on)).sum();
    on > 0
        && on * 100 >= off * u128::from(CLEARLY_MORE)
        && tunnels
            .iter()
            .all(|(off, on)| u128::from(*on) * 100 >= u128::from(*off) * u128::from(AT_LEAST))
}

/// What a NIC keeps, from the measurements of its tunnels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    /// RPS on.
    pub on: bool,
    /// The tunnels measured on it.
    pub tunnels: usize,
    /// What they received with RPS off, together (bit/s).
    pub off_bps: u64,
    /// ... and with RPS on.
    pub on_bps: u64,
}

fn decision(entry: &Nic) -> Decision {
    let measured: Vec<(u64, u64)> = entry
        .tunnels
        .values()
        .filter(|m| m.up)
        .map(|m| (m.off_bps, m.on_bps))
        .collect();
    Decision {
        on: choose(&measured),
        tunnels: measured.len(),
        off_bps: measured
            .iter()
            .fold(0, |sum, (o, _)| sum.saturating_add(*o)),
        on_bps: measured
            .iter()
            .fold(0, |sum, (_, n)| sum.saturating_add(*n)),
    }
}

/// The NICs wanderlan looks after, and what each network of the box wants
/// for which NIC.
#[derive(Debug, Default)]
struct State {
    nics: BTreeMap<String, Nic>,
    wanted: BTreeMap<String, BTreeMap<String, RpsMode>>,
    /// NICs that cannot be changed (several queues, set by someone else,
    /// `/sys` read-only), with why: said once.
    cannot: BTreeMap<String, String>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with<T>(f: impl FnOnce(&mut State) -> T) -> Option<T> {
    let mut guard = STATE.lock().ok()?;
    Some(f(guard.get_or_insert_with(State::default)))
}

/// What network `network` wants: `mode` for each of `nics` (its transport
/// interfaces with `rps_transport`, its trunk ports with `rps_trunk`, its
/// tunnel interfaces with `rps_tunnel`; a VLAN interface or bond stands for
/// the NICs below it, [`real_nics`]). Several networks on one NIC: `auto`
/// before `on` before `off`.
pub fn want(network: &str, nics: BTreeMap<String, RpsMode>) {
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
        let before: Vec<(String, u32)> = state
            .nics
            .iter()
            .map(|(n, nic)| (n.clone(), nic.ifindex))
            .collect();
        state.wanted.insert(network.to_string(), nics);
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
            if let Some(nic) = state.nics.remove(&name) {
                if let Err(e) = write(&nic.path, &nic.original) {
                    debug!("Cannot put back RPS of {name}: {e}");
                }
                info!("RPS of {name} back to how it was");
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
                    nic.apply(&name);
                }
                continue;
            }
            match prepare(&name) {
                Ok(mut nic) => {
                    nic.mode = mode;
                    nic.apply(&name);
                    if mode == RpsMode::On {
                        info!(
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
        if !state
            .nics
            .iter()
            .map(|(n, nic)| (n.clone(), nic.ifindex))
            .eq(before)
        {
            save(state);
        }
    });
}

/// Which of two settings of one NIC wins: `auto` before `on` before `off`.
fn rank(mode: RpsMode) -> u8 {
    match mode {
        RpsMode::Off => 0,
        RpsMode::On => 1,
        RpsMode::Auto => 2,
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
                .unwrap_or_else(|| format!("RPS of {nic} {FIXED} (off; auto measures)")),
        ),
    })
    .unwrap_or_else(|| Some("internal error".into()))
}

/// The mode the settings give `nic` (`off` if none; a real NIC, see
/// [`real_nics`]).
pub fn mode(nic: &str) -> RpsMode {
    with(|state| state.nics.get(nic).map_or(RpsMode::Off, |n| n.mode)).unwrap_or_default()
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
    // Writing the same value back tells whether it can be written at all.
    write(&path, &original)?;
    Ok(Nic {
        path,
        ifindex: index,
        original,
        mode: RpsMode::Off,
        lease: None,
        tunnels: BTreeMap::new(),
    })
}

fn write(path: &Path, value: &str) -> Result<(), String> {
    std::fs::write(path, value).map_err(|e| {
        if e.raw_os_error() == Some(libc::EROFS) {
            "/sys cannot be written here (a container?)".to_string()
        } else {
            format!("{}: {e}", path.display())
        }
    })
}

/// Sets RPS of `nic` (of every NIC below it, [`real_nics`]) for a
/// measurement with `peer`, until `lease` ends (then back to what was
/// decided). Only with `auto`, and not while a calibration with another
/// peer measures on it.
pub fn try_setting(nic: &str, peer: &str, on: bool, lease: Duration) -> Result<(), String> {
    if let Some(why) = cannot(nic) {
        return Err(why);
    }
    real_nics(nic)
        .iter()
        .try_for_each(|real| try_setting_one(real, peer, on, lease))
}

fn try_setting_one(nic: &str, peer: &str, on: bool, lease: Duration) -> Result<(), String> {
    with(|state| {
        let entry = state.nics.get_mut(nic).ok_or("not looked after")?;
        if entry
            .lease
            .as_ref()
            .is_some_and(|l| l.peer != peer && l.until > Instant::now())
        {
            return Err(format!("RPS of {nic} {LEASED}"));
        }
        entry.lease = Some(Lease {
            on,
            until: Instant::now() + lease,
            peer: peer.to_string(),
        });
        let value = if on {
            usable_mask()
        } else {
            entry.original.clone()
        };
        write(&entry.path, &value)
    })
    .unwrap_or_else(|| Err("internal error".into()))
}

/// What the tunnel to `peer` received through `nic` (every NIC below it,
/// [`real_nics`]) with RPS off and on: kept with the others of the NIC,
/// which gets the setting all of them speak for (the measurement's own
/// setting ends). Only with `auto`. What the first of them decided.
pub fn record(nic: &str, peer: &str, off_bps: u64, on_bps: u64) -> Result<Decision, String> {
    if let Some(why) = cannot(nic) {
        return Err(why);
    }
    let mut first = None;
    for real in real_nics(nic) {
        let decided = record_one(&real, peer, off_bps, on_bps)?;
        first.get_or_insert(decided);
    }
    first.ok_or_else(|| "internal error".into())
}

fn record_one(nic: &str, peer: &str, off_bps: u64, on_bps: u64) -> Result<Decision, String> {
    with(|state| {
        let entry = state.nics.get_mut(nic).ok_or("not looked after")?;
        entry.tunnels.insert(
            peer.to_string(),
            Measured {
                off_bps,
                on_bps,
                at: Instant::now(),
                up: true,
            },
        );
        // The measurement's own setting ends, not that of another one.
        if entry.lease.as_ref().is_some_and(|l| l.peer == peer) {
            entry.lease = None;
        }
        entry.apply(nic);
        Ok(decision(entry))
    })
    .unwrap_or_else(|| Err("internal error".into()))
}

/// The tunnels to `up` are up, those to `down` down (their measurements
/// count again when they come back), those to `removed` are no longer
/// configured (their measurements are gone). Their NICs get the setting the
/// tunnels that are up speak for (off without any).
pub fn tunnels(up: &BTreeSet<String>, down: &BTreeSet<String>, removed: &BTreeSet<String>) {
    with(|state| {
        for (name, nic) in &mut state.nics {
            let before = nic.on();
            nic.tunnels.retain(|peer, _| !removed.contains(peer));
            for (peer, measured) in &mut nic.tunnels {
                if up.contains(peer) {
                    measured.up = true;
                } else if down.contains(peer) {
                    measured.up = false;
                }
            }
            if nic.on() != before {
                nic.apply(name);
            }
        }
    });
}

/// Ends the settings for measurements whose time is up (every second).
pub fn expire_leases() {
    with(|state| {
        let now = Instant::now();
        for (name, nic) in &mut state.nics {
            if nic.lease.as_ref().is_some_and(|l| l.until <= now) {
                nic.lease = None;
                nic.apply(name);
            }
        }
    });
}

/// The calibration of `nic` (a real NIC, see [`real_nics`]), for the
/// diagnosis.
pub fn calibrated(nic: &str) -> Option<Calibrated> {
    with(|state| {
        let entry = state.nics.get(nic)?;
        let last = entry.tunnels.values().map(|m| m.at).max()?;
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
        state.cannot.clear();
        for (name, nic) in std::mem::take(&mut state.nics) {
            put_back(&name, &nic.path, nic.ifindex, &nic.original);
        }
        save(state);
    });
}

/// Puts back the old value of one NIC, if it is still the same interface:
/// true if it was written.
fn put_back(name: &str, path: &Path, index: u32, original: &str) -> bool {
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
}

fn boot_id() -> String {
    std::fs::read_to_string(BOOT_ID)
        .unwrap_or_default()
        .trim()
        .to_string()
}

/// Writes the record of the NICs looked after now (removes it without
/// any).
fn save(state: &State) {
    let path = Path::new(RECORD);
    if state.nics.is_empty() {
        if let Err(e) = std::fs::remove_file(path)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            debug!("Cannot remove {RECORD}: {e}");
        }
        return;
    }
    let record = Record {
        boot_id: boot_id(),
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
    let tmp = path.with_extension("new");
    let written = serde_json::to_string_pretty(&record)
        .map_err(std::io::Error::other)
        .and_then(|text| std::fs::write(&tmp, text))
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(e) = written {
        debug!("Cannot write {RECORD}: {e}");
    }
}

/// Puts back what an earlier run of the daemon changed and could not put
/// back itself (a crash, a kill): `wanderland --cleanup` and the start.
pub fn restore_recorded() {
    let Ok(text) = std::fs::read_to_string(RECORD) else {
        return;
    };
    match serde_json::from_str::<Record>(&text) {
        // From another boot: the NICs started anew.
        Ok(record) if record.boot_id == boot_id() => {
            for (name, (path, index, original)) in &record.nics {
                if put_back(name, path, *index, original) {
                    info!("RPS of {name} back to how it was (left by an earlier run)");
                }
            }
        }
        Ok(_) => {}
        Err(e) => debug!("{RECORD}: {e}"),
    }
    if let Err(e) = std::fs::remove_file(RECORD) {
        debug!("Cannot remove {RECORD}: {e}");
    }
}

/// The interface index of `nic`, if it is there.
fn ifindex(nic: &str) -> Option<u32> {
    std::fs::read_to_string(PathBuf::from(NET).join(nic).join("ifindex"))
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
    let mut out: Vec<PathBuf> = std::fs::read_dir(PathBuf::from(NET).join(nic).join("queues"))?
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("rx-"))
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
        // Clearly more in total, none clearly less: on.
        assert!(choose(&[(1_000, 1_200), (1_000, 1_050)]));
        // Within the noise in total: off.
        assert!(!choose(&[(1_000, 1_050), (1_000, 1_080)]));
        // More in total, but one tunnel clearly less: off.
        assert!(!choose(&[(1_000, 2_000), (1_000, 800)]));
        // Nothing measured, nothing arrived: off.
        assert!(!choose(&[]));
        assert!(!choose(&[(0, 0)]));
        // One tunnel alone: 10 % more.
        assert!(choose(&[(1_000, 1_100)]));
        assert!(!choose(&[(1_400, 900)]));
    }

    #[test]
    fn only_tunnels_that_are_up_count_and_a_lease_wins() {
        let at = Instant::now();
        let measured = |off_bps, on_bps, up| Measured {
            off_bps,
            on_bps,
            at,
            up,
        };
        let mut nic = Nic {
            path: PathBuf::new(),
            ifindex: 1,
            original: "0".into(),
            mode: RpsMode::Auto,
            lease: None,
            tunnels: BTreeMap::from([
                ("a".to_string(), measured(1_000, 2_000, true)),
                ("b".to_string(), measured(1_000, 500, false)),
            ]),
        };
        // b is down: a alone speaks for on.
        assert!(nic.on());
        if let Some(b) = nic.tunnels.get_mut("b") {
            b.up = true;
        }
        assert!(!nic.on());
        // A measurement sets it for a while, whatever was decided.
        nic.lease = Some(Lease {
            on: true,
            until: at,
            peer: "c".into(),
        });
        assert!(nic.on());
    }
}
