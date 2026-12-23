//! The daemon's part of the table of the compression of one network
//! ([`wanderlan_core::sys::ctable`]): per peer with a slot, what this box
//! defines towards it (its [`Sender`]) and what it keeps of the peer's
//! definitions (its [`Receiver`]).
//!
//! Every [`TICK`] it looks at the counters of each slot: where definitions
//! came or short packets missed, it reads the slot's entries and tells the
//! peer what it has and what missed ([`probe::Teller`], sealed for the
//! peer's run). Every [`WANTS_EVERY`] it takes the conversations the
//! programs noted without an entry and gives those with enough packets an
//! index; every [`ctable::IDLE_SCAN`] it looks which entries were used and
//! frees those unused for long. The peer's messages confirm or define
//! again ([`Sender::message`]); a new run of the peer's daemon makes every
//! entry define again. All of it goes into the maps of the process
//! ([`ctable::TableMaps::apply`]); where they are not made yet (no program
//! uses them), nothing is written and the next look tries again.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use wanderlan_core::identity::SiteId;
use wanderlan_core::sys::ctable::{self, Message, Op, Receiver, Sender, Stat};

use crate::probe;

/// How often the counters are looked at.
pub const TICK: Duration = Duration::from_millis(50);
/// How often the conversations without an entry are taken.
const WANTS_EVERY: u32 = 2;
/// How often the status is put together (ticks).
const STATUS_EVERY: u32 = 20;

/// A peer of the table here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    /// Its slot on this box.
    pub slot: u8,
    /// It decodes the table (its answers say so) and the programs send it
    /// the table: this box defines entries towards it.
    pub send: bool,
}

/// What the controller tells the table.
#[derive(Debug)]
pub enum Cmd {
    /// The peers of the table now.
    Peers(BTreeMap<SiteId, Peer>),
    /// A message of the table from a peer.
    Message { peer: SiteId, plain: Vec<u8> },
    /// The daemon of a peer started again: its table is gone.
    Restarted(SiteId),
}

/// What the table of one peer stands at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerStatus {
    /// Its slot here.
    pub slot: u8,
    /// This box defines entries towards it.
    pub send: bool,
    /// Nothing is defined before this many seconds (a start of the daemon
    /// that is not the first since the boot, see [`ctable::HOLD`]).
    pub waiting_s: u64,
    /// The entries towards it: confirmed, defining.
    pub confirmed: usize,
    pub defining: usize,
    /// Its entries here (valid and whole).
    pub entries: usize,
    /// The counters of its slot ([`Stat`]).
    pub counters: [u64; ctable::STATS],
}

/// The status of the table of every peer.
pub type Status = BTreeMap<SiteId, PeerStatus>;

/// The table of one peer.
struct State {
    peer: Peer,
    sender: Sender,
    receiver: Receiver,
    /// The counters of its slot at the last look.
    seen: [u64; ctable::STATS],
}

/// Starts the table of a network: it follows `cmds`, tells the peers with
/// `teller`, and says where it stands in `status`. `wait_from`: no index
/// is given before [`ctable::hold`] after it (a start that is not the first
/// since the boot).
pub fn spawn(
    cmds: mpsc::Receiver<Cmd>,
    teller: probe::Teller,
    status: watch::Sender<Status>,
    wait_from: Option<Instant>,
) -> JoinHandle<()> {
    tokio::spawn(run(cmds, teller, status, wait_from))
}

async fn run(
    mut cmds: mpsc::Receiver<Cmd>,
    teller: probe::Teller,
    status: watch::Sender<Status>,
    wait_from: Option<Instant>,
) {
    let mut peers: BTreeMap<SiteId, State> = BTreeMap::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut n: u32 = 0;
    let scan_every = u32::try_from(ctable::IDLE_SCAN.as_millis() / TICK.as_millis()).unwrap_or(200);
    let mut failed: Option<String> = None;
    loop {
        let mut ops = Vec::new();
        tokio::select! {
            cmd = cmds.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    Cmd::Peers(now) => ops.extend(set_peers(&mut peers, &now, wait_from)),
                    Cmd::Message { peer, plain } => {
                        match (peers.get_mut(&peer), Message::decode(&plain)) {
                            (Some(state), Some(m)) => ops.extend(state.sender.message(&m)),
                            (_, None) => debug!("a message of the table that does not decode"),
                            (None, _) => {}
                        }
                    }
                    Cmd::Restarted(peer) => {
                        if let Some(state) = peers.get_mut(&peer) {
                            ops.extend(state.sender.demote());
                        }
                    }
                }
            }
            _ = tick.tick() => {
                n = n.wrapping_add(1);
                if let Some(maps) = ctable::made_table_maps() {
                    look(&maps, &mut peers, &teller);
                    if n.is_multiple_of(WANTS_EVERY) {
                        ops.extend(wants(&maps, &mut peers));
                    }
                    if n.is_multiple_of(scan_every) {
                        ops.extend(scan(&maps, &mut peers));
                    }
                }
                if n.is_multiple_of(STATUS_EVERY) {
                    status.send_replace(status_of(&peers, wait_from));
                }
            }
        }
        if ops.is_empty() {
            continue;
        }
        let Some(maps) = ctable::made_table_maps() else {
            continue;
        };
        let applied = tokio::task::block_in_place(|| maps.apply(&ops));
        match applied {
            Ok(()) => failed = None,
            Err(e) => {
                if failed.as_ref() != Some(&e) {
                    warn!("The table of the compression: {e}");
                }
                failed = Some(e);
            }
        }
    }
}

/// The peers of the table now: those gone free their entries, new ones
/// start (their slot cleared, where the maps are made: another peer may
/// have had it), those whose sending changed start or stop defining.
fn set_peers(
    peers: &mut BTreeMap<SiteId, State>,
    now: &BTreeMap<SiteId, Peer>,
    wait_from: Option<Instant>,
) -> Vec<Op> {
    let mut ops = Vec::new();
    let at = Instant::now();
    peers.retain(|id, state| {
        let keep = now.get(id).is_some_and(|p| p.slot == state.peer.slot);
        if !keep {
            ops.extend(state.sender.free_all(at));
        }
        keep
    });
    for (id, peer) in now {
        match peers.get_mut(id) {
            Some(state) => {
                // (Its table may be the same when it sends again: its epoch
                // stays, see `Sender::demote`.)
                if state.peer.send && !peer.send {
                    ops.extend(state.sender.demote());
                }
                state.peer = *peer;
                state.sender.active = peer.send;
            }
            None => {
                if let Some(maps) = ctable::made_table_maps()
                    && let Err(e) = tokio::task::block_in_place(|| maps.clear(peer.slot))
                {
                    warn!("The table of the compression: {e}");
                }
                let mut sender = Sender::new(peer.slot, wait_from);
                sender.active = peer.send;
                let seen = ctable::made_table_maps()
                    .and_then(|m| m.counters(u32::from(peer.slot)).ok())
                    .unwrap_or_default();
                peers.insert(
                    *id,
                    State {
                        peer: *peer,
                        sender,
                        receiver: Receiver::new(peer.slot, epoch()),
                        seen,
                    },
                );
            }
        }
    }
    ops
}

/// A new epoch of a table here: random (another run, another slot).
fn epoch() -> u64 {
    crate::random::bytes::<8>().map_or_else(
        // (The time instead: another run all the same.)
        |_| {
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            u64::try_from(ns & u128::from(u64::MAX)).unwrap_or(1)
        },
        u64::from_ne_bytes,
    )
}

/// Looks at the counters of every slot: where definitions came or short
/// packets missed (or the peer has to hear that the table is new), reads
/// the slot's entries and tells the peer.
fn look(maps: &ctable::TableMaps, peers: &mut BTreeMap<SiteId, State>, teller: &probe::Teller) {
    let now = ctable::now_units();
    for (id, state) in peers.iter_mut() {
        let Ok(c) = maps.counters(u32::from(state.peer.slot)) else {
            continue;
        };
        let new = c[Stat::RxDef as usize] != state.seen[Stat::RxDef as usize]
            || c[Stat::RxDropped as usize] != state.seen[Stat::RxDropped as usize];
        state.seen = c;
        if !new && !state.receiver.reset {
            continue;
        }
        let Ok(entries) = maps.received(state.peer.slot) else {
            continue;
        };
        for m in state.receiver.looked(&entries, now) {
            if !teller.tell(*id, m.encode()) {
                debug!("the queue of the messages of the table is full");
            }
        }
    }
}

/// The conversations the programs noted without an entry: an index for
/// those with enough packets.
fn wants(maps: &ctable::TableMaps, peers: &mut BTreeMap<SiteId, State>) -> Vec<Op> {
    let Ok(wants) = maps.take_wants() else {
        return Vec::new();
    };
    let now = Instant::now();
    let mut ops = Vec::new();
    for (key, n) in wants {
        if let Some(state) = peers.values_mut().find(|s| s.peer.slot == key.slot) {
            ops.extend(state.sender.want(key.conv, n, now));
        }
    }
    ops
}

/// Which entries were used since the last scan: those unused for long go.
fn scan(maps: &ctable::TableMaps, peers: &mut BTreeMap<SiteId, State>) -> Vec<Op> {
    let now = Instant::now();
    let mut ops = Vec::new();
    for state in peers.values_mut() {
        if let Ok(states) = maps.states(state.peer.slot) {
            let touched: Vec<bool> = states.iter().map(|(_, t)| *t).collect();
            ops.extend(state.sender.scanned(&touched, now));
        }
    }
    ops
}

fn status_of(peers: &BTreeMap<SiteId, State>, wait_from: Option<Instant>) -> Status {
    let waiting_s = wait_from.map_or(0, |at| {
        (at + ctable::hold())
            .saturating_duration_since(Instant::now())
            .as_secs()
    });
    let maps = ctable::made_table_maps();
    peers
        .iter()
        .map(|(id, state)| {
            let (confirmed, defining) = state.sender.counts();
            let entries = maps
                .as_ref()
                .and_then(|m| m.received(state.peer.slot).ok())
                .map_or(0, |e| e.iter().filter(|e| e.conv().is_some()).count());
            (
                *id,
                PeerStatus {
                    slot: state.peer.slot,
                    send: state.peer.send,
                    waiting_s,
                    confirmed,
                    defining,
                    entries,
                    counters: state.seen,
                },
            )
        })
        .collect()
}

/// When this process started to wait before it gives indexes
/// ([`note_start`]), the same for all its networks: none where it need not
/// (or nothing was noted, as in tests).
pub fn wait_from() -> Option<Instant> {
    FROM.get().copied().flatten()
}

static FROM: std::sync::OnceLock<Option<Instant>> = std::sync::OnceLock::new();

/// The file in the state directory that holds the boot of the last start
/// of the daemon (the kernel's boot id).
const MARKER: &str = "compress-table";
/// The kernel's id of this boot.
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Notes the start of the daemon (once, before its networks): whether it
/// waits [`ctable::HOLD`] before it gives indexes, from now.
pub fn note_start(state_dir: &std::path::Path) {
    let _ = FROM.set(start_waits(state_dir).then(Instant::now));
}

/// Whether this start has to wait before it gives indexes: a daemon ran
/// before since the boot (its packets may still be on the way), or that
/// cannot be told. The first start of a boot notes it in the state
/// directory (which, unlike the runtime directory, outlives a stop of the
/// service).
fn start_waits(state_dir: &std::path::Path) -> bool {
    let Ok(boot) = std::fs::read_to_string(BOOT_ID) else {
        return true;
    };
    let boot = boot.trim();
    let path = state_dir.join(MARKER);
    if std::fs::read_to_string(&path).is_ok_and(|s| s.trim() == boot) {
        return true;
    }
    // (Not noted: the next start waits, this one as well.)
    wanderlan_core::sys::record::write(&path, boot.as_bytes()).is_err()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first start of a boot does not wait and notes it; every other
    /// start of the same boot waits; a start where nothing can be noted
    /// waits.
    #[test]
    fn only_the_first_start_of_a_boot_does_not_wait() {
        if !std::path::Path::new(BOOT_ID).exists() {
            return;
        }
        let dir = std::env::temp_dir().join(format!("wl-table-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(dir.join(MARKER));
        assert!(!start_waits(&dir));
        assert!(start_waits(&dir));
        std::fs::write(dir.join(MARKER), "another boot").unwrap();
        assert!(!start_waits(&dir));
        assert!(start_waits(&dir));
        // A state directory that cannot be one: nothing noted, it waits.
        assert!(start_waits(&dir.join(MARKER)));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
