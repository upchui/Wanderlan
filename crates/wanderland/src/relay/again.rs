//! The devices behind the tunnels, asked for as soon as the bridges forgot
//! them.
//!
//! The daemon makes its bridges forget what they learned when the topology
//! changes, and the mirror of their FDBs ([`super::intercept`]) is empty
//! from then on: B1 splits no SYN to a MAC the bridge would flood. A device
//! that says nothing of its own stays unknown, and the next connection to it
//! passes unsplit to its end. So what was mirrored is remembered over the
//! flush, and every such device is asked for its MAC right after it
//! ([`Again::ask`]): an ARP request (a neighbour solicitation where it is
//! known by IPv6 only) to its own MAC, into the tunnel it was behind. It is
//! never a probe ([`ask::question_to`]): the device may be a box that started
//! again and is just checking whether its address is free.
//!
//! What is remembered never decides where a frame goes. A question is all it
//! makes, and only the device's own answer has the bridge learn it, wherever
//! it comes in; the mirror takes it from there as ever. One that moved to a
//! port of this box, or is off, does not answer behind the tunnel, and
//! nothing leads there.
//!
//! The flushes that follow the first one of a change ([`Again::confirm`])
//! ask before the bridges forget: a device whose answer comes, or anything
//! else of it, stays known without a gap, and only what did not show since
//! the question is forgotten ([`unseen`]). A bridge has nothing after it that
//! it would not have learned after a flush at that moment.
//!
//! Some devices answer nobody they have no way to (Linux with strict reverse
//! path filtering, or with loose and without a default route). Who did not
//! answer the first question is asked once more in the name of a device that
//! is at a port of this box in the same network ([`locals`]): it has a way
//! there, the answer comes back through the same tunnel, and what the device
//! notes of the question is true.
//!
//! The devices are also kept over a restart ([`Again::keep`], in the state
//! directory): the bridges are new then and know none, and the daemon asks for
//! them as soon as their tunnels are there.
//!
//! The question needs an address of the device: the one its ARP and ND said
//! lately ([`wanderlan_core::sys::neigh`]), else the one a split went to
//! ([`Again::spoke`]). A device with neither is not asked (a router whose own
//! address nobody asked for, say).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use tokio::time::Instant;
use tracing::debug;
use wanderlan_core::breakout::parse_mac;
use wanderlan_core::fwcheck::ask;
use wanderlan_core::sys::clsact;
use wanderlan_core::sys::neigh::Neighbour;
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::observe::{FdbEntry, ObserveOps as _};
use wanderlan_core::sys::relay_hook::{self, FdbKey};
use wanderlan_core::sys::tc::TcOps as _;
use wanderlan_core::topology;

use crate::rawframe;

/// When the devices are asked, from the flush on: those that are not back
/// by then.
const ASKS: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_millis(300),
    Duration::from_secs(1),
];
/// The most devices asked after a flush: first those a split went to.
const MOST: usize = 1024;
/// So many frames go out at once, and then a pause.
const AT_ONCE: usize = 32;
const PAUSE: Duration = Duration::from_millis(10);
/// How long the devices that did not answer are asked for again with the next
/// flush (a tunnel that is not there yet: the daemon makes the bridges forget
/// again 10 and 30 s later).
const KEPT: Duration = Duration::from_secs(60);
/// So long after the first question the bridges forget what did not show
/// since ([`Again::confirm`]): the last of [`ASKS`] and a moment for the
/// answer.
pub const CONFIRMED: Duration = Duration::from_millis(1500);
/// The first of those questions goes out so long after the time from which on
/// a device has to show: the ages of the bridges are in steps of 10 ms.
const STEP: Duration = Duration::from_millis(20);

/// In whose name a device is asked that did not answer: so many others at
/// most, and each heard within this time (an address may get another owner).
const NAMES: usize = 2;
const HEARD: Duration = Duration::from_secs(600);

/// The file of the devices for the next start (in the state directory), and
/// how long ago each may have been there last.
pub const DEVICES: &str = "relay-devices.json";
const KEEPS: Duration = Duration::from_secs(24 * 3600);

/// What is remembered of the devices behind the tunnels.
#[derive(Debug, Default)]
pub struct Again {
    /// The address a split last went to, by device.
    spoken: Mutex<BTreeMap<FdbKey, IpAddr>>,
    asked: Mutex<Asked>,
    /// Those of the last run whose tunnels are not there yet.
    former: Mutex<Vec<Kept>>,
}

/// The devices as they are kept over a restart.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Store {
    devices: Vec<Kept>,
}

/// One of them: the numbers of the interfaces are others after a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    bridge: String,
    vlan: u16,
    mac: [u8; 6],
    tunnel: String,
    /// When it was there last (s since 1970): one that does not answer after
    /// a start is kept for the next one as it was.
    seen: u64,
    #[serde(flatten)]
    known: Known,
}

/// The time of the wall clock (s since 1970).
fn unix_now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs())
}

/// What the last flush had asked.
#[derive(Debug, Default)]
struct Asked {
    /// How many there were: an older one stops asking.
    flushes: u64,
    /// The devices that are not back, with the tunnels they were behind, and
    /// when the bridges forgot them.
    missing: BTreeMap<FdbKey, u32>,
    at: Option<Instant>,
    /// When each device asked for was there last (s since 1970).
    seen: BTreeMap<FdbKey, u64>,
    /// What the last run knew of those of them it had.
    former: BTreeMap<FdbKey, Known>,
}

/// The addresses of a device, the best first; in whose name it is asked where
/// it does not answer, and when those were heard (s since 1970).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    addresses: Vec<IpAddr>,
    names: Vec<Named>,
    heard: u64,
}

/// A device to be asked: the tunnel (its VXLAN port), and what is known of it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Device {
    key: FdbKey,
    vx: u32,
    known: Known,
}

/// A device in whose name another one is asked: its MAC and address.
type Named = ([u8; 6], Ipv4Addr);

impl Device {
    /// What it is asked the `nth` time: first for its best address, then for
    /// each it has, and in the names of others.
    fn questions(&self, nth: usize) -> Vec<(IpAddr, Option<Named>)> {
        let Known {
            addresses, names, ..
        } = &self.known;
        let own = addresses.iter().map(|a| (*a, None));
        if nth == 0 {
            return own.take(1).collect();
        }
        let v4 = addresses.iter().find(|a| a.is_ipv4());
        let named = |a: &IpAddr| names.iter().map(|n| (*a, Some(*n))).collect();
        let named: Vec<_> = v4.map(named).unwrap_or_default();
        own.chain(named).collect()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Again {
    /// A split goes to `address`, whose frames have the MAC of `device`
    /// (that of a router, where it is not in the network itself: the router
    /// does not answer for it then).
    pub fn spoke(&self, device: FdbKey, address: IpAddr) {
        let mut spoken = lock(&self.spoken);
        let max = usize::try_from(relay_hook::FDB_MAX).unwrap_or(usize::MAX);
        if spoken.len() < max || spoken.contains_key(&device) {
            spoken.insert(device, address);
        }
    }

    /// The bridges forgot the `mirrored` devices (with their tunnels) now:
    /// asks for each that is not `back`, until it is or has been asked
    /// [`ASKS`] times.
    pub async fn ask(
        &self,
        net: &Netlink,
        mirrored: BTreeMap<FdbKey, u32>,
        back: impl Fn(FdbKey) -> bool + Sync,
    ) {
        let returned = self.returned(crate::sockopt::ifindex);
        let (flush, wanted) = self.forgot(mirrored, returned, Instant::now());
        self.asks(net, flush, wanted, Mirror(back)).await;
    }

    /// The bridges are to forget the `mirrored` devices (with their tunnels)
    /// where they do not show from `began` on: asks for each until one of
    /// them has seen it since, or it has been asked [`ASKS`] times.
    pub async fn confirm(&self, net: &Netlink, mirrored: BTreeMap<FdbKey, u32>, began: Instant) {
        let returned = self.returned(crate::sockopt::ifindex);
        let (flush, wanted) = self.forgot(mirrored, returned, began);
        tokio::time::sleep_until(began + STEP).await;
        self.asks(net, flush, wanted, Fdbs { net, began }).await;
    }

    /// The questions of flush number `flush` to the devices of `wanted`,
    /// with the tunnels they were behind.
    async fn asks(
        &self,
        net: &Netlink,
        flush: u64,
        wanted: BTreeMap<FdbKey, u32>,
        shown: impl Shown,
    ) {
        if wanted.is_empty() {
            return;
        }
        let known = wanted.len();
        let Some((devices, tunnels)) = self.known(net, wanted).await else {
            return;
        };
        let send = |device: &Device, (address, other): (IpAddr, Option<Named>)| {
            if let Some((name, own)) = tunnels.get(&device.vx) {
                let (mac, vlan) = (device.key.mac, device.key.vlan);
                let frame = match (address, other) {
                    (IpAddr::V4(v4), Some(o)) => ask::question_for(v4, mac, o, *own, vlan),
                    _ => ask::question_to(address, mac, *own, vlan),
                };
                if let Err(e) = rawframe::send(name, &frame) {
                    debug!("Lane relay: {name}: {e}");
                }
            }
        };
        self.questions(flush, known, &devices, shown, send).await;
    }

    /// The devices of `wanted` with an address, and name and MAC of their
    /// tunnels.
    async fn known(
        &self,
        net: &Netlink,
        wanted: BTreeMap<FdbKey, u32>,
    ) -> Option<(Vec<Device>, BTreeMap<u32, (String, [u8; 6])>)> {
        // The map of the addresses has thousands of entries, a system call
        // each: off the threads of the runtime.
        let (sys, vxs) = (net.clone(), tunnels_of(&wanted));
        let read = tokio::task::spawn_blocking(move || {
            let heard = match sys.devices() {
                Ok(devices) => devices.neighbours,
                Err(e) => {
                    debug!("Lane relay: the devices' addresses are not read: {e}");
                    Vec::new()
                }
            };
            let ports = heard.iter().map(|n| n.ifindex).collect();
            (locals(&heard, &trunks(ports)), heard, named(&vxs))
        });
        let (locals, heard, tunnels) = read.await.ok()?;
        let former = lock(&self.asked).former.clone();
        let spoken = lock(&self.spoken).clone();
        let devices = devices(wanted, &spoken, &heard, &locals, &former, unix_now());
        Some((devices, tunnels))
    }

    /// Keeps the `mirrored` devices (with their tunnels), and those asked for
    /// that did not answer yet, in the state directory `dir` for the next
    /// start.
    pub async fn keep(&self, net: &Netlink, mut mirrored: BTreeMap<FdbKey, u32>, dir: &Path) {
        // (Those that are not back were there when the bridges forgot them.)
        let mut away = BTreeMap::new();
        {
            let asked = lock(&self.asked);
            for (k, vx) in &asked.missing {
                if let Entry::Vacant(e) = mirrored.entry(*k) {
                    e.insert(*vx);
                    away.insert(*k, asked.seen.get(k).copied().unwrap_or_default());
                }
            }
        }
        let now = unix_now();
        let mut devices = match self.known(net, mirrored).await {
            Some((devices, _)) => kept(
                devices,
                |k| away.get(k).copied().unwrap_or(now),
                clsact::name_of,
            ),
            None => Vec::new(),
        };
        // (Those whose tunnel did not come up in this run.)
        devices.extend(lock(&self.former).iter().cloned());
        devices.truncate(MOST);
        let (path, store) = (dir.join(DEVICES), Store { devices });
        let write = move || {
            let text = serde_json::to_string(&store)?;
            crate::files::write_atomic(&path, &text)
        };
        match tokio::task::spawn_blocking(write).await {
            Ok(Err(e)) => debug!("Lane relay: its devices are not kept: {e:#}"),
            Err(e) => debug!("Lane relay: its devices are not kept: {e}"),
            Ok(Ok(())) => {}
        }
    }

    /// The devices the last run kept in the state directory `dir`.
    pub fn restore(&self, dir: &Path) {
        let text = std::fs::read_to_string(dir.join(DEVICES)).ok();
        let store = text.and_then(|t| serde_json::from_str::<Store>(&t).ok());
        let Some(mut store) = store else {
            return;
        };
        // (Nothing of a time that is yet to come: the clock went back.)
        let now = unix_now();
        let within =
            |at: u64, most: Duration| now.checked_sub(at).is_some_and(|age| age < most.as_secs());
        store.devices.retain(|d| within(d.seen, KEEPS));
        for d in &mut store.devices {
            if !within(d.known.heard, HEARD) {
                d.known.names.clear();
            }
        }
        debug!(
            "Lane relay: {} devices of the last run",
            store.devices.len()
        );
        *lock(&self.former) = store.devices;
    }

    /// The devices of the last run whose tunnels are there now, with those:
    /// they are asked for from now on like any the bridges forgot. `index`:
    /// the number of an interface (0: there is none).
    fn returned(&self, index: impl Fn(&str) -> u32) -> BTreeMap<FdbKey, u32> {
        let mut former = lock(&self.former);
        let mut asked = lock(&self.asked);
        let mut there = BTreeMap::new();
        former.retain(|d| {
            let (net, vx) = (index(&d.bridge), index(&d.tunnel));
            if net == 0 || vx == 0 {
                return true;
            }
            let (vlan, mac) = (d.vlan, d.mac);
            let key = FdbKey { net, vlan, mac };
            there.insert(key, vx);
            asked.former.insert(key, d.known.clone());
            asked.seen.entry(key).or_insert(d.seen);
            false
        });
        there
    }

    /// A flush that made the bridges forget the `mirrored` devices, those of
    /// the last run whose tunnels are there now (`returned`) with them: its
    /// number and all to be asked, with those of the last one that did not
    /// answer yet.
    fn forgot(
        &self,
        mirrored: BTreeMap<FdbKey, u32>,
        returned: BTreeMap<FdbKey, u32>,
        now: Instant,
    ) -> (u64, BTreeMap<FdbKey, u32>) {
        let mut asked = lock(&self.asked);
        let mut wanted = std::mem::take(&mut asked.missing);
        let young = |at: Instant| now.saturating_duration_since(at) < KEPT;
        if !asked.at.is_some_and(young) {
            wanted.clear();
        }
        let there = unix_now();
        asked.seen.extend(mirrored.keys().map(|k| (*k, there)));
        // (A device is behind the tunnel it was behind last.)
        wanted.extend(returned);
        wanted.extend(mirrored);
        asked.seen.retain(|k, _| wanted.contains_key(k));
        asked.former.retain(|k, _| wanted.contains_key(k));
        asked.flushes += 1;
        asked.at = Some(now);
        asked.missing.clone_from(&wanted);
        lock(&self.spoken).retain(|k, _| wanted.contains_key(k));
        (asked.flushes, wanted)
    }

    /// The questions of flush number `flush` to `devices` (of `known`
    /// ones), with `send`.
    async fn questions(
        &self,
        flush: u64,
        known: usize,
        devices: &[Device],
        shown: impl Shown,
        send: impl Fn(&Device, (IpAddr, Option<Named>)),
    ) {
        let began = Instant::now();
        for (n, after) in ASKS.into_iter().enumerate() {
            tokio::time::sleep_until(began + after).await;
            let there = shown.of(devices.iter().map(|d| d.key).collect()).await;
            let open = devices.iter().filter(|d| !there.contains(&d.key));
            let open: Vec<_> = open
                .flat_map(|d| d.questions(n).into_iter().map(move |q| (d, q)))
                .collect();
            for (i, some) in open.chunks(AT_ONCE).enumerate() {
                if i > 0 {
                    tokio::time::sleep(PAUSE).await;
                }
                // (The next flush asks for all of them.)
                if lock(&self.asked).flushes != flush {
                    return;
                }
                for (device, question) in some {
                    send(device, *question);
                }
            }
            if open.is_empty() {
                break;
            }
        }
        // The last ones have a moment for their answer.
        tokio::time::sleep(ASKS[1]).await;
        let all = lock(&self.asked).missing.keys().copied().collect();
        let there = shown.of(all).await;
        let mut asked = lock(&self.asked);
        if asked.flushes != flush {
            return;
        }
        asked.missing.retain(|k, _| !there.contains(k));
        debug!(
            "Lane relay: {known} devices behind its tunnels {}: {} asked, {} not there",
            shown.word(),
            devices.len(),
            asked.missing.len()
        );
    }
}

/// Where a device that is there shows.
trait Shown {
    /// Those of `devices` that did.
    async fn of(&self, devices: BTreeSet<FdbKey>) -> BTreeSet<FdbKey>;

    /// What became of them, for the log.
    fn word(&self) -> &'static str;
}

/// In the mirror of the FDBs, which a flush emptied: `0` has it there.
struct Mirror<F>(F);

impl<F: Fn(FdbKey) -> bool + Sync> Shown for Mirror<F> {
    async fn of(&self, mut devices: BTreeSet<FdbKey>) -> BTreeSet<FdbKey> {
        devices.retain(|k| self.0(*k));
        devices
    }

    fn word(&self) -> &'static str {
        "were forgotten by the bridges"
    }
}

/// In the FDBs, which have it all along: a bridge saw it since `began`.
struct Fdbs<'a> {
    net: &'a Netlink,
    began: Instant,
}

impl Shown for Fdbs<'_> {
    async fn of(&self, mut devices: BTreeSet<FdbKey>) -> BTreeSet<FdbKey> {
        let since = self.began.elapsed();
        match self.net.fdb().await {
            Ok(entries) => {
                let old = |e: &FdbEntry| unseen(e, since);
                let seen = entries.iter().filter(|e| !old(e)).filter_map(key_of);
                let seen: BTreeSet<FdbKey> = seen.collect();
                devices.retain(|k| seen.contains(k));
            }
            Err(e) => {
                debug!("Lane relay: the bridges' FDBs are not read: {e}");
                devices.clear();
            }
        }
        devices
    }

    fn word(&self) -> &'static str {
        "are to show"
    }
}

/// The device of an entry of a bridge's FDB.
pub fn key_of(entry: &FdbEntry) -> Option<FdbKey> {
    Some(FdbKey {
        net: entry.bridge?,
        vlan: entry.vlan?,
        mac: entry.mac,
    })
}

/// A bridge learned `entry` and saw nothing of it for `since` (or does not
/// say when it did).
pub fn unseen(entry: &FdbEntry, since: Duration) -> bool {
    !entry.permanent && entry.updated.is_none_or(|age| age >= since)
}

/// The VXLAN ports of `wanted`, each once.
fn tunnels_of(wanted: &BTreeMap<FdbKey, u32>) -> Vec<u32> {
    let mut vxs: Vec<u32> = wanted.values().copied().collect();
    vxs.sort_unstable();
    vxs.dedup();
    vxs
}

/// Name and MAC of the interfaces of `vxs`. A question comes from the
/// tunnel's own MAC: the bridge has it as its own, and an answer to it ends
/// here.
fn named(vxs: &[u32]) -> BTreeMap<u32, (String, [u8; 6])> {
    let of = |vx: &u32| {
        let name = clsact::name_of(*vx)?;
        let mac = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).ok()?;
        Some((*vx, (name, parse_mac(mac.trim())?)))
    };
    vxs.iter().filter_map(of).collect()
}

/// The bridge of each of `ports` that is one of this box: none of the
/// tunnels.
fn trunks(ports: BTreeSet<u32>) -> BTreeMap<u32, u32> {
    let bridge = |port: u32| {
        let name = clsact::name_of(port).filter(|n| !topology::is_tunnel_name(n))?;
        let master = format!("/sys/class/net/{name}/master/ifindex");
        let master = std::fs::read_to_string(master).ok()?;
        Some((port, master.trim().parse().ok()?))
    };
    ports.into_iter().filter_map(bridge).collect()
}

/// The devices at the `trunks` of this box (port → bridge) that said an IPv4
/// address lately, by bridge and VLAN, the last heard first. None whose
/// address another one said after it: wherever that is, it has it now.
fn locals(heard: &[Neighbour], trunks: &BTreeMap<u32, u32>) -> BTreeMap<(u32, u16), Vec<Named>> {
    let mut last: BTreeMap<(u16, IpAddr), &Neighbour> = BTreeMap::new();
    for n in heard {
        let now = last.entry((n.vid, n.ip)).or_insert(n);
        if n.age < now.age {
            *now = n;
        }
    }
    let mut last: Vec<&Neighbour> = last.into_values().filter(|n| n.age < HEARD).collect();
    last.sort_by_key(|n| n.age);
    let mut found: BTreeMap<(u32, u16), Vec<Named>> = BTreeMap::new();
    for n in last {
        if let (Some(bridge), IpAddr::V4(ip)) = (trunks.get(&n.ifindex), n.ip) {
            let of = found.entry((*bridge, n.vid)).or_default();
            of.push((n.mac, ip));
        }
    }
    found
}

/// Those of `locals` in whose name the device with `address` is asked: with
/// the longest start in common, so the most likely in its network.
fn names(address: Ipv4Addr, locals: &[Named]) -> Vec<Named> {
    let far = |n: &Named| u32::from(n.1) ^ u32::from(address);
    let mut near: Vec<Named> = locals.iter().filter(|n| far(n) != 0).copied().collect();
    near.sort_by_key(|n| std::cmp::Reverse(far(n).leading_zeros()));
    near.truncate(NAMES);
    near
}

/// `devices` for the next start (`seen`: when each was there last; `name`:
/// that of an interface by its number).
fn kept(
    devices: Vec<Device>,
    seen: impl Fn(&FdbKey) -> u64,
    name: impl Fn(u32) -> Option<String>,
) -> Vec<Kept> {
    let of = |d: Device| {
        Some(Kept {
            bridge: name(d.key.net)?,
            vlan: d.key.vlan,
            mac: d.key.mac,
            tunnel: name(d.vx)?,
            seen: seen(&d.key),
            known: d.known,
        })
    };
    devices.into_iter().filter_map(of).collect()
}

/// Those of `wanted` that have an address: of each what its ARP or ND said
/// last (`heard`), then what a split went to (`spoken`), IPv4 before IPv6,
/// and the [`names`] of the `locals` of its VLAN; where this run knows
/// nothing, what the last one did (`former`). It is `now` (s since 1970).
/// [`MOST`] at most, first those a split went to.
fn devices(
    wanted: BTreeMap<FdbKey, u32>,
    spoken: &BTreeMap<FdbKey, IpAddr>,
    heard: &[Neighbour],
    locals: &BTreeMap<(u32, u16), Vec<Named>>,
    former: &BTreeMap<FdbKey, Known>,
    now: u64,
) -> Vec<Device> {
    let mut said: BTreeMap<(u32, u16, [u8; 6]), Vec<&Neighbour>> = BTreeMap::new();
    for n in heard {
        said.entry((n.ifindex, n.vid, n.mac)).or_default().push(n);
    }
    let mut found: Vec<Device> = wanted
        .into_iter()
        .filter_map(|(key, vx)| {
            let of = said.get(&(vx, key.vlan, key.mac));
            let mut of: Vec<&Neighbour> = of.cloned().unwrap_or_default();
            of.sort_by_key(|n| n.age);
            let of = |v4: bool| of.iter().map(|n| n.ip).find(|ip| ip.is_ipv4() == v4);
            let split = |v4: bool| spoken.get(&key).copied().filter(|ip| ip.is_ipv4() == v4);
            let mut addresses: Vec<IpAddr> = [of(true), split(true), of(false), split(false)]
                .into_iter()
                .flatten()
                .collect();
            addresses.dedup();
            let known = former.get(&key);
            if let Some(known) = known.filter(|_| addresses.is_empty()) {
                addresses.clone_from(&known.addresses);
            }
            let v4 = addresses.iter().find_map(|a| match a {
                IpAddr::V4(v4) => Some(*v4),
                IpAddr::V6(_) => None,
            });
            let near = v4.zip(locals.get(&(key.net, key.vlan)));
            let mut names = near.map_or_else(Vec::new, |(v4, locals)| names(v4, locals));
            let mut heard = now;
            if let Some(known) = known.filter(|_| names.is_empty()) {
                names.clone_from(&known.names);
                heard = known.heard;
            }
            (!addresses.is_empty()).then_some(Device {
                key,
                vx,
                known: Known {
                    addresses,
                    names,
                    heard,
                },
            })
        })
        .collect();
    found.sort_by_key(|d| !spoken.contains_key(&d.key));
    found.truncate(MOST);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(mac: u8) -> FdbKey {
        FdbKey {
            net: 10,
            vlan: 20,
            mac: [2, 0, 0, 0, 0, mac],
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The device of `key(mac)` behind port 11 said `address` so many
    /// seconds ago.
    fn heard(mac: u8, address: &str, age: u64) -> Neighbour {
        Neighbour {
            ifindex: 11,
            vid: 20,
            ip: ip(address),
            mac: key(mac).mac,
            age: Duration::from_secs(age),
        }
    }

    /// What `again` asks for of `wanted` with what splits said alone.
    fn listed(again: &Again, wanted: BTreeMap<FdbKey, u32>) -> Vec<Device> {
        let spoken = lock(&again.spoken).clone();
        devices(wanted, &spoken, &[], &BTreeMap::new(), &BTreeMap::new(), 0)
    }

    #[test]
    fn the_devices_of_the_last_run_are_asked_for_once_their_tunnels_are_there() {
        let dir = std::env::temp_dir().join(format!("wl-again-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = |i: u32| match i {
            10 => Some("br0".to_string()),
            11 => Some("vxa".to_string()),
            12 => Some("vxb".to_string()),
            _ => None,
        };
        let start = unix_now();
        let device = |mac: u8, vx: u32, heard: u64| Device {
            key: key(mac),
            vx,
            known: Known {
                addresses: vec![ip("192.0.2.1"), ip("2001:db8::1")],
                names: vec![(key(21).mac, Ipv4Addr::new(192, 0, 2, 21))],
                heard,
            },
        };
        // The first one was there `seen`, and in whose name it is asked was
        // heard then; the second one is there now.
        let store = |seen: u64| {
            let devices = vec![
                device(1, 11, seen),
                device(2, 12, start),
                device(3, 13, start),
            ];
            let at = |k: &FdbKey| if *k == key(1) { seen } else { start };
            let devices = kept(devices, at, name);
            // (One behind a tunnel that is gone is not kept.)
            assert_eq!(devices.len(), 2);
            let text = serde_json::to_string(&Store { devices }).unwrap();
            std::fs::write(dir.join(DEVICES), text).unwrap();
            let again = Again::default();
            again.restore(&dir);
            again
        };
        let again = store(start - 100);
        // The numbers are others now; only the first tunnel is there.
        let index = |second: u32| {
            move |name: &str| match name {
                "br0" => 30,
                "vxa" => 31,
                "vxb" => second,
                _ => 0,
            }
        };
        let now = |mac: u8| FdbKey {
            net: 30,
            ..key(mac)
        };
        let there = again.returned(index(0));
        assert_eq!(there, [(now(1), 31)].into());
        let (_, wanted) = again.forgot(BTreeMap::new(), there, Instant::now());
        let former = lock(&again.asked).former.clone();
        let none = BTreeMap::new();
        let asked = devices(wanted, &BTreeMap::new(), &[], &none, &former, start);
        let first = Device {
            key: now(1),
            ..device(1, 31, start - 100)
        };
        assert_eq!(asked, [first]);
        // That it is asked for does not make it one that was there: it is
        // kept for the next start as before, until it answers.
        let seen = |again: &Again| lock(&again.asked).seen[&now(1)];
        assert_eq!(seen(&again), start - 100);
        again.forgot(BTreeMap::new(), BTreeMap::new(), Instant::now());
        assert_eq!(seen(&again), start - 100);
        again.forgot([(now(1), 31)].into(), BTreeMap::new(), Instant::now());
        assert!(seen(&again) >= start);
        // The other one later, and each once.
        assert_eq!(again.returned(index(32)), [(now(2), 32)].into());
        assert!(again.returned(index(32)).is_empty());
        // In nobody's name after ten minutes, and not at all after a day, or
        // where the clock went back. Each by itself.
        let names = |seen: u64| -> Vec<usize> {
            let again = store(seen);
            let former = lock(&again.former);
            former.iter().map(|d| d.known.names.len()).collect()
        };
        assert_eq!(names(start - 60), [1, 1]);
        assert_eq!(names(start - 660), [0, 1]);
        assert_eq!(names(start - 25 * 3600), [1]);
        assert_eq!(names(start + 3600), [1]);
        // One of a version that wrote no such times is none.
        std::fs::write(dir.join(DEVICES), r#"{"at":1,"devices":[{"vlan":1}]}"#).unwrap();
        let again = Again::default();
        again.restore(&dir);
        assert!(lock(&again.former).is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_device_is_asked_for_what_it_said_last_then_for_what_a_split_went_to() {
        let wanted: BTreeMap<_, _> =
            [(key(1), 11), (key(2), 11), (key(3), 11), (key(4), 11)].into();
        let spoken = [
            (key(2), ip("192.0.2.2")),
            (key(3), ip("192.0.2.33")),
            (key(9), ip("192.0.2.9")),
        ];
        let mut said = vec![
            heard(1, "2001:db8::1", 1),
            heard(1, "192.0.2.11", 60),
            heard(1, "192.0.2.1", 5),
            heard(3, "192.0.2.3", 5),
        ];
        // One behind another tunnel, and one in another VLAN, are no
        // addresses of these.
        said.push(Neighbour {
            ifindex: 12,
            ..heard(4, "192.0.2.4", 1)
        });
        said.push(Neighbour {
            vid: 30,
            ..heard(4, "192.0.2.44", 1)
        });
        let of = |mac: u8, addresses: &[&str]| Device {
            key: key(mac),
            vx: 11,
            known: Known {
                addresses: addresses.iter().map(|a| ip(a)).collect(),
                names: Vec::new(),
                heard: 7,
            },
        };
        assert_eq!(
            devices(
                wanted,
                &spoken.into(),
                &said,
                &BTreeMap::new(),
                &BTreeMap::new(),
                7
            ),
            [
                of(2, &["192.0.2.2"]),
                of(3, &["192.0.2.3", "192.0.2.33"]),
                of(1, &["192.0.2.1", "2001:db8::1"]),
            ]
        );
    }

    #[test]
    fn who_does_not_answer_is_asked_in_the_name_of_a_device_of_its_network() {
        let at = |port: u32, mac: u8, address: &str, age: u64| Neighbour {
            ifindex: port,
            ..heard(mac, address, age)
        };
        // Port 3 is a trunk of the bridge 10, port 4 one of another bridge,
        // port 11 a tunnel.
        let said = [
            at(11, 1, "192.0.2.1", 1),
            at(3, 21, "198.51.100.21", 1),
            at(3, 22, "192.0.2.200", 2),
            at(3, 23, "192.0.2.23", 3),
            at(3, 24, "192.0.2.24", 4),
            at(3, 24, "2001:db8::24", 1),
            at(4, 25, "192.0.2.2", 1),
            // Not lately; and an address that is another's meanwhile, behind
            // the tunnel.
            at(3, 26, "192.0.2.3", 600),
            at(3, 27, "192.0.2.5", 20),
            at(11, 28, "192.0.2.5", 10),
        ];
        let locals = locals(&said, &[(3, 10), (4, 12)].into());
        let named = |mac: u8, address: [u8; 4]| (key(mac).mac, Ipv4Addr::from(address));
        let at_port_3 = [
            named(21, [198, 51, 100, 21]),
            named(22, [192, 0, 2, 200]),
            named(23, [192, 0, 2, 23]),
            named(24, [192, 0, 2, 24]),
        ];
        assert_eq!(locals[&(10, 20)], at_port_3);
        assert_eq!(locals[&(12, 20)], [named(25, [192, 0, 2, 2])]);

        let wanted: BTreeMap<_, _> = [(key(1), 11)].into();
        let none = BTreeMap::new();
        let asked = devices(wanted, &BTreeMap::new(), &said, &locals, &none, 0);
        let [device] = &asked[..] else {
            panic!("{asked:?}")
        };
        // (The nearest addresses, not one of another network.)
        assert_eq!(device.known.names, at_port_3[2..]);
        let address = ip("192.0.2.1");
        assert_eq!(device.questions(0), [(address, None)]);
        let all = [
            (address, None),
            (address, Some(at_port_3[2])),
            (address, Some(at_port_3[3])),
        ];
        assert_eq!(device.questions(1), all);
        assert_eq!(device.questions(2), all);
        // By IPv6 every device answers: in no other's name.
        let v6 = Device {
            known: Known {
                addresses: vec![ip("2001:db8::1")],
                ..device.known.clone()
            },
            ..device.clone()
        };
        assert_eq!(v6.questions(1), [(ip("2001:db8::1"), None)]);
        // Never in its own name (another one had its address once).
        assert!(names(Ipv4Addr::new(192, 0, 2, 23), &at_port_3[2..3]).is_empty());
    }

    #[test]
    fn no_more_than_so_many_are_asked_and_those_of_splits_first() {
        let many = u32::try_from(MOST).unwrap() + 100;
        let key = |n: u32| {
            let [_, b, c, d] = n.to_be_bytes();
            FdbKey {
                mac: [2, 0, 0, b, c, d],
                ..key(0)
            }
        };
        let wanted: BTreeMap<_, _> = (0..many).map(|n| (key(n), 11)).collect();
        let heard: Vec<Neighbour> = (0..many)
            .map(|n| Neighbour {
                mac: key(n).mac,
                ..heard(0, "192.0.2.1", 1)
            })
            .collect();
        let last = key(many - 1);
        let spoken = [(last, ip("192.0.2.7"))].into();
        let none = BTreeMap::new();
        let asked = devices(wanted, &spoken, &heard, &BTreeMap::new(), &none, 0);
        assert_eq!(asked.len(), MOST);
        assert_eq!(asked[0].key, last);
    }

    #[test]
    fn forgotten_is_what_a_bridge_learned_and_did_not_see_since() {
        let ms = Duration::from_millis;
        let entry = |age: Option<u64>| FdbEntry {
            mac: key(1).mac,
            vlan: Some(20),
            port: 11,
            bridge: Some(10),
            permanent: false,
            updated: age.map(ms),
        };
        assert_eq!(key_of(&entry(None)), Some(key(1)));
        // The question 1500 ms ago, the answer to it 20 ms later.
        for (age, gone) in [(1480, false), (0, false), (1500, true), (90_000, true)] {
            assert_eq!(unseen(&entry(Some(age)), ms(1500)), gone, "{age}");
        }
        assert!(unseen(&entry(None), ms(1500)));
        let own = FdbEntry {
            permanent: true,
            ..entry(Some(90_000))
        };
        assert!(!unseen(&own, ms(1500)));
    }

    #[tokio::test(start_paused = true)]
    async fn who_did_not_answer_is_asked_again_and_with_the_next_flush() {
        let again = Again::default();
        let known: BTreeMap<_, _> = [(key(1), 11), (key(2), 11), (key(3), 11)].into();
        for mac in 1..=3 {
            again.spoke(key(mac), ip("192.0.2.1"));
        }
        // Device 1 answers at once, 2 at the second question, 3 never.
        let (sent, began) = (Mutex::new(Vec::new()), Instant::now());
        let count = |k: FdbKey| lock(&sent).iter().filter(|(_, s)| *s == k).count();
        let back = |k: FdbKey| match k.mac[5] {
            1 => count(k) >= 1,
            2 => count(k) >= 2,
            _ => false,
        };
        let send = |d: &Device, _| lock(&sent).push((began.elapsed().as_millis(), d.key));
        let (flush, wanted) = again.forgot(known.clone(), BTreeMap::new(), began);
        assert_eq!(wanted, known);
        let list = listed(&again, wanted);
        again.questions(flush, 3, &list, Mirror(back), send).await;
        assert_eq!(
            *lock(&sent),
            [
                (0, key(1)),
                (0, key(2)),
                (0, key(3)),
                (300, key(2)),
                (300, key(3)),
                (1000, key(3)),
            ]
        );
        // The next flush asks for it too, though nothing is mirrored of it,
        // but not one long after.
        let (_, wanted) = again.forgot([(key(1), 12)].into(), BTreeMap::new(), Instant::now());
        assert_eq!(wanted, [(key(1), 12), (key(3), 11)].into());
        // (What splits said of the others is forgotten.)
        assert!(!lock(&again.spoken).contains_key(&key(2)));
        tokio::time::advance(KEPT).await;
        let (_, wanted) = again.forgot([(key(2), 11)].into(), BTreeMap::new(), Instant::now());
        assert_eq!(wanted, [(key(2), 11)].into());
    }

    /// So many frames at once, whatever each device takes.
    #[tokio::test(start_paused = true)]
    async fn the_questions_go_out_in_small_lots() {
        let again = Again::default();
        let device = |mac: u8| Device {
            key: key(mac),
            vx: 11,
            known: Known {
                addresses: vec![ip("192.0.2.1"), ip("2001:db8::1")],
                names: vec![(key(200).mac, Ipv4Addr::new(192, 0, 2, 200)); NAMES],
                heard: 0,
            },
        };
        let list: Vec<Device> = (0..40).map(device).collect();
        let known = list.iter().map(|d| (d.key, d.vx)).collect();
        let (flush, _) = again.forgot(known, BTreeMap::new(), Instant::now());
        let (sent, began) = (Mutex::new(BTreeMap::new()), Instant::now());
        let send = |_: &Device, _| {
            *lock(&sent).entry(began.elapsed().as_millis()).or_insert(0) += 1;
        };
        let never = Mirror(|_| false);
        again.questions(flush, 40, &list, never, send).await;
        let sent = lock(&sent);
        // One each at first, then each address and the names of others.
        assert_eq!(sent.values().sum::<usize>(), 40 + 2 * 40 * (2 + NAMES));
        assert!(sent.values().all(|n| *n <= AT_ONCE), "{sent:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_questions_of_an_older_flush_stop() {
        let again = Again::default();
        let known: BTreeMap<_, _> = [(key(1), 11)].into();
        again.spoke(key(1), ip("192.0.2.1"));
        let (flush, wanted) = again.forgot(known.clone(), BTreeMap::new(), Instant::now());
        let list = listed(&again, wanted);
        let sent = Mutex::new(0);
        let send = |_: &Device, _| *lock(&sent) += 1;
        let older = again.questions(flush, 1, &list, Mirror(|_| false), send);
        let newer = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            again.forgot(known.clone(), BTreeMap::new(), Instant::now());
        };
        tokio::join!(older, newer);
        assert_eq!(*lock(&sent), 1);
        // What it did not reach is still to be asked.
        assert_eq!(lock(&again.asked).missing, known);
    }
}
