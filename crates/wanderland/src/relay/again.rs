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
//! The question needs an address of the device: the one its ARP and ND said
//! lately ([`wanderlan_core::sys::neigh`]), else the one a split went to
//! ([`Again::spoke`]). A device with neither is not asked (a router whose own
//! address nobody asked for, say).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;
use tracing::debug;
use wanderlan_core::breakout::parse_mac;
use wanderlan_core::fwcheck::ask;
use wanderlan_core::sys::clsact;
use wanderlan_core::sys::neigh::Neighbour;
use wanderlan_core::sys::netlink::Netlink;
use wanderlan_core::sys::relay_hook::{self, FdbKey};
use wanderlan_core::sys::tc::TcOps as _;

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
/// So many questions go out at once, and then a pause.
const AT_ONCE: usize = 32;
const PAUSE: Duration = Duration::from_millis(10);
/// How long the devices that did not answer are asked for again with the next
/// flush (a tunnel that is not there yet: the daemon flushes again 10 and
/// 30 s later).
const KEPT: Duration = Duration::from_secs(60);

/// What is remembered of the devices behind the tunnels.
#[derive(Debug, Default)]
pub struct Again {
    /// The address a split last went to, by device.
    spoken: Mutex<BTreeMap<FdbKey, IpAddr>>,
    asked: Mutex<Asked>,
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
}

/// A device to be asked: the tunnel (its VXLAN port), and its addresses, the
/// best first.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Device {
    key: FdbKey,
    vx: u32,
    addresses: Vec<IpAddr>,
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
        back: impl Fn(FdbKey) -> bool,
    ) {
        let (flush, wanted) = self.forgot(mirrored, Instant::now());
        if wanted.is_empty() {
            return;
        }
        // The map of the addresses has thousands of entries, a system call
        // each: off the threads of the runtime.
        let (sys, vxs) = (net.clone(), tunnels_of(&wanted));
        let read = tokio::task::spawn_blocking(move || (sys.devices(), named(&vxs))).await;
        let Ok((heard, tunnels)) = read else {
            return;
        };
        let heard = match heard {
            Ok(devices) => devices.neighbours,
            Err(e) => {
                debug!("Lane relay: the devices' addresses are not read: {e}");
                Vec::new()
            }
        };
        let known = wanted.len();
        let devices = devices(wanted, &lock(&self.spoken), &heard);
        let send = |device: &Device, address: IpAddr| {
            if let Some((name, own)) = tunnels.get(&device.vx) {
                let frame = ask::question_to(address, device.key.mac, *own, device.key.vlan);
                if let Err(e) = rawframe::send(name, &frame) {
                    debug!("Lane relay: {name}: {e}");
                }
            }
        };
        self.questions(flush, known, &devices, back, send).await;
    }

    /// A flush that made the bridges forget the `mirrored` devices: its
    /// number and all to be asked, with those of the last one that did not
    /// answer yet.
    fn forgot(
        &self,
        mirrored: BTreeMap<FdbKey, u32>,
        now: Instant,
    ) -> (u64, BTreeMap<FdbKey, u32>) {
        let mut asked = lock(&self.asked);
        let mut wanted = std::mem::take(&mut asked.missing);
        let young = |at: Instant| now.saturating_duration_since(at) < KEPT;
        if !asked.at.is_some_and(young) {
            wanted.clear();
        }
        // (A device is behind the tunnel it was behind last.)
        wanted.extend(mirrored);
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
        back: impl Fn(FdbKey) -> bool,
        send: impl Fn(&Device, IpAddr),
    ) {
        let began = Instant::now();
        for (n, after) in ASKS.into_iter().enumerate() {
            tokio::time::sleep_until(began + after).await;
            let open = devices.iter().filter(|d| !back(d.key));
            let open: Vec<&Device> = open.collect();
            for (i, some) in open.chunks(AT_ONCE).enumerate() {
                if i > 0 {
                    tokio::time::sleep(PAUSE).await;
                }
                // (The next flush asks for all of them.)
                if lock(&self.asked).flushes != flush {
                    return;
                }
                for device in some {
                    let nth = device.addresses.iter().cycle().nth(n);
                    if let Some(address) = nth {
                        send(device, *address);
                    }
                }
            }
            if open.is_empty() {
                break;
            }
        }
        // The last ones have a moment for their answer.
        tokio::time::sleep(ASKS[1]).await;
        let mut asked = lock(&self.asked);
        if asked.flushes != flush {
            return;
        }
        asked.missing.retain(|k, _| !back(*k));
        debug!(
            "Lane relay: the bridges forgot {known} devices behind its tunnels: {} asked, {} not back",
            devices.len(),
            asked.missing.len()
        );
    }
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

/// Those of `wanted` that have an address: of each what its ARP or ND said
/// last (`heard`), then what a split went to (`spoken`), IPv4 before IPv6.
/// [`MOST`] at most, first those a split went to.
fn devices(
    wanted: BTreeMap<FdbKey, u32>,
    spoken: &BTreeMap<FdbKey, IpAddr>,
    heard: &[Neighbour],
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
            (!addresses.is_empty()).then_some(Device { key, vx, addresses })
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
            addresses: addresses.iter().map(|a| ip(a)).collect(),
        };
        assert_eq!(
            devices(wanted, &spoken.into(), &said),
            [
                of(2, &["192.0.2.2"]),
                of(3, &["192.0.2.3", "192.0.2.33"]),
                of(1, &["192.0.2.1", "2001:db8::1"]),
            ]
        );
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
        let asked = devices(wanted, &[(last, ip("192.0.2.7"))].into(), &heard);
        assert_eq!(asked.len(), MOST);
        assert_eq!(asked[0].key, last);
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
        let send = |d: &Device, _: IpAddr| lock(&sent).push((began.elapsed().as_millis(), d.key));
        let (flush, wanted) = again.forgot(known.clone(), began);
        assert_eq!(wanted, known);
        let list = devices(wanted, &lock(&again.spoken).clone(), &[]);
        again.questions(flush, 3, &list, back, send).await;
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
        let (_, wanted) = again.forgot([(key(1), 12)].into(), Instant::now());
        assert_eq!(wanted, [(key(1), 12), (key(3), 11)].into());
        // (What splits said of the others is forgotten.)
        assert!(!lock(&again.spoken).contains_key(&key(2)));
        tokio::time::advance(KEPT).await;
        let (_, wanted) = again.forgot([(key(2), 11)].into(), Instant::now());
        assert_eq!(wanted, [(key(2), 11)].into());
    }

    #[tokio::test(start_paused = true)]
    async fn the_questions_of_an_older_flush_stop() {
        let again = Again::default();
        let known: BTreeMap<_, _> = [(key(1), 11)].into();
        again.spoke(key(1), ip("192.0.2.1"));
        let (flush, wanted) = again.forgot(known.clone(), Instant::now());
        let list = devices(wanted, &lock(&again.spoken).clone(), &[]);
        let sent = Mutex::new(0);
        let send = |_: &Device, _: IpAddr| *lock(&sent) += 1;
        let older = again.questions(flush, 1, &list, |_| false, send);
        let newer = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            again.forgot(known.clone(), Instant::now());
        };
        tokio::join!(older, newer);
        assert_eq!(*lock(&sent), 1);
        // What it did not reach is still to be asked.
        assert_eq!(lock(&again.asked).missing, known);
    }
}
