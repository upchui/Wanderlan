//! What the pacer of the daemon asks of the root qdiscs of the tunnels:
//! wanderlan's fq ([`super::shape`]) on each tunnel it paces, with the
//! limits its law needs. The thread of the pacer sets a wish while the law
//! of a tunnel acts: on a tunnel in no LAN from its first connection on,
//! as long as the law runs; on one in a LAN within 10 min of a loss over
//! its budget. It withdraws the wish once the law no longer acts and
//! nothing waits in fq with a departure time any more ([`set`]); the
//! reconcile reads the wishes ([`wanted`]) and puts the root qdiscs in
//! place; a network reconciles when a wish of one of its tunnels changed
//! ([`generation`]).
//!
//! The wishes live in the process: a daemon that starts has none, and the
//! reconcile takes away an fq of wanderlan that nothing asks for.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use super::shape::FqOptions;

/// The wishes, by interface, with the network of the tunnel; and how often
/// those of each network changed.
#[derive(Debug)]
struct Wishes {
    by_device: BTreeMap<String, (String, FqOptions)>,
    generations: BTreeMap<String, u64>,
}

static WISHES: Mutex<Wishes> = Mutex::new(Wishes {
    by_device: BTreeMap::new(),
    generations: BTreeMap::new(),
});

/// The pacer wants wanderlan's fq on the tunnel `device` of `network` with
/// `options` (`None`: no fq of its own). Whether that changed anything.
pub fn set(network: &str, device: &str, options: Option<FqOptions>) -> bool {
    let mut wishes = WISHES.lock().unwrap_or_else(PoisonError::into_inner);
    let before = wishes.by_device.get(device).map(|(_, o)| *o);
    if before == options {
        return false;
    }
    match options {
        Some(options) => {
            wishes
                .by_device
                .insert(device.to_string(), (network.to_string(), options));
        }
        None => {
            wishes.by_device.remove(device);
        }
    }
    *wishes.generations.entry(network.to_string()).or_default() += 1;
    true
}

/// The tunnels the pacer wants wanderlan's fq on, with its options.
pub fn wanted() -> BTreeMap<String, FqOptions> {
    WISHES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .by_device
        .iter()
        .map(|(device, (_, options))| (device.clone(), *options))
        .collect()
}

/// How often the wishes of the tunnels of `network` changed.
pub fn generation(network: &str) -> u64 {
    WISHES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .generations
        .get(network)
        .copied()
        .unwrap_or(0)
}
