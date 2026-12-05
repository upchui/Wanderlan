//! What the MAC table says of a device besides its MAC: its IP addresses
//! and DHCP name, as the programs of the trunk ports and tunnels learn them
//! ([`wanderlan_core::sys::neigh`]), and the vendor of its network card.
//!
//! The maps of the programs go with the daemon, and a device sends its name
//! only when it asks for an address. The names are kept in `names.json`
//! for the next start: as long as the device is in the MAC table, and a
//! day after it was last seen there.
//!
//! The vendors come from the IEEE list of the package ieee-data
//! ([`OUI_FILE`]), read when a MAC of a new vendor turns up. Without the
//! list there are none.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::BufRead;
use std::path::Path;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// The IEEE list of the vendors of network cards (package ieee-data).
pub const OUI_FILE: &str = "/usr/share/ieee-data/oui.txt";

/// How long a name stays after its device was last in the MAC table.
const KEEP_SECS: u64 = 24 * 3600;

/// The time of a name is kept in hours: the file changes at most once an
/// hour while the same devices are there.
const HOUR: u64 = 3600;

/// A device by VLAN and MAC.
pub type Device = (u16, [u8; 6]);

/// The names of the devices, as in `names.json`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Names {
    /// The name of each device and when it was last seen (seconds since
    /// the epoch, a full hour).
    names: BTreeMap<Device, (String, u64)>,
}

/// One entry of `names.json`.
#[derive(Serialize, Deserialize)]
struct Entry {
    vlan: u16,
    mac: String,
    name: String,
    seen: u64,
}

impl Names {
    /// The name of a device.
    pub fn get(&self, device: &Device) -> Option<&str> {
        self.names.get(device).map(|(name, _)| name.as_str())
    }

    /// The devices in the MAC table now (`present`, with the name of their
    /// latest DHCP request where it had one) at `now` (seconds since the
    /// epoch): a new name replaces the old one, a device there keeps its
    /// name, the names of devices gone for a day go. True if that changed
    /// anything.
    pub fn update(&mut self, present: &BTreeMap<Device, Option<String>>, now: u64) -> bool {
        let hour = now / HOUR * HOUR;
        let before = self.clone();
        for (device, name) in present {
            if let Some(name) = name {
                self.names.insert(*device, (name.clone(), hour));
            } else if let Some((_, seen)) = self.names.get_mut(device) {
                *seen = hour;
            }
        }
        self.names
            .retain(|_, (_, seen)| now.saturating_sub(*seen) < KEEP_SECS);
        *self != before
    }
}

/// Reads them (none where there is no file or it cannot be read).
pub fn load(path: &Path) -> Names {
    let entries: Vec<Entry> = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    let names = entries
        .into_iter()
        .filter_map(|e| Some(((e.vlan, parse_mac(&e.mac)?), (e.name, e.seen))))
        .collect();
    Names { names }
}

/// Keeps them in `path` (removes the file where there are none).
pub fn save(path: &Path, names: &Names) -> anyhow::Result<()> {
    if names.names.is_empty() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    let entries: Vec<Entry> = names
        .names
        .iter()
        .map(|((vlan, mac), (name, seen))| Entry {
            vlan: *vlan,
            mac: wanderlan_core::loopguard::format_mac(mac),
            name: name.clone(),
            seen: *seen,
        })
        .collect();
    crate::files::write_atomic(path, &serde_json::to_string_pretty(&entries)?)
}

fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut out {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

/// The vendors found so far by the first three bytes of a MAC (none where
/// the list has none).
static VENDORS: Mutex<Option<HashMap<[u8; 3], Option<String>>>> = Mutex::new(None);

/// The vendors of the cards with these MACs, by the first three bytes; the
/// list is read for the ones not looked up before. A random MAC (locally
/// administered) has none.
pub fn vendors<'a>(macs: impl Iterator<Item = &'a [u8; 6]>) -> HashMap<[u8; 3], String> {
    let wanted: BTreeSet<[u8; 3]> = macs
        .filter(|m| m[0] & 0x02 == 0)
        .map(|m| [m[0], m[1], m[2]])
        .collect();
    let mut cache = VENDORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let cache = cache.get_or_insert_with(HashMap::new);
    let new: BTreeSet<[u8; 3]> = wanted
        .iter()
        .filter(|p| !cache.contains_key(*p))
        .copied()
        .collect();
    if !new.is_empty() {
        let found = std::fs::File::open(OUI_FILE)
            .map(|f| read_vendors(std::io::BufReader::new(f), &new))
            .unwrap_or_default();
        for prefix in new {
            cache.insert(prefix, found.get(&prefix).cloned());
        }
    }
    wanted
        .into_iter()
        .filter_map(|p| Some((p, cache.get(&p)?.clone()?)))
        .collect()
}

/// The vendors of `wanted` in the IEEE list `oui.txt`, whose lines read
/// `00-1B-21   (hex)\t\tIntel Corporate`.
fn read_vendors(list: impl BufRead, wanted: &BTreeSet<[u8; 3]>) -> HashMap<[u8; 3], String> {
    let mut out = HashMap::new();
    for line in list.lines().map_while(Result::ok) {
        let Some((prefix, rest)) = line.split_once("(hex)") else {
            continue;
        };
        let mut bytes = prefix.trim().split('-').map(|b| u8::from_str_radix(b, 16));
        let (Some(Ok(a)), Some(Ok(b)), Some(Ok(c)), None) =
            (bytes.next(), bytes.next(), bytes.next(), bytes.next())
        else {
            continue;
        };
        let vendor = rest.trim();
        if wanted.contains(&[a, b, c]) && !vendor.is_empty() {
            out.insert([a, b, c], vendor.to_string());
            if out.len() == wanted.len() {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendors_come_from_the_list_and_names_stay_a_day_after_their_device() {
        let list = "OUI/MA-L\t\t\tOrganization\n\
                    00-1B-21   (hex)\t\tIntel Corporate\n\
                    001B21     (base 16)\t\tIntel Corporate\n\
                    \t\t\t\tLot 8, Jalan Hi-Tech 2/3\n\
                    B8-27-EB   (hex)\t\tRaspberry Pi Foundation\n";
        let wanted = BTreeSet::from([[0x00, 0x1b, 0x21], [0xb8, 0x27, 0xeb], [1, 2, 3]]);
        let found = read_vendors(list.as_bytes(), &wanted);
        assert_eq!(found.len(), 2);
        assert_eq!(found[&[0xb8, 0x27, 0xeb]], "Raspberry Pi Foundation");
        assert_eq!(found[&[0x00, 0x1b, 0x21]], "Intel Corporate");

        let printer = (20, [0xb8, 0x27, 0xeb, 1, 2, 3]);
        let laptop = (20, [0x02, 0, 0, 0, 0, 9]);
        let mut names = Names::default();
        let t = 1_800_000_000;
        let present = BTreeMap::from([(printer, Some("printer".into())), (laptop, None)]);
        assert!(names.update(&present, t));
        assert_eq!(names.get(&printer), Some("printer"));
        assert_eq!(names.get(&laptop), None);
        // Still there in the same hour: nothing to write.
        assert!(!names.update(&BTreeMap::from([(printer, None)]), t + 60));
        // Kept for the next start.
        let dir = std::env::temp_dir().join(format!("wl-names-{}", std::process::id()));
        let path = dir.join("names.json");
        save(&path, &names).unwrap();
        assert_eq!(load(&path), names);
        // Gone from the table: the name stays a day.
        assert!(!names.update(&BTreeMap::new(), t + 20 * HOUR));
        assert_eq!(names.get(&printer), Some("printer"));
        assert!(names.update(&BTreeMap::new(), t + 25 * HOUR));
        assert_eq!(names.get(&printer), None);
        save(&path, &names).unwrap();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
