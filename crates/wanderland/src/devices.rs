//! What the MAC table says of a device besides its MAC: its IP addresses
//! and DHCP name, as the programs of the trunk ports and tunnels learn them
//! ([`wanderlan_core::sys::neigh`]), and the vendor of its network card.
//!
//! The maps of the programs go with the daemon, and a device sends its name
//! only when it asks for an address. The names are kept in `names.json`
//! for the next start: as long as the device is in the MAC table, and a
//! day after it was last seen there; [`MAX_NAMES`] at most.
//!
//! The vendors come from the IEEE list of the package ieee-data
//! ([`OUI_FILE`], some 6 MB of text), read once the MAC table first asks
//! into a table of the first three bytes of a MAC with each vendor once
//! (a fraction of the file), and again when the file changes (also when
//! it is installed later). Without the list there are none.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::BufRead;
use std::path::Path;
use std::sync::Mutex;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

/// The IEEE list of the vendors of network cards (package ieee-data).
pub const OUI_FILE: &str = "/usr/share/ieee-data/oui.txt";

/// How long a name stays after its device was last in the MAC table.
const KEEP_SECS: u64 = 24 * 3600;

/// The most names kept: a new one comes only where there is room, and no
/// name gives way to one that comes (requests from ever new MAC addresses
/// fill neither the memory nor `names.json`, nor take the names of devices
/// that are offline for a while).
pub const MAX_NAMES: usize = 8192;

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
    /// name, the names of devices gone for a day go, and a device not named
    /// yet gets its name where there is room ([`MAX_NAMES`]). True if that
    /// changed anything.
    pub fn update(&mut self, present: &BTreeMap<Device, Option<String>>, now: u64) -> bool {
        let hour = now / HOUR * HOUR;
        let before = self.clone();
        for (device, name) in present {
            if let Some((old, seen)) = self.names.get_mut(device) {
                if let Some(name) = name {
                    old.clone_from(name);
                }
                *seen = hour;
            }
        }
        self.names
            .retain(|_, (_, seen)| now.saturating_sub(*seen) < KEEP_SECS);
        for (device, name) in present {
            if let Some(name) = name
                && self.names.len() < MAX_NAMES
                && !self.names.contains_key(device)
            {
                self.names.insert(*device, (name.clone(), hour));
            }
        }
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

/// The IEEE list as read last ([`OUI_FILE`]).
static VENDORS: Mutex<Option<Vendors>> = Mutex::new(None);

/// The vendors of the cards with these MACs, by the first three bytes,
/// from the IEEE list (read the first time, and again where the file
/// changed). A random MAC (locally administered) has none. Reads a file:
/// not on the threads of the async runtime.
pub fn vendors<'a>(macs: impl Iterator<Item = &'a [u8; 6]>) -> HashMap<[u8; 3], String> {
    let wanted: BTreeSet<[u8; 3]> = macs
        .filter(|m| m[0] & 0x02 == 0)
        .map(|m| [m[0], m[1], m[2]])
        .collect();
    if wanted.is_empty() {
        return HashMap::new();
    }
    let mut list = VENDORS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let list = Vendors::refresh(&mut list, Path::new(OUI_FILE));
    wanted
        .into_iter()
        .filter_map(|p| Some((p, list.get(p)?.to_string())))
        .collect()
}

/// The IEEE list `oui.txt` in a compact form.
#[derive(Debug, Default)]
struct Vendors {
    /// When the file was changed as it was read (`None`: there was none).
    modified: Option<SystemTime>,
    /// The first three bytes of a MAC (the low 24 bits) and the index of
    /// its vendor in `names`, sorted.
    prefixes: Vec<(u32, u32)>,
    /// Each vendor once.
    names: Vec<Box<str>>,
}

impl Vendors {
    /// `list` as the file at `path` is now: read anew where it changed
    /// since it was read, came or went (none where it cannot be read).
    fn refresh<'a>(list: &'a mut Option<Self>, path: &Path) -> &'a Self {
        let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if list.as_ref().is_some_and(|l| l.modified == modified) {
            return list.get_or_insert_default();
        }
        let mut read = std::fs::File::open(path)
            .map(|f| Self::parse(std::io::BufReader::new(f)))
            .unwrap_or_default();
        read.modified = modified;
        list.insert(read)
    }

    /// The list `oui.txt`, whose lines read `00-1B-21   (hex)\t\tIntel
    /// Corporate` (the first line of a prefix counts).
    fn parse(list: impl BufRead) -> Self {
        let mut out = Self::default();
        // (While reading: the index of each vendor in `names`.)
        let mut known: HashMap<String, u32> = HashMap::new();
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
            if vendor.is_empty() {
                continue;
            }
            let index = match known.get(vendor) {
                Some(index) => *index,
                None => {
                    let index = u32::try_from(out.names.len()).unwrap_or(u32::MAX);
                    out.names.push(vendor.into());
                    known.insert(vendor.to_string(), index);
                    index
                }
            };
            out.prefixes.push((u32::from_be_bytes([0, a, b, c]), index));
        }
        out.prefixes.sort_by_key(|(prefix, _)| *prefix);
        out.prefixes.dedup_by_key(|(prefix, _)| *prefix);
        out.prefixes.shrink_to_fit();
        out.names.shrink_to_fit();
        out
    }

    /// The vendor of the MACs that start with `prefix`.
    fn get(&self, [a, b, c]: [u8; 3]) -> Option<&str> {
        let key = u32::from_be_bytes([0, a, b, c]);
        let at = self
            .prefixes
            .binary_search_by_key(&key, |(prefix, _)| *prefix)
            .ok()?;
        let index = usize::try_from(self.prefixes[at].1).ok()?;
        self.names.get(index).map(|name| &**name)
    }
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
        let found = Vendors::parse(list.as_bytes());
        assert_eq!(found.prefixes.len(), 2);
        assert_eq!(
            found.get([0xb8, 0x27, 0xeb]),
            Some("Raspberry Pi Foundation")
        );
        assert_eq!(found.get([0x00, 0x1b, 0x21]), Some("Intel Corporate"));
        assert_eq!(found.get([1, 2, 3]), None);
        // Read again where the file changed, also one installed later.
        let dir = std::env::temp_dir().join(format!("wl-names-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("oui.txt");
        let mut cached = None;
        assert!(Vendors::refresh(&mut cached, &file).prefixes.is_empty());
        std::fs::write(&file, list).unwrap();
        assert_eq!(Vendors::refresh(&mut cached, &file).prefixes.len(), 2);
        std::fs::write(&file, "00-1B-21   (hex)\t\tIntel Corporate\n").unwrap();
        let later = SystemTime::now() + std::time::Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&file)
            .and_then(|f| f.set_modified(later))
            .unwrap();
        let read = Vendors::refresh(&mut cached, &file);
        assert_eq!(read.get([0xb8, 0x27, 0xeb]), None);
        assert_eq!(read.get([0x00, 0x1b, 0x21]), Some("Intel Corporate"));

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

    /// The names are a few thousand at most: a new one comes only where
    /// there is room, which those of devices gone for a day make.
    #[test]
    fn names_are_capped_and_those_known_stay() {
        let max = u32::try_from(MAX_NAMES).unwrap();
        let device = |n: u32| -> Device {
            let [a, b, c, d] = n.to_be_bytes();
            (20, [0x02, 0, a, b, c, d])
        };
        let named = |from: u32, to: u32| -> BTreeMap<Device, Option<String>> {
            (from..to)
                .map(|n| (device(n), Some(format!("pc-{n}"))))
                .collect()
        };
        let t = 1_800_000_000;
        let mut names = Names::default();
        assert!(names.update(&named(0, max + 10), t));
        assert_eq!(names.names.len(), MAX_NAMES);
        assert_eq!(names.get(&device(max)), None);
        // Others an hour later: no room.
        names.update(&named(max + 10, max + 20), t + HOUR);
        assert_eq!(names.names.len(), MAX_NAMES);
        assert_eq!(names.get(&device(max + 10)), None);
        // Those of the first ten are there a day later, the rest gone:
        // room for the others.
        names.update(&named(0, 10), t + 20 * HOUR);
        names.update(&named(max + 10, max + 20), t + 25 * HOUR);
        assert_eq!(names.names.len(), 20);
        assert_eq!(names.get(&device(9)), Some("pc-9"));
        let last = format!("pc-{}", max + 19);
        assert_eq!(names.get(&device(max + 19)), Some(last.as_str()));
    }

    /// A flood of devices with names in the table takes no name of a real
    /// device that is offline for a while: a new name comes only where
    /// there is room.
    #[test]
    fn a_flood_of_new_devices_takes_no_name_of_another() {
        let max = u32::try_from(MAX_NAMES).unwrap();
        let printer = (20, [0xb8, 0x27, 0xeb, 1, 2, 3]);
        let t = 1_800_000_000;
        let mut names = Names::default();
        names.update(&BTreeMap::from([(printer, Some("printer".into()))]), t);
        let flood: BTreeMap<Device, Option<String>> = (0..max)
            .map(|n| {
                let [a, b, c, d] = n.to_be_bytes();
                ((20, [0x02, 0, a, b, c, d]), Some(format!("pc-{n}")))
            })
            .collect();
        names.update(&flood, t + HOUR);
        assert_eq!(names.get(&printer), Some("printer"));
        assert_eq!(names.names.len(), MAX_NAMES);
    }
}
