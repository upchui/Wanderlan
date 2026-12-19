//! What tells this box from others, for the derived MAC addresses
//! ([`super::derived_mac`]): its machine id and a serial number of its
//! hardware. Two boxes made from one image share the machine id, two
//! installations on one board the serial number.

use std::path::Path;

/// The machine id and the serial number, as far as the box has them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hardware {
    /// `/etc/machine-id`.
    pub machine_id: Option<String>,
    /// A serial number that is one (see [`usable`]).
    pub serial: Option<Serial>,
}

/// A serial number and where it is from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Serial {
    /// Where it is from.
    pub from: SerialFrom,
    /// The number (lowercase).
    pub value: String,
}

/// Where a serial number is from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialFrom {
    /// `/proc/device-tree/serial-number` (a Raspberry Pi and other boards).
    DeviceTree,
    /// `/sys/class/dmi/id/product_uuid` (a PC, a VM).
    ProductUuid,
}

impl SerialFrom {
    const ALL: [Self; 2] = [Self::DeviceTree, Self::ProductUuid];

    /// Its file, below the root.
    fn path(self) -> &'static str {
        match self {
            Self::DeviceTree => "proc/device-tree/serial-number",
            Self::ProductUuid => "sys/class/dmi/id/product_uuid",
        }
    }
}

/// Values that many boards have in place of a number of their own.
const NONE: [&str; 16] = [
    "to be filled by o.e.m.",
    "to be filled by oem",
    "default string",
    "not specified",
    "not settable",
    "not present",
    "not available",
    "not applicable",
    "none",
    "n/a",
    "unknown",
    "invalid",
    "system serial number",
    "system product name",
    "03000200-0400-0500-0006-000700080009",
    "12345678-1234-5678-90ab-cddeefaabbcc",
];

/// The serial number in `text`, unless it is empty, too short to tell boxes
/// apart, the same character throughout (zeros, F), counted up
/// (`0123456789`) or one of [`NONE`].
pub fn usable(text: &str) -> Option<String> {
    let value = text
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_ascii_lowercase();
    let digits: Vec<u8> = value
        .bytes()
        .filter(|b| b.is_ascii_alphanumeric())
        .collect();
    let same = digits.iter().all(|b| Some(b) == digits.first());
    let counted = "0123456789abcdef0123456789".contains(&value)
        || "1234567890123456789012345678901234567890".contains(&value);
    (digits.len() >= 6 && !same && !counted && !NONE.contains(&value.as_str())).then_some(value)
}

impl Hardware {
    /// Reads them below `root` (`/`).
    pub fn read(root: &Path) -> Self {
        let file = |path: &str| {
            std::fs::read(root.join(path))
                .ok()
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        };
        // (`uninitialized` in an image before its first start.)
        let machine_id = file("etc/machine-id")
            .map(|id| id.trim().to_ascii_lowercase())
            .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            .filter(|id| usable(id).is_some());
        let serial = SerialFrom::ALL.into_iter().find_map(|from| {
            let value = usable(&file(from.path())?)?;
            Some(Serial { from, value })
        });
        Self { machine_id, serial }
    }

    /// The parts of the box a derived MAC address is computed from, for the
    /// status (never their values).
    pub fn parts(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.machine_id.is_some() {
            out.push("machine id");
        }
        out.push(match self.serial.as_ref().map(|s| s.from) {
            Some(SerialFrom::DeviceTree) => "serial number of the board",
            Some(SerialFrom::ProductUuid) => "product UUID",
            None => "identity of the site",
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MACHINE: &str = "3f1a0c5e7b2d4896a1c3e5f708192a3b";

    fn write(root: &Path, path: &str, text: &str) {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn what_many_boards_have_is_no_serial_number() {
        for none in [
            "",
            "\0",
            "0000000000000000\0",
            "00000000-0000-0000-0000-000000000000",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF\n",
            "To Be Filled By O.E.M.",
            "Default string",
            "0123456789",
            "123456789",
            "03000200-0400-0500-0006-000700080009",
            "12",
        ] {
            assert_eq!(usable(none), None, "{none:?}");
        }
        assert_eq!(
            usable("10000000ABCDEF01\0").as_deref(),
            Some("10000000abcdef01")
        );
        assert_eq!(
            usable("4C4C4544-0051-3010-8053-B4C04F4D3332\n").as_deref(),
            Some("4c4c4544-0051-3010-8053-b4c04f4d3332")
        );
    }

    #[test]
    fn a_pi_has_its_serial_number_a_pc_its_uuid() {
        let root = &std::env::temp_dir().join(format!("wl-boxif-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(root);
        assert_eq!(Hardware::read(root), Hardware::default());
        assert_eq!(Hardware::read(root).parts(), ["identity of the site"]);

        write(root, "etc/machine-id", &format!("{MACHINE}\n"));
        write(
            root,
            "sys/class/dmi/id/product_uuid",
            "4C4C4544-0051-3010-8053-B4C04F4D3332\n",
        );
        let pc = Hardware::read(root);
        assert_eq!(pc.machine_id.as_deref(), Some(MACHINE));
        assert_eq!(pc.parts(), ["machine id", "product UUID"]);

        write(root, "proc/device-tree/serial-number", "10000000abcdef01\0");
        let pi = Hardware::read(root);
        assert_eq!(pi.parts(), ["machine id", "serial number of the board"]);

        // One that says nothing: the next.
        write(root, "proc/device-tree/serial-number", "0000000000000000\0");
        assert_eq!(Hardware::read(root), pc);
        write(root, "etc/machine-id", "uninitialized\n");
        assert_eq!(Hardware::read(root).machine_id, None);
        let _ = std::fs::remove_dir_all(root);
    }
}
