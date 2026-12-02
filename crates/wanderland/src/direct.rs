//! Which client tunnels ran direct, kept for the next start.
//!
//! A daemon that stops removes its tunnels. A server that started again
//! knew no client that ran direct: it answered the client's probes without
//! "direct", the client went through NAT, and only its next test (some 20 s
//! later) brought it back. Each of those changes made the tunnel anew on
//! both ends. A restart of a client did the same from its side. Every
//! restart, and every update, cost two such changes per client tunnel.
//!
//! What ran direct is now kept here with the tunnel ports it was found at,
//! and taken again at the start where those ports are still the same. The
//! tests go on as before, and a tunnel that is no longer reached directly
//! goes through NAT after them, as it would have without a restart.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use wanderlan_core::identity::SiteId;

/// What ran direct when it was written.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Direct {
    /// The clients this site reached directly: at which address, and the
    /// tunnel port of the client then.
    #[serde(default)]
    pub clients: BTreeMap<SiteId, (Ipv4Addr, u16)>,
    /// The server (uplink) that reached this site directly, and this
    /// site's tunnel port then.
    #[serde(default)]
    pub uplink: Option<(SiteId, u16)>,
}

impl Direct {
    /// What of it holds with the tunnel ports in effect now: the clients
    /// (with their ports) and this site's uplink with its own port.
    pub fn still(
        &self,
        clients: &BTreeMap<SiteId, u16>,
        uplink: Option<(SiteId, u16)>,
    ) -> (BTreeMap<SiteId, Ipv4Addr>, bool) {
        let direct = self
            .clients
            .iter()
            .filter(|(id, (_, port))| clients.get(id) == Some(port))
            .map(|(id, (ip, _))| (*id, *ip))
            .collect();
        (direct, uplink.is_some() && self.uplink == uplink)
    }
}

/// Reads it (nothing where there is no file or it cannot be read).
pub fn load(path: &Path) -> Direct {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Keeps it in `path` (removes the file where nothing runs direct).
pub fn save(path: &Path, direct: &Direct) -> anyhow::Result<()> {
    if *direct == Direct::default() {
        return match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
            _ => Ok(()),
        };
    }
    crate::files::write_atomic(path, &serde_json::to_string_pretty(direct)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> SiteId {
        SiteId::provisional(&format!("s{n}"))
    }

    #[test]
    fn what_ran_direct_holds_after_a_restart_only_at_the_same_ports() {
        let dir = std::env::temp_dir().join(format!("wl-direct-{}", std::process::id()));
        let path = dir.join("direct.json");
        let ip = Ipv4Addr::new(192, 0, 2, 7);
        let kept = Direct {
            clients: BTreeMap::from([(id(1), (ip, 51822)), (id(2), (ip, 51822))]),
            uplink: Some((id(3), 51822)),
        };
        save(&path, &kept).unwrap();
        let read = load(&path);
        assert_eq!(read, kept);
        // Client 2 moved its tunnel port; this site has another uplink.
        let ports = BTreeMap::from([(id(1), 51822), (id(2), 51900)]);
        let (clients, uplink) = read.still(&ports, Some((id(4), 51822)));
        assert_eq!(clients, BTreeMap::from([(id(1), ip)]));
        assert!(!uplink);
        assert!(read.still(&ports, Some((id(3), 51822))).1);
        // ... and not where this site's own port changed.
        assert!(!read.still(&ports, Some((id(3), 51823))).1);
        // Nothing direct: no file.
        save(&path, &Direct::default()).unwrap();
        assert!(!path.exists());
        assert_eq!(load(&path), Direct::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
