//! Keepalives of the client tunnels: a client sends a small frame through
//! each of its tunnels inside UDP every [`nat::KEEPALIVE`], so that its NAT
//! keeps the mapping and its server learns where its tunnel packets come
//! from (see `wanderlan_core::nat`). The server drops the frame at the
//! tunnel port (untagged).

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};
use wanderlan_core::nat;

/// The keepalives after one that was sent at once ([`Keepalives::kick`]). The
/// server reads where the tunnel packets come from only once its end runs
/// through NAT too: where the client found first that it is reached no more,
/// that is with its next request ([`crate::probe::RTT_INTERVAL`]), and the
/// first keepalive came too early.
const AGAIN: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(4),
];

/// What to send where.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Keepalives {
    /// The tunnel interfaces (to the uplink, inside UDP).
    pub interfaces: Vec<String>,
    /// The fingerprint of this site's identity, in the frame.
    pub fingerprint: String,
    /// Changed to send at once (a tunnel just came up), and a few times
    /// soon after that ([`AGAIN`]).
    pub kick: u64,
}

/// Starts the keepalive task.
pub fn spawn(config: watch::Receiver<Keepalives>) -> JoinHandle<()> {
    tokio::spawn(run(config))
}

/// When the next keepalive goes out.
#[derive(Debug, Default)]
struct Rhythm {
    kick: u64,
    /// How many of [`AGAIN`] followed the last kick.
    sent: usize,
}

impl Rhythm {
    /// The wait after a keepalive that went out with this `kick`.
    fn wait(&mut self, kick: u64, jitter: Duration) -> Duration {
        if kick != self.kick {
            (self.kick, self.sent) = (kick, 0);
        } else if self.sent < AGAIN.len() {
            self.sent += 1;
        }
        AGAIN
            .get(self.sent)
            .copied()
            .unwrap_or(nat::KEEPALIVE.saturating_sub(jitter))
    }
}

async fn run(mut config: watch::Receiver<Keepalives>) {
    // (At the start nothing changed.)
    let mut rhythm = Rhythm {
        kick: config.borrow().kick,
        sent: AGAIN.len(),
    };
    // Errors per interface, logged when they change.
    let mut failing: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let current = config.borrow_and_update().clone();
        let frame = nat::keepalive_frame(&current.fingerprint);
        failing.retain(|name, _| current.interfaces.contains(name));
        for name in &current.interfaces {
            match crate::rawframe::send(name, &frame) {
                Ok(()) => {
                    if failing.remove(name).is_some() {
                        debug!("Keepalives through {name} work again");
                    }
                }
                // A tunnel that is down or not created yet: nothing to
                // keep alive yet.
                Err(e) if matches!(e.raw_os_error(), Some(libc::ENETDOWN | libc::ENODEV)) => {}
                Err(e) => {
                    let message = e.to_string();
                    if failing.get(name) != Some(&message) {
                        warn!("Cannot send a keepalive through {name}: {message}");
                        failing.insert(name.clone(), message);
                    }
                }
            }
        }
        // A little jitter, so that many clients do not send in step.
        let jitter = Duration::from_millis(u64::from(rand_jitter()) % 2000);
        tokio::select! {
            r = config.changed() => if r.is_err() { return },
            () = tokio::time::sleep(rhythm.wait(current.kick, jitter)) => {}
        }
    }
}

/// A few random bits for the jitter.
fn rand_jitter() -> u16 {
    crate::random::bytes::<2>().map_or(0, u16::from_be_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server's end follows with the next request of the client: one of
    /// the keepalives soon after a change comes after that.
    #[test]
    fn a_change_is_followed_by_a_few_keepalives_soon() {
        let jitter = Duration::from_secs(1);
        let mut rhythm = Rhythm::default();
        for kick in [1, 2] {
            let waits: Vec<Duration> = (0..5).map(|_| rhythm.wait(kick, jitter)).collect();
            assert_eq!(waits[..3], AGAIN);
            assert_eq!(waits[3..], [nat::KEEPALIVE - jitter; 2]);
            let soon: Duration = AGAIN.iter().take(2).sum();
            assert!(soon > crate::probe::RTT_INTERVAL);
        }
        // One in the middle begins anew.
        rhythm.wait(3, jitter);
        assert_eq!(rhythm.wait(4, jitter), AGAIN[0]);
        assert_eq!(rhythm.wait(4, jitter), AGAIN[1]);
    }
}
