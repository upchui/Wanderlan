//! The public address of this box, which only the internet knows where a
//! router is in front: two independent services are asked by STUN
//! ([`wanderlan_core::stun`]) and have to say the same. Only while an
//! invitation is shown. What they are told is where the packet comes from,
//! no more; what they say counts only as an address of the internet.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs as _};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::time::{Instant, timeout, timeout_at};
use tracing::debug;
use wanderlan_core::{hostinfo, stun};

/// The services: of two providers that have nothing to do with each other.
/// Named in docs/configuration.md.
const SERVICES: [&str; 2] = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];
/// How long the names and the answers of both may take together.
const LIMIT: Duration = Duration::from_secs(2);
/// How long until a question without an answer goes again.
const AGAIN: Duration = Duration::from_millis(500);

/// The address the internet sees where this box sends from `from`, one of
/// its own; `None` where that cannot be told, whatever the reason.
pub async fn ask(from: IpAddr) -> Option<IpAddr> {
    if !hostinfo::leads_out(from) {
        debug!("{from} does not lead to the internet: nobody is asked for the public address");
        return None;
    }
    let [one, other] = SERVICES.map(|service| async move {
        let at = resolve(service, from.is_ipv6()).await?;
        seen_by(at, from).await.with_context(|| service.to_string())
    });
    agreed(one, other, LIMIT).await
}

/// What both services say, if they say the same within `limit`.
async fn agreed(
    one: impl Future<Output = Result<IpAddr>>,
    other: impl Future<Output = Result<IpAddr>>,
    limit: Duration,
) -> Option<IpAddr> {
    // (Without the one the other does not count: no more waiting.)
    match timeout(limit, async { tokio::try_join!(one, other) }).await {
        Ok(Ok((one, other))) if one == other => Some(one),
        Ok(Ok((one, other))) => {
            debug!("The public address is not clear: {one} or {other}");
            None
        }
        Ok(Err(e)) => {
            debug!("No public address: {e:#}");
            None
        }
        Err(_) => {
            debug!("No public address within {limit:?}");
            None
        }
    }
}

/// Where `service` is. In a thread of its own that nobody waits for at the
/// end: the resolver of the system can take much longer than anybody waits
/// for the answer.
async fn resolve(service: &'static str, v6: bool) -> Result<SocketAddr> {
    let (done, answer) = oneshot::channel();
    std::thread::Builder::new()
        .name("resolve".into())
        .spawn(move || {
            let _ = done.send(service.to_socket_addrs());
        })
        .context("cannot look up a name")?;
    let found = answer
        .await?
        .with_context(|| format!("cannot look up {service}"))?;
    // (A filter in the LAN says 0.0.0.0 or an address of its own.)
    found
        .into_iter()
        .find(|at| at.is_ipv6() == v6 && stun::is_public(at.ip()))
        .with_context(|| format!("{service} has no address of this family"))
}

/// The address `service` sees where this box sends from `from`.
async fn seen_by(service: SocketAddr, from: IpAddr) -> Result<IpAddr> {
    let id: stun::Id = crate::random::bytes()?;
    let socket = UdpSocket::bind((from, 0)).await?;
    // (The kernel takes nothing from anybody else then.)
    socket.connect(service).await?;
    let mut packet = [0; stun::MAX_ANSWER + 1];
    loop {
        socket.send(&stun::question(&id)).await?;
        let again = Instant::now() + AGAIN;
        while let Ok(got) = timeout_at(again, socket.recv(&mut packet)).await {
            // What is no answer to this question may be from anybody who
            // claims to be the service: the wait goes on.
            let Some(seen) = stun::answer(&packet[..got?], &id) else {
                continue;
            };
            if seen.is_ipv6() != from.is_ipv6() || !stun::is_public(seen) {
                bail!("it says {seen}, no address of the internet");
            }
            return Ok(seen);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    const HERE: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// What a service of the tests sends for the n-th question (from 0) it
    /// gets, with the mark of that question.
    type Answers = fn(usize, &[u8]) -> Vec<Vec<u8>>;

    /// A service on this host; it lives as long as the test.
    async fn service(answers: Answers) -> SocketAddr {
        let socket = UdpSocket::bind((HERE, 0)).await.unwrap();
        let at = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut packet = [0; 64];
            for n in 0.. {
                let (len, from) = socket.recv_from(&mut packet).await.unwrap();
                assert_eq!(len, stun::HEADER_LEN);
                for answer in answers(n, &packet[8..len]) {
                    socket.send_to(&answer, from).await.unwrap();
                }
            }
        });
        at
    }

    /// The answer to the question `id` that says `address`.
    fn says(address: [u8; 4], id: &[u8]) -> Vec<u8> {
        let cookie = [0x21, 0x12, 0xa4, 0x42];
        let mut out = vec![1, 1, 0, 12];
        out.extend(cookie);
        out.extend(id);
        out.extend([0, 0x20, 0, 8, 0, 1, 0, 0]);
        out.extend(address.iter().zip(cookie).map(|(a, c)| a ^ c));
        out
    }

    async fn asked(one: SocketAddr, other: SocketAddr) -> (Option<IpAddr>, Duration) {
        let start = Instant::now();
        let limit = Duration::from_secs(1);
        let found = agreed(seen_by(one, HERE), seen_by(other, HERE), limit).await;
        (found, start.elapsed())
    }

    const HOME: [u8; 4] = [203, 0, 113, 20];

    #[tokio::test]
    async fn two_services_that_say_the_same_are_believed() {
        let right = service(|_, id| vec![says(HOME, id)]).await;
        // One that answers only the second question, after things that are
        // no answers to it.
        let slow = service(|n, id| match n {
            0 => vec![b"hello".to_vec(), says([198, 51, 100, 1], &[7; 12])],
            _ => vec![says(HOME, id)],
        })
        .await;
        assert_eq!(asked(right, right).await.0, Some(HOME.into()));
        assert_eq!(asked(right, slow).await.0, Some(HOME.into()));
    }

    #[tokio::test]
    async fn nothing_else_is_a_public_address() {
        let right = service(|_, id| vec![says(HOME, id)]).await;
        let other = service(|_, id| vec![says([198, 51, 100, 1], id)]).await;
        let private = service(|_, id| vec![says([192, 168, 1, 1], id)]).await;
        let silent = service(|_, _| Vec::new()).await;
        // Nobody listens there (any more).
        let gone = {
            let socket = UdpSocket::bind((HERE, 0)).await.unwrap();
            socket.local_addr().unwrap()
        };
        let soon = Duration::from_millis(500);
        for (what, service) in [("another", other), ("private", private), ("gone", gone)] {
            let (found, took) = asked(right, service).await;
            assert_eq!(found, None, "{what}");
            assert!(took < soon, "{what}: nothing to wait for, but {took:?}");
        }
        let (found, took) = asked(right, silent).await;
        assert_eq!(found, None);
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    /// The answer has to come from the service itself.
    #[tokio::test]
    async fn an_answer_from_elsewhere_does_not_count() {
        let right = service(|_, id| vec![says(HOME, id)]).await;
        let socket = UdpSocket::bind((HERE, 0)).await.unwrap();
        let at = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let elsewhere = UdpSocket::bind((HERE, 0)).await.unwrap();
            let mut packet = [0; 64];
            loop {
                let (len, from) = socket.recv_from(&mut packet).await.unwrap();
                // (Refused by the kernel there: no matter here.)
                let _ = elsewhere.send_to(&says(HOME, &packet[8..len]), from).await;
            }
        });
        assert_eq!(asked(right, at).await.0, None);
    }
}
