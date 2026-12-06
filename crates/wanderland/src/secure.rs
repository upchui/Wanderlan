//! The encrypted TCP connections of the control traffic between sites (see
//! `wanderlan_core::channel`).
//!
//! A connection begins with a line that says what follows ([`CONTROL`]:
//! the channel between two sites; the join has one of its own, see
//! [`crate::sync_net`]), then frames: two bytes of length (big endian) and
//! one message of the channel, first the handshake, then the transport.
//! Once the handshake is through, [`spawn_pump`] moves the transport
//! between the connection and one end of a [`tokio::io::duplex`]: the other
//! end reads and writes the plain protocol as it ever was (lines, tagged
//! bodies), with no idea of the encryption. A transport message with an
//! empty payload ends a direction (the peer read all of it); a connection
//! that ends without one ends the plain stream too, so a protocol on top
//! that knows its lengths finds it cut short. A side that sent all reads
//! on up to the end of the other, for a moment ([`LINGER`]), before it
//! closes the connection: an end that arrives at a closed socket draws a
//! reset, and where a firewall drops that, the other side sends its end
//! again for a minute.

use std::fmt;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream};
use tokio::task::JoinHandle;
use tracing::debug;
use wanderlan_core::channel::{Handshake, MAX_MESSAGE, MAX_PAYLOAD, Opener, Sealer};
use wanderlan_core::identity::{Identity, SiteId};

/// The first line of a connection over the channel between two sites.
pub const CONTROL: &str = "WLC1";
/// The plain end of a channel buffers this much each way.
const DUPLEX_BUFFER: usize = 64 * 1024;
/// The longest the peer may take to take one message of the transport
/// (it reads all the time an exchange runs).
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest a side that sent all waits for the end of the other before
/// it closes the connection (see the module doc).
const LINGER: Duration = Duration::from_secs(3);

/// The peer closed the connection before its first message of the
/// handshake: a site of an older version, which does not know the
/// encrypted channel (it closes at the first line it does not read).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

impl fmt::Display for Closed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection closed before the encrypted exchange began")
    }
}

impl std::error::Error for Closed {}

/// One frame of at most `max` bytes; `None` where the peer closed (or
/// reset) the connection before its first byte.
pub async fn read_frame<R: AsyncRead + Unpin>(read: &mut R, max: usize) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    match read.read_exact(&mut len).await {
        Ok(_) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    }
    let len = usize::from(u16::from_be_bytes(len));
    if len > max {
        bail!("a frame of {len} bytes, more than the {max} expected");
    }
    let mut frame = vec![0u8; len];
    read.read_exact(&mut frame)
        .await
        .context("the connection ended within a frame")?;
    Ok(Some(frame))
}

/// Writes `frame` (at most [`MAX_MESSAGE`] bytes) with its length.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    write: &mut W,
    frame: &[u8],
) -> std::io::Result<()> {
    let len = u16::try_from(frame.len()).map_err(|_| std::io::ErrorKind::InvalidInput)?;
    let mut out = Vec::with_capacity(2 + frame.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(frame);
    write.write_all(&out).await?;
    write.flush().await?;
    Ok(())
}

/// The error of a write to a peer that went away before it said anything:
/// [`Closed`].
fn gone(e: std::io::Error) -> anyhow::Error {
    if matches!(
        e.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::UnexpectedEof
    ) {
        Closed.into()
    } else {
        e.into()
    }
}

/// Runs `handshake` over `io` to its end, each message within `timeout`.
/// `check` sees the peer's identity as soon as it is known (at the
/// initiator before it sends its own) and may refuse it. A connection
/// that closes before the peer's first message: [`Closed`].
pub async fn handshake<S, F>(
    io: &mut S,
    mut handshake: Handshake,
    timeout: Duration,
    check: F,
) -> Result<(Sealer, Opener, SiteId)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(SiteId) -> Result<()>,
{
    let mut check = Some(check);
    let mut first = true;
    while !handshake.is_finished() {
        if handshake.is_my_turn() {
            let message = handshake.write_message()?;
            tokio::time::timeout(timeout, write_frame(io, &message))
                .await
                .context("timeout while sending the handshake")?
                .map_err(|e| if first { gone(e) } else { e.into() })?;
            continue;
        }
        let frame = tokio::time::timeout(timeout, read_frame(io, MAX_MESSAGE))
            .await
            .context("timeout in the encrypted handshake")??;
        let Some(frame) = frame else {
            if first {
                return Err(Closed.into());
            }
            bail!("the peer closed the connection within the encrypted handshake");
        };
        first = false;
        handshake.read_message(&frame)?;
        if let Some(remote) = handshake.remote()
            && let Some(check) = check.take()
        {
            check(remote)?;
        }
    }
    let (sealer, opener, remote) = handshake.finish()?;
    // (A peer whose key is no identity has no `remote` above.)
    if let Some(check) = check.take() {
        check(remote)?;
    }
    Ok((sealer, opener, remote))
}

/// Connects the channel to a site over `io` (as initiator): this box
/// proves `me`, and the peer must prove `expect` (if given; else its
/// identity is only learnt). The plain end of the channel and the peer's
/// identity.
pub async fn connect<S>(
    mut io: S,
    me: &Identity,
    expect: Option<SiteId>,
    timeout: Duration,
) -> Result<(DuplexStream, SiteId)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    io.write_all(format!("{CONTROL}\n").as_bytes())
        .await
        .map_err(gone)?;
    let check = |remote: SiteId| match expect {
        Some(expect) if remote != expect => bail!(
            "it answers with identity {}, not {}: another box at that address?",
            remote.fingerprint(),
            expect.fingerprint()
        ),
        _ => Ok(()),
    };
    let start = Handshake::control_initiator(me)?;
    let (sealer, opener, remote) = handshake(&mut io, start, timeout, check).await?;
    // (The pump runs on by itself.)
    let (plain, _) = spawn_pump(io, sealer, opener);
    Ok((plain, remote))
}

/// Accepts the channel of a site over `io` (as responder; the first line
/// is read already): this box proves `me`. The plain end of the channel,
/// the peer's identity, which the handshake proved, and the pump (see
/// [`spawn_pump`]).
pub async fn accept<S>(
    mut io: S,
    me: &Identity,
    timeout: Duration,
) -> Result<(DuplexStream, SiteId, JoinHandle<()>)>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let start = Handshake::control_responder(me)?;
    let (sealer, opener, remote) = handshake(&mut io, start, timeout, |_| Ok(())).await?;
    let (plain, pump) = spawn_pump(io, sealer, opener);
    Ok((plain, remote, pump))
}

/// Moves the transport of a channel between `io` and a duplex stream in a
/// task of its own; returns the plain end and the task. The reading
/// direction ends once the peer ended its side. The task ends once the
/// connection fails, or once the plain end is dropped or shut down (after
/// it sent what was written) and the peer ended its side too (waited for
/// at most [`LINGER`]). A side that answers awaits the task, so that the
/// wait counts within its connection; one that drops it leaves it to run
/// on.
pub fn spawn_pump<S>(io: S, sealer: Sealer, opener: Opener) -> (DuplexStream, JoinHandle<()>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (plain, inner) = tokio::io::duplex(DUPLEX_BUFFER);
    let pump = tokio::spawn(pump(io, inner, sealer, opener));
    (plain, pump)
}

async fn pump<S>(io: S, inner: DuplexStream, mut sealer: Sealer, mut opener: Opener)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut io_read, mut io_write) = tokio::io::split(io);
    let (mut from_plain, mut to_plain) = tokio::io::split(inner);
    let outgoing = async move {
        let mut buf = vec![0u8; MAX_PAYLOAD];
        loop {
            // 0 bytes: the plain end is done; the empty message says so.
            let n = from_plain.read(&mut buf).await?;
            let message = sealer.seal(buf.get(..n).unwrap_or_default())?;
            tokio::time::timeout(WRITE_TIMEOUT, write_frame(&mut io_write, &message))
                .await
                .context("the peer does not take what is sent")??;
            if n == 0 {
                let _ = io_write.shutdown().await;
                return anyhow::Ok(());
            }
        }
    };
    let incoming = async move {
        let result = async {
            loop {
                let Some(message) = read_frame(&mut io_read, MAX_MESSAGE).await? else {
                    bail!("the peer closed the connection without ending the channel");
                };
                let payload = opener.open(&message)?;
                if payload.is_empty() {
                    return Ok(());
                }
                to_plain.write_all(&payload).await?;
            }
        }
        .await;
        // The plain end reads to its end, also after an error.
        let _ = to_plain.shutdown().await;
        result
    };
    tokio::pin!(outgoing, incoming);
    tokio::select! {
        // All sent: the end of the peer follows. Read up to it, for a
        // moment, so that it does not hit a closed socket (a reset). What
        // comes before it still goes to the plain end; where that is gone,
        // the first of it ends the wait.
        sent = &mut outgoing => match sent {
            Err(e) => debug!("encrypted channel: {e:#}"),
            Ok(()) => match tokio::time::timeout(LINGER, incoming).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => debug!("encrypted channel: {e:#}"),
                Err(_) => debug!(
                    "encrypted channel: the peer did not end its side within {} s",
                    LINGER.as_secs()
                ),
            },
        },
        received = &mut incoming => {
            if let Err(e) = received {
                debug!("encrypted channel: {e:#}");
            }
            if let Err(e) = outgoing.await {
                debug!("encrypted channel: {e:#}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncBufReadExt as _;

    use super::*;

    #[tokio::test]
    async fn the_plain_protocol_runs_inside_and_the_wrong_box_is_refused() {
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let c = Identity::from_secret([3; 32]);
        let timeout = Duration::from_secs(5);
        let serve = |server: Identity| {
            let (near, mut far) = tokio::io::duplex(1024);
            tokio::spawn(async move {
                let mut line = [0u8; 5];
                far.read_exact(&mut line).await.unwrap();
                assert_eq!(&line, b"WLC1\n");
                let Ok((plain, remote, _)) = accept(far, &server, timeout).await else {
                    return;
                };
                let (read, mut write) = tokio::io::split(plain);
                let mut text = String::new();
                tokio::io::BufReader::new(read)
                    .read_line(&mut text)
                    .await
                    .unwrap();
                // Larger than one message of the channel.
                let answer = format!("{} {}\n", remote.fingerprint(), "x".repeat(200_000));
                write.write_all(answer.as_bytes()).await.unwrap();
                write.shutdown().await.unwrap();
            });
            near
        };
        let (plain, remote) = connect(
            serve(Identity::from_secret([2; 32])),
            &a,
            Some(b.id()),
            timeout,
        )
        .await
        .unwrap();
        assert_eq!(remote, b.id());
        let (mut read, mut write) = tokio::io::split(plain);
        write.write_all(b"SYNC\n").await.unwrap();
        let mut answer = String::new();
        read.read_to_string(&mut answer).await.unwrap();
        assert_eq!(answer.len(), 8 + 1 + 200_000 + 1);
        assert!(answer.starts_with(&a.id().fingerprint()));
        // Another box where b is expected.
        let err = connect(serve(c), &a, Some(b.id()), timeout)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("another box"), "{err:#}");
        // A site of an older version closes at the first line.
        let (near, far) = tokio::io::duplex(1024);
        drop(far);
        let err = connect(near, &a, None, timeout).await.unwrap_err();
        assert!(err.is::<Closed>(), "{err:#}");
    }

    #[tokio::test]
    async fn the_side_that_answers_closes_after_the_end_of_the_other() {
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let timeout = Duration::from_secs(5);
        let (near, mut far) = tokio::io::duplex(1024);
        let answering = async {
            let mut line = [0u8; 5];
            far.read_exact(&mut line).await.unwrap();
            accept(far, &b, timeout).await.unwrap()
        };
        let (asking, (mut answer, _, pump)) =
            tokio::join!(connect(near, &a, Some(b.id()), timeout), answering);
        let (mut asking, _) = asking.unwrap();
        answer.write_all(b"OK\n").await.unwrap();
        drop(answer);
        let mut text = String::new();
        asking.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "OK\n");
        // All sent and read, but the asking side has not ended its side:
        // the connection stays open for its end, which then closes it (not
        // the end of the wait).
        assert!(!pump.is_finished());
        drop(asking);
        tokio::time::timeout(LINGER / 3, pump)
            .await
            .unwrap()
            .unwrap();
    }
}
