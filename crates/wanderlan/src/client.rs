//! Client for the daemon API (Unix socket, JSON lines).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::de::DeserializeOwned;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::sync::{Mutex, mpsc, oneshot};
use wanderlan_core::api::{
    ApiError, Event, Request, RequestEnvelope, ResponseEnvelope, ServerMessage,
};

/// Errors talking to the daemon.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The socket does not exist: the daemon is not running.
    #[error(
        "the wanderlan daemon is not running ({path} does not exist); start it with `systemctl start wanderland`; why it stopped: `systemctl status wanderland` and `journalctl -u wanderland`"
    )]
    NotRunning {
        /// Socket path.
        path: PathBuf,
    },
    /// The socket does not exist: the daemon does not run on this kernel.
    #[error("the wanderlan daemon is not running: {why}")]
    KernelTooOld {
        /// What it needs and what to do.
        why: String,
    },
    /// No permission to use the socket.
    #[error(
        "no permission to use {path}; add your user to the group wanderlan (`sudo usermod -aG wanderlan $USER`) and log in again"
    )]
    PermissionDenied {
        /// Socket path.
        path: PathBuf,
    },
    /// The socket exists but nobody listens.
    #[error(
        "cannot connect to {path}: {error}; is the daemon running? `systemctl status wanderland`, `journalctl -u wanderland`"
    )]
    Connect {
        /// Socket path.
        path: PathBuf,
        /// Cause (in the text: no `source` of the error, which would say it
        /// again).
        error: std::io::Error,
    },
    /// The connection broke.
    #[error("the connection to the daemon was closed")]
    Closed,
    /// The daemon closed the connection and said why (it takes no more
    /// connections, say).
    #[error("the daemon refused the connection: {0}")]
    Refused(ApiError),
    /// The daemon answered with an error.
    #[error(transparent)]
    Api(#[from] ApiError),
    /// Unexpected data.
    #[error("unexpected answer from the daemon: {0}")]
    Protocol(String),
}

/// The requests waiting for their answers, and how the connection ended.
#[derive(Debug, Default)]
struct Waiting {
    /// By id. A reply the client cannot read reaches its request as the
    /// reason, so that it does not wait forever.
    requests: HashMap<u64, oneshot::Sender<Result<ResponseEnvelope, String>>>,
    /// No answer comes any more.
    closed: bool,
    /// Why the daemon closes the connection, where it said so.
    why: Option<ApiError>,
}

impl Waiting {
    /// The error of a request that gets no answer on this connection.
    fn ended(&self) -> ClientError {
        self.why
            .clone()
            .map_or(ClientError::Closed, ClientError::Refused)
    }
}

type Pending = Arc<Mutex<Waiting>>;

/// A connection to the daemon. Cheap to clone; requests can be issued
/// concurrently.
#[derive(Debug, Clone)]
pub struct Client {
    writer: Arc<Mutex<OwnedWriteHalf>>,
    pending: Pending,
    next_id: Arc<AtomicU64>,
    /// The network of the box the requests are for (`None`: the default).
    network: Option<String>,
}

impl Client {
    /// Connects to the daemon. Events (after [`Request::Subscribe`]) are
    /// delivered to the returned receiver.
    pub async fn connect(
        path: &Path,
    ) -> Result<(Self, mpsc::UnboundedReceiver<Event>), ClientError> {
        let stream = match UnixStream::connect(path).await {
            Ok(s) => s,
            Err(e) => {
                return Err(match e.kind() {
                    std::io::ErrorKind::NotFound => match wanderlan_core::kernel::too_old() {
                        Some(why) => ClientError::KernelTooOld { why },
                        None => ClientError::NotRunning { path: path.into() },
                    },
                    std::io::ErrorKind::PermissionDenied => {
                        ClientError::PermissionDenied { path: path.into() }
                    }
                    _ => ClientError::Connect {
                        path: path.into(),
                        error: e,
                    },
                });
            }
        };
        let (read, write) = stream.into_split();
        let pending: Pending = Arc::default();
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let reader_pending = pending.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(read).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                match serde_json::from_str::<ServerMessage>(&line) {
                    Ok(ServerMessage::Event { event }) => {
                        let _ = events_tx.send(event);
                    }
                    Ok(ServerMessage::Response(resp)) => {
                        let mut waiting = reader_pending.lock().await;
                        if resp.id == 0 {
                            // The daemon could not read a request (an older
                            // version, say, that does not know it) and cannot
                            // tell which one: every waiting request gets it.
                            // Or it closes the connection: then also every
                            // request sent from now on.
                            if let Some(e) = resp.error.as_ref().filter(|e| e.closed) {
                                waiting.why = Some(e.clone());
                            }
                            for (_, tx) in waiting.requests.drain() {
                                let _ = tx.send(Ok(resp.clone()));
                            }
                        } else if let Some(tx) = waiting.requests.remove(&resp.id) {
                            let _ = tx.send(Ok(resp));
                        }
                    }
                    Err(e) => match serde_json::from_str::<serde_json::Value>(&line) {
                        // A reply of a shape this client does not know: its
                        // request gets the reason instead of waiting forever.
                        Ok(value) => {
                            let id = value.get("id").and_then(serde_json::Value::as_u64);
                            if let Some(id) = id
                                && let Some(tx) = reader_pending.lock().await.requests.remove(&id)
                            {
                                let _ = tx.send(Err(e.to_string()));
                            }
                            // Without an id: an event of a kind this client
                            // does not know.
                        }
                        // Not JSON at all: no telling whose reply it was.
                        Err(_) => {
                            for (_, tx) in reader_pending.lock().await.requests.drain() {
                                let _ = tx.send(Err(format!("a line that is not JSON: {e}")));
                            }
                        }
                    },
                }
            }
            // Dropping the senders wakes all waiting requests.
            let mut waiting = reader_pending.lock().await;
            waiting.closed = true;
            waiting.requests.clear();
        });
        Ok((
            Self {
                writer: Arc::new(Mutex::new(write)),
                pending,
                next_id: Arc::new(AtomicU64::new(1)),
                network: None,
            },
            events_rx,
        ))
    }

    /// The same connection, for the requests about `network` (`None`: the
    /// default network).
    pub fn for_network(mut self, network: Option<String>) -> Self {
        self.network = network;
        self
    }

    /// Why the connection ended: what the daemon said, or
    /// [`ClientError::Closed`].
    pub async fn why_closed(&self) -> ClientError {
        self.pending.lock().await.ended()
    }

    /// Sends a request and decodes the result.
    pub async fn call<T: DeserializeOwned>(&self, request: Request) -> Result<T, ClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut waiting = self.pending.lock().await;
            if waiting.closed || waiting.why.is_some() {
                return Err(waiting.ended());
            }
            waiting.requests.insert(id, tx);
        }
        let envelope = RequestEnvelope {
            id,
            network: self.network.clone(),
            request,
        };
        let mut line =
            serde_json::to_string(&envelope).map_err(|e| ClientError::Protocol(e.to_string()))?;
        line.push('\n');
        {
            let mut writer = self.writer.lock().await;
            if writer.write_all(line.as_bytes()).await.is_err() {
                let mut waiting = self.pending.lock().await;
                waiting.requests.remove(&id);
                return Err(waiting.ended());
            }
        }
        let resp = match rx.await {
            Ok(resp) => resp.map_err(ClientError::Protocol)?,
            Err(_) => return Err(self.why_closed().await),
        };
        if let Some(err) = resp.error {
            return Err(if err.closed {
                ClientError::Refused(err)
            } else {
                ClientError::Api(err)
            });
        }
        let value = resp.result.unwrap_or(serde_json::Value::Null);
        serde_json::from_value(value).map_err(|e| ClientError::Protocol(e.to_string()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use super::*;

    /// A daemon that takes no more connections says so in an error with
    /// id 0, then closes the connection.
    pub(crate) fn refusing(socket: &Path) {
        let _ = std::fs::remove_file(socket);
        let listener = tokio::net::UnixListener::bind(socket).unwrap();
        tokio::spawn(async move {
            let refusal =
                "{\"id\":0,\"error\":{\"message\":\"too many connections\",\"closed\":true}}\n";
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.write_all(refusal.as_bytes()).await;
            }
        });
    }

    /// The client keeps why the daemon closed the connection, for the
    /// requests sent before the reason came and for those sent after.
    #[tokio::test]
    async fn a_refused_connection_says_why() {
        let dir = std::env::temp_dir().join(format!("wanderlan-client-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("api.sock");
        refusing(&socket);
        let why = "the daemon refused the connection: too many connections";
        let (client, _) = Client::connect(&socket).await.unwrap();
        let at_once = client.call::<serde_json::Value>(Request::Status).await;
        let (client, _) = Client::connect(&socket).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let later = client.call::<serde_json::Value>(Request::Status).await;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(at_once.unwrap_err().to_string(), why);
        assert_eq!(later.unwrap_err().to_string(), why);
    }
}
