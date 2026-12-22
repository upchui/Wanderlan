//! Configuration sync and joining over TCP on `<address>:<control_port>`,
//! always encrypted (`wanderlan_core::channel`, [`crate::secure`]). The
//! first line of a connection says what follows:
//!
//! * `WLC1`: the channel between two sites (Noise XX with their
//!   identities). The requests below run inside it as they ever did; the
//!   identity a request names must be the one the handshake proved.
//! * `WLJ5`: a box joins with an invitation code (join protocol 5, see
//!   below).
//! * `WLB1 <token> up|down`: the filler of a TCP measurement of a speed
//!   test, random bytes in the clear, opened with a token that came through
//!   the channel (see [`crate::speedtest`]).
//!
//! A site of an older version asks in the clear: a request of the sync gets
//! `NO <why>`, a join an error (JSON), both saying that this site talks to
//! other sites only encrypted. A site of this version that meets one of an
//! older version finds the connection closed at the first line: it says
//! that the peer runs an older wanderlan ([`OLDER`]).
//!
//! Inside the channel:
//!
//! * `SYNC <id> <nonce>`: the server answers with the confirmed
//!   `network.toml` as the asking peer may see it (canonical form; a client
//!   gets only its view, see `wanderlan_core::view`), authenticated with the
//!   sync key of the tunnel ([`wanderlan_core::identity::PairKeys`]). The
//!   peers whose identity the server knows are served (direct peers, and
//!   peers removed within the last minutes). Both send a nonce; each side
//!   proves its key with a tag over both nonces and its body, so neither a
//!   replay nor a box at a peer's address gets or gives a network (the
//!   handshake proves the same; the tags stay, a second lock). A site that
//!   does not know the identity of the server yet (a site written by hand
//!   with its name) takes the one the server proves and fetches with it
//!   ([`fetch_trusting`]), and takes the network only if it gives that
//!   site exactly this identity; the server still checks the asking site's
//!   key. A direct peer the server knows only by its name in turn fetches
//!   from its address with the identity it claims (a key no site of the
//!   network has, see [`Unnamed`]), and pushes nothing: else two sites
//!   that know each other only by their names never get the other's claim.
//!
//!   ```text
//!   C: SYNC <client id> <client nonce>
//!   S: OK <server id> <server nonce>        (or: NO <reason>)
//!   C: <tag> <length>\n<body>               (empty: a pull; else its network: a push)
//!   S: <tag> <length>\n<body>               (pull: the network as the client may see
//!                                           it; push: ok, busy or refused: <reason>)
//!   ```
//!
//!   A client pushes its changes this way: its server never connects to it
//!   (it may be behind NAT). Only a client of the server pushes.
//! * `SPEED <id> <nonce> <measurement>`: one measurement of a speed test,
//!   authenticated like `SYNC` (see [`crate::speedtest`]).
//! * `STATE <id> <nonce>`: a client reports the state of its local
//!   breakouts to its server ([`report_state`]), the exchange of `SYNC`
//!   with labels of its own: the body is the report (JSON, at most
//!   [`MAX_REPORT`] bytes), the answer `ok` or `refused: <reason>`. Only
//!   the client knows what its breakouts do; its server shows it.
//!
//! Joining (`WLJ5`; `[...]`: a frame, two bytes of length and its bytes):
//!
//! ```text
//! J: WLJ5
//! J: [<the first 2 characters of the code> <SPAKE2 message A>]
//! I: [0 <SPAKE2 message B>]               (or: [1 <why not>], in the clear)
//! J, I: Noise_XXpsk0 handshake, its preshared key from the SPAKE2 key
//! J: JOIN <json>                          (inside: a JoinRequest)
//! I: <json>                               (inside: a JoinReply)
//! ```
//!
//! The first characters of the code choose the invitation (a site may have
//! several open); the exchange runs over the whole code, so only a box with
//! the code gets through the handshake. The inviting site checks the
//! address's wrong codes before any curve math ([`Input::JoinCode`]); an
//! unknown code, and an exchange that fails once it answered, count as
//! wrong codes. Inside, the identity the request names must be the one the
//! handshake proved, and its code the one of the exchange; the joining box
//! checks that the network names the identity the inviting site proved as
//! the site it says it is (see [`crate::daemon`]). Why not, in the clear,
//! is shown as what the site says.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use wanderlan_core::channel::{
    Handshake, JoinPake, PAKE_MESSAGE_LEN, SELECTOR_LEN, same_bytes, selector,
};
use wanderlan_core::identity::{Identity, PairKeys, SiteId, TAG_LEN};
use wanderlan_core::join::{JoinReply, JoinRequest, normalize_code};

use crate::daemon::Input;
use crate::former::Formers;
use crate::probe::Me;
use crate::secure::{self, Closed, read_frame, write_frame};

/// Largest accepted network.toml.
pub(crate) const MAX_SIZE: u64 = 1024 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);
/// The time for a line an honest peer sends at once (its request, its tag):
/// a connection that sits idle holds a slot no longer.
pub(crate) const LINE_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest accepted request line.
const MAX_LINE: u64 = 4096;
/// Time the controller may take to answer a join request.
const JOIN_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest one authenticated exchange may take from this side, whatever
/// it does: as long as its steps may take together (the connection, the
/// server's `OK`, its decision on a push or a report and the answer), also
/// for a server that stops reading a push.
pub(crate) const EXCHANGE_TIMEOUT: Duration =
    Duration::from_secs(4 * TIMEOUT.as_secs() + JOIN_TIMEOUT.as_secs());
/// Connections served at the same time at most; more are closed at once.
const MAX_CONNECTIONS: usize = 64;
/// Connections from one address at the same time at most (clients behind
/// one NAT share it).
const MAX_PER_ADDRESS: usize = 8;
/// The longest one connection may take, whatever it does.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// The end of what a site of this version says of a peer that closed the
/// connection at the start of the encrypted exchange.
pub const OLDER: &str = "runs an older wanderlan";
/// The first line of a join ([`join`]).
const JOIN: &str = "WLJ5";
/// The longest reason in the clear why an inviting site refuses (more is
/// cut).
const MAX_REASON: usize = 512;

/// Bytes of a sync nonce.
pub(crate) const NONCE_LEN: usize = 16;
const LABEL_REQUEST: &[u8] = b"wanderlan sync request";
const LABEL_REPLY: &[u8] = b"wanderlan sync reply";
const LABEL_STATE_REQUEST: &[u8] = b"wanderlan state request";
const LABEL_STATE_REPLY: &[u8] = b"wanderlan state reply";
/// Largest accepted report of a client (`STATE`).
pub(crate) const MAX_REPORT: usize = 64 * 1024;
/// Most breakouts in one report.
pub(crate) const MAX_REPORTED: usize = 64;
/// Longest text of a report kept, in characters.
const MAX_REPORT_TEXT: usize = 512;

/// What the server offers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Offer {
    /// Address to listen on.
    pub bind: Option<SocketAddr>,
    /// Former addresses (another control port before): served on until
    /// every peer uses the new one.
    pub former: Vec<SocketAddr>,
    /// This box's identity, for the channel and `SYNC`; without it nothing
    /// is served.
    pub me: Option<Me>,
    /// The peers whose identity is known, by identity: where they are, the
    /// keys towards them and the confirmed network.toml as they may see it
    /// (`SYNC`).
    pub keyed: Arc<BTreeMap<SiteId, Keyed>>,
    /// The direct peers known here only by their name (see [`Unnamed`]).
    pub unnamed: Arc<Unnamed>,
}

/// The direct peers this site knows only by their name (a network written
/// by hand, before the sites exchanged the claims of their identities; no
/// box joined as them yet), by their address. A box that asks from there
/// (`SYNC`) with an identity it claims, and proves the key of, fetches what
/// that site may see; it pushes nothing. Without that, two sites that both
/// know the other only by its name would never get the other's claim. Such
/// a site is told apart by its address only, as its tunnel was before the
/// identities.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unnamed {
    /// This box's identity: the keys towards the claimed one come from it.
    pub me: Option<crate::probe::Me>,
    /// The sites by their address: their name and the network as they may
    /// see it.
    pub sites: BTreeMap<IpAddr, (String, Arc<str>)>,
    /// The identities sites of the network have: none of them is taken as
    /// the claim of another site.
    pub taken: Arc<std::collections::BTreeSet<SiteId>>,
}

impl Unnamed {
    /// The site known here only by its name at `from` as a peer that claims
    /// `id`: the keys towards that identity, if it is a key no site of the
    /// network has.
    fn peer(&self, id: SiteId, from: IpAddr) -> Option<Keyed> {
        if id.is_provisional()
            || !wanderlan_core::xeddsa::is_key(id.as_bytes())
            || self.taken.contains(&id)
        {
            return None;
        }
        let (name, view) = self.sites.get(&from)?;
        let keys = self.me.as_ref()?.0.pair(&id)?;
        Some(Keyed {
            name: name.clone(),
            address: from,
            reached: None,
            client: false,
            view: view.clone(),
            keys: Arc::new(keys),
            tunnel: None,
            underlay: None,
        })
    }
}

/// A peer whose identity is known.
#[derive(Debug, Clone)]
pub struct Keyed {
    /// Its name.
    pub name: String,
    /// Its address in the network.
    pub address: IpAddr,
    /// Where this box reaches it, where that is another address
    /// (`[tunnels."<id>"] address` in local.toml, e.g. a router in front of
    /// it that forwards its ports and masquerades what it sends).
    pub reached: Option<IpAddr>,
    /// A client of this site: it may ask from anywhere (behind NAT, with a
    /// changing address); its key proves who it is.
    pub client: bool,
    /// What it gets: the network as it may see it.
    pub view: Arc<str>,
    /// The keys of the tunnel to it.
    pub keys: Arc<PairKeys>,
    /// The tunnel interface to it (none for a former peer), for a speed
    /// test.
    pub tunnel: Option<String>,
    /// The interface its tunnel packets come in by, for a calibration.
    pub underlay: Option<String>,
}

impl PartialEq for Keyed {
    // The keys follow from the identities.
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.address == other.address
            && self.reached == other.reached
            && self.client == other.client
            && self.view == other.view
            && self.tunnel == other.tunnel
            && self.underlay == other.underlay
    }
}

impl Eq for Keyed {}

impl Keyed {
    /// Whether it may ask from `ip`: a client from anywhere, another peer
    /// from its address in the network or from where this box reaches it.
    pub fn may_ask_from(&self, ip: IpAddr) -> bool {
        self.client || ip == self.address || Some(ip) == self.reached
    }
}

/// The answer to a push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushAnswer {
    /// Taken over (applied; confirmed once the client follows).
    Ok,
    /// Another change is pending; push again shortly.
    Busy,
    /// Not taken over, and why.
    Refused(String),
}

impl PushAnswer {
    fn text(&self) -> String {
        match self {
            Self::Ok => "ok".into(),
            Self::Busy => "busy".into(),
            Self::Refused(reason) => format!("refused: {reason}"),
        }
    }

    fn parse(text: &str) -> Self {
        match text.trim() {
            "ok" => Self::Ok,
            "busy" => Self::Busy,
            other => Self::Refused(other.strip_prefix("refused: ").unwrap_or(other).to_string()),
        }
    }
}

/// Starts the server; it follows changes of the offer.
pub fn spawn(offer: watch::Receiver<Offer>, inputs: mpsc::Sender<Input>) -> JoinHandle<()> {
    tokio::spawn(run(offer, inputs))
}

async fn run(mut offer: watch::Receiver<Offer>, inputs: mpsc::Sender<Input>) {
    // The listeners of former control ports, serving on.
    let mut formers = Formers::default();
    loop {
        let current = offer.borrow_and_update().clone();
        retire_formers(&mut formers, &current).await;
        let Some(bind) = current.bind else {
            if offer.changed().await.is_err() {
                break;
            }
            continue;
        };
        let listener = match TcpListener::bind(bind).await {
            Ok(l) => l,
            Err(e) => {
                warn!("Cannot listen for configuration sync on {bind}: {e}; retrying in 10s");
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                    r = offer.changed() => if r.is_err() { break },
                }
                continue;
            }
        };
        info!("Serving the network configuration to peers on {bind} (TCP)");
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
        let per_address: PerAddress = Arc::new(Mutex::new(HashMap::new()));
        let mut gone = false;
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    accept(accepted, &slots, &per_address, &offer, &inputs).await;
                }
                r = offer.changed() => {
                    if r.is_err() {
                        gone = true;
                        break;
                    }
                    let current = offer.borrow().clone();
                    if current.bind != Some(bind) {
                        break;
                    }
                    retire_formers(&mut formers, &current).await;
                }
            }
        }
        if gone {
            break;
        }
        // Another control port: the old listener serves on (without a gap)
        // while the daemon keeps it, a peer may still fetch there.
        let next = offer.borrow().clone();
        if next.former.contains(&bind) && next.bind.is_some_and(|b| b.port() != bind.port()) {
            let (offer, inputs) = (offer.clone(), inputs.clone());
            formers.push(
                bind,
                tokio::spawn(async move {
                    loop {
                        let accepted = listener.accept().await;
                        accept(accepted, &slots, &per_address, &offer, &inputs).await;
                    }
                }),
            );
        }
    }
    // (The listeners at the former control ports close with `formers`.)
}

/// Closes the listeners of former ports the offer no longer keeps, and one
/// at the port to bind now (moved back), before that is bound.
async fn retire_formers(formers: &mut Formers, offer: &Offer) {
    let port = offer.bind.map(|b| b.port());
    let keep = |addr: SocketAddr| offer.former.contains(&addr) && Some(addr.port()) != port;
    for addr in formers.retire(keep).await {
        debug!("No longer serving the configuration at the former port {addr}");
    }
}

/// Serves one accepted connection, within the limits.
async fn accept(
    accepted: std::io::Result<(TcpStream, SocketAddr)>,
    slots: &Arc<tokio::sync::Semaphore>,
    per_address: &PerAddress,
    offer: &watch::Receiver<Offer>,
    inputs: &mpsc::Sender<Input>,
) {
    match accepted {
        Ok((stream, from)) => {
            // (A peer of IPv4 on a socket of IPv6: its IPv4 address.)
            let from = crate::net::canonical(from);
            // Too many at once from there, or at all (a flood): close this
            // one.
            let Some(per) = AddressSlot::take(per_address, from.ip()) else {
                debug!("sync request from {from} refused: too many connections from there");
                return;
            };
            let Ok(slot) = slots.clone().try_acquire_owned() else {
                debug!("sync request from {from} refused: too many connections");
                return;
            };
            let current = offer.borrow().clone();
            let inputs = inputs.clone();
            tokio::spawn(async move {
                let _slots = (slot, per);
                match tokio::time::timeout(
                    CONNECTION_TIMEOUT,
                    serve(stream, from, &current, &inputs),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => debug!("sync request from {from} failed: {e:#}"),
                    Err(_) => debug!("sync request from {from} took too long"),
                }
            });
        }
        // E.g. out of file descriptors: no busy loop.
        Err(e) => {
            debug!("sync accept failed: {e}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

/// Open connections per address.
type PerAddress = Arc<Mutex<HashMap<IpAddr, usize>>>;

/// One connection of an address; given back when dropped.
struct AddressSlot {
    map: PerAddress,
    address: IpAddr,
}

impl AddressSlot {
    fn take(map: &PerAddress, address: IpAddr) -> Option<Self> {
        let mut counts = map.lock().ok()?;
        let count = counts.entry(address).or_default();
        if *count >= MAX_PER_ADDRESS {
            return None;
        }
        *count += 1;
        Some(Self {
            map: map.clone(),
            address,
        })
    }
}

impl Drop for AddressSlot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.map.lock()
            && let Some(count) = counts.get_mut(&self.address)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.address);
            }
        }
    }
}

async fn serve(
    stream: TcpStream,
    from: SocketAddr,
    offer: &Offer,
    inputs: &mpsc::Sender<Input>,
) -> Result<()> {
    // (What the peer sent behind its first line stays in the buffer.)
    let mut stream = BufReader::new(stream);
    let line = read_line(&mut stream, LINE_TIMEOUT).await?;
    let line = line.trim();
    if line == secure::CONTROL {
        let Some(me) = &offer.me else {
            bail!("{from} asked for the channel, but this site has no identity yet");
        };
        nodelay(stream.get_ref(), from);
        let (plain, remote, pump) = secure::accept(stream, &me.0, LINE_TIMEOUT).await?;
        let served = serve_channel(plain, remote, from, offer, inputs).await;
        // The connection closes after the end of the peer (or after a
        // moment), within its slot: also for a box that is no site of the
        // network (any key gets through the handshake).
        let _ = pump.await;
        return served;
    }
    if line == JOIN {
        return serve_join(stream, from, offer, inputs).await;
    }
    if let Some(args) = line.strip_prefix(crate::speedtest::BULK) {
        return crate::speedtest::bulk(args, from, stream);
    }
    // A site of an older version, in the clear: told why not, where it
    // shows it.
    let word = line.split_whitespace().next().unwrap_or_default();
    let own = wanderlan_core::version_line();
    let text = match word {
        "SYNC" | "STATE" | "SPEED" => format!(
            "NO this site runs wanderlan {own}, which talks to other sites only encrypted: update wanderlan on this site\n"
        ),
        "JOIN" => {
            let reply = JoinReply::Error {
                message: format!(
                    "this site runs wanderlan {own}, which lets sites join only encrypted (join protocol {}): update wanderlan on this site",
                    wanderlan_core::join::PROTOCOL
                ),
            };
            let mut text = serde_json::to_string(&reply).context("cannot encode the answer")?;
            text.push('\n');
            text
        }
        _ => bail!("unknown request {line:?}"),
    };
    stream.write_all(text.as_bytes()).await?;
    stream.shutdown().await?;
    bail!("{from} asked in the clear ({word}): a site of an older version");
}

/// Serves the requests inside the channel of a site whose identity the
/// handshake proved (`remote`): the identity a request names must be
/// that one.
async fn serve_channel(
    plain: tokio::io::DuplexStream,
    remote: SiteId,
    from: SocketAddr,
    offer: &Offer,
    inputs: &mpsc::Sender<Input>,
) -> Result<()> {
    let (read, mut write) = tokio::io::split(plain);
    let mut reader = BufReader::new(read);
    let line = read_line(&mut reader, LINE_TIMEOUT).await?;
    let line = line.trim();
    let (word, args) = line.split_once(' ').unwrap_or((line, ""));
    let named = args
        .split_whitespace()
        .next()
        .and_then(|t| t.parse::<SiteId>().ok());
    if named != Some(remote) {
        write
            .write_all(b"NO not the identity of this connection\n")
            .await?;
        bail!(
            "{from} proved identity {} but asks as another one",
            remote.fingerprint()
        );
    }
    match word {
        "SYNC" => serve_sync(args, from, offer, inputs, &mut reader, &mut write).await,
        "SPEED" => {
            crate::speedtest::serve(args, from, offer, inputs, &mut reader, &mut write).await
        }
        "STATE" => serve_state(args, from, offer, inputs, &mut reader, &mut write).await,
        _ => bail!("unknown request {word:?} in the channel"),
    }
}

/// Serves a join (`WLJ5`, see the module doc): the exchange over the code
/// of the invitation the first characters choose, then the request inside
/// the channel it gives.
async fn serve_join(
    mut stream: BufReader<TcpStream>,
    from: SocketAddr,
    offer: &Offer,
    inputs: &mpsc::Sender<Input>,
) -> Result<()> {
    let first = tokio::time::timeout(
        LINE_TIMEOUT,
        read_frame(&mut stream, SELECTOR_LEN + PAKE_MESSAGE_LEN),
    )
    .await
    .context("timeout")??
    .context("no join request")?;
    let (Some(chars), Some(message)) = (
        first
            .get(..SELECTOR_LEN)
            .and_then(|c| <[u8; SELECTOR_LEN]>::try_from(c).ok()),
        first
            .get(SELECTOR_LEN..)
            .filter(|m| m.len() == PAKE_MESSAGE_LEN),
    ) else {
        bail!("{from} sent a malformed join request");
    };
    let refuse = |why: &str| {
        let mut frame = vec![1u8];
        frame.extend(why.bytes().take(MAX_REASON));
        frame
    };
    // No curve math before the controller has seen the address.
    let Some(me) = offer.me.clone() else {
        write_frame(&mut stream, &refuse("this site has no identity yet")).await?;
        bail!("{from} asked to join, but this site has no identity yet");
    };
    let code = match code_from_controller(from.ip(), chars, inputs).await {
        Ok(code) => code,
        Err(why) => {
            write_frame(&mut stream, &refuse(&why)).await?;
            stream.shutdown().await?;
            bail!("{from} cannot join: {why}");
        }
    };
    let (pake, answer) = JoinPake::inviter(&code);
    let mut frame = vec![0u8];
    frame.extend_from_slice(&answer);
    // From here on a failure counts as a wrong code: whoever does not have
    // it learns only that it was not the one guessed.
    let handshake = async {
        write_frame(&mut stream, &frame).await?;
        let key = pake.finish(message)?;
        let start = Handshake::join_responder(&me.0, &key)?;
        secure::handshake(&mut stream, start, LINE_TIMEOUT, |_| Ok(())).await
    };
    let (sealer, opener, remote) = match handshake.await {
        Ok(done) => done,
        Err(e) => {
            let _ = inputs.send(Input::JoinFailed { from: from.ip() }).await;
            bail!("{from} did not complete the exchange over the invitation code: {e:#}");
        }
    };
    let (plain, pump) = secure::spawn_pump(stream, sealer, opener);
    // (The plain end goes with the block, which ends the pump's sending.)
    let served = async {
        let (read, mut write) = tokio::io::split(plain);
        let mut reader = BufReader::new(read);
        let line = read_line(&mut reader, LINE_TIMEOUT).await?;
        let Some(json) = line.trim().strip_prefix("JOIN ") else {
            bail!("{from} sent no join request in the channel");
        };
        let reply = match serde_json::from_str::<JoinRequest>(json) {
            // It asks with the identity it proved, with the code of the
            // exchange.
            Ok(request) if request.id.parse::<SiteId>().ok() != Some(remote) => JoinReply::Error {
                message: "the joining box asks with another identity than the one it proved".into(),
            },
            Ok(request)
                if !same_bytes(
                    normalize_code(&request.code).as_bytes(),
                    normalize_code(&code).as_bytes(),
                ) =>
            {
                JoinReply::Error {
                    message: "the joining box asks with another code than the one it proved".into(),
                }
            }
            Ok(request) => ask_controller(from.ip(), request, inputs).await,
            Err(e) => JoinReply::Error {
                message: format!("invalid join request: {e}"),
            },
        };
        let mut text = serde_json::to_string(&reply).context("cannot encode the answer")?;
        text.push('\n');
        write.write_all(text.as_bytes()).await?;
        write.shutdown().await?;
        anyhow::Ok(())
    }
    .await;
    // The connection closes after the end of the joining box (or a
    // moment), within its slot: also where serving failed.
    let _ = pump.await;
    served
}

/// The code of the open invitation that `chars` choose, from the
/// controller, or why not.
async fn code_from_controller(
    from: IpAddr,
    chars: [u8; SELECTOR_LEN],
    inputs: &mpsc::Sender<Input>,
) -> std::result::Result<String, String> {
    let (reply, answer) = oneshot::channel();
    let input = Input::JoinCode {
        from,
        selector: chars,
        reply,
    };
    if inputs.send(input).await.is_err() {
        return Err("the inviting site is shutting down".into());
    }
    match tokio::time::timeout(TIMEOUT, answer).await {
        Ok(Ok(answer)) => answer,
        _ => Err("the inviting site is busy; try again".into()),
    }
}

/// One line of at most [`MAX_LINE`] bytes, within `timeout`.
pub(crate) async fn read_line<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<String> {
    let mut line = String::new();
    tokio::time::timeout(timeout, reader.take(MAX_LINE).read_line(&mut line))
        .await
        .context("timeout")??;
    Ok(line)
}

/// `<tag> <length>` (within `timeout`) and the body after it.
pub(crate) async fn read_tagged<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> Result<([u8; TAG_LEN], Vec<u8>)> {
    read_tagged_max(reader, timeout, MAX_SIZE).await
}

/// [`read_tagged`] with a body of at most `max` bytes.
async fn read_tagged_max<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    timeout: Duration,
    max: u64,
) -> Result<([u8; TAG_LEN], Vec<u8>)> {
    let line = read_line(reader, timeout).await?;
    let mut parts = line.split_whitespace();
    let tag = parts
        .next()
        .and_then(hex_decode::<TAG_LEN>)
        .context("no valid tag")?;
    let len: u64 = parts
        .next()
        .and_then(|l| l.parse().ok())
        .context("no valid length")?;
    check_length(len, max)?;
    let mut body = Vec::new();
    tokio::time::timeout(TIMEOUT, reader.take(len).read_to_end(&mut body))
        .await
        .context("timeout while reading")??;
    if body.len() as u64 != len {
        bail!("the connection ended early");
    }
    Ok((tag, body))
}

/// Refuses a body of `len` bytes where sites take at most `max`.
fn check_length(len: u64, max: u64) -> Result<()> {
    if len > max {
        bail!("{len} bytes are more than the {max} that sites take from each other");
    }
    Ok(())
}

/// Serves `SYNC <client id> <client nonce>`.
async fn serve_sync<R, W>(
    args: &str,
    from: SocketAddr,
    offer: &Offer,
    inputs: &mpsc::Sender<Input>,
    reader: &mut R,
    write: &mut W,
) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut parts = args.split_whitespace();
    let client = parts.next().and_then(|t| t.parse::<SiteId>().ok());
    let client_nonce = parts.next().and_then(hex_decode::<NONCE_LEN>);
    // A peer whose identity is known by it; else a site known here only by
    // its name, at its address, by the identity it claims (`named`: false).
    let unnamed = match client {
        Some(id) if !offer.keyed.contains_key(&id) => offer.unnamed.peer(id, from.ip()),
        _ => None,
    };
    let found = client.and_then(|id| match offer.keyed.get(&id) {
        Some(k) => Some((id, k, true)),
        None => unnamed.as_ref().map(|k| (id, k, false)),
    });
    let (Some(me), Some(client_nonce), Some((client, keyed, named))) =
        (offer.me.as_ref().map(|m| m.0.id()), client_nonce, found)
    else {
        write.write_all(b"NO unknown identity\n").await?;
        bail!("{from} asked with an unknown identity");
    };
    if !keyed.may_ask_from(from.ip()) {
        write
            .write_all(b"NO not from the address of that site\n")
            .await?;
        bail!(
            "{from} asked as {}, which is at {}",
            client.fingerprint(),
            keyed.reached.unwrap_or(keyed.address)
        );
    }
    let server_nonce = crate::random::bytes::<NONCE_LEN>()?;
    write
        .write_all(format!("OK {me} {}\n", hex_encode(&server_nonce)).as_bytes())
        .await?;
    let (tag, body) = read_tagged(reader, LINE_TIMEOUT).await?;
    if !keyed
        .keys
        .sync_verify(&[LABEL_REQUEST, &client_nonce, &server_nonce, &body], &tag)
    {
        bail!("{from} sent a wrong sync tag");
    }
    // Nothing is taken from a site known only by its name: it fetches.
    if !named && !body.is_empty() {
        bail!(
            "{from} sent its network as {}, a site known here only by its name",
            client.fingerprint()
        );
    }
    // A server or the uplink has the network fetched from it. One that
    // pushes may be a client of this site in a network this site does not
    // have yet: the controller knows whether it fetches that one.
    let reply: String = if body.is_empty() {
        // (A controller that is busy does not hold the answer up.)
        let text = keyed.view.clone();
        let _ = inputs.try_send(Input::SyncServed { text });
        keyed.view.to_string()
    } else {
        let text = String::from_utf8(body).context("the pushed network is not text")?;
        push_to_controller(client, text, inputs).await.text()
    };
    let tag = keyed
        .keys
        .sync_tag(&[LABEL_REPLY, &client_nonce, &server_nonce, reply.as_bytes()]);
    write
        .write_all(format!("{} {}\n", hex_encode(&tag), reply.len()).as_bytes())
        .await?;
    write.write_all(reply.as_bytes()).await?;
    write.shutdown().await?;
    Ok(())
}

/// Serves `STATE <client id> <client nonce>`: a client of this site reports
/// its breakouts (see [`report_state`]); the controller keeps them for the
/// status, and its decision is the answer.
async fn serve_state<R, W>(
    args: &str,
    from: SocketAddr,
    offer: &Offer,
    inputs: &mpsc::Sender<Input>,
    reader: &mut R,
    write: &mut W,
) -> Result<()>
where
    R: tokio::io::AsyncBufRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut parts = args.split_whitespace();
    let client = parts.next().and_then(|t| t.parse::<SiteId>().ok());
    let client_nonce = parts.next().and_then(hex_decode::<NONCE_LEN>);
    let keyed = client.and_then(|id| offer.keyed.get(&id));
    let (Some(me), Some(client), Some(client_nonce), Some(keyed)) = (
        offer.me.as_ref().map(|m| m.0.id()),
        client,
        client_nonce,
        keyed,
    ) else {
        write.write_all(b"NO unknown identity\n").await?;
        bail!("{from} reported its state with an unknown identity");
    };
    // Only a client: the breakouts of the others are none of this site's.
    if !keyed.client {
        write.write_all(b"NO not a client of this site\n").await?;
        bail!(
            "{from} reported its state as \"{}\", no client of this site",
            keyed.name
        );
    }
    let server_nonce = crate::random::bytes::<NONCE_LEN>()?;
    write
        .write_all(format!("OK {me} {}\n", hex_encode(&server_nonce)).as_bytes())
        .await?;
    let (tag, body) = read_tagged_max(reader, LINE_TIMEOUT, MAX_REPORT as u64).await?;
    if !keyed.keys.sync_verify(
        &[LABEL_STATE_REQUEST, &client_nonce, &server_nonce, &body],
        &tag,
    ) {
        bail!("{from} sent a wrong tag with its state");
    }
    let answer = match parse_report(&body) {
        Ok(breakouts) => {
            let report = |reply| Input::BreakoutReport {
                peer: client,
                breakouts,
                reply,
            };
            decided(report, inputs).await
        }
        Err(why) => PushAnswer::Refused(why),
    };
    let reply = answer.text();
    let tag = keyed.keys.sync_tag(&[
        LABEL_STATE_REPLY,
        &client_nonce,
        &server_nonce,
        reply.as_bytes(),
    ]);
    write
        .write_all(format!("{} {}\n", hex_encode(&tag), reply.len()).as_bytes())
        .await?;
    write.write_all(reply.as_bytes()).await?;
    write.shutdown().await?;
    Ok(())
}

/// The breakouts of a report (`STATE`), within its limits. Its texts go to
/// the terminal of the server (`wanderlan breakout`): every one of them,
/// whatever field it is in, as [`wanderlan_core::text::line`] makes it (no
/// escape sequences, nothing that reorders or moves what is shown, nothing
/// invisible), at most [`MAX_REPORT_TEXT`] characters each.
pub(crate) fn parse_report(
    body: &[u8],
) -> std::result::Result<Vec<wanderlan_core::api::ReportedBreakout>, String> {
    if body.len() > MAX_REPORT {
        return Err(format!("a report of more than {MAX_REPORT} bytes"));
    }
    let no_report = |e: serde_json::Error| format!("not a report: {e}");
    let mut report: serde_json::Value = serde_json::from_slice(body).map_err(no_report)?;
    wanderlan_core::text::clean(&mut report, &|text| {
        let line = wanderlan_core::text::line(text);
        line.chars().take(MAX_REPORT_TEXT).collect()
    });
    let mut breakouts: Vec<wanderlan_core::api::ReportedBreakout> =
        serde_json::from_value(report).map_err(no_report)?;
    if breakouts.len() > MAX_REPORTED {
        return Err(format!("more than {MAX_REPORTED} breakouts in a report"));
    }
    for b in &mut breakouts {
        // (Those are this site's own.)
        b.notes.clear();
        let Some(check) = b.check.as_mut() else {
            continue;
        };
        check
            .recent
            .truncate(wanderlan_core::api::BreakoutCheckStatus::RECENT);
        check
            .gateways
            .truncate(wanderlan_core::config::CheckGateway::MAX);
    }
    Ok(breakouts)
}

/// Hands a pushed network to the controller and waits for its decision.
async fn push_to_controller(
    peer: SiteId,
    text: String,
    inputs: &mpsc::Sender<Input>,
) -> PushAnswer {
    decided(|reply| Input::SyncPush { peer, text, reply }, inputs).await
}

/// Hands `input` (with where the decision goes) to the controller and waits
/// for its decision.
async fn decided(
    input: impl FnOnce(oneshot::Sender<PushAnswer>) -> Input,
    inputs: &mpsc::Sender<Input>,
) -> PushAnswer {
    let (reply, answer) = oneshot::channel();
    if inputs.send(input(reply)).await.is_err() {
        return PushAnswer::Busy;
    }
    match tokio::time::timeout(JOIN_TIMEOUT, answer).await {
        Ok(Ok(answer)) => answer,
        _ => PushAnswer::Busy,
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub(crate) fn hex_decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

async fn ask_controller(
    from: IpAddr,
    request: JoinRequest,
    inputs: &mpsc::Sender<Input>,
) -> JoinReply {
    let (reply, answer) = oneshot::channel();
    let unavailable = || JoinReply::Error {
        message: "the inviting site is shutting down".into(),
    };
    if inputs
        .send(Input::JoinRequest {
            from,
            request,
            reply,
        })
        .await
        .is_err()
    {
        return unavailable();
    }
    match tokio::time::timeout(JOIN_TIMEOUT, answer).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(_)) => unavailable(),
        Err(_) => JoinReply::Error {
            message: "the inviting site did not answer in time".into(),
        },
    }
}

/// Asks the inviting site at `target` to let this box (`me`) join with
/// the code in `request` (see the module doc). Its answer, and the identity
/// of the inviting site, which the exchange over the code proved.
pub async fn join(
    target: SocketAddr,
    me: &Identity,
    request: &JoinRequest,
) -> Result<(JoinReply, SiteId)> {
    let chars = selector(&request.code).context("not an invitation code")?;
    // A private address (the one an invitation shows of a server behind a
    // router) is reached only from its LAN or VPN: what to join at instead.
    let hint = |e: String| {
        if !wanderlan_core::join::is_private(target.ip()) {
            return anyhow!(e);
        }
        let port = target.port();
        anyhow!(
            "{e}; {} is a private address: from outside its LAN or VPN, join at the public address of the router in front of it, which forwards TCP {port} and UDP {port} to {} to it",
            target.ip(),
            port.saturating_add(2)
        )
    };
    let mut stream = match tokio::time::timeout(TIMEOUT, crate::net::connect_public(target)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => {
            return Err(hint(format!(
                "cannot connect to {target} (is wanderland running there, and is the control port reachable?): {e}"
            )));
        }
        Err(_) => return Err(hint(format!("timeout while connecting to {target}"))),
    };
    let older = || {
        anyhow!(
            "the site at {target} closed the connection: it runs an older wanderlan that does not join encrypted (join protocol {}); update it first",
            wanderlan_core::join::PROTOCOL
        )
    };
    let (pake, message) = JoinPake::joiner(&request.code);
    let mut first = format!("{JOIN}\n").into_bytes();
    let mut frame = chars.to_vec();
    frame.extend_from_slice(&message);
    first.extend_from_slice(&u16::try_from(frame.len()).unwrap_or_default().to_be_bytes());
    first.extend_from_slice(&frame);
    if stream.write_all(&first).await.is_err() {
        return Err(older());
    }
    let answer = tokio::time::timeout(TIMEOUT, read_frame(&mut stream, 1 + MAX_REASON))
        .await
        .with_context(|| format!("the site at {target} did not answer in time"))?;
    let answer = match answer {
        Ok(Some(answer)) => answer,
        Ok(None) | Err(_) => return Err(older()),
    };
    let theirs = match answer.split_first() {
        Some((0, theirs)) => theirs,
        Some((1, why)) => {
            // In the clear, unauthenticated: shown as it is said, no more.
            let why: String = String::from_utf8_lossy(why)
                .chars()
                .map(wanderlan_core::text::shown)
                .collect();
            bail!("the site at {target} refused; the site says: {why}");
        }
        _ => bail!("the site at {target} answered something else"),
    };
    let wrong = || {
        anyhow!(
            "the site at {target} did not accept the invitation code: wrong, expired or already used"
        )
    };
    let key = pake.finish(theirs).map_err(|_| wrong())?;
    let start = Handshake::join_initiator(me, &key)?;
    // The inviting site closes where the code was not its: it cannot read
    // the first message.
    let (sealer, opener, inviter) = secure::handshake(&mut stream, start, TIMEOUT, |_| Ok(()))
        .await
        .map_err(|e| if e.is::<Closed>() { wrong() } else { e })?;
    // (The pump runs on by itself.)
    let (plain, _) = secure::spawn_pump(stream, sealer, opener);
    let (read, mut write) = tokio::io::split(plain);
    let mut line = serde_json::to_string(request).context("cannot encode the request")?;
    line.insert_str(0, "JOIN ");
    line.push('\n');
    write.write_all(line.as_bytes()).await?;
    let mut text = String::new();
    tokio::time::timeout(
        JOIN_TIMEOUT + TIMEOUT,
        BufReader::new(read.take(MAX_SIZE)).read_line(&mut text),
    )
    .await
    .with_context(|| {
        format!(
            "{target} took the request but no answer arrived within {} s",
            (JOIN_TIMEOUT + TIMEOUT).as_secs()
        )
    })??;
    if text.trim().is_empty() {
        bail!("{target} closed the connection without an answer");
    }
    if text.len() as u64 == MAX_SIZE && !text.ends_with('\n') {
        bail!(
            "{target} answered with a network of more than the {MAX_SIZE} bytes that sites take from each other"
        );
    }
    let reply = serde_json::from_str(text.trim())
        .with_context(|| format!("{target} sent an invalid answer"))?;
    Ok((reply, inviter))
}

/// Fetches the network configuration from a peer whose identity is known
/// (`SYNC`): only that peer can answer, and nothing replayed counts. Over
/// IPv6 from `local` (see [`crate::net::connect`]).
pub async fn fetch_sync(
    peer: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
    expect: SiteId,
    keys: &PairKeys,
) -> Result<String> {
    let (_, text) = exchange(peer, local, me, Server::Known(expect, keys), Kind::Sync, "").await?;
    if text.trim().is_empty() {
        bail!("{peer} sent an empty configuration");
    }
    Ok(text)
}

/// Fetches the network configuration from a peer whose identity this site
/// does not know yet (a site written by hand with its name): it takes the
/// identity the peer proves (and the peer checks this site's key, it
/// serves only sites it knows). Returns that identity with the network: the
/// network counts only if its entry of that site carries exactly this
/// identity (the caller checks), else the box that answers there could
/// give that site an identity no box proved. Over IPv6 from `local`.
pub async fn fetch_trusting(
    peer: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
) -> Result<(SiteId, String)> {
    let (server, text) = exchange(peer, local, me, Server::Unknown, Kind::Sync, "").await?;
    if text.trim().is_empty() {
        bail!("{peer} sent an empty configuration");
    }
    Ok((server, text))
}

/// The server of an exchange: its identity and the keys towards it, or
/// not known yet (the channel tells it; the keys follow from it).
#[derive(Clone, Copy)]
enum Server<'a> {
    Known(SiteId, &'a PairKeys),
    Unknown,
}

/// Pushes this site's network to its server (`SYNC` with a body).
pub async fn push_sync(
    peer: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
    expect: SiteId,
    keys: &PairKeys,
    network: &str,
) -> Result<PushAnswer> {
    exchange(
        peer,
        local,
        me,
        Server::Known(expect, keys),
        Kind::Sync,
        network,
    )
    .await
    .map(|(_, text)| PushAnswer::parse(&text))
}

/// Reports the state of this site's breakouts to its server (`STATE`):
/// `report` is the JSON of its [`wanderlan_core::api::ReportedBreakout`]s.
pub async fn report_state(
    peer: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
    expect: SiteId,
    keys: &PairKeys,
    report: &str,
) -> Result<PushAnswer> {
    exchange(
        peer,
        local,
        me,
        Server::Known(expect, keys),
        Kind::State,
        report,
    )
    .await
    .map(|(_, text)| PushAnswer::parse(&text))
}

/// The requests of an authenticated exchange: the network (`SYNC`), or the
/// state of a client (`STATE`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Sync,
    State,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Self::Sync => "SYNC",
            Self::State => "STATE",
        }
    }

    /// The labels of the tags of the request and the reply.
    fn labels(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Sync => (LABEL_REQUEST, LABEL_REPLY),
            Self::State => (LABEL_STATE_REQUEST, LABEL_STATE_REPLY),
        }
    }
}

/// One authenticated exchange: `body` there, the answer back, within
/// [`EXCHANGE_TIMEOUT`] (a push or a fetch that hangs holds back the next).
/// Returns the identity the server proved, with its answer.
async fn exchange(
    peer: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
    server: Server<'_>,
    kind: Kind,
    body: &str,
) -> Result<(SiteId, String)> {
    tokio::time::timeout(
        EXCHANGE_TIMEOUT,
        exchange_steps(peer, local, me, server, kind, body),
    )
    .await
    .with_context(|| format!("timeout while exchanging with {peer}"))?
}

/// The channel's connection to `peer` sends each of its writes at once
/// (`TCP_NODELAY`): a message of the channel, written whole, would else
/// wait for the ACK of the one before (Nagle), a round trip, at the
/// handshake behind the first line, or up to a delayed ACK (40 ms on
/// Linux) for a request after it.
fn nodelay(stream: &TcpStream, peer: SocketAddr) {
    if let Err(e) = stream.set_nodelay(true) {
        debug!("cannot send at once on the channel with {peer}: {e}");
    }
}

/// Connects the channel to the site at `peer` (over IPv6 from `local`),
/// which must prove `expect` if given: its plain end and the identity the
/// site proved. A site that closes at once runs an older version
/// ([`OLDER`]).
pub(crate) async fn connect_channel(
    peer: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
    expect: Option<SiteId>,
    stream: TcpStream,
) -> Result<(tokio::io::DuplexStream, SiteId)> {
    nodelay(&stream, peer);
    secure::connect(stream, me, expect, TIMEOUT)
        .await
        .map_err(|e| {
            if e.is::<Closed>() {
                anyhow!(
                    "{peer} closed the connection at the start of the encrypted exchange: it {OLDER}"
                )
            } else {
                e.context(format!(
                    "no encrypted channel to {peer}{}",
                    local.map(|l| format!(" (from {l})")).unwrap_or_default()
                ))
            }
        })
}

/// The steps of [`exchange`].
async fn exchange_steps(
    peer: SocketAddr,
    local: Option<IpAddr>,
    me: &Identity,
    server_is: Server<'_>,
    kind: Kind,
    body: &str,
) -> Result<(SiteId, String)> {
    check_length(body.len() as u64, MAX_SIZE)?;
    let stream = tokio::time::timeout(TIMEOUT, crate::net::connect_control(peer, local))
        .await
        .context("timeout while connecting")?
        .with_context(|| format!("cannot connect to {peer}"))?;
    let expect = match server_is {
        Server::Known(id, _) => Some(id),
        Server::Unknown => None,
    };
    let (plain, proved) = connect_channel(peer, local, me, expect, stream).await?;
    let (read, mut write) = tokio::io::split(plain);
    let mut reader = BufReader::new(read);
    let client_nonce = crate::random::bytes::<NONCE_LEN>()?;
    write
        .write_all(
            format!(
                "{} {} {}\n",
                kind.word(),
                me.id(),
                hex_encode(&client_nonce)
            )
            .as_bytes(),
        )
        .await?;
    let line = read_line(&mut reader, TIMEOUT).await?;
    let line = line.trim();
    if let Some(reason) = line.strip_prefix("NO ") {
        bail!("{peer} refused the authenticated sync: {reason}");
    }
    let mut parts = line
        .strip_prefix("OK ")
        .unwrap_or_default()
        .split_whitespace();
    let server = parts.next().and_then(|t| t.parse::<SiteId>().ok());
    let server_nonce = parts.next().and_then(hex_decode::<NONCE_LEN>);
    let (Some(server), Some(server_nonce)) = (server, server_nonce) else {
        bail!("{peer} answered something else in the channel");
    };
    // The identity it names is the one it proved.
    if server != proved {
        bail!(
            "{peer} proved identity {} but names {}",
            proved.fingerprint(),
            server.fingerprint()
        );
    }
    let derived;
    let keys = match server_is {
        Server::Known(_, keys) => keys,
        Server::Unknown => {
            derived = me
                .pair(&server)
                .with_context(|| format!("{peer} answers with an identity that is no key"))?;
            &derived
        }
    };
    let (label_request, label_reply) = kind.labels();
    let tag = keys.sync_tag(&[label_request, &client_nonce, &server_nonce, body.as_bytes()]);
    write
        .write_all(format!("{} {}\n", hex_encode(&tag), body.len()).as_bytes())
        .await?;
    write.write_all(body.as_bytes()).await?;
    // A push and a report wait for the decision of the server (up to
    // JOIN_TIMEOUT); a fetch (no body) does not.
    let wait = if kind == Kind::Sync && body.is_empty() {
        TIMEOUT
    } else {
        JOIN_TIMEOUT + TIMEOUT
    };
    let (tag, answer) = read_tagged(&mut reader, wait).await?;
    if !keys.sync_verify(&[label_reply, &client_nonce, &server_nonce, &answer], &tag) {
        bail!("{peer} answered with a wrong tag; not used");
    }
    let answer = String::from_utf8(answer).context("the answer is not text")?;
    Ok((server, answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A peer server asks from its address in the network or from where
    /// this box reaches it (a router in front of it that masquerades what it
    /// sends); a client from anywhere.
    #[test]
    fn a_peer_asks_from_its_addresses() {
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let at = |a, b, c, d| IpAddr::from([a, b, c, d]);
        let dc = Keyed {
            name: "dc".into(),
            address: at(10, 8, 0, 2),
            reached: Some(at(203, 0, 113, 20)),
            client: false,
            view: Arc::from("the network\n"),
            keys: Arc::new(b.pair(&a.id()).unwrap()),
            tunnel: None,
            underlay: None,
        };
        assert!(dc.may_ask_from(at(10, 8, 0, 2)));
        assert!(dc.may_ask_from(at(203, 0, 113, 20)));
        assert!(!dc.may_ask_from(at(198, 51, 100, 7)));
        let at_home = Keyed {
            reached: None,
            ..dc.clone()
        };
        assert!(!at_home.may_ask_from(at(203, 0, 113, 20)));
        let client = Keyed { client: true, ..dc };
        assert!(client.may_ask_from(at(198, 51, 100, 7)));
    }

    /// A network that is too long says so where it is fetched, and where it
    /// would be sent.
    #[tokio::test]
    async fn a_body_that_is_too_long_is_said_to_be() {
        let said = async |length: &str| {
            let line = format!("{} {length}\n", "0".repeat(2 * TAG_LEN));
            let read = read_tagged(&mut line.as_bytes(), TIMEOUT).await;
            format!("{:#}", read.unwrap_err())
        };
        assert_eq!(
            said("1048577").await,
            "1048577 bytes are more than the 1048576 that sites take from each other"
        );
        assert_eq!(said("1048576").await, "the connection ended early");
        assert_eq!(said("-1").await, "no valid length");
        // (Before it connects.)
        let (a, b) = (
            Identity::from_secret([1; 32]),
            Identity::from_secret([2; 32]),
        );
        let keys = a.pair(&b.id()).unwrap();
        let nobody = SocketAddr::from(([127, 0, 0, 1], 9));
        let network = "x".repeat(1024 * 1024 + 1);
        let pushed = push_sync(nobody, None, &a, b.id(), &keys, &network).await;
        assert_eq!(format!("{:#}", pushed.unwrap_err()), said("1048577").await);
    }

    #[tokio::test]
    async fn the_authenticated_sync_needs_both_keys() {
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let c = Identity::from_secret([3; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let b = Arc::new(b);
        let offer = Offer {
            bind: None,
            former: Vec::new(),
            me: Some(crate::probe::Me(b.clone())),
            keyed: Arc::new(
                [(
                    a.id(),
                    Keyed {
                        name: "a".into(),
                        address: IpAddr::from([127, 0, 0, 1]),
                        reached: None,
                        client: false,
                        view: Arc::from("the network\n"),
                        keys: Arc::new(b.pair(&a.id()).unwrap()),
                        tunnel: None,
                        underlay: None,
                    },
                )]
                .into(),
            ),
            unnamed: Arc::default(),
        };
        // The controller: a push of a server is its decision (here: busy,
        // as when it fetches the network of that server).
        let (inputs, mut rx) = mpsc::channel(1);
        let (pushed_tx, mut pushed) = mpsc::unbounded_channel();
        // It hears what is fetched from here.
        let (served_tx, mut served) = mpsc::unbounded_channel();
        let controller = tokio::spawn(async move {
            while let Some(input) = rx.recv().await {
                match input {
                    Input::SyncPush { peer, reply, .. } => {
                        let _ = pushed_tx.send(peer);
                        let _ = reply.send(PushAnswer::Busy);
                    }
                    Input::SyncServed { text } => {
                        let _ = served_tx.send(text);
                    }
                    _ => {}
                }
            }
        });
        let server = tokio::spawn(async move {
            loop {
                let (stream, from) = listener.accept().await.unwrap();
                let _ = serve(stream, from, &offer, &inputs).await;
            }
        });
        let ab = a.pair(&b.id()).unwrap();
        assert_eq!(
            fetch_sync(addr, None, &a, b.id(), &ab).await.unwrap(),
            "the network\n"
        );
        assert_eq!(served.recv().await.as_deref(), Some("the network\n"));
        // Another box answers at b's address.
        let err = fetch_sync(addr, None, &a, c.id(), &a.pair(&c.id()).unwrap())
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("another box"), "{err:#}");
        // The tags inside stay: a with the keys of another pair gets nothing.
        assert!(
            fetch_sync(addr, None, &a, b.id(), &c.pair(&b.id()).unwrap())
                .await
                .is_err()
        );
        // c in the channel asks as a.
        let stream = TcpStream::connect(addr).await.unwrap();
        let (plain, _) = secure::connect(stream, &c, Some(b.id()), TIMEOUT)
            .await
            .unwrap();
        let (read, mut write) = tokio::io::split(plain);
        let line = format!("SYNC {} {}\n", a.id(), hex_encode(&[0; NONCE_LEN]));
        write.write_all(line.as_bytes()).await.unwrap();
        let mut text = String::new();
        let _ = BufReader::new(read).read_to_string(&mut text).await;
        // (The server closes after this end, or after a moment.)
        drop(write);
        assert_eq!(text, "NO not the identity of this connection\n");
        // An identity the server does not know.
        let err = fetch_sync(addr, None, &c, b.id(), &c.pair(&b.id()).unwrap())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("unknown identity"), "{err:#}");
        // None of these got the network.
        assert!(served.try_recv().is_err());
        // a does not know b's identity yet (its file names b by its name):
        // it takes the one b gives; b still knows only a.
        assert_eq!(
            fetch_trusting(addr, None, &a).await.unwrap(),
            (b.id(), "the network\n".to_string())
        );
        let err = fetch_trusting(addr, None, &c).await.unwrap_err();
        assert!(err.to_string().contains("unknown identity"), "{err:#}");
        // Nothing in the clear: a site of an older version is told why. A
        // server that pushes may be a client of b in a network b does not
        // have yet: b's controller decides whether it tries again (b
        // fetches that network) or takes its change back.
        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain.write_all(b"NETWORK\n").await.unwrap();
        let mut text = String::new();
        let _ = plain.read_to_string(&mut text).await;
        assert_eq!(text, "");
        let mut plain = TcpStream::connect(addr).await.unwrap();
        let line = format!("SYNC {} {}\n", a.id(), hex_encode(&[0; NONCE_LEN]));
        plain.write_all(line.as_bytes()).await.unwrap();
        let mut text = String::new();
        let _ = plain.read_to_string(&mut text).await;
        assert!(
            text.starts_with("NO this site runs wanderlan ")
                && text.ends_with(
                    "talks to other sites only encrypted: update wanderlan on this site\n"
                ),
            "{text}"
        );
        assert_eq!(
            push_sync(addr, None, &a, b.id(), &ab, "[network]\n")
                .await
                .unwrap(),
            PushAnswer::Busy
        );
        assert_eq!(pushed.try_recv().ok(), Some(a.id()));
        server.abort();
        controller.abort();
    }

    #[tokio::test]
    async fn a_site_known_only_by_its_name_fetches_from_its_address() {
        let a = Identity::from_secret([1; 32]);
        let b = Arc::new(Identity::from_secret([2; 32]));
        let c = Identity::from_secret([3; 32]);
        let d = Identity::from_secret([4; 32]);
        // b knows neither a nor c by its identity: a site "a" at 127.0.0.1,
        // one "c" at 127.0.0.2; d is a site with an identity elsewhere.
        let serve_at = |sites: Vec<(IpAddr, &str)>| {
            let b = b.clone();
            let taken: std::collections::BTreeSet<SiteId> = [b.id(), d.id()].into();
            let sites: BTreeMap<IpAddr, (String, Arc<str>)> = sites
                .into_iter()
                .map(|(ip, name)| (ip, (name.to_string(), Arc::from(format!("for {name}\n")))))
                .collect();
            async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let offer = Offer {
                    me: Some(crate::probe::Me(b.clone())),
                    unnamed: Arc::new(Unnamed {
                        me: Some(crate::probe::Me(b)),
                        sites,
                        taken: Arc::new(taken),
                    }),
                    ..Offer::default()
                };
                // A push of a site known only by its name never gets there.
                let (inputs, _) = mpsc::channel(1);
                let task = tokio::spawn(async move {
                    loop {
                        let (stream, from) = listener.accept().await.unwrap();
                        let _ = serve(stream, from, &offer, &inputs).await;
                    }
                });
                (addr, task)
            }
        };
        let (addr, server) = serve_at(vec![
            (IpAddr::from([127, 0, 0, 1]), "a"),
            (IpAddr::from([127, 0, 0, 2]), "c"),
        ])
        .await;
        // a (written by hand with its name at b) fetches what it may see,
        // with the key it claims, and b's identity comes with it.
        assert_eq!(
            fetch_trusting(addr, None, &a).await.unwrap(),
            (b.id(), "for a\n".to_string())
        );
        let ab = a.pair(&b.id()).unwrap();
        assert_eq!(
            fetch_sync(addr, None, &a, b.id(), &ab).await.unwrap(),
            "for a\n"
        );
        // It proves the key it claims: with another one it gets nothing.
        let cb = c.pair(&b.id()).unwrap();
        assert!(fetch_sync(addr, None, &a, b.id(), &cb).await.is_err());
        // It sends nothing: a site known only by its name only fetches.
        assert!(
            push_sync(addr, None, &a, b.id(), &ab, "[network]\n")
                .await
                .is_err()
        );
        // The identity of a site of the network is no claim of another
        // one (and a placeholder proves no key in the channel).
        let err = fetch_trusting(addr, None, &d).await.unwrap_err();
        assert!(err.to_string().contains("unknown identity"), "{err:#}");
        server.abort();
        // Only from its address: a box elsewhere gets nothing.
        let (addr, server) = serve_at(vec![(IpAddr::from([127, 0, 0, 2]), "c")]).await;
        let err = fetch_trusting(addr, None, &a).await.unwrap_err();
        assert!(err.to_string().contains("unknown identity"), "{err:#}");
        server.abort();
    }

    #[tokio::test]
    async fn only_the_code_opens_the_join_and_a_wrong_one_counts() {
        let inviter = Arc::new(Identity::from_secret([1; 32]));
        let joiner = Identity::from_secret([2; 32]);
        let code = "AB7K-MN3P-QR8T";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let offer = Offer {
            me: Some(crate::probe::Me(inviter.clone())),
            ..Offer::default()
        };
        // The controller: one invitation; a joiner that asks with it gets in.
        let (inputs, mut rx) = mpsc::channel(8);
        let (failed_tx, mut failed) = mpsc::unbounded_channel();
        let controller = tokio::spawn(async move {
            while let Some(input) = rx.recv().await {
                match input {
                    Input::JoinCode {
                        selector: chars,
                        reply,
                        ..
                    } => {
                        let _ = reply.send(if Some(chars) == selector(code) {
                            Ok(code.to_string())
                        } else {
                            Err("unknown, expired or already used invitation code".into())
                        });
                    }
                    Input::JoinRequest { request, reply, .. } => {
                        let _ = reply.send(JoinReply::Ok {
                            site: request.name,
                            via: "hq".into(),
                            network: String::new(),
                            version: None,
                        });
                    }
                    Input::JoinFailed { from } => {
                        let _ = failed_tx.send(from);
                    }
                    _ => {}
                }
            }
        });
        let server = tokio::spawn(async move {
            loop {
                let (stream, from) = listener.accept().await.unwrap();
                let _ = serve(stream, from, &offer, &inputs).await;
            }
        });
        let request = |code: &str| JoinRequest {
            protocol: wanderlan_core::join::PROTOCOL,
            code: code.into(),
            name: "lab".into(),
            name_is_default: false,
            version: "test".into(),
            id: joiner.id().to_string(),
            proof: None,
            takeover: None,
        };
        // Written another way, the same code.
        let (reply, proved) = join(addr, &joiner, &request("ab7k mn3p qr8t"))
            .await
            .unwrap();
        assert!(matches!(reply, JoinReply::Ok { site, .. } if site == "lab"));
        assert_eq!(proved, inviter.id());
        assert!(failed.try_recv().is_err());
        // The same first characters, another code: the exchange fails, and
        // it counts as a wrong code.
        let err = join(addr, &joiner, &request("AB7K-MN3P-QR8X"))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .ends_with("did not accept the invitation code: wrong, expired or already used"),
            "{err:#}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(failed.try_recv().ok(), Some(IpAddr::from([127, 0, 0, 1])));
        // Other first characters: the site says why not, in the clear.
        let err = join(addr, &joiner, &request("ZZ7K-MN3P-QR8T"))
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .ends_with("the site says: unknown, expired or already used invitation code"),
            "{err:#}"
        );
        server.abort();
        controller.abort();
    }

    #[test]
    fn hex_round_trip() {
        let bytes = [0u8, 1, 0xab, 0xff];
        assert_eq!(hex_encode(&bytes), "0001abff");
        assert_eq!(hex_decode::<4>("0001abff"), Some(bytes));
        assert_eq!(hex_decode::<4>("0001abf"), None);
        assert_eq!(hex_decode::<4>("0001abfg"), None);
    }

    #[tokio::test]
    async fn only_a_client_reports_its_breakouts_within_the_limits() {
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let c = Identity::from_secret([3; 32]);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // a is a client of b, c a server peer of b.
        let keyed = |id: &Identity, name: &str, client: bool| Keyed {
            name: name.into(),
            address: IpAddr::from([127, 0, 0, 1]),
            reached: None,
            client,
            view: Arc::from("the network\n"),
            keys: Arc::new(b.pair(&id.id()).unwrap()),
            tunnel: None,
            underlay: None,
        };
        let offer = Offer {
            me: Some(crate::probe::Me(Arc::new(Identity::from_secret([2; 32])))),
            keyed: Arc::new(
                [
                    (a.id(), keyed(&a, "a", true)),
                    (c.id(), keyed(&c, "c", false)),
                ]
                .into(),
            ),
            ..Offer::default()
        };
        // The controller takes the report (and says so).
        let (inputs, mut rx) = mpsc::channel(8);
        let (taken_tx, mut taken) = mpsc::unbounded_channel();
        let controller = tokio::spawn(async move {
            while let Some(input) = rx.recv().await {
                if let Input::BreakoutReport {
                    peer,
                    breakouts,
                    reply,
                } = input
                {
                    let _ = taken_tx.send((peer, breakouts));
                    let _ = reply.send(PushAnswer::Ok);
                }
            }
        });
        let server = tokio::spawn(async move {
            loop {
                let (stream, from) = listener.accept().await.unwrap();
                let _ = serve(stream, from, &offer, &inputs).await;
            }
        });
        let ab = a.pair(&b.id()).unwrap();
        let one = wanderlan_core::api::ReportedBreakout {
            vid: 13,
            ready: true,
            blocked: Some("table ip filter chain FORWARD drops forwarded packets".into()),
            ..Default::default()
        };
        let report = |n: usize| serde_json::to_string(&vec![one.clone(); n]).unwrap();
        assert_eq!(
            report_state(addr, None, &a, b.id(), &ab, &report(1))
                .await
                .unwrap(),
            PushAnswer::Ok
        );
        assert_eq!(taken.try_recv().ok(), Some((a.id(), vec![one.clone()])));
        // Its texts go to the terminal of the server: no escape sequences,
        // nothing that reorders the line or breaks it, nothing invisible
        // (`wanderlan_core::text` has them all), none too long.
        let mut rogue = one.clone();
        rogue.ipv4.reason = Some(format!("\x1b[2J{}", "x".repeat(600)));
        rogue.ipv6.dev = Some("e\u{202e}t\u{2067}h\u{200b}0\u{2028}ü".into());
        let kept = parse_report(serde_json::to_string(&[rogue]).unwrap().as_bytes()).unwrap();
        let reason = kept[0].ipv4.reason.clone().unwrap_or_default();
        assert!(
            reason.starts_with("?[2Jx") && reason.chars().count() == MAX_REPORT_TEXT,
            "{reason}"
        );
        assert_eq!(kept[0].ipv6.dev.as_deref(), Some("e?t?h?0?ü"));
        // Too many breakouts, or no report: refused, nothing kept.
        let refused = |answer: PushAnswer, what: &str| {
            assert!(
                matches!(&answer, PushAnswer::Refused(why) if why.contains(what)),
                "{answer:?}"
            );
        };
        refused(
            report_state(addr, None, &a, b.id(), &ab, &report(MAX_REPORTED + 1))
                .await
                .unwrap(),
            "more than 64",
        );
        refused(
            report_state(addr, None, &a, b.id(), &ab, "[network]")
                .await
                .unwrap(),
            "not a report",
        );
        // Larger than a report may be: the server closes.
        let large = report(1000);
        assert!(large.len() > MAX_REPORT);
        assert!(
            report_state(addr, None, &a, b.id(), &ab, &large)
                .await
                .is_err()
        );
        // A server peer is no client; c without a's key is not a.
        let cb = c.pair(&b.id()).unwrap();
        let err = report_state(addr, None, &c, b.id(), &cb, &report(1))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not a client"), "{err:#}");
        assert!(
            report_state(addr, None, &a, b.id(), &cb, &report(1))
                .await
                .is_err()
        );
        assert!(taken.try_recv().is_err());
        server.abort();
        controller.abort();
    }

    /// Every text of a report is clean, also of the breakout check, and it
    /// keeps no more connections than a client reports.
    #[test]
    fn every_text_of_a_report_is_clean() {
        use wanderlan_core::api::{BreakoutCheckStatus, CheckedFlow, ReportedBreakout};
        let text = "x\u{1b}[2J\u{9b}m\u{202e}\nüber → 5 µs".to_string();
        let clean = "x?[2J?m? über → 5 µs".to_string();
        let report = |text: &str, recent: usize| ReportedBreakout {
            vid: 13,
            blocked: Some(text.into()),
            check: Some(BreakoutCheckStatus {
                mode: text.into(),
                silent: text.into(),
                paused: Some(text.into()),
                cut: 7,
                recent: vec![
                    CheckedFlow {
                        at: 5,
                        device: text.into(),
                        proto: text.into(),
                        destination: text.into(),
                        answer: text.into(),
                    };
                    recent
                ],
                ..Default::default()
            }),
            ..Default::default()
        };
        let body = serde_json::to_string(&[report(&text, 50)]).unwrap();
        assert_eq!(
            parse_report(body.as_bytes()).unwrap(),
            [report(&clean, BreakoutCheckStatus::RECENT)]
        );
    }
}
