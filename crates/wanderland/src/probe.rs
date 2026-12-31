//! Control probes between daemons: reachability, RTT and path MTU.
//!
//! Every daemon listens on UDP `<site address>:<control_port>` and answers
//! echo requests of its direct peers. Requests are sent with the DF bit set
//! (`IP_PMTUDISC_PROBE`), so a binary search over the request size finds the
//! largest packet that reaches the peer unfragmented. Requests and replies
//! also announce the sender's network revision for the configuration sync.
//!
//! The probes run between sites that know each other's identity (`WLP4`,
//! see [`wire`]): every probe is encrypted and authenticated with the
//! tunnel's probe key; what a request says (the network's revision, the
//! ports, the WireGuard key, the version) travels encrypted. The first
//! valid answer confirms the peer (its tunnel may come up); an answer that
//! does not open means another box answers at its address. A peer counts as
//! reachable only with valid answers. An answer counts for the peer that
//! was probed, and only from the address and port the probe went to (with
//! its sequence number), not for the peer at its source address: a client
//! at a new address is challenged there and answers from there, and clients
//! behind one NAT share an address. A copy of a request of a client may
//! come from anywhere: it is challenged at once where its requests come
//! from, with a probe no larger than the request, within limits per source
//! and per client (see [`challenge_at`]), and its tunnel is tested only
//! where it answered. Probes of older versions (`WLP1` to `WLP3`, in the
//! clear) are never answered: the sync and the tunnels with such a peer
//! stay stopped until it is updated; the version a `WLP3` request says its
//! sender runs is told ([`ProbeEvent::Older`]). Anyone may send them from
//! the address of a peer: while its authenticated probes count, they say
//! nothing of it ([`speaks_wlp4`]).
//!
//! A peer whose identity this site does not know yet (a site written by
//! hand with its name, or no box joined as it yet) gets a hello every few
//! seconds instead (see [`hello_peer`]): anonymous, with the identity this
//! site claims and the revision and fingerprint of its network, answered
//! alike from the address of a peer. Of such a peer only what it announces
//! counts: that starts the sync, whose exchange proves the keys, and the
//! claims of the identities come with the networks. A hello or its answer
//! never answers an authenticated probe, proves no identity, makes no peer
//! reachable, and says nothing about a peer whose identity is known (where
//! it is, its ports, that it signs). The authenticated requests of a peer
//! whose identity is not known are answered with the keys of the identity
//! they claim; of them too only what they announce counts (anyone may send
//! one from the peer's address, with a key of its own).
//!
//! The probes between a client and its server also run the test whether
//! the server reaches the client directly (see `wanderlan_core::nat`): the
//! client asks for a test frame now and then and listens for it at its
//! tunnel interface for a moment; the server sends it from a socket of its
//! own (not the tunnel port) and follows what the client says about it.
//!
//! The first measurement of the path MTU searches the whole range; a later
//! one starts at the last result (see [`mtu::search_from`]): where the path
//! is as it was, two probes tell (that size, and one byte more sent once).
//! A measurement asked for (`wanderlan probe`, `p` in the terminal UI, a
//! reset) starts from scratch.
//!
//! A lost probe counts against its size only where the peer answers a small
//! probe right after it (see [`Sizer::fit`]): where it stopped answering at
//! all (its daemon starts again, as when both boxes take an update at
//! once), the measurement is void, keeps the last result and is made again
//! after [`MTU_RETRY`], instead of finding a path far narrower than it is.
//! A path that takes less than this box sends (the size above the result
//! left the box and was lost on the way) is measured again soon, then less
//! and less often (see [`mtu_wait`]), so that a result lowered by losses
//! that were not the path's comes back up. And the path is measured again
//! at once where the peer becomes reachable again, or its daemon was seen
//! to start again ([`PeerProbe::starts`]).
//!
//! After each measurement of a path smaller than a full frame (also one
//! that found the path as it was), one more probe of a full frame goes out
//! without DF: the kernel fragments it like the tunnel packets. If no
//! answer comes, the path loses fragments, and this box splits the IPv4
//! packets towards that peer itself (see `wanderlan_core::sys::frag`); if
//! one comes again, it stops. A path may begin or stop losing fragments
//! with its MTU the same, so the probe never waits for another MTU. Where
//! the peer stopped answering at all meanwhile (a small probe after the
//! lost one is not answered either: its daemon starts again), the test is
//! void, as such a measurement is: what was found stays, and the
//! measurement with the test is made again after [`MTU_RETRY`], not only
//! after the interval. The socket sends without DF only for that probe; no
//! measurement leaves meanwhile.
//!
//! A request also carries the ports its sender uses now (under its tag, see
//! [`wire::Ports`]): the peers follow a change of them at once, before they
//! have the network with it. After a change of the control port the old
//! socket keeps answering (see [`ProbeConfig::former`]), so that a peer that
//! still sends there (a client behind NAT, which is never contacted first)
//! learns the new ports; a hello there gets its answer too. An old port this
//! site needs itself closes at once: the clients it knows hear the new ports
//! from there a last time. A client whose server is silent also asks it at
//! the other ports where it may be (see [`ProbeConfig::elsewhere`]): it took
//! a change back that it had told, or moved while the client was off.
//!
//! What a request says counts only if it is newer than every request of the
//! peer before it, and once the peer answered a probe only if it comes from
//! the run of its daemon that answered (see [`Fresh`]): a copy of an old
//! one, sent again by anyone, gets the same answer but changes nothing
//! here.
//!
//! The probes run over the family of the tunnel to the peer: over IPv6
//! the outer header takes 20 bytes more, the path MTU is searched from the
//! IPv6 minimum (see [`mtu::Family`]), and no probe without DF goes out
//! (no router fragments IPv6; such a tunnel splits inside).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd as _;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime};

use serde::Serialize;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tracing::{debug, info, warn};
use wanderlan_core::api::OrderStatus;
use wanderlan_core::identity::{Identity, PairKeys, PeerIdentity, SiteId};
use wanderlan_core::lanes::LaneOffer;
use wanderlan_core::mtu::{self, wire};
use wanderlan_core::nat;

mod order;

use order::{Begins, Told};
pub use order::{Kept, load as load_sizes, save as save_sizes};

use crate::former::Formers;
use crate::net::Prefix;
use crate::rate::{Buckets, Rate, SourceLimits};

/// Interval between reachability/RTT probes.
pub const RTT_INTERVAL: Duration = Duration::from_secs(5);
/// Timeout of a reachability probe.
pub const RTT_TIMEOUT: Duration = Duration::from_secs(1);
/// Timeout of a single MTU probe.
const MTU_TIMEOUT: Duration = Duration::from_millis(400);
/// Longest wait for one MTU probe (a slow, full uplink).
const MTU_TIMEOUT_MAX: Duration = Duration::from_secs(2);
/// When a measurement failed, or the peer stopped answering during it:
/// try again after this long.
const MTU_RETRY: Duration = Duration::from_secs(30);
/// A path that takes less than this box sends (see [`mtu_wait`]) is
/// measured again after this, then at twice the pause before, up to the
/// interval of the measurements.
const MTU_RECHECK: Duration = Duration::from_secs(30);
/// Attempts per probe size before a size counts as too large.
const MTU_ATTEMPTS: usize = 3;
/// The sizes tried at once at the first contact ([`first_size`]), with that
/// of a full frame: Ethernet, PPPoE, a tunnel of 20 bytes, WireGuard, the
/// least of IPv6.
const FIRST_SIZES: [u16; 5] = [1500, 1492, 1480, 1420, 1280];
/// Consecutive lost probes after which a peer counts as unreachable.
const LOST_LIMIT: u32 = 3;
/// In the pause after a lost probe the peer is asked on this often, until
/// it answers: it may just start again, and a server knows where a client
/// behind NAT is only from its requests. Without that the next one came 6 s
/// after the lost one.
const ASK_ON: Duration = Duration::from_millis(500);
/// Up to this many lost probes in a row (a minute), then only the probes
/// themselves: a peer that is off may stay so for long.
const ASK_ON_LOST: u32 = 10;
/// How often the other site of a join that waits here is probed
/// ([`ProbeConfig::joining`]). The new site confirms the join with an answer
/// after its setup, the inviting site once the new one says that it did, and
/// the probe after the first would come 5 s later. Until then the path is
/// not measured: that may take many seconds.
const JOIN_INTERVAL: Duration = Duration::from_millis(500);
/// How long the round trips to a client that stopped answering
/// ([`RoundTrips`]) are still asked for where it was. Its own next request
/// says where it is now, but comes up to [`RTT_INTERVAL`] after the path is
/// back.
const LEFT: Duration = Duration::from_secs(60);
/// Probes kept for the round-trip statistics (5 minutes at 5 s).
const RTT_WINDOW: usize = 60;
/// Size of reachability probes (IP packet over IPv4): a request with the
/// longest version, 253 bytes.
#[allow(clippy::cast_possible_truncation)]
const RTT_SIZE: u16 = (wire::IP_UDP + wire::REQUEST_MAX) as u16;
/// Identities claimed in requests whose keys are kept (peers this site has
/// no identity for yet).
const CLAIMED_MAX: usize = 64;
/// Keys towards identities claimed in requests derived per second at most
/// for one network of the source ([`Prefix::NETWORK`]), and in all: each
/// costs curve math, and anyone may claim one from the address of a peer.
const CLAIMED_PER_NETWORK: Rate = Rate::per_second(8);
const CLAIMED_ALL: Rate = Rate::per_second(64);
/// Networks whose derivations are counted at most.
const CLAIMED_SOURCES: usize = 4096;
/// Answers per second at most to what proves nothing of its source (a
/// hello, a request that does not open, one of a peer whose identity is
/// not known, a hello at a former control port) for one
/// network of the source ([`Prefix::NETWORK`], and an IPv6 /48), and in
/// all: no box gets a flood of answers to what others sent in its name.
const ANSWERS_PER_NETWORK: Rate = Rate::per_second(4);
const ANSWERS_ALL: Rate = Rate::per_second(256);
/// The same of requests that open with the key of a known peer and do not
/// count: copies, but also what a box asks right after a start, for up to
/// [`NONCE_SWITCH`]. That is the first contact, which asks for all sizes at
/// once ([`FIRST_SIZES`]), and several boxes behind one address start
/// together after a power cut: held to a few, the tunnel would begin
/// without the size of its path. (No answer is larger than its request.)
const OPENED_PER_NETWORK: Rate = Rate::per_second(64);
/// Networks whose answers are counted at most.
const ANSWER_SOURCES: usize = 4096;
/// How long a client listens for the test frame of its server.
const TEST_WAIT: Duration = Duration::from_secs(2);
/// A test of a client whose server reaches it directly, to see that this
/// still holds.
const TEST_DIRECT: Duration = Duration::from_secs(60);
/// A test of a client whose server does not reach it directly: something
/// may have changed (a port opened, another network).
const TEST_NAT: Duration = Duration::from_secs(300);
/// After a client ran direct and its server no longer reached it, the pause
/// before the next test doubles, up to this (a NAT that keeps the tunnel
/// port open only while the client sends from it would make it flap).
const TEST_NAT_MAX: Duration = Duration::from_secs(24 * 3600);
/// A test that could not be made (the tunnel interface is down): again
/// after this.
const TEST_LATER: Duration = Duration::from_secs(30);
/// Failed tests in a row after which a client that ran direct goes back.
const TEST_FAILURES: u32 = 2;
/// A server sends at most one test frame per client this often.
const TEST_MIN_GAP: Duration = Duration::from_secs(20);
/// How long the run of a peer's daemon that counts must be quiet before
/// another one with the same tag counts, where the peer says only the tag
/// of its run (a version before, see [`Said::Tag`]): two probe intervals.
const NONCE_SWITCH: Duration = Duration::from_secs(2 * RTT_INTERVAL.as_secs());
/// How long the authenticated probes of a peer say what it runs after the
/// last one counted: probes of an older version from it say nothing
/// meanwhile ([`speaks_wlp4`]).
const WLP4_COUNTS: Duration = LEFT;
/// The requests from a former control port count their sequence numbers
/// from here (the second lane, see [`Fresh`]).
const FORMER_SEQ: u32 = 0x8000_0000;
/// From this sequence number on the probes begin a new run (another nonce,
/// from 1 again): the first lane never reaches the second.
const SEQ_RENEW: u32 = 0x7000_0000;
/// Challenges to one source at most ([`Prefix::HOST`]): copies of a
/// request sent again and again from there bring no more.
const CHALLENGES_PER_SOURCE: Rate = Rate::per_second(1);
/// Challenges for one peer at most to addresses that do not vouch for it
/// ([`Vouched`], or the address it is configured with).
const CHALLENGES_PER_PEER: Rate = Rate::per_second(4);
/// Sources whose challenges are counted at most.
const CHALLENGE_SOURCES: usize = 4096;

/// The keys towards one peer whose identity is known.
#[derive(Debug, Clone)]
pub struct PeerKeys {
    /// The peer's identity.
    pub id: SiteId,
    /// The keys of the tunnel to it.
    pub keys: Arc<PairKeys>,
}

impl PartialEq for PeerKeys {
    // The keys follow from the identities.
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

impl Eq for PeerKeys {}

/// The identity of this box, compared by its public key.
#[derive(Debug, Clone)]
pub struct Me(pub Arc<Identity>);

impl PartialEq for Me {
    fn eq(&self, other: &Self) -> bool {
        self.0.id() == other.0.id()
    }
}

impl Eq for Me {}

/// The peers to probe and where to listen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeConfig {
    /// Local address and port to bind.
    pub bind: Option<SocketAddr>,
    /// Where it listens too: the second address of this site, for its
    /// clients of the other family. It comes and goes without a word of the
    /// other peers.
    pub second: Option<SocketAddr>,
    /// Former addresses of this site (another control port before, in this
    /// run of the daemon or an earlier one): they keep answering until
    /// every peer probes the new one.
    pub former: Vec<SocketAddr>,
    /// This site's ports, in every request. The kernel takes the tunnel
    /// port (and the one above, the source of a tunnel through NAT) when a
    /// tunnel comes up, so the socket for the tests of the client tunnels
    /// never does.
    pub ports: Option<wire::Ports>,
    /// Direct peers by name: where their daemon listens (each site has its
    /// own control port).
    pub peers: BTreeMap<SiteId, SocketAddr>,
    /// The direct peers this box reaches at another address than theirs in
    /// the network (`local.toml`): that address of theirs, from which their
    /// hellos and requests count as theirs too (a peer that sends from its
    /// LAN or VPN address).
    pub homes: BTreeMap<SiteId, IpAddr>,
    /// Further sites whose probes are answered but which are not probed
    /// (peers removed recently, so they can still fetch the new network).
    pub responders: BTreeMap<SiteId, IpAddr>,
    /// Incremented to request an immediate path MTU measurement.
    pub generation: u64,
    /// Interval between path MTU measurements; `None` disables them (fixed MSS).
    pub mtu_interval: Option<Duration>,
    /// What this site announces (network revision and fingerprint).
    pub announce: wire::Announce,
    /// What this site announces to single peers instead: to a client the
    /// version of the client's view of the network.
    pub announce_to: BTreeMap<SiteId, wire::Announce>,
    /// This box's identity; without it nothing is probed or answered.
    pub me: Option<Me>,
    /// The keys towards the peers whose identity is known: only those are
    /// probed; the others get hellos (see [`hello_peer`]).
    pub keys: BTreeMap<SiteId, PeerKeys>,
    /// The other site of a join that waits to be confirmed here (the new
    /// site, or the inviting one): probed every [`JOIN_INTERVAL`], its path
    /// measured once that is over.
    pub joining: Option<SiteId>,
    /// Peers this site never sends anything to first (its clients with a
    /// key, maybe behind NAT): probed only where their authenticated probes
    /// come from, once that place answered a challenge.
    pub passive: BTreeSet<SiteId>,
    /// Where the passive peers were seen by more than their probes: their
    /// requests from there are challenged first ([`Candidates`]).
    pub vouched: BTreeMap<SiteId, Vouched>,
    /// Further control ports where a peer may be, asked while it does not
    /// answer at its own: the server of a client
    /// ([`wanderlan_core::desired::Runtime::control_ports_elsewhere`]).
    pub elsewhere: BTreeMap<SiteId, BTreeSet<u16>>,
    /// The VNIs and tunnel ports of the passive peers: where their test
    /// frames go.
    pub tests: BTreeMap<SiteId, (u32, u16)>,
    /// The passive peers whose tunnels run direct, at this address.
    pub direct: BTreeMap<SiteId, IpAddr>,
    /// For a client: its uplink, tested through the tunnel to it.
    pub uplink: Option<UplinkTunnel>,
    /// The peers whose tunnels are set to run through NAT here: a client
    /// among them is never tested nor told that its tunnel runs direct.
    pub nat: BTreeSet<SiteId>,
    /// How the peers are called, for messages.
    pub names: BTreeMap<SiteId, String>,
    /// The ports the other networks of the box take.
    pub other_ports: BTreeSet<u16>,
    /// The peers whose tunnels run inside WireGuard: their path MTU is
    /// searched up to where a full frame passes through it.
    pub encrypted: BTreeSet<SiteId>,
    /// The peers to which this box wants to know up to which size packets
    /// arrive in order (see [`order`]), and what is in use to them.
    pub order: BTreeMap<SiteId, Option<u16>>,
    /// This box has no WireGuard (its kernel lacks it): every request says
    /// so ([`wire::FLAG_NO_WIREGUARD`]).
    pub no_wireguard: bool,
    /// What this box offers of WireGuard lanes per encrypted tunnel, by
    /// peer: in every request to it ([`wire::lane_flags`]); a peer without
    /// an entry gets none (its tunnel is not encrypted).
    pub lanes: BTreeMap<SiteId, LaneOffer>,
    /// The peers whose compressed VXLAN packets this box decodes (their
    /// tunnels are encrypted, the decoder is in place, the compression is
    /// not turned off here): every reply to them says so
    /// ([`wire::FLAG_DECODES`]).
    pub decodes: BTreeSet<SiteId>,
    /// The peers whose packets of the table of the compression this box
    /// decodes by their entries (they have a slot here, the decoder with
    /// it is in place, the table is not off here): every reply to them
    /// says so ([`wire::FLAG_TABLE`]).
    pub tables: BTreeSet<SiteId>,
    /// The peers whose tunnel packets split between the boxes this box
    /// reassembles (their tunnels are encrypted, the limits of the
    /// reassembly are in place, see [`crate::reasm`]): every reply to them
    /// says so ([`wire::MORE_REASSEMBLES`],
    /// where the peer reads it).
    pub reassembles: BTreeSet<SiteId>,
    /// The peers whose bundles this box puts together (their tunnels are
    /// encrypted, the program is in place, the bundling is not off here):
    /// every reply to them says so ([`wire::MORE_UNBUNDLES`], where the
    /// peer reads it).
    pub unbundles: BTreeSet<SiteId>,
}

impl ProbeConfig {
    /// The second byte of flags of an answer to `peer`.
    fn more_for(&self, peer: SiteId) -> u8 {
        let flag = |peers: &BTreeSet<SiteId>, flag| if peers.contains(&peer) { flag } else { 0 };
        flag(&self.reassembles, wire::MORE_REASSEMBLES)
            | flag(&self.unbundles, wire::MORE_UNBUNDLES)
            | if self.lanes.contains_key(&peer) {
                wire::MORE_LANES
            } else {
                0
            }
    }
}

/// The tunnel of a client to its uplink, for the test.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UplinkTunnel {
    /// The uplink.
    pub peer: SiteId,
    /// The tunnel interface, where the test frame comes out.
    pub interface: String,
    /// The tunnel runs direct now.
    pub direct: bool,
    /// This site's tunnel port, where the test frame arrives: another one
    /// is tested anew.
    pub port: u16,
    /// The tunnel is set to run through NAT here: no test, and no claim to
    /// be reached (its server runs it through NAT then too).
    pub nat: bool,
}

/// Where a passive peer was seen by more than a request (a copy of one may
/// come from anywhere).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Vouched {
    /// The address of the endpoint WireGuard learned for it (from its
    /// handshakes, which prove its key).
    pub wireguard: Option<IpAddr>,
    /// Where its last channel came from (the handshake proved its
    /// identity).
    pub channel: Option<IpAddr>,
}

impl Vouched {
    fn contains(&self, ip: IpAddr) -> bool {
        self.wireguard == Some(ip) || self.channel == Some(ip)
    }
}

impl ProbeConfig {
    /// The ports of this site no other socket of this daemon may take.
    fn own_ports(&self) -> Vec<u16> {
        let mut ports: Vec<u16> = self.bind.map(|b| b.port()).into_iter().collect();
        if let Some(own) = self.ports {
            let every = wanderlan_core::config::ports_for(own.control, own.tunnel);
            ports.extend(every.map(|(_, port)| port));
        }
        ports.extend(self.former.iter().map(SocketAddr::port));
        ports.extend(self.other_ports.iter().copied());
        ports
    }

    /// The flags of every request of this site to `peer`
    /// ([`wire::FLAG_NO_WIREGUARD`], the lane offer for the tunnel to it).
    fn own_flags(&self, peer: SiteId) -> u8 {
        let wireguard = if self.no_wireguard {
            wire::FLAG_NO_WIREGUARD
        } else {
            0
        };
        wireguard | self.lanes.get(&peer).map_or(0, |o| wire::lane_flags(*o))
    }

    /// What a request to `peer` that is none of its prober's (those carry
    /// what the test of the tunnel found) says of the tunnel to it: at a
    /// client whose tunnel runs direct, that the server still reaches it. A
    /// request without that tells the server that the tunnel runs through
    /// NAT now, and it makes it anew.
    fn reached_flag(&self, peer: SiteId) -> u8 {
        let uplink = self.uplink.as_ref().filter(|u| u.peer == peer);
        if uplink.is_some_and(|u| u.direct && !u.nat) {
            wire::FLAG_REACHED
        } else {
            0
        }
    }

    /// What to announce to `peer`.
    fn announce_of(&self, peer: SiteId) -> wire::Announce {
        self.announce_to
            .get(&peer)
            .copied()
            .unwrap_or(self.announce)
    }

    /// How `peer` is called in messages.
    pub fn name_of(&self, peer: SiteId) -> String {
        self.names
            .get(&peer)
            .cloned()
            .unwrap_or_else(|| peer.fingerprint())
    }

    /// The peer (or responder, `false`) at `ip`: where this box reaches it,
    /// or its address in the network.
    fn peer_at(&self, ip: IpAddr) -> Option<(SiteId, bool)> {
        self.peers
            .iter()
            .find(|(_, a)| a.ip() == ip)
            .map(|(n, _)| (*n, true))
            .or_else(|| {
                self.homes
                    .iter()
                    .find(|(_, a)| **a == ip)
                    .map(|(n, _)| (*n, true))
            })
            .or_else(|| {
                self.responders
                    .iter()
                    .find(|(_, a)| **a == ip)
                    .map(|(n, _)| (*n, false))
            })
    }

    /// The peer with identity `id`.
    fn peer_with(&self, id: SiteId) -> Option<SiteId> {
        self.keys.iter().find(|(_, k)| k.id == id).map(|(n, _)| *n)
    }
}

/// Measurements of one peer, as shown in the status.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PeerProbe {
    /// The peer answers probes.
    pub reachable: bool,
    /// Last answered probe.
    pub last_reply: Option<SystemTime>,
    /// Round-trip time of the last answered probe in milliseconds.
    pub rtt_ms: Option<f64>,
    /// Measured path MTU.
    pub pmtu: Option<u16>,
    /// When the path MTU was last measured.
    pub pmtu_measured: Option<SystemTime>,
    /// The local route changed or stopped limiting this peer. Confirm the
    /// path again on its next successful round trip.
    #[serde(skip)]
    pub mtu_again: bool,
    /// Fragmented packets do not reach the peer (`None`: not tested, or a
    /// full frame fits the path).
    pub fragments_lost: Option<bool>,
    /// The measurement up to which size the packets to it keep their order
    /// (`None`: they are not measured).
    #[serde(skip)]
    pub order: Option<OrderStatus>,
    /// What the peer announced last.
    #[serde(skip)]
    pub announce: Option<wire::Announce>,
    /// When an announce of the peer arrived last (also an unchanged one).
    #[serde(skip)]
    pub announced_at: Option<Instant>,
    /// Last answered probe on the monotonic clock (a clock step at boot
    /// does not move it). Only valid answers count.
    #[serde(skip)]
    pub last_reply_at: Option<Instant>,
    /// What the probes found about the peer's identity (peers with a key).
    #[serde(skip)]
    pub identity: Option<PeerIdentity>,
    /// The test whether the server of a client tunnel reaches the client
    /// directly (see the module doc).
    #[serde(skip)]
    pub direct_test: Option<DirectTest>,
    /// Where the authenticated probes of the peer come from: its daemon (its
    /// socket is bound to its control port), also right after it moved to
    /// another port.
    #[serde(skip)]
    pub control_at: Option<SocketAddr>,
    /// The ports the peer says it uses now (in its authenticated requests).
    #[serde(skip)]
    pub ports: Option<wire::Ports>,
    /// The version of wanderlan the peer says it runs (in its authenticated
    /// requests; empty: they say none, it runs a version before that).
    #[serde(skip)]
    pub version: Option<String>,
    /// How often the peer's daemon was seen to start (an answer of another
    /// run than the one before, see [`Fresh`]): its prober measures the
    /// path MTU again (a measurement while it restarted may have found too
    /// little).
    #[serde(skip)]
    pub starts: u32,
    /// When the last of these was seen.
    #[serde(skip)]
    pub started_at: Option<Instant>,
    /// The public key of the peer's WireGuard device (in its authenticated
    /// requests).
    #[serde(skip)]
    pub wireguard: Option<[u8; wanderlan_core::identity::KEY_LEN]>,
    /// The peer says in its last authenticated request that it has no
    /// WireGuard ([`wire::FLAG_NO_WIREGUARD`]).
    #[serde(skip)]
    pub no_wireguard: bool,
    /// What the peer offers of WireGuard lanes for its tunnel to this site,
    /// in its last authenticated request (`None`: it says nothing, a
    /// version before lanes; [`wire::lane_offer`]).
    #[serde(skip)]
    pub lanes: Option<LaneOffer>,
    /// When a request of the peer arrived last at the socket of this
    /// daemon's control port (not at a former one).
    #[serde(skip)]
    pub requested_at: Option<Instant>,
    /// The peer signs its changes: an authenticated probe of it counted
    /// (a request or an answer; every version that speaks these probes
    /// signs).
    #[serde(skip)]
    pub signs: bool,
    #[serde(skip)]
    lost: u32,
    /// Recent probes: round trip in ms, or `None` if unanswered.
    #[serde(skip)]
    recent: VecDeque<Option<f64>>,
}

impl PeerProbe {
    /// Round-trip statistics over the recent probes.
    pub fn rtt_stats(&self) -> Option<wanderlan_core::api::RttStats> {
        let answered: Vec<f64> = self.recent.iter().flatten().copied().collect();
        if answered.is_empty() {
            return None;
        }
        #[allow(clippy::cast_precision_loss)]
        let count = |n: usize| n as f64;
        let min_ms = answered.iter().copied().fold(f64::INFINITY, f64::min);
        let max_ms = answered.iter().copied().fold(0.0, f64::max);
        let avg_ms = answered.iter().sum::<f64>() / count(answered.len());
        let jitter_ms = if answered.len() > 1 {
            answered
                .windows(2)
                .map(|w| (w[1] - w[0]).abs())
                .sum::<f64>()
                / count(answered.len() - 1)
        } else {
            0.0
        };
        let lost = self.recent.iter().filter(|r| r.is_none()).count();
        Some(wanderlan_core::api::RttStats {
            min_ms,
            avg_ms,
            max_ms,
            jitter_ms,
            loss_percent: 100.0 * count(lost) / count(self.recent.len()),
            samples: u32::try_from(self.recent.len()).unwrap_or(u32::MAX),
        })
    }
}

/// The test of a client tunnel, as far as the status shows it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirectTest {
    /// A test was made (by the client) or a test frame sent (by the server).
    pub tested: bool,
    /// The last tests reached the client.
    pub reached: bool,
    /// At the client: when it tests next.
    pub next: Option<Instant>,
}

/// Shared measurement table.
pub type ProbeTable = Arc<RwLock<BTreeMap<SiteId, PeerProbe>>>;

/// What a peer takes from this box through the encrypted tunnel to it, by the
/// flags of its answers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Takes {
    /// Compressed VXLAN packets ([`wire::FLAG_DECODES`]).
    pub compressed: bool,
    /// The packets of the table of the compression ([`wire::FLAG_TABLE`]).
    pub table: bool,
    /// Tunnel packets split between the boxes ([`wire::MORE_REASSEMBLES`]).
    pub split: bool,
    /// The bundles of this box ([`wire::MORE_UNBUNDLES`]).
    pub bundles: bool,
}

impl Takes {
    fn of(flags: u8, more: u8) -> Self {
        Self {
            compressed: flags & wire::FLAG_DECODES != 0,
            table: flags & wire::FLAG_TABLE != 0,
            split: more & wire::MORE_REASSEMBLES != 0,
            bundles: more & wire::MORE_UNBUNDLES != 0,
        }
    }
}

/// Events for the controller.
#[derive(Debug)]
pub enum ProbeEvent {
    /// A successful DF search, even if the answer stayed the same. A
    /// search already in flight when the route changed cannot clear a cap.
    Pmtu {
        peer: SiteId,
        target: SocketAddr,
        started: Instant,
        pmtu: u16,
    },
    /// Whether fragmented packets reach a peer changed (`None`: not tested,
    /// or a full frame fits the path).
    Fragments { peer: SiteId, lost: Option<bool> },
    /// Up to which size the packets to a peer keep their order.
    Order { peer: SiteId, kept: Kept },
    /// A peer announced a network revision.
    Announce {
        peer: SiteId,
        announce: wire::Announce,
    },
    /// The probes found something about the identity of a peer with a key:
    /// it answered with a valid tag (confirmed), or with a wrong one.
    Identity { peer: SiteId, state: PeerIdentity },
    /// A passive peer (a client) answered a challenge at this address: its
    /// control traffic comes from there (its NAT's address and port).
    Endpoint { peer: SiteId, addr: SocketAddr },
    /// The tunnel of a client and its server runs direct (at that address
    /// of the peer) or through NAT (`None`).
    Direct { peer: SiteId, at: Option<IpAddr> },
    /// The daemon of a peer started again (its probes carry a new nonce,
    /// or its answers the tag of a new run).
    Restarted {
        peer: SiteId,
        /// When the probe left whose answer says so: what the new run does
        /// for something it heard of this site came later.
        asked: Instant,
    },
    /// A message of the table of the compression from a peer, opened
    /// ([`wanderlan_core::sys::ctable::Message`]).
    Table { peer: SiteId, plain: Vec<u8> },
    /// A peer uses other ports now (said in its authenticated requests).
    Ports { peer: SiteId, ports: wire::Ports },
    /// A peer runs another version of wanderlan than it said before, or
    /// says it for the first time (in its authenticated requests; empty:
    /// they say none, it runs a version before that).
    Version { peer: SiteId, version: String },
    /// A peer sends the probes of an older version, in the clear, which
    /// this one never answers: the version they say it runs (`None`: none
    /// this site could read). Told once per version.
    Older {
        peer: SiteId,
        version: Option<String>,
    },
    /// What a peer offers of WireGuard lanes for its tunnel to this site,
    /// as its authenticated requests say it (told when it changes, before
    /// its WireGuard key: the reconcile that puts the peer into the device
    /// knows it; `None`: it says nothing).
    Lanes {
        peer: SiteId,
        offer: Option<LaneOffer>,
    },
    /// The public key of a peer's WireGuard device, as its authenticated
    /// requests say it (told when it is new).
    WireguardKey {
        peer: SiteId,
        key: [u8; wanderlan_core::identity::KEY_LEN],
    },
    /// What a peer takes from this box through the tunnel to it, as its last
    /// valid answer said: told when some of it changes, all of it at once
    /// (one reconcile follows), and as nothing when its daemon started again,
    /// until an answer of the new run says it.
    Takes { peer: SiteId, takes: Takes },
    /// Whether a peer reads the note of this box on its lanes
    /// ([`wire::MORE_LANES`] in its answers): told when it changes and with
    /// the first answer of each run of its daemon, which knows no note yet.
    /// (Not `false` while it starts again: what it said of its lanes holds
    /// until an answer of the new run says something else.)
    LaneNotes { peer: SiteId, reads: bool },
    /// The requests of another run of a peer's daemon count here from now on
    /// (its first, or the one after a start, see [`Fresh`]): only what is
    /// sealed for that run reaches it
    /// ([`Teller::tell`]). What was told before, though it answered already,
    /// is lost.
    Reachable { peer: SiteId },
}

/// A probe waiting for its reply: from where it was sent to, with that
/// sequence number.
type PendingKey = (SocketAddr, u32);

/// A sent probe: where its answer goes, and how to check it.
struct Waiter {
    tx: oneshot::Sender<Answer>,
    /// When it left.
    left_at: Instant,
    /// The peer probed: what a valid answer says counts for it (an answer
    /// from where the probe went, see [`PendingKey`]).
    peer: SiteId,
    /// The keys towards the peer and its identity: what a valid answer
    /// proves.
    keys: Arc<PairKeys>,
    id: SiteId,
    /// An answer came that does not prove the peer's identity. The probe
    /// still waits for a valid one (a forged answer does not end it).
    wrong: Arc<AtomicBool>,
    /// Of a challenge ([`challenge`]): the request it is for.
    asked: Option<Asked>,
}

/// The valid answer to a probe.
struct Answer {
    received: u16,
    flags: u8,
    more: u8,
    /// The number of this answer among all this socket took ([`Shared::answered`]).
    nth: u64,
}

/// What a valid answer says of the run of the peer's daemon that gave it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    /// The nonce of that run, as its requests carry it.
    Run(wire::Nonce),
    /// Only its tag (a version before): one run in 15 has the same.
    Tag(u8),
}

impl Said {
    /// What `reply` says (`None`: nothing, a version before the tags).
    fn of(reply: &wire::Reply) -> Option<Self> {
        let tag = || wire::run_tag_of(reply.flags).map(Self::Tag);
        reply.run.map(Self::Run).or_else(tag)
    }

    /// Whether the run with the nonce `run` may have said it.
    fn fits(self, run: &wire::Nonce) -> bool {
        match self {
            Self::Run(nonce) => nonce == *run,
            Self::Tag(tag) => tag == wire::run_tag(run),
        }
    }
}

/// The run of a peer's daemon whose requests count.
struct Run {
    nonce: wire::Nonce,
    /// The highest sequence number taken per lane (`seq >> 31`): the socket
    /// of its control port counts from 1, a former one from [`FORMER_SEQ`].
    top: [Option<u32>; 2],
    /// When a request of this run counted last.
    fresh_at: Option<Instant>,
}

impl Run {
    fn new(nonce: wire::Nonce) -> Self {
        Self {
            nonce,
            top: [None; 2],
            fresh_at: None,
        }
    }
}

/// The lane of a sequence number (see [`Run::top`]).
fn lane(seq: u32) -> usize {
    usize::from(seq >= FORMER_SEQ)
}

/// Which requests of one peer count. Nonce and sequence number lie under
/// the tag of a request, but a copy sent again (by anyone, however long
/// ago the request was) has them too. So only the requests of one run of
/// its daemon count: the one that gave the peer's last answer to a probe,
/// which is bound to that probe (no copy) and says its run. A request of
/// another run (the peer's daemon started again, or this one just did) gets
/// a challenge where it came from, and counts once the answer says that
/// run ([`challenge`]): one round trip later. A copy of a request of a run
/// that is gone never counts, also right after a start of this daemon.
///
/// Of the run that counts, only a request with a sequence number above
/// every one before it does. Each request has a number of its own (a probe
/// tried again takes the next), so a copy of the last one is stale too, as
/// is a request overtaken on the way (a probe of the path MTU waits for the
/// socket, an RTT probe leaves meanwhile): the newer one said the same. A
/// daemon keeps its nonce over another control port (see [`run`]).
///
/// A peer with a version before says only the tag of its run
/// ([`Said::Tag`]): a copy of an old run with the same tag (one in 15)
/// counts there, but never in the place of a run that still sends
/// ([`NONCE_SWITCH`]).
#[derive(Default)]
struct Fresh {
    run: Option<Run>,
    /// What the last answer of the peer said, and when the probe it
    /// answers left.
    said: Option<(Said, Instant)>,
}

/// How a verified request stands against those before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    /// Newer than every one before it: what it says counts.
    Fresh,
    /// A copy, or out of date: answered alike, but it changes nothing.
    Stale,
    /// Of another run than the one that counts: it changes nothing either,
    /// until the peer says that this is its run.
    Unproven,
}

impl Fresh {
    fn check(&mut self, nonce: wire::Nonce, seq: u32, now: Instant) -> Seen {
        let Some(run) = self.run.as_mut().filter(|run| run.nonce == nonce) else {
            return Seen::Unproven;
        };
        let top = &mut run.top[lane(seq)];
        if top.is_some_and(|t| seq <= t) {
            return Seen::Stale;
        }
        *top = Some(seq);
        run.fresh_at = Some(now);
        Seen::Fresh
    }

    /// A valid answer to a probe that left at `asked` says `said`: only the
    /// requests of that run count from now on. (An answer overtaken by that
    /// to a later probe says nothing any more.)
    fn heard(&mut self, said: Said, asked: Instant) -> Heard {
        let mut heard = Heard::default();
        if self.said.is_some_and(|(_, last)| asked < last) {
            return heard;
        }
        let before = self.said.replace((said, asked));
        if before.is_some_and(|(before, _)| before != said) {
            heard.restarted = Some(asked);
            self.run = None;
        }
        if let (Said::Run(nonce), None) = (said, &self.run) {
            self.run = Some(Run::new(nonce));
            heard.reachable = true;
        }
        heard
    }

    /// The peer answered the challenge for a request of the run `nonce`
    /// (after [`Self::heard`]). Where it says only the tag of its run,
    /// that is taken for the run that answered if the tag fits: a start of
    /// the peer's daemon that its answers did not show where the run before
    /// has the same tag.
    fn answered_for(&mut self, nonce: wire::Nonce, now: Instant) -> Heard {
        let Some((said @ Said::Tag(_), asked)) = self.said else {
            return Heard::default();
        };
        let sends = |run: &Run| {
            run.nonce == nonce
                || run
                    .fresh_at
                    .is_some_and(|at| now.saturating_duration_since(at) < NONCE_SWITCH)
        };
        if !said.fits(&nonce) || self.run.as_ref().is_some_and(sends) {
            return Heard::default();
        }
        Heard {
            restarted: self.run.replace(Run::new(nonce)).map(|_| asked),
            reachable: true,
        }
    }
}

/// What an answer of a peer showed ([`Fresh::heard`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Heard {
    /// Its daemon started again since its answer before: when the probe left
    /// that says so.
    restarted: Option<Instant>,
    /// The requests of another run of it count from now on, and it takes
    /// what is sealed for that run.
    reachable: bool,
}

impl Heard {
    /// What the controller hears of it, a start counted in `table` first.
    fn told(self, table: &ProbeTable, peer: SiteId) -> impl Iterator<Item = ProbeEvent> {
        if self.restarted.is_some()
            && let Ok(mut t) = table.write()
        {
            let entry = t.entry(peer).or_default();
            entry.starts = entry.starts.wrapping_add(1);
            entry.started_at = Some(Instant::now());
        }
        let restarted = self
            .restarted
            .map(|asked| ProbeEvent::Restarted { peer, asked });
        let reachable = self.reachable.then_some(ProbeEvent::Reachable { peer });
        restarted.into_iter().chain(reachable)
    }
}

/// The challenges out to the places of a peer that its verified requests
/// came from (see [`challenge_at`]): a copy of a request may come
/// from anywhere, so a source at an address that vouches for the peer
/// ([`Vouched`]) has a slot of its own, and every other one shares two, a
/// new one in the place of one at random (whose challenge ends). Copies
/// sent again and again from elsewhere never keep the peer's own requests
/// from their challenge.
#[derive(Debug, Default)]
struct Candidates {
    wireguard: Option<(SocketAddr, AbortHandle)>,
    channel: Option<(SocketAddr, AbortHandle)>,
    others: [Option<(SocketAddr, AbortHandle)>; 2],
}

impl Candidates {
    fn slots(&self) -> impl Iterator<Item = &Option<(SocketAddr, AbortHandle)>> {
        [&self.wireguard, &self.channel]
            .into_iter()
            .chain(&self.others)
    }

    /// Whether a challenge is out to `at`.
    fn waits(&self, at: SocketAddr) -> bool {
        self.slots().flatten().any(|(a, _)| *a == at)
    }

    /// The slot of a challenge to `at`.
    fn slot(&mut self, at: SocketAddr, vouched: Vouched) -> &mut Option<(SocketAddr, AbortHandle)> {
        if vouched.wireguard == Some(at.ip()) {
            return &mut self.wireguard;
        }
        if vouched.channel == Some(at.ip()) {
            return &mut self.channel;
        }
        let free = self.others.iter().position(Option::is_none);
        let index =
            free.unwrap_or_else(|| crate::random::bytes::<1>().map_or(0, |[b]| usize::from(b & 1)));
        let [first, second] = &mut self.others;
        if index == 0 { first } else { second }
    }

    /// The challenge to `at` ended.
    fn done(&mut self, at: SocketAddr) {
        for slot in [&mut self.wireguard, &mut self.channel]
            .into_iter()
            .chain(&mut self.others)
        {
            if slot.as_ref().is_some_and(|(a, _)| *a == at) {
                *slot = None;
            }
        }
    }
}

/// What the challenges may still send ([`CHALLENGES_PER_SOURCE`],
/// [`CHALLENGES_PER_PEER`]).
#[derive(Debug)]
struct ChallengeLimits {
    by_source: SourceLimits,
    by_peer: Buckets<SiteId>,
}

impl Default for ChallengeLimits {
    fn default() -> Self {
        Self {
            by_source: SourceLimits::new(
                &[(Prefix::HOST, CHALLENGES_PER_SOURCE)],
                None,
                CHALLENGE_SOURCES,
            ),
            by_peer: Buckets::new(CHALLENGES_PER_PEER, CHALLENGE_SOURCES),
        }
    }
}

/// The keys towards an identity claimed in requests (`None`: it is no
/// key), and when they were used last.
type Claimed = (Option<Arc<PairKeys>>, Instant);

/// The sockets at the second address of this site ([`ProbeConfig::second`]).
#[derive(Clone)]
struct Second {
    socket: Arc<UdpSocket>,
    /// The one the test frames leave from.
    test: Option<Arc<UdpSocket>>,
}

struct Shared {
    socket: Arc<UdpSocket>,
    /// The sockets of the other family, while this site has an address of it.
    second: Mutex<Option<Second>>,
    /// Held while a probe of the path MTU leaves (with DF), and while the
    /// socket sends one without (see [`send_fragmented`]).
    df: tokio::sync::Mutex<()>,
    pending: Mutex<HashMap<PendingKey, Waiter>>,
    /// The sequence numbers of this run's requests, over every socket of
    /// the control port (see [`run`]).
    seq: Arc<AtomicU32>,
    /// The valid answers so far (the order they came in, see [`order`]).
    answered: AtomicU64,
    config: watch::Receiver<ProbeConfig>,
    /// The hellos waiting for their answer: apart from `pending`, so that
    /// an answer to a hello never answers an authenticated probe.
    hellos: Mutex<HashMap<PendingKey, oneshot::Sender<wire::Hello>>>,
    /// The nonce of this run, in every request.
    nonce: wire::Nonce,
    /// When this run began: a peer of a version before that took the run
    /// before it takes this one once that one has been quiet for
    /// [`NONCE_SWITCH`].
    began: Instant,
    /// Keys for identities claimed in requests of peers whose identity this
    /// site does not know yet, with when they were used last (at most
    /// [`CLAIMED_MAX`]: the one unused longest goes first).
    claimed: Mutex<HashMap<SiteId, Claimed>>,
    /// What may still be derived of them ([`CLAIMED_PER_NETWORK`],
    /// [`CLAIMED_ALL`]).
    derivations: Mutex<SourceLimits>,
    /// The identity the box at the address of a peer whose identity is not
    /// known named in its answer to a hello of this site, by peer (see
    /// [`hello_once`]): it got the hello there, so its requests are not
    /// those of anyone who sends from that address. Their keys and answers
    /// are not limited.
    named: Mutex<HashMap<SiteId, SiteId>>,
    /// What may still be answered to what proves nothing of its source,
    /// shared with the sockets of the former control ports
    /// ([`ANSWERS_PER_NETWORK`], [`ANSWERS_ALL`]).
    answers: Answers,
    /// The same of requests that open with the key of a known peer
    /// ([`OPENED_PER_NETWORK`], [`ANSWERS_ALL`]).
    opened: Mutex<SourceLimits>,
    /// Where the passive peers are probed (confirmed by a challenge).
    endpoints: Mutex<HashMap<SiteId, SocketAddr>>,
    /// One of them is new ([`Shared::endpoints`]): its probes begin.
    placed: tokio::sync::Notify,
    /// Where a passive peer was that does not answer any more, and since
    /// when (see [`LEFT`]).
    left: Mutex<HashMap<SiteId, (SocketAddr, Instant)>>,
    /// The challenges out to where verified requests of peers came from.
    candidates: Mutex<HashMap<SiteId, Candidates>>,
    /// What the challenges may still send.
    challenges: Mutex<ChallengeLimits>,
    /// The socket the test frames leave from (not the tunnel port).
    test_socket: Option<Arc<UdpSocket>>,
    /// The last test frame per passive peer: to which address, when, for
    /// which run of the peer (its nonce).
    tests: Mutex<HashMap<SiteId, (IpAddr, Instant, wire::Nonce)>>,
    /// What was last reported per peer as [`ProbeEvent::Direct`].
    reported: Mutex<HashMap<SiteId, Option<IpAddr>>>,
    /// Which requests of each peer count (kept over another socket).
    fresh: Arc<Mutex<HashMap<SiteId, Fresh>>>,
    /// The round trips of the last hour, for the graphs.
    history: crate::history::SharedHistory,
    /// Who takes the messages of the send limits.
    limits: Option<crate::sendlimit::Inbox>,
}

impl Shared {
    /// The sockets at the second address of this site, where `to` is of its
    /// family.
    fn second_for(&self, to: SocketAddr) -> Option<Second> {
        let second = self.second.lock().ok()?.clone()?;
        let at = second.socket.local_addr().ok()?;
        (at.is_ipv6() == to.is_ipv6()).then_some(second)
    }

    /// The control socket that reaches `to`: of its family.
    fn socket_to(&self, to: SocketAddr) -> Arc<UdpSocket> {
        self.second_for(to)
            .map_or_else(|| self.socket.clone(), |s| s.socket)
    }

    /// Sends `packet` from the control port.
    async fn send_to(&self, packet: &[u8], to: SocketAddr) -> std::io::Result<usize> {
        self.socket_to(to).send_to(packet, to).await
    }

    /// Forgets the endpoints, candidates, tests and reports of every peer
    /// for which `keep` is false.
    fn forget_all_but(&self, keep: impl Fn(&SiteId) -> bool) {
        if let Ok(mut m) = self.endpoints.lock() {
            m.retain(|n, _| keep(n));
        }
        if let Ok(mut m) = self.left.lock() {
            m.retain(|n, _| keep(n));
        }
        if let Ok(mut m) = self.candidates.lock() {
            m.retain(|n, _| keep(n));
        }
        if let Ok(mut m) = self.tests.lock() {
            m.retain(|n, _| keep(n));
        }
        if let Ok(mut m) = self.reported.lock() {
            m.retain(|n, _| keep(n));
        }
        if let Ok(mut m) = self.fresh.lock() {
            m.retain(|n, _| keep(n));
        }
        if let Ok(mut m) = self.named.lock() {
            m.retain(|n, _| keep(n));
        }
    }

    /// Where `peer` is asked: a passive one where it answered a challenge,
    /// with `left` also where it did until a moment ago ([`LEFT`]).
    fn place(&self, peer: SiteId, left: bool) -> Option<SocketAddr> {
        let config = self.config.borrow();
        if !config.passive.contains(&peer) {
            return config.peers.get(&peer).copied();
        }
        let at = self.endpoints.lock().ok()?.get(&peer).copied();
        let before = || {
            let m = self.left.lock().ok()?;
            let (at, since) = m.get(&peer)?;
            (since.elapsed() < LEFT).then_some(*at)
        };
        at.or_else(|| left.then(before).flatten())
    }

    /// The passive `peer` does not answer any more: no longer probed where
    /// it was.
    fn lost_place(&self, peer: SiteId) {
        let was = self.endpoints.lock().ok().and_then(|mut e| e.remove(&peer));
        if let (Some(at), Ok(mut m)) = (was, self.left.lock()) {
            m.insert(peer, (at, Instant::now()));
        }
    }

    /// How the verified request of `peer` stands against those before it.
    fn seen(&self, peer: SiteId, request: &wire::Request) -> Seen {
        let mut fresh = self.fresh.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = fresh.entry(peer).or_default();
        fresh.check(request.nonce, request.seq, Instant::now())
    }

    /// The run of the daemon of `peer` whose requests count.
    fn run(&self, peer: SiteId) -> Option<wire::Nonce> {
        let fresh = self.fresh.lock().unwrap_or_else(PoisonError::into_inner);
        fresh.get(&peer)?.run.as_ref().map(|r| r.nonce)
    }

    /// Whether an answer to what proves nothing of `from` may go.
    fn may_answer(&self, from: IpAddr) -> bool {
        may_answer(&self.answers, from)
    }

    /// Whether an answer to a request of a known peer from `from` that does
    /// not count may go.
    fn may_answer_known(&self, from: IpAddr) -> bool {
        self.opened
            .lock()
            .is_ok_and(|mut a| a.take(from, Instant::now()))
    }

    /// A valid answer of `peer` to a probe that left at `asked` says `said`
    /// ([`Fresh::heard`]).
    fn heard(&self, peer: SiteId, said: Said, asked: Instant) -> Heard {
        let mut fresh = self.fresh.lock().unwrap_or_else(PoisonError::into_inner);
        fresh.entry(peer).or_default().heard(said, asked)
    }

    /// `peer` answered the challenge for a request of the run `nonce`
    /// ([`Fresh::answered_for`]).
    fn answered_for(&self, peer: SiteId, nonce: wire::Nonce) -> Heard {
        let mut fresh = self.fresh.lock().unwrap_or_else(PoisonError::into_inner);
        let fresh = fresh.entry(peer).or_default();
        fresh.answered_for(nonce, Instant::now())
    }

    /// Whether `id` is the identity the box at the address of `peer` named
    /// in its answer to a hello of this site.
    fn named(&self, peer: SiteId, id: SiteId) -> bool {
        self.named.lock().is_ok_and(|n| n.get(&peer) == Some(&id))
    }

    /// The keys towards a peer that claims `id` in a request from `from`:
    /// derived once, new ones only so often ([`CLAIMED_PER_NETWORK`],
    /// [`CLAIMED_ALL`]), but always for the identity the peer `named`.
    fn claimed_keys(
        &self,
        me: &Identity,
        id: SiteId,
        from: IpAddr,
        named: bool,
    ) -> Option<Arc<PairKeys>> {
        let now = Instant::now();
        let mut claimed = self.claimed.lock().ok()?;
        if let Some((keys, used)) = claimed.get_mut(&id) {
            *used = now;
            return keys.clone();
        }
        if !named && !self.derivations.lock().ok()?.take(from, now) {
            return None;
        }
        if claimed.len() >= CLAIMED_MAX {
            let unused = claimed.iter().min_by_key(|(_, (_, used))| *used);
            if let Some(unused) = unused.map(|(id, _)| *id) {
                claimed.remove(&unused);
            }
        }
        let keys = me.pair(&id).map(Arc::new);
        claimed.insert(id, (keys.clone(), now));
        keys
    }
}

/// How `peer` is called in messages.
fn label(shared: &Shared, peer: SiteId) -> String {
    shared.config.borrow().name_of(peer)
}

/// Asks whether a peer answers right now ([`Asker::ask`]).
#[derive(Debug, Clone)]
pub struct Asker(mpsc::Sender<Ask>);

/// The questions of an [`Asker`], for the probe service.
#[derive(Debug)]
pub struct Asks(mpsc::Receiver<Ask>);

#[derive(Debug)]
struct Ask {
    peer: SiteId,
    /// How often it gets a probe until it answers.
    probes: u32,
    /// Whether a passive peer is also asked where it was until a moment ago
    /// ([`LEFT`]).
    left: bool,
    answer: oneshot::Sender<Option<Duration>>,
}

/// How often a peer that is asked gets a probe until it answers.
const ASK_PROBES: u32 = 2;

/// Sends the messages of the table of the compression to peers
/// ([`Teller::tell`]).
#[derive(Debug, Clone)]
pub struct Teller(mpsc::Sender<Tell>);

/// A message of a [`Teller`]: `left` gets when it left (ns of the monotonic
/// clock), where that counts.
#[derive(Debug)]
struct Tell {
    peer: SiteId,
    plain: Vec<u8>,
    left: Option<Arc<AtomicU64>>,
}

/// The messages of a [`Teller`], for the probe service, and where those of
/// the send limits that come go ([`crate::sendlimit`]).
#[derive(Debug)]
pub struct Tells(mpsc::Receiver<Tell>, Option<crate::sendlimit::Inbox>);

/// A teller and what it tells, for the probe service. `limits`: who takes
/// the messages of the send limits.
pub fn teller(limits: Option<crate::sendlimit::Inbox>) -> (Teller, Tells) {
    let (tx, rx) = mpsc::channel(256);
    (Teller(tx), Tells(rx, limits))
}

impl Teller {
    /// Sends `plain` to `peer`, sealed for the run of its daemon that
    /// counts here, at the control port where it is probed: whether it
    /// was taken (a full queue takes nothing; the table tells again).
    pub fn tell(&self, peer: SiteId, plain: Vec<u8>) -> bool {
        self.0
            .try_send(Tell {
                peer,
                plain,
                left: None,
            })
            .is_ok()
    }

    /// As [`Teller::tell`]; `left` gets when the first of those sent with it
    /// left (ns of the monotonic clock).
    pub fn tell_at(&self, peer: SiteId, plain: Vec<u8>, left: Arc<AtomicU64>) -> bool {
        self.0
            .try_send(Tell {
                peer,
                plain,
                left: Some(left),
            })
            .is_ok()
    }
}

/// Sends the message of the table `plain` to `peer`: sealed with the keys
/// of the pair for the run of its daemon whose requests count here (none
/// known yet: not sent), to where it is probed (a passive peer where it
/// answered a challenge).
async fn send_table(shared: &Shared, tell: &Tell) {
    let Tell { peer, plain, left } = tell;
    let peer = *peer;
    let (me, keys, to) = {
        let cfg = shared.config.borrow();
        let to = if cfg.passive.contains(&peer) {
            shared
                .endpoints
                .lock()
                .ok()
                .and_then(|e| e.get(&peer).copied())
        } else {
            cfg.peers.get(&peer).copied()
        };
        (cfg.me.clone(), cfg.keys.get(&peer).cloned(), to)
    };
    let (Some(me), Some(PeerKeys { keys, .. }), Some(to)) = (me, keys, to) else {
        return;
    };
    let Some(run) = shared.run(peer) else { return };
    let Some(nonce) = aead_nonce() else { return };
    let Some(packet) = wire::table(plain, &me.0.id(), &run, &keys, &nonce) else {
        return;
    };
    if let Some(left) = left {
        let now = wanderlan_core::sys::pacer::monotonic_ns();
        let _ = left.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
    }
    if let Err(e) = shared.send_to(&packet, to).await {
        debug!("cannot send a message of the table to {to}: {e}");
    }
}

/// An [`Asker`] and what the probe service takes its questions from.
pub fn asker() -> (Asker, Asks) {
    let (tx, rx) = mpsc::channel(16);
    (Asker(tx), Asks(rx))
}

impl Asker {
    /// Probes `peer` now, apart from its prober (a loss here counts for
    /// nothing there): the round trip; `None`: no answer within a few
    /// seconds, or it is not probed.
    pub async fn ask(&self, peer: SiteId) -> Option<Duration> {
        self.probe(peer, ASK_PROBES, false).await
    }

    /// [`Self::ask`] with `probes` probes at most, one after the other;
    /// `left`: see [`Ask::left`].
    async fn probe(&self, peer: SiteId, probes: u32, left: bool) -> Option<Duration> {
        let (answer, rx) = oneshot::channel();
        let ask = Ask {
            peer,
            probes,
            left,
            answer,
        };
        self.0.try_send(ask).ok()?;
        // (The service may wait for its port.)
        let most = RTT_TIMEOUT * (probes + 1);
        tokio::time::timeout(most, rx).await.ok()?.ok()?
    }

    /// The round trips to `peer`, one probe each (`probes`: what its prober
    /// measured).
    pub fn round_trips(&self, peer: SiteId, probes: &ProbeTable) -> RoundTrips {
        RoundTrips(self.clone(), peer, probes.clone())
    }
}

/// What measures the round trip to one peer now ([`Asker::round_trips`]):
/// with the packets of its prober, so that both measure the same.
#[derive(Debug, Clone)]
pub struct RoundTrips(Asker, SiteId, ProbeTable);

impl RoundTrips {
    /// The last answer to the peer's prober, one every [`RTT_INTERVAL`]: when
    /// it came, and its round trip.
    pub fn last(&self) -> Option<(Instant, Duration)> {
        let probes = self.2.read().ok()?;
        let p = probes.get(&self.1)?;
        let rtt = Duration::try_from_secs_f64(p.rtt_ms? / 1e3).ok()?;
        Some((p.last_reply_at?, rtt))
    }

    /// The round trip of one probe; `None`: no answer within a second, or
    /// the peer is not probed. (A client that stopped answering is asked
    /// where it was for a moment still, [`LEFT`]: its legs want to know when
    /// the path is back.)
    pub async fn measure(&self) -> Option<Duration> {
        self.0.probe(self.1, 1, true).await
    }
}

impl PartialEq for RoundTrips {
    fn eq(&self, other: &Self) -> bool {
        self.1 == other.1 && self.0.0.same_channel(&other.0.0)
    }
}

impl Eq for RoundTrips {}

/// Answers one question.
async fn answer_ask(shared: Arc<Shared>, ask: Ask) {
    let to = shared.place(ask.peer, ask.left);
    let mut rtt = None;
    if let Some(to) = to {
        for _ in 0..ask.probes {
            rtt = probe_once(&shared, ask.peer, to, RTT_SIZE, RTT_TIMEOUT)
                .await
                .rtt();
            if rtt.is_some() {
                break;
            }
        }
    }
    let _ = ask.answer.send(rtt);
}

/// Starts the probe service. It follows changes of the configuration and
/// answers `asks`.
pub fn spawn(
    config: watch::Receiver<ProbeConfig>,
    table: ProbeTable,
    events: mpsc::Sender<ProbeEvent>,
    history: crate::history::SharedHistory,
    asks: Asks,
    tells: Tells,
) -> JoinHandle<()> {
    tokio::spawn(run(config, table, events, history, asks, tells))
}

/// How often the probe tasks are checked.
const SUPERVISE: Duration = Duration::from_secs(10);

/// How soon the probes try again to listen where their port is in use: the
/// tunnels of this site may have it for a moment still, after a change of
/// its ports.
const BIND_RETRY: Duration = Duration::from_secs(1);

async fn run(
    mut config: watch::Receiver<ProbeConfig>,
    table: ProbeTable,
    events: mpsc::Sender<ProbeEvent>,
    history: crate::history::SharedHistory,
    mut asks: Asks,
    mut tells: Tells,
) {
    // The sockets of former control ports, answering on.
    let mut formers = Formers::default();
    // This run as its requests show it: one nonce, one count of sequence
    // numbers and when it began, for every socket of the control port. A
    // peer takes the requests from another port (or a socket opened again)
    // at once; with another nonce only once this site answered a challenge
    // (see `Fresh`).
    let mut own: Option<(wire::Nonce, Arc<AtomicU32>, Instant)> = None;
    // The former sockets send their requests with the nonce too (with their
    // own, a peer would take every one of them for a restart of this
    // daemon), and count their sequence numbers in the second lane, all of
    // them on from where the last one was.
    let (nonce_now, _) = watch::channel([0u8; wire::NONCE_LEN]);
    let former_seq = Arc::new(AtomicU32::new(FORMER_SEQ));
    // Which requests of each peer count, also after another socket here.
    let fresh: Arc<Mutex<HashMap<SiteId, Fresh>>> = Arc::default();
    // What may still be answered, at every socket.
    let answers = answer_limits();
    // Why they cannot listen now, as it was logged.
    let mut refused: Option<String> = None;
    loop {
        let current = config.borrow_and_update().clone();
        retire_formers(&mut formers, &current).await;
        let Some(bind) = current.bind else {
            if config.changed().await.is_err() {
                break;
            }
            continue;
        };
        let socket = match bind_socket(bind).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                let why = format!("Cannot listen for control probes on {bind}: {e:#}");
                if refused.as_ref() != Some(&why) {
                    warn!("{why}; trying again every second");
                    refused = Some(why);
                }
                tokio::select! {
                    _ = tokio::time::sleep(BIND_RETRY) => {}
                    r = config.changed() => if r.is_err() { break },
                }
                continue;
            }
        };
        refused = None;
        info!("Listening for control probes on {bind} (UDP)");
        let (nonce, seq, began) = match own.take() {
            Some(run) if run.1.load(Ordering::Relaxed) < SEQ_RENEW => run,
            before => {
                if before.is_some() {
                    info!("The control probes begin a new run (their sequence numbers ran out)");
                }
                (new_nonce(), Arc::new(AtomicU32::new(1)), Instant::now())
            }
        };
        own = Some((nonce, seq.clone(), began));
        nonce_now.send_replace(nonce);
        let avoid = config.borrow().own_ports();
        let test_socket = match test_socket(&avoid, bind.ip()).await {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                warn!("Cannot open the socket for the tests of the client tunnels: {e}");
                None
            }
        };
        let test_port = port_of(test_socket.as_deref());
        let shared = Arc::new(Shared {
            socket: socket.clone(),
            second: Mutex::new(None),
            df: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
            seq,
            answered: AtomicU64::new(0),
            config: config.clone(),
            hellos: Mutex::new(HashMap::new()),
            nonce,
            began,
            claimed: Mutex::new(HashMap::new()),
            derivations: Mutex::new(derivation_limits()),
            named: Mutex::new(HashMap::new()),
            answers: answers.clone(),
            opened: Mutex::new(answers_at(OPENED_PER_NETWORK)),
            endpoints: Mutex::new(HashMap::new()),
            placed: tokio::sync::Notify::new(),
            left: Mutex::new(HashMap::new()),
            candidates: Mutex::new(HashMap::new()),
            challenges: Mutex::new(ChallengeLimits::default()),
            test_socket,
            tests: Mutex::new(HashMap::new()),
            reported: Mutex::new(HashMap::new()),
            fresh: fresh.clone(),
            history: history.clone(),
            limits: tells.1.clone(),
        });
        let receiver = tokio::spawn(receive(
            shared.clone(),
            socket,
            table.clone(),
            events.clone(),
        ));
        let mut second = SecondTask::default();
        let mut prober: BTreeMap<SiteId, (Target, JoinHandle<()>)> = BTreeMap::new();
        let mut asked: JoinSet<()> = JoinSet::new();
        let mut gone = false;
        loop {
            let current = config.borrow_and_update().clone();
            // A new address, or a tunnel port that the test socket has.
            if current.bind != Some(bind)
                || test_port.is_some_and(|p| current.own_ports().contains(&p))
            {
                break;
            }
            retire_formers(&mut formers, &current).await;
            reopen_formers(
                &mut formers,
                &current,
                &config,
                &nonce_now,
                &former_seq,
                &answers,
            )
            .await;
            let listens = second.follow(&current, &shared, &table, &events).await;
            sync_probers(&mut prober, &current, &shared, &table, &events);
            let again = if listens { SUPERVISE } else { BIND_RETRY };
            // Every few seconds also without a change: a task that ended is
            // started again (the receiver with a new socket).
            tokio::select! {
                r = config.changed() => {
                    if r.is_err() {
                        gone = true;
                    }
                }
                Some(ask) = asks.0.recv() => {
                    while asked.try_join_next().is_some() {}
                    asked.spawn(answer_ask(shared.clone(), ask));
                }
                Some(tell) = tells.0.recv() => {
                    send_table(&shared, &tell).await;
                    continue;
                }
                () = tokio::time::sleep(again) => {}
            }
            // Sequence numbers running out: a new run, before the peers
            // would take them for copies.
            if gone || receiver.is_finished() || shared.seq.load(Ordering::Relaxed) >= SEQ_RENEW {
                break;
            }
        }
        // The old tasks hold the socket: they end before the next bind
        // (else it may find the address still in use).
        receiver.abort();
        let _ = receiver.await;
        second.close(&shared).await;
        for (_, (_, task)) in prober {
            task.abort();
            let _ = task.await;
        }
        asked.shutdown().await;
        let next = config.borrow().clone();
        let moved = next.bind.is_some_and(|b| b.port() != bind.port());
        let former = moved && next.former.contains(&bind);
        if moved && !former {
            tell_clients(&shared, &next).await;
        }
        let socket = shared.socket.clone();
        drop(shared);
        // Without a listening address (reset, unconfigured) or with a new
        // one, nothing measured or announced before is valid any more.
        if let Ok(mut t) = table.write() {
            t.clear();
        }
        if gone {
            break;
        }
        // Another control port: the old one answers on (without a gap)
        // while the daemon keeps it, a peer may still probe there.
        if former {
            info!(
                "Still answering at the former control port {bind} until every peer uses the new one"
            );
            formers.push(
                bind,
                tokio::spawn(answer_former(
                    socket,
                    config.clone(),
                    nonce_now.subscribe(),
                    former_seq.clone(),
                    answers.clone(),
                )),
            );
        }
    }
    // (The sockets of the former control ports close with `formers`.)
}

/// The port `socket` is bound to.
fn port_of(socket: Option<&UdpSocket>) -> Option<u16> {
    socket.and_then(|s| s.local_addr().ok()).map(|a| a.port())
}

/// The task that receives at the second address of this site.
#[derive(Default)]
struct SecondTask {
    /// Where, and the task.
    runs: Option<(SocketAddr, JoinHandle<()>)>,
    /// Why it cannot listen there now, as it was logged.
    refused: Option<String>,
}

impl SecondTask {
    /// Listens at the second address `config` says, or no more. False where
    /// it cannot now.
    async fn follow(
        &mut self,
        config: &ProbeConfig,
        shared: &Arc<Shared>,
        table: &ProbeTable,
        events: &mpsc::Sender<ProbeEvent>,
    ) -> bool {
        let taken = shared.second.lock().ok().and_then(|s| {
            let port = port_of(s.as_ref()?.test.as_deref())?;
            Some(config.own_ports().contains(&port))
        });
        let runs = self.runs.as_ref();
        if runs.is_some_and(|(at, task)| Some(*at) == config.second && !task.is_finished())
            && taken != Some(true)
        {
            return true;
        }
        self.close(shared).await;
        let Some(at) = config.second else {
            self.refused = None;
            return true;
        };
        let socket = match bind_socket(at).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                let why = format!("Cannot listen for control probes on {at}: {e:#}");
                if self.refused.as_ref() != Some(&why) {
                    warn!("{why}; trying again every second");
                    self.refused = Some(why);
                }
                return false;
            }
        };
        self.refused = None;
        info!("Listening for control probes on {at} (UDP)");
        let test = match test_socket(&config.own_ports(), at.ip()).await {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                warn!("Cannot open the socket for the tests of the client tunnels at {at}: {e}");
                None
            }
        };
        if let Ok(mut second) = shared.second.lock() {
            *second = Some(Second {
                socket: socket.clone(),
                test,
            });
        }
        let (table, events) = (table.clone(), events.clone());
        let task = tokio::spawn(receive(shared.clone(), socket, table, events));
        self.runs = Some((at, task));
        true
    }

    /// Closes the socket: it is free when this returns, unless a probe is
    /// just leaving.
    async fn close(&mut self, shared: &Shared) {
        if let Ok(mut second) = shared.second.lock() {
            *second = None;
        }
        if let Some((_, task)) = self.runs.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

/// How often a client hears the new ports from a control port that closes:
/// a packet may get lost, and nothing sends it again.
const LAST_WORDS: usize = 3;

/// The last of a control port that closes at once (this site needs it
/// itself, [`wanderlan_core::config::Config::ports_needed`]): the clients
/// hear the ports in effect (`config`) from there. They are never contacted
/// first, what they send there gets no answer from now on, and they would
/// not find this site again.
async fn tell_clients(shared: &Shared, config: &ProbeConfig) {
    let clients: Vec<(SiteId, SocketAddr)> = shared
        .endpoints
        .lock()
        .map(|e| e.iter().map(|(client, at)| (*client, *at)).collect())
        .unwrap_or_default();
    for (client, at) in clients {
        for _ in 0..LAST_WORDS {
            send_request(shared, config, client, at, 0).await;
        }
    }
}

/// Sends `peer` a request with what `config` says, and `flags`, to `at`.
/// Nothing waits for the answer.
async fn send_request(
    shared: &Shared,
    config: &ProbeConfig,
    peer: SiteId,
    at: SocketAddr,
    flags: u8,
) {
    let (Some(me), Some(keys)) = (&config.me, config.keys.get(&peer)) else {
        return;
    };
    let ask = own_request(
        shared.seq.fetch_add(1, Ordering::Relaxed),
        flags | config.own_flags(peer),
        config.announce_of(peer),
        &me.0,
        shared.nonce,
        config.ports,
    );
    if let Some(packet) = request_packet(&ask, RTT_SIZE, &keys.keys)
        && let Err(e) = shared.send_to(&packet, at).await
    {
        debug!("cannot send a request to {at}: {e}");
    }
}

/// Lost probes in a row after which a client also asks its server at the
/// other ports where it may be ([`ProbeConfig::elsewhere`]): one alone may
/// be a lost packet.
const ELSEWHERE_AFTER: u32 = 2;
/// Up to this many it asks there with every probe (a minute), then with
/// one in [`ELSEWHERE_STEP`]: a server that is off may stay so for long.
const ELSEWHERE_OFTEN: u32 = 12;
/// See [`ELSEWHERE_OFTEN`].
const ELSEWHERE_STEP: u32 = 6;

/// Whether a client asks its server elsewhere too after `lost` lost probes
/// in a row.
fn asks_elsewhere(lost: u32) -> bool {
    lost >= ELSEWHERE_AFTER && (lost <= ELSEWHERE_OFTEN || lost.is_multiple_of(ELSEWHERE_STEP))
}

/// Asks `peer` (the server of this site) at the other ports of `ip` where
/// it may be. What it answers there counts for nothing, but where it is, a
/// request of a client brings one of its own, with the ports it uses now
/// (see [`receive`], [`answer_former`]): this site follows them.
async fn ask_elsewhere(shared: &Shared, peer: SiteId, ip: IpAddr, flags: u8) {
    let config = {
        let config = shared.config.borrow();
        if !config.elsewhere.contains_key(&peer) {
            return;
        }
        config.clone()
    };
    for port in config.elsewhere.get(&peer).into_iter().flatten() {
        send_request(shared, &config, peer, SocketAddr::new(ip, *port), flags).await;
    }
}

/// Answers on at the former control ports this site had before this daemon
/// started: a client that was off finds it there. (Those of this run never
/// closed.)
async fn reopen_formers(
    formers: &mut Formers,
    current: &ProbeConfig,
    config: &watch::Receiver<ProbeConfig>,
    nonce: &watch::Sender<wire::Nonce>,
    seq: &Arc<AtomicU32>,
    answers: &Answers,
) {
    let port = current.bind.map(|b| b.port());
    for addr in current.former.iter().copied() {
        if formers.serves(addr) || Some(addr.port()) == port {
            continue;
        }
        match bind_socket(addr).await {
            Ok(socket) => {
                info!(
                    "Answering at the former control port {addr} again until every peer uses the new one"
                );
                formers.push(
                    addr,
                    tokio::spawn(answer_former(
                        Arc::new(socket),
                        config.clone(),
                        nonce.subscribe(),
                        seq.clone(),
                        answers.clone(),
                    )),
                );
            }
            Err(e) => debug!("cannot answer at the former control port {addr}: {e:#}"),
        }
    }
}

/// Closes the former sockets the configuration no longer keeps, and one at
/// the port to bind now (moved back), before that is bound.
async fn retire_formers(formers: &mut Formers, config: &ProbeConfig) {
    let port = config.bind.map(|b| b.port());
    let keep = |addr: SocketAddr| config.former.contains(&addr) && Some(addr.port()) != port;
    for addr in formers.retire(keep).await {
        info!("No longer answering at the former control port {addr}");
    }
}

/// How often a peer that still probes a former control port gets a request
/// with the ports in effect from there, at each of its addresses.
const FORMER_NUDGE: Duration = Duration::from_secs(2);
/// The addresses of peers a former socket keeps the last of those
/// requests for, at most (the oldest goes first).
const NUDGED_MAX: usize = 256;

/// Answers the probes that still arrive at a former control port, and sends
/// a peer that probes there a request back from it, with the ports in
/// effect: it follows them at once (a client behind NAT too, its flow leads
/// here). Nothing here counts as heard at the control port, nor proves
/// anything of its source: the answers count against `answers`.
async fn answer_former(
    socket: Arc<UdpSocket>,
    config: watch::Receiver<ProbeConfig>,
    nonce: watch::Receiver<wire::Nonce>,
    seq: Arc<AtomicU32>,
    answers: Answers,
) {
    let mut buf = vec![0u8; 65536];
    let mut nudged: HashMap<(SiteId, IpAddr), Instant> = HashMap::new();
    loop {
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                debug!("probe receive error at a former port: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let from = crate::net::canonical(from);
        let Some(packet) = buf.get(..n) else { continue };
        let nonce = *nonce.borrow();
        // A request answered here opened with the key of a peer: its
        // answer is no larger than it, and the request with the ports goes
        // once in a while. A hello proves nothing.
        let hello = matches!(wire::decode(packet), Some(wire::Probe::Hello(_)));
        let out = former_answer(&config.borrow(), packet, from, &nonce, &mut nudged, &seq);
        if out.is_empty() || (hello && !may_answer(&answers, from.ip())) {
            continue;
        }
        for answer in out {
            if let Err(e) = socket.send_to(&answer, from).await {
                debug!("cannot answer probe from {from} at a former port: {e}");
            }
        }
    }
}

/// What a former socket sends to `from` for `packet`: the answer to a
/// request, and (once in [`FORMER_NUDGE`] per peer and address, of
/// [`NUDGED_MAX`] addresses) a request with the ports in effect; the
/// answer to a hello. (A copy of a request from elsewhere keeps no
/// request from the peer.)
fn former_answer(
    cfg: &ProbeConfig,
    packet: &[u8],
    from: SocketAddr,
    nonce: &wire::Nonce,
    nudged: &mut HashMap<(SiteId, IpAddr), Instant>,
    seq: &AtomicU32,
) -> Vec<Vec<u8>> {
    let header = match wire::decode(packet) {
        Some(wire::Probe::Request(header)) => header,
        // A peer that does not know this site's identity yet still says
        // hello here: answered as at the control port (see `answer_hello`),
        // and nothing noted. What this site announces brings it to the
        // sync, and the network to the new port.
        Some(wire::Probe::Hello(hello)) => {
            let (Some(me), Some((peer, _))) = (&cfg.me, cfg.peer_at(from.ip())) else {
                return Vec::new();
            };
            // (Its own hello sent back gets no answer.)
            if me.0.id() == hello.sender {
                return Vec::new();
            }
            let reply = wire::hello_reply(&hello, &cfg.announce_of(peer), &me.0.id());
            return vec![reply];
        }
        _ => return Vec::new(),
    };
    let (Some(me), Some(peer)) = (&cfg.me, cfg.peer_with(header.sender)) else {
        return Vec::new();
    };
    let Some(keys) = cfg.keys.get(&peer).map(|k| &k.keys) else {
        return Vec::new();
    };
    let Some(request) = wire::open_request(packet, keys) else {
        return Vec::new();
    };
    let announce = cfg.announce_of(peer);
    // A client tunnel that runs direct stays so.
    let flags = if cfg.direct.get(&peer) == Some(&from.ip()) {
        wire::FLAG_DIRECT
    } else {
        0
    };
    let more = wire::reads_more(&request.nonce).then_some(cfg.more_for(peer));
    let reply = reply_packet(
        request.seq,
        request.len,
        &request.nonce,
        flags,
        more,
        nonce,
        &announce,
        &me.0.id(),
        keys,
    );
    let mut out: Vec<Vec<u8>> = reply.into_iter().collect();
    let now = Instant::now();
    let key = (peer, from.ip());
    let due = nudged
        .get(&key)
        .is_none_or(|at| now.duration_since(*at) >= FORMER_NUDGE);
    if due && cfg.ports.is_some() {
        if !nudged.contains_key(&key)
            && nudged.len() >= NUDGED_MAX
            && let Some(oldest) = nudged.iter().min_by_key(|(_, at)| **at).map(|(k, _)| *k)
        {
            nudged.remove(&oldest);
        }
        nudged.insert(key, now);
        let ask = own_request(
            seq.fetch_add(1, Ordering::Relaxed),
            cfg.own_flags(peer),
            announce,
            &me.0,
            *nonce,
            cfg.ports,
        );
        out.extend(request_packet(&ask, RTT_SIZE, keys));
    }
    out
}

/// A request of this site (`me`) to send.
fn own_request(
    seq: u32,
    flags: u8,
    announce: wire::Announce,
    me: &Identity,
    nonce: wire::Nonce,
    ports: Option<wire::Ports>,
) -> wire::Request {
    wire::Request {
        seq,
        len: 0,
        flags,
        announce,
        sender: me.id(),
        nonce,
        ports,
        wireguard: me.wireguard_public(),
        version: wanderlan_core::version_line().into(),
    }
}

/// A fresh random nonce for the encryption of one probe; `None` without
/// random bytes (the probe is not sent: never a nonce twice).
fn aead_nonce() -> Option<wire::AeadNonce> {
    crate::random::bytes()
        .map_err(|e| debug!("no probe sent: {e:#}"))
        .ok()
}

/// `request` encrypted, in a packet of `ip_size` bytes (over IPv4).
fn request_packet(request: &wire::Request, ip_size: u16, keys: &PairKeys) -> Option<Vec<u8>> {
    Some(wire::request(request, ip_size, keys, &aead_nonce()?))
}

/// The reply of `me` to the request `seq` of `len` bytes of the run with
/// the nonce `run`, encrypted; with `more` a second byte of flags (to a run
/// that reads it, [`wire::reads_more`]), and with the nonce `own` of this
/// run (to a run that reads that, [`wire::reads_run`]).
#[allow(clippy::too_many_arguments)]
fn reply_packet(
    seq: u32,
    len: usize,
    run: &wire::Nonce,
    flags: u8,
    more: Option<u8>,
    own: &wire::Nonce,
    announce: &wire::Announce,
    me: &SiteId,
    keys: &PairKeys,
) -> Option<Vec<u8>> {
    Some(wire::reply(
        seq,
        len,
        run,
        flags,
        more,
        wire::reads_run(run).then_some(own),
        announce,
        me,
        keys,
        &aead_nonce()?,
    ))
}

/// A socket on a free port, never on one of `avoid`: port 0 may well get
/// this site's tunnel port (both lie in the range of free ports), and a
/// tunnel could then not come up ("Address in use"). Of the family of
/// `local` (the address the probes listen on), over IPv6 at that address
/// where it is one (a server's).
async fn test_socket(avoid: &[u16], local: IpAddr) -> std::io::Result<UdpSocket> {
    let at = if local.is_ipv6() {
        local
    } else {
        crate::net::unspecified(local)
    };
    // The rejected ones stay open until the end, so the next is another.
    let mut rejected = Vec::new();
    for _ in 0..8 {
        let socket = UdpSocket::bind((at, 0)).await?;
        if !avoid.contains(&socket.local_addr()?.port()) {
            return Ok(socket);
        }
        rejected.push(socket);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AddrInUse,
        "no free port besides those of this site",
    ))
}

/// What may still be answered to what proves nothing of its source, at
/// every socket of the control port.
type Answers = Arc<Mutex<SourceLimits>>;

/// The limits of the answers ([`ANSWERS_PER_NETWORK`], [`ANSWERS_ALL`]).
fn answer_limits() -> Answers {
    Arc::new(Mutex::new(answers_at(ANSWERS_PER_NETWORK)))
}

/// Limits of answers with `rate` for one network of the source.
fn answers_at(rate: Rate) -> SourceLimits {
    SourceLimits::new(
        &[(Prefix::NETWORK, rate), (Prefix::SITE, rate)],
        Some(ANSWERS_ALL),
        ANSWER_SOURCES,
    )
}

/// Whether an answer to what proves nothing of `from` may go: takes one.
fn may_answer(answers: &Answers, from: IpAddr) -> bool {
    answers
        .lock()
        .is_ok_and(|mut a| a.take(from, Instant::now()))
}

/// The limits of the derivations of keys towards claimed identities.
fn derivation_limits() -> SourceLimits {
    SourceLimits::new(
        &[(Prefix::NETWORK, CLAIMED_PER_NETWORK)],
        Some(CLAIMED_ALL),
        CLAIMED_SOURCES,
    )
}

/// The nonce of a new run ([`random_nonce`]), marked as that of a run that
/// reads the second byte of flags of the replies ([`wire::reads_more`]) and
/// the run they say ([`wire::reads_run`]).
fn new_nonce() -> wire::Nonce {
    let mut nonce = random_nonce();
    wire::mark_run(&mut nonce);
    nonce
}

/// Random bytes for the nonce of a run. Without them some from the clock:
/// a fixed nonce would make the next run's requests copies of this one's.
/// (The marks of [`new_nonce`] take bytes 1 to 8, which the clock leaves as
/// they are for two years.)
fn random_nonce() -> wire::Nonce {
    crate::random::bytes::<{ wire::NONCE_LEN }>().unwrap_or_else(|e| {
        warn!("{e:#}; the probes of this run use a nonce from the clock");
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_be_bytes()
    })
}

async fn bind_socket(bind: SocketAddr) -> anyhow::Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind(bind)?;
    crate::sockopt::set_pmtudisc_probe(&socket)?;
    socket.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(socket)?)
}

/// What the task of a peer is for: a change starts it anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// Probes (a peer whose identity is known): where, with which key, and
    /// whether only where its requests come from (a passive client).
    Probe(SocketAddr, SiteId, bool),
    /// Hellos to a peer whose identity is not known (see [`hello_peer`]).
    Hello(SocketAddr),
}

/// Starts and stops the per-peer tasks to match the configured peers. A
/// peer with another address or identity gets a new task and starts over;
/// one whose identity is not known gets hellos only (no box joined as that
/// site yet, or the sites have not exchanged their claims: nothing could
/// prove that the answers are its), until it is known.
fn sync_probers(
    probers: &mut BTreeMap<SiteId, (Target, JoinHandle<()>)>,
    config: &ProbeConfig,
    shared: &Arc<Shared>,
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
) {
    let target = |name: &SiteId| {
        config.me.as_ref()?;
        let addr = *config.peers.get(name)?;
        Some(match config.keys.get(name) {
            Some(k) => Target::Probe(addr, k.id, config.passive.contains(name)),
            None => Target::Hello(addr),
        })
    };
    probers.retain(|name, (current, task)| {
        // A task that ended (it never should) is started again below.
        let keep = target(name) == Some(*current) && !task.is_finished();
        if !keep {
            task.abort();
            if let Ok(mut t) = table.write() {
                t.remove(name);
            }
        }
        keep
    });
    if let Ok(mut t) = table.write() {
        t.retain(|name, _| config.peers.contains_key(name));
    }
    // What was found out about a peer that is gone is forgotten: back, it
    // is tested anew (and told so) instead of keeping an old result.
    shared.forget_all_but(|name| config.peers.contains_key(name));
    // What the daemon changed itself (a test anew after another tunnel
    // port) is reported again when found.
    if let Ok(mut reported) = shared.reported.lock() {
        reported.retain(|peer, at| match &config.uplink {
            Some(u) if u.peer == *peer => at.is_some() == u.direct,
            _ => config.direct.get(peer).copied() == *at,
        });
    }
    for (name, addr) in &config.peers {
        if probers.contains_key(name) {
            continue;
        }
        let Some(current) = target(name) else {
            continue;
        };
        // Back after it left: until now it was answered as one that is gone,
        // and what it said of itself then (its ports, its WireGuard key) was
        // told to a daemon that keeps nothing of such a site. It is noted
        // as told all the same: forgotten, so that it is told again with
        // its next request.
        if let Ok(mut t) = table.write() {
            t.remove(name);
        }
        let (shared, table, events) = (shared.clone(), table.clone(), events.clone());
        let task = match current {
            Target::Probe(..) => tokio::spawn(probe_peer(shared, *name, *addr, table, events)),
            Target::Hello(to) => tokio::spawn(hello_peer(shared, *name, to, table, events)),
        };
        probers.insert(*name, (current, task));
    }
}

/// Receives requests (answered if they come from a peer) and replies
/// (handed to the waiting probe) at `socket`, one of `shared`.
async fn receive(
    shared: Arc<Shared>,
    socket: Arc<UdpSocket>,
    table: ProbeTable,
    events: mpsc::Sender<ProbeEvent>,
) {
    let mut buf = vec![0u8; 65536];
    // The peers whose probes of an older version were told, with the
    // version they said.
    let mut older: HashMap<SiteId, Option<String>> = HashMap::new();
    // The challenges out (they end with the receiver).
    let mut challenges: JoinSet<()> = JoinSet::new();
    loop {
        while challenges.try_join_next().is_some() {}
        let (n, from) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(e) => {
                debug!("probe receive error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let from = crate::net::canonical(from);
        let Some(packet) = buf.get(..n) else { continue };
        let header = match wire::decode(packet) {
            Some(wire::Probe::Request(header)) => header,
            // An answer counts for the peer probed, and only from where the
            // probe went (with its number), not for the peer at its source
            // address: a client at a new address answers its challenge
            // from there, and several clients behind one NAT share one.
            Some(wire::Probe::Reply(reply)) => {
                let Some(answered) = answer(&shared, &table, from, &reply, packet) else {
                    continue;
                };
                let peer = answered.peer;
                for event in answered.told {
                    tell(&events, &mut challenges, event);
                }
                // (What the request says before what the answer announces:
                // the network is fetched at the ports it names. And before
                // the next request, which may have overtaken it.)
                if let Some(asked) = answered.asked {
                    admit(&shared, &table, &events, &mut challenges, asked).await;
                }
                note_announce(&table, &events, peer, answered.announce);
                continue;
            }
            // A message of the table: from a peer whose identity is known,
            // to this run.
            Some(wire::Probe::Table(sender)) => {
                let (peer, keys) = {
                    let cfg = shared.config.borrow();
                    let peer = cfg.peer_with(sender);
                    (
                        peer,
                        peer.and_then(|p| cfg.keys.get(&p).map(|k| k.keys.clone())),
                    )
                };
                if let (Some(peer), Some(keys)) = (peer, keys)
                    && let Some(plain) = wire::open_table(packet, &shared.nonce, &keys)
                {
                    // (One of the send limits: the time counts.)
                    if crate::sendlimit::is_message(&plain) {
                        if let Some(limits) = &shared.limits {
                            let at = wanderlan_core::sys::limit::came_ns(socket.as_fd());
                            limits.take(peer, plain, at);
                        }
                    } else {
                        let _ = events.try_send(ProbeEvent::Table { peer, plain });
                    }
                }
                continue;
            }
            // The answer to a hello: for the hello that went there with its
            // number, never for an authenticated probe.
            Some(wire::Probe::HelloReply(hello)) => {
                let waiting = shared
                    .hellos
                    .lock()
                    .ok()
                    .and_then(|mut h| h.remove(&(from, hello.seq)));
                if let Some(tx) = waiting {
                    let _ = tx.send(hello);
                }
                continue;
            }
            Some(wire::Probe::Hello(hello)) => {
                answer_hello(&shared, &table, &events, from, &hello).await;
                continue;
            }
            // Of an older version: never answered, told once per peer.
            None => {
                if wire::older(packet) {
                    note_older(&shared, &table, &events, &mut older, from, packet);
                }
                continue;
            }
        };
        // A request of a peer whose identity is known names it by that
        // (several clients behind one NAT share an address, `keyed`); one of
        // a peer whose identity this site does not know yet by the address.
        let (peer, announce_self, passive, decodes, tables, more, me) = {
            let cfg = shared.config.borrow();
            let peer = cfg
                .peer_with(header.sender)
                .map(|n| (n, true, true))
                .or_else(|| cfg.peer_at(from.ip()).map(|(n, direct)| (n, direct, false)));
            let announce = peer
                .as_ref()
                .map_or(cfg.announce, |(n, ..)| cfg.announce_of(*n));
            let passive = peer.as_ref().is_some_and(|(n, ..)| cfg.passive.contains(n));
            let decodes = peer.as_ref().is_some_and(|(n, ..)| cfg.decodes.contains(n));
            let tables = peer.as_ref().is_some_and(|(n, ..)| cfg.tables.contains(n));
            let more = peer.as_ref().map_or(0, |(n, ..)| cfg.more_for(*n));
            (
                peer,
                announce,
                passive,
                decodes,
                tables,
                more,
                cfg.me.clone(),
            )
        };
        let Some((peer, direct, keyed)) = peer else {
            debug!("ignoring probe from {from}, not a peer");
            continue;
        };
        let Some(me) = me else { continue };
        let Some(keys) = request_keys(&shared, &me.0, peer, header.sender, from.ip()) else {
            continue;
        };
        // A request that does not open is answered too (the reply is
        // smaller than the request, and its requester cannot open it
        // either): it sees that this box has another key than it expects
        // here.
        let Some(request) = wire::open_request(packet, &keys) else {
            debug!("probe from {from} that does not open with the key of its sender");
            let reply = reply_packet(
                header.seq,
                header.len,
                &[0; wire::NONCE_LEN],
                wire::FLAG_UNVERIFIED,
                None,
                &shared.nonce,
                &announce_self,
                &me.0.id(),
                &keys,
            );
            if let Some(reply) = reply
                && shared.may_answer(from.ip())
                && let Err(e) = shared.send_to(&reply, from).await
            {
                debug!("cannot answer probe from {from}: {e}");
            }
            continue;
        };
        // (Only the peer with the key opens the reply that says it.) Every
        // answer carries the tag of this run.
        let mut flags = if decodes && keyed {
            wire::FLAG_DECODES
        } else {
            0
        } | if tables && keyed { wire::FLAG_TABLE } else { 0 }
            | wire::run_tag_flags(&shared.nonce);
        // The second byte of flags, to a run that reads it.
        let more = wire::reads_more(&request.nonce).then_some(if keyed { more } else { 0 });
        // A request carries nothing that tells a copy sent again from
        // elsewhere: of a client, what it says (its ports) counts only from
        // the address where it answered a challenge (or before one), and
        // its tunnel is tested only there.
        let endpoint = shared
            .endpoints
            .lock()
            .ok()
            .and_then(|e| e.get(&peer).copied())
            .filter(|_| passive);
        let confirmed = endpoint.is_some_and(|e| e.ip() == from.ip());
        let at_endpoint = !passive || endpoint.is_none() || confirmed;
        // And a copy of an old request changes nothing: what it says counts
        // only if it is newer than every one before it (see `Fresh`). The
        // answer is the same either way (the peer measures with it).
        let counts = direct && at_endpoint;
        // Of a peer whose identity is not known, found by the address alone
        // (anyone may send from there, with a key of its own), only what it
        // announces counts, as of a hello: not its ports, not where its
        // daemon is, not that it started again.
        if counts && !keyed {
            note_hello(&table, &events, peer, request.announce);
            note_request(&table, &events, peer, None);
        }
        let seen = (counts && keyed).then(|| shared.seen(peer, &request));
        let fresh = seen == Some(Seen::Fresh);
        // A client is told how its tunnel runs also in the answer to a copy
        // (without the flag it would go through NAT), but a copy gets no
        // test frame and reports nothing. Nor does a request from a former
        // control port of the client (the second lane): it brings the
        // ports, not the test. Nor one from where the client has not
        // answered a challenge yet (a copy may come from anywhere).
        if passive && at_endpoint {
            let reached = if fresh && lane(request.seq) == 0 && confirmed {
                serve_direct(&shared, &table, &events, peer, from, &request, &keys).await
            } else {
                reached_now(&shared, peer, from, &request).is_some()
            };
            if reached {
                flags |= wire::FLAG_DIRECT;
            }
        }
        let reply = reply_packet(
            request.seq,
            request.len,
            &request.nonce,
            flags,
            more,
            &shared.nonce,
            &announce_self,
            &me.0.id(),
            &keys,
        );
        // (The answer to a request that counts is not limited: a copy of
        // one never counts. Nor that to the identity that answered this
        // site's hello at the peer's address: no larger than the request,
        // and back there. Of a known peer more go than of anyone else: its
        // daemon may just have started.)
        let named = !keyed && shared.named(peer, request.sender);
        let may = |from| {
            if keyed {
                shared.may_answer_known(from)
            } else {
                shared.may_answer(from)
            }
        };
        if let Some(reply) = reply
            && (fresh || named || may(from.ip()))
            && let Err(e) = shared.send_to(&reply, from).await
        {
            debug!("cannot answer probe from {from}: {e}");
        }
        if fresh {
            take_request(&table, &events, peer, passive, from, &request);
        }
        // A client asks from where its NAT sends: the place to probe it,
        // once it answers a challenge there. And a request of another run
        // of a peer's daemon than the one that counts (it started again, or
        // this one did) counts once the peer says so.
        if keyed && (passive && endpoint != Some(from) || seen == Some(Seen::Unproven)) {
            let asked = Asked {
                peer,
                passive,
                from,
                len: n,
                request,
                keys,
                counted: fresh,
            };
            challenge_at(&shared, &mut challenges, asked);
        }
    }
}

/// What the `request` of `peer` from `from` says counts.
fn take_request(
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    peer: SiteId,
    passive: bool,
    from: SocketAddr,
    request: &wire::Request,
) {
    // (The ports first: the network is fetched there.)
    note_request(table, events, peer, Some(request));
    note_announce(table, events, peer, request.announce);
    if !passive && let Ok(mut t) = table.write() {
        t.entry(peer).or_default().control_at = Some(from);
    }
}

/// A verified request of `peer` that brings a challenge to where it came
/// from ([`challenge_at`]).
struct Asked {
    peer: SiteId,
    passive: bool,
    from: SocketAddr,
    /// Its bytes as they came.
    len: usize,
    request: wire::Request,
    keys: Arc<PairKeys>,
    /// What it says was taken already.
    counted: bool,
}

/// Challenges the peer of `asked` where that verified request came from,
/// with a probe no larger than it, unless a challenge is out there already
/// or the limits say no: [`CHALLENGES_PER_SOURCE`], and
/// [`CHALLENGES_PER_PEER`] where the address does not vouch for the peer
/// ([`Vouched`], [`Candidates`]).
fn challenge_at(shared: &Arc<Shared>, tasks: &mut JoinSet<()>, asked: Asked) {
    let (peer, at, trigger) = (asked.peer, asked.from, asked.len);
    let vouched = shared
        .config
        .borrow()
        .vouched
        .get(&peer)
        .copied()
        .unwrap_or_default();
    // Never larger than what came: none where the smallest request of this
    // site would be.
    let own = wire::REQUEST_MIN + wanderlan_core::version_line().len().min(wire::VERSION_MAX);
    if trigger < own {
        return;
    }
    let size = u16::try_from(trigger + usize::from(mtu::Family::of(at.ip()).ip_udp()))
        .unwrap_or(u16::MAX)
        .min(RTT_SIZE);
    let Ok(mut candidates) = shared.candidates.lock() else {
        return;
    };
    let waiting = candidates.entry(peer).or_default();
    if waiting.waits(at) {
        return;
    }
    {
        let Ok(mut limits) = shared.challenges.lock() else {
            return;
        };
        let now = Instant::now();
        let configured = shared.config.borrow().peers.get(&peer).copied();
        let vouches = vouched.contains(at.ip()) || configured.is_some_and(|c| c.ip() == at.ip());
        if !limits.by_source.allows(at.ip(), now) || !(vouches || limits.by_peer.has(&peer, now)) {
            return;
        }
        limits.by_source.take(at.ip(), now);
        if !vouches {
            limits.by_peer.take(peer, now);
        }
    }
    let task = tasks.spawn(challenge(shared.clone(), asked, size));
    if let Some((_, before)) = waiting.slot(at, vouched).replace((at, task)) {
        before.abort();
    }
}

/// The challenge for the request `asked`: a probe of `size` bytes (IP
/// packet), no larger than it, to where it came from. What follows once the
/// peer answers there: [`admit`].
async fn challenge(shared: Arc<Shared>, asked: Asked, size: u16) {
    let (peer, at) = (asked.peer, asked.from);
    let seq = shared.seq.fetch_add(1, Ordering::Relaxed);
    let timeout = RTT_TIMEOUT;
    let flags = shared.config.borrow().reached_flag(peer);
    probe_for(
        &shared,
        peer,
        at,
        size,
        timeout,
        flags,
        seq,
        false,
        Some(asked),
    )
    .await;
    if let Ok(mut c) = shared.candidates.lock()
        && let Some(waiting) = c.get_mut(&peer)
    {
        waiting.done(at);
    }
}

/// The peer answered the challenge for its request `asked`, so it is where
/// that came from: a passive one is probed there from now on, and its
/// tunnel is tested there ([`serve_direct`]). And its answer said the run of
/// its daemon: a request of that run counts now ([`Fresh`]).
async fn admit(
    shared: &Shared,
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    tasks: &mut JoinSet<()>,
    asked: Asked,
) {
    let (peer, at, request) = (asked.peer, asked.from, &asked.request);
    for event in shared.answered_for(peer, request.nonce).told(table, peer) {
        tell(events, tasks, event);
    }
    if asked.passive {
        let before = shared.endpoints.lock().map(|mut e| e.insert(peer, at));
        if before.ok().flatten() != Some(at) {
            info!("Client \"{}\" is at {at}", label(shared, peer));
            shared.placed.notify_waiters();
        }
        tell(events, tasks, ProbeEvent::Endpoint { peer, addr: at });
    }
    if !asked.counted {
        if shared.seen(peer, request) != Seen::Fresh {
            return;
        }
        take_request(table, events, peer, asked.passive, at, request);
    }
    if asked.passive && lane(request.seq) == 0 {
        serve_direct(shared, table, events, peer, at, request, &asked.keys).await;
    }
}

/// Tells the controller `event` in any case, as nothing says it again: a
/// full queue gets it once there is room (one of `tasks` waits for that).
fn tell(events: &mpsc::Sender<ProbeEvent>, tasks: &mut JoinSet<()>, event: ProbeEvent) {
    if let Err(e) = events.try_send(event) {
        let events = events.clone();
        tasks.spawn(async move {
            let _ = events.send(e.into_inner()).await;
        });
    }
}

/// A probe of an older version from `from` (in the clear, never answered):
/// tells which peer sends it, with the version its request says it runs
/// where the request carries a valid tag of the peer's key (once per peer
/// and version; a hello or a request of a version before says none, which
/// never takes the place of one told). Nothing while the authenticated
/// probes of the peer count ([`speaks_wlp4`]): anyone may send it from the
/// peer's address, or name its identity in it, or send an old one again.
fn note_older(
    shared: &Shared,
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    told: &mut HashMap<SiteId, Option<String>>,
    from: SocketAddr,
    packet: &[u8],
) {
    let (peer, keys) = {
        let cfg = shared.config.borrow();
        let claimed = wire::legacy::sender(packet);
        let by_key = claimed.and_then(|id| cfg.peer_with(id));
        let Some(peer) = by_key.or_else(|| cfg.peer_at(from.ip()).map(|(n, _)| n)) else {
            return;
        };
        let keys = cfg
            .keys
            .get(&peer)
            .filter(|k| Some(k.id) == claimed)
            .map(|k| k.keys.clone());
        (peer, keys)
    };
    if speaks_wlp4(table, peer, Instant::now()) {
        debug!(
            "a probe of an older version from {from} for \"{}\", whose authenticated probes count; ignored",
            label(shared, peer)
        );
        return;
    }
    let version = keys.and_then(|k| wire::legacy::version(packet, &k));
    match (told.get(&peer), &version) {
        (Some(before), now) if before == now => return,
        (Some(Some(_)), None) => return,
        _ => {}
    }
    debug!(
        "\"{}\" ({from}) sends control probes of an older version, in the clear",
        label(shared, peer)
    );
    let event = ProbeEvent::Older {
        peer,
        version: version.clone(),
    };
    if events.try_send(event).is_ok() {
        told.insert(peer, version);
    }
}

/// Whether the authenticated probes of `peer` say what it runs at `now`:
/// one of its answers or requests counted within [`WLP4_COUNTS`].
fn speaks_wlp4(table: &ProbeTable, peer: SiteId, now: Instant) -> bool {
    let Ok(t) = table.read() else {
        return false;
    };
    let recent = |at: Option<Instant>| at.is_some_and(|at| now.duration_since(at) < WLP4_COUNTS);
    t.get(&peer)
        .is_some_and(|p| p.signs && (recent(p.last_reply_at) || recent(p.requested_at)))
}

/// Answers a hello from the address of a peer (or of a former one that is
/// still answered) with this site's identity and what it announces to that
/// peer. The hello proves nothing: of a direct peer whose identity this
/// site does not know, what it announces counts (it starts the sync, which
/// proves the keys), and that it probes this control port; of a peer whose
/// identity is known, nothing.
async fn answer_hello(
    shared: &Shared,
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    from: SocketAddr,
    hello: &wire::Hello,
) {
    let (peer, direct, keyed, announce, me) = {
        let cfg = shared.config.borrow();
        let Some((peer, direct)) = cfg.peer_at(from.ip()) else {
            debug!("ignoring hello from {from}, not a peer");
            return;
        };
        let keyed = cfg.keys.contains_key(&peer);
        (peer, direct, keyed, cfg.announce_of(peer), cfg.me.clone())
    };
    // Without an identity this site has nothing to say; its own hello sent
    // back gets no answer.
    let Some(me) = me.filter(|m| m.0.id() != hello.sender) else {
        return;
    };
    if direct && !keyed {
        note_hello(table, events, peer, hello.announce);
        note_request(table, events, peer, None);
    }
    if !shared.may_answer(from.ip()) {
        return;
    }
    let reply = wire::hello_reply(hello, &announce, &me.0.id());
    if let Err(e) = shared.send_to(&reply, from).await {
        debug!("cannot answer hello from {from}: {e}");
    }
}

/// What a valid answer to a probe brings.
struct Answered {
    /// The peer probed.
    peer: SiteId,
    announce: wire::Announce,
    /// What the controller hears of the run that answered.
    told: Vec<ProbeEvent>,
    /// The request it was challenged for.
    asked: Option<Asked>,
}

/// Hands the reply with `header` (as received in `packet` from `from`) to
/// the probe waiting for it if it proves the peer's identity (it opens
/// with the keys of the peer, for this run and that peer); otherwise the
/// probe notes it and waits on. A valid one says the run of the peer's
/// daemon, whatever asked it ([`Fresh::heard`]).
fn answer(
    shared: &Shared,
    table: &ProbeTable,
    from: SocketAddr,
    header: &wire::ReplyHeader,
    packet: &[u8],
) -> Option<Answered> {
    let (waiter, reply) = {
        let mut pending = shared.pending.lock().ok()?;
        let key = (from, header.seq);
        let waiter = pending.get(&key)?;
        let reply = wire::open_reply(packet, &shared.nonce, &waiter.id, &waiter.keys)
            .filter(|r| r.flags & wire::FLAG_UNVERIFIED == 0);
        let Some(reply) = reply else {
            waiter.wrong.store(true, Ordering::Relaxed);
            return None;
        };
        (pending.remove(&key)?, reply)
    };
    let peer = waiter.peer;
    // (Before the probe goes on: it looks for a start.)
    let heard = Said::of(&reply).map(|said| shared.heard(peer, said, waiter.left_at));
    let told = heard.unwrap_or_default().told(table, peer).collect();
    let _ = waiter.tx.send(Answer {
        received: reply.received,
        flags: reply.flags,
        more: reply.more,
        nth: shared.answered.fetch_add(1, Ordering::Relaxed),
    });
    Some(Answered {
        peer,
        announce: reply.announce,
        told,
        asked: waiter.asked,
    })
}

/// Notes that a request of `peer` arrived at the control port, and of a
/// verified `request` that counts the ports it says it uses, the version it
/// says it runs and the key of its WireGuard device (a change is told to
/// the controller, kept as known only once told, so a full queue gets it
/// with the next request), its offer of WireGuard lanes (told the same
/// way), and whether it says it has no WireGuard (read with the status).
fn note_request(
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    peer: SiteId,
    request: Option<&wire::Request>,
) {
    let Ok(mut t) = table.write() else { return };
    let entry = t.entry(peer).or_default();
    entry.requested_at = Some(Instant::now());
    let Some(request) = request else { return };
    if let Some(ports) = request.ports
        && entry.ports != Some(ports)
        && events.try_send(ProbeEvent::Ports { peer, ports }).is_ok()
    {
        entry.ports = Some(ports);
    }
    let version = &request.version;
    if entry.version.as_ref() != Some(version)
        && events
            .try_send(ProbeEvent::Version {
                peer,
                version: version.clone(),
            })
            .is_ok()
    {
        entry.version = Some(version.clone());
    }
    let lanes = wire::lane_offer(request.flags);
    if entry.lanes != lanes
        && events
            .try_send(ProbeEvent::Lanes { peer, offer: lanes })
            .is_ok()
    {
        entry.lanes = lanes;
    }
    let key = request.wireguard;
    if entry.wireguard != Some(key)
        && events
            .try_send(ProbeEvent::WireguardKey { peer, key })
            .is_ok()
    {
        entry.wireguard = Some(key);
    }
    entry.no_wireguard = request.flags & wire::FLAG_NO_WIREGUARD != 0;
}

/// A verified request of a client of this site: sends the test frame it
/// asks for and follows what it says about the last one. Returns whether
/// the tunnel to it runs direct now: the client says that the test frame
/// sent to the address the request comes from reached it.
async fn serve_direct(
    shared: &Shared,
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    peer: SiteId,
    from: SocketAddr,
    request: &wire::Request,
    keys: &PairKeys,
) -> bool {
    let (test, running, pinned) = {
        let cfg = shared.config.borrow();
        (
            cfg.tests.get(&peer).copied(),
            cfg.direct.get(&peer).copied(),
            cfg.nat.contains(&peer),
        )
    };
    // Set to run through NAT here: no test frame (no VNI to send it in).
    let test = test.filter(|_| !pinned);
    let (vni, port) = (test.map(|(v, _)| v), test.map_or(0, |(_, p)| p));
    let now = Instant::now();
    let (packet, before, tested) = {
        let Ok(mut tests) = shared.tests.lock() else {
            return false;
        };
        // (What the client says is about the test before this request, never
        // about the one it asks for.)
        let before = tests.get(&peer).map(|(ip, ..)| *ip);
        // One test per gap and run of the client (a restarted client is
        // tested at once).
        let recent = tests.get(&peer).is_some_and(|(_, at, nonce)| {
            *nonce == request.nonce && now.duration_since(*at) < TEST_MIN_GAP
        });
        let packet = match vni {
            Some(vni) if request.flags & wire::FLAG_TEST_ME != 0 && port != 0 && !recent => {
                tests.insert(peer, (from.ip(), now, request.nonce));
                Some(nat::direct_test_packet(
                    vni,
                    keys,
                    &request.nonce,
                    request.seq,
                ))
            }
            _ => None,
        };
        (packet, before, tests.contains_key(&peer))
    };
    let to = SocketAddr::new(from.ip(), port);
    let test_socket = shared
        .second_for(to)
        .map_or_else(|| shared.test_socket.clone(), |s| s.test);
    if let (Some(packet), Some(socket)) = (packet, test_socket) {
        match socket.send_to(&packet, to).await {
            Ok(_) => debug!(
                "test frame for client \"{}\" sent to {to}",
                label(shared, peer)
            ),
            Err(e) => debug!(
                "cannot send the test frame for client \"{}\" to {to}: {e}",
                label(shared, peer)
            ),
        }
    }
    let at = reached_at(request, from, before, running, pinned);
    if let Ok(mut t) = table.write() {
        t.entry(peer).or_default().direct_test = Some(DirectTest {
            tested: tested || running.is_some(),
            reached: at.is_some(),
            next: None,
        });
    }
    if at != running {
        report_direct(shared, events, peer, at);
    }
    at.is_some()
}

/// Where the tunnel to a client runs direct by its request from `from`: at
/// that address if the client says that the last test frame reached it,
/// and that went there (`tested`). What runs direct (`running`) stays so
/// while the client still says that it is reached from the same address
/// (after a restart of this daemon too). Nowhere where the tunnel is set to
/// run through NAT here (`pinned`), whatever the client says.
fn reached_at(
    request: &wire::Request,
    from: SocketAddr,
    tested: Option<IpAddr>,
    running: Option<IpAddr>,
    pinned: bool,
) -> Option<IpAddr> {
    let ip = from.ip();
    let claimed = request.flags & wire::FLAG_REACHED != 0;
    (!pinned && claimed && (tested == Some(ip) || running == Some(ip))).then_some(ip)
}

/// [`reached_at`] with what is known now, for a request that is not fresh:
/// no test frame, nothing noted or reported.
fn reached_now(
    shared: &Shared,
    peer: SiteId,
    from: SocketAddr,
    request: &wire::Request,
) -> Option<IpAddr> {
    let (running, pinned) = {
        let cfg = shared.config.borrow();
        (cfg.direct.get(&peer).copied(), cfg.nat.contains(&peer))
    };
    let tested = shared
        .tests
        .lock()
        .ok()
        .and_then(|t| t.get(&peer).map(|(ip, ..)| *ip));
    reached_at(request, from, tested, running, pinned)
}

/// Tells the controller how a client tunnel runs now (once per change; a
/// full queue is tried again with the next probe).
fn report_direct(
    shared: &Shared,
    events: &mpsc::Sender<ProbeEvent>,
    peer: SiteId,
    at: Option<IpAddr>,
) {
    let Ok(mut reported) = shared.reported.lock() else {
        return;
    };
    if reported.get(&peer) == Some(&at) {
        return;
    }
    let event = ProbeEvent::Direct { peer, at };
    if events.try_send(event).is_ok() {
        reported.insert(peer, at);
    }
}

/// The keys to check and answer a request from `from` of `peer` that
/// claims the identity `sender`: the keys of its known identity, or (if
/// this site does not know it yet) those of the claimed one, where they
/// may be derived ([`Shared::claimed_keys`]). `None` if the claim
/// contradicts the known identity.
fn request_keys(
    shared: &Shared,
    me: &Identity,
    peer: SiteId,
    sender: SiteId,
    from: IpAddr,
) -> Option<Arc<PairKeys>> {
    let known = shared.config.borrow().keys.get(&peer).cloned();
    match known {
        Some(k) if k.id == sender => Some(k.keys),
        Some(k) => {
            debug!(
                "a probe from the address of \"{}\" claims identity {}, not {}",
                label(shared, peer),
                sender.fingerprint(),
                k.id.fingerprint()
            );
            None
        }
        None => shared.claimed_keys(me, sender, from, shared.named(peer, sender)),
    }
}

/// Notes what a peer announced in an authenticated probe that counted (and
/// so that it signs its changes); a change is told to the controller unless
/// its queue is full (the table holds it, the controller looks every
/// second): the answers to the probes never wait for the controller.
fn note_announce(
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    peer: SiteId,
    announce: wire::Announce,
) {
    note_announced(table, events, peer, announce, true);
}

/// Notes what a peer whose identity this site does not know announced in a
/// hello or in the answer to one: like [`note_announce`], but nothing about
/// the peer (a hello proves nothing, not that it signs).
fn note_hello(
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    peer: SiteId,
    announce: wire::Announce,
) {
    note_announced(table, events, peer, announce, false);
}

/// [`note_announce`] (`authenticated`) or [`note_hello`].
fn note_announced(
    table: &ProbeTable,
    events: &mpsc::Sender<ProbeEvent>,
    peer: SiteId,
    announce: wire::Announce,
    authenticated: bool,
) {
    let changed = match table.write() {
        Ok(mut t) => {
            let entry = t.entry(peer).or_default();
            let changed = entry.announce != Some(announce);
            entry.announce = Some(announce);
            entry.announced_at = Some(Instant::now());
            entry.signs |= authenticated;
            changed
        }
        Err(_) => false,
    };
    if changed {
        let _ = events.try_send(ProbeEvent::Announce { peer, announce });
    }
}

/// The outcome of one probe.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Outcome {
    /// The complete probe arrived and the answer is valid (with its flags
    /// and its second byte of flags, 0 where it has none).
    Answered(Duration, u8, u8),
    /// An answer came, but not from the box with the peer's key.
    WrongKey,
    /// No (complete) answer.
    Lost,
    /// Not sent: larger than this box's interface towards the peer (the
    /// kernel refuses it with DF), which says nothing about the way.
    Refused,
}

impl Outcome {
    fn rtt(self) -> Option<Duration> {
        match self {
            Self::Answered(rtt, _, _) => Some(rtt),
            Self::WrongKey | Self::Lost | Self::Refused => None,
        }
    }
}

/// Sends one probe of `size` bytes (IP packet) to `name` and waits for the
/// reply (nothing is sent to a peer whose identity is not known: lost).
async fn probe_once(
    shared: &Shared,
    name: SiteId,
    peer: SocketAddr,
    size: u16,
    timeout: Duration,
) -> Outcome {
    let seq = shared.seq.fetch_add(1, Ordering::Relaxed);
    let flags = shared.config.borrow().reached_flag(name);
    probe_seq(shared, name, peer, size, timeout, flags, seq, false).await
}

/// [`probe_once`] with the flags and the sequence number of the request;
/// `fragmented`: sent without DF (see [`send_fragmented`]).
#[allow(clippy::too_many_arguments)]
async fn probe_seq(
    shared: &Shared,
    name: SiteId,
    peer: SocketAddr,
    size: u16,
    timeout: Duration,
    flags: u8,
    seq: u32,
    fragmented: bool,
) -> Outcome {
    probe_for(
        shared, name, peer, size, timeout, flags, seq, fragmented, None,
    )
    .await
}

/// [`probe_seq`]; with `asked` the challenge for that request.
#[allow(clippy::too_many_arguments)]
async fn probe_for(
    shared: &Shared,
    name: SiteId,
    peer: SocketAddr,
    size: u16,
    timeout: Duration,
    flags: u8,
    seq: u32,
    fragmented: bool,
    asked: Option<Asked>,
) -> Outcome {
    probe_nth(
        shared, name, peer, size, timeout, flags, seq, fragmented, asked,
    )
    .await
    .0
}

/// [`probe_for`], and the number of the answer it got ([`Answer::nth`]).
#[allow(clippy::too_many_arguments)]
async fn probe_nth(
    shared: &Shared,
    name: SiteId,
    peer: SocketAddr,
    size: u16,
    timeout: Duration,
    flags: u8,
    seq: u32,
    fragmented: bool,
    asked: Option<Asked>,
) -> (Outcome, Option<u64>) {
    let (announce, me, keys, ports, own_flags) = {
        let cfg = shared.config.borrow();
        (
            cfg.announce_of(name),
            cfg.me.clone(),
            cfg.keys.get(&name).cloned(),
            cfg.ports,
            cfg.own_flags(name),
        )
    };
    let (Some(me), Some(PeerKeys { id, keys })) = (me, keys) else {
        return (Outcome::Lost, None);
    };
    // Encoded by the size of the packet over IPv4 (the payload is the same).
    let wire_size = mtu::Family::of(peer.ip()).as_v4_size(size);
    let request = own_request(seq, flags | own_flags, announce, &me.0, shared.nonce, ports);
    let Some(packet) = request_packet(&request, wire_size, &keys) else {
        return (Outcome::Lost, None);
    };
    let (tx, rx) = oneshot::channel();
    let key = (peer, seq);
    let wrong = Arc::new(AtomicBool::new(false));
    if let Ok(mut p) = shared.pending.lock() {
        p.insert(
            key,
            Waiter {
                tx,
                left_at: Instant::now(),
                peer: name,
                keys,
                id,
                wrong: wrong.clone(),
                asked,
            },
        );
    }
    // Removed again also when the prober is aborted while waiting.
    let _pending = PendingGuard { shared, key };
    let start = Instant::now();
    let sent = if fragmented {
        send_fragmented(shared, &packet, peer).await
    } else if size > RTT_SIZE {
        // A probe of the path MTU: never while the socket sends without DF.
        let _df = shared.df.lock().await;
        shared.send_to(&packet, peer).await
    } else {
        shared.send_to(&packet, peer).await
    };
    let nothing = |outcome| (outcome, None);
    match sent {
        // Larger than the local interface MTU.
        Err(e) if e.raw_os_error() == Some(libc::EMSGSIZE) => nothing(Outcome::Refused),
        Err(_) => nothing(Outcome::Lost),
        Ok(_) => match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(answer)) if usize::from(answer.received) == packet.len() => (
                Outcome::Answered(start.elapsed(), answer.flags, answer.more),
                Some(answer.nth),
            ),
            _ if wrong.load(Ordering::Relaxed) => nothing(Outcome::WrongKey),
            _ => nothing(Outcome::Lost),
        },
    }
}

/// Sends `packet` without DF: the kernel fragments it like the tunnel
/// packets (the VXLAN interfaces send without DF). Then DF again; no probe
/// of the path MTU leaves meanwhile.
async fn send_fragmented(
    shared: &Shared,
    packet: &[u8],
    peer: SocketAddr,
) -> std::io::Result<usize> {
    let _df = shared.df.lock().await;
    let socket = shared.socket_to(peer);
    let _without = WithoutDf::set(&socket)?;
    socket.send_to(packet, peer).await
}

/// A socket that sends without DF while this lives: DF again when it ends,
/// however it ends (also when the prober is aborted while the socket
/// waits to send).
struct WithoutDf<'a>(&'a UdpSocket);

impl<'a> WithoutDf<'a> {
    fn set(socket: &'a UdpSocket) -> std::io::Result<Self> {
        crate::sockopt::set_pmtudisc(socket, libc::IP_PMTUDISC_DONT)?;
        Ok(Self(socket))
    }
}

impl Drop for WithoutDf<'_> {
    fn drop(&mut self) {
        if let Err(e) = crate::sockopt::set_pmtudisc_probe(self.0) {
            warn!("The control probes cannot set DF again: {e}");
        }
    }
}

/// Removes a waiting probe or hello when the wait ends, however it ends
/// (each has a sequence number of its own).
struct PendingGuard<'a> {
    shared: &'a Shared,
    key: PendingKey,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut p) = self.shared.pending.lock() {
            p.remove(&self.key);
        }
        if let Ok(mut h) = self.shared.hellos.lock() {
            h.remove(&self.key);
        }
    }
}

/// Hellos to a peer whose identity this site does not know yet (a site
/// written by hand with its name), one every [`RTT_INTERVAL`] at `to`: what
/// the answer announces counts (it starts the sync, which proves the keys
/// and brings the claims of the identities); the identity the peer claims
/// in it is only told. Nothing more: no reachability, no round trip, no
/// path MTU, no identity confirmed (its tunnel needs the keys anyway).
async fn hello_peer(
    shared: Arc<Shared>,
    name: SiteId,
    to: SocketAddr,
    table: ProbeTable,
    events: mpsc::Sender<ProbeEvent>,
) {
    let mut claimed: Option<SiteId> = None;
    loop {
        let sent = Instant::now();
        if let Some(answer) = hello_once(&shared, name, to, RTT_TIMEOUT).await {
            if claimed != Some(answer.sender) {
                claimed = Some(answer.sender);
                info!(
                    "\"{}\" ({to}) answers as identity {}, which this site takes with the network (sync) only",
                    label(&shared, name),
                    answer.sender.fingerprint()
                );
            }
            // Its identity may have become known meanwhile: then only its
            // authenticated probes count.
            if !shared.config.borrow().keys.contains_key(&name) {
                note_hello(&table, &events, name, answer.announce);
            }
        }
        tokio::time::sleep(RTT_INTERVAL.saturating_sub(sent.elapsed())).await;
    }
}

/// Sends one hello to `name` at `to` and waits for its answer from there
/// (`None`: none came in time, or this box has no identity).
async fn hello_once(
    shared: &Shared,
    name: SiteId,
    to: SocketAddr,
    timeout: Duration,
) -> Option<wire::Hello> {
    let (announce, me) = {
        let cfg = shared.config.borrow();
        (cfg.announce_of(name), cfg.me.clone())
    };
    let me = me?;
    let seq = shared.seq.fetch_add(1, Ordering::Relaxed);
    let packet = wire::hello(seq, &announce, &me.0.id());
    let (tx, rx) = oneshot::channel();
    let key = (to, seq);
    if let Ok(mut h) = shared.hellos.lock() {
        h.insert(key, tx);
    }
    // Removed again also when the task is aborted while waiting.
    let _pending = PendingGuard { shared, key };
    shared.send_to(&packet, to).await.ok()?;
    let answer = tokio::time::timeout(timeout, rx).await.ok()?.ok()?;
    // (The box there got the hello: see `Shared::named`.)
    if let Ok(mut named) = shared.named.lock() {
        named.insert(name, answer.sender);
    }
    Some(answer)
}

/// Probing loop for one peer: reachability every few seconds, path MTU when
/// due (at start, periodically and whenever the peer becomes reachable). The
/// first answer tells the size the tunnel begins with ([`first_size`]) before
/// it confirms the peer.
async fn probe_peer(
    shared: Arc<Shared>,
    name: SiteId,
    to: SocketAddr,
    table: ProbeTable,
    events: mpsc::Sender<ProbeEvent>,
) {
    let addr = to.ip();
    let passive = shared.config.borrow().passive.contains(&name);
    // A passive peer is probed only where it was confirmed.
    let mut place = if passive {
        shared
            .endpoints
            .lock()
            .ok()
            .and_then(|e| e.get(&name).copied())
    } else {
        Some(to)
    };
    let mut next_mtu: Option<Instant> = Some(Instant::now());
    let mut last_pmtu: Option<u16> = None;
    // What the first contact found: the first measurement starts there.
    let mut first: Option<u16> = None;
    // The next measurement starts from scratch (asked for), not at the
    // last result.
    let mut from_scratch = false;
    // Whether fragmented packets reach the peer, as last reported.
    let mut last_lost: Option<bool> = None;
    // Up to which size the packets keep their order.
    let mut order = order::Order::default();
    // The last good measurement, and the interval it was made for.
    let mut measured_at: Option<Instant> = None;
    // The pause before the next measurement of a path that takes less
    // than this box sends (see `mtu_wait`).
    let mut recheck: Option<Duration> = None;
    // The starts of the peer's daemon seen (see `PeerProbe::starts`).
    let mut starts = peer_starts(&table, name);
    // What the peer takes through the tunnel to it, as its last valid answer
    // said (and told as `ProbeEvent::Takes`); `None` before the first one,
    // which is told either way (a loop that starts again does not know what
    // the one before told).
    let mut takes: Option<Takes> = None;
    // Whether it reads notes on the lanes (`ProbeEvent::LaneNotes`).
    let mut lane_notes: Option<bool> = None;
    // Its identity as this loop told it (`ProbeEvent::Identity`).
    let mut identity: Option<PeerIdentity> = None;
    let mut every = shared.config.borrow().mtu_interval;
    let mut generation = shared.config.borrow().generation;
    // At a client, towards its uplink: the test of the tunnel, and the own
    // tunnel port it tests.
    let mut test: Option<UplinkTest> = None;
    let mut test_port: Option<u16> = None;
    let mut lost_in_row = 0u32;
    loop {
        let (current, wake) = {
            let cfg = shared.config.borrow();
            (cfg.generation, wake_key(&cfg, name))
        };
        if current != generation {
            generation = current;
            next_mtu = Some(Instant::now());
            from_scratch = true;
            order.again();
        }
        // The peer's daemon started again: measured again at once (what
        // was measured while it restarted may be too little), from the last
        // result.
        let now_starts = peer_starts(&table, name);
        if now_starts != starts {
            starts = now_starts;
            next_mtu = Some(Instant::now());
            recheck = None;
            // Nothing compressed to it, nor split between the boxes, until its
            // new run says it takes that (it may run an older version now).
            if takes.take().is_some_and(|t| t != Takes::default()) {
                let takes = Takes::default();
                let _ = events.send(ProbeEvent::Takes { peer: name, takes }).await;
            }
            // (Told anew with the first answer of the new run.)
            lane_notes = None;
        }
        // Another interval counts from the last measurement; measured at
        // once when the measurement starts (no fixed MSS any more).
        if wake.1 != every {
            next_mtu = match (every, wake.1, measured_at) {
                (Some(_), Some(every), Some(at)) => at.checked_add(every),
                _ => Some(Instant::now()),
            };
            every = wake.1;
        }
        // Where it answered a challenge last (see `challenge`): measured
        // again there.
        // (Before it is read: a place that comes right after wakes it.)
        let placed = shared.placed.notified();
        if passive {
            let at = shared
                .endpoints
                .lock()
                .ok()
                .and_then(|e| e.get(&name).copied());
            if at.is_some() && at != place {
                next_mtu = Some(Instant::now());
            }
            place = at;
        }
        let Some(target) = place else {
            // Not contacted yet: nothing is sent to it.
            tokio::select! {
                () = placed => {}
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            continue;
        };
        let uplink = shared
            .config
            .borrow()
            .uplink
            .clone()
            .filter(|u| u.peer == name);
        // Set to run through NAT here: no test, no claim to be reached;
        // what was found is forgotten (set back, it is tested anew).
        let uplink = match uplink {
            Some(u) if u.nat => {
                if test.take().is_some()
                    && let Ok(mut table) = table.write()
                {
                    table.entry(name).or_default().direct_test = None;
                }
                None
            }
            other => other,
        };
        match (&uplink, test.as_mut()) {
            (Some(u), None) => {
                // A server of a version before that had the requests of the
                // run before this one (this daemon just started again) may
                // take this run's only once that one has been quiet for
                // NONCE_SWITCH (see `Fresh`): no test frame comes before,
                // and a test without one waits long for the next.
                let taken = shared.began + NONCE_SWITCH + Duration::from_secs(1);
                let mut t = UplinkTest::new(u.direct);
                t.next = t.next.max(taken);
                test = Some(t);
            }
            // Another tunnel port of this site: what was found holds no more.
            (Some(u), Some(t)) if test_port != Some(u.port) => t.restart(Instant::now()),
            (None, Some(_)) => test = None,
            _ => {}
        }
        test_port = uplink.as_ref().map(|u| u.port);
        let seq = shared.seq.fetch_add(1, Ordering::Relaxed);
        let mut flags = test.as_ref().map_or(0, UplinkTest::flags);
        let mut tap = None;
        if let (Some(u), Some(t)) = (&uplink, test.as_mut())
            && Instant::now() >= t.next
        {
            match open_test_tap(&shared, name, &u.interface, seq) {
                Ok(wait) => {
                    flags |= wire::FLAG_TEST_ME;
                    tap = Some(wait);
                }
                Err(why) => t.untestable(why, Instant::now()),
            }
        }
        let outcome = probe_seq(
            &shared,
            name,
            target,
            RTT_SIZE,
            RTT_TIMEOUT,
            flags,
            seq,
            false,
        )
        .await;
        if let (Some(u), Some(t)) = (&uplink, test.as_mut()) {
            let seen = match tap {
                Some(wait) => Some(wait.await.unwrap_or(false)),
                None => None,
            };
            let now = Instant::now();
            // A test frame not seen says nothing if the server did not
            // answer: it may not have got the request (the line was down).
            let seen = match seen {
                Some(false) if !matches!(outcome, Outcome::Answered(..)) => {
                    t.untestable(format!("\"{}\" did not answer", label(&shared, name)), now);
                    None
                }
                seen => seen,
            };
            let reached = seen == Some(true);
            if let Some(seen) = seen {
                match t.result(seen, now) {
                    Some(true) => info!(
                        "\"{}\" reaches this site directly (its test frame came through the tunnel port)",
                        label(&shared, name)
                    ),
                    Some(false) => info!(
                        "\"{}\" no longer reaches this site directly; next test in {} min",
                        label(&shared, name),
                        t.pause.as_secs() / 60
                    ),
                    None => {}
                }
            }
            if let Outcome::Answered(_, reply_flags, _) = outcome {
                t.answer(reply_flags, reached, now);
            }
            if let Ok(mut table) = table.write() {
                table.entry(name).or_default().direct_test = Some(t.status());
            }
            let at = t.direct().then_some(addr);
            if at.is_some() != u.direct {
                report_direct(&shared, &events, name, at);
            }
        }
        // An answer of a new run of the peer's daemon (see `Fresh`):
        // measured again, and what it takes is what this answer says.
        let now_starts = peer_starts(&table, name);
        if matches!(outcome, Outcome::Answered(..)) && now_starts != starts {
            starts = now_starts;
            next_mtu = Some(Instant::now());
            recheck = None;
            takes = None;
            lane_notes = None;
        }
        // Every valid answer says what the peer takes (a lost one changes
        // nothing).
        if let Outcome::Answered(_, reply_flags, reply_more) = outcome {
            let now = Takes::of(reply_flags, reply_more);
            if takes != Some(now) {
                takes = Some(now);
                let takes = now;
                let _ = events.send(ProbeEvent::Takes { peer: name, takes }).await;
            }
            let now = reply_more & wire::MORE_LANES != 0;
            if lane_notes != Some(now) {
                lane_notes = Some(now);
                let _ = events
                    .send(ProbeEvent::LaneNotes {
                        peer: name,
                        reads: now,
                    })
                    .await;
            }
        }
        let flags = test.as_ref().map_or(0, UplinkTest::flags);
        let rtt = outcome.rtt();
        lost_in_row = if rtt.is_some() { 0 } else { lost_in_row + 1 };
        if asks_elsewhere(lost_in_row) {
            ask_elsewhere(&shared, name, target.ip(), flags).await;
        }
        // A client that does not answer at its last mapping any more is
        // probed again only once it came back (a new verified request).
        if passive && lost_in_row >= LOST_LIMIT {
            place = None;
            lost_in_row = 0;
            shared.lost_place(name);
        }
        let became_reachable = update_reachability(&table, name, &label(&shared, name), rtt);
        // For the graphs (kept apart from the table, which is copied often).
        if let Ok(mut h) = shared.history.write() {
            #[allow(clippy::cast_possible_truncation)]
            h.record_rtt(
                name,
                crate::history::now_ms(),
                rtt.map(|r| (r.as_secs_f64() * 1000.0) as f32),
            );
        }
        if became_reachable {
            info!("Peer \"{}\" ({addr}) is reachable", label(&shared, name));
            next_mtu = Some(Instant::now());
            recheck = None;
        }
        let mtu_interval = shared.config.borrow().mtu_interval;
        let keyed = shared.config.borrow().keys.contains_key(&name);
        if let Some(state) = identity_change(&table, name, keyed, outcome, &mut identity) {
            // Before the controller hears it and builds the tunnel: the
            // size the tunnel begins with. A connection keeps the MSS it
            // opened with, so one that opens at once needs the right one.
            if let (PeerIdentity::Confirmed, Some(rtt), Some(_)) = (state, rtt, mtu_interval) {
                let started = Instant::now();
                let sizer = Sizer {
                    shared: &shared,
                    name,
                    target,
                    timeout: mtu_timeout(rtt),
                    flags,
                };
                first = first_size(sizer, encap_to(&shared, name, target)).await;
                if let Some(pmtu) = first {
                    debug!(
                        "The path to \"{}\" takes {pmtu} bytes at the first contact",
                        label(&shared, name)
                    );
                    let _ = events
                        .send(ProbeEvent::Pmtu {
                            peer: name,
                            target,
                            started,
                            pmtu,
                        })
                        .await;
                }
            }
            match state {
                PeerIdentity::Confirmed => {
                    info!(
                        "Peer \"{}\" ({addr}) proved its identity",
                        label(&shared, name)
                    );
                }
                PeerIdentity::WrongKey => warn!(
                    "Something at {addr} answers the probes for \"{}\", but not with its key",
                    label(&shared, name)
                ),
                PeerIdentity::Waiting => {}
            }
            let _ = events
                .send(ProbeEvent::Identity { peer: name, state })
                .await;
        }

        if mtu_interval.is_some()
            && rtt.is_some()
            && let Ok(mut t) = table.write()
            && let Some(entry) = t.get_mut(&name)
            && std::mem::take(&mut entry.mtu_again)
        {
            next_mtu = Some(Instant::now());
        }
        let (.., joining) = wake;
        let due = !joining && next_mtu.is_some_and(|t| Instant::now() >= t);
        if let (Some(interval), true, Some(rtt)) = (mtu_interval, due, rtt) {
            let started = Instant::now();
            let timeout = mtu_timeout(rtt);
            let encap = encap_to(&shared, name, target);
            let family = encap.family;
            // From the last result: where the path is as it was, that one
            // and the one a byte larger, sent once (a loss keeps the last
            // value).
            let last = last_pmtu.or(first).filter(|_| !from_scratch);
            from_scratch = false;
            let above = last.map(|l| l.saturating_add(1));
            let (lo, hi) = (family.probe_min(), encap.probe_max());
            // The peer stopped answering at all during the measurement (see
            // `Sizer::fit`): it is void.
            let silent = &AtomicBool::new(false);
            // The smallest size this box did not send (above its interface).
            let refused = &AtomicU16::new(u16::MAX);
            let sizer = Sizer {
                shared: &shared,
                name,
                target,
                timeout,
                flags,
            };
            let measured = mtu::search_from(lo, hi, last, move |size| {
                let attempts = if Some(size) == above { 1 } else { MTU_ATTEMPTS };
                async move {
                    // Nothing more is sent once the peer went quiet.
                    if silent.load(Ordering::Relaxed) {
                        return false;
                    }
                    match sizer.fit(size, attempts, false).await {
                        Fit::Fits => true,
                        Fit::TooLarge => false,
                        Fit::Refused => {
                            refused.fetch_min(size, Ordering::Relaxed);
                            false
                        }
                        Fit::Silent => {
                            silent.store(true, Ordering::Relaxed);
                            false
                        }
                    }
                }
            })
            .await;
            let silent = silent.load(Ordering::Relaxed);
            let measured = measured.filter(|_| !silent);
            // The size above the result left this box and was lost on the
            // way: the path takes less than this box sends.
            let narrower = measured
                .is_some_and(|p| p < hi && refused.load(Ordering::Relaxed) > p.saturating_add(1));
            // A failed or void measurement keeps the last good value (the
            // MSS clamp stays) and is tried again soon.
            let pmtu = measured.or(last_pmtu);
            if measured.is_some() {
                measured_at = Some(Instant::now());
            }
            let wait = mtu_wait(measured, last_pmtu, narrower, interval, &mut recheck);
            next_mtu = Instant::now().checked_add(wait);
            if silent {
                info!(
                    "\"{}\" stopped answering while the path MTU to it was measured: nothing concluded{}, again in {} s",
                    label(&shared, name),
                    last_pmtu.map_or_else(String::new, |l| format!(", keeping {l} bytes")),
                    wait.as_secs()
                );
            } else if let (None, Some(last)) = (measured, last_pmtu) {
                warn!(
                    "Path MTU to \"{}\" could not be measured again; keeping {last} bytes",
                    label(&shared, name)
                );
            } else if narrower {
                debug!(
                    "Path MTU to \"{}\" is below what this box sends; measured again in {} s",
                    label(&shared, name),
                    wait.as_secs()
                );
            }
            if !silent && let Ok(mut t) = table.write() {
                let entry = t.entry(name).or_default();
                entry.pmtu = pmtu;
                entry.pmtu_measured = Some(SystemTime::now());
            }
            if pmtu != last_pmtu {
                match pmtu {
                    Some(p) => info!(
                        "Path MTU to \"{}\" is {p} bytes (TCP MSS {})",
                        label(&shared, name),
                        encap.mss_for_pmtu(p)
                    ),
                    None => warn!(
                        "Path MTU to \"{}\" could not be measured",
                        label(&shared, name)
                    ),
                }
                last_pmtu = pmtu;
            }
            if let Some(pmtu) = measured {
                let _ = events
                    .send(ProbeEvent::Pmtu {
                        peer: name,
                        target,
                        started,
                        pmtu,
                    })
                    .await;
            }
            // Whether fragments get through: after every measurement, also
            // one that found the path as it was (a path may begin or stop
            // losing them with its MTU the same).
            if measured.is_some() {
                let tested = fragments_lost(sizer, encap, pmtu).await;
                // A void test keeps what was found before and is made again
                // soon (with the path MTU from the last result: two probes),
                // as a void measurement is: else a box whose peer was busy
                // starting again at that moment would not know for a whole
                // interval that fragments are lost.
                let lost = match tested {
                    FragTest::Found(lost) => lost,
                    FragTest::Void => {
                        let retry = MTU_RETRY.min(interval);
                        if wait > retry {
                            next_mtu = Instant::now().checked_add(retry);
                        }
                        info!(
                            "\"{}\" stopped answering while fragmented packets were tested: nothing concluded{}, again in {} s",
                            label(&shared, name),
                            match last_lost {
                                Some(true) => ", they stay split",
                                Some(false) => ", they stay whole",
                                None => "",
                            },
                            retry.as_secs()
                        );
                        last_lost
                    }
                };
                if lost != last_lost {
                    let who = label(&shared, name);
                    match lost {
                        Some(true) => warn!(
                            "Fragmented packets to \"{who}\" are lost on the way (tunnel packets larger than the path of {} bytes)",
                            pmtu.unwrap_or_default()
                        ),
                        Some(false) if last_lost == Some(true) => {
                            info!("Fragmented packets to \"{who}\" arrive again");
                        }
                        _ => {}
                    }
                    if let Ok(mut t) = table.write() {
                        t.entry(name).or_default().fragments_lost = lost;
                    }
                    last_lost = lost;
                    let _ = events
                        .send(ProbeEvent::Fragments { peer: name, lost })
                        .await;
                }
            }
        }
        // Up to which size the packets keep their order, one size a turn
        // (once this run counts at the peer: before, it answers only some).
        let used = shared.config.borrow().order.get(&name).copied();
        if let (Some(_), Some(rtt), Some(pmtu)) = (mtu_interval, rtt, last_pmtu)
            && let Some(used) = used
            && !joining
            && shared.began.elapsed() >= NONCE_SWITCH
        {
            let encap = encap_to(&shared, name, target);
            let now = Instant::now();
            let who = label(&shared, name);
            match order.path(target.ip(), pmtu, encap, used, now) {
                Some(Begins::Search) => info!(
                    "Measuring up to which size the packets to \"{who}\" arrive in order (the path takes {pmtu} bytes)"
                ),
                Some(Begins::Check) => {
                    debug!("Checking the order of the packets to \"{who}\" once more");
                }
                None => {}
            }
            note_order(&table, name, Some(order.status(now)));
            if let Some((size, control)) = order.next(now) {
                let sizer = Sizer {
                    shared: &shared,
                    name,
                    target,
                    timeout: mtu_timeout(rtt),
                    flags,
                };
                let turn = sizer.order(&order, size, control).await;
                let now = Instant::now();
                let before = order.kept();
                let told = order.tell(size, turn, now);
                note_order(&table, name, Some(order.status(now)));
                if let Some(told) = told {
                    note_told(&who, pmtu, size, told);
                }
                if let Some(kept) = order.kept().filter(|kept| before != Some(*kept)) {
                    if let (Kept::UpTo(size), true) =
                        (kept, !matches!(told, Some(Told::Found { .. })))
                    {
                        info!(
                            "Packets of {pmtu} bytes to \"{who}\" arrive out of order: those of up to {size} bytes are used until more is known"
                        );
                    }
                    let _ = events.send(ProbeEvent::Order { peer: name, kept }).await;
                }
            }
        } else if used.is_none() {
            note_order(&table, name, None);
        }
        // (Without a place there is nothing to pause for: the next pass
        // waits for one.)
        if place.is_some() {
            let on = (1..=ASK_ON_LOST).contains(&lost_in_row);
            let on = on.then_some((target, flags));
            pause(&shared, name, wake, on).await;
        }
    }
}

/// Puts the state of the measurement of the order into the table (only for a
/// peer that has an entry).
fn note_order(table: &ProbeTable, name: SiteId, status: Option<OrderStatus>) {
    if let Ok(mut t) = table.write()
        && let Some(entry) = t.get_mut(&name)
        && entry.order != status
    {
        entry.order = status;
    }
}

/// Logs what a turn of probes of `size` bytes to `who` led to, on a path of
/// `pmtu` bytes.
fn note_told(who: &str, pmtu: u16, size: u16, told: Told) {
    let seen = |test: order::Test| {
        let count = |count: order::Count| {
            let lost = count.sent - count.came;
            let lost = if lost > 0 {
                format!(", {lost} lost")
            } else {
                String::new()
            };
            format!("{} of {} came late{lost}", count.late, count.came)
        };
        let mut seen = count(test.size);
        if test.control.sent > 0 {
            let _ = write!(seen, " (of the largest {})", count(test.control));
        }
        seen
    };
    match told {
        Told::Next { mixes, test } => debug!(
            "Packets of {size} bytes to \"{who}\" arrive {}: {}",
            if mixes { "out of order" } else { "in order" },
            seen(test)
        ),
        Told::Unclear { test, pause } if pause.is_zero() => debug!(
            "Not clear yet whether packets of {size} bytes to \"{who}\" arrive in order: {}",
            seen(test)
        ),
        Told::Unclear { test, pause } => info!(
            "Not clear yet whether packets of {size} bytes to \"{who}\" arrive in order: {}; it goes on in {} s",
            seen(test),
            pause.as_secs()
        ),
        Told::Found {
            kept,
            test,
            new: false,
        } => debug!(
            "The order of the packets to \"{who}\" is as before ({kept:?}): {}",
            seen(test)
        ),
        Told::Found { kept, test, .. } => {
            let seen = seen(test);
            match kept {
                Kept::All => info!(
                    "Packets to \"{who}\" arrive in order, also those as large as the path takes ({pmtu} bytes): {seen}"
                ),
                Kept::UpTo(kept) => info!(
                    "Packets of more than {kept} bytes to \"{who}\" arrive out of order (the path takes {pmtu}): something on the way cuts them"
                ),
                Kept::None => {
                    info!("Packets to \"{who}\" arrive out of order, whatever their size: {seen}");
                }
            }
        }
    }
}

/// How long a probe of the path MTU waits for its answer: a loaded uplink
/// answers late, so at least twice the round trip.
fn mtu_timeout(rtt: Duration) -> Duration {
    (rtt * 2).clamp(MTU_TIMEOUT, MTU_TIMEOUT_MAX)
}

/// How the tunnel to `name`, which answers at `target`, is wrapped.
fn encap_to(shared: &Shared, name: SiteId, target: SocketAddr) -> mtu::Encap {
    mtu::Encap {
        family: mtu::Family::of(target.ip()),
        wireguard: shared.config.borrow().encrypted.contains(&name),
    }
}

/// The largest of [`FIRST_SIZES`] (and a full frame in its tunnel packet)
/// that reaches the peer: all sent at once, the largest first, so on most
/// paths one round trip tells what a search takes several for. Once a size
/// is answered only larger ones are waited for, no longer than for any
/// probe. It may be less than the path takes (another size, a loss): the
/// search goes on from there. `None`: nothing was answered.
async fn first_size(sizer: Sizer<'_>, encap: mtu::Encap) -> Option<u16> {
    let (least, full) = (encap.family.probe_min(), encap.probe_max());
    let mut open: Vec<_> = std::iter::once(full)
        .chain(FIRST_SIZES)
        .filter(|size| (least..=full).contains(size))
        .map(|size| (size, Box::pin(sizer.once(size))))
        .collect();
    let mut best = None;
    std::future::poll_fn(|cx| {
        open.retain_mut(|(size, probe)| match probe.as_mut().poll(cx) {
            Poll::Ready(true) => {
                best = best.max(Some(*size));
                false
            }
            Poll::Ready(false) => false,
            Poll::Pending => true,
        });
        open.retain(|(size, _)| Some(*size) > best);
        if open.is_empty() {
            Poll::Ready(best)
        } else {
            Poll::Pending
        }
    })
    .await
}

/// What the test whether fragments get through found ([`fragments_lost`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FragTest {
    /// Lost (`true`) or not; `None` where there is nothing to test.
    Found(Option<bool>),
    /// The peer stopped answering at all during the test (its daemon starts
    /// again): that says nothing about the fragments.
    Void,
}

/// Whether fragmented packets are lost on the way to a peer with path MTU
/// `pmtu` through a tunnel wrapped as `encap`: a probe of a full frame in
/// its tunnel packet without DF ([`mtu::Encap::probe_max`]), as often as
/// the path MTU probes try a size. `None` where a full frame fits the
/// path, and over IPv6 (no router fragments it; such a tunnel splits
/// inside); void where the peer stopped answering at all meanwhile.
async fn fragments_lost(sizer: Sizer<'_>, encap: mtu::Encap, pmtu: Option<u16>) -> FragTest {
    let full = encap.probe_max();
    let Some(pmtu) = pmtu else {
        return FragTest::Found(None);
    };
    if encap.family.is_v6() || pmtu >= full {
        return FragTest::Found(None);
    }
    match sizer.fit(full, MTU_ATTEMPTS, true).await {
        Fit::Fits => FragTest::Found(Some(false)),
        Fit::TooLarge | Fit::Refused => FragTest::Found(Some(true)),
        Fit::Silent => FragTest::Void,
    }
}

/// The probes of one measurement of the path MTU to a peer (and of the
/// test of its fragments after it).
#[derive(Clone, Copy)]
struct Sizer<'a> {
    shared: &'a Shared,
    name: SiteId,
    target: SocketAddr,
    timeout: Duration,
    /// The flags of the requests (the test of a client's tunnel).
    flags: u8,
}

/// What the probes of one size found (see [`Sizer::fit`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fit {
    /// One was answered.
    Fits,
    /// None was, while the peer answered a small probe after each: the
    /// path does not take it.
    TooLarge,
    /// This box does not send it: larger than its interface towards the
    /// peer.
    Refused,
    /// The peer did not answer a small probe after one either: it stopped
    /// answering at all (its daemon starts again, its line is down), which
    /// says nothing about the size.
    Silent,
}

impl Sizer<'_> {
    /// Whether one probe of `size` is answered.
    async fn once(self, size: u16) -> bool {
        let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed);
        probe_seq(
            self.shared,
            self.name,
            self.target,
            size,
            self.timeout,
            self.flags,
            seq,
            false,
        )
        .await
        .rtt()
        .is_some()
    }

    /// Up to `attempts` probes of `size` (`fragmented`: without DF, see
    /// [`send_fragmented`]) until one is answered. A lost one counts
    /// against the size only where the peer answers a small probe right
    /// after it: a peer that went quiet (a restart of its daemon while
    /// this box measures) would make the path look narrower than it is.
    async fn fit(self, size: u16, attempts: usize, fragmented: bool) -> Fit {
        for _ in 0..attempts {
            let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed);
            let outcome = probe_seq(
                self.shared,
                self.name,
                self.target,
                size,
                self.timeout,
                self.flags,
                seq,
                fragmented,
            )
            .await;
            match outcome {
                Outcome::Answered(..) => return Fit::Fits,
                Outcome::Refused => return Fit::Refused,
                Outcome::WrongKey | Outcome::Lost => {}
            }
            if !self.answers().await {
                return Fit::Silent;
            }
        }
        Fit::TooLarge
    }

    /// Whether the peer answers a small probe (one of the size of the
    /// reachability probes), tried as often as a size.
    async fn answers(self) -> bool {
        for _ in 0..MTU_ATTEMPTS {
            let seq = self.shared.seq.fetch_add(1, Ordering::Relaxed);
            let outcome = probe_seq(
                self.shared,
                self.name,
                self.target,
                RTT_SIZE,
                self.timeout,
                self.flags,
                seq,
                false,
            )
            .await;
            if outcome.rtt().is_some() {
                return true;
            }
        }
        false
    }
}

/// The pause before the next measurement of the path MTU after one that
/// found `measured` (`None`: it failed, or it was void) where the one
/// before found `last`; `narrower`: the size above the result left this
/// box and was lost on the way (the path takes less than this box sends).
/// A failed one is tried again after [`MTU_RETRY`]. A narrower path is
/// measured again soon, then less and less often ([`MTU_RECHECK`], twice
/// the pause before each time, up to `interval`; from the start again
/// where it narrowed further), so that a result lowered by losses that
/// were not the path's comes back up; `recheck` keeps that pause. Any
/// other path is measured every `interval`.
fn mtu_wait(
    measured: Option<u16>,
    last: Option<u16>,
    narrower: bool,
    interval: Duration,
    recheck: &mut Option<Duration>,
) -> Duration {
    let Some(pmtu) = measured else {
        return MTU_RETRY.min(interval);
    };
    if !narrower {
        *recheck = None;
        return interval;
    }
    let lowered = last.is_some_and(|l| pmtu < l);
    let next = match *recheck {
        Some(pause) if !lowered => pause.saturating_mul(2),
        _ => MTU_RECHECK,
    }
    .min(interval);
    *recheck = Some(next);
    next
}

/// How often the daemon of `peer` was seen to start ([`PeerProbe::starts`]).
fn peer_starts(table: &ProbeTable, peer: SiteId) -> u32 {
    table
        .read()
        .ok()
        .and_then(|t| t.get(&peer).map(|p| p.starts))
        .unwrap_or(0)
}

/// When the daemon of `peer` was seen to start last
/// ([`PeerProbe::started_at`]).
pub(crate) fn peer_started(table: &ProbeTable, peer: SiteId) -> Option<Instant> {
    table.read().ok()?.get(&peer)?.started_at
}

/// What makes a prober go on before its next probe is due: other ports of
/// this site (the peer learns them with the next request), another
/// interval of the path MTU measurement, the start or the end of its join
/// ([`ProbeConfig::joining`]).
type WakeKey = (Option<wire::Ports>, Option<Duration>, bool);

/// The [`WakeKey`] of the probes to `peer`.
fn wake_key(cfg: &ProbeConfig, peer: SiteId) -> WakeKey {
    (cfg.ports, cfg.mtu_interval, cfg.joining == Some(peer))
}

/// Waits until the next probe to `peer` is due, or until [`wake_key`]
/// differs from `sent` (what the last probe was made with). After a lost one
/// (`on`: where it is, the flags of the requests) the peer is asked on every
/// [`ASK_ON`]: its first answer ends the pause. These requests count
/// nowhere, neither as lost nor as answered: the probe after them does.
async fn pause(shared: &Arc<Shared>, peer: SiteId, sent: WakeKey, on: Option<(SocketAddr, u8)>) {
    let mut config = shared.config.clone();
    let (.., joining) = sent;
    let sleep = tokio::time::sleep(if joining { JOIN_INTERVAL } else { RTT_INTERVAL });
    tokio::pin!(sleep);
    let mut again = tokio::time::interval(ASK_ON);
    again.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut asked: JoinSet<bool> = JoinSet::new();
    if wake_key(&config.borrow_and_update(), peer) != sent {
        return;
    }
    loop {
        tokio::select! {
            () = &mut sleep => return,
            _ = again.tick(), if on.is_some() => {
                if let Some((at, flags)) = on {
                    let shared = shared.clone();
                    asked.spawn(async move {
                        let seq = shared.seq.fetch_add(1, Ordering::Relaxed);
                        probe_seq(&shared, peer, at, RTT_SIZE, RTT_TIMEOUT, flags, seq, false)
                            .await
                            .rtt()
                            .is_some()
                    });
                }
            }
            Some(answered) = asked.join_next() => {
                if answered.unwrap_or(false) {
                    return;
                }
            }
            r = config.changed() => {
                if r.is_err() {
                    (&mut sleep).await;
                    return;
                }
                if wake_key(&config.borrow_and_update(), peer) != sent {
                    return;
                }
            }
        }
    }
}

/// The test of the tunnel to the uplink, at the client.
#[derive(Debug)]
struct UplinkTest {
    /// The last tests reached this site.
    reached: bool,
    /// The server says in its answers that it runs the tunnel direct.
    server_direct: bool,
    /// A test was made.
    tested: bool,
    /// Failed tests in a row.
    failures: u32,
    /// When to test next.
    next: Instant,
    /// When the last test was made (the server answers one test in
    /// [`TEST_MIN_GAP`]).
    last: Option<Instant>,
    /// The pause between tests while not reached.
    pause: Duration,
    /// Since when the tests reach this site.
    reached_since: Option<Instant>,
    /// Why the last test could not be made (logged once).
    problem: Option<String>,
}

impl UplinkTest {
    /// `direct`: the tunnel runs direct already (after a restart).
    fn new(direct: bool) -> Self {
        Self {
            reached: direct,
            server_direct: direct,
            tested: false,
            failures: 0,
            next: Instant::now(),
            last: None,
            pause: TEST_NAT,
            reached_since: direct.then(Instant::now),
            problem: None,
        }
    }

    /// This site's tunnel port changed: what was found holds no more, the
    /// tunnel runs through NAT until a test (at once, after the gap the
    /// server keeps between two) finds it reached directly again.
    fn restart(&mut self, now: Instant) {
        self.reached = false;
        self.reached_since = None;
        self.server_direct = false;
        self.failures = 0;
        self.pause = TEST_NAT;
        self.next = self.last.map_or(now, |l| {
            (l + TEST_MIN_GAP + Duration::from_secs(1)).max(now)
        });
    }

    /// The flags of every request to the uplink.
    fn flags(&self) -> u8 {
        if self.reached { wire::FLAG_REACHED } else { 0 }
    }

    /// The tunnel runs direct: both ends say so.
    fn direct(&self) -> bool {
        self.reached && self.server_direct
    }

    fn status(&self) -> DirectTest {
        DirectTest {
            tested: self.tested,
            reached: self.reached,
            next: Some(self.next),
        }
    }

    /// No test could be made now.
    fn untestable(&mut self, why: String, now: Instant) {
        if self.problem.as_ref() != Some(&why) {
            debug!("No test of the tunnel to the uplink: {why}");
            self.problem = Some(why);
        }
        self.next = now + TEST_LATER;
    }

    /// Takes the result of a test. Returns the new state if it changed.
    fn result(&mut self, seen: bool, now: Instant) -> Option<bool> {
        self.tested = true;
        self.problem = None;
        self.last = Some(now);
        if seen {
            self.failures = 0;
            self.next = now + TEST_DIRECT;
            let changed = !self.reached;
            self.reached = true;
            // Reached for as long as the last pause: the pause after the
            // next fall back starts small again (it doubles for a way that
            // keeps failing, not for every failure in the life of the
            // daemon).
            let since = *self.reached_since.get_or_insert(now);
            if now.duration_since(since) >= self.pause {
                self.pause = TEST_NAT;
            }
            return changed.then_some(true);
        }
        self.failures += 1;
        if self.reached && self.failures >= TEST_FAILURES {
            self.reached = false;
            self.reached_since = None;
            self.pause = (self.pause * 2).min(TEST_NAT_MAX);
            self.next = now + self.pause;
            return Some(false);
        }
        // Reached until now: soon again, to know.
        self.next = now + if self.reached { TEST_LATER } else { self.pause };
        None
    }

    /// Takes the flags of a valid answer of the server; `seen`: the test
    /// frame for the same request came. A server that no longer runs the
    /// tunnel direct sees this site at another address (it moved, maybe
    /// behind a NAT) or was reset: what the tests found before says nothing
    /// about that address, so this site is not reached until a test gets
    /// through, and one is made soon. (Said on, the server took it for the
    /// new address once it had sent a test there, whether it arrived or not:
    /// the tunnel ran direct into the NAT until two tests had failed. A
    /// server that only started again still runs it direct,
    /// [`crate::direct`].)
    fn answer(&mut self, flags: u8, seen: bool, now: Instant) {
        let direct = flags & wire::FLAG_DIRECT != 0;
        if self.server_direct && !direct && self.reached && !seen {
            self.reached = false;
            self.reached_since = None;
            self.failures = 0;
            let earliest = self
                .last
                .map_or(now, |l| l + TEST_MIN_GAP + Duration::from_secs(1));
            self.next = self.next.min(earliest.max(now));
        }
        self.server_direct = direct;
    }
}

/// Opens the tap for a test of the tunnel to the uplink `name` with the
/// request `seq`: the wait for the test frame, or why no test can be made.
fn open_test_tap(
    shared: &Shared,
    name: SiteId,
    interface: &str,
    seq: u32,
) -> Result<JoinHandle<bool>, String> {
    let keys = shared
        .config
        .borrow()
        .keys
        .get(&name)
        .map(|k| k.keys.clone())
        .ok_or_else(|| format!("the identity of \"{}\" is not known", label(shared, name)))?;
    if !interface_up(interface) {
        return Err(format!("{interface} is down"));
    }
    let tap = crate::rawframe::Tap::open(
        interface,
        wanderlan_core::sys::nft_ip::KEEPALIVE_ETHERTYPE,
        *nat::DIRECT_MAGIC,
        None,
    )
    .map_err(|e| format!("cannot listen on {interface}: {e}"))?;
    let nonce = shared.nonce;
    Ok(tokio::task::spawn_blocking(move || {
        tap.wait(TEST_WAIT, |frame| {
            nat::verify_direct_frame(frame, &keys, &nonce, seq)
        })
    }))
}

/// True if the interface exists and is up.
fn interface_up(interface: &str) -> bool {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/flags"))
        .ok()
        .and_then(|t| u32::from_str_radix(t.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|flags| flags & 1 != 0)
}

/// Records what a probe found about the identity of a peer with a key.
/// Returns the new state if it is not the one the task `told` last:
/// confirmed by the first valid answer (for good, while the task runs), a
/// wrong key only before that. (Not if it is not the one in the table: a
/// task that was replaced may put its own there and end before it told it.)
fn identity_change(
    table: &ProbeTable,
    name: SiteId,
    keyed: bool,
    outcome: Outcome,
    told: &mut Option<PeerIdentity>,
) -> Option<PeerIdentity> {
    let Ok(mut t) = table.write() else {
        return None;
    };
    let entry = t.entry(name).or_default();
    if !keyed {
        entry.identity = None;
        *told = None;
        return None;
    }
    let current = told.unwrap_or_default();
    let next = match (current, outcome) {
        (PeerIdentity::Confirmed, _) => PeerIdentity::Confirmed,
        (_, Outcome::Answered(..)) => PeerIdentity::Confirmed,
        (_, Outcome::WrongKey) => PeerIdentity::WrongKey,
        (state, Outcome::Lost | Outcome::Refused) => state,
    };
    entry.identity = Some(next);
    (told.replace(next) != Some(next)).then_some(next)
}

/// Records the result of a reachability probe. Returns true if the peer
/// just became reachable.
fn update_reachability(table: &ProbeTable, name: SiteId, who: &str, rtt: Option<Duration>) -> bool {
    let Ok(mut t) = table.write() else {
        return false;
    };
    let entry = t.entry(name).or_default();
    entry
        .recent
        .push_back(rtt.map(|r| r.as_secs_f64() * 1000.0));
    while entry.recent.len() > RTT_WINDOW {
        entry.recent.pop_front();
    }
    match rtt {
        Some(rtt) => {
            let was = entry.reachable;
            entry.reachable = true;
            entry.lost = 0;
            entry.last_reply = Some(SystemTime::now());
            entry.last_reply_at = Some(Instant::now());
            entry.rtt_ms = Some(rtt.as_secs_f64() * 1000.0);
            !was
        }
        None => {
            entry.lost = entry.lost.saturating_add(1);
            if entry.lost >= LOST_LIMIT && entry.reachable {
                entry.reachable = false;
                warn!("Peer \"{who}\" does not answer control probes");
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wanderlan_core::api::OrderFound;

    #[test]
    fn round_trip_statistics() {
        let mut p = PeerProbe::default();
        assert!(p.rtt_stats().is_none());
        p.recent = [Some(10.0), Some(14.0), None, Some(12.0)].into();
        let s = p.rtt_stats().unwrap();
        assert!((s.min_ms - 10.0).abs() < 1e-9);
        assert!((s.max_ms - 14.0).abs() < 1e-9);
        assert!((s.avg_ms - 12.0).abs() < 1e-9);
        // |14-10| and |12-14| over the answered probes.
        assert!((s.jitter_ms - 3.0).abs() < 1e-9);
        assert!((s.loss_percent - 25.0).abs() < 1e-9);
        assert_eq!(s.samples, 4);
    }

    /// The peer of the test services.
    const OTHER: SiteId = SiteId::from_bytes([9; 32]);
    /// A peer of the tables.
    const A: SiteId = SiteId::from_bytes([10; 32]);
    /// A further peer of the test services, sorted after [`OTHER`].
    const THIRD: SiteId = SiteId::from_bytes([11; 32]);

    /// A probe service on 127.0.0.1 with an identity and keys towards the
    /// peer "other" (with identity `expect`).
    async fn service(me: &Arc<Identity>, expect: Option<SiteId>) -> (Arc<Shared>, ProbeTable) {
        service_at(me, expect, "127.0.0.1:0").await.unwrap()
    }

    /// [`service`] at `at`; `None` where the box cannot bind there (no
    /// IPv6).
    async fn service_at(
        me: &Arc<Identity>,
        expect: Option<SiteId>,
        at: &str,
    ) -> Option<(Arc<Shared>, ProbeTable)> {
        let (shared, table, _) = service_with(me, expect, at, |_| {}).await?;
        Some((shared, table))
    }

    /// The keys of `me` towards `id`.
    fn keys_to(me: &Identity, id: SiteId) -> PeerKeys {
        PeerKeys {
            id,
            keys: Arc::new(me.pair(&id).unwrap()),
        }
    }

    /// [`service_at`] with its configuration changed by `edit`, and the
    /// events it sends.
    async fn service_with(
        me: &Arc<Identity>,
        expect: Option<SiteId>,
        at: &str,
        edit: impl FnOnce(&mut ProbeConfig),
    ) -> Option<(Arc<Shared>, ProbeTable, mpsc::Receiver<ProbeEvent>)> {
        service_of_run(new_nonce(), me, expect, at, edit).await
    }

    /// [`service_with`] of the run with the nonce `nonce`.
    async fn service_of_run(
        nonce: wire::Nonce,
        me: &Arc<Identity>,
        expect: Option<SiteId>,
        at: &str,
        edit: impl FnOnce(&mut ProbeConfig),
    ) -> Option<(Arc<Shared>, ProbeTable, mpsc::Receiver<ProbeEvent>)> {
        let socket = UdpSocket::bind(at).await.ok()?;
        Some(service_on(Arc::new(socket), nonce, me, expect, edit))
    }

    /// [`service_of_run`] with a socket that is bound: its port was never
    /// free for another test meanwhile (see [`end`]).
    fn service_on(
        socket: Arc<UdpSocket>,
        nonce: wire::Nonce,
        me: &Arc<Identity>,
        expect: Option<SiteId>,
        edit: impl FnOnce(&mut ProbeConfig),
    ) -> (Arc<Shared>, ProbeTable, mpsc::Receiver<ProbeEvent>) {
        crate::sockopt::set_pmtudisc_probe(&*socket).unwrap();
        let bind = socket.local_addr().unwrap();
        let mut keys = BTreeMap::new();
        if let Some(id) = expect {
            keys.insert(OTHER, keys_to(me, id));
        }
        let mut config = ProbeConfig {
            bind: Some(bind),
            peers: [(OTHER, SocketAddr::new(bind.ip(), 0))].into(),
            me: Some(Me(me.clone())),
            keys,
            ..ProbeConfig::default()
        };
        edit(&mut config);
        let (_tx, rx) = watch::channel(config);
        // The sender stays alive with the service (leaked for the test).
        std::mem::forget(_tx);
        let shared = Arc::new(Shared {
            socket: socket.clone(),
            second: Mutex::new(None),
            df: tokio::sync::Mutex::new(()),
            pending: Mutex::new(HashMap::new()),
            seq: Arc::new(AtomicU32::new(1)),
            answered: AtomicU64::new(0),
            config: rx,
            hellos: Mutex::new(HashMap::new()),
            nonce,
            began: Instant::now(),
            claimed: Mutex::new(HashMap::new()),
            derivations: Mutex::new(derivation_limits()),
            named: Mutex::new(HashMap::new()),
            answers: answer_limits(),
            opened: Mutex::new(answers_at(OPENED_PER_NETWORK)),
            endpoints: Mutex::new(HashMap::new()),
            placed: tokio::sync::Notify::new(),
            left: Mutex::new(HashMap::new()),
            candidates: Mutex::new(HashMap::new()),
            challenges: Mutex::new(ChallengeLimits::default()),
            test_socket: None,
            tests: Mutex::new(HashMap::new()),
            reported: Mutex::new(HashMap::new()),
            fresh: Arc::default(),
            history: std::sync::Arc::default(),
            limits: None,
        });
        let table: ProbeTable = Arc::new(RwLock::new(BTreeMap::new()));
        let (events, received) = mpsc::channel(16);
        let task = tokio::spawn(receive(shared.clone(), socket, table.clone(), events));
        let mut receivers = RECEIVERS.lock().unwrap();
        receivers.insert(bind, task.abort_handle());
        (shared, table, received)
    }

    /// The receivers of the test services, by where they listen ([`end`]).
    static RECEIVERS: Mutex<BTreeMap<SocketAddr, AbortHandle>> = Mutex::new(BTreeMap::new());

    /// Ends the service `shared`: its socket, once nothing reads from it any
    /// more. It stays bound for the next run ([`service_on`]): closed for a
    /// moment, its port may go to another test.
    async fn end(shared: Arc<Shared>) -> Arc<UdpSocket> {
        let (at, socket) = (port(&shared), shared.socket.clone());
        drop(shared);
        let task = RECEIVERS.lock().unwrap().remove(&at);
        task.unwrap().abort();
        assert!(soon(|| Arc::strong_count(&socket) == 1).await);
        socket
    }

    /// What `peer` announced last as `table` has it.
    fn announced(table: &ProbeTable, peer: SiteId) -> Option<u64> {
        let t = table.read().unwrap();
        t.get(&peer).and_then(|p| p.announce).map(|a| a.revision)
    }

    /// A probe service that announces `revision`.
    async fn announcing(
        me: &Arc<Identity>,
        expect: SiteId,
        revision: u64,
    ) -> (Arc<Shared>, ProbeTable, mpsc::Receiver<ProbeEvent>) {
        service_with(me, Some(expect), "127.0.0.1:0", |c| {
            c.announce.revision = revision;
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn an_answer_counts_for_the_peer_probed_from_where_the_probe_went() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let c = Arc::new(Identity::from_secret([3; 32]));
        let wait = Duration::from_millis(500);
        let (sb, ..) = announcing(&b, a.id(), 2).await;
        let (sc, ..) = announcing(&c, a.id(), 3).await;

        // A client at another address than a has for it (its NAT's new
        // one): its answer from there counts.
        let elsewhere = SocketAddr::from(([192, 0, 2, 1], 0));
        let (sa, table, _) = service_with(&a, Some(b.id()), "127.0.0.1:0", |cfg| {
            cfg.peers.insert(OTHER, elsewhere);
        })
        .await
        .unwrap();
        let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        assert_eq!(announced(&table, OTHER), Some(2));

        // Two clients behind one NAT: what each answers counts for itself
        // only, not for the first one at the address.
        let (sa, table, _) = service_with(&a, Some(b.id()), "127.0.0.1:0", |cfg| {
            let at = cfg.peers[&OTHER];
            cfg.peers.insert(THIRD, at);
            cfg.keys.insert(THIRD, keys_to(&a, c.id()));
        })
        .await
        .unwrap();
        let out = probe_once(&sa, THIRD, port(&sc), RTT_SIZE, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        assert_eq!(announced(&table, THIRD), Some(3));
        assert_eq!(announced(&table, OTHER), None);

        // But only from where the probe went: a probe to a relay that
        // passes it on to b, and b's answer, valid for that probe, comes
        // back from b itself (another port) instead of from the relay: it
        // does not count, not even for the peer probed.
        let (sa, table, _) = service_with(&a, Some(b.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        let relay = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let via = relay.local_addr().unwrap();
        let pass_on = |back: Arc<UdpSocket>| {
            let relay = relay.clone();
            let b_at = port(&sb);
            async move {
                let mut buf = vec![0u8; 2048];
                let (n, prober) = relay.recv_from(&mut buf).await.unwrap();
                relay.send_to(&buf[..n], b_at).await.unwrap();
                let (n, from) = relay.recv_from(&mut buf).await.unwrap();
                assert_eq!(from, b_at);
                back.send_to(&buf[..n], prober).await.unwrap();
            }
        };
        let (out, ()) = tokio::join!(
            probe_once(&sa, OTHER, via, RTT_SIZE, wait),
            pass_on(sb.socket.clone())
        );
        assert_eq!(out, Outcome::Lost);
        assert_eq!(announced(&table, OTHER), None);
        // The same from the relay, where the probe went: it counts.
        let (out, ()) = tokio::join!(
            probe_once(&sa, OTHER, via, RTT_SIZE, wait),
            pass_on(relay.clone())
        );
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        assert_eq!(announced(&table, OTHER), Some(2));
    }

    /// The answers say that the box decodes the compressed VXLAN packets
    /// to the peers it says so to, and to no other.
    #[tokio::test]
    async fn an_answer_says_whether_the_box_decodes() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        let (sa, ..) = service(&a, Some(b.id())).await;
        for (decodes, tables, to) in [
            (true, false, OTHER),
            (false, false, THIRD),
            (true, true, OTHER),
        ] {
            let (sb, ..) = service_with(&b, Some(a.id()), "127.0.0.1:0", |c| {
                c.decodes.insert(to);
                if tables {
                    c.tables.insert(to);
                }
            })
            .await
            .unwrap();
            let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, wait).await;
            let Outcome::Answered(_, flags, _) = out else {
                panic!("{out:?}")
            };
            assert_eq!(flags & wire::FLAG_DECODES != 0, decodes);
            assert_eq!(flags & wire::FLAG_TABLE != 0, tables);
            assert_eq!(wire::run_tag_of(flags), Some(wire::run_tag(&sb.nonce)));
            let tag = wire::run_tag_flags(&sb.nonce);
            let known = wire::FLAG_DECODES | wire::FLAG_TABLE | wire::FLAG_DIRECT | tag;
            assert_eq!(flags & !known, 0);
        }
    }

    /// A message of the table of the compression comes to the table where
    /// it is sealed by a known peer for this run; one for another run (a
    /// copy from before this start) does not.
    #[tokio::test]
    async fn a_message_of_the_table_comes_only_to_its_run() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sb, _, mut events) = service_with(&b, Some(a.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        let keys = a.pair(&b.id()).unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut other_run = sb.nonce;
        other_run[0] ^= 1;
        for (run, plain) in [(other_run, vec![1u8; 20]), (sb.nonce, vec![2u8; 30])] {
            let packet = wire::table(&plain, &a.id(), &run, &keys, &aead_nonce().unwrap()).unwrap();
            socket.send_to(&packet, port(&sb)).await.unwrap();
        }
        let heard = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                match events.recv().await {
                    Some(ProbeEvent::Table { peer, plain }) => break (peer, plain),
                    Some(_) => {}
                    None => panic!("the probes ended"),
                }
            }
        })
        .await
        .expect("not heard");
        assert_eq!(heard, (OTHER, vec![2u8; 30]));
    }

    /// The nonce of another run than that of `than`, by its tag too. (One
    /// more in the first byte is no other tag after 255.)
    fn nonce_of_another_run(than: &wire::Nonce) -> wire::Nonce {
        let mut nonce = new_nonce();
        nonce[0] = wire::run_tag(than) % 15;
        nonce
    }

    /// The runs of a peer that says only the tag of its run (a version
    /// before): another tag is a start, the same one only where another run
    /// asks and the one before has been quiet.
    #[test]
    fn the_tag_of_a_run_tells_a_start_of_a_version_before() {
        let run = |first: u8, last: u8| {
            let mut nonce = [last; wire::NONCE_LEN];
            nonce[0] = first;
            nonce
        };
        let said = |nonce: &wire::Nonce| Said::Tag(wire::run_tag(nonce));
        // (The third has the tag of the second.)
        let (a, b, c) = (run(1, 1), run(2, 2), run(17, 3));
        assert_eq!(said(&b), said(&c));
        let t0 = Instant::now();
        let second = Duration::from_secs(1);
        let mut f = Fresh::default();
        // Nothing counts before an answer; then the run with its tag.
        assert_eq!(f.check(a, 1, t0), Seen::Unproven);
        assert_eq!(f.heard(said(&a), t0), Heard::default());
        assert_eq!(f.answered_for(b, t0), Heard::default(), "another tag");
        assert_eq!(f.check(b, 1, t0), Seen::Unproven);
        assert_eq!(f.answered_for(a, t0), REACHABLE);
        assert_eq!(f.check(a, 1, t0), Seen::Fresh);
        // Another tag: a start, counted once.
        let started = f.heard(said(&b), t0 + second);
        assert_eq!(started.restarted, Some(t0 + second));
        assert!(!started.reachable);
        assert_eq!(f.check(a, 2, t0 + second), Seen::Unproven);
        assert_eq!(f.answered_for(b, t0 + second), REACHABLE);
        assert_eq!(f.check(b, 1, t0 + second), Seen::Fresh);
        // The same tag: not in the place of a run that still sends, a start
        // once that one has been quiet.
        let at = t0 + 2 * second;
        assert_eq!(f.heard(said(&c), at), Heard::default());
        assert_eq!(f.answered_for(c, at), Heard::default());
        assert_eq!(f.check(b, 2, t0 + 2 * second), Seen::Fresh);
        let later = t0 + 2 * second + NONCE_SWITCH;
        let started = f.answered_for(c, later);
        assert_eq!(started.restarted, Some(at));
        assert!(started.reachable);
        assert_eq!(f.check(c, 1, later), Seen::Fresh);
        assert_eq!(f.check(b, 3, later), Seen::Unproven);
        for first in 0..=255u8 {
            let nonce = run(first, 0);
            let flags = wire::run_tag_flags(&nonce) | wire::FLAG_DECODES;
            assert_eq!(wire::run_tag_of(flags), Some(wire::run_tag(&nonce)));
            assert!((1..=15).contains(&wire::run_tag(&nonce)));
            let another = nonce_of_another_run(&nonce);
            assert_ne!(wire::run_tag(&another), wire::run_tag(&nonce));
        }
        assert_eq!(wire::run_tag_of(wire::FLAG_DECODES), None);
    }

    /// The first run of a peer that counts: no start.
    const REACHABLE: Heard = Heard {
        restarted: None,
        reachable: true,
    };

    /// Waits until `done`, two seconds at most: whether it came.
    async fn soon(done: impl Fn() -> bool) -> bool {
        for _ in 0..100 {
            if done() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        done()
    }

    /// The daemon of a client starts again: its first request counts one
    /// round trip later (its ports, its lanes, its tunnel test), not once
    /// the run before has been quiet, and the server hears of the start
    /// once.
    #[tokio::test]
    async fn the_first_request_of_a_new_run_counts_at_once() {
        let server = Arc::new(Identity::from_secret([1; 32]));
        let client = Arc::new(Identity::from_secret([2; 32]));
        let (ss, table, mut events) =
            service_with(&server, Some(client.id()), "127.0.0.1:0", |c| {
                c.passive.insert(OTHER);
                c.tests.insert(OTHER, (7, 4789));
            })
            .await
            .unwrap();
        let mut socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        for run in 1..=3u16 {
            // (A start comes more than a second after the last challenge.)
            *ss.challenges.lock().unwrap() = ChallengeLimits::default();
            // (Every run of the client at the same port.)
            let (sc, ..) = service_on(socket, new_nonce(), &client, Some(server.id()), |c| {
                c.ports = Some(wire::Ports {
                    control: 51821,
                    tunnel: run,
                });
            });
            let config = sc.config.borrow().clone();
            let before = Instant::now();
            send_request(&sc, &config, OTHER, port(&ss), wire::FLAG_TEST_ME).await;
            let tunnel = || {
                let t = table.read().unwrap();
                t.get(&OTHER).and_then(|p| p.ports).map(|p| p.tunnel)
            };
            assert!(soon(|| tunnel() == Some(run)).await, "run {run}");
            assert!(before.elapsed() < Duration::from_secs(1));
            // Its tunnel is tested at once too.
            let tested = || ss.tests.lock().unwrap().get(&OTHER).map(|t| t.2);
            assert!(soon(|| tested() == Some(sc.nonce)).await, "run {run}");
            assert_eq!(ss.run(OTHER), Some(sc.nonce));
            let restarts = drain(&mut events)
                .iter()
                .filter(|e| matches!(e, ProbeEvent::Restarted { .. }))
                .count();
            assert_eq!(restarts, usize::from(run > 1), "run {run}");
            assert_eq!(peer_starts(&table, OTHER), u32::from(run) - 1);
            socket = end(sc).await;
        }
    }

    /// Requests of runs of a peer that are gone, sent again with their
    /// valid seal right after this daemon started, never count: not before
    /// the first request of the run the peer has now, and not after it. Not
    /// from the peer's own address either.
    #[tokio::test]
    async fn requests_of_an_old_run_never_count_after_a_start() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let keys = b.pair(&a.id()).unwrap();
        for passive in [false, true] {
            let (sa, table, mut events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
                if passive {
                    c.passive.insert(OTHER);
                }
            })
            .await
            .unwrap();
            let (sb, _, _) = announcing(&b, a.id(), 9).await;
            // Two runs from before: one of this version (with the tag of
            // the run now), one of a version before.
            let mut same_tag = new_nonce();
            same_tag[0] = sb.nonce[0];
            let elsewhere = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            let mut seq = 1000;
            let mut copies = async || {
                for run in [same_tag, [sb.nonce[0]; wire::NONCE_LEN]] {
                    let old = wire::Announce {
                        revision: 3,
                        ..wire::Announce::default()
                    };
                    let ports = Some(wire::Ports {
                        control: 3,
                        tunnel: 3,
                    });
                    seq += 1;
                    let copy = own_request(seq, 0, old, &b, run, ports);
                    let copy = request_packet(&copy, RTT_SIZE, &keys).unwrap();
                    elsewhere.send_to(&copy, port(&sa)).await.unwrap();
                    sb.socket.send_to(&copy, port(&sa)).await.unwrap();
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            };
            copies().await;
            let config = sb.config.borrow().clone();
            send_request(&sb, &config, OTHER, port(&sa), 0).await;
            assert!(soon(|| announced(&table, OTHER) == Some(9)).await);
            copies().await;
            assert_eq!(announced(&table, OTHER), Some(9));
            assert_eq!(sa.run(OTHER), Some(sb.nonce));
            let told = drain(&mut events);
            let old = told.iter().any(|e| match e {
                ProbeEvent::Announce { announce, .. } => announce.revision == 3,
                ProbeEvent::Ports { .. } | ProbeEvent::Restarted { .. } => true,
                _ => false,
            });
            assert!(!old, "passive {passive}: {told:?}");
        }
    }

    /// The first answer of a new run says that the peer started again,
    /// whatever asked it (here a question of the breakout check).
    #[tokio::test]
    async fn any_answer_tells_a_start() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sb, ..) = service(&b, Some(a.id())).await;
        let (sa, table, mut events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
            c.peers.insert(OTHER, port(&sb));
        })
        .await
        .unwrap();
        let ask = async || {
            let (answer, rx) = oneshot::channel();
            let ask = Ask {
                peer: OTHER,
                probes: 1,
                left: false,
                answer,
            };
            answer_ask(sa.clone(), ask).await;
            rx.await.unwrap().is_some()
        };
        assert!(ask().await);
        assert_eq!(peer_starts(&table, OTHER), 0);
        assert!(peer_started(&table, OTHER).is_none());
        let socket = end(sb).await;
        let (sb, ..) = service_on(socket, new_nonce(), &b, Some(a.id()), |_| {});
        assert!(ask().await);
        assert_eq!(peer_starts(&table, OTHER), 1);
        assert!(peer_started(&table, OTHER).is_some());
        assert_eq!(sa.run(OTHER), Some(sb.nonce));
        let restarted = |e: &ProbeEvent| matches!(e, ProbeEvent::Restarted { .. });
        assert_eq!(
            drain(&mut events).iter().filter(|e| restarted(e)).count(),
            1
        );
    }

    #[tokio::test]
    async fn a_request_from_a_former_port_is_no_test_of_the_tunnel() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        // b is a client of a; their tunnel runs direct.
        let (sa, _, mut events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |cfg| {
            cfg.passive.insert(OTHER);
            cfg.direct.insert(OTHER, IpAddr::from([127, 0, 0, 1]));
        })
        .await
        .unwrap();
        let (sb, _) = service(&b, Some(a.id())).await;
        let mut reported = || {
            std::iter::from_fn(|| events.try_recv().ok())
                .filter(|e| matches!(e, ProbeEvent::Direct { .. }))
                .count()
        };
        // A request from the client's former control port (it says
        // nothing about the test): the tunnel stays direct.
        let seq = FORMER_SEQ + 1;
        let out = probe_seq(&sb, OTHER, port(&sa), RTT_SIZE, wait, 0, seq, false).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        assert_eq!(reported(), 0);
        // (It answers the challenge there: only there is its tunnel tested.)
        let mut tries = 0;
        while !sa.endpoints.lock().unwrap().contains_key(&OTHER) && tries < 50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            tries += 1;
        }
        // The same from its control port: no longer reached.
        let out = probe_seq(&sb, OTHER, port(&sa), RTT_SIZE, wait, 0, 2, false).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        assert_eq!(reported(), 1);
    }

    /// What a client asks its server beside the probes of its prober says
    /// nothing against its tunnel: neither the question back about a request
    /// of a run that does not count yet (the server's daemon started again)
    /// nor one of the breakout check. The server took both for a tunnel that
    /// runs through NAT now, and made it anew. A client that says itself
    /// that it is not reached any more is believed as before.
    #[tokio::test]
    async fn a_question_of_a_client_leaves_its_tunnel_direct() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        for (direct, nat) in [(true, false), (false, false), (true, true)] {
            // b is a client of a, which runs their tunnel direct.
            let (sa, _, mut events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |cfg| {
                cfg.passive.insert(OTHER);
                cfg.direct.insert(OTHER, IpAddr::from([127, 0, 0, 1]));
            })
            .await
            .unwrap();
            let at = port(&sa);
            let (sb, ..) = service_with(&b, Some(a.id()), "127.0.0.1:0", |cfg| {
                cfg.peers.insert(OTHER, at);
                cfg.uplink = Some(UplinkTunnel {
                    peer: OTHER,
                    interface: "none".to_string(),
                    direct,
                    port: 4789,
                    nat,
                });
            })
            .await
            .unwrap();
            let mut through_nat = || {
                let gone = |e: &ProbeEvent| matches!(e, ProbeEvent::Direct { at: None, .. });
                drain(&mut events).iter().any(gone)
            };
            let stays = direct && !nat;
            // The server knows where the client is, and asks it with a run
            // that the client has not heard of yet.
            sa.endpoints.lock().unwrap().insert(OTHER, port(&sb));
            let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, wait).await;
            assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
            // (The question back was answered: that run counts now.)
            assert!(soon(|| sb.run(OTHER) == Some(sa.nonce)).await);
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(through_nat(), !stays, "asked back: {direct} {nat}");
            // The breakout check asks whether the server answers. (Told
            // once: nothing new where it ran through NAT before.)
            let (answer, rx) = oneshot::channel();
            let ask = Ask {
                peer: OTHER,
                probes: 1,
                left: false,
                answer,
            };
            answer_ask(sb.clone(), ask).await;
            assert!(rx.await.unwrap().is_some());
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(!through_nat(), "asked: {direct} {nat}");
        }
    }

    #[tokio::test]
    async fn a_client_that_stopped_answering_is_asked_where_it_was_for_a_moment() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        // b is a client of a.
        let (sa, _, _events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |cfg| {
            cfg.passive.insert(OTHER);
        })
        .await
        .unwrap();
        let (sb, _) = service(&b, Some(a.id())).await;
        let at = port(&sb);
        let asked = async |left| {
            let (answer, rx) = oneshot::channel();
            let ask = Ask {
                peer: OTHER,
                probes: 1,
                left,
                answer,
            };
            answer_ask(sa.clone(), ask).await;
            rx.await.unwrap().is_some()
        };
        // Never heard of: nothing is sent to it.
        assert!(!asked(true).await);
        sa.endpoints.lock().unwrap().insert(OTHER, at);
        assert!(asked(false).await && asked(true).await);
        // It stopped answering: only the round trips still go there,
        sa.lost_place(OTHER);
        assert!(!asked(false).await && asked(true).await);
        // for a moment.
        let Some(long_ago) = Instant::now().checked_sub(LEFT) else {
            return; // (The machine started just now.)
        };
        sa.left.lock().unwrap().insert(OTHER, (at, long_ago));
        assert!(!asked(true).await);
        // Where it is now wins over where it was.
        sa.lost_place(OTHER);
        sa.endpoints.lock().unwrap().insert(OTHER, at);
        assert_eq!(sa.place(OTHER, true), Some(at));
        // A peer that is no client has its address.
        assert_eq!(sb.place(OTHER, false), sb.place(OTHER, true));
    }

    /// A client whose request comes right after this daemon started is probed
    /// as soon as it answered the challenge there, and what it takes is told
    /// at once, before its identity, which lets its tunnel up. (Before: up to
    /// 1 s later, and in four parts, each with a reconcile of its own.)
    #[tokio::test]
    async fn a_client_is_probed_as_soon_as_its_place_is_known() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sa, table, _events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |cfg| {
            cfg.passive.insert(OTHER);
        })
        .await
        .unwrap();
        let (sb, _) = service(&b, Some(a.id())).await;
        let (events, mut heard) = mpsc::channel(16);
        let none = SocketAddr::from(([127, 0, 0, 1], 0));
        let prober = tokio::spawn(probe_peer(sa.clone(), OTHER, none, table, events));
        // (It waits for the place, just begun to.)
        tokio::time::sleep(Duration::from_millis(100)).await;
        let asked = Instant::now();
        let wait = Duration::from_millis(500);
        probe_once(&sb, OTHER, port(&sa), RTT_SIZE, wait).await;
        let mut told = Vec::new();
        while !matches!(told.last(), Some(ProbeEvent::Identity { .. })) {
            told.push(heard.recv().await.unwrap());
        }
        assert!(asked.elapsed() < Duration::from_millis(700), "{told:?}");
        assert!(
            matches!(
                told[..],
                [
                    ProbeEvent::Takes { peer: OTHER, .. },
                    ProbeEvent::LaneNotes { .. },
                    ProbeEvent::Identity {
                        state: PeerIdentity::Confirmed,
                        ..
                    }
                ]
            ),
            "{told:?}"
        );
        prober.abort();
    }

    /// Another port of a peer (a box that joins names its own): its prober is
    /// replaced. The one before may be past its last wait and goes on until
    /// the next: it notes the identity as confirmed where the new one looks,
    /// and ends before it tells. The new one tells what it finds itself.
    /// (Up to 1.5.4 it took the note for told, and the tunnel stayed down
    /// until the daemon started again.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_prober_that_takes_over_tells_the_identity_itself() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sa, table, _events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
            c.mtu_interval = Some(Duration::from_secs(300));
        })
        .await
        .unwrap();
        let (sb, _) = service(&b, Some(a.id())).await;
        let later = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        later.set_nonblocking(true).unwrap();
        let (events, mut heard) = mpsc::channel(64);
        let mut probers = BTreeMap::new();
        let mut config = sa.config.borrow().clone();
        let mut probe_at = |at: SocketAddr| {
            config.peers.insert(OTHER, at);
            sync_probers(&mut probers, &config, &sa, &table, &events);
        };
        let seen = |f: fn(&PeerProbe) -> bool| table.read().unwrap().get(&OTHER).is_some_and(f);
        let is_identity = |e: &ProbeEvent| matches!(e, ProbeEvent::Identity { .. });
        // The first one has its answer, and waits for the graphs.
        let graphs = sa.history.read().unwrap();
        probe_at(port(&sb));
        while !seen(|p| p.reachable) {
            std::thread::sleep(Duration::from_millis(1));
        }
        probe_at(later.local_addr().unwrap());
        drop(graphs);
        assert!(soon(|| seen(|p| p.identity == Some(PeerIdentity::Confirmed))).await);
        assert!(!drain(&mut heard).iter().any(is_identity), "it told nobody");
        // The peer answers the second one.
        let socket = Arc::new(UdpSocket::from_std(later).unwrap());
        let _there = service_on(socket, new_nonce(), &b, Some(a.id()), |_| {});
        let told = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if let ProbeEvent::Identity { peer, state } = heard.recv().await.unwrap() {
                    break (peer, state);
                }
            }
        });
        assert_eq!(told.await, Ok((OTHER, PeerIdentity::Confirmed)));
        for (_, task) in probers.into_values() {
            task.abort();
        }
    }

    /// A peer that did not answer (its daemon starts again) is asked on in
    /// the pause to the next probe: its first answer is there soon after it
    /// listens, not up to 6 s later. Only the probes themselves count.
    #[tokio::test]
    async fn a_peer_that_starts_again_is_found_within_a_second() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sa, table, _events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        // Its port: nothing answers there yet. (Bound all the while: closed,
        // it may go to another test before the peer starts.)
        let quiet = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        quiet.set_nonblocking(true).unwrap();
        let to = quiet.local_addr().unwrap();
        let (events, mut heard) = mpsc::channel(16);
        let prober = tokio::spawn(probe_peer(sa.clone(), OTHER, to, table.clone(), events));
        let lost = |t: &ProbeTable| t.read().unwrap().get(&OTHER).map_or(0, |e| e.lost);
        while lost(&table) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        // (What came before it listens is gone.)
        while quiet.recv(&mut [0; 2048]).is_ok() {}
        let socket = Arc::new(UdpSocket::from_std(quiet).unwrap());
        let _sb = service_on(socket, new_nonce(), &b, Some(a.id()), |_| {});
        let runs = Instant::now();
        while !matches!(
            heard.recv().await.unwrap(),
            ProbeEvent::Identity {
                state: PeerIdentity::Confirmed,
                ..
            }
        ) {}
        let took = runs.elapsed();
        assert!(took < Duration::from_secs(1), "{took:?}");
        let entry = table.read().unwrap().get(&OTHER).cloned().unwrap();
        assert_eq!(entry.recent.len(), 2, "{:?}", entry.recent);
        assert!(entry.recent[0].is_none() && entry.recent[1].is_some());
        prober.abort();
    }

    /// The other site of a join that waits here is probed on every 0.5 s:
    /// with the first answer the join is not confirmed yet, and the next one
    /// would come 5 s later, or after the measurement of its path, which
    /// waits. The start and the end of the join end a pause.
    #[tokio::test]
    async fn a_site_whose_join_waits_is_probed_often() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let answers = async |joining: Option<SiteId>| {
            let (sa, table, _events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |cfg| {
                cfg.joining = joining;
                cfg.mtu_interval = Some(Duration::from_secs(600));
            })
            .await
            .unwrap();
            let (sb, _) = service(&b, Some(a.id())).await;
            let (events, _heard) = mpsc::channel(64);
            let prober = tokio::spawn(probe_peer(sa, OTHER, port(&sb), table.clone(), events));
            tokio::time::sleep(Duration::from_millis(2200)).await;
            prober.abort();
            let entry = table.read().unwrap()[&OTHER].clone();
            (entry.recent.iter().flatten().count(), entry.pmtu.is_some())
        };
        let (joins, member) = tokio::join!(answers(Some(OTHER)), answers(Some(THIRD)));
        assert!(joins.0 >= 3 && !joins.1, "{joins:?}");
        assert_eq!(member, (1, true));
        let key = |joining| {
            let cfg = ProbeConfig {
                joining,
                ..ProbeConfig::default()
            };
            wake_key(&cfg, OTHER)
        };
        assert_ne!(key(None), key(Some(OTHER)));
        assert_eq!(key(None), key(Some(THIRD)));
    }

    /// Claims of other identities from the address of a peer whose
    /// identity is not known (anyone may send them from there) keep no
    /// request of the identity that answered this site's hello there from
    /// its keys or its answer.
    #[tokio::test]
    async fn claims_from_a_peers_address_keep_the_identity_that_answered_its_hello() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let real = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        let (sa, _, _) = service_with(&a, None, "127.0.0.1:0", |_| {}).await.unwrap();
        let (sb, _, _) = service_with(&real, None, "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        // The box at the peer's address answers a's hello with its identity.
        let answer = hello_once(&sa, OTHER, port(&sb), wait).await.unwrap();
        assert_eq!(answer.sender, real.id());
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Others claim identities from that address.
        let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..12u8 {
            let claimed = Identity::from_secret([100 + i; 32]);
            let keys = claimed.pair(&a.id()).unwrap();
            let request = own_request(1, 0, wire::Announce::default(), &claimed, [i; 16], None);
            let packet = request_packet(&request, RTT_SIZE, &keys).unwrap();
            spoofer.send_to(&packet, port(&sa)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The peer's own request is answered.
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let keys = real.pair(&a.id()).unwrap();
        let request = own_request(1, 0, wire::Announce::default(), &real, [42; 16], None);
        let packet = request_packet(&request, RTT_SIZE, &keys).unwrap();
        peer.send_to(&packet, port(&sa)).await.unwrap();
        let mut buf = [0u8; 2048];
        let answered = tokio::time::timeout(wait, peer.recv_from(&mut buf)).await;
        assert!(answered.is_ok(), "the peer's own request got no answer");
    }

    /// At a former control port the requests of a peer whose key opens
    /// them are answered (with the ports in effect) also after hellos from
    /// its network used up what is answered to what proves nothing.
    #[tokio::test]
    async fn a_former_port_answers_a_peer_after_hellos_from_its_network() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Identity::from_secret([2; 32]);
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let former = socket.local_addr().unwrap();
        let cfg = ProbeConfig {
            peers: [(OTHER, SocketAddr::new(former.ip(), 0))].into(),
            me: Some(Me(a.clone())),
            keys: [(OTHER, keys_to(&a, b.id()))].into(),
            ports: Some(wire::Ports {
                control: 51900,
                tunnel: 51901,
            }),
            ..ProbeConfig::default()
        };
        let (config, _keep) = {
            let (tx, rx) = watch::channel(cfg);
            (rx, tx)
        };
        let (nonce_tx, nonce) = watch::channel([7u8; wire::NONCE_LEN]);
        let task = tokio::spawn(answer_former(
            socket,
            config,
            nonce,
            Arc::new(AtomicU32::new(FORMER_SEQ)),
            answer_limits(),
        ));
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 2048];
        let hello = wire::hello(5, &wire::Announce::default(), &b.id());
        for _ in 0..8 {
            peer.send_to(&hello, former).await.unwrap();
        }
        while tokio::time::timeout(Duration::from_millis(200), peer.recv_from(&mut buf))
            .await
            .is_ok()
        {}
        let keys = b.pair(&a.id()).unwrap();
        let request = own_request(1, 0, wire::Announce::default(), &b, [42; 16], None);
        let packet = request_packet(&request, RTT_SIZE, &keys).unwrap();
        peer.send_to(&packet, former).await.unwrap();
        let mut got = 0;
        while tokio::time::timeout(Duration::from_millis(300), peer.recv_from(&mut buf))
            .await
            .is_ok()
        {
            got += 1;
        }
        task.abort();
        drop(nonce_tx);
        // The answer and the request with the ports in effect.
        assert_eq!(got, 2);
    }

    #[test]
    fn a_former_port_answers_hellos() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Identity::from_secret([2; 32]);
        let at = SocketAddr::from(([127, 0, 0, 1], 4000));
        let announce = |revision| wire::Announce {
            revision,
            fingerprint: [0; 32],
        };
        let cfg = ProbeConfig {
            peers: [(OTHER, SocketAddr::new(at.ip(), 0))].into(),
            me: Some(Me(a.clone())),
            announce: announce(7),
            ..ProbeConfig::default()
        };
        let answers = |packet: &[u8], from: SocketAddr| {
            let seq = AtomicU32::new(FORMER_SEQ);
            let nonce = [0; wire::NONCE_LEN];
            former_answer(&cfg, packet, from, &nonce, &mut HashMap::new(), &seq)
        };
        // A peer that does not know a's identity yet, still at the former
        // port: it learns a's and what a announces.
        let hello = wire::hello(5, &announce(2), &b.id());
        let out = answers(&hello, at);
        let [reply] = &out[..] else {
            panic!("{out:?}");
        };
        let Some(wire::Probe::HelloReply(h)) = wire::decode(reply) else {
            panic!("{reply:?}");
        };
        assert_eq!((h.seq, h.sender, h.announce.revision), (5, a.id(), 7));
        // Not from the address of a peer, nor its own hello: no answer.
        let elsewhere = SocketAddr::from(([127, 0, 0, 2], 4000));
        assert!(answers(&hello, elsewhere).is_empty());
        let own = wire::hello(6, &announce(2), &a.id());
        assert!(answers(&own, at).is_empty());
        // A peer this box reaches at another address (`local.toml`): also
        // from its address in the network.
        let cfg = ProbeConfig {
            homes: [(OTHER, elsewhere.ip())].into(),
            ..cfg.clone()
        };
        let seq = AtomicU32::new(FORMER_SEQ);
        let nonce = [0; wire::NONCE_LEN];
        let out = former_answer(&cfg, &hello, elsewhere, &nonce, &mut HashMap::new(), &seq);
        assert_eq!(out.len(), 1, "{out:?}");
    }

    /// An answer says that this box reads notes on the lanes to each peer it
    /// offers lanes (every one of an encrypted tunnel), and to no other.
    #[test]
    fn the_answer_to_a_peer_with_lanes_says_that_notes_on_them_are_read() {
        let cfg = ProbeConfig {
            lanes: [(OTHER, LaneOffer::ONE)].into(),
            unbundles: [OTHER].into(),
            ..ProbeConfig::default()
        };
        assert_eq!(cfg.more_for(OTHER), wire::MORE_LANES | wire::MORE_UNBUNDLES);
        assert_eq!(cfg.more_for(SiteId::from_bytes([77; 32])), 0);
    }

    /// A peer that probes a former port from two addresses gets the ports
    /// in effect at each, once in [`FORMER_NUDGE`] there: a copy of its
    /// request from another address keeps none from it. The addresses
    /// kept are 256 at most.
    #[test]
    fn a_former_port_tells_the_ports_at_each_address_of_a_peer() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Identity::from_secret([2; 32]);
        let keys = b.pair(&a.id()).unwrap();
        let cfg = ProbeConfig {
            ports: Some(wire::Ports {
                control: 4001,
                tunnel: 4789,
            }),
            me: Some(Me(a.clone())),
            keys: [(OTHER, keys_to(&a, b.id()))].into(),
            ..ProbeConfig::default()
        };
        let none = wire::Announce::default();
        let ask = own_request(1, 0, none, &b, [7; wire::NONCE_LEN], None);
        let ask = request_packet(&ask, RTT_SIZE, &keys).unwrap();
        let seq = AtomicU32::new(FORMER_SEQ);
        let nonce = [0; wire::NONCE_LEN];
        let mut nudged = HashMap::new();
        let answers = |nudged: &mut HashMap<_, _>, from: SocketAddr| {
            former_answer(&cfg, &ask, from, &nonce, nudged, &seq).len()
        };
        let x = SocketAddr::from(([198, 51, 100, 1], 4000));
        let y = SocketAddr::from(([203, 0, 113, 1], 4000));
        assert_eq!(answers(&mut nudged, x), 2, "the answer and the ports");
        assert_eq!(answers(&mut nudged, x), 1, "within the nudge's time");
        assert_eq!(answers(&mut nudged, y), 2, "the other address too");
        assert_eq!(answers(&mut nudged, y), 1);
        for i in 0..300 {
            let at = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);
            answers(&mut nudged, SocketAddr::from((at, 4000)));
        }
        assert_eq!(nudged.len(), NUDGED_MAX);
        assert_eq!(answers(&mut nudged, x), 2, "a flood keeps none from it");
    }

    #[tokio::test]
    async fn df_comes_back_when_a_send_without_it_is_aborted() {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        crate::sockopt::set_pmtudisc_probe(&*socket).unwrap();
        let held = socket.clone();
        let task = tokio::spawn(async move {
            let _without = WithoutDf::set(&held).unwrap();
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        let mode = || crate::sockopt::pmtudisc(&*socket).unwrap();
        assert_eq!(mode(), libc::IP_PMTUDISC_DONT);
        task.abort();
        let _ = task.await;
        assert_eq!(mode(), libc::IP_PMTUDISC_PROBE);
    }

    fn port(shared: &Shared) -> SocketAddr {
        shared.socket.local_addr().unwrap()
    }

    /// The second address of a site answers as its first, as the same run of
    /// the daemon, and comes and goes without a new one: a peer would take
    /// that for a restart.
    #[tokio::test]
    async fn a_second_address_answers_like_the_first_and_as_the_same_run() {
        let hq = Arc::new(Identity::from_secret([1; 32]));
        let lab = Arc::new(Identity::from_secret([2; 32]));
        let Some((over6, _)) = service_at(&lab, Some(hq.id()), "[::1]:0").await else {
            return; // a box without IPv6
        };
        let (over4, _) = service(&lab, Some(hq.id())).await;
        // (Free again at once, for the service.)
        let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let first = free.local_addr().unwrap();
        drop(free);
        let second = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, first.port()));
        let config = ProbeConfig {
            bind: Some(first),
            peers: [(OTHER, SocketAddr::from(([127, 0, 0, 1], 9)))].into(),
            me: Some(Me(hq.clone())),
            keys: [(OTHER, keys_to(&hq, lab.id()))].into(),
            passive: [OTHER].into(),
            ..ProbeConfig::default()
        };
        let (tx, rx) = watch::channel(config.clone());
        let (events, _events) = mpsc::channel(16);
        let (_asker, asks) = asker();
        let table = ProbeTable::default();
        let service = spawn(rx, table, events, Arc::default(), asks, teller(None).1);
        // The run that answers there, if one does.
        let run = async |shared: &Arc<Shared>, to: SocketAddr| {
            let wait = Duration::from_millis(200);
            match probe_once(shared, OTHER, to, RTT_SIZE, wait).await {
                Outcome::Answered(_, flags, _) => wire::run_tag_of(flags),
                _ => None,
            }
        };
        let mut began = None;
        for _ in 0..50 {
            began = run(&over4, first).await;
            if began.is_some() {
                break;
            }
        }
        assert!(began.is_some());
        assert_eq!(run(&over6, second).await, None, "no second address yet");
        for there in [true, false, true] {
            tx.send_replace(ProbeConfig {
                second: there.then_some(second),
                ..config.clone()
            });
            let mut now = None;
            for _ in 0..50 {
                now = run(&over6, second).await;
                if now.is_some() == there {
                    break;
                }
            }
            assert_eq!(now, began.filter(|_| there));
            assert_eq!(run(&over4, first).await, began, "the same run");
        }
        service.abort();
    }

    /// A control port that closes at once (its site needs the port itself)
    /// tells the clients the new ports a last time: they are never contacted
    /// first, and nothing they send to the old port is answered any more.
    #[tokio::test]
    async fn a_control_port_that_closes_at_once_tells_the_clients_the_new_ports() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Identity::from_secret([2; 32]);
        let keys = b.pair(&a.id()).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // (Two that differ: bound both at once.)
        let free = [(); 2].map(|()| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let [old, new] = free.map(|socket| socket.local_addr().unwrap());
        let ports = |control: SocketAddr| wire::Ports {
            control: control.port(),
            tunnel: 4789,
        };
        let mut config = ProbeConfig {
            bind: Some(old),
            ports: Some(ports(old)),
            peers: [(OTHER, SocketAddr::from(([192, 0, 2, 1], 0)))].into(),
            passive: [OTHER].into(),
            me: Some(Me(a.clone())),
            keys: [(OTHER, keys_to(&a, b.id()))].into(),
            ..ProbeConfig::default()
        };
        let (tx, rx) = watch::channel(config.clone());
        let (events, _events) = mpsc::channel(16);
        let (asker, asks) = asker();
        let probes = ProbeTable::default();
        let service = spawn(
            rx,
            probes.clone(),
            events,
            Arc::default(),
            asks,
            teller(None).1,
        );
        // The next request of the site to the client, and where from.
        let mut buf = vec![0u8; 2048];
        let mut asked = async |wait: Duration| {
            let (n, from) = tokio::time::timeout(wait, async {
                loop {
                    let (n, from) = client.recv_from(&mut buf).await.unwrap();
                    if let Some(wire::Probe::Request(_)) = wire::decode(&buf[..n]) {
                        break (n, from);
                    }
                }
            })
            .await
            .ok()?;
            Some((wire::open_request(&buf[..n], &keys).unwrap(), from))
        };
        // The client asks, and answers the challenge it gets for that.
        let hello = own_request(
            1,
            0,
            wire::Announce::default(),
            &b,
            [7; wire::NONCE_LEN],
            None,
        );
        let hello = request_packet(&hello, RTT_SIZE, &keys).unwrap();
        let mut challenge = None;
        for _ in 0..50 {
            // (Nothing listens there yet.)
            let _ = client.send_to(&hello, old).await;
            challenge = asked(Duration::from_millis(100)).await;
            if challenge.is_some() {
                break;
            }
        }
        let (request, from) = challenge.expect("no challenge");
        assert_eq!(from, old);
        let reply = |request: &wire::Request| {
            let (nonce, none) = (&request.nonce, wire::Announce::default());
            reply_packet(
                request.seq,
                request.len,
                nonce,
                0,
                None,
                &[7; wire::NONCE_LEN],
                &none,
                &b.id(),
                &keys,
            )
            .unwrap()
        };
        // (It is not asked for its round trip before.)
        let trips = asker.round_trips(OTHER, &probes);
        assert_eq!(trips.measure().await, None);
        client.send_to(&reply(&request), old).await.unwrap();
        // It is probed at once now, and is slow to answer that: its prober
        // waits for the answer when the port changes.
        let (_, from) = asked(Duration::from_secs(5)).await.expect("not probed");
        assert_eq!(from, old);
        // Its round trip is measured there too.
        let rtt = tokio::select! {
            rtt = trips.measure() => rtt,
            () = async {
                while let Some((request, from)) = asked(Duration::from_secs(5)).await {
                    client.send_to(&reply(&request), from).await.unwrap();
                }
            } => None,
        };
        assert!(
            rtt.is_some_and(|rtt| rtt < Duration::from_secs(1)),
            "{rtt:?}"
        );
        config.bind = Some(new);
        config.ports = Some(ports(new));
        tx.send_replace(config);
        let mut told = None;
        while let Some((request, from)) = asked(Duration::from_secs(1)).await {
            if request.ports == Some(ports(new)) {
                told = Some(from);
                break;
            }
        }
        assert_eq!(told, Some(old), "told from where the client still sends to");
        service.abort();
    }

    /// The last answer to a prober is known without another question.
    #[test]
    fn the_round_trip_of_the_last_answer_is_there_at_once() {
        let (probes, (asker, _asks)) = (ProbeTable::default(), asker());
        let trips = asker.round_trips(OTHER, &probes);
        assert_eq!(trips.last(), None);
        let at = Instant::now();
        let probe = PeerProbe {
            rtt_ms: Some(12.5),
            last_reply_at: Some(at),
            ..PeerProbe::default()
        };
        probes.write().unwrap().insert(OTHER, probe);
        assert_eq!(trips.last(), Some((at, Duration::from_micros(12_500))));
    }

    /// A client that does not hear its server any more at the control port
    /// it was told last (the server took the change back before it listened
    /// there, or moved while the client was off) asks it elsewhere, and
    /// follows it to the ports it uses there.
    #[tokio::test]
    async fn a_client_finds_a_server_that_moved_back() {
        let server = Arc::new(Identity::from_secret([1; 32]));
        let client = Arc::new(Identity::from_secret([2; 32]));
        let free = [(); 3].map(|()| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let [at, told, own] = free.map(|socket| socket.local_addr().unwrap());
        let ports = wire::Ports {
            control: at.port(),
            tunnel: 4789,
        };
        let (_tx, rx) = watch::channel(ProbeConfig {
            bind: Some(at),
            ports: Some(ports),
            peers: [(client.id(), SocketAddr::from(([192, 0, 2, 1], 0)))].into(),
            passive: [client.id()].into(),
            me: Some(Me(server.clone())),
            keys: [(client.id(), keys_to(&server, client.id()))].into(),
            ..ProbeConfig::default()
        });
        let (events, _events) = mpsc::channel(16);
        let (_asker, asks) = asker();
        let there = spawn(
            rx,
            ProbeTable::default(),
            events,
            Arc::default(),
            asks,
            teller(None).1,
        );
        let (_tx2, rx) = watch::channel(ProbeConfig {
            bind: Some(own),
            peers: [(server.id(), told)].into(),
            elsewhere: [(server.id(), [at.port()].into())].into(),
            me: Some(Me(client.clone())),
            keys: [(server.id(), keys_to(&client, server.id()))].into(),
            ..ProbeConfig::default()
        });
        let (events, mut heard) = mpsc::channel(16);
        let (_asker2, asks) = asker();
        let here = spawn(
            rx,
            ProbeTable::default(),
            events,
            Arc::default(),
            asks,
            teller(None).1,
        );
        let found = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                match heard.recv().await {
                    Some(ProbeEvent::Ports { peer, ports }) => break (peer, ports),
                    Some(_) => {}
                    None => panic!("the probes ended"),
                }
            }
        })
        .await;
        assert_eq!(found.expect("not found"), (server.id(), ports));
        here.abort();
        there.abort();
    }

    /// A request that brings a newer network and other ports, as that of a
    /// server that has moved: the ports are heard first, so that the network
    /// is fetched there.
    #[tokio::test]
    async fn the_ports_of_a_request_are_heard_before_its_network() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let moved = wire::Ports {
            control: 51818,
            tunnel: 51819,
        };
        let (sa, ..) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
            c.ports = Some(moved);
            c.announce.revision = 7;
        })
        .await
        .unwrap();
        let (sb, _, mut heard) = announcing(&b, a.id(), 2).await;
        let wait = Duration::from_millis(500);
        let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        let mut order = Vec::new();
        while order.len() < 2 {
            let event = tokio::time::timeout(wait, heard.recv()).await;
            match event.expect("not heard").expect("the probes ended") {
                ProbeEvent::Ports { ports, .. } => order.push(("ports", u64::from(ports.control))),
                ProbeEvent::Announce { announce, .. } => order.push(("network", announce.revision)),
                _ => {}
            }
        }
        assert_eq!(order, [("ports", 51818), ("network", 7)]);
    }

    #[test]
    fn a_client_asks_elsewhere_often_at_first() {
        let asked: Vec<u32> = (0..=30).filter(|lost| asks_elsewhere(*lost)).collect();
        assert_eq!(asked, [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 18, 24, 30]);
    }

    /// The former control port of a run before this one (the server of a
    /// client that is off started again): it answers there, and sends the
    /// client the ports in effect.
    #[tokio::test]
    async fn a_former_control_port_answers_again_after_a_start() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Identity::from_secret([2; 32]);
        let keys = b.pair(&a.id()).unwrap();
        let free = [(); 2].map(|()| std::net::UdpSocket::bind("127.0.0.1:0").unwrap());
        let [bind, former] = free.map(|socket| socket.local_addr().unwrap());
        let ports = wire::Ports {
            control: bind.port(),
            tunnel: 4789,
        };
        let mut config = ProbeConfig {
            bind: Some(bind),
            former: vec![former],
            ports: Some(ports),
            peers: [(OTHER, SocketAddr::from(([192, 0, 2, 1], 0)))].into(),
            passive: [OTHER].into(),
            me: Some(Me(a.clone())),
            keys: [(OTHER, keys_to(&a, b.id()))].into(),
            ..ProbeConfig::default()
        };
        let (tx, rx) = watch::channel(config.clone());
        let (events, _events) = mpsc::channel(16);
        let (_asker, asks) = asker();
        let service = spawn(
            rx,
            ProbeTable::default(),
            events,
            Arc::default(),
            asks,
            teller(None).1,
        );
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let none = wire::Announce::default();
        let ask = own_request(1, 0, none, &b, [7; wire::NONCE_LEN], None);
        let ask = request_packet(&ask, RTT_SIZE, &keys).unwrap();
        let mut buf = vec![0u8; 2048];
        let mut told = None;
        for _ in 0..50 {
            // (Nothing listens there yet.)
            let _ = client.send_to(&ask, former).await;
            let wait = Duration::from_millis(100);
            while let Ok(Ok((n, from))) =
                tokio::time::timeout(wait, client.recv_from(&mut buf)).await
            {
                assert_eq!(from, former);
                if let Some(wire::Probe::Request(_)) = wire::decode(&buf[..n]) {
                    told = wire::open_request(&buf[..n], &keys).unwrap().ports;
                }
            }
            if told.is_some() {
                break;
            }
        }
        assert_eq!(told, Some(ports));
        // Every peer has moved: it closes.
        config.former.clear();
        tx.send_replace(config);
        let closed = async || {
            for _ in 0..50 {
                if std::net::UdpSocket::bind(former).is_ok() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        };
        assert!(closed().await);
        service.abort();
    }

    /// A new control port one of the site's own tunnels has until it moves
    /// as well: the probes listen there as soon as it is free. (They tried
    /// again only after ten seconds.)
    #[tokio::test]
    async fn a_control_port_in_use_for_a_moment_is_taken_once_it_is_free() {
        let tunnel = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bind = tunnel.local_addr().unwrap();
        let config = ProbeConfig {
            bind: Some(bind),
            ..ProbeConfig::default()
        };
        let (_tx, rx) = watch::channel(config);
        let (events, _events) = mpsc::channel(16);
        let (_asker, asks) = asker();
        let service = spawn(
            rx,
            ProbeTable::default(),
            events,
            Arc::default(),
            asks,
            teller(None).1,
        );
        let taken = || std::net::UdpSocket::bind(bind).is_err();
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(tunnel);
        for _ in 0..60 {
            if taken() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(taken(), "nothing listens there");
        service.abort();
    }

    /// A box without WireGuard says so in its requests, and its peer notes
    /// it: its encrypted tunnels stay down for that reason, not a port.
    #[tokio::test]
    async fn a_box_without_wireguard_says_so() {
        let a = Arc::new(Identity::from_secret([4; 32]));
        let b = Arc::new(Identity::from_secret([5; 32]));
        let (sa, _, _) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
            c.no_wireguard = true;
        })
        .await
        .unwrap();
        let (sb, table_b, _) = service_with(&b, Some(a.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, Duration::from_millis(500)).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        // (Noted after the answer.)
        let without = || table_b.read().unwrap().get(&OTHER).map(|p| p.no_wireguard);
        for _ in 0..50 {
            if without() == Some(true) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(without(), Some(true));
    }

    /// A box offers lanes per tunnel in its requests; its peer notes the
    /// offer and tells it once, before the key of its WireGuard device.
    #[tokio::test]
    async fn a_box_offers_lanes_per_tunnel_and_its_peer_hears_it() {
        let a = Arc::new(Identity::from_secret([6; 32]));
        let b = Arc::new(Identity::from_secret([7; 32]));
        let offer = LaneOffer {
            n: 3,
            follow: false,
            relay: true,
        };
        let (sa, _, _) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
            c.lanes.insert(OTHER, offer);
        })
        .await
        .unwrap();
        let (sb, table_b, mut events_b) = service_with(&b, Some(a.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, Duration::from_millis(500)).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        let heard = || table_b.read().unwrap().get(&OTHER).and_then(|p| p.lanes);
        for _ in 0..50 {
            if heard().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(heard(), Some(offer));
        let told: Vec<&str> = drain(&mut events_b)
            .iter()
            .filter_map(|e| match e {
                ProbeEvent::Lanes { offer: o, .. } => {
                    assert_eq!(*o, Some(offer));
                    Some("lanes")
                }
                ProbeEvent::WireguardKey { .. } => Some("key"),
                _ => None,
            })
            .collect();
        assert_eq!(told, ["lanes", "key"]);
    }

    /// A peer that left the network is still answered for a while, and says
    /// what it always says (its ports, its version, its lanes, its key). The
    /// daemon keeps nothing of a site that is gone: back in the network, the
    /// peer is heard anew, also where nothing tidied up in between.
    #[tokio::test]
    async fn a_peer_that_comes_back_tells_everything_again() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sa, ..) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
            c.ports = Some(wire::Ports {
                control: 51818,
                tunnel: 51819,
            });
            c.lanes.insert(OTHER, LaneOffer::new(None, 4));
        })
        .await
        .unwrap();
        let free = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = free.local_addr().unwrap();
        drop(free);
        let there = ProbeConfig {
            bind: Some(at),
            peers: [(OTHER, port(&sa))].into(),
            me: Some(Me(b.clone())),
            keys: [(OTHER, keys_to(&b, a.id()))].into(),
            ..ProbeConfig::default()
        };
        let gone = ProbeConfig {
            peers: BTreeMap::new(),
            responders: [(OTHER, at.ip())].into(),
            ..there.clone()
        };
        let (tx, rx) = watch::channel(there.clone());
        let (events, mut heard) = mpsc::channel(64);
        let table = ProbeTable::default();
        let (_asker, asks) = asker();
        let tells = teller(None).1;
        let service = spawn(rx, table.clone(), events, Arc::default(), asks, tells);
        // What b hears of the next requests of a, until it is everything.
        // (Those of a run it does not know yet count once a answered a
        // challenge, of which there is one a second.)
        let mut told = async || {
            let mut told = BTreeSet::new();
            for _ in 0..40 {
                let wait = Duration::from_millis(100);
                probe_once(&sa, OTHER, at, RTT_SIZE, wait).await;
                tokio::time::sleep(wait).await;
                told.extend(drain(&mut heard).iter().filter_map(|e| match e {
                    ProbeEvent::Ports { .. } => Some("ports"),
                    ProbeEvent::Version { .. } => Some("version"),
                    ProbeEvent::Lanes { offer: Some(_), .. } => Some("lanes"),
                    ProbeEvent::WireguardKey { .. } => Some("key"),
                    _ => None,
                }));
                if told.len() == 4 {
                    break;
                }
            }
            told
        };
        let everything = BTreeSet::from(["ports", "version", "lanes", "key"]);
        assert_eq!(told().await, everything, "at first");
        tx.send_replace(gone);
        assert!(soon(|| !table.read().unwrap().contains_key(&OTHER)).await);
        assert_eq!(told().await, everything, "as one that is gone");
        tx.send_replace(there);
        assert_eq!(told().await, everything, "back");
        service.abort();
    }

    #[tokio::test]
    async fn authenticated_probes_confirm_the_right_box_only() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let c = Arc::new(Identity::from_secret([3; 32]));
        let wait = Duration::from_millis(500);

        // Both know each other: answered.
        let (sa, _) = service(&a, Some(b.id())).await;
        let (sb, table_b, mut events_b) = service_with(&b, Some(a.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        // A full-size MTU probe too.
        let out = probe_once(&sa, OTHER, port(&sb), mtu::PROBE_MAX, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        // b took the version a runs from its requests (noted after the
        // answer), and told it once.
        let version = || table_b.read().unwrap().get(&OTHER)?.version.clone();
        for _ in 0..50 {
            if version().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(version().as_deref(), Some(wanderlan_core::version_line()));
        let told: Vec<String> = drain(&mut events_b)
            .into_iter()
            .filter_map(|e| match e {
                ProbeEvent::Version {
                    peer: OTHER,
                    version,
                } => Some(version),
                _ => None,
            })
            .collect();
        assert_eq!(told, [wanderlan_core::version_line()]);
        // And the key of its WireGuard device, from inside the encryption.
        let key = table_b
            .read()
            .unwrap()
            .get(&OTHER)
            .and_then(|p| p.wireguard);
        assert_eq!(key, Some(a.wireguard_public()));
        // It has WireGuard (it does not say otherwise).
        let without = table_b.read().unwrap().get(&OTHER).map(|p| p.no_wireguard);
        assert_eq!(without, Some(false));

        // b does not know a's identity yet: it answers with the claimed one.
        let (sb2, _) = service(&b, None).await;
        let out = probe_once(&sa, OTHER, port(&sb2), RTT_SIZE, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");

        // Another box (c) at the address a expects b at: a wrong key.
        let (sc, _) = service(&c, Some(a.id())).await;
        let out = probe_once(&sa, OTHER, port(&sc), RTT_SIZE, wait).await;
        assert_eq!(out, Outcome::WrongKey);
        let (sc2, _) = service(&c, None).await;
        let out = probe_once(&sa, OTHER, port(&sc2), RTT_SIZE, wait).await;
        assert_eq!(out, Outcome::WrongKey);

        // Without the identity of the peer nothing is sent.
        let (unknown, _) = service(&a, None).await;
        let out = probe_once(&unknown, OTHER, port(&sb), RTT_SIZE, wait).await;
        assert_eq!(out, Outcome::Lost);
    }

    /// The events of a service so far.
    fn drain(events: &mut mpsc::Receiver<ProbeEvent>) -> Vec<ProbeEvent> {
        std::iter::from_fn(|| events.try_recv().ok()).collect()
    }

    /// A copy of a request of a client, sent again from elsewhere right
    /// after this daemon started, gets no test frame there, and the tunnel
    /// does not run direct to that address: only where the client answered
    /// a challenge.
    #[tokio::test]
    async fn a_copy_of_a_request_of_a_client_runs_nothing_direct_elsewhere() {
        let server = Arc::new(Identity::from_secret([1; 32]));
        let client = Identity::from_secret([2; 32]);
        let (ss, _, mut events) = service_with(&server, Some(client.id()), "127.0.0.1:0", |c| {
            c.passive.insert(OTHER);
            c.tests.insert(OTHER, (7, 4789));
        })
        .await
        .unwrap();
        let keys = client.pair(&server.id()).unwrap();
        let mut copy = own_request(
            40,
            wire::FLAG_TEST_ME | wire::FLAG_REACHED,
            wire::Announce::default(),
            &client,
            new_nonce(),
            None,
        );
        let elsewhere = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        for _ in 0..3 {
            let packet = request_packet(&copy, RTT_SIZE, &keys).unwrap();
            elsewhere.send_to(&packet, port(&ss)).await.unwrap();
            copy.seq += 1;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let told = drain(&mut events);
        assert!(
            !told
                .iter()
                .any(|e| matches!(e, ProbeEvent::Direct { at: Some(_), .. })),
            "{told:?}"
        );
        assert_eq!(ss.tests.lock().unwrap().get(&OTHER), None);
    }

    /// The first request of a client from another address asks for a test as
    /// it says that the last one reached it: that one went to the address
    /// before. It is reached at the new one once it says so after a test
    /// there.
    #[tokio::test]
    async fn what_a_client_says_is_never_about_the_test_it_asks_for() {
        let server = Arc::new(Identity::from_secret([1; 32]));
        let client = Identity::from_secret([2; 32]);
        let (ss, table, _) = service_with(&server, Some(client.id()), "127.0.0.1:0", |c| {
            c.tests.insert(OTHER, (7, 4789));
            c.direct.insert(OTHER, IpAddr::from([192, 0, 2, 7]));
        })
        .await
        .unwrap();
        let (keys, nonce) = (client.pair(&server.id()).unwrap(), new_nonce());
        let (events, _told) = mpsc::channel(16);
        let from = SocketAddr::from(([192, 0, 2, 8], 51821));
        let claims = wire::FLAG_REACHED;
        let mut direct = Vec::new();
        for (seq, flags) in [(1, claims | wire::FLAG_TEST_ME), (2, 0), (3, claims)] {
            let announce = wire::Announce::default();
            let request = own_request(seq, flags, announce, &client, nonce, None);
            direct.push(serve_direct(&ss, &table, &events, OTHER, from, &request, &keys).await);
        }
        assert_eq!(direct, [false, false, true]);
    }

    /// Copies of an old request of a client sent again and again from
    /// elsewhere (a thousand a second), right after this daemon started,
    /// keep neither its own requests from their challenge nor its run from
    /// counting: it is found where it is, the copies' source is challenged
    /// once a second at most, and only the run that answered counts.
    #[tokio::test]
    async fn a_flood_of_copies_keeps_no_client_from_its_challenge() {
        let server = Arc::new(Identity::from_secret([1; 32]));
        let client = Arc::new(Identity::from_secret([2; 32]));
        let (ss, _, mut events) = service_with(&server, Some(client.id()), "127.0.0.1:0", |c| {
            c.passive.insert(OTHER);
        })
        .await
        .unwrap();
        // (Its run has the first byte after which the next one is 0.)
        let mut run = new_nonce();
        run[0] = 255;
        let (sc, ..) = service_of_run(run, &client, Some(server.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        let heard: Arc<Mutex<Vec<ProbeEvent>>> = Arc::default();
        let collect = tokio::spawn({
            let heard = heard.clone();
            async move {
                while let Some(event) = events.recv().await {
                    heard.lock().unwrap().push(event);
                }
            }
        });
        // An old run of the client (another tag than its run now).
        let old_run = nonce_of_another_run(&sc.nonce);
        let elsewhere = Arc::new(UdpSocket::bind("127.0.0.2:0").await.unwrap());
        let challenged = Arc::new(AtomicU32::new(0));
        let listen = tokio::spawn({
            let (socket, challenged) = (elsewhere.clone(), challenged.clone());
            async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, _)) = socket.recv_from(&mut buf).await {
                    if matches!(wire::decode(&buf[..n]), Some(wire::Probe::Request(_))) {
                        challenged.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        let flood = tokio::spawn({
            let (socket, client, to) = (elsewhere.clone(), client.clone(), port(&ss));
            let keys = client.pair(&server.id()).unwrap();
            async move {
                for seq in 1..10_000 {
                    let copy =
                        own_request(seq, 0, wire::Announce::default(), &client, old_run, None);
                    let packet = request_packet(&copy, RTT_SIZE, &keys).unwrap();
                    let _ = socket.send_to(&packet, to).await;
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The client asks as it does, every few seconds (here faster).
        let config = sc.config.borrow().clone();
        for _ in 0..15 {
            send_request(&sc, &config, OTHER, port(&ss), 0).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        flood.abort();
        listen.abort();
        let endpoint = ss.endpoints.lock().unwrap().get(&OTHER).copied();
        assert_eq!(endpoint, Some(port(&sc)));
        let counted = ss.fresh.lock().unwrap()[&OTHER]
            .run
            .as_ref()
            .map(|run| run.nonce);
        assert_eq!(counted, Some(sc.nonce));
        let challenged = challenged.load(Ordering::Relaxed);
        assert!((1..=3).contains(&challenged), "{challenged}");
        collect.abort();
        let heard = heard.lock().unwrap();
        let endpoints: Vec<SocketAddr> = heard
            .iter()
            .filter_map(|e| match e {
                ProbeEvent::Endpoint { addr, .. } => Some(*addr),
                _ => None,
            })
            .collect();
        assert_eq!(endpoints, [port(&sc)]);
    }

    /// Probes of an older version say nothing of a peer whose authenticated
    /// probes count: anyone may send them from its address, or name its
    /// identity in them.
    #[tokio::test]
    async fn older_probes_count_for_nothing_while_the_authenticated_ones_do() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Identity::from_secret([2; 32]);
        let (sa, table, mut events) = service_with(&a, Some(b.id()), "127.0.0.1:0", |_| {})
            .await
            .unwrap();
        {
            let mut t = table.write().unwrap();
            let entry = t.entry(OTHER).or_default();
            entry.version = Some("1.4.0 (e666b68)".into());
            entry.requested_at = Some(Instant::now());
            entry.signs = true;
        }
        let forger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut wlp3 = b"WLP3\x01".to_vec();
        wlp3.resize(50, 0);
        wlp3.extend_from_slice(b.id().as_bytes());
        wlp3.resize(250, 0);
        for packet in [&b"WLP1 a request of an old version"[..], &wlp3] {
            forger.send_to(packet, port(&sa)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let told = drain(&mut events);
        assert!(
            !told.iter().any(|e| matches!(e, ProbeEvent::Older { .. })),
            "{told:?}"
        );
    }

    /// The keys towards identities that requests claim are derived only so
    /// often per network of the source.
    #[tokio::test]
    async fn claimed_identities_are_derived_only_so_often_per_network() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let (sa, _, _) = service_with(&a, None, "127.0.0.1:0", |_| {}).await.unwrap();
        let asker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..12u8 {
            let claimed = Identity::from_secret([100 + i; 32]);
            let keys = claimed.pair(&a.id()).unwrap();
            let request = own_request(1, 0, wire::Announce::default(), &claimed, [i; 16], None);
            let packet = request_packet(&request, RTT_SIZE, &keys).unwrap();
            asker.send_to(&packet, port(&sa)).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(sa.claimed.lock().unwrap().len(), 8);
    }

    /// Answers to what proves nothing of its source (a hello, a request
    /// that does not open, a copy) are limited per network of the source.
    #[tokio::test]
    async fn answers_to_hellos_are_limited_per_network() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Identity::from_secret([2; 32]);
        let (sa, _, _) = service_with(&a, None, "127.0.0.1:0", |_| {}).await.unwrap();
        let asker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hello = wire::hello(1, &wire::Announce::default(), &b.id());
        for _ in 0..12 {
            asker.send_to(&hello, port(&sa)).await.unwrap();
        }
        let mut answers = 0;
        let mut buf = [0u8; 2048];
        while tokio::time::timeout(Duration::from_millis(300), asker.recv_from(&mut buf))
            .await
            .is_ok()
        {
            answers += 1;
        }
        assert_eq!(answers, 4);
    }

    /// Requests of a known peer that do not count are answered too, enough
    /// for the first contacts of several boxes behind one address that
    /// start together, but not without end: anyone may send copies.
    #[tokio::test]
    async fn requests_of_a_run_that_does_not_count_yet_are_answered_up_to_a_limit() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sa, _) = service(&a, Some(b.id())).await;
        let keys = b.pair(&a.id()).unwrap();
        let asker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // The run before counts, the new one not yet.
        let before = new_nonce();
        let new = nonce_of_another_run(&before);
        let answered = async |run: wire::Nonce, many: u32| {
            for seq in 1..=many {
                let ask = own_request(seq, 0, wire::Announce::default(), &b, run, None);
                let packet = request_packet(&ask, RTT_SIZE, &keys).unwrap();
                asker.send_to(&packet, port(&sa)).await.unwrap();
            }
            let (mut n, mut buf) = (0, [0u8; 2048]);
            let wait = Duration::from_millis(300);
            while tokio::time::timeout(wait, asker.recv_from(&mut buf))
                .await
                .is_ok()
            {
                // (Not a request: the challenge for the other run.)
                n += u32::from(buf[4] != 1);
            }
            n
        };
        assert_eq!(answered(before, 1).await, 1);
        // The first contacts of four boxes: a small probe and six sizes.
        assert_eq!(answered(new, 4 * 7).await, 4 * 7);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let many = answered(new, 200).await;
        assert!((64..100).contains(&many), "{many}");
    }

    #[tokio::test]
    async fn hellos_bring_the_announces_of_peers_whose_identity_is_not_known() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        // Neither knows the other's identity (a network written by hand).
        let (sa, table_a, mut events_a) = service_with(&a, None, "127.0.0.1:0", |c| {
            c.announce.revision = 5;
        })
        .await
        .unwrap();
        let (sb, table_b, mut events_b) = service_with(&b, None, "127.0.0.1:0", |c| {
            c.announce.revision = 6;
        })
        .await
        .unwrap();
        // The answer names b and what it announces.
        let answer = hello_once(&sa, OTHER, port(&sb), wait).await.unwrap();
        assert_eq!((answer.sender, answer.announce.revision), (b.id(), 6));
        // b took what a announced, and nothing else: no reachability, no
        // identity, not that a signs.
        let heard = table_b.read().unwrap().get(&OTHER).cloned().unwrap();
        assert_eq!(heard.announce.map(|a| a.revision), Some(5));
        assert!(heard.requested_at.is_some());
        assert!(!heard.signs && !heard.reachable);
        assert!(heard.identity.is_none() && heard.last_reply_at.is_none());
        assert!(heard.ports.is_none() && heard.control_at.is_none());
        let told = drain(&mut events_b);
        assert!(
            matches!(&told[..], [ProbeEvent::Announce { peer: OTHER, announce }] if announce.revision == 5),
            "{told:?}"
        );
        // The task of a peer without a key sends hellos and takes the
        // announce of the answers alike.
        let task = tokio::spawn(hello_peer(
            sa.clone(),
            OTHER,
            port(&sb),
            table_a.clone(),
            mpsc::channel(16).0,
        ));
        let mut tries = 0;
        while announced(&table_a, OTHER).is_none() && tries < 50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            tries += 1;
        }
        task.abort();
        assert_eq!(announced(&table_a, OTHER), Some(6));
        let heard = table_a.read().unwrap().get(&OTHER).cloned().unwrap();
        assert!(!heard.signs && !heard.reachable && heard.identity.is_none());
        assert!(drain(&mut events_a).is_empty());
    }

    #[tokio::test]
    async fn a_request_of_a_peer_without_a_key_counts_only_for_its_announce() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        // b knows a only by its address (written by hand): a request from
        // there proves a key, but not that it is a's.
        let (sb, table_b, mut events_b) =
            service_with(&b, None, "127.0.0.1:0", |_| {}).await.unwrap();
        let (sa, ..) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
            c.announce.revision = 4;
            c.ports = Some(wire::Ports {
                control: 7000,
                tunnel: 7001,
            });
        })
        .await
        .unwrap();
        let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        let heard = table_b.read().unwrap().get(&OTHER).cloned().unwrap();
        assert_eq!(heard.announce.map(|a| a.revision), Some(4));
        assert!(heard.ports.is_none() && heard.control_at.is_none());
        assert!(!heard.signs && !heard.reachable);
        let told = drain(&mut events_b);
        assert!(
            matches!(&told[..], [ProbeEvent::Announce { peer: OTHER, .. }]),
            "{told:?}"
        );
    }

    #[tokio::test]
    async fn a_hello_never_counts_as_authenticated() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        // b knows a's identity: a hello from a's address is answered (a
        // learns b's announce), but counts for nothing at b.
        let (sb, table_b, mut events_b) = service_with(&b, Some(a.id()), "127.0.0.1:0", |c| {
            c.announce.revision = 6;
        })
        .await
        .unwrap();
        let (sa, _) = service(&a, None).await;
        let answer = hello_once(&sa, OTHER, port(&sb), wait).await.unwrap();
        assert_eq!((answer.sender, answer.announce.revision), (b.id(), 6));
        assert!(table_b.read().unwrap().get(&OTHER).is_none());
        assert!(drain(&mut events_b).is_empty());

        // An answer to a hello never answers an authenticated probe, even
        // with its sequence number from the address probed.
        let fake = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fake_at = fake.local_addr().unwrap();
        let claimed = b.id();
        let responder = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            while let Ok((n, from)) = fake.recv_from(&mut buf).await {
                let Some(wire::Probe::Request(r)) = wire::decode(&buf[..n]) else {
                    continue;
                };
                let hello = wire::Hello {
                    seq: r.seq,
                    flags: 0,
                    announce: wire::Announce {
                        revision: 9,
                        fingerprint: [0; 32],
                    },
                    sender: claimed,
                };
                let answer = wire::hello_reply(&hello, &hello.announce, &claimed);
                let _ = fake.send_to(&answer, from).await;
            }
        });
        let (keyed, table_keyed, mut events_keyed) =
            service_with(&a, Some(b.id()), "127.0.0.1:0", |_| {})
                .await
                .unwrap();
        let out = probe_once(&keyed, OTHER, fake_at, RTT_SIZE, wait).await;
        assert_eq!(out, Outcome::Lost);
        assert_eq!(announced(&table_keyed, OTHER), None);
        assert!(drain(&mut events_keyed).is_empty());
        responder.abort();

        // A peer with a key is probed, only one without gets hellos.
        let (events, _rx) = mpsc::channel(16);
        for (service, hellos) in [(&keyed, false), (&sa, true)] {
            let mut probers = BTreeMap::new();
            let cfg = service.config.borrow().clone();
            sync_probers(&mut probers, &cfg, service, &table_keyed, &events);
            let (target, task) = probers.remove(&OTHER).unwrap();
            task.abort();
            assert_eq!(matches!(target, Target::Hello(_)), hellos, "{target:?}");
        }
    }

    #[tokio::test]
    async fn probes_run_over_ipv6() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let wait = Duration::from_millis(500);
        let Some((sa, _)) = service_at(&a, Some(b.id()), "[::1]:0").await else {
            return; // No IPv6 here.
        };
        let (sb, table_b) = service_at(&b, Some(a.id()), "[::1]:0").await.unwrap();
        let out = probe_once(&sa, OTHER, port(&sb), RTT_SIZE, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        // The largest probe of IPv6: its packet 20 bytes longer, the same
        // payload as over IPv4.
        let full = mtu::Family::V6.probe_max();
        let out = probe_once(&sa, OTHER, port(&sb), full, wait).await;
        assert!(matches!(out, Outcome::Answered(..)), "{out:?}");
        // b took a's requests (a signs its changes, as every site that
        // speaks these probes).
        let signs = table_b.read().unwrap().get(&OTHER).map(|p| p.signs);
        assert_eq!(signs, Some(true));
    }

    #[test]
    fn a_confirmed_peer_stays_confirmed() {
        let mut told = None;
        let table: ProbeTable = Arc::new(RwLock::new(BTreeMap::new()));
        let ok = Outcome::Answered(Duration::from_millis(1), 0, 0);
        assert_eq!(
            identity_change(&table, A, true, Outcome::WrongKey, &mut told),
            Some(PeerIdentity::WrongKey)
        );
        assert_eq!(
            identity_change(&table, A, true, Outcome::Lost, &mut told),
            None
        );
        assert_eq!(
            identity_change(&table, A, true, ok, &mut told),
            Some(PeerIdentity::Confirmed)
        );
        assert_eq!(
            identity_change(&table, A, true, Outcome::WrongKey, &mut told),
            None
        );
        assert_eq!(identity_change(&table, A, false, ok, &mut told), None);
    }

    #[test]
    fn a_client_goes_direct_at_once_and_back_only_after_two_failed_tests() {
        let now = Instant::now();
        let mut t = UplinkTest::new(false);
        assert_eq!((t.flags(), t.direct()), (0, false));
        // Not reached: the next test in 5 minutes.
        assert_eq!(t.result(false, now), None);
        assert_eq!(t.next, now + TEST_NAT);
        assert_eq!(t.result(true, now), Some(true));
        assert_eq!(t.flags(), wire::FLAG_REACHED);
        // Direct only once the server says so too.
        assert!(!t.direct());
        t.answer(wire::FLAG_DIRECT, false, now);
        assert!(t.direct());
        // One failed test: still direct, tested again soon.
        assert_eq!(t.result(false, now), None);
        assert!(t.direct());
        assert_eq!(t.next, now + TEST_LATER);
        assert_eq!(t.result(false, now), Some(false));
        assert!(!t.direct());
        // The pause doubles after going back.
        assert_eq!(t.next, now + 2 * TEST_NAT);
        // Reached again for as long as that pause: it is short again.
        assert_eq!(t.result(true, now), Some(true));
        assert_eq!(t.result(true, now + TEST_NAT), None);
        assert_eq!(t.pause, 2 * TEST_NAT);
        assert_eq!(t.result(true, now + 2 * TEST_NAT), None);
        assert_eq!(t.pause, TEST_NAT);
        // A server that stops running direct: tested again after the gap.
        let mut t = UplinkTest::new(true);
        t.result(true, now);
        t.answer(0, false, now);
        assert!(!t.direct());
        assert_eq!(t.next, now + TEST_MIN_GAP + Duration::from_secs(1));
    }

    /// A client whose tunnel runs direct at `A` is seen at `B` from now on.
    /// The modes at both ends (server, client) after each of its requests;
    /// `asks`: the test that is due falls on the first of them; `through`:
    /// the tests get through to `B`.
    fn after_a_move(asks: bool, through: bool) -> Vec<(bool, bool)> {
        let [a, b] = [7, 8].map(|n| SocketAddr::from(([192, 0, 2, n], 51821)));
        let mut now = Instant::now();
        let mut client = UplinkTest::new(true);
        client.result(true, now);
        client.next = now + if asks { RTT_INTERVAL } else { TEST_DIRECT };
        // At the server: where it runs direct, and its last test.
        let (mut running, mut tested) = (Some(a.ip()), Some(a.ip()));
        let mut modes = Vec::new();
        for _ in 0..60 {
            now += RTT_INTERVAL;
            let ask = now >= client.next;
            let request = wire::Request {
                seq: 1,
                len: usize::from(RTT_SIZE),
                flags: client.flags() | if ask { wire::FLAG_TEST_ME } else { 0 },
                announce: wire::Announce::default(),
                sender: A,
                nonce: [1; wire::NONCE_LEN],
                ports: None,
                wireguard: [0; 32],
                version: String::new(),
            };
            running = reached_at(&request, b, tested, running, false);
            if ask {
                tested = Some(b.ip());
                client.result(through, now);
            }
            let said = if running.is_some() {
                wire::FLAG_DIRECT
            } else {
                0
            };
            client.answer(said, ask && through, now);
            modes.push((running.is_some(), client.direct()));
        }
        modes
    }

    #[test]
    fn a_client_that_moved_behind_a_nat_runs_direct_no_more_until_a_test_gets_through() {
        for asks in [false, true] {
            // Behind a NAT: through it from the first request on, for good.
            assert_eq!(after_a_move(asks, false), [(false, false); 60]);
            // At an address that is reached too: direct again after a test.
            let modes = after_a_move(asks, true);
            assert_eq!(modes[0], (false, false));
            let back = modes.iter().position(|m| *m == (true, true)).unwrap();
            assert!(back <= 6, "{back}");
            assert!(modes[back..].iter().all(|m| *m == (true, true)));
        }
    }

    /// The daemon of the server starts again, the client stays where it is:
    /// the server knows what ran direct ([`crate::direct`]), and nothing
    /// changes at either end.
    #[test]
    fn a_server_that_starts_again_still_runs_its_client_direct() {
        let now = Instant::now();
        let from = SocketAddr::from(([192, 0, 2, 7], 51821));
        let mut client = UplinkTest::new(true);
        client.result(true, now);
        let request = wire::Request {
            seq: 1,
            len: usize::from(RTT_SIZE),
            flags: client.flags(),
            announce: wire::Announce::default(),
            sender: A,
            nonce: [1; wire::NONCE_LEN],
            ports: None,
            wireguard: [0; 32],
            version: String::new(),
        };
        // (No test since its start.)
        let running = reached_at(&request, from, None, Some(from.ip()), false);
        assert_eq!(running, Some(from.ip()));
        client.answer(wire::FLAG_DIRECT, false, now);
        assert!(client.direct());
        assert_eq!(client.next, now + TEST_DIRECT);
    }

    #[test]
    fn a_client_set_to_nat_here_is_never_reached() {
        let request = |flags| wire::Request {
            seq: 1,
            len: usize::from(RTT_SIZE),
            flags,
            announce: wire::Announce::default(),
            sender: A,
            nonce: [1; wire::NONCE_LEN],
            ports: None,
            wireguard: [0; 32],
            version: String::new(),
        };
        let from = SocketAddr::from(([192, 0, 2, 7], 51821));
        let ip = from.ip();
        let reached = request(wire::FLAG_REACHED);
        // Tested at its address and the frame came through: direct; it
        // stays so while the client says so.
        assert_eq!(reached_at(&reached, from, Some(ip), None, false), Some(ip));
        assert_eq!(reached_at(&reached, from, None, Some(ip), false), Some(ip));
        assert_eq!(
            reached_at(&request(0), from, Some(ip), Some(ip), false),
            None
        );
        // Set to nat here: never, whatever the client says.
        assert_eq!(reached_at(&reached, from, Some(ip), Some(ip), true), None);
    }

    #[test]
    fn only_requests_newer_than_all_before_count() {
        let a = [1; wire::NONCE_LEN];
        let b = [2; wire::NONCE_LEN];
        let t0 = Instant::now();
        let second = Duration::from_secs(1);
        let mut f = Fresh::default();
        // Nothing is known of the peer: only its answer says its run.
        assert_eq!(f.check(a, 5, t0), Seen::Unproven);
        assert_eq!(f.heard(Said::Run(a), t0), REACHABLE);
        assert_eq!(f.check(a, 5, t0), Seen::Fresh);
        // The number must grow; a copy of the last one is stale too.
        assert_eq!(f.check(a, 5, t0), Seen::Stale);
        assert_eq!(f.check(a, 4, t0), Seen::Stale);
        assert_eq!(f.check(a, 6, t0), Seen::Fresh);
        // A former control port counts in a lane of its own.
        assert_eq!(f.check(a, FORMER_SEQ + 1, t0), Seen::Fresh);
        assert_eq!(f.check(a, 7, t0), Seen::Fresh);
        assert_eq!(f.check(a, FORMER_SEQ + 1, t0), Seen::Stale);
        assert_eq!(f.check(a, FORMER_SEQ + 2, t0), Seen::Fresh);
        // Another run counts once an answer says it, at once, and is a
        // start; the one before never counts again, however long ago.
        assert_eq!(f.check(b, 1, t0 + second), Seen::Unproven);
        assert_eq!(f.check(a, 8, t0 + second), Seen::Fresh);
        let started = f.heard(Said::Run(b), t0 + 2 * second);
        assert_eq!(started.restarted, Some(t0 + 2 * second));
        assert!(started.reachable);
        let again = f.answered_for(b, t0 + 2 * second);
        assert_eq!(again, Heard::default(), "counted already");
        assert_eq!(f.check(b, 1, t0 + 2 * second), Seen::Fresh);
        assert_eq!(f.check(a, 9, t0 + 2 * second), Seen::Unproven);
        assert_eq!(f.check(a, 10, t0 + 3600 * second), Seen::Unproven);
        // The same run says so with every answer: no start.
        assert_eq!(f.heard(Said::Run(b), t0 + 3 * second), Heard::default());
        assert_eq!(f.check(b, 1, t0 + 3 * second), Seen::Stale);
        // An answer to an earlier probe, overtaken: it says nothing.
        assert_eq!(f.heard(Said::Run(a), t0 + second), Heard::default());
        assert_eq!(f.check(b, 2, t0 + 3 * second), Seen::Fresh);
    }

    #[test]
    fn a_narrower_path_is_measured_again_less_and_less_often() {
        let s = Duration::from_secs;
        let every = s(300);
        let mut recheck = None;
        // At what this box sends: every interval.
        assert_eq!(
            mtu_wait(Some(1500), None, false, every, &mut recheck),
            every
        );
        assert_eq!(recheck, None);
        // Lowered below what this box sends: soon again, then at twice the
        // pause each time, up to the interval.
        let mut waits = vec![mtu_wait(Some(1223), Some(1500), true, every, &mut recheck)];
        for _ in 0..5 {
            waits.push(mtu_wait(Some(1223), Some(1223), true, every, &mut recheck));
        }
        assert_eq!(waits, [s(30), s(60), s(120), s(240), every, every]);
        // A failed or void measurement is tried again soon and keeps the
        // pause.
        assert_eq!(
            mtu_wait(None, Some(1223), true, every, &mut recheck),
            MTU_RETRY
        );
        assert_eq!(recheck, Some(every));
        // Narrower still: from the start.
        assert_eq!(
            mtu_wait(Some(1100), Some(1223), true, every, &mut recheck),
            MTU_RECHECK
        );
        // Back at what this box sends: every interval.
        assert_eq!(
            mtu_wait(Some(1500), Some(1100), false, every, &mut recheck),
            every
        );
        assert_eq!(recheck, None);
        // A shorter interval bounds every pause.
        assert_eq!(
            mtu_wait(Some(1223), Some(1500), true, s(10), &mut recheck),
            s(10)
        );
        assert_eq!(mtu_wait(None, Some(1223), true, s(10), &mut recheck), s(10));
    }

    #[tokio::test]
    async fn a_peer_that_stopped_answering_makes_no_size_too_large() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sa, _) = service(&a, Some(b.id())).await;
        let (sb, _) = service(&b, Some(a.id())).await;
        let sizer = |target| Sizer {
            shared: &sa,
            name: OTHER,
            target,
            timeout: Duration::from_millis(100),
            flags: 0,
        };
        let full = mtu::PROBE_MAX;
        assert_eq!(
            sizer(port(&sb)).fit(full, MTU_ATTEMPTS, false).await,
            Fit::Fits
        );
        // Nothing answers there (its daemon starts again): no size is too
        // large there, and what the fragments did stays as it was.
        let quiet = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let gone = sizer(quiet.local_addr().unwrap());
        assert_eq!(gone.fit(full, MTU_ATTEMPTS, false).await, Fit::Silent);
        let encap = mtu::Encap::plain(mtu::Family::V4);
        let tested = fragments_lost(gone, encap, Some(1400)).await;
        assert_eq!(tested, FragTest::Void);
        // Where the peer answers: found.
        let tested = fragments_lost(sizer(port(&sb)), encap, Some(1400)).await;
        assert_eq!(tested, FragTest::Found(Some(false)));
    }

    /// A way to `to` that loses every IPv4 packet larger than `path`.
    async fn narrow(to: SocketAddr, path: usize) -> SocketAddr {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = relay.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let mut prober = None;
            while let Ok((n, from)) = relay.recv_from(&mut buf).await {
                let next = if from == to {
                    prober
                } else {
                    prober = Some(from);
                    (n + wire::IP_UDP <= path).then_some(to)
                };
                if let Some(next) = next {
                    let _ = relay.send_to(&buf[..n], next).await;
                }
            }
        });
        at
    }

    /// A way to `to` that takes packets of 1500 bytes and hands on every
    /// fifth one larger than `limit` only after the next one.
    async fn mixing(to: SocketAddr, limit: usize) -> SocketAddr {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = relay.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let (mut prober, mut large) = (None, 0u32);
            let mut held: Option<Vec<u8>> = None;
            loop {
                let wait = Duration::from_millis(5);
                let got = tokio::time::timeout(wait, relay.recv_from(&mut buf)).await;
                let Ok(got) = got else {
                    // (Nothing came after it.)
                    if let Some(late) = held.take() {
                        let _ = relay.send_to(&late, to).await;
                    }
                    continue;
                };
                let Ok((n, from)) = got else { break };
                if from == to {
                    if let Some(prober) = prober {
                        let _ = relay.send_to(&buf[..n], prober).await;
                    }
                    continue;
                }
                prober = Some(from);
                let size = n + wire::IP_UDP;
                if size > 1500 {
                    continue;
                }
                large += u32::from(size > limit);
                if size > limit && large.is_multiple_of(5) && held.is_none() {
                    held = Some(buf[..n].to_vec());
                    continue;
                }
                let _ = relay.send_to(&buf[..n], to).await;
                if let Some(late) = held.take() {
                    let _ = relay.send_to(&late, to).await;
                }
            }
        });
        at
    }

    /// Where the larger packets arrive out of order, the prober finds the
    /// largest that do not, and says so; where all keep it, or none do, it
    /// names no size.
    #[tokio::test]
    async fn the_prober_finds_the_size_that_keeps_its_order() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let one = async |limit: usize| {
            let (sb, _) = service(&b, Some(a.id())).await;
            let (sa, table, _) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
                c.mtu_interval = Some(Duration::from_secs(300));
                c.encrypted.insert(OTHER);
                c.order.insert(OTHER, None);
            })
            .await
            .unwrap();
            let way = mixing(port(&sb), limit).await;
            let (events, mut told) = mpsc::channel(16);
            let prober = tokio::spawn(probe_peer(sa, OTHER, way, table.clone(), events));
            // (What is in use meanwhile is told, too: the last one counts, once
            // the search is over.)
            let found = || {
                let table = table.read().unwrap();
                let status = table.get(&OTHER)?.order.as_ref()?;
                status.found
            };
            let heard = tokio::time::timeout(Duration::from_secs(60), async {
                let mut heard = None;
                loop {
                    tokio::select! {
                        event = told.recv() => match event {
                            Some(ProbeEvent::Order { peer, kept }) => {
                                assert_eq!(peer, OTHER);
                                heard = Some(kept);
                            }
                            Some(_) => {}
                            None => panic!("the prober ended"),
                        },
                        () = tokio::time::sleep(Duration::from_millis(50)) => {
                            if let Some(kept) = heard.filter(|_| found().is_some()) {
                                break kept;
                            }
                        }
                    }
                }
            })
            .await
            .expect("no order found");
            prober.abort();
            let is = match heard {
                Kept::All => OrderFound::All,
                Kept::UpTo(_) => OrderFound::UpTo,
                Kept::None => OrderFound::None,
            };
            assert_eq!(found(), Some(is));
            heard
        };
        let found = tokio::join!(one(1500), one(1460), one(0));
        assert_eq!(found, (Kept::All, Kept::UpTo(1452), Kept::None));
    }

    /// The tunnel is built once the controller hears that the peer proved
    /// its identity: it has the size the path takes by then, and the search
    /// after it begins there.
    #[tokio::test]
    async fn the_first_contact_tells_the_size_before_the_identity() {
        let a = Arc::new(Identity::from_secret([1; 32]));
        let b = Arc::new(Identity::from_secret([2; 32]));
        let (sb, _) = service(&b, Some(a.id())).await;
        for (path, first, found) in [
            (1700, Some(1614), Some(1614)),
            (1500, Some(1500), Some(1500)),
            (1492, Some(1492), Some(1492)),
            (1450, Some(1420), None),
            (1000, None, None),
        ] {
            let (sa, table, _) = service_with(&a, Some(b.id()), "127.0.0.1:0", |c| {
                c.mtu_interval = Some(Duration::from_secs(300));
                c.encrypted.insert(OTHER);
            })
            .await
            .unwrap();
            let way = narrow(port(&sb), path).await;
            let (events, mut told) = mpsc::channel(16);
            let prober = tokio::spawn(probe_peer(sa, OTHER, way, table, events));
            let mut next = async || {
                tokio::time::timeout(Duration::from_secs(5), told.recv())
                    .await
                    .unwrap()
                    .unwrap()
            };
            let mut sizes = Vec::new();
            loop {
                match next().await {
                    ProbeEvent::Pmtu { target, pmtu, .. } => {
                        assert_eq!(target, way);
                        sizes.push(pmtu);
                    }
                    ProbeEvent::Identity { state, .. } => {
                        assert_eq!(state, PeerIdentity::Confirmed);
                        break;
                    }
                    _ => {}
                }
            }
            assert_eq!(sizes, Vec::from_iter(first), "a path of {path}");
            // (The search on the other paths takes longer.)
            while found.is_some() {
                if let ProbeEvent::Pmtu { pmtu, .. } = next().await {
                    assert_eq!(Some(pmtu), found, "a path of {path}");
                    break;
                }
            }
            prober.abort();
        }
    }

    #[test]
    fn the_window_is_limited() {
        let table: ProbeTable = Arc::new(RwLock::new(BTreeMap::new()));
        for _ in 0..RTT_WINDOW + 10 {
            update_reachability(&table, A, "a", Some(Duration::from_millis(5)));
        }
        let t = table.read().unwrap();
        assert_eq!(t[&A].recent.len(), RTT_WINDOW);
    }
}
