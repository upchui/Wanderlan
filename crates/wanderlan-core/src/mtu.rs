//! Path MTU measurement and MSS calculation.
//!
//! The daemon measures the path MTU to every peer with UDP probes that have
//! the DF bit set, using a binary search over the probe size ([`search`]),
//! later from the last result ([`search_from`]). The TCP MSS for traffic
//! through the tunnel is derived from it:
//!
//! `MSS = PMTU - 20 (outer IPv4) - 8 (UDP) - 8 (VXLAN) - 18 (Ethernet + VLAN tag) - 40 (inner IPv4 + TCP)`
//!
//! A network whose sites have IPv6 addresses sends its tunnel packets over
//! IPv6: the outer header takes 40 bytes instead of 20 ([`Family`]), and
//! the probes start at the IPv6 minimum MTU (1280). An encrypted tunnel
//! runs its VXLAN packets through WireGuard, which pads them to a multiple
//! of 16 bytes: its MSS follows [`Encap::inner_limit`].

use std::future::Future;
use std::net::IpAddr;

/// Outer IPv4 header.
pub const OUTER_IP: u16 = 20;
/// UDP header of the tunnel packets.
pub const UDP: u16 = 8;
/// VXLAN header.
pub const VXLAN: u16 = 8;
/// Inner Ethernet header plus one VLAN tag.
pub const ETHERNET_VLAN: u16 = 18;
/// Inner IPv4 and TCP headers.
pub const INNER_IP_TCP: u16 = 40;
/// Additional header size of IPv6 compared to IPv4.
pub const IPV6_EXTRA: u16 = 20;
/// Total overhead between path MTU and MSS (over IPv4).
pub const MSS_OVERHEAD: u16 = OUTER_IP + UDP + VXLAN + ETHERNET_VLAN + INNER_IP_TCP;

/// Smallest probe size (minimum IPv4 MTU).
pub const PROBE_MIN: u16 = 576;
/// Largest probe size worth testing: a full 1500-byte inner packet plus all
/// encapsulation headers. Paths at least this large never fragment (over
/// IPv4; see [`Family::probe_max`]).
pub const PROBE_MAX: u16 = 1500 + ETHERNET_VLAN + VXLAN + UDP + OUTER_IP;
/// Largest MSS that makes sense with the 1500-byte inner MTU.
pub const MSS_LIMIT: u16 = 1500 - INNER_IP_TCP;
/// What WireGuard adds to a packet besides its outer IP and UDP headers:
/// the header of a data message (type, receiver index, counter: 16 bytes)
/// and the Poly1305 tag (16 bytes).
pub const WIREGUARD: u16 = 32;
/// WireGuard pads what it encrypts (a packet of its device) to a multiple
/// of 16 bytes, but never beyond the MTU of the device
/// (`calculate_skb_padding`): up to 15 bytes, none for a packet of the
/// full MTU.
pub const WIREGUARD_PADDING_MULTIPLE: u16 = 16;
/// The MTU of a WireGuard device of wanderlan: a full 1500-byte inner
/// packet in the VXLAN tunnel inside it (over IPv4, between the inner
/// addresses): 1554.
pub const WIREGUARD_MTU: u16 = 1500 + Family::V4.encap();

/// The family of the outer packets of a tunnel: that of the addresses of
/// its two ends (see `config::Site::address_toward`). It sets the sizes of the outer
/// headers and of the probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    /// IPv4 (every network of older versions).
    #[default]
    V4,
    /// IPv6.
    V6,
}

impl Family {
    /// The family of `address` (an IPv4-mapped IPv6 address is IPv4).
    pub fn of(address: IpAddr) -> Self {
        if address.to_canonical().is_ipv6() {
            Self::V6
        } else {
            Self::V4
        }
    }

    /// True for IPv6.
    pub const fn is_v6(self) -> bool {
        matches!(self, Self::V6)
    }

    /// The outer IP header: 20 or 40 bytes.
    pub const fn outer_ip(self) -> u16 {
        match self {
            Self::V4 => OUTER_IP,
            Self::V6 => OUTER_IP + IPV6_EXTRA,
        }
    }

    /// IP and UDP headers in front of a UDP payload: 28 or 48 bytes.
    pub const fn ip_udp(self) -> u16 {
        self.outer_ip() + UDP
    }

    /// Smallest probe: the minimum MTU of the family (576 or 1280); every
    /// path of the family carries it.
    pub const fn probe_min(self) -> u16 {
        match self {
            Self::V4 => PROBE_MIN,
            Self::V6 => 1280,
        }
    }

    /// Largest probe worth testing: a full 1500-byte inner packet in its
    /// tunnel packet (1554 or 1574). Paths at least this large never
    /// fragment.
    pub const fn probe_max(self) -> u16 {
        1500 + self.encap()
    }

    /// Bytes between the inner IP packet and the tunnel packet on the path:
    /// outer IP, UDP, VXLAN, inner Ethernet with a VLAN tag (54 or 74).
    pub const fn encap(self) -> u16 {
        self.outer_ip() + UDP + VXLAN + ETHERNET_VLAN
    }

    /// Overhead between path MTU and MSS: the encapsulation and the inner
    /// IPv4 and TCP headers (94 or 114).
    pub const fn mss_overhead(self) -> u16 {
        self.encap() + INNER_IP_TCP
    }

    /// IPv4 MSS for a path MTU through a tunnel of this family.
    pub fn mss_for_pmtu(self, pmtu: u16) -> u16 {
        pmtu.saturating_sub(self.mss_overhead()).min(MSS_LIMIT)
    }

    /// The size of the IPv4 packet with the UDP payload of a packet of
    /// `ip_size` bytes of this family: the probes ([`wire`]) are encoded by
    /// the size of their packet over IPv4.
    pub const fn as_v4_size(self, ip_size: u16) -> u16 {
        ip_size.saturating_sub(self.outer_ip() - OUTER_IP)
    }

    /// `IPv4` or `IPv6`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::V4 => "IPv4",
            Self::V6 => "IPv6",
        }
    }
}

/// How the packets of a tunnel are wrapped on the path: the family of the
/// outer packets and whether the VXLAN tunnel runs inside WireGuard.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Encap {
    /// The family of the packets on the path.
    pub family: Family,
    /// The VXLAN tunnel runs inside WireGuard: its packets (always IPv4,
    /// between the inner addresses) are encrypted into WireGuard packets
    /// of `family`.
    pub wireguard: bool,
}

impl Encap {
    /// A tunnel in the clear.
    pub const fn plain(family: Family) -> Self {
        Self {
            family,
            wireguard: false,
        }
    }

    /// Bytes between the inner IP packet and the packet on the path, at
    /// most. In the clear [`Family::encap`] (54 or 74). Through WireGuard
    /// the outer IP and UDP headers (28 or 48), [`WIREGUARD`] (32), the
    /// VXLAN tunnel inside over IPv4 (54) and up to 15 bytes of padding
    /// ([`WIREGUARD_PADDING_MULTIPLE`]): 129 or 149. How much padding a
    /// packet gets depends on its size: [`Self::inner_limit`] counts it
    /// exactly, the shaper the most for every packet (cake takes one
    /// overhead).
    pub const fn overhead(self) -> u16 {
        self.unpadded() + self.padding_max()
    }

    /// [`Self::overhead`] without WireGuard's padding (54 or 74; 114 or 134
    /// through WireGuard).
    const fn unpadded(self) -> u16 {
        if self.wireguard {
            self.family.ip_udp() + WIREGUARD + Family::V4.encap()
        } else {
            self.family.encap()
        }
    }

    /// The most padding WireGuard adds: 15 bytes (none in the clear).
    const fn padding_max(self) -> u16 {
        if self.wireguard {
            WIREGUARD_PADDING_MULTIPLE - 1
        } else {
            0
        }
    }

    /// The largest inner IP packet (in a frame with a VLAN tag) that
    /// crosses a path of `pmtu` bytes in one packet; `None` where every
    /// frame does (from [`Self::probe_max`] on). In the clear the path less
    /// [`Self::overhead`]. Through WireGuard what it encrypts (the VXLAN
    /// packet) may take the path less the outer headers and [`WIREGUARD`],
    /// rounded down to a multiple of 16 (the padding fills it up to one),
    /// less the VXLAN tunnel inside (54): 1386 on a path of 1500 over IPv4,
    /// 1354 over IPv6.
    pub const fn inner_limit(self, pmtu: u16) -> Option<u16> {
        if pmtu >= self.probe_max() {
            None
        } else if self.wireguard {
            let room = pmtu.saturating_sub(self.family.ip_udp() + WIREGUARD);
            Some((room - room % WIREGUARD_PADDING_MULTIPLE).saturating_sub(Family::V4.encap()))
        } else {
            Some(pmtu.saturating_sub(self.overhead()))
        }
    }

    /// IPv4 MSS for a path MTU through such a tunnel: the largest inner
    /// packet ([`Self::inner_limit`]) less the inner IPv4 and TCP headers,
    /// [`MSS_LIMIT`] where every frame fits.
    pub fn mss_for_pmtu(self, pmtu: u16) -> u16 {
        self.inner_limit(pmtu).map_or(MSS_LIMIT, |limit| {
            limit.saturating_sub(INNER_IP_TCP).min(MSS_LIMIT)
        })
    }

    /// The smallest path MTU whose MSS ([`Self::mss_for_pmtu`]) is `mss`,
    /// for an MSS that it gives: the MSS, the inner IPv4 and TCP headers
    /// and [`Self::overhead`] without padding (94 or 114; 154 or 174
    /// through WireGuard).
    pub const fn pmtu_for_mss(self, mss: u16) -> u16 {
        mss.saturating_add(self.unpadded() + INNER_IP_TCP)
    }

    /// The path MTU from which every frame crosses in one packet, a full
    /// 1500-byte inner packet too: in the clear 1500 and [`Self::overhead`]
    /// (1554 or 1574); through WireGuard a full packet of its device in its
    /// WireGuard packet, padded no further ([`WIREGUARD_MTU`]): 1614 or
    /// 1634.
    pub const fn probe_max(self) -> u16 {
        if self.wireguard {
            self.family.ip_udp() + WIREGUARD + WIREGUARD_MTU
        } else {
            1500 + self.overhead()
        }
    }
}

impl From<Family> for Encap {
    /// A tunnel of `family` in the clear.
    fn from(family: Family) -> Self {
        Self::plain(family)
    }
}

/// IPv4 MSS for a path MTU through a tunnel over IPv4.
pub fn mss_for_pmtu(pmtu: u16) -> u16 {
    Family::V4.mss_for_pmtu(pmtu)
}

/// IPv6 MSS corresponding to an IPv4 MSS.
pub fn mss_ipv6(mss: u16) -> u16 {
    mss.saturating_sub(IPV6_EXTRA)
}

/// Finds the largest size in `lo..=hi` for which `probe` succeeds, assuming
/// that sizes below a working size also work. Returns `None` if even `lo`
/// fails. `hi` is tried first, so an unconstrained path needs one probe.
pub async fn search<F, Fut>(lo: u16, hi: u16, mut probe: F) -> Option<u16>
where
    F: FnMut(u16) -> Fut,
    Fut: Future<Output = bool>,
{
    if lo > hi {
        return None;
    }
    if probe(hi).await {
        return Some(hi);
    }
    if !probe(lo).await {
        return None;
    }
    Some(bisect(lo, hi, &mut probe).await)
}

/// [`search`] from the last result `last`: where the path is as it was, two
/// probes confirm it (`last` works, one byte more does not; `probe` may try
/// that one only once, a loss keeps the last value). Otherwise it searches
/// on above or below `last`. Without a last result, or with one outside
/// `lo..=hi`, the full [`search`].
pub async fn search_from<F, Fut>(lo: u16, hi: u16, last: Option<u16>, mut probe: F) -> Option<u16>
where
    F: FnMut(u16) -> Fut,
    Fut: Future<Output = bool>,
{
    let Some(last) = last.filter(|l| (lo..=hi).contains(l)) else {
        return search(lo, hi, probe).await;
    };
    if !probe(last).await {
        // Smaller now.
        if last == lo || !probe(lo).await {
            return None;
        }
        return Some(bisect(lo, last, &mut probe).await);
    }
    if last == hi || !probe(last + 1).await {
        return Some(last);
    }
    // Larger now.
    if probe(hi).await {
        return Some(hi);
    }
    Some(bisect(last + 1, hi, &mut probe).await)
}

/// The largest working size between `good` (works) and `bad` (does not).
async fn bisect<F, Fut>(mut good: u16, mut bad: u16, probe: &mut F) -> u16
where
    F: FnMut(u16) -> Fut,
    Fut: Future<Output = bool>,
{
    while bad - good > 1 {
        let mid = good + (bad - good) / 2;
        if probe(mid).await {
            good = mid;
        } else {
            bad = mid;
        }
    }
    good
}

/// Wire format of the control probes (UDP on the site address), version 4
/// (`WLP4`): encrypted.
///
/// Between sites that know each other's identity every request and reply
/// is encrypted and authenticated with XChaCha20-Poly1305 under the probe
/// key of the tunnel ([`crate::identity::PairKeys::probe_aead_key`]), with
/// a random nonce of 24 bytes per packet (no counter to keep over
/// restarts). In the clear are only the magic, the kind, the sequence
/// number, the sender's identity (a request: the receiver finds the key by
/// it) and the length of the ciphertext, all of them authenticated with it
/// (as associated data). The sequence number is in the clear so that a box
/// that cannot open a request still answers it (see [`FLAG_UNVERIFIED`]):
/// the requester learns that another box sits at the address. It says
/// nothing about the network.
///
/// ```text
/// request: "WLP4" 1 <seq:4> <sender:32> <length:2> <nonce:24> <ciphertext> [zeros]
///          ciphertext of: <flags:1> <revision:8> <fingerprint:32> <run nonce:16>
///                         <control port:2> <tunnel port:2> <WireGuard key:32>
///                         <version length:1> <version>
/// reply:   "WLP4" 2|6 <seq:4> <length:2> <nonce:24> <ciphertext>
///          ciphertext of: <flags:1> <received:2> <revision:8> <fingerprint:32>
///                         [<more flags:1>, kind 6 only]
/// ```
///
/// The flags of a reply: bit 0 [`wire::FLAG_UNVERIFIED`], bit 1
/// [`wire::FLAG_DIRECT`], bit 2 [`wire::FLAG_DECODES`], bit 3
/// [`wire::FLAG_TABLE`], bits 4-7 the tag of the responder's run
/// ([`wire::run_tag`]). A requester whose run nonce says that it reads more
/// ([`wire::reads_more`]) gets a reply of kind 6 with a second byte of
/// flags: bit 0 [`wire::MORE_REASSEMBLES`], bit 1
/// [`wire::MORE_UNBUNDLES`], bit 2 [`wire::MORE_LANES`].
///
/// The flags of a request: bit 0 [`wire::FLAG_TEST_ME`], bit 1
/// [`wire::FLAG_REACHED`], bit 2 [`wire::FLAG_NO_WIREGUARD`], bits 3-5 the
/// number of WireGuard lanes the sender offers for the tunnel (0: it says
/// nothing), bit 6 [`wire::FLAG_LANES_FOLLOW`], bit 7
/// [`wire::FLAG_LANES_RELAY`]. Older versions test the bits they know one
/// by one.
///
/// A request carries the sender's identity, a nonce of its run, the ports
/// it uses now, the public key of its WireGuard device and the version of
/// wanderlan it runs ([`crate::version_line`]). A reply is bound to that
/// nonce, the sequence number and the identity of the responder (not
/// sent: the requester knows whom it asked, and a request sent back to its
/// own sender gets no valid answer there; both are associated data), so a
/// valid reply proves that the peer holds its private key now (no replayed
/// answer). The padding of MTU probes is zeros behind the ciphertext,
/// outside it, so a large probe costs as much as a small one; the reply
/// says how large the request arrived (`received`, under its encryption).
///
/// A site sends a peer whose identity it does not know yet (a site written
/// by hand with its name) a hello instead ([`Probe::Hello`]): a kind of its
/// own, in the clear, without nonce, ports or padding, with the identity
/// its sender claims and the revision and fingerprint of its network. The
/// answer ([`Probe::HelloReply`]) carries the same of the responder and is
/// no larger. Nothing in either is proven: they only start the sync, whose
/// exchange proves the keys, and no decoding makes a request or a reply of
/// them.
///
/// Older versions (`WLP1` to `WLP3`, in the clear) do not read these
/// probes, and these do not answer theirs: every site of a network runs
/// this version. Of a `WLP3` request only the version its sender runs is
/// read ([`legacy`]), to say which site needs an update.
pub mod wire {
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

    use crate::identity::{KEY_LEN, PairKeys, SiteId};

    /// Magic bytes at the start of every probe.
    pub const MAGIC: &[u8; 4] = b"WLP4";
    /// IPv4 + UDP header bytes in front of the probe payload.
    pub const IP_UDP: usize = 28;
    /// Bytes of the nonce of the run of a request.
    pub const NONCE_LEN: usize = 16;
    /// Bytes of the random nonce of the encryption of every request and
    /// reply.
    pub const AEAD_NONCE_LEN: usize = 24;
    /// Bytes of the authentication tag of the encryption.
    const AEAD_TAG: usize = 16;
    /// The longest version a request carries (a longer one is cut).
    pub const VERSION_MAX: usize = 48;
    /// The clear header of a request: magic, kind, seq, sender, length.
    const REQUEST_CLEAR: usize = 4 + 1 + 4 + KEY_LEN + 2;
    /// What a request encrypts, without its version: flags, revision,
    /// fingerprint, run nonce, control port, tunnel port, WireGuard key,
    /// length of the version.
    const REQUEST_FIXED: usize = 1 + 8 + 32 + NONCE_LEN + 2 + 2 + KEY_LEN + 1;
    /// The smallest request (an empty version, no padding).
    pub const REQUEST_MIN: usize = REQUEST_CLEAR + AEAD_NONCE_LEN + REQUEST_FIXED + AEAD_TAG;
    /// The largest request without padding (the longest version).
    pub const REQUEST_MAX: usize = REQUEST_MIN + VERSION_MAX;
    /// The clear header of a reply: magic, kind, seq, length.
    const REPLY_CLEAR: usize = 4 + 1 + 4 + 2;
    /// What a reply encrypts: flags, received, revision, fingerprint.
    const REPLY_PLAIN: usize = 1 + 2 + 8 + 32;
    /// Size of a reply (smaller than every request: no box answers with
    /// more than it got).
    pub const REPLY_LEN: usize = REPLY_CLEAR + AEAD_NONCE_LEN + REPLY_PLAIN + AEAD_TAG;
    /// Size of a reply with a second byte of flags ([`reads_more`]).
    pub const REPLY_MORE_LEN: usize = REPLY_LEN + 1;
    /// Size of a reply that says the run of the responder too
    /// ([`reads_run`]).
    pub const REPLY_RUN_LEN: usize = REPLY_MORE_LEN + NONCE_LEN;
    /// Size of a hello and of its answer: magic, kind, flags, seq,
    /// revision, fingerprint, identity of the sender.
    pub const HELLO_LEN: usize = 4 + 1 + 1 + 4 + 8 + 32 + KEY_LEN;

    const KIND_REQUEST: u8 = 1;
    const KIND_REPLY: u8 = 2;
    const KIND_HELLO: u8 = 3;
    const KIND_HELLO_REPLY: u8 = 4;
    const KIND_TABLE: u8 = 5;
    /// A reply with a second byte of flags, to a run that reads it.
    const KIND_REPLY_MORE: u8 = 6;
    /// A reply with a second byte of flags and the nonce of the responder's
    /// run, to a run that reads it.
    const KIND_REPLY_RUN: u8 = 7;
    /// The clear header of a message of the table: magic, kind, sender,
    /// length.
    const TABLE_CLEAR: usize = 4 + 1 + KEY_LEN + 2;
    /// The longest message of the table ([`table`]).
    pub const TABLE_MAX: usize = 1200;

    /// The nonce of the run of a request.
    pub type Nonce = [u8; NONCE_LEN];
    /// The random nonce of the encryption of one request or reply.
    pub type AeadNonce = [u8; AEAD_NONCE_LEN];

    /// Configuration state announced with every probe (used by the sync).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Announce {
        /// Network revision of the sender.
        pub revision: u64,
        /// SHA-256 fingerprint of the sender's network.
        pub fingerprint: [u8; 32],
    }

    /// The ports a site uses now, carried by its requests: its peers follow
    /// a change at once, before they have the network with it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Ports {
        /// The port of its daemon (probes, sync).
        pub control: u16,
        /// The port of its tunnels.
        pub tunnel: u16,
    }

    /// Flag of a reply: the request did not open with the responder's key
    /// (it answers anyway, so that the requester learns that another box
    /// sits at the address; the requester cannot open such a reply).
    pub const FLAG_UNVERIFIED: u8 = 1;
    /// Flag of a reply of a server to its client: the server runs their
    /// tunnel direct (see [`crate::nat`]).
    pub const FLAG_DIRECT: u8 = 2;
    /// Flag of a reply: the responder decodes the compressed VXLAN packets
    /// of the encrypted tunnel to the requester
    /// ([`crate::sys::compress`]), which may send them so from then on.
    /// Versions before never set it and ignore it.
    pub const FLAG_DECODES: u8 = 4;
    /// Flag of a reply: the responder decodes the packets of the table of
    /// the compression from the requester and keeps their entries
    /// ([`crate::sys::ctable`]), which may send them from then on, and
    /// takes messages of the table ([`table`]). Versions before never set
    /// it and ignore it.
    pub const FLAG_TABLE: u8 = 8;
    /// The bits of a reply's flags (4 to 7) that carry the tag of the
    /// responder's run ([`run_tag`]): the requester sees a new run of the
    /// responder's daemon in its first answer, not only once that run's
    /// requests count. Versions before send 0 there (no tag) and ignore
    /// them.
    pub const RUN_TAG_SHIFT: u8 = 4;

    /// The tag of the run with the nonce `run` (1 to 15), as its replies
    /// carry it and as its requests show it: another tag is another run
    /// (the same may be one, one time in 15).
    pub fn run_tag(run: &Nonce) -> u8 {
        run[0] % 15 + 1
    }

    /// The flags of a reply of the run with the nonce `run` that carry its
    /// tag.
    pub fn run_tag_flags(run: &Nonce) -> u8 {
        run_tag(run) << RUN_TAG_SHIFT
    }

    /// The tag of the responder's run in the flags of a reply; `None`: it
    /// says none (a version before).
    pub fn run_tag_of(flags: u8) -> Option<u8> {
        let tag = flags >> RUN_TAG_SHIFT;
        (tag != 0).then_some(tag)
    }

    /// The bytes of the nonce of a run (1 to 4; byte 0 gives the run's tag)
    /// that say: this run reads replies with a second byte of flags
    /// ([`reply`] with `more`). A box of this version sets them in the
    /// nonce of its run ([`mark_run`]). A responder answers such a request
    /// with a reply of its own kind, one byte longer, which a version before
    /// cannot decode: it gets the reply as before. The nonce of a version
    /// before has these bytes one time in 2^32 (that run would then take no
    /// answer from a box of this version until its daemon started again).
    pub const MORE_MARK: [u8; 4] = *b"WLm1";

    /// Whether the run with the nonce `run` reads a second byte of flags.
    pub fn reads_more(run: &Nonce) -> bool {
        run[1..5] == MORE_MARK
    }

    /// The bytes of the nonce of a run (5 to 8) that say, behind
    /// [`MORE_MARK`]: this run reads replies that say the nonce of the
    /// responder's run ([`Reply::run`]), and its own replies say it. The
    /// other 8 bytes stay random. A version before gets the reply as before
    /// (its nonce has these bytes one time in 2^32).
    pub const RUN_MARK: [u8; 4] = *b"WLr1";

    /// Whether the run with the nonce `run` reads the nonce of the
    /// responder's run in a reply.
    pub fn reads_run(run: &Nonce) -> bool {
        reads_more(run) && run[5..9] == RUN_MARK
    }

    /// Marks the nonce of this box's run as reading a second byte of flags
    /// and the nonce of the responder's run.
    pub fn mark_run(run: &mut Nonce) {
        run[1..5].copy_from_slice(&MORE_MARK);
        run[5..9].copy_from_slice(&RUN_MARK);
    }

    /// Flag of the second byte of a reply ([`Reply::more`]): the responder
    /// reassembles the tunnel packets of the encrypted tunnel to the
    /// requester that are split between the boxes (its limits of the
    /// reassembly are in place, see `wanderland`'s `reasm`): the requester
    /// may send frames larger than the path whole, their tunnel packets
    /// split as IP fragments between the inner addresses, instead of
    /// splitting the frames' IP packets. (The first byte has no bit left:
    /// four flags and the tag of the run.)
    pub const MORE_REASSEMBLES: u8 = 1;
    /// Flag of the second byte of a reply: the responder puts the bundles
    /// of the requester together ([`crate::sys::bundle`]; its program is in
    /// place on the devices of the encrypted tunnel to it): the requester
    /// may send the rest of a tunnel packet too large for the path in the
    /// packet of the next one.
    pub const MORE_UNBUNDLES: u8 = 2;
    /// Flag of the second byte of a reply: the responder reads what the
    /// requester says of its WireGuard lanes beyond the offer in its
    /// requests ([`crate::lanes::LaneNote`], a message between the
    /// daemons), and says the same of its own to a requester that reads it.
    pub const MORE_LANES: u8 = 4;
    /// Flag of a request of a client to its server: send me a test frame
    /// for this request (see [`crate::nat`]).
    pub const FLAG_TEST_ME: u8 = 1;
    /// Flag of a request of a client to its server: your last test frame
    /// reached me.
    pub const FLAG_REACHED: u8 = 2;
    /// Flag of every request: the sender has no WireGuard (its kernel
    /// lacks it), so its encrypted tunnels stay down. Versions before
    /// ignore it.
    pub const FLAG_NO_WIREGUARD: u8 = 4;
    /// The bits of every request that carry the sender's offer of WireGuard
    /// lanes for the tunnel to the receiver ([`crate::lanes::LaneOffer`]),
    /// shifted by [`FLAG_LANES_SHIFT`]: 0 says nothing (every version
    /// before lanes), 1 to 7 the number (above [`crate::lanes::LANES_OLD`]
    /// it counts as that, as every version reads it).
    pub const FLAG_LANES_MASK: u8 = 0x38;
    /// The shift of [`FLAG_LANES_MASK`].
    pub const FLAG_LANES_SHIFT: u8 = 3;
    /// Flag of a request with a lane offer: nothing is set at the sender for
    /// this tunnel, it follows the receiver (the number is what it can).
    pub const FLAG_LANES_FOLLOW: u8 = 0x40;
    /// Flag of a request with a lane offer: the sender runs the lane relay
    /// on this tunnel ([`crate::lanes::LaneOffer::relay`]). Versions before
    /// ignore it (and agree on one lane where neither end sets a number,
    /// as this one does with a peer that does not send it).
    pub const FLAG_LANES_RELAY: u8 = 0x80;

    /// The flags of a request that carry `offer`, at most
    /// [`crate::lanes::LANES_OLD`] lanes of it.
    pub fn lane_flags(offer: crate::lanes::LaneOffer) -> u8 {
        let n = offer.n.clamp(1, crate::lanes::LANES_OLD);
        let follow = if offer.follow { FLAG_LANES_FOLLOW } else { 0 };
        let relay = if offer.relay { FLAG_LANES_RELAY } else { 0 };
        (n << FLAG_LANES_SHIFT) & FLAG_LANES_MASK | follow | relay
    }

    /// The lane offer in the flags of a request; `None` where it says
    /// nothing (whatever the follow and relay bits say then).
    pub fn lane_offer(flags: u8) -> Option<crate::lanes::LaneOffer> {
        let n = (flags & FLAG_LANES_MASK) >> FLAG_LANES_SHIFT;
        (n != 0).then(|| crate::lanes::LaneOffer {
            n: n.min(crate::lanes::LANES_OLD),
            follow: flags & FLAG_LANES_FOLLOW != 0,
            relay: flags & FLAG_LANES_RELAY != 0,
        })
    }

    /// The clear header of a request, as decoded (nothing of it checked
    /// yet).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Header {
        /// Sequence number.
        pub seq: u32,
        /// The identity the sender claims: whose key opens it.
        pub sender: SiteId,
        /// Received payload length (with the padding).
        pub len: usize,
    }

    /// A request, as opened with the key of its sender (or to be sent).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Request {
        /// Sequence number.
        pub seq: u32,
        /// Received payload length (not sent: the size of the packet).
        pub len: usize,
        /// Flags ([`FLAG_TEST_ME`], [`FLAG_REACHED`],
        /// [`FLAG_NO_WIREGUARD`], the lane offer: [`lane_flags`]).
        pub flags: u8,
        /// The sender's configuration state.
        pub announce: Announce,
        /// The sender's identity.
        pub sender: SiteId,
        /// The nonce of the sender's run.
        pub nonce: Nonce,
        /// The ports the sender uses now (`None`: it sent none).
        pub ports: Option<Ports>,
        /// The public key of the sender's WireGuard device.
        pub wireguard: [u8; KEY_LEN],
        /// The version of wanderlan the sender runs. As decoded it goes to
        /// a terminal: `?` for every character not shown as it is
        /// ([`crate::text::shown_as_is`]), also for an empty one.
        pub version: String,
    }

    /// The clear header of a reply, as decoded.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ReplyHeader {
        /// Sequence number of the request.
        pub seq: u32,
    }

    /// A reply, as opened.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Reply {
        /// Sequence number of the request.
        pub seq: u32,
        /// Flags ([`FLAG_UNVERIFIED`], [`FLAG_DIRECT`], [`FLAG_DECODES`]).
        pub flags: u8,
        /// The second byte of flags ([`MORE_REASSEMBLES`]); 0 in a reply
        /// without it.
        pub more: u8,
        /// The nonce of the responder's run, as its requests carry it;
        /// `None` in a reply without it (of a version before, which says
        /// only its tag, [`run_tag_of`]).
        pub run: Option<Nonce>,
        /// Payload length of the request as received.
        pub received: u16,
        /// The responder's configuration state.
        pub announce: Announce,
    }

    /// A hello or its answer, as decoded: anonymous, nothing in it is
    /// proven (anyone can send it, from any address).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Hello {
        /// Sequence number (in an answer: of the hello it answers).
        pub seq: u32,
        /// Flags (none yet).
        pub flags: u8,
        /// The sender's configuration state.
        pub announce: Announce,
        /// The identity the sender claims.
        pub sender: SiteId,
    }

    /// A decoded probe: of a request and a reply only the clear header
    /// ([`open_request`], [`open_reply`] open them).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Probe {
        /// An echo request.
        Request(Header),
        /// An echo reply.
        Reply(ReplyHeader),
        /// A hello: an anonymous request to a peer whose identity the
        /// sender does not know.
        Hello(Hello),
        /// The answer to a hello, as anonymous.
        HelloReply(Hello),
        /// A message of the table of the compression, of the sender
        /// ([`open_table`] opens it).
        Table(SiteId),
    }

    fn cipher(keys: &PairKeys) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&Key::from(*keys.probe_aead_key()))
    }

    /// Encrypts `plain` behind `clear` (which gets the length first) with
    /// `extra` as further associated data that is not sent.
    fn seal(
        mut clear: Vec<u8>,
        plain: &[u8],
        extra: &[&[u8]],
        keys: &PairKeys,
        nonce: &AeadNonce,
    ) -> Option<Vec<u8>> {
        let len = u16::try_from(plain.len() + AEAD_TAG).ok()?;
        clear.extend_from_slice(&len.to_be_bytes());
        let mut aad = clear.clone();
        for part in extra {
            aad.extend_from_slice(part);
        }
        let sealed = cipher(keys)
            .encrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .ok()?;
        clear.extend_from_slice(nonce);
        clear.extend_from_slice(&sealed);
        Some(clear)
    }

    /// The plaintext of the ciphertext behind the clear header of
    /// `clear_len` bytes in `buf` (its last two bytes the length), with
    /// `extra` as further associated data; `None` if it does not open.
    /// Bytes behind the ciphertext are not looked at (the padding).
    fn open(buf: &[u8], clear_len: usize, extra: &[&[u8]], keys: &PairKeys) -> Option<Vec<u8>> {
        let clear = buf.get(..clear_len)?;
        let len = usize::from(u16::from_be_bytes(array(buf, clear_len - 2)?));
        let nonce: AeadNonce = array(buf, clear_len)?;
        let start = clear_len + AEAD_NONCE_LEN;
        let sealed = buf.get(start..start.checked_add(len)?)?;
        let mut aad = clear.to_vec();
        for part in extra {
            aad.extend_from_slice(part);
        }
        cipher(keys)
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .ok()
    }

    /// Encodes `request` (its `len` is not sent) in a packet whose IP
    /// packet is `ip_size` bytes long (at least the request without
    /// padding), encrypted with `nonce` (random, never used twice).
    pub fn request(request: &Request, ip_size: u16, keys: &PairKeys, nonce: &AeadNonce) -> Vec<u8> {
        let version = {
            let v = request.version.as_str();
            let mut end = v.len().min(VERSION_MAX);
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            &v.as_bytes()[..end]
        };
        let mut plain = Vec::with_capacity(REQUEST_FIXED + version.len());
        plain.push(request.flags);
        plain.extend_from_slice(&request.announce.revision.to_be_bytes());
        plain.extend_from_slice(&request.announce.fingerprint);
        plain.extend_from_slice(&request.nonce);
        let (control, tunnel) = request.ports.map_or((0, 0), |p| (p.control, p.tunnel));
        plain.extend_from_slice(&control.to_be_bytes());
        plain.extend_from_slice(&tunnel.to_be_bytes());
        plain.extend_from_slice(&request.wireguard);
        // At most VERSION_MAX.
        plain.push(u8::try_from(version.len()).unwrap_or(0));
        plain.extend_from_slice(version);
        let mut clear = Vec::with_capacity(REQUEST_MAX);
        clear.extend_from_slice(MAGIC);
        clear.push(KIND_REQUEST);
        clear.extend_from_slice(&request.seq.to_be_bytes());
        clear.extend_from_slice(request.sender.as_bytes());
        // (Small enough for a length of two bytes: never `None`.)
        let mut buf = seal(clear, &plain, &[], keys, nonce).unwrap_or_default();
        let len = usize::from(ip_size).saturating_sub(IP_UDP).max(buf.len());
        buf.resize(len, 0);
        buf
    }

    /// Opens the request in `buf` (as [`decode`] found it) with `keys`:
    /// `None` if it does not open (another key, changed on the way).
    pub fn open_request(buf: &[u8], keys: &PairKeys) -> Option<Request> {
        let Some(Probe::Request(header)) = decode(buf) else {
            return None;
        };
        let plain = open(buf, REQUEST_CLEAR, &[], keys)?;
        let n = usize::from(*plain.get(REQUEST_FIXED - 1)?);
        if n > VERSION_MAX || plain.len() != REQUEST_FIXED + n {
            return None;
        }
        let control = u16::from_be_bytes(array(&plain, 57)?);
        let tunnel = u16::from_be_bytes(array(&plain, 59)?);
        let version: String = String::from_utf8_lossy(plain.get(REQUEST_FIXED..)?)
            .chars()
            .map(crate::text::shown)
            .collect();
        Some(Request {
            seq: header.seq,
            len: header.len,
            flags: *plain.first()?,
            announce: announce(&plain, 1)?,
            sender: header.sender,
            nonce: array(&plain, 41)?,
            ports: (control != 0 && tunnel != 0).then_some(Ports { control, tunnel }),
            wireguard: array(&plain, 61)?,
            version: if version.is_empty() {
                "?".into()
            } else {
                version
            },
        })
    }

    /// Encodes the reply of `responder` (this site) to the request with
    /// sequence number `seq`, `received` bytes long as it arrived, of the
    /// run with `run` (its nonce), encrypted with `nonce` (random, never
    /// used twice); with `more` a second byte of flags (only to a run that
    /// reads it, [`reads_more`]), and behind it the nonce `own` of this
    /// site's run (only to a run that reads it, [`reads_run`]).
    #[allow(clippy::too_many_arguments)]
    pub fn reply(
        seq: u32,
        received: usize,
        run: &Nonce,
        flags: u8,
        more: Option<u8>,
        own: Option<&Nonce>,
        announce: &Announce,
        responder: &SiteId,
        keys: &PairKeys,
        nonce: &AeadNonce,
    ) -> Vec<u8> {
        let own = own.filter(|_| more.is_some());
        let mut plain = Vec::with_capacity(REPLY_PLAIN + 1 + NONCE_LEN);
        plain.push(flags);
        plain.extend_from_slice(&u16::try_from(received).unwrap_or(u16::MAX).to_be_bytes());
        plain.extend_from_slice(&announce.revision.to_be_bytes());
        plain.extend_from_slice(&announce.fingerprint);
        plain.extend(more);
        plain.extend(own.into_iter().flatten());
        let mut clear = Vec::with_capacity(REPLY_RUN_LEN);
        clear.extend_from_slice(MAGIC);
        clear.push(match (more, own) {
            (_, Some(_)) => KIND_REPLY_RUN,
            (Some(_), None) => KIND_REPLY_MORE,
            (None, None) => KIND_REPLY,
        });
        clear.extend_from_slice(&seq.to_be_bytes());
        seal(clear, &plain, &[run, responder.as_bytes()], keys, nonce).unwrap_or_default()
    }

    /// Opens the reply in `buf` to a request of the run with `run` (its
    /// nonce) sent to `responder`, with `keys`: `None` if it does not open
    /// (another key, another run or responder, changed on the way).
    pub fn open_reply(
        buf: &[u8],
        run: &Nonce,
        responder: &SiteId,
        keys: &PairKeys,
    ) -> Option<Reply> {
        let Some(Probe::Reply(header)) = decode(buf) else {
            return None;
        };
        let plain = open(buf, REPLY_CLEAR, &[run, responder.as_bytes()], keys)?;
        // (The kind is in the clear header, under the tag.)
        let (more, own) = match *buf.get(4)? {
            KIND_REPLY_RUN => (true, true),
            kind => (kind == KIND_REPLY_MORE, false),
        };
        let own_len = if own { NONCE_LEN } else { 0 };
        if plain.len() != REPLY_PLAIN + usize::from(more) + own_len {
            return None;
        }
        Some(Reply {
            seq: header.seq,
            flags: *plain.first()?,
            more: if more { *plain.get(REPLY_PLAIN)? } else { 0 },
            run: if own {
                Some(array(&plain, REPLY_PLAIN + 1)?)
            } else {
                None
            },
            received: u16::from_be_bytes(array(&plain, 1)?),
            announce: announce(&plain, 3)?,
        })
    }

    /// Encodes a message of the table of the compression `plain` (at most
    /// [`TABLE_MAX`] bytes) of `sender` (this site) to the run of the peer
    /// with `to_run` (the nonce of its requests), encrypted with `nonce`
    /// (random, never used twice): bound to that run, so that one of
    /// another run of the peer (before, or a copy sent again later) does
    /// not open there.
    pub fn table(
        plain: &[u8],
        sender: &SiteId,
        to_run: &Nonce,
        keys: &PairKeys,
        nonce: &AeadNonce,
    ) -> Option<Vec<u8>> {
        if plain.is_empty() || plain.len() > TABLE_MAX {
            return None;
        }
        let mut clear = Vec::with_capacity(TABLE_CLEAR + AEAD_NONCE_LEN + plain.len() + AEAD_TAG);
        clear.extend_from_slice(MAGIC);
        clear.push(KIND_TABLE);
        clear.extend_from_slice(sender.as_bytes());
        seal(clear, plain, &[to_run], keys, nonce)
    }

    /// Opens the message of the table in `buf` to this site's run with
    /// `run` (its nonce), with `keys`: `None` if it does not open.
    pub fn open_table(buf: &[u8], run: &Nonce, keys: &PairKeys) -> Option<Vec<u8>> {
        let Some(Probe::Table(_)) = decode(buf) else {
            return None;
        };
        open(buf, TABLE_CLEAR, &[run], keys)
    }

    /// Encodes a hello of `sender` (this site), in the clear.
    pub fn hello(seq: u32, announce: &Announce, sender: &SiteId) -> Vec<u8> {
        hello_of_kind(KIND_HELLO, seq, announce, sender)
    }

    /// Encodes the answer of `responder` (this site) to `hello`, in the
    /// clear and as large as the hello.
    pub fn hello_reply(hello: &Hello, announce: &Announce, responder: &SiteId) -> Vec<u8> {
        hello_of_kind(KIND_HELLO_REPLY, hello.seq, announce, responder)
    }

    fn hello_of_kind(kind: u8, seq: u32, announce: &Announce, sender: &SiteId) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HELLO_LEN);
        buf.extend_from_slice(MAGIC);
        buf.push(kind);
        buf.push(0);
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&announce.revision.to_be_bytes());
        buf.extend_from_slice(&announce.fingerprint);
        buf.extend_from_slice(sender.as_bytes());
        buf
    }

    fn array<const N: usize>(buf: &[u8], at: usize) -> Option<[u8; N]> {
        buf.get(at..at.checked_add(N)?)?.try_into().ok()
    }

    fn announce(buf: &[u8], at: usize) -> Option<Announce> {
        Some(Announce {
            revision: u64::from_be_bytes(array(buf, at)?),
            fingerprint: array(buf, at + 8)?,
        })
    }

    /// The length of the ciphertext a clear header of `clear_len` bytes
    /// says, if it fits a plaintext of `min..=max` bytes and `buf`.
    fn sealed_len(buf: &[u8], clear_len: usize, min: usize, max: usize) -> Option<usize> {
        let len = usize::from(u16::from_be_bytes(array(buf, clear_len - 2)?));
        let fits = (min + AEAD_TAG..=max + AEAD_TAG).contains(&len)
            && clear_len + AEAD_NONCE_LEN + len <= buf.len();
        fits.then_some(len)
    }

    /// Decodes a probe: a hello and its answer whole, of a request and a
    /// reply the clear header. `None` for anything malformed (and for the
    /// probes of older versions, see [`older`]).
    pub fn decode(buf: &[u8]) -> Option<Probe> {
        if buf.get(..4)? != MAGIC {
            return None;
        }
        match *buf.get(4)? {
            KIND_REQUEST => {
                sealed_len(
                    buf,
                    REQUEST_CLEAR,
                    REQUEST_FIXED,
                    REQUEST_FIXED + VERSION_MAX,
                )?;
                Some(Probe::Request(Header {
                    seq: u32::from_be_bytes(array(buf, 5)?),
                    sender: SiteId::from_bytes(array(buf, 9)?),
                    len: buf.len(),
                }))
            }
            KIND_REPLY if buf.len() == REPLY_LEN => {
                sealed_len(buf, REPLY_CLEAR, REPLY_PLAIN, REPLY_PLAIN)?;
                Some(Probe::Reply(ReplyHeader {
                    seq: u32::from_be_bytes(array(buf, 5)?),
                }))
            }
            KIND_REPLY_MORE if buf.len() == REPLY_MORE_LEN => {
                sealed_len(buf, REPLY_CLEAR, REPLY_PLAIN + 1, REPLY_PLAIN + 1)?;
                Some(Probe::Reply(ReplyHeader {
                    seq: u32::from_be_bytes(array(buf, 5)?),
                }))
            }
            KIND_REPLY_RUN if buf.len() == REPLY_RUN_LEN => {
                let len = REPLY_PLAIN + 1 + NONCE_LEN;
                sealed_len(buf, REPLY_CLEAR, len, len)?;
                Some(Probe::Reply(ReplyHeader {
                    seq: u32::from_be_bytes(array(buf, 5)?),
                }))
            }
            KIND_TABLE => {
                sealed_len(buf, TABLE_CLEAR, 1, TABLE_MAX)?;
                Some(Probe::Table(SiteId::from_bytes(array(buf, 5)?)))
            }
            kind @ (KIND_HELLO | KIND_HELLO_REPLY) if buf.len() == HELLO_LEN => {
                let hello = Hello {
                    seq: u32::from_be_bytes(array(buf, 6)?),
                    flags: *buf.get(5)?,
                    announce: announce(buf, 10)?,
                    sender: SiteId::from_bytes(array(buf, 50)?),
                };
                Some(if kind == KIND_HELLO {
                    Probe::Hello(hello)
                } else {
                    Probe::HelloReply(hello)
                })
            }
            _ => None,
        }
    }

    /// True for a probe of an older version (`WLP1` to `WLP3`, in the
    /// clear): never answered.
    pub fn older(buf: &[u8]) -> bool {
        matches!(buf.get(..4), Some(b"WLP1" | b"WLP2" | b"WLP3"))
    }

    /// The requests of the versions before (`WLP3`, in the clear with an
    /// HMAC tag): read only for the version of wanderlan their sender
    /// says it runs, to tell that it needs an update. Nothing else of them
    /// counts.
    pub mod legacy {
        use crate::identity::{KEY_LEN, PairKeys, SiteId, TAG_LEN};

        const MAGIC: &[u8; 4] = b"WLP3";
        const KIND_REQUEST: u8 = 1;
        /// The tagged part of a request: magic, kind, flags, seq,
        /// revision, fingerprint, sender, nonce, control port, tunnel port.
        const SIGNED: usize = 4 + 1 + 1 + 4 + 8 + 32 + KEY_LEN + 16 + 2 + 2;
        const HEADER: usize = SIGNED + TAG_LEN;
        const LABEL_REQUEST: &[u8] = b"wlp3 request";
        const VERSION_MAGIC: &[u8; 4] = b"WLPV";
        const LABEL_VERSION: &[u8] = b"wlp3 version";

        /// The identity a `WLP3` request in `buf` claims.
        pub fn sender(buf: &[u8]) -> Option<SiteId> {
            if buf.get(..4)? != MAGIC || *buf.get(4)? != KIND_REQUEST || buf.len() < HEADER {
                return None;
            }
            Some(SiteId::from_bytes(
                buf.get(50..50 + KEY_LEN)?.try_into().ok()?,
            ))
        }

        /// The version of wanderlan the `WLP3` request in `buf` says its
        /// sender runs, if the request and the version carry valid tags of
        /// `keys`: as [`super::open_request`] shows it, `None` also for a
        /// request without one (of a version before it).
        pub fn version(buf: &[u8], keys: &PairKeys) -> Option<String> {
            sender(buf)?;
            let header = buf.get(..HEADER)?;
            if !keys.probe_verify(
                &[LABEL_REQUEST, header.get(..SIGNED)?],
                header.get(SIGNED..)?,
            ) {
                return None;
            }
            let n = usize::from(*buf.get(HEADER + 4)?);
            let ext = buf.get(HEADER..HEADER + 4 + 1 + n)?;
            let tag = buf.get(HEADER + ext.len()..HEADER + ext.len() + TAG_LEN)?;
            if ext.get(..4)? != VERSION_MAGIC
                || n > super::VERSION_MAX
                || !keys.probe_verify(&[LABEL_VERSION, header, ext], tag)
            {
                return None;
            }
            let text: String = String::from_utf8_lossy(ext.get(5..)?)
                .chars()
                .map(crate::text::shown)
                .collect();
            Some(if text.is_empty() { "?".into() } else { text })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::wire::{Announce, Probe};
    use super::*;

    #[test]
    fn sizes_per_family() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        let (v4, v6) = (Family::V4, Family::V6);
        assert_eq!((v4.outer_ip(), v6.outer_ip()), (20, 40));
        assert_eq!((v4.ip_udp(), v6.ip_udp()), (28, 48));
        assert_eq!((v4.probe_min(), v6.probe_min()), (576, 1280));
        assert_eq!((v4.probe_max(), v6.probe_max()), (1554, 1574));
        assert_eq!((v4.encap(), v6.encap()), (54, 74));
        assert_eq!((v4.mss_overhead(), v6.mss_overhead()), (94, 114));
        assert_eq!(v4.probe_max(), PROBE_MAX);
        assert_eq!(v4.mss_overhead(), MSS_OVERHEAD);
        assert_eq!(v6.mss_for_pmtu(1500), 1386);
        assert_eq!(v6.mss_for_pmtu(v6.probe_max()), MSS_LIMIT);
        assert_eq!(v6.as_v4_size(1500), 1480);
        assert_eq!(v4.as_v4_size(1500), 1500);
        assert_eq!(Family::of(Ipv4Addr::new(10, 0, 0, 1).into()), v4);
        assert_eq!(Family::of(Ipv6Addr::LOCALHOST.into()), v6);
        let mapped = Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped();
        assert_eq!(Family::of(mapped.into()), v4);
    }

    #[test]
    fn sizes_through_wireguard() {
        let wireguard = |family| Encap {
            family,
            wireguard: true,
        };
        for family in [Family::V4, Family::V6] {
            let plain = Encap::plain(family);
            assert_eq!(plain.overhead(), family.encap());
            assert_eq!(plain.pmtu_for_mss(1300), 1300 + family.mss_overhead());
            assert_eq!(plain.probe_max(), family.probe_max());
        }
        let (v4, v6) = (wireguard(Family::V4), wireguard(Family::V6));
        assert_eq!((v4.overhead(), v6.overhead()), (129, 149));
        // On a path of 1500 it may encrypt 1440 bytes over IPv4 (a multiple
        // of 16: nothing lost to the padding), 1408 of 1420 over IPv6.
        assert_eq!((v4.mss_for_pmtu(1500), v6.mss_for_pmtu(1500)), (1346, 1314));
        assert_eq!((v4.pmtu_for_mss(1346), v6.pmtu_for_mss(1314)), (1500, 1488));
        assert_eq!(v6.mss_for_pmtu(v6.probe_max()), MSS_LIMIT);
        assert_eq!(WIREGUARD_MTU, 1554);
        // A full packet of the device in its WireGuard packet: no padding
        // beyond the device's MTU.
        assert_eq!((v4.probe_max(), v6.probe_max()), (1614, 1634));
    }

    /// The limits in the clear and through WireGuard against the packets
    /// as the kernel makes them, on every path: a tagged frame with an
    /// inner packet of the limit crosses in one packet, one a byte larger
    /// does not; without a limit every frame crosses.
    #[test]
    fn the_limits_fit_the_packets_on_the_path() {
        for family in [Family::V4, Family::V6] {
            for wireguard in [false, true] {
                let encap = Encap { family, wireguard };
                // The packet on the path of a tagged frame with an inner IP
                // packet of `inner` bytes: through WireGuard the VXLAN
                // packet padded to a multiple of 16, never beyond the MTU
                // of the device (`calculate_skb_padding`).
                let packet = |inner: u16| {
                    if wireguard {
                        let vxlan = inner + Family::V4.encap();
                        let padded = vxlan.next_multiple_of(16).min(WIREGUARD_MTU);
                        family.ip_udp() + WIREGUARD + padded
                    } else {
                        inner + family.encap()
                    }
                };
                for pmtu in family.probe_min()..=1700 {
                    let fits = |inner: u16| packet(inner) <= pmtu;
                    let at = format!("{encap:?}, path MTU {pmtu}");
                    let limit = encap.inner_limit(pmtu);
                    let mss = encap.mss_for_pmtu(pmtu);
                    match limit {
                        Some(limit) => {
                            assert!(fits(limit) && !fits(limit + 1), "{at}: {limit}");
                            assert_eq!(mss, limit - INNER_IP_TCP, "{at}");
                        }
                        None => assert!(fits(1500) && mss == MSS_LIMIT, "{at}"),
                    }
                    assert_eq!(fits(1500), pmtu >= encap.probe_max(), "{at}");
                    assert_eq!(crate::sys::frag::limit_for_pmtu(encap, pmtu), limit, "{at}");
                    // A restart takes the MSS back as a path with that MSS.
                    let back = encap.pmtu_for_mss(mss);
                    assert!(back <= pmtu && encap.mss_for_pmtu(back) == mss, "{at}");
                }
            }
        }
    }

    #[test]
    fn mss_formula() {
        assert_eq!(MSS_OVERHEAD, 94);
        assert_eq!(mss_for_pmtu(1500), 1406);
        assert_eq!(mss_for_pmtu(1400), 1306);
        assert_eq!(mss_ipv6(1306), 1286);
        assert_eq!(PROBE_MAX, 1554);
        // Full-size inner frames fit through a path this large.
        assert_eq!(mss_for_pmtu(PROBE_MAX), MSS_LIMIT);
        assert_eq!(mss_for_pmtu(9000), MSS_LIMIT);
    }

    #[test]
    fn probes_are_encrypted_and_only_the_padding_is_not_authenticated() {
        use crate::identity::Identity;
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let ab = a.pair(&b.id()).unwrap();
        let ba = b.pair(&a.id()).unwrap();
        let announce = Announce {
            revision: 7,
            fingerprint: [9; 32],
        };
        let run = [5u8; wire::NONCE_LEN];
        let sent = wire::Request {
            seq: 42,
            len: 0,
            flags: wire::FLAG_TEST_ME,
            announce,
            sender: a.id(),
            nonce: run,
            ports: Some(wire::Ports {
                control: 52821,
                tunnel: 52833,
            }),
            wireguard: a.wireguard_public(),
            version: "1.2.0 (c463aa1)".into(),
        };
        let req = wire::request(&sent, 1400, &ab, &[7; wire::AEAD_NONCE_LEN]);
        assert_eq!(req.len(), 1400 - 28);
        // In the clear: the magic, the kind, the number, the sender and the
        // length; nothing of the network, no port, no version.
        let Some(Probe::Request(header)) = wire::decode(&req) else {
            panic!("a request");
        };
        assert_eq!((header.seq, header.sender, header.len), (42, a.id(), 1372));
        let clear = |packet: &[u8], what: &[u8]| packet.windows(what.len()).any(|w| w == what);
        assert!(!clear(&req, &announce.fingerprint));
        assert!(!clear(&req, &52821u16.to_be_bytes()));
        assert!(!clear(&req, b"1.2.0"));
        assert!(!clear(&req, &a.wireguard_public()));
        let opened = wire::open_request(&req, &ba).unwrap();
        assert_eq!(
            opened,
            wire::Request {
                len: 1372,
                ..sent.clone()
            }
        );
        // The padding is outside; every other byte counts, the clear ones
        // too. Another key opens nothing.
        let mut padded = req.clone();
        padded[1000] = 0xff;
        assert!(wire::open_request(&padded, &ba).is_some());
        for at in [4, 6, 20, 42, 50, 70, wire::REQUEST_MIN - 1] {
            let mut forged = req.clone();
            forged[at] ^= 1;
            assert_eq!(wire::open_request(&forged, &ba), None, "byte {at}");
        }
        let c = Identity::from_secret([3; 32]);
        assert_eq!(wire::open_request(&req, &c.pair(&a.id()).unwrap()), None);
        // Without padding: as small as it gets; a longer version is cut.
        let small = wire::request(&sent, 10, &ab, &[8; wire::AEAD_NONCE_LEN]);
        assert_eq!(small.len(), wire::REQUEST_MIN + 15);
        let long = wire::Request {
            version: "é".repeat(30),
            ..sent.clone()
        };
        let cut = wire::request(&long, 10, &ab, &[8; wire::AEAD_NONCE_LEN]);
        assert_eq!(
            wire::open_request(&cut, &ba).unwrap().version,
            "é".repeat(24)
        );

        // The answer: bound to the run of the request and to the responder.
        let reply = |responder: &Identity, keys| {
            wire::reply(
                42,
                1372,
                &run,
                wire::FLAG_DIRECT,
                None,
                None,
                &announce,
                &responder.id(),
                keys,
                &[9; 24],
            )
        };
        let rep = reply(&b, &ba);
        assert_eq!(rep.len(), wire::REPLY_LEN);
        const { assert!(wire::REPLY_LEN < wire::REQUEST_MIN) };
        assert_eq!(
            wire::decode(&rep),
            Some(Probe::Reply(wire::ReplyHeader { seq: 42 }))
        );
        let r = wire::open_reply(&rep, &run, &b.id(), &ab).unwrap();
        assert_eq!(
            (r.seq, r.received, r.flags, r.more, r.run),
            (42, 1372, wire::FLAG_DIRECT, 0, None)
        );
        // With a second byte of flags, to a run that reads it: of its own
        // kind, one byte longer (a version before decodes neither), still
        // smaller than every request.
        let more = wire::reply(
            42,
            1372,
            &run,
            wire::FLAG_DIRECT,
            Some(wire::MORE_REASSEMBLES),
            None,
            &announce,
            &b.id(),
            &ba,
            &[9; 24],
        );
        assert_eq!(more.len(), wire::REPLY_MORE_LEN);
        const { assert!(wire::REPLY_MORE_LEN < wire::REQUEST_MIN) };
        assert_eq!(more[4], 6);
        let r = wire::open_reply(&more, &run, &b.id(), &ab).unwrap();
        assert_eq!(
            (r.seq, r.received, r.flags, r.more, r.run),
            (42, 1372, wire::FLAG_DIRECT, wire::MORE_REASSEMBLES, None)
        );
        // With the run of the responder too, to a run that reads that: of
        // its own kind again, still smaller than every request.
        let own = [0x5a; wire::NONCE_LEN];
        let with_run = wire::reply(
            42,
            1372,
            &run,
            wire::FLAG_DIRECT,
            Some(wire::MORE_REASSEMBLES),
            Some(&own),
            &announce,
            &b.id(),
            &ba,
            &[9; 24],
        );
        assert_eq!(with_run.len(), wire::REPLY_RUN_LEN);
        const { assert!(wire::REPLY_RUN_LEN < wire::REQUEST_MIN) };
        assert_eq!(with_run[4], 7);
        assert_eq!(
            wire::decode(&with_run),
            Some(Probe::Reply(wire::ReplyHeader { seq: 42 }))
        );
        let said = wire::open_reply(&with_run, &run, &b.id(), &ab).unwrap();
        assert_eq!(
            said,
            wire::Reply {
                run: Some(own),
                ..r
            }
        );
        // (Nobody on the way takes the run out of it.)
        let mut less = with_run[..wire::REPLY_MORE_LEN].to_vec();
        less[4] = 6;
        assert_eq!(wire::open_reply(&less, &run, &b.id(), &ab), None);
        // The kind changed to that of the other length: no reply.
        let mut short = more.clone();
        short[4] = 2;
        assert_eq!(wire::decode(&short), None);
        assert_eq!(wire::open_reply(&short, &run, &b.id(), &ab), None);
        let mut cut = rep.clone();
        cut[4] = 6;
        assert_eq!(wire::open_reply(&cut, &run, &b.id(), &ab), None);
        // A run says that it reads them by its nonce (bytes 1 to 4, 5 to
        // 8); the tag of the run stays (byte 0). One of a version before
        // reads only the flags.
        let mut marked = [0xa7; wire::NONCE_LEN];
        assert!(!wire::reads_more(&marked) && !wire::reads_run(&marked));
        let tag = wire::run_tag(&marked);
        let mut before = marked;
        before[1..5].copy_from_slice(&wire::MORE_MARK);
        assert!(wire::reads_more(&before) && !wire::reads_run(&before));
        wire::mark_run(&mut marked);
        assert!(wire::reads_more(&marked) && wire::reads_run(&marked));
        assert_eq!(wire::run_tag(&marked), tag);
        assert_eq!(marked[9..], [0xa7; wire::NONCE_LEN - 9]);
        assert_eq!(r.announce, announce);
        assert_eq!(wire::open_reply(&rep, &[6; 16], &b.id(), &ab), None);
        // Its own request sent back, a box with another key, a changed byte.
        assert_eq!(wire::open_reply(&reply(&a, &ab), &run, &b.id(), &ab), None);
        let ca = c.pair(&a.id()).unwrap();
        assert_eq!(wire::open_reply(&reply(&b, &ca), &run, &b.id(), &ab), None);
        let mut forged = rep.clone();
        forged[6] ^= 1;
        assert_eq!(wire::open_reply(&forged, &run, &b.id(), &ab), None);

        // Older versions are not read, but a request of the last one says
        // its version under its tags.
        let mut old = Vec::new();
        old.extend_from_slice(b"WLP3\x01\0");
        old.extend_from_slice(&[0; 44]);
        old.extend_from_slice(a.id().as_bytes());
        old.extend_from_slice(&[0; 20]);
        let tag = ab.probe_tag(&[b"wlp3 request", &old]);
        old.extend_from_slice(&tag);
        let ext = b"WLPV\x051.1.9";
        let tag = ab.probe_tag(&[b"wlp3 version", &old, ext]);
        old.extend_from_slice(ext);
        old.extend_from_slice(&tag);
        assert!(wire::older(&old) && wire::older(b"WLP1\x01") && !wire::older(&req));
        assert_eq!(wire::decode(&old), None);
        assert_eq!(wire::legacy::sender(&old), Some(a.id()));
        assert_eq!(wire::legacy::version(&old, &ba).as_deref(), Some("1.1.9"));
        assert_eq!(wire::legacy::version(&old, &ca), None);
    }

    /// A message of the table opens only with the keys of the pair and at
    /// the run it is bound to; in the clear only its sender; an older
    /// version takes it for nothing it knows.
    #[test]
    fn a_message_of_the_table_opens_only_at_its_run() {
        use crate::identity::Identity;
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let c = Identity::from_secret([3; 32]);
        let ab = a.pair(&b.id()).unwrap();
        let ba = b.pair(&a.id()).unwrap();
        let cb = c.pair(&b.id()).unwrap();
        let run = [5u8; wire::NONCE_LEN];
        let plain = b"what the receiver has".to_vec();
        let m = wire::table(&plain, &a.id(), &run, &ab, &[7; wire::AEAD_NONCE_LEN]).unwrap();
        assert_eq!(wire::decode(&m), Some(Probe::Table(a.id())));
        assert!(!m.windows(plain.len()).any(|w| w == plain.as_slice()));
        assert_eq!(wire::open_table(&m, &run, &ba), Some(plain.clone()));
        assert_eq!(
            wire::open_table(&m, &[6; wire::NONCE_LEN], &ba),
            None,
            "another run"
        );
        assert_eq!(wire::open_table(&m, &run, &cb), None, "other keys");
        let mut changed = m.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(wire::open_table(&changed, &run, &ba), None, "changed");
        assert!(!wire::older(&m));
        assert!(wire::table(&[], &a.id(), &run, &ab, &[7; 24]).is_none());
        let long = vec![0; wire::TABLE_MAX + 1];
        assert!(wire::table(&long, &a.id(), &run, &ab, &[7; 24]).is_none());
        let most = vec![0; wire::TABLE_MAX];
        let m = wire::table(&most, &a.id(), &run, &ab, &[7; 24]).unwrap();
        assert_eq!(wire::open_table(&m, &run, &ba), Some(most));
    }

    #[test]
    fn the_lane_offer_rides_in_the_request_flags_beside_the_others() {
        use crate::lanes::LaneOffer;
        let all = wire::FLAG_TEST_ME | wire::FLAG_REACHED | wire::FLAG_NO_WIREGUARD;
        for n in 1..=crate::lanes::LANES_OLD {
            for follow in [false, true] {
                for relay in [false, true] {
                    let offer = LaneOffer { n, follow, relay };
                    let flags = wire::lane_flags(offer) | all;
                    assert_eq!(wire::lane_offer(flags), Some(offer));
                    assert_eq!(flags & all, all);
                    assert_eq!(flags & wire::FLAG_LANES_RELAY != 0, relay);
                }
            }
        }
        // Every version before lanes says nothing, with or without its
        // other flags; the follow and relay bits alone say nothing either.
        for flags in [
            0,
            all,
            wire::FLAG_LANES_FOLLOW,
            wire::FLAG_LANES_FOLLOW | wire::FLAG_LANES_RELAY,
        ] {
            assert_eq!(wire::lane_offer(flags), None);
        }
        // More lanes than the flags say count as the most they do, sent and
        // read (the rest is in the lane note).
        let four = LaneOffer {
            n: crate::lanes::LANES_OLD,
            follow: false,
            relay: false,
        };
        assert_eq!(wire::lane_offer(7 << wire::FLAG_LANES_SHIFT), Some(four));
        for n in [5, 8, crate::lanes::LANES_MAX] {
            let flags = wire::lane_flags(LaneOffer { n, ..four });
            assert_eq!(flags, wire::lane_flags(four), "{n}");
        }
    }

    #[test]
    fn a_hello_and_its_answer_prove_nothing() {
        use crate::identity::Identity;
        let a = Identity::from_secret([1; 32]);
        let b = Identity::from_secret([2; 32]);
        let ab = a.pair(&b.id()).unwrap();
        let ba = b.pair(&a.id()).unwrap();
        let announce = Announce {
            revision: 7,
            fingerprint: [9; 32],
        };
        let hello = wire::hello(42, &announce, &a.id());
        assert_eq!(hello.len(), wire::HELLO_LEN);
        assert_eq!(wire::HELLO_LEN, 82);
        let Some(Probe::Hello(decoded)) = wire::decode(&hello) else {
            panic!("a hello");
        };
        assert_eq!((decoded.seq, decoded.flags), (42, 0));
        assert_eq!(decoded.announce, announce);
        assert_eq!(decoded.sender, a.id());
        // The answer: the responder's identity and announce, no larger.
        let theirs = Announce {
            revision: 8,
            fingerprint: [3; 32],
        };
        let answer = wire::hello_reply(&decoded, &theirs, &b.id());
        assert_eq!(answer.len(), hello.len());
        let Some(Probe::HelloReply(r)) = wire::decode(&answer) else {
            panic!("an answer to a hello");
        };
        assert_eq!((r.seq, r.announce, r.sender), (42, theirs, b.id()));
        // Neither is ever an authenticated request or reply: no decoding
        // makes one of them, and no key opens them.
        for packet in [&hello, &answer] {
            assert!(!matches!(
                wire::decode(packet),
                Some(Probe::Request(_) | Probe::Reply(_))
            ));
            for keys in [&ab, &ba] {
                assert_eq!(wire::open_request(packet, keys), None);
                for id in [a.id(), b.id()] {
                    let run = [0; wire::NONCE_LEN];
                    assert_eq!(wire::open_reply(packet, &run, &id, keys), None);
                }
            }
        }
        // No padding: a hello has the one size.
        let mut padded = hello.clone();
        padded.push(0);
        assert_eq!(wire::decode(&padded), None);
        assert_eq!(wire::decode(&hello[..wire::HELLO_LEN - 1]), None);
    }

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn search_finds_the_limit() {
        for limit in [576, 577, 1000, 1400, 1499, 1541, 1542] {
            let calls = Cell::new(0);
            let found = block_on(search(PROBE_MIN, PROBE_MAX, |size| {
                calls.set(calls.get() + 1);
                async move { size <= limit }
            }));
            assert_eq!(found, Some(limit));
            assert!(calls.get() <= 12, "{} probes for {limit}", calls.get());
        }
        assert_eq!(block_on(search(576, 1542, |_| async { false })), None);
        assert_eq!(block_on(search(1542, 1542, |_| async { true })), Some(1542));
    }

    #[test]
    fn a_later_search_starts_at_the_last_result() {
        let run = |last: Option<u16>, limit: u16| {
            let sizes = RefCell::new(Vec::new());
            let found = block_on(search_from(PROBE_MIN, PROBE_MAX, last, |size| {
                sizes.borrow_mut().push(size);
                async move { size <= limit }
            }));
            (found, sizes.into_inner())
        };
        // The path as it was: two probes, one where a full frame fits.
        assert_eq!(run(Some(1500), 1500), (Some(1500), vec![1500, 1501]));
        let full = run(Some(PROBE_MAX), 2000);
        assert_eq!(full, (Some(PROBE_MAX), vec![PROBE_MAX]));
        // Smaller or larger now: found all the same, with no more probes
        // than a search from scratch and one or two.
        for last in [576, 1000, 1492, 1500, 1554] {
            for limit in [576, 577, 1000, 1400, 1492, 1499, 1500, 1501, 1554] {
                let (found, sizes) = run(Some(last), limit);
                assert_eq!(found, Some(limit), "from {last}");
                let count = sizes.len();
                assert!(count <= 13, "{count} probes from {last} to {limit}");
            }
        }
        // Without a last result, or one out of range: from scratch.
        assert_eq!(run(None, 1400).0, Some(1400));
        assert_eq!(run(Some(9000), 1400).0, Some(1400));
        // Nothing fits.
        assert_eq!(run(Some(1500), 500).0, None);
        assert_eq!(run(Some(PROBE_MIN), 500), (None, vec![PROBE_MIN]));
    }
}
