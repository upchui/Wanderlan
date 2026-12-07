//! The shaper of the tunnels (setting `shape`): a `cake` root qdisc on a
//! tunnel interface, `bandwidth <rate> besteffort overhead <54|74> nonat`
//! (`diffserv4` instead of `besteffort` where VLANs have a class,
//! `[priority]`: the program of the tunnel gives every frame the priority
//! of its tin, [`super::prio`]).
//!
//! Where a buffer on the way to a peer is the bottleneck (the tap device of
//! a busy VM host, a slow uplink), TCP fills it until it overflows, and the
//! losses come in bursts (CUBIC overshoots, retransmits). A shaper slightly
//! below the tunnel's capacity moves that queue into this box: cake queues
//! per flow and drops early (COBALT, CoDel's way), or marks with ECN where
//! both endpoints of a connection negotiated it. The rate counts the tunnel
//! packets as they leave the box: cake takes the inner Ethernet header off
//! each frame and adds the encapsulation (`overhead`: outer IP, UDP, VXLAN,
//! the inner Ethernet header and the VLAN tag the tunnel adds; 54 bytes,
//! 74 over IPv6, [`crate::mtu::Family::encap`]), so it counts the outer IP
//! packets. Without it, a small packet (a TCP ACK of 66 bytes in a tunnel
//! packet of 106) would count for less than half of what it takes on the
//! way.
//!
//! wanderlan knows its own qdiscs by handle and kind ([`Owner`]): its cake
//! ([`CAKE_HANDLE`], `574c:`, "WL") and its fq (below). Any other root
//! qdisc but the kernel's default (handle 0) is someone else's and is never
//! replaced or removed. The BPF programs of the tunnel run on the egress of
//! its `clsact` qdisc, before the root qdisc: both are independent of each
//! other.
//!
//! The pacer of a tunnel is wanderlan's `fq` ([`FQ_HANDLE`], `5746:`,
//! "WF"; [`FqOptions`]): it sends every frame at the departure time the
//! tunnel's program gave it. The reconcile puts it on a tunnel whose pacer
//! asks for it ([`super::pacer_fq`]) and takes it off when the pacer no
//! longer does. Either of wanderlan's roots replaces the other in one
//! request (`NLM_F_CREATE | NLM_F_REPLACE` with the other handle: the
//! kernel grafts the new one in its place), never by a delete and an add.

use std::collections::BTreeMap;
use std::future::Future;

use rtnetlink::packet_core::{DefaultNla, NLA_TYPE_MASK};

use super::SysResult;

/// The handle of wanderlan's cake qdisc (`574c:`).
pub const CAKE_HANDLE: u32 = 0x574c_0000;
/// The kind of the qdisc.
pub const CAKE_KIND: &str = "cake";

/// `TCA_CAKE_BASE_RATE64` (`include/uapi/linux/pkt_sched.h`): the rate in
/// bytes per second (u64; 0: no shaping).
pub const TCA_CAKE_BASE_RATE64: u16 = 2;
/// `TCA_CAKE_DIFFSERV_MODE` (u32).
pub const TCA_CAKE_DIFFSERV_MODE: u16 = 3;
/// `TCA_CAKE_OVERHEAD` (s32): bytes added to every packet for the rate,
/// after its network offset (the Ethernet header) was taken off.
pub const TCA_CAKE_OVERHEAD: u16 = 6;
/// `TCA_CAKE_NAT` (u32, 0 or 1).
pub const TCA_CAKE_NAT: u16 = 11;
/// `CAKE_DIFFSERV_BESTEFFORT`: one tin for all traffic.
pub const CAKE_DIFFSERV_BESTEFFORT: u32 = 3;
/// `CAKE_DIFFSERV_DIFFSERV4`: four tins (Bulk, Best Effort, Video, Voice;
/// [`super::prio`]).
pub const CAKE_DIFFSERV_DIFFSERV4: u32 = 1;
/// The handle of wanderlan's fq qdisc (`5746:`).
pub const FQ_HANDLE: u32 = 0x5746_0000;
/// The kind of the qdisc.
pub const FQ_KIND: &str = "fq";

/// `TCA_FQ_PLIMIT` (u32): the packets in the qdisc at most.
pub const TCA_FQ_PLIMIT: u16 = 1;
/// `TCA_FQ_FLOW_PLIMIT` (u32): the packets of one flow at most.
pub const TCA_FQ_FLOW_PLIMIT: u16 = 2;
/// `TCA_FQ_RATE_ENABLE` (u32, 0 or 1): fq paces the sockets whose frames
/// pass it at their own rate (1, the kernel's default), and marks them so
/// (`SK_PACING_FQ`); 0 is tc's `nopacing`. A departure time in a frame
/// holds it either way.
pub const TCA_FQ_RATE_ENABLE: u16 = 5;
/// `TCA_FQ_ORPHAN_MASK` (u32): the bits of its hash that put a frame
/// without a socket into a flow.
pub const TCA_FQ_ORPHAN_MASK: u16 = 10;
/// `TCA_FQ_HORIZON` (u32, µs): how far ahead a departure time may be.
pub const TCA_FQ_HORIZON: u16 = 14;
/// `TCA_FQ_HORIZON_DROP` (u8): a frame beyond the horizon dropped (1) or
/// sent at the horizon (0).
pub const TCA_FQ_HORIZON_DROP: u16 = 15;

/// `TCA_CAKE_STATS_TIN_STATS` (in cake's statistics, `TCA_STATS_APP`): a
/// nest of the tins, each a nest of its own (type: its number from 1).
const TCA_CAKE_STATS_TIN_STATS: u16 = 10;
/// `TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS` (u32).
const TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS: u16 = 8;

/// What a root qdisc counted. The counters of `TCA_STATS_QUEUE` have 32
/// bits in the kernel and wrap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QdiscCounts {
    /// Packets dropped (`TCA_STATS_QUEUE`).
    pub drops: u64,
    /// Packets cake marked with ECN instead of dropping them (its
    /// statistics, summed over its tins); `None` for other qdiscs.
    pub ecn_marks: Option<u64>,
    /// Packets put back because the card would not take them: its send
    /// queue was full (`TCA_STATS_QUEUE`; an `mq` sums those of its
    /// queues).
    pub requeues: u64,
    /// Packets over the qdisc's limit (`TCA_STATS_QUEUE`; a shaper's
    /// throttling).
    pub overlimits: u64,
}

/// The options of wanderlan's fq (the rest are the kernel's defaults).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FqOptions {
    /// `limit`: the packets in the qdisc at most.
    pub limit: u32,
    /// `flow_limit`: the packets of one flow at most (the kernel's 100
    /// would drop what a paced connection has waiting).
    pub flow_limit: u32,
    /// `orphan_mask`: the frames of a tunnel come without a socket (they are
    /// forwarded), and fq puts them into flows by these bits of their hash
    /// (with the kernel's 1023, two of ten connections share a flow with a
    /// chance of about 5 %).
    pub orphan_mask: u32,
    /// `horizon` in µs: a departure time further ahead is beyond it.
    pub horizon_us: u32,
    /// A frame beyond the horizon is dropped (`horizon_drop`), else sent
    /// at the horizon (`horizon_cap`).
    pub horizon_drop: bool,
}

impl Default for FqOptions {
    /// The least the controller will take: `limit 10000 flow_limit 1000
    /// orphan_mask 65535 horizon 1s horizon_cap` (a frame dropped beyond
    /// the horizon would be a loss made by the box).
    fn default() -> Self {
        Self {
            limit: 10_000,
            flow_limit: 1_000,
            orphan_mask: 65_535,
            horizon_us: 1_000_000,
            horizon_drop: false,
        }
    }
}

/// Whose the root qdisc of an interface is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// No one's: the kernel's default (handle 0, not in
    /// [`ShapeState::roots`]).
    Default,
    /// wanderlan's cake, the shaper ([`CAKE_HANDLE`]).
    Cake,
    /// wanderlan's fq, the pacer ([`FQ_HANDLE`]).
    Fq,
    /// Someone else's: never replaced or removed.
    Foreign,
}

/// The root qdisc of an interface, other than the kernel's default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootQdisc {
    /// Its kind (`cake`, `fq_codel`, `htb`, …).
    pub kind: String,
    /// Its handle (`major << 16`).
    pub handle: u32,
    /// For cake: its rate in bytes per second (0: no shaping).
    pub rate: Option<u64>,
    /// For cake: its overhead in bytes (0 where none was given).
    pub overhead: Option<i32>,
    /// For cake: its diffserv mode ([`CAKE_DIFFSERV_BESTEFFORT`],
    /// [`CAKE_DIFFSERV_DIFFSERV4`], …).
    pub diffserv: Option<u32>,
    /// For fq: its options.
    pub fq: Option<FqOptions>,
    /// What it counted.
    pub counts: QdiscCounts,
}

impl RootQdisc {
    /// Whose it is, by its handle and kind (a cake or fq with another
    /// handle is someone else's).
    pub fn owner(&self) -> Owner {
        match (self.kind.as_str(), self.handle) {
            (CAKE_KIND, CAKE_HANDLE) => Owner::Cake,
            (FQ_KIND, FQ_HANDLE) => Owner::Fq,
            _ => Owner::Foreign,
        }
    }

    /// As tc names it: `fq_codel 1:`.
    pub fn describe(&self) -> String {
        format!("{} {:x}:", self.kind, self.handle >> 16)
    }
}

/// The root qdiscs of the interfaces, as far as the shaper cares, and
/// what each counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShapeState {
    /// The root qdiscs other than the kernel's default (handle 0), by
    /// interface index.
    pub roots: BTreeMap<u32, RootQdisc>,
    /// What the root qdisc of every interface counted, the kernel's default
    /// too (`wanderlan perf`), by interface index.
    pub queues: BTreeMap<u32, QdiscCounts>,
    /// Why they could not be read: nothing of the shapers is changed then.
    pub error: Option<String>,
    /// Why this kernel has no cake (module `sch_cake`), once that turned
    /// out: no shaper is put in place.
    pub unavailable: Option<String>,
    /// Why this kernel has no fq (module `sch_fq`), once that turned out:
    /// no pacer is put in place.
    pub fq_unavailable: Option<String>,
}

/// Operations on the shapers.
pub trait ShapeOps: Send + Sync {
    /// The root qdiscs (a failure to read them is in the state).
    fn shape_state(&self) -> impl Future<Output = ShapeState> + Send;

    /// Puts wanderlan's cake on interface `index` with `bps` (bit/s of the
    /// tunnel packets, with the encapsulation of the tunnel as `overhead`,
    /// [`crate::mtu::Encap::overhead`]; `None`: as it is), with four tins
    /// (`diffserv4`) or one, in place of the kernel's default or of
    /// wanderlan's fq (in one request), or changes wanderlan's cake there.
    /// The interface has no root qdisc of someone else.
    fn set_shaper(
        &self,
        index: u32,
        bps: u64,
        diffserv4: bool,
        overhead: Option<u16>,
    ) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes wanderlan's cake from interface `index` (the kernel's
    /// default comes back); where wanderlan's cake is not the root, nothing
    /// (wanderlan's fq or a root qdisc of someone else stays).
    fn del_shaper(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;

    /// Puts wanderlan's fq on interface `index` with `options`, in place of
    /// the kernel's default or of wanderlan's cake (in one request), or
    /// changes the one there in place (what waits in it stays, up to the
    /// new `limit`: fq drops the excess). The interface has no root qdisc
    /// of someone else.
    fn set_fq(&self, index: u32, options: FqOptions) -> impl Future<Output = SysResult<()>> + Send;

    /// Removes wanderlan's fq from interface `index` (the kernel's default
    /// comes back); where wanderlan's fq is not the root, nothing
    /// (wanderlan's cake or a root qdisc of someone else stays).
    fn del_fq(&self, index: u32) -> impl Future<Output = SysResult<()>> + Send;
}

/// The rate cake takes (bytes per second) for `bps` bit/s.
pub fn cake_rate(bps: u64) -> u64 {
    bps / 8
}

/// The diffserv mode of wanderlan's cake: four tins or one.
pub fn diffserv_mode(diffserv4: bool) -> u32 {
    if diffserv4 {
        CAKE_DIFFSERV_DIFFSERV4
    } else {
        CAKE_DIFFSERV_BESTEFFORT
    }
}

/// The options (`TCA_OPTIONS`) of wanderlan's cake at `bps` bit/s:
/// `bandwidth`, `besteffort` (`diffserv4` with `diffserv4`), `overhead`
/// (the encapsulation of the tunnel; none where it is not known) and, with
/// `nat`, `nonat` (cake's default; a kernel whose cake cannot reach
/// connection tracking refuses the attribute, so it is left out there).
pub fn cake_options(
    bps: u64,
    overhead: Option<u16>,
    nat: bool,
    diffserv4: bool,
) -> Vec<DefaultNla> {
    let mut out = vec![
        DefaultNla::new(TCA_CAKE_BASE_RATE64, cake_rate(bps).to_ne_bytes().to_vec()),
        DefaultNla::new(
            TCA_CAKE_DIFFSERV_MODE,
            diffserv_mode(diffserv4).to_ne_bytes().to_vec(),
        ),
    ];
    if let Some(overhead) = overhead {
        out.push(DefaultNla::new(
            TCA_CAKE_OVERHEAD,
            i32::from(overhead).to_ne_bytes().to_vec(),
        ));
    }
    if nat {
        out.push(DefaultNla::new(TCA_CAKE_NAT, 0_u32.to_ne_bytes().to_vec()));
    }
    out
}

/// The options (`TCA_OPTIONS`) of wanderlan's fq: `limit`, `flow_limit`,
/// `orphan_mask`, `horizon` and `horizon_drop` or `horizon_cap`, always
/// with `nopacing`. fq holds every frame until the departure time the
/// programs gave it all the same; with its own pacing on it would mark
/// every socket of the box whose frames pass it (the box's own TCP, a
/// container behind a veth) as paced by fq, for the socket's life: TCP
/// paces such a socket no more itself, also once this fq is gone, and its
/// bbr sends its bursts unpaced into the line.
pub fn fq_options(options: FqOptions) -> Vec<DefaultNla> {
    vec![
        DefaultNla::new(TCA_FQ_PLIMIT, options.limit.to_ne_bytes().to_vec()),
        DefaultNla::new(
            TCA_FQ_FLOW_PLIMIT,
            options.flow_limit.to_ne_bytes().to_vec(),
        ),
        DefaultNla::new(TCA_FQ_RATE_ENABLE, 0_u32.to_ne_bytes().to_vec()),
        DefaultNla::new(
            TCA_FQ_ORPHAN_MASK,
            options.orphan_mask.to_ne_bytes().to_vec(),
        ),
        DefaultNla::new(TCA_FQ_HORIZON, options.horizon_us.to_ne_bytes().to_vec()),
        DefaultNla::new(TCA_FQ_HORIZON_DROP, vec![u8::from(options.horizon_drop)]),
    ]
}

/// The options of an fq qdisc as the kernel dumps them (it dumps all of
/// them; `None` where one is missing, or where it paces sockets by itself:
/// not as wanderlan makes it, the next reconcile changes it in place).
pub fn fq_of(options: &[u8]) -> Option<FqOptions> {
    let word = |kind| {
        let value = find(options, kind)?;
        Some(u32::from_ne_bytes(value.get(..4)?.try_into().ok()?))
    };
    if word(TCA_FQ_RATE_ENABLE)? != 0 {
        return None;
    }
    Some(FqOptions {
        limit: word(TCA_FQ_PLIMIT)?,
        flow_limit: word(TCA_FQ_FLOW_PLIMIT)?,
        orphan_mask: word(TCA_FQ_ORPHAN_MASK)?,
        horizon_us: word(TCA_FQ_HORIZON)?,
        horizon_drop: *find(options, TCA_FQ_HORIZON_DROP)?.first()? != 0,
    })
}

/// The attributes in `nested` (type without its flags, value), up to the
/// first that is cut off.
fn attributes(mut nested: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_ne_bytes([*nested.first()?, *nested.get(1)?]));
        let kind = u16::from_ne_bytes([*nested.get(2)?, *nested.get(3)?]) & NLA_TYPE_MASK;
        let value = nested.get(4..len)?;
        nested = nested.get(len.next_multiple_of(4)..).unwrap_or_default();
        Some((kind, value))
    })
}

/// The value of attribute `kind` among the attributes `nested`.
fn find(nested: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(nested).find(|(k, _)| *k == kind).map(|(_, v)| v)
}

/// The rate (bytes per second) in the options of a cake qdisc as the kernel
/// dumps them (the attributes inside `TCA_OPTIONS`).
pub fn rate_of(options: &[u8]) -> Option<u64> {
    let value = find(options, TCA_CAKE_BASE_RATE64)?;
    Some(u64::from_ne_bytes(value.get(..8)?.try_into().ok()?))
}

/// The overhead (bytes) in the options of a cake qdisc as the kernel dumps
/// them.
pub fn overhead_of(options: &[u8]) -> Option<i32> {
    let value = find(options, TCA_CAKE_OVERHEAD)?;
    Some(i32::from_ne_bytes(value.get(..4)?.try_into().ok()?))
}

/// The diffserv mode in the options of a cake qdisc as the kernel dumps
/// them (always there).
pub fn diffserv_of(options: &[u8]) -> Option<u32> {
    let value = find(options, TCA_CAKE_DIFFSERV_MODE)?;
    Some(u32::from_ne_bytes(value.get(..4)?.try_into().ok()?))
}

/// The packets cake marked with ECN, summed over its tins, from its
/// statistics (the attributes inside `TCA_STATS_APP`).
pub fn ecn_marks_of(stats: &[u8]) -> Option<u64> {
    let tins = find(stats, TCA_CAKE_STATS_TIN_STATS)?;
    let mut sum = 0;
    for (_, tin) in attributes(tins) {
        let marks = find(tin, TCA_CAKE_TIN_STATS_ECN_MARKED_PACKETS)?;
        sum += u64::from(u32::from_ne_bytes(marks.get(..4)?.try_into().ok()?));
    }
    Some(sum)
}

#[cfg(test)]
mod tests {
    use rtnetlink::packet_core::{Emitable as _, Nla};

    use super::*;

    /// The bytes of attributes as netlink carries them.
    fn bytes(nlas: &[DefaultNla]) -> Vec<u8> {
        let mut out = vec![0; nlas.buffer_len()];
        nlas.emit(&mut out);
        out
    }

    fn u16s(v: u16) -> [u8; 2] {
        v.to_ne_bytes()
    }

    /// `bandwidth 100mbit besteffort overhead 54 nonat` as tc sends it: the
    /// rate in bytes per second (u64), the diffserv mode 3, the overhead
    /// (s32), NAT 0; each attribute a header of length and type, its value
    /// padded to 4 bytes.
    #[test]
    fn the_options_of_cake_are_those_of_tc() {
        let options = cake_options(100_000_000, Some(54), true, false);
        let mut want = Vec::new();
        want.extend(u16s(12));
        want.extend(u16s(2)); // TCA_CAKE_BASE_RATE64
        want.extend(12_500_000_u64.to_ne_bytes());
        want.extend(u16s(8));
        want.extend(u16s(3)); // TCA_CAKE_DIFFSERV_MODE
        want.extend(3_u32.to_ne_bytes()); // CAKE_DIFFSERV_BESTEFFORT
        want.extend(u16s(8));
        want.extend(u16s(6)); // TCA_CAKE_OVERHEAD
        want.extend(54_i32.to_ne_bytes());
        want.extend(u16s(8));
        want.extend(u16s(11)); // TCA_CAKE_NAT
        want.extend(0_u32.to_ne_bytes());
        assert_eq!(bytes(&options), want);
        // Without NAT (a cake without connection tracking): the same less
        // the last attribute; without an overhead, less that one.
        assert_eq!(
            bytes(&cake_options(100_000_000, Some(54), false, false)),
            want[..28]
        );
        let plain = [&want[..20], &want[28..]].concat();
        assert_eq!(bytes(&cake_options(100_000_000, None, true, false)), plain);
        // diffserv4: the mode 1 instead of 3.
        let mut four = want.clone();
        four[16..20].copy_from_slice(&1_u32.to_ne_bytes());
        assert_eq!(
            bytes(&cake_options(100_000_000, Some(54), true, true)),
            four
        );
        assert_eq!(diffserv_of(&want), Some(CAKE_DIFFSERV_BESTEFFORT));
        assert_eq!(diffserv_of(&four), Some(CAKE_DIFFSERV_DIFFSERV4));
        assert_eq!(diffserv_of(&want[20..]), None, "no mode");
        // The rate and the overhead as the kernel dumps them back.
        assert_eq!(rate_of(&want), Some(12_500_000));
        assert_eq!(rate_of(&want[12..]), None, "no rate");
        assert_eq!(overhead_of(&want), Some(54));
        assert_eq!(overhead_of(&plain), None, "no overhead");
        assert_eq!(cake_rate(1_500_000_000), 187_500_000);
        assert!(options.iter().all(|o| !o.is_nested()));
    }

    /// `limit 10000 flow_limit 1000 nopacing orphan_mask 65535 horizon 1s
    /// horizon_cap` as tc sends it (in another order, which the kernel does
    /// not mind): five u32 and a u8, each attribute padded to 4 bytes.
    #[test]
    fn the_options_of_fq_are_those_of_tc() {
        let mut want = Vec::new();
        for (kind, value) in [
            (1, 10_000_u32),
            (2, 1_000),
            (5, 0), // TCA_FQ_RATE_ENABLE: nopacing
            (10, 65_535),
            (14, 1_000_000),
        ] {
            want.extend(u16s(8));
            want.extend(u16s(kind));
            want.extend(value.to_ne_bytes());
        }
        want.extend(u16s(5));
        want.extend(u16s(15)); // TCA_FQ_HORIZON_DROP
        want.extend([0, 0, 0, 0]);
        let options = FqOptions::default();
        assert_eq!(bytes(&fq_options(options)), want);
        // Read back as the kernel dumps it (more attributes among them).
        let dumped = [
            bytes(&[DefaultNla::new(3, 3_028_u32.to_ne_bytes().to_vec())]),
            want.clone(),
        ]
        .concat();
        assert_eq!(fq_of(&dumped), Some(options));
        let dropped = FqOptions {
            horizon_drop: true,
            ..options
        };
        assert_eq!(fq_of(&bytes(&fq_options(dropped))), Some(dropped));
        assert_eq!(fq_of(&want[..40]), None, "no horizon_drop");
        // One that paces the sockets by itself (an fq of an older version)
        // is not as wanted: the reconcile changes it in place.
        let mut pacing = want.clone();
        pacing[20..24].copy_from_slice(&1_u32.to_ne_bytes());
        assert_eq!(fq_of(&pacing), None);
        assert_eq!(fq_of(&[&want[..16], &want[24..]].concat()), None);
    }

    #[test]
    fn the_ecn_marks_are_summed_over_the_tins() {
        // A tin: packets sent (2), dropped (4), marked (8).
        let tin = |marks: u32| {
            bytes(&[
                DefaultNla::new(2, 100_u32.to_ne_bytes().to_vec()),
                DefaultNla::new(4, 7_u32.to_ne_bytes().to_vec()),
                DefaultNla::new(8, marks.to_ne_bytes().to_vec()),
            ])
        };
        let tins = bytes(&[DefaultNla::new(1, tin(5)), DefaultNla::new(2, tin(11))]);
        let stats = bytes(&[
            // TCA_CAKE_STATS_CAPACITY_ESTIMATE64, the memory used.
            DefaultNla::new(2, 1_u64.to_ne_bytes().to_vec()),
            DefaultNla::new(4, 9_u32.to_ne_bytes().to_vec()),
            DefaultNla::new(10, tins),
        ]);
        assert_eq!(ecn_marks_of(&stats), Some(16));
        assert_eq!(ecn_marks_of(&stats[..12]), None, "no tins");
    }

    #[test]
    fn the_owner_is_known_by_handle_and_kind() {
        let root = |kind: &str, handle| RootQdisc {
            kind: kind.into(),
            handle,
            rate: None,
            overhead: None,
            diffserv: None,
            fq: None,
            counts: QdiscCounts::default(),
        };
        assert_eq!(root("cake", CAKE_HANDLE).owner(), Owner::Cake);
        assert_eq!(root("fq", FQ_HANDLE).owner(), Owner::Fq);
        for (kind, handle, why) in [
            ("cake", 0x8001_0000, "a cake of someone else"),
            ("fq", 0x8001_0000, "an fq of someone else"),
            ("fq_codel", CAKE_HANDLE, "another kind with the handle"),
            ("cake", FQ_HANDLE, "the handle of the other"),
            ("fq", CAKE_HANDLE, "the handle of the other"),
        ] {
            assert_eq!(root(kind, handle).owner(), Owner::Foreign, "{why}");
        }
        assert_eq!(root("cake", CAKE_HANDLE).describe(), "cake 574c:");
        assert_eq!(root("htb", 0x1_0000).describe(), "htb 1:");
    }
}
