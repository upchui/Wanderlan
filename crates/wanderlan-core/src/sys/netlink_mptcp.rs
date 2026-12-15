//! The in-kernel path manager of MPTCP over generic netlink (the family
//! `mptcp_pm`, version 1, what `ip mptcp` uses): its endpoints and its
//! limits, of the network namespace of the daemon. Only the lane relay
//! uses it ([`crate::relay`]), and only where it runs (not with
//! `WANDERLAN_LANE_RELAY=0`, nor on a box its gates refuse).
//!
//! An endpoint is an address (with a port: a listener of the kernel for
//! the joins to it) the path manager announces (`signal`) or opens
//! subflows from (`subflow`); the limits are the subflows per connection
//! and the announcements a connection takes. Addresses go in network byte
//! order, ports, flags and the family in host byte order (as the kernel's
//! `nla_get_u16`/`nla_get_u32` read them).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures_util::StreamExt as _;
use netlink_packet_core::{
    DecodeError, DefaultNla, Emitable, NLA_F_NESTED, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST,
    NetlinkMessage, NetlinkPayload, Nla, NlasIterator, Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader, GenlMessage};

use super::netlink::Netlink;
use super::{SysError, SysResult};

/// The commands of the family.
const CMD_ADD_ADDR: u8 = 1;
const CMD_DEL_ADDR: u8 = 2;
const CMD_GET_ADDR: u8 = 3;
const CMD_SET_LIMITS: u8 = 5;
const CMD_GET_LIMITS: u8 = 6;
/// Its attributes.
const ATTR_ADDR: u16 = 1;
const ATTR_RCV_ADD_ADDRS: u16 = 2;
const ATTR_SUBFLOWS: u16 = 3;
/// The attributes of an address (nested in [`ATTR_ADDR`]).
const ADDR_FAMILY: u16 = 1;
const ADDR_ID: u16 = 2;
const ADDR_ADDR4: u16 = 3;
const ADDR_ADDR6: u16 = 4;
const ADDR_PORT: u16 = 5;
const ADDR_FLAGS: u16 = 6;
const ADDR_IF_IDX: u16 = 7;
/// `AF_INET`, `AF_INET6`.
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

/// An endpoint the path manager announces to the other end of each
/// connection.
pub const FLAG_SIGNAL: u32 = 1;
/// An endpoint the path manager opens subflows from.
pub const FLAG_SUBFLOW: u32 = 2;
/// An endpoint whose subflows are backups.
pub const FLAG_BACKUP: u32 = 4;
/// An endpoint the kernel made for an address a subflow took (it opens
/// and announces nothing).
pub const FLAG_IMPLICIT: u32 = 16;

/// The multicast group of the path manager's events (a connection or a
/// subflow established or closed, an announcement; since Linux 5.12).
const EVENTS_GROUP: &str = "mptcp_pm_events";

/// An endpoint of the path manager.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PmEndpoint {
    /// Its id (1 to 255; the kernel gives one where none is asked for).
    pub id: u8,
    /// Its address.
    pub addr: IpAddr,
    /// Its port (0: none).
    pub port: u16,
    /// Its flags ([`FLAG_SIGNAL`] …).
    pub flags: u32,
    /// Its interface (0: none).
    pub ifindex: i32,
}

/// The path manager's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PmLimits {
    /// The announcements of the other end a connection takes
    /// (`add_addr_accepted`).
    pub add_addr_accepted: u32,
    /// The subflows of a connection beyond the first (`subflows`).
    pub subflows: u32,
}

/// A message of the family: a command and its attributes (an address
/// nested, its own attributes inside).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PmMessage {
    cmd: u8,
    attrs: Vec<DefaultNla>,
}

impl GenlFamily for PmMessage {
    fn family_name() -> &'static str {
        "mptcp_pm"
    }

    fn version(&self) -> u8 {
        1
    }

    fn command(&self) -> u8 {
        self.cmd
    }
}

impl Emitable for PmMessage {
    fn buffer_len(&self) -> usize {
        self.attrs.as_slice().buffer_len()
    }

    fn emit(&self, buffer: &mut [u8]) {
        self.attrs.as_slice().emit(buffer);
    }
}

impl ParseableParametrized<[u8], GenlHeader> for PmMessage {
    fn parse_with_param(buf: &[u8], header: GenlHeader) -> Result<Self, DecodeError> {
        Ok(Self {
            cmd: header.cmd,
            attrs: attributes(buf)?,
        })
    }
}

/// The attributes in `buf`.
fn attributes(buf: &[u8]) -> Result<Vec<DefaultNla>, DecodeError> {
    let mut out = Vec::new();
    for nla in NlasIterator::new(buf) {
        out.push(DefaultNla::parse(&nla?)?);
    }
    Ok(out)
}

/// The kind of an attribute without its flags.
fn kind(nla: &DefaultNla) -> u16 {
    nla.kind() & !(NLA_F_NESTED | netlink_packet_core::NLA_F_NET_BYTEORDER)
}

/// The value of an attribute.
fn value(nla: &DefaultNla) -> Vec<u8> {
    let mut v = vec![0; nla.value_len()];
    nla.emit_value(&mut v);
    v
}

/// The bytes of one attribute (header, value, padding to 4).
fn attr(kind: u16, value: &[u8]) -> Vec<u8> {
    let len = 4 + value.len();
    let mut out = Vec::with_capacity(len.div_ceil(4) * 4);
    out.extend_from_slice(&u16::try_from(len).unwrap_or(u16::MAX).to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(len.div_ceil(4) * 4, 0);
    out
}

/// The nested address attribute of an endpoint: `addr` and `port` (0:
/// none), `flags`, `id` where one is given.
pub fn address_attr(addr: IpAddr, port: u16, flags: u32, id: Option<u8>) -> DefaultNla {
    let mut inner = Vec::new();
    match addr {
        IpAddr::V4(a) => {
            inner.extend(attr(ADDR_FAMILY, &AF_INET.to_ne_bytes()));
            inner.extend(attr(ADDR_ADDR4, &a.octets()));
        }
        IpAddr::V6(a) => {
            inner.extend(attr(ADDR_FAMILY, &AF_INET6.to_ne_bytes()));
            inner.extend(attr(ADDR_ADDR6, &a.octets()));
        }
    }
    if let Some(id) = id {
        inner.extend(attr(ADDR_ID, &[id]));
    }
    if port != 0 {
        inner.extend(attr(ADDR_PORT, &port.to_ne_bytes()));
    }
    if flags != 0 {
        inner.extend(attr(ADDR_FLAGS, &flags.to_ne_bytes()));
    }
    DefaultNla::new(ATTR_ADDR | NLA_F_NESTED, inner)
}

/// The nested address attribute of an endpoint to delete: its id alone
/// (as `ip mptcp endpoint delete id` sends it; with a family the kernel
/// wants the address too).
fn id_attr(id: u8) -> DefaultNla {
    DefaultNla::new(ATTR_ADDR | NLA_F_NESTED, attr(ADDR_ID, &[id]))
}

/// The endpoint of a nested address attribute's value.
pub fn parse_endpoint(value: &[u8]) -> Option<PmEndpoint> {
    let mut family = 0u16;
    let mut out = PmEndpoint {
        id: 0,
        addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        port: 0,
        flags: 0,
        ifindex: 0,
    };
    for nla in NlasIterator::new(value) {
        let nla = nla.ok()?;
        let v = nla.value();
        let u16_of = || Some(u16::from_ne_bytes(v.get(..2)?.try_into().ok()?));
        let u32_of = || Some(u32::from_ne_bytes(v.get(..4)?.try_into().ok()?));
        match nla.kind() & !NLA_F_NESTED {
            ADDR_FAMILY => family = u16_of()?,
            ADDR_ID => out.id = *v.first()?,
            ADDR_ADDR4 => {
                let b: [u8; 4] = v.get(..4)?.try_into().ok()?;
                out.addr = IpAddr::V4(Ipv4Addr::from(b));
            }
            ADDR_ADDR6 => {
                let b: [u8; 16] = v.get(..16)?.try_into().ok()?;
                out.addr = IpAddr::V6(Ipv6Addr::from(b));
            }
            ADDR_PORT => out.port = u16_of()?,
            ADDR_FLAGS => out.flags = u32_of()?,
            ADDR_IF_IDX => out.ifindex = i32::from_ne_bytes(v.get(..4)?.try_into().ok()?),
            _ => {}
        }
    }
    (family == AF_INET || family == AF_INET6).then_some(out)
}

/// The limits of a reply to [`CMD_GET_LIMITS`].
fn parse_limits(attrs: &[DefaultNla]) -> Option<PmLimits> {
    let get = |k: u16| {
        attrs
            .iter()
            .find(|a| kind(a) == k)
            .and_then(|a| Some(u32::from_ne_bytes(value(a).get(..4)?.try_into().ok()?)))
    };
    Some(PmLimits {
        add_addr_accepted: get(ATTR_RCV_ADD_ADDRS)?,
        subflows: get(ATTR_SUBFLOWS)?,
    })
}

/// The message of `cmd` with `attrs`.
pub fn message(cmd: u8, attrs: Vec<DefaultNla>) -> PmMessage {
    PmMessage { cmd, attrs }
}

/// The message that sets the limits.
pub fn set_limits_message(limits: PmLimits) -> PmMessage {
    message(
        CMD_SET_LIMITS,
        vec![
            DefaultNla::new(
                ATTR_RCV_ADD_ADDRS,
                limits.add_addr_accepted.to_ne_bytes().to_vec(),
            ),
            DefaultNla::new(ATTR_SUBFLOWS, limits.subflows.to_ne_bytes().to_vec()),
        ],
    )
}

impl Netlink {
    /// Sends `msg` (flags `flags`) to the path manager and gives every
    /// message of the answer to `each`; an error of the kernel is the
    /// error.
    async fn pm_request(
        &self,
        op: &str,
        msg: PmMessage,
        flags: u16,
        mut each: impl FnMut(PmMessage),
    ) -> SysResult<()> {
        let mut handle = self.genl().await?;
        let mut req = NetlinkMessage::from(GenlMessage::from_payload(msg));
        req.header.flags = flags;
        let result = async {
            let mut responses = handle
                .request(req)
                .await
                .map_err(|e| SysError::new(op, e))?;
            while let Some(resp) = responses.next().await {
                let resp = resp.map_err(|e| SysError::new(op, e))?;
                match resp.payload {
                    NetlinkPayload::Error(err) if err.code.is_some() => {
                        return Err(SysError::new(op, rtnetlink::Error::NetlinkError(err)));
                    }
                    NetlinkPayload::InnerMessage(m) => each(m.payload),
                    _ => {}
                }
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            self.forget_genl().await;
        }
        result
    }

    /// The id of the multicast group of the path manager's events
    /// ([`EVENTS_GROUP`]; `None`: the kernel has none).
    pub async fn pm_events_group(&self) -> SysResult<Option<u32>> {
        let handle = self.genl().await?;
        let family = handle
            .resolve_family::<PmMessage>()
            .await
            .map_err(|e| SysError::new("look up MPTCP's path manager", e))?;
        Ok(family.multicast_groups.get(EVENTS_GROUP).copied())
    }

    /// The path manager's limits (an error where the kernel has no MPTCP).
    pub async fn pm_limits(&self) -> SysResult<PmLimits> {
        let op = "read the limits of MPTCP's path manager";
        let mut out = None;
        self.pm_request(
            op,
            message(CMD_GET_LIMITS, Vec::new()),
            NLM_F_REQUEST,
            |m| {
                out = out.or(parse_limits(&m.attrs));
            },
        )
        .await?;
        out.ok_or_else(|| SysError::new(op, "no limits in the answer"))
    }

    /// Sets the path manager's limits.
    pub async fn pm_set_limits(&self, limits: PmLimits) -> SysResult<()> {
        self.pm_request(
            &format!(
                "set the limits of MPTCP's path manager (subflows {}, add_addr_accepted {})",
                limits.subflows, limits.add_addr_accepted
            ),
            set_limits_message(limits),
            NLM_F_REQUEST | NLM_F_ACK,
            |_| {},
        )
        .await
    }

    /// The path manager's endpoints.
    pub async fn pm_endpoints(&self) -> SysResult<Vec<PmEndpoint>> {
        let mut out = Vec::new();
        self.pm_request(
            "read the endpoints of MPTCP's path manager",
            message(CMD_GET_ADDR, Vec::new()),
            NLM_F_REQUEST | NLM_F_DUMP,
            |m| {
                for a in m.attrs.iter().filter(|a| kind(a) == ATTR_ADDR) {
                    out.extend(parse_endpoint(&value(a)));
                }
            },
        )
        .await?;
        out.sort();
        Ok(out)
    }

    /// Adds an endpoint with `addr`, `port` (0: none) and `flags` (the
    /// kernel gives it an id; with a port it listens there for joins, so
    /// the address must be one of the box).
    pub async fn pm_add_endpoint(&self, addr: IpAddr, port: u16, flags: u32) -> SysResult<()> {
        self.pm_request(
            &format!("add the MPTCP endpoint {addr} port {port}"),
            message(CMD_ADD_ADDR, vec![address_attr(addr, port, flags, None)]),
            NLM_F_REQUEST | NLM_F_ACK,
            |_| {},
        )
        .await
    }

    /// Deletes the endpoint with `id` (announced ones are withdrawn from
    /// every connection, their subflows close).
    pub async fn pm_del_endpoint(&self, id: u8) -> SysResult<()> {
        self.pm_request(
            &format!("delete the MPTCP endpoint {id}"),
            message(CMD_DEL_ADDR, vec![id_attr(id)]),
            NLM_F_REQUEST | NLM_F_ACK,
            |_| {},
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of a message's attributes.
    fn bytes(m: &PmMessage) -> Vec<u8> {
        let mut b = vec![0; m.buffer_len()];
        m.emit(&mut b);
        b
    }

    #[test]
    fn an_endpoint_is_written_as_ip_mptcp_writes_it() {
        let a = address_attr(
            IpAddr::V4(Ipv4Addr::new(241, 1, 2, 3)),
            51825,
            FLAG_SIGNAL,
            None,
        );
        let b = bytes(&message(CMD_ADD_ADDR, vec![a]));
        let mut want = Vec::new();
        // The nested address: 4 + 8 (family) + 8 (addr4) + 8 (port) + 8 (flags).
        want.extend_from_slice(&36u16.to_ne_bytes());
        want.extend_from_slice(&(ATTR_ADDR | NLA_F_NESTED).to_ne_bytes());
        want.extend_from_slice(&6u16.to_ne_bytes());
        want.extend_from_slice(&ADDR_FAMILY.to_ne_bytes());
        want.extend_from_slice(&2u16.to_ne_bytes());
        want.extend_from_slice(&[0, 0]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&ADDR_ADDR4.to_ne_bytes());
        want.extend_from_slice(&[241, 1, 2, 3]);
        want.extend_from_slice(&6u16.to_ne_bytes());
        want.extend_from_slice(&ADDR_PORT.to_ne_bytes());
        want.extend_from_slice(&51825u16.to_ne_bytes());
        want.extend_from_slice(&[0, 0]);
        want.extend_from_slice(&8u16.to_ne_bytes());
        want.extend_from_slice(&ADDR_FLAGS.to_ne_bytes());
        want.extend_from_slice(&1u32.to_ne_bytes());
        assert_eq!(b, want);
        // And read back (as a dump gives it, with an id).
        let a = address_attr(
            IpAddr::V4(Ipv4Addr::new(241, 1, 2, 3)),
            51825,
            FLAG_SIGNAL,
            Some(7),
        );
        assert_eq!(
            parse_endpoint(&value(&a)),
            Some(PmEndpoint {
                id: 7,
                addr: IpAddr::V4(Ipv4Addr::new(241, 1, 2, 3)),
                port: 51825,
                flags: FLAG_SIGNAL,
                ifindex: 0,
            })
        );
        let v6 = address_attr(IpAddr::V6(Ipv6Addr::LOCALHOST), 0, FLAG_SUBFLOW, Some(1));
        assert_eq!(
            parse_endpoint(&value(&v6)).map(|e| (e.addr, e.port, e.flags)),
            Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 0, FLAG_SUBFLOW))
        );
        let del = bytes(&message(CMD_DEL_ADDR, vec![id_attr(7)]));
        // The nested header and the id alone (its header at 4).
        assert_eq!(del.len(), 4 + 8);
        assert_eq!(del[6], ADDR_ID as u8);
        assert_eq!(del[8], 7);
    }

    #[test]
    fn the_limits_are_two_numbers() {
        let m = set_limits_message(PmLimits {
            add_addr_accepted: 3,
            subflows: 6,
        });
        let b = bytes(&m);
        let mut want = Vec::new();
        for (k, v) in [(ATTR_RCV_ADD_ADDRS, 3u32), (ATTR_SUBFLOWS, 6)] {
            want.extend_from_slice(&8u16.to_ne_bytes());
            want.extend_from_slice(&k.to_ne_bytes());
            want.extend_from_slice(&v.to_ne_bytes());
        }
        assert_eq!(b, want);
        assert_eq!(
            parse_limits(&m.attrs),
            Some(PmLimits {
                add_addr_accepted: 3,
                subflows: 6
            })
        );
        let parsed = PmMessage::parse_with_param(
            &b,
            GenlHeader {
                cmd: CMD_GET_LIMITS,
                version: 1,
            },
        )
        .unwrap();
        assert_eq!(parse_limits(&parsed.attrs).map(|l| l.subflows), Some(6));
    }

    mod in_kernel {
        use super::*;

        /// The endpoints and limits of this network namespace (that of the
        /// test container): three signal endpoints with ports on an
        /// address of the box are there as added, the limits as set, and
        /// both go again.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN and MPTCP"]
        fn endpoints_and_limits_round_trip() {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let net = Netlink::connect().unwrap();
                let before = match net.pm_limits().await {
                    Ok(l) => l,
                    Err(e) => {
                        println!("no MPTCP path manager here: {e}");
                        return;
                    }
                };
                let addr = Ipv4Addr::new(240, 99, 0, 1);
                // (On lo, index 1: a bound listener needs an address of
                // the box.)
                net.wg_add_address(1, "lo", addr).await.unwrap();
                for port in [51825, 51826, 51827] {
                    net.pm_add_endpoint(IpAddr::V4(addr), port, FLAG_SIGNAL)
                        .await
                        .unwrap();
                }
                let ours: Vec<PmEndpoint> = net
                    .pm_endpoints()
                    .await
                    .unwrap()
                    .into_iter()
                    .filter(|e| e.addr == IpAddr::V4(addr))
                    .collect();
                let ports: Vec<(u16, u32)> = ours.iter().map(|e| (e.port, e.flags)).collect();
                assert_eq!(
                    ports,
                    vec![
                        (51825, FLAG_SIGNAL),
                        (51826, FLAG_SIGNAL),
                        (51827, FLAG_SIGNAL)
                    ]
                );
                assert!(ours.iter().all(|e| e.id > 0));
                let want = PmLimits {
                    add_addr_accepted: 3,
                    subflows: 6,
                };
                net.pm_set_limits(want).await.unwrap();
                assert_eq!(net.pm_limits().await.unwrap(), want);
                for e in &ours {
                    net.pm_del_endpoint(e.id).await.unwrap();
                }
                assert!(
                    !net.pm_endpoints()
                        .await
                        .unwrap()
                        .iter()
                        .any(|e| e.addr == IpAddr::V4(addr))
                );
                net.pm_set_limits(before).await.unwrap();
                assert_eq!(net.pm_limits().await.unwrap(), before);
                net.wg_del_address(1, "lo", addr).await.unwrap();
            });
        }
    }
}
