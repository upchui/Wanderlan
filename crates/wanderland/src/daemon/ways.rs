//! Where a new site can join this one, for an invitation: the addresses
//! joins are served at, and the public ones a router in front stands for.

use wanderlan_core::api::Invitation;
use wanderlan_core::hostinfo::{self, HostAddress};
use wanderlan_core::{join, stun};

use super::*;
use crate::invites::Invite;

/// How long what the services said is asked for again at the earliest.
const FRESH: Duration = Duration::from_secs(60);
/// How long it is shown.
const KEPT: Duration = Duration::from_secs(600);

/// One value per family: IPv4, IPv6.
type PerFamily<T> = [T; 2];

/// Where the answer to a request goes.
type Reply = oneshot::Sender<Result<serde_json::Value, ApiError>>;

/// The public addresses a router in front stands for.
#[derive(Debug, Default)]
pub(super) struct Public {
    /// What was found last.
    found: Option<Found>,
    /// Who waits for the services (they are being asked).
    waiting: Vec<Reply>,
}

#[derive(Debug, Clone, Copy)]
struct Found {
    at: Instant,
    /// The addresses of the box they were asked from.
    from: PerFamily<Option<IpAddr>>,
    /// What they said.
    seen: PerFamily<Option<IpAddr>>,
}

/// The addresses of one family joins are served at.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Served {
    /// One of the LAN or VPN.
    internal: Option<IpAddr>,
    /// One of the internet that the box has itself.
    public: Option<IpAddr>,
}

impl Served {
    /// Of the addresses `at`, the best first.
    fn of(at: &[IpAddr]) -> Self {
        let first = |fits: fn(IpAddr) -> bool| at.iter().copied().find(|a| fits(*a));
        Self {
            internal: first(is_internal),
            public: first(stun::is_public),
        }
    }
}

/// True for an address a box in the same LAN or VPN can join at.
fn is_internal(address: IpAddr) -> bool {
    let nowhere = match address {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.is_unicast_link_local(),
    };
    !(nowhere || address.is_loopback() || address.is_unspecified() || stun::is_public(address))
}

/// The addresses of an invitation in their order: the internal ones, then
/// the public ones (`seen`: those of a router in front), IPv4 first each;
/// with whether it is a public one.
fn in_order(
    served: PerFamily<Served>,
    seen: PerFamily<Option<IpAddr>>,
) -> impl Iterator<Item = (IpAddr, bool)> {
    let internal = served.into_iter().filter_map(|s| s.internal);
    let public = served
        .into_iter()
        .zip(seen)
        .filter_map(|(s, seen)| s.public.or(seen));
    internal
        .map(|a| (a, false))
        .chain(public.map(|a| (a, true)))
}

/// `all`, the best for a box that joins first: an address of the site in the
/// network (`own`), one at the interface `beside` where the site has its
/// other address, the one of the default route.
fn best_first(mut all: Vec<HostAddress>, own: &[IpAddr], beside: Option<&str>) -> Vec<IpAddr> {
    all.sort_by_key(|h| {
        (
            !own.contains(&h.address),
            beside != Some(h.interface.as_str()),
            !h.default_route,
        )
    });
    all.into_iter().map(|h| h.address).collect()
}

/// The public address where the box sends from `from`, if it is asked for.
async fn ask(from: Option<IpAddr>) -> Option<IpAddr> {
    crate::public::ask(from?).await
}

impl Controller {
    /// The addresses joins are served at now.
    fn served(&self) -> PerFamily<Served> {
        // (Not where a join is refused all the same.)
        let refused = self
            .config
            .as_ref()
            .is_some_and(|cfg| self.no_second(&cfg.network).is_some());
        let listening = {
            let offer = self.offer.borrow();
            [offer.bind, offer.second, offer.door.filter(|_| !refused)]
        };
        [false, true].map(|v6| {
            let mut at = Vec::new();
            for listen in listening.into_iter().flatten().map(|a| a.ip()) {
                if listen.is_ipv6() != v6 {
                    continue;
                }
                if listen.is_unspecified() {
                    at.extend(self.every_address(v6));
                } else if crate::net::has_address(listen) && hostinfo::keeps_address(listen) {
                    at.push(listen);
                }
            }
            Served::of(&at)
        })
    }

    /// The stable addresses of this box, but for those at the interfaces of
    /// wanderlan.
    fn every_address(&self, v6: bool) -> Vec<IpAddr> {
        let mut all = hostinfo::addresses_of(v6);
        all.retain(|h| !desired::is_own_name(&h.interface) && !self.bridges.contains(&h.interface));
        let own: Vec<IpAddr> = self
            .confirmed
            .as_ref()
            .and_then(Config::self_site)
            .map_or_else(Vec::new, |me| me.addresses().collect());
        let beside = own
            .iter()
            .find(|a| crate::net::has_address(**a))
            .and_then(|a| hostinfo::route_interface(*a));
        best_first(all, &own, beside.as_deref())
    }

    /// The addresses of `served` the services are asked from: those of the
    /// families without a public one. Over IPv6 only where the box has none
    /// at all (it would send from that one).
    fn unknown(&self, served: PerFamily<Served>) -> PerFamily<Option<IpAddr>> {
        let off = self
            .confirmed
            .as_ref()
            .is_none_or(|c| c.local.ask_public_address == config::AskPublicAddress::Off);
        let public6 = || {
            hostinfo::addresses_of(true)
                .iter()
                .any(|h| stun::is_public(h.address))
        };
        served.map(|s| {
            s.internal
                .filter(|a| !off && s.public.is_none() && !(a.is_ipv6() && public6()))
        })
    }

    /// Every address a new site can join at, with whether it is a public
    /// one.
    fn ways(&self) -> Vec<(IpAddr, bool)> {
        let served = self.served();
        let unknown = self.unknown(served);
        let seen = self
            .public
            .found
            .filter(|f| f.from == unknown && f.at.elapsed() < KEPT)
            .map_or([None; 2], |f| f.seen);
        in_order(served, seen).collect()
    }

    /// The IPv6 addresses an invitation would name.
    #[cfg(test)]
    pub(super) fn over_v6(&self) -> Vec<IpAddr> {
        let ways = self.ways().into_iter().map(|(address, _)| address);
        ways.filter(IpAddr::is_ipv6).collect()
    }

    /// The open invitations as shown to the user.
    pub(super) fn invitations(&self) -> Vec<Invitation> {
        let ways = self.ways();
        self.invites
            .list()
            .iter()
            .map(|i| self.invitation_at(i, &ways))
            .collect()
    }

    /// An invitation as shown to the user.
    pub(super) fn invitation(&self, invite: &Invite) -> Invitation {
        self.invitation_at(invite, &self.ways())
    }

    /// [`Self::invitation`], for a new site that joins at one of `ways`.
    fn invitation_at(&self, invite: &Invite, ways: &[(IpAddr, bool)]) -> Invitation {
        let confirmed = self.confirmed.as_ref();
        let port = confirmed.map_or(config::DEFAULT_CONTROL_PORT, Config::control_port);
        // The same name on the new box is a good guess.
        let net = if self.network == api::DEFAULT_NETWORK {
            String::new()
        } else {
            format!("--net {} ", self.network)
        };
        let command = |address: IpAddr| {
            // An address of IPv6 with a port in brackets.
            let target = join::target_text(address, port, config::DEFAULT_CONTROL_PORT);
            format!("wanderlan {net}join {target} {}", invite.code)
        };
        let own = confirmed.and_then(|c| c.self_site().map(|s| (c, s.address)));
        let public = ways.iter().any(|(_, public)| *public);
        // An existing site it names: that the box takes it over. A private
        // address: where a box outside the LAN or VPN joins, unless that is
        // said.
        let notes: Vec<String> = own.map_or_else(Vec::new, |(c, address)| {
            let takeover = join::takeover_note(&c.network, &invite.rules);
            let outside = join::invitation_note(address, port, c.tunnel_port());
            takeover
                .into_iter()
                .chain(outside.filter(|_| !public))
                .collect()
        });
        Invitation {
            code: invite.code.clone(),
            command: own.map_or_else(String::new, |(_, address)| command(address)),
            ways: ways
                .iter()
                .map(|(address, public)| api::JoinWay {
                    address: *address,
                    public: *public,
                    command: command(*address),
                })
                .collect(),
            router: confirmed
                .filter(|_| public)
                .map(|c| join::router_note(port, c.tunnel_port())),
            note: (!notes.is_empty()).then(|| notes.join(" ")),
            created_secs: invite.created_secs,
            in_use: self.invites.is_reserved(&invite.code),
            rules: invite.rules.clone(),
            expires_secs: invite.expires_secs(),
        }
    }

    /// Answers with the open invitations once the public addresses of this
    /// site are known, or known not to be found.
    pub(super) fn start_public(&mut self, reply: Reply) {
        let unknown = self.unknown(self.served());
        let fresh = |f: &Found| f.from == unknown && f.at.elapsed() < FRESH;
        if self.invites.list().is_empty()
            || unknown == [None; 2]
            || self.public.found.as_ref().is_some_and(fresh)
        {
            let _ = reply.send(to_value(&self.invitations()));
            return;
        }
        self.public.waiting.push(reply);
        if self.public.waiting.len() > 1 {
            return;
        }
        let inputs = self.inputs.clone();
        tokio::spawn(async move {
            let (v4, v6) = tokio::join!(ask(unknown[0]), ask(unknown[1]));
            let _ = inputs
                .send(Input::PublicAddresses {
                    from: unknown,
                    seen: [v4, v6],
                })
                .await;
        });
    }

    /// The services have answered, or not (`from`, `seen`: IPv4, IPv6).
    pub(super) fn public_found(
        &mut self,
        from: PerFamily<Option<IpAddr>>,
        seen: PerFamily<Option<IpAddr>>,
    ) {
        self.public.found = Some(Found {
            at: Instant::now(),
            from,
            seen,
        });
        let waiting = std::mem::take(&mut self.public.waiting);
        if waiting.is_empty() {
            return;
        }
        let answer = to_value(&self.invitations());
        for reply in waiting {
            let _ = reply.send(answer.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::second::tests::hq;
    use super::*;

    fn at(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn served(list: &[&str]) -> Served {
        Served::of(&list.iter().map(|a| at(a)).collect::<Vec<_>>())
    }

    fn order(v4: &[&str], v6: &[&str], seen: PerFamily<Option<&str>>) -> Vec<(String, bool)> {
        in_order([served(v4), served(v6)], seen.map(|s| s.map(at)))
            .map(|(a, public)| (a.to_string(), public))
            .collect()
    }

    fn line(address: &str, public: bool) -> (String, bool) {
        (address.to_string(), public)
    }

    #[test]
    fn the_addresses_stand_in_one_order_each_once() {
        let all = [
            line("192.168.1.10", false),
            line("fd00:8::10", false),
            line("203.0.113.20", true),
            line("2001:db8::10", true),
        ];
        assert_eq!(
            order(
                &["192.168.1.10"],
                &["2001:db8::10", "fd00:8::10"],
                [Some("203.0.113.20"), None]
            ),
            all
        );
        // The first of a kind counts, and an address of its own more than
        // one it was told.
        assert_eq!(
            order(
                &["10.8.0.1", "192.168.1.10", "203.0.113.20", "203.0.113.21"],
                &[],
                [Some("203.0.113.99"), None]
            ),
            [line("10.8.0.1", false), line("203.0.113.20", true)]
        );
        // Nothing of the link, of the box alone, nothing at all.
        assert_eq!(
            order(
                &["169.254.7.1", "127.0.0.1"],
                &["fe80::1", "::1"],
                [None; 2]
            ),
            []
        );
        // Neither private nor public: what a network of its own uses.
        assert_eq!(
            order(&["198.18.0.1"], &[], [None; 2]),
            [line("198.18.0.1", false)]
        );
    }

    #[test]
    fn an_address_of_the_network_is_the_best_one() {
        let host = |interface: &str, address: &str, default_route: bool| HostAddress {
            interface: interface.into(),
            address: at(address),
            vpn: false,
            default_route,
        };
        let all = vec![
            host("wg0", "fd00:8::10", false),
            host("eth1", "fd00:9::10", false),
            host("eth0", "fd00:1::10", true),
        ];
        let first = |own: &[IpAddr], beside: Option<&str>| {
            best_first(all.clone(), own, beside)[0].to_string()
        };
        assert_eq!(first(&[at("fd00:8::10")], Some("eth1")), "fd00:8::10");
        assert_eq!(first(&[at("192.0.2.1")], Some("eth1")), "fd00:9::10");
        assert_eq!(first(&[at("192.0.2.1")], None), "fd00:1::10");
    }

    /// The commands of an invitation, and what it says of the way in from
    /// the internet.
    #[tokio::test]
    async fn an_invitation_has_a_command_per_address() {
        let (mut ctl, _) = hq("ways", "control_port = 41821\n");
        let rules = api::SiteRules::default();
        let invite = ctl.invites.create(now_secs(), rules, 3600).unwrap();
        let ways = [
            (at("192.168.1.10"), false),
            (at("fd00:8::10"), false),
            (at("203.0.113.20"), true),
        ];
        let shown = ctl.invitation_at(&invite, &ways);
        let code = &invite.code;
        assert_eq!(
            shown.commands(false),
            [
                format!("wanderlan join 192.168.1.10:41821 {code}"),
                format!("wanderlan join [fd00:8::10]:41821 {code}")
            ]
        );
        assert_eq!(
            shown.commands(true),
            [format!("wanderlan join 203.0.113.20:41821 {code}")]
        );
        // As before: the address of the network.
        assert_eq!(
            shown.command,
            format!("wanderlan join 192.0.2.1:41821 {code}")
        );
        let router = shown.router.unwrap();
        assert!(
            router.contains("TCP 41821 and UDP 41821 to 41823"),
            "{router}"
        );
        // No public one: nothing about a router, the address of the network
        // where no other is known.
        let shown = ctl.invitation_at(&invite, &ways[..2]);
        assert_eq!((shown.router, shown.ways.len()), (None, 2));
        let shown = ctl.invitation_at(&invite, &[]);
        assert_eq!(shown.commands(false), [shown.command.as_str()]);
        assert!(shown.commands(true).is_empty());
    }

    /// The services are asked only for a family without a public address,
    /// and not where that is switched off.
    #[tokio::test]
    async fn the_services_are_asked_only_where_it_is_needed() {
        let (mut ctl, _) = hq("asked", "");
        let inside = [served(&["192.168.1.10"]), Served::default()];
        assert_eq!(ctl.unknown(inside), [Some(at("192.168.1.10")), None]);
        let outside = [served(&["192.168.1.10", "203.0.113.20"]), Served::default()];
        assert_eq!(ctl.unknown(outside), [None; 2]);
        if let Some(c) = &mut ctl.confirmed {
            c.local.ask_public_address = config::AskPublicAddress::Off;
        }
        assert_eq!(ctl.unknown(inside), [None; 2]);
    }

    /// Who asks while the services are being asked waits for the same
    /// answer; without anything to ask for it comes at once.
    #[tokio::test]
    async fn the_answer_goes_to_everybody_who_waits() {
        let (mut ctl, _) = hq("waiting", "");
        let rules = api::SiteRules::default();
        ctl.invites.create(now_secs(), rules, 3600).unwrap();
        // (Its address is not on this host: no way in, nobody to ask.)
        let (reply, mut answer) = oneshot::channel();
        ctl.start_public(reply);
        let at_once = answer.try_recv().unwrap().unwrap();
        assert_eq!(at_once.as_array().unwrap().len(), 1);
        let mut answers = Vec::new();
        for _ in 0..2 {
            let (reply, answer) = oneshot::channel();
            ctl.public.waiting.push(reply);
            answers.push(answer);
        }
        ctl.public_found([None; 2], [None; 2]);
        for mut answer in answers {
            assert_eq!(answer.try_recv().unwrap().unwrap(), at_once);
        }
        assert!(ctl.public.waiting.is_empty());
    }
}
