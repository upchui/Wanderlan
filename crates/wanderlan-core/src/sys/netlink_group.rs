//! Several interfaces removed in one step. The kernel waits once for each
//! request that removes interfaces, about 20 ms where it has 250 ticks a
//! second; the 64 veth pairs of the lane relay took it more than a second,
//! one after the other. A group goes with one request (`ip link delete
//! group`).
//!
//! The kernel takes every interface that has the number, whoever gave it to
//! it. So the number is drawn at random for this one request, none that an
//! interface has; and before the request every interface with it is looked
//! at once more. Is there one of someone else, the request is not made, and
//! the interfaces go one after the other.

use std::collections::BTreeSet;
use std::io::Read as _;

use rtnetlink::LinkUnspec;
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::link::{LinkAttribute, LinkMessage};

use super::netlink::Netlink;
use super::{NetOps as _, SysError, SysResult};

/// An interface, as far as this needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Member {
    index: u32,
    alias: Option<String>,
    group: u32,
}

impl Member {
    fn of(msg: &LinkMessage) -> Self {
        let mut out = Self {
            index: msg.header.index,
            alias: None,
            group: 0,
        };
        for a in &msg.attributes {
            match a {
                LinkAttribute::IfAlias(alias) => out.alias = Some(alias.clone()),
                LinkAttribute::Group(group) => out.group = *group,
                _ => {}
            }
        }
        out
    }

    fn is(&self, alias: &str) -> bool {
        self.alias.as_deref() == Some(alias)
    }
}

/// A number no interface of `links` has, from `draw`. (0 is the group of
/// every interface nobody put into another, and the kernel has it as a
/// signed number.)
fn free(links: &[Member], mut draw: impl FnMut() -> Option<u32>) -> Option<u32> {
    (0..8).find_map(|_| {
        let group = draw()? & 0x7fff_ffff;
        (group != 0 && links.iter().all(|l| l.group != group)).then_some(group)
    })
}

/// True if the group has interfaces with the alias `alias` and no other.
fn only(links: &[Member], group: u32, alias: &str) -> bool {
    let mut members = links.iter().filter(|l| l.group == group).peekable();
    members.peek().is_some() && members.all(|l| l.is(alias))
}

fn random() -> Option<u32> {
    let mut out = [0; 4];
    let mut file = std::fs::File::open("/dev/urandom").ok()?;
    file.read_exact(&mut out).ok()?;
    Some(u32::from_ne_bytes(out))
}

impl Netlink {
    async fn members(&self) -> SysResult<Vec<Member>> {
        let msg = RouteNetlinkMessage::GetLink(LinkMessage::default());
        let links = self.run_dump("list network interfaces", msg).await?;
        Ok(links
            .iter()
            .filter_map(|m| match m {
                RouteNetlinkMessage::NewLink(m) => Some(Member::of(m)),
                _ => None,
            })
            .collect())
    }

    /// Removes every interface with the alias `alias`, in one step where
    /// there are several: how many.
    pub async fn delete_links_with(&self, alias: &str) -> SysResult<usize> {
        let links = self.members().await?;
        let ours: BTreeSet<u32> = links
            .iter()
            .filter(|l| l.is(alias))
            .map(|l| l.index)
            .collect();
        if ours.len() > 1
            && let Some(group) = free(&links, random)
        {
            match self.delete_group(group, &ours, alias).await {
                Ok(()) => return Ok(ours.len()),
                Err(e) => tracing::debug!("{e}; one after the other"),
            }
        }
        let mut gone = 0;
        for index in ours {
            gone += usize::from(self.delete_link(index).await.is_ok());
        }
        Ok(gone)
    }

    /// Puts the interfaces `ours` into the group `group` and removes it,
    /// unless it has one without the alias `alias` then.
    async fn delete_group(&self, group: u32, ours: &BTreeSet<u32>, alias: &str) -> SysResult<()> {
        for index in ours {
            let link = LinkUnspec::new_with_index(*index)
                .append_extra_attribute(LinkAttribute::Group(group))
                .build();
            // (One that is gone meanwhile needs no group; one that takes
            // none is left for the caller.)
            let _ = self.handle().link().set(link).execute().await;
        }
        let what = || format!("remove {} interfaces in one step", ours.len());
        let links = self.members().await?;
        if !only(&links, group, alias) {
            return Err(SysError::new(what(), "the group has others"));
        }
        if links.iter().any(|l| l.is(alias) && l.group != group) {
            return Err(SysError::new(what(), "not all of them are in the group"));
        }
        let mut request = self.handle().link().del(0);
        request
            .message_mut()
            .attributes
            .push(LinkAttribute::Group(group));
        request
            .execute()
            .await
            .map_err(|e| SysError::new(what(), e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALIAS: &str = "wanderlan test";

    fn link(index: u32, alias: Option<&str>, group: u32) -> Member {
        Member {
            index,
            alias: alias.map(str::to_string),
            group,
        }
    }

    #[test]
    fn the_number_is_one_no_interface_has() {
        let links = [link(1, None, 0), link(2, None, 7), link(3, Some(ALIAS), 9)];
        // 0 is everyone's, 7 and 9 are taken, also with the sign.
        let mut drawn = [0, 7, 0x8000_0009, 0x8000_0000, 12].into_iter();
        assert_eq!(free(&links, || drawn.next()), Some(12));
        assert_eq!(free(&links, || Some(7)), None, "it does not try for ever");
        assert_eq!(free(&links, || None), None);
        assert_ne!(random(), random());
    }

    #[test]
    fn a_group_with_someone_elses_interface_is_not_removed() {
        let ours = [link(3, Some(ALIAS), 9), link(4, Some(ALIAS), 9)];
        assert!(only(&ours, 9, ALIAS));
        assert!(!only(&ours, 8, ALIAS), "an empty one");
        for other in [link(5, None, 9), link(5, Some("lan"), 9)] {
            let mut links = ours.to_vec();
            links.push(other);
            assert!(!only(&links, 9, ALIAS));
        }
    }

    mod in_kernel {
        use rtnetlink::LinkDummy;

        use super::*;

        async fn add(net: &Netlink, name: &str, alias: Option<&str>, group: u32) -> u32 {
            let made = net.handle().link().add(LinkDummy::new(name).build());
            made.execute().await.unwrap();
            let links = net.links().await.unwrap();
            let index = links.iter().find(|l| l.name == name).unwrap().index;
            let mut link = LinkUnspec::new_with_index(index)
                .append_extra_attribute(LinkAttribute::Group(group));
            if let Some(alias) = alias {
                link = link.alias(alias);
            }
            let set = net.handle().link().set(link.build());
            set.execute().await.unwrap();
            index
        }

        async fn there(net: &Netlink) -> BTreeSet<String> {
            let links = net.links().await.unwrap().into_iter();
            links
                .map(|l| l.name)
                .filter(|n| n.starts_with("wlt"))
                .collect()
        }

        /// Interfaces of the relay go together, those of others stay,
        /// whatever group they are in; and a group one of others is in is
        /// not removed.
        #[test]
        #[ignore = "needs CAP_NET_ADMIN"]
        fn a_group_takes_no_interface_of_others() {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let net = Netlink::connect().unwrap();
                let mut ours = BTreeSet::new();
                for k in 0..5 {
                    // (Also some a user has put into groups of their own.)
                    ours.insert(add(&net, &format!("wlt{k}"), Some(ALIAS), k % 2 * 77).await);
                }
                add(&net, "wltuser0", None, 0).await;
                add(&net, "wltuser1", None, 77).await;
                add(&net, "wltuser2", Some("lan"), 78).await;
                let all = there(&net).await;
                assert_eq!(all.len(), 8);
                // The number a user has for theirs, as if it were drawn.
                for group in [77, 78] {
                    let e = net.delete_group(group, &ours, ALIAS).await.unwrap_err();
                    assert!(e.to_string().contains("the group has others"), "{e}");
                    assert_eq!(there(&net).await, all);
                }
                let users: BTreeSet<String> = ["wltuser0", "wltuser1", "wltuser2"]
                    .map(String::from)
                    .into();
                assert_eq!(net.delete_links_with(ALIAS).await.unwrap(), 5);
                assert_eq!(there(&net).await, users);
                assert_eq!(net.delete_links_with(ALIAS).await.unwrap(), 0);
                // A single one, and the kernel's own answer to a group.
                let one = add(&net, "wlt0", Some(ALIAS), 0).await;
                assert_eq!(net.delete_links_with(ALIAS).await.unwrap(), 1);
                let two = [
                    add(&net, "wlt0", Some(ALIAS), 0).await,
                    add(&net, "wlt1", Some(ALIAS), 0).await,
                ];
                assert!(two[0] > one);
                net.delete_group(4711, &two.into(), ALIAS).await.unwrap();
                assert_eq!(there(&net).await, users);
                for l in net.links().await.unwrap() {
                    if users.contains(&l.name) {
                        net.delete_link(l.index).await.unwrap();
                    }
                }
            });
        }
    }
}
