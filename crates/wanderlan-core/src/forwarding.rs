//! Which tunnels of a site pass a VLAN on to each other.
//!
//! Per VLAN, the tunnels that carry it form a graph. Its **blocks** (the
//! biconnected components) decide at every site:
//!
//! * two tunnels of a site in the **same block** do not pass the VLAN on to
//!   each other (split horizon): inside a block every pair of sites has its
//!   own tunnel, or the block is a ring, where passing on would loop;
//! * two tunnels in **different blocks** do: the site is the only way
//!   between them (e.g. `b` between `a – b` and `b – c`).
//!
//! A frame thus crosses every block in one hop and follows the tree of
//! blocks between them, so it never comes back: no loops, whatever the
//! limits of the tunnels are. Without limits all servers have tunnels with
//! each other (one block: the split horizon of the servers) and every client
//! tunnel is a block of its own (passed on like an ordinary switch port).
//!
//! The kernel's port flag `isolated` expresses the usual case (all server
//! tunnels of a site in one block for every VLAN). Only a site that passes
//! a VLAN on between server tunnels needs the BPF programs of its tunnels
//! instead (see [`crate::datapath`]).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::config::{Network, VID_MAX, VID_MIN, VlanSet};
use crate::identity::SiteId;
use crate::topology;

/// How a site keeps the split horizon.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Forwarding {
    /// Peers whose tunnel port is `isolated` in the kernel.
    pub isolated: BTreeSet<SiteId>,
    /// Instead of `isolated`: the tunnels (by peer) that must not pass the
    /// VLANs on to each other.
    pub split: Vec<(BTreeSet<SiteId>, VlanSet)>,
    /// Where VLANs are passed on between server tunnels here: the VLANs and
    /// the groups of peers between which they pass.
    pub passes: Vec<(VlanSet, Vec<BTreeSet<SiteId>>)>,
}

/// A tunnel of the network that carries VLANs.
struct Edge {
    a: SiteId,
    b: SiteId,
    servers: bool,
    vlans: VlanSet,
}

fn edges(network: &Network) -> Vec<Edge> {
    topology::carried(network)
        .into_iter()
        .filter(|(_, _, _, vlans)| !vlans.is_empty())
        .map(|(a, b, servers, vlans)| Edge {
            a,
            b,
            servers,
            vlans,
        })
        .collect()
}

/// VLANs with the same tunnels, as (edge indices, VLANs).
fn classes(edges: &[Edge]) -> Vec<(Vec<usize>, VlanSet)> {
    // Tunnels with the same VLANs are looked at as one: between many servers
    // there are many of them.
    let mut alike: HashMap<&VlanSet, Vec<usize>> = HashMap::new();
    for (i, edge) in edges.iter().enumerate() {
        alike.entry(&edge.vlans).or_default().push(i);
    }
    let alike: Vec<(&VlanSet, Vec<usize>)> = alike.into_iter().collect();
    let mut by_sets: BTreeMap<Vec<usize>, Vec<u16>> = BTreeMap::new();
    for vid in VID_MIN..=VID_MAX {
        let carrying: Vec<usize> = alike
            .iter()
            .enumerate()
            .filter(|(_, (vlans, _))| vlans.contains(vid))
            .map(|(i, _)| i)
            .collect();
        if !carrying.is_empty() {
            by_sets.entry(carrying).or_default().push(vid);
        }
    }
    let mut out: Vec<(Vec<usize>, VlanSet)> = by_sets
        .into_iter()
        .map(|(sets, vids)| {
            let mut members: Vec<usize> = sets
                .into_iter()
                .flat_map(|set| alike[set].1.iter().copied())
                .collect();
            members.sort_unstable();
            (members, vids.into_iter().collect())
        })
        .collect();
    out.sort_by(|(a, _), (b, _)| a.cmp(b));
    out
}

/// The tunnels that carry a VLAN as a graph, with its blocks.
struct Graph {
    /// The sites, in the order the tunnels name them.
    sites: Vec<SiteId>,
    /// The tunnels of each site: the site at the other end, the block.
    tunnels: Vec<Vec<(usize, usize)>>,
    /// The sites in the order the search came to them, each with the block
    /// it came through (none for the first of its part of the graph). A
    /// site is in that block and in those below it, which begin at it.
    order: Vec<(usize, Option<usize>)>,
    /// How many blocks there are.
    blocks: usize,
}

impl Graph {
    /// The graph of the tunnels `members` (indices of `edges`), its blocks
    /// found by the search of Hopcroft and Tarjan: with a list of the way
    /// it took, no recursion (another site decides how long a chain of
    /// sites is, and the stack of a thread is not).
    fn new(edges: &[Edge], members: &[usize]) -> Self {
        let mut sites: Vec<SiteId> = Vec::new();
        let mut node_of: HashMap<SiteId, usize> = HashMap::new();
        let mut adjacent: Vec<Vec<(usize, usize)>> = Vec::new();
        for (tunnel, edge) in members.iter().map(|i| &edges[*i]).enumerate() {
            let [a, b] = [edge.a, edge.b].map(|id| {
                *node_of.entry(id).or_insert_with(|| {
                    sites.push(id);
                    adjacent.push(Vec::new());
                    sites.len() - 1
                })
            });
            adjacent[a].push((b, tunnel));
            adjacent[b].push((a, tunnel));
        }
        let count = sites.len();
        let mut block_of = vec![0; members.len()];
        let mut blocks = 0;
        let mut depth: Vec<Option<usize>> = vec![None; count];
        // The least depth the sites below one reach.
        let mut low = vec![0; count];
        // The next tunnel of each site to look at.
        let mut at = vec![0; count];
        let mut found: Vec<usize> = Vec::new();
        let mut order: Vec<(usize, Option<usize>)> = Vec::new();
        for root in 0..count {
            if depth[root].is_some() {
                continue;
            }
            depth[root] = Some(0);
            order.push((root, None));
            // The way from the root: each site, and the tunnel to it.
            let mut way: Vec<(usize, Option<usize>)> = vec![(root, None)];
            while let Some(&(node, via)) = way.last() {
                let here = way.len() - 1;
                if let Some(&(next, tunnel)) = adjacent[node].get(at[node]) {
                    at[node] += 1;
                    if Some(tunnel) == via {
                        continue;
                    }
                    match depth[next] {
                        None => {
                            found.push(tunnel);
                            depth[next] = Some(here + 1);
                            low[next] = here + 1;
                            // (The tunnel; its block once that is known.)
                            order.push((next, Some(tunnel)));
                            way.push((next, Some(tunnel)));
                        }
                        Some(d) if d < here => {
                            found.push(tunnel);
                            low[node] = low[node].min(d);
                        }
                        Some(_) => {}
                    }
                    continue;
                }
                // All its tunnels were looked at: back.
                way.pop();
                let (Some(&(before, _)), Some(via)) = (way.last(), via) else {
                    continue;
                };
                low[before] = low[before].min(low[node]);
                if low[node] + 1 >= here {
                    // `before` separates the tunnels found since `via`: one
                    // block.
                    while let Some(tunnel) = found.pop() {
                        block_of[tunnel] = blocks;
                        if tunnel == via {
                            break;
                        }
                    }
                    blocks += 1;
                }
            }
        }
        for (_, via) in &mut order {
            *via = via.map(|tunnel| block_of[tunnel]);
        }
        let tunnels = adjacent
            .into_iter()
            .map(|of_site| {
                of_site
                    .into_iter()
                    .map(|(next, tunnel)| (next, block_of[tunnel]))
                    .collect()
            })
            .collect();
        Self {
            sites,
            tunnels,
            order,
            blocks,
        }
    }

    /// How many other sites each site reaches: a frame that came to a site
    /// through a block goes on through the tunnels of its other blocks.
    ///
    /// The blocks form a tree (a block hangs off the site it begins at), so
    /// a site reaches every other one in one way at most: the sites reached
    /// down the tree are counted from its ends, those up the tree from its
    /// root.
    fn reach(&self) -> Vec<usize> {
        let count = self.sites.len();
        let mut up_block = vec![None; count];
        for (node, block) in &self.order {
            up_block[*node] = *block;
        }
        // The site itself and those it reaches through the blocks that begin
        // at it; of each block, what the site it begins at reaches through it.
        let mut down = vec![1; count];
        let mut through = vec![0; self.blocks];
        for (node, up) in self.order.iter().rev() {
            for (next, block) in &self.tunnels[*node] {
                if Some(*block) != *up {
                    down[*node] += down[*next];
                    through[*block] += down[*next];
                }
            }
        }
        // Those it reaches through the block it hangs in.
        let mut above = vec![0; count];
        for (node, up) in &self.order {
            let Some(up) = up else { continue };
            above[*node] = self.tunnels[*node]
                .iter()
                .filter(|(_, block)| block == up)
                .map(|(next, _)| {
                    if up_block[*next] == Some(*up) {
                        down[*next]
                    } else {
                        // The site the block begins at: not back into it.
                        down[*next] - through[*up] + above[*next]
                    }
                })
                .sum();
        }
        down.into_iter()
            .zip(above)
            .map(|(down, above)| down - 1 + above)
            .collect()
    }

    /// The sites that `start` reaches.
    fn reached_from(&self, start: usize) -> Vec<bool> {
        let mut reached = vec![false; self.sites.len()];
        let mut left: Vec<(usize, Option<usize>)> = vec![(start, None)];
        while let Some((node, from)) = left.pop() {
            reached[node] = true;
            left.extend(
                self.tunnels[node]
                    .iter()
                    .filter(|(_, block)| Some(*block) != from)
                    .map(|(next, block)| (*next, Some(*block))),
            );
        }
        reached
    }

    /// The first two sites (by identity) that do not reach each other, and
    /// how many such pairs there are, of those the tunnels connect.
    fn apart(&self) -> Option<(SiteId, SiteId, usize)> {
        // The part of the graph of each site (a limit can cut it in two),
        // and how many sites each has.
        let mut part_of = vec![0; self.sites.len()];
        let mut sizes: Vec<usize> = Vec::new();
        for (node, block) in &self.order {
            if block.is_none() {
                sizes.push(0);
            }
            if let Some(size) = sizes.last_mut() {
                *size += 1;
                part_of[*node] = sizes.len() - 1;
            }
        }
        let reach = self.reach();
        let missed = |node: usize| sizes[part_of[node]].saturating_sub(1 + reach[node]);
        let nodes = 0..self.sites.len();
        let pairs = nodes.clone().map(missed).sum::<usize>() / 2;
        let start = nodes
            .filter(|node| missed(*node) > 0)
            .min_by_key(|node| self.sites[*node])?;
        let other = self
            .reached_from(start)
            .into_iter()
            .zip(&part_of)
            .zip(&self.sites)
            .filter(|((reached, part), _)| !reached && **part == part_of[start])
            .map(|(_, site)| *site)
            .min()?;
        Some((self.sites[start], other, pairs))
    }

    /// The sites `me` has tunnels to, by the block of the tunnel.
    fn groups_at(&self, me: SiteId) -> Vec<BTreeSet<SiteId>> {
        let mut groups: BTreeMap<usize, BTreeSet<SiteId>> = BTreeMap::new();
        if let Some(node) = self.sites.iter().position(|s| *s == me) {
            for (next, block) in &self.tunnels[node] {
                groups.entry(*block).or_default().insert(self.sites[*next]);
            }
        }
        groups.into_values().collect()
    }
}

/// How the site `me` keeps the split horizon in `network`.
pub fn forwarding(network: &Network, me: SiteId) -> Forwarding {
    let kernel_only = || Forwarding {
        isolated: topology::tunnels_for(network, me)
            .iter()
            .filter(|t| t.isolated())
            .map(|t| t.peer.id)
            .collect(),
        split: Vec::new(),
        passes: Vec::new(),
    };
    // Without limits per tunnel all servers carry the same VLANs to each
    // other: one block, the usual split horizon.
    if network.tunnels.is_empty() {
        return kernel_only();
    }
    let edges = edges(network);
    // The sites this one has a tunnel between servers to.
    let servers: BTreeSet<SiteId> = edges
        .iter()
        .filter(|e| e.servers && (e.a == me || e.b == me))
        .map(|e| if e.a == me { e.b } else { e.a })
        .collect();
    let mut kernel = true;
    let mut split: BTreeMap<BTreeSet<SiteId>, VlanSet> = BTreeMap::new();
    let mut passes: Vec<(VlanSet, Vec<BTreeSet<SiteId>>)> = Vec::new();
    for (members, vlans) in classes(&edges) {
        let groups = Graph::new(&edges, &members).groups_at(me);
        let server_groups: Vec<BTreeSet<SiteId>> = groups
            .iter()
            .map(|g| g.intersection(&servers).copied().collect())
            .filter(|g: &BTreeSet<SiteId>| !g.is_empty())
            .collect();
        if server_groups.len() > 1 {
            // Server tunnels in different blocks: this site passes on.
            kernel = false;
            passes.push((vlans.clone(), server_groups));
        }
        for ports in groups.into_iter().filter(|g| g.len() > 1) {
            let entry = split.entry(ports).or_default();
            *entry = entry.iter().chain(vlans.iter()).collect();
        }
    }
    if kernel {
        return Forwarding {
            passes,
            ..kernel_only()
        };
    }
    Forwarding {
        isolated: BTreeSet::new(),
        split: split.into_iter().collect(),
        passes,
    }
}

/// Sites that take part in the same VLANs but do not reach each other,
/// because the tunnels carrying them form a ring without every direct
/// tunnel: (VLANs, the two sites, how many such pairs there are). Not
/// those where a limit cuts off the only way: it is meant to.
pub fn unreachable(network: &Network) -> Vec<(VlanSet, SiteId, SiteId, usize)> {
    let edges = edges(network);
    classes(&edges)
        .into_iter()
        .filter_map(|(members, vlans)| {
            let (a, b, pairs) = Graph::new(&edges, &members).apart()?;
            Some((vlans, a, b, pairs))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::config::Site;

    fn id(name: &str) -> SiteId {
        SiteId::provisional(name)
    }

    fn site(name: &str, last: u8, uplink: Option<&str>) -> Site {
        Site {
            uplink: uplink.map(id),
            ..Site::new(name, Ipv4Addr::new(10, 0, 0, last))
        }
    }

    /// Four servers a, b, c, d and a client e of a; VLANs 10-20.
    fn network() -> Network {
        let mut network = Network::new(VlanSet::from_range(10, 20));
        network.sites = vec![
            site("a", 1, None),
            site("b", 2, None),
            site("c", 3, None),
            site("d", 4, None),
            site("e", 5, Some("a")),
        ];
        network
    }

    fn without(network: &mut Network, a: &str, b: &str, vid: u16) {
        let mut vlans = VlanSet::from_range(10, 20);
        vlans.remove(vid);
        network.set_tunnel_limit(id(a), id(b), Some(vlans));
    }

    fn set(names: &[&str]) -> BTreeSet<SiteId> {
        names.iter().map(|n| id(n)).collect()
    }

    #[test]
    fn without_limits_the_kernel_isolates_the_server_tunnels() {
        let network = network();
        for me in ["a", "b", "c", "d"] {
            let f = forwarding(&network, id(me));
            assert!(f.split.is_empty(), "{me}: {f:?}");
            assert!(f.passes.is_empty(), "{me}");
        }
        assert_eq!(
            forwarding(&network, id("a")).isolated,
            set(&["b", "c", "d"])
        );
        assert!(
            forwarding(&network, id("e")).isolated.is_empty(),
            "a client"
        );
        assert!(unreachable(&network).is_empty());
    }

    #[test]
    fn a_chain_is_passed_on_by_the_site_in_the_middle() {
        // VLAN 15 only on a – c, b – c and c – d: a star around c.
        let mut network = network();
        for (x, y) in [("a", "b"), ("a", "d"), ("b", "d")] {
            without(&mut network, x, y, 15);
        }
        let c = forwarding(&network, id("c"));
        assert!(c.isolated.is_empty(), "the programs instead of isolated");
        assert_eq!(c.passes.len(), 1);
        assert_eq!(c.passes[0].0, VlanSet::from_range(15, 15));
        assert_eq!(c.passes[0].1.len(), 3, "a, b and d each in a block");
        // All other VLANs: the four servers in one block.
        assert!(
            c.split
                .iter()
                .any(|(ports, vlans)| *ports == set(&["a", "b", "d"]) && !vlans.contains(15)),
            "{:?}",
            c.split
        );
        assert!(
            !c.split.iter().any(|(_, vlans)| vlans.contains(15)),
            "VLAN 15 passes between all of them"
        );
        // a has only one server tunnel with VLAN 15: the kernel suffices.
        let a = forwarding(&network, id("a"));
        assert_eq!(a.isolated, set(&["b", "c", "d"]));
        assert!(
            unreachable(&network).is_empty(),
            "everyone reaches everyone"
        );
    }

    #[test]
    fn a_triangle_needs_no_passing_on() {
        let mut network = network();
        // VLAN 15 only between a, b and c.
        for (x, y) in [("a", "d"), ("b", "d"), ("c", "d")] {
            without(&mut network, x, y, 15);
        }
        for me in ["a", "b", "c", "d"] {
            assert!(forwarding(&network, id(me)).passes.is_empty(), "{me}");
        }
        assert!(unreachable(&network).is_empty());
    }

    #[test]
    fn a_triangle_with_a_branch_passes_on_at_the_branch() {
        let mut network = network();
        // VLAN 15: triangle a, b, c and d only via c.
        for (x, y) in [("a", "d"), ("b", "d")] {
            without(&mut network, x, y, 15);
        }
        let c = forwarding(&network, id("c"));
        assert_eq!(c.passes.len(), 1);
        let groups = &c.passes[0].1;
        assert!(groups.contains(&set(&["a", "b"])) && groups.contains(&set(&["d"])));
        // Inside the triangle no passing on.
        assert!(
            c.split
                .iter()
                .any(|(ports, vlans)| *ports == set(&["a", "b"]) && vlans.contains(15))
        );
        assert!(unreachable(&network).is_empty());
    }

    #[test]
    fn a_ring_is_not_passed_on_and_warned_about() {
        let mut network = network();
        // VLAN 15 on the ring a – b – c – d – a only.
        for (x, y) in [("a", "c"), ("b", "d")] {
            without(&mut network, x, y, 15);
        }
        for me in ["a", "b", "c", "d"] {
            assert!(forwarding(&network, id(me)).passes.is_empty(), "{me}");
        }
        let gaps = unreachable(&network);
        assert_eq!(gaps.len(), 1, "{gaps:?}");
        let (vlans, a, b, count) = &gaps[0];
        assert_eq!(*vlans, VlanSet::from_range(15, 15));
        assert_eq!((*a, *b), (id("a"), id("c")));
        // a – c and b – d, and the client e (behind a) does not reach c.
        assert_eq!(*count, 3);
    }

    /// Where a limit cuts off the only way of a VLAN there is no ring: that
    /// is what the limit is for.
    #[test]
    fn a_way_cut_off_is_no_ring() {
        // The clients e and f of a and b: VLAN 15 is in both halves.
        let mut network = network();
        network.sites.retain(|s| s.name != "c" && s.name != "d");
        network.sites.push(site("f", 6, Some("b")));
        without(&mut network, "a", "b", 15);
        assert_eq!(unreachable(&network), []);
        // A ring in one half: what it keeps apart, no more.
        network
            .sites
            .extend(["c", "d", "g"].map(|name| site(name, 9, None)));
        for x in ["c", "d", "g"] {
            without(&mut network, "a", x, 15);
        }
        for (x, y) in [("b", "d"), ("c", "g")] {
            without(&mut network, x, y, 15);
        }
        let gaps = unreachable(&network);
        let [(vlans, x, y, pairs)] = &gaps[..] else {
            panic!("{gaps:?}")
        };
        assert_eq!(*vlans, VlanSet::from_range(15, 15));
        let mut ring: Vec<SiteId> = ["b", "c", "d", "f", "g"].map(id).into();
        ring.sort();
        assert!(ring.contains(x) && ring.contains(y), "{x} and {y}");
        // b – d, c – g, and f (behind b) – d.
        assert_eq!(*pairs, 3);
    }

    #[test]
    fn offline_sites_do_not_count() {
        let mut network = network();
        for (x, y) in [("a", "b"), ("a", "d"), ("b", "d")] {
            without(&mut network, x, y, 15);
        }
        network.sites[2].online = false; // c
        // Nobody passes on; a, b and d no longer reach each other in VLAN 15
        // (only through c), but that is what offline means.
        for me in ["a", "b", "d"] {
            assert!(forwarding(&network, id(me)).passes.is_empty(), "{me}");
        }
    }
}
