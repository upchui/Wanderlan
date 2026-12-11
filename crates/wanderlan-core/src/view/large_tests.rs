//! What a site does with a network of very many sites: a client sends one
//! as large as it likes.

use std::net::Ipv4Addr;
use std::process::Command;
use std::sync::mpsc;
use std::time::Duration;

use super::*;
use crate::config::{Changes, VlanSet};
use crate::{forwarding, sync};

/// The stack of a thread of the daemon.
const STACK: usize = 2 << 20;

/// Far more than anything here takes (a second or two, in a build for tests),
/// also on a slow machine that has other work.
const FAR_TOO_LONG: Duration = Duration::from_secs(90);

fn id(name: &str) -> SiteId {
    SiteId::provisional(name)
}

/// The server `hq` with its client `c`.
fn full() -> Network {
    let mut network = Network::new(VlanSet::from_range(10, 20));
    network.revision = 1;
    network.sites = vec![
        Site::new("hq", Ipv4Addr::new(10, 0, 0, 1)),
        Site {
            changes: Changes::Both,
            uplink: Some(id("hq")),
            ..Site::new("c", Ipv4Addr::new(10, 0, 0, 2))
        },
    ];
    network
}

/// [`full`] with `count` sites below `c`, each a client of the one before,
/// and a limit on the first tunnel (where one has a limit, it is checked
/// which sites reach each other).
fn chain(count: u32) -> Network {
    let mut network = full();
    network.revision = 2;
    for i in 0..count {
        let up = i.checked_sub(1).map_or("c".into(), |i| format!("s{i}"));
        network.sites.push(Site {
            changes: Changes::Both,
            uplink: Some(id(&up)),
            ..Site::new(
                &format!("s{i}"),
                Ipv4Addr::from_bits(Ipv4Addr::new(172, 16, 0, 1).to_bits() + i),
            )
        });
    }
    network.set_tunnel_limit(id("c"), id("s0"), Some(VlanSet::from_range(10, 11)));
    network
}

/// What `work` gives, done by a thread with the stack of one of the daemon.
fn in_a_thread<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, result) = mpsc::channel();
    let thread = std::thread::Builder::new().stack_size(STACK);
    thread.spawn(move || done.send(work())).unwrap();
    result
        .recv_timeout(FAR_TOO_LONG)
        .expect("it takes far too long, or panicked")
}

/// True in a process that runs the test `name` of this module alone; else
/// runs it in one. A stack that overflows ends the whole process: so it is
/// this test that fails, not all of them.
fn alone(name: &str) -> bool {
    const ALONE: &str = "WANDERLAN_TEST_ALONE";
    if std::env::var_os(ALONE).is_some() {
        return true;
    }
    let (_, module) = module_path!().split_once("::").unwrap();
    let run = Command::new(std::env::current_exe().unwrap())
        .args([&format!("{module}::{name}"), "--exact", "--nocapture"])
        .env(ALONE, "1")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && said.contains("1 passed"),
        "in a process of its own: {}\n{said}{}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    false
}

#[test]
fn a_client_with_a_long_chain_of_sites_does_not_overflow_the_stack() {
    if alone("a_client_with_a_long_chain_of_sites_does_not_overflow_the_stack") {
        let refused = in_a_thread(|| merge(&full(), &chain(10_000), id("c")).unwrap_err());
        assert!(refused.contains("10002 sites"), "{refused}");
        let refused = in_a_thread(|| merge_signed(&full(), &chain(10_000), id("c")).unwrap_err());
        assert!(refused.contains("10002 sites"), "{refused}");
    }
}

/// (Refused from a client, but a site may have one of its own.)
#[test]
fn a_long_chain_of_sites_does_not_overflow_the_stack() {
    if alone("a_long_chain_of_sites_does_not_overflow_the_stack") {
        in_a_thread(|| {
            let network = chain(10_000);
            let order = topology::tree_order(&network);
            assert_eq!(order.last(), Some(&(10_001, 10_001)), "the last, deepest");
            // The VLANs the first tunnel of the chain leaves out.
            let apart: Vec<usize> = forwarding::unreachable(&network)
                .into_iter()
                .map(|(_, _, _, pairs)| pairs)
                .collect();
            assert_eq!(apart, [2 * 10_000]);
            forwarding::forwarding(&network, id("hq"));
            assert_eq!(topology::below(&network, id("hq")).len(), 10_001);
            assert!(!crate::config::has_errors(&validate(&network, None)));
        });
    }
}

#[test]
fn a_long_chain_of_sites_is_judged_at_once() {
    // The largest network that is taken.
    let (first, again) = in_a_thread(|| {
        let first = merge(&full(), &chain(998), id("c")).unwrap().network;
        // Every site of it changes.
        let mut view = view_for(&first, id("c"));
        view.revision += 1;
        for site in &mut view.sites {
            if site.id != id("hq") {
                site.online = false;
            }
        }
        let again = merge(&first, &view, id("c")).unwrap().network;
        (first, again)
    });
    assert_eq!(first.sites.len(), 1000);
    assert_eq!(again.sites.iter().filter(|s| !s.online).count(), 999);
    // All of them go.
    let left = in_a_thread(move || {
        let mut view = full();
        view.revision = again.revision + 1;
        merge(&again, &view, id("c")).unwrap().network
    });
    assert_eq!(names(&left), ["hq", "c"]);
    // A larger one is refused, before anything is done with it.
    let refused = in_a_thread(|| merge(&full(), &chain(4000), id("c")).unwrap_err());
    assert!(refused.contains("4002 sites"), "{refused}");
}

/// A server has the rights, another one takes what it has all the same.
#[test]
fn a_network_of_very_many_servers_is_judged_at_once() {
    in_a_thread(|| {
        let mut network = full();
        for i in 0..398 {
            network.sites.push(Site::new(
                &format!("s{i}"),
                Ipv4Addr::from_bits(Ipv4Addr::new(172, 16, 0, 1).to_bits() + i),
            ));
        }
        network.set_tunnel_limit(id("hq"), id("s0"), Some(VlanSet::from_range(10, 11)));
        let local = crate::config::Local {
            self_id: Some(id("hq")),
            trunk: vec!["eth0".into()],
            ..Default::default()
        };
        assert!(sync::accept(network, &local, Some(&full()), false, None).is_ok());
    });
}

fn names(network: &Network) -> Vec<&str> {
    network.sites.iter().map(|s| s.name.as_str()).collect()
}
