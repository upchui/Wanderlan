//! The device of the hold of the ACKs, an experiment
//! ([`super::win::HOLD_ENV`]): an ifb named [`HOLD_DEVICE`] that the daemon
//! makes (or takes where there is an ifb of that name), sets up and gives
//! wanderlan's fq with [`hold_fq`] as its root, so that it holds each
//! frame until the departure time the program of its tunnel gave it, drops
//! none of them and hands them back to the receive path of their tunnel.
//! A device of that name of another kind (a NIC, a veth) is never taken:
//! the hold stays off. It has no alias of wanderlan: the reconcile and the
//! cleanup leave it alone (as any interface not wanderlan's).

use super::netlink::Netlink;
use super::shape::{Owner, ShapeOps as _};
use super::win::{HOLD_DEVICE, hold_fq};
use super::{LinkKind, LinkUpdate, NetOps as _};

/// The device of the hold as [`ensure`] left it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldDevice {
    /// Its index.
    pub index: u32,
    /// [`ensure`] made it (it was not there).
    pub made: bool,
    /// The frames it dropped on their way in (`rx_dropped`): an ifb drops
    /// every frame a redirect did not mark (kernels before 6.5 with
    /// `bpf_redirect` from the incoming side), so a count that grows while
    /// the hold is on means its frames are lost.
    pub rx_dropped: u64,
}

/// Puts the device of the hold in place: there (made where it is not, with
/// the index `index` where that is not 0 and free), an ifb, without IPv6
/// ([`quiet`]), up, with
/// wanderlan's fq with [`hold_fq`] as its root (changed in place where it
/// has other options; another root is replaced). Why not where it cannot
/// be: a device of the name that is no ifb is left as it is.
pub async fn ensure(net: &Netlink, index: u32) -> Result<HoldDevice, String> {
    let find = async || -> Result<Option<super::LinkState>, String> {
        Ok(net
            .links()
            .await
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|l| l.name == HOLD_DEVICE))
    };
    let mut made = false;
    let link = match find().await? {
        Some(link) => link,
        None => {
            // Its index of before where it is free, else any.
            if index == 0 || net.create_ifb(HOLD_DEVICE, index).await.is_err() {
                net.create_ifb(HOLD_DEVICE, 0)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            made = true;
            find()
                .await?
                .ok_or_else(|| format!("{HOLD_DEVICE} is gone right after it was made"))?
        }
    };
    let ifb = LinkKind::Other("ifb".into());
    if link.kind != ifb {
        let kind = match &link.kind {
            LinkKind::Bridge(_) => "a bridge",
            LinkKind::Vxlan(_) => "a VXLAN interface",
            LinkKind::Other(k) if k.is_empty() => "an interface of no kind (a NIC)",
            LinkKind::Other(k) => k.as_str(),
        };
        return Err(format!(
            "{HOLD_DEVICE} is {kind}, not an ifb: it is left as it is"
        ));
    }
    quiet();
    if !link.admin_up {
        let up = LinkUpdate {
            up: Some(true),
            ..LinkUpdate::default()
        };
        net.update_link(link.index, &up)
            .await
            .map_err(|e| e.to_string())?;
    }
    let state = net.shape_state().await;
    let ours = state
        .roots
        .get(&link.index)
        .is_some_and(|r| r.owner() == Owner::Fq && r.fq == Some(hold_fq()));
    if !ours && state.error.is_none() {
        net.set_fq(link.index, hold_fq())
            .await
            .map_err(|e| format!("{HOLD_DEVICE}: {e}"))?;
    }
    Ok(HoldDevice {
        index: link.index,
        made,
        rx_dropped: link.traffic.rx_dropped,
    })
}

/// The box sends nothing out of the device (an ifb drops it, counted as
/// `rx_dropped` like a frame a redirect did not mark): no IPv6 on it (no
/// address of its own, no router solicitations). Where `/proc/sys` cannot
/// be written (a container), it stays as it is.
fn quiet() {
    let path = format!("/proc/sys/net/ipv6/conf/{HOLD_DEVICE}/disable_ipv6");
    if std::fs::read_to_string(&path).is_ok_and(|v| v.trim() != "1") {
        let _ = std::fs::write(&path, "1");
    }
}

#[cfg(test)]
mod tests {
    /// The tests that need a real kernel (`scripts/kernel-tests.sh`).
    mod in_kernel {
        use super::super::*;
        use crate::sys::shape::FQ_HANDLE;

        /// The device of the hold: made where it is not, up, with
        /// wanderlan's fq; taken as it is the next time (its root put back
        /// where someone changed it); made anew with its index of before
        /// once it is gone. A device of the name that is no ifb is refused
        /// and left as it is. With the capabilities of the service.
        #[tokio::test]
        #[ignore = "needs CAP_NET_ADMIN and the module ifb"]
        async fn the_device_of_the_hold_is_an_ifb_up_with_fq() {
            let net = Netlink::connect().unwrap();
            let first = ensure(&net, 0).await.expect("the device of the hold");
            assert!(first.made);
            let links = net.links().await.unwrap();
            let link = links.iter().find(|l| l.name == HOLD_DEVICE).unwrap();
            assert_eq!(link.index, first.index);
            assert!(link.admin_up);
            let root =
                |state: &crate::sys::shape::ShapeState| state.roots.get(&first.index).cloned();
            let fq = root(&net.shape_state().await).expect("a root qdisc");
            assert_eq!((fq.kind.as_str(), fq.handle), ("fq", FQ_HANDLE));
            assert_eq!(fq.fq, Some(hold_fq()));
            // Taken as it is; set up and its fq back where they went.
            let down = LinkUpdate {
                up: Some(false),
                ..LinkUpdate::default()
            };
            net.update_link(first.index, &down).await.unwrap();
            net.del_fq(first.index).await.unwrap();
            let again = ensure(&net, first.index).await.unwrap();
            assert_eq!((again.index, again.made), (first.index, false));
            let links = net.links().await.unwrap();
            assert!(links.iter().any(|l| l.index == first.index && l.admin_up));
            assert_eq!(root(&net.shape_state().await).unwrap().fq, Some(hold_fq()));
            // Gone: made anew, with its index.
            net.delete_link(first.index).await.unwrap();
            let anew = ensure(&net, first.index).await.unwrap();
            assert_eq!((anew.index, anew.made), (first.index, true));
            net.delete_link(anew.index).await.unwrap();
            // A veth of the name: not taken.
            net.create_veth(HOLD_DEVICE, "wlholdp", [2, 0, 0, 0, 0, 9])
                .await
                .unwrap();
            let refused = ensure(&net, 0).await.unwrap_err();
            assert!(refused.contains("veth, not an ifb"), "{refused}");
            let links = net.links().await.unwrap();
            let veth = links.iter().find(|l| l.name == HOLD_DEVICE).unwrap();
            assert!(!veth.admin_up);
            net.delete_link(veth.index).await.unwrap();
        }
    }
}
