//! What a service of a network keeps serving at the former control ports of
//! this site (the probes their UDP sockets, the sync its TCP listeners): a
//! peer that has not followed a change of the port yet still finds the site
//! there. Each serves while the configuration keeps its address.

use std::net::SocketAddrV4;

use tokio::task::JoinHandle;

/// The tasks that serve at former control ports, with their address. They
/// end with it (when the service ends, also when it is aborted).
#[derive(Debug, Default)]
pub struct Formers(Vec<(SocketAddrV4, JoinHandle<()>)>);

impl Formers {
    /// Serves on at `addr` with `task`.
    pub fn push(&mut self, addr: SocketAddrV4, task: JoinHandle<()>) {
        self.0.push((addr, task));
    }

    /// Ends the tasks whose address `keep` does not keep, each before this
    /// returns (its port can be bound again then); their addresses.
    pub async fn retire(&mut self, keep: impl Fn(SocketAddrV4) -> bool) -> Vec<SocketAddrV4> {
        let mut retired = Vec::new();
        let mut i = 0;
        while i < self.0.len() {
            let addr = self.0[i].0;
            if keep(addr) {
                i += 1;
                continue;
            }
            let (_, task) = self.0.swap_remove(i);
            task.abort();
            let _ = task.await;
            retired.push(addr);
        }
        retired
    }
}

impl Drop for Formers {
    fn drop(&mut self) {
        for (_, task) in &self.0 {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use tokio::sync::oneshot;

    use super::*;

    /// A task that runs until it is aborted; `ended` hears when it is.
    fn serving() -> (JoinHandle<()>, oneshot::Receiver<()>) {
        let (alive, ended) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _alive = alive;
            std::future::pending::<()>().await;
        });
        (task, ended)
    }

    #[tokio::test]
    async fn a_former_port_serves_while_it_is_kept_and_ends_with_the_service() {
        let a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4000);
        let b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4010);
        let (task_a, ended_a) = serving();
        let (task_b, mut ended_b) = serving();
        let mut formers = Formers::default();
        formers.push(a, task_a);
        formers.push(b, task_b);
        assert_eq!(formers.retire(|_| true).await, Vec::new());
        assert_eq!(formers.retire(|addr| addr == a).await, vec![b]);
        // Ended before `retire` returned.
        assert_eq!(
            ended_b.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
        drop(formers);
        assert!(ended_a.await.is_err(), "aborted with the service");
    }
}
