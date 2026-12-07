//! This box as a whole: `wanderlan reset` and `wanderlan kernel`.

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;
use wanderlan_core::api::{self, Request, ResetReport, Status};

use crate::cli::{connect, wl};
use crate::report::kernel_lines;

pub(crate) async fn reset(socket: &Path, yes: bool) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let st = client.call::<Status>(Request::Status).await.ok();
    // Its name, for the hint to the other sites.
    let name = st
        .as_ref()
        .and_then(|s| s.site.clone())
        .unwrap_or_else(|| "<name>".to_string());
    if !yes {
        let what = match st.as_ref().map(|s| s.network.as_str()) {
            Some(net) if net != api::DEFAULT_NETWORK => {
                format!("network {net} on this box (the other networks stay)")
            }
            _ => "this site".to_string(),
        };
        println!(
            "This removes everything wanderlan set up for {what}: the bridge, all tunnels,\n\
             the VLAN and MSS rules, the configuration and the open invitations."
        );
        // Its clients reach the network only through this site.
        // (By the labels of the overview: names may repeat.)
        let clients: Vec<&str> = st.as_ref().map_or_else(Vec::new, |s| {
            let me = s.sites.iter().find(|c| c.is_self).map(|c| &c.name);
            s.sites
                .iter()
                .filter(|c| me.is_some() && c.uplink.as_ref() == me)
                .map(|c| c.name.as_str())
                .collect()
        });
        if !clients.is_empty() {
            println!(
                "Its clients lose their way into the network until they get another server: {}.",
                clients.join(", ")
            );
        }
        print!("Type \"reset\" to continue: ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().lock().read_line(&mut answer)?;
        if answer.trim() != "reset" {
            println!("Nothing was changed.");
            return Ok(ExitCode::FAILURE);
        }
    }
    let report: ResetReport = client.call(Request::Reset).await?;
    if !report.problems.is_empty() {
        eprintln!("The reset is incomplete:");
        for problem in &report.problems {
            eprintln!("  - {problem}");
        }
        eprintln!(
            "Run {} again; the log has details ({}).",
            wl("reset"),
            wl("log")
        );
        return Ok(ExitCode::FAILURE);
    }
    println!(
        "Reset done ({} changes): this site is unconfigured again.",
        report.removed
    );
    println!(
        "Other sites still list it until it is removed there: `wanderlan site remove {name}` (or in `wanderlan`: Sites, d)."
    );
    Ok(ExitCode::SUCCESS)
}

/// `wanderlan kernel`: what this kernel has for wanderlan, how the BPF
/// programs get at the frames and where they hang (checked where this
/// process may load them), and the programs of wanderlan in place now.
pub(crate) async fn kernel(json: bool) -> Result<ExitCode> {
    let report = kernel_report().await;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        for line in kernel_lines(&report) {
            println!("{line}");
        }
    }
    Ok(if report.runs() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

/// What `wanderlan kernel` finds (also for the support bundle).
pub(crate) async fn kernel_report() -> wanderlan_core::kernel::Report {
    let mut report = wanderlan_core::kernel::check(Path::new("/"));
    report.functions.push(wanderlan_core::kernel::access());
    report.functions.push(wanderlan_core::kernel::tcx());
    report.functions.push(wanderlan_core::kernel::tstamp());
    report.functions.push(wanderlan_core::kernel::pacer());
    report.programs = programs_in_place().await;
    report
}

/// The BPF programs of wanderlan on the interfaces now, by interface and
/// direction (those on TCX links only as root: the pins are the root's).
async fn programs_in_place() -> Vec<wanderlan_core::api::BpfProgram> {
    use wanderlan_core::sys::NetOps as _;
    use wanderlan_core::sys::netlink::Netlink;
    use wanderlan_core::sys::tc::Direction;
    let Ok(net) = Netlink::connect() else {
        return Vec::new();
    };
    let links = net.links().await.unwrap_or_default();
    let found = net.programs_in_place().await.unwrap_or_default();
    let mut out: Vec<wanderlan_core::api::BpfProgram> = found
        .into_iter()
        .map(
            |(index, direction, tcx, state)| wanderlan_core::api::BpfProgram {
                interface: links
                    .iter()
                    .find(|l| l.index == index)
                    .map_or_else(|| format!("#{index}"), |l| l.name.clone()),
                direction: match direction {
                    Direction::Ingress => "ingress",
                    Direction::Egress => "egress",
                }
                .into(),
                attach: if tcx { "tcx" } else { "cls_bpf" }.into(),
                program: state
                    .hash
                    .map(|h| wanderlan_core::sys::hook::program_name(direction, h))
                    .unwrap_or_default(),
                name: state.name,
                own: state.own,
                before: state.before,
            },
        )
        .collect();
    out.sort_by(|a, b| (&a.interface, &a.direction).cmp(&(&b.interface, &b.direction)));
    out
}
