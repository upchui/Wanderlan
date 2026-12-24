//! `wanderlan breakout` and `wanderlan upnp`: the local internet breakout
//! of clients and the ports the devices opened there.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow, bail};
use wanderlan_core::api::{self, Request, Status};
use wanderlan_core::config;

use crate::cli::args::{ChangeArgs, CheckArgs, ForgetArgs, UpnpAction};
use crate::cli::connect;
use crate::cli::edit::{Edit, edit_network};
use crate::report::format_rate;

/// `wanderlan breakout`: the local breakout of VLANs of a client, or
/// without arguments the breakouts of this site.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn breakout(
    socket: &Path,
    site: Option<String>,
    vlans: Option<String>,
    state: Option<String>,
    uplink: Option<String>,
    except: Option<String>,
    upnp: Option<String>,
    natpmp: Option<String>,
    check: CheckArgs,
    forget: ForgetArgs,
    json: bool,
    change: ChangeArgs,
) -> Result<ExitCode> {
    if let Some(vlans) = forget.forget {
        return forget_verdicts(socket, &vlans, forget.cut).await;
    }
    if site.is_none()
        && uplink.is_none()
        && except.is_none()
        && upnp.is_none()
        && natpmp.is_none()
        && check.is_empty()
        && change == ChangeArgs::default()
    {
        return show_breakout(socket, json).await;
    }
    let upnp = upnp.map(|u| u == "on");
    let natpmp = natpmp.map(|u| u == "on");
    let mode = check
        .check
        .as_deref()
        .map(|m| config::CheckMode::parse(m).ok_or_else(|| anyhow!("--check {m}: unknown")))
        .transpose()?;
    let silent = check
        .check_silent
        .as_deref()
        .map(|s| {
            config::CheckSilent::parse(s).ok_or_else(|| anyhow!("--check-silent {s}: unknown"))
        })
        .transpose()?;
    let pace = check
        .check_mode
        .as_deref()
        .map(|p| config::CheckPace::parse(p).ok_or_else(|| anyhow!("--check-mode {p}: unknown")))
        .transpose()?;
    // The settings of the check given, not whether it runs.
    let tuned = silent.is_some()
        || pace.is_some()
        || check.check_remember.is_some()
        || check.check_outage.is_some()
        || check.check_wait.is_some()
        || check.check_gateway.is_some();
    // Half a command does not fall back to showing them.
    let (Some(site), Some(vlans), Some(state)) = (site, vlans, state) else {
        bail!("give the site, the VLANs and on or off, e.g. `wanderlan breakout office 10,20 on`");
    };
    let vlans: config::VlanSet = vlans.parse().map_err(|e| anyhow!("{vlans}: {e}"))?;
    let except = except
        .map(|text| wanderlan_core::breakout::parse_except(&text))
        .transpose()
        .map_err(|e| anyhow!(e))?;
    let uplink = uplink.map(|u| {
        let u = u.trim().to_string();
        (!u.is_empty() && u != "auto").then_some(u)
    });
    // Settings an older version does not know: whether one runs among the
    // peers.
    let status: Option<Status> =
        if pace.is_some() || check.check_outage.is_some() || check.check_gateway.is_some() {
            Some(connect(socket).await?.call(Request::Status).await?)
        } else {
            None
        };
    edit_network(socket, change, |network, known| {
        let id = known.find(&site)?;
        let running = network.clone();
        let Some(entry) = network.site_mut(id) else {
            bail!("there is no site \"{site}\"");
        };
        // A server is where the gateways are: it breaks out nothing.
        if state != "off" && entry.uplink.is_none() {
            bail!(
                "{0} is a server: its devices reach the internet through their own gateway; only clients break out (wanderlan role {0} client <site> makes it one)",
                entry.name
            );
        }
        let before = entry.breakout.clone();
        for vid in vlans.iter() {
            if state == "off" {
                entry.breakout.remove(&vid);
                continue;
            }
            let b = entry.breakout.entry(vid).or_default();
            if let Some(uplink) = &uplink {
                b.uplink.clone_from(uplink);
            }
            if let Some(except) = &except {
                b.except.clone_from(except);
            }
            switch_ports(b, upnp, natpmp);
            if let Some(mode) = mode {
                b.check.mode = mode;
            }
            if let Some(silent) = silent {
                b.check.silent = silent;
            }
            if let Some(secs) = check.check_remember {
                b.check.remember_secs = secs;
            }
            if let Some(ms) = check.check_wait {
                b.check.wait_ms = ms;
            }
            if let Some(gateway) = check.check_gateway {
                b.check.gateway = gateway;
            }
            if let Some(pace) = pace {
                b.check.pace = pace;
            }
            if let Some(outage) = check.check_outage {
                b.check.outage_secs = outage.0;
            }
        }
        if entry.breakout == before {
            return Ok(Edit::Nothing(format!(
                "Nothing to change for {}.",
                entry.name
            )));
        }
        let done = if entry.breakout.is_empty() {
            format!("{} has no local breakout", entry.name)
        } else {
            let list: config::VlanSet = entry.breakout.keys().copied().collect();
            let checks = checks_said(&entry.breakout, &vlans, tuned);
            let ports = if natpmp.is_none() {
                upnp_said(&before, &entry.breakout)
            } else {
                String::new()
            };
            format!(
                "{} breaks out VLANs {list} to the internet through its own uplink{ports}{checks}",
                entry.name
            )
        };
        if let Some(why) = status
            .as_ref()
            .and_then(|st| st.strict_check_too_new(&running, network))
        {
            bail!("{why}");
        }
        Ok(Edit::Done(done))
    })
    .await
}

/// `wanderlan breakout --forget`: the breakout checks of `vlans` ("all":
/// every one) of this site forget their verdicts, and with `cut` their
/// running connections end.
async fn forget_verdicts(socket: &Path, vlans: &config::VlanSet, cut: bool) -> Result<ExitCode> {
    let vlans = if vlans.is_all() {
        std::collections::BTreeSet::new()
    } else {
        vlans.iter().collect()
    };
    let client = connect(socket).await?;
    let done: api::BreakoutForgotten = client
        .call(Request::BreakoutForget(api::BreakoutForgetParams {
            vlans,
            cut,
        }))
        .await?;
    if done.vlans.is_empty() {
        println!("No breakout of this site has the breakout check: nothing to forget.");
        return Ok(ExitCode::FAILURE);
    }
    let vlans: config::VlanSet = done.vlans.into_iter().collect();
    let ended = if cut {
        format!(
            "; {} running connection{} ended",
            done.cut,
            if done.cut == 1 { "" } else { "s" }
        )
    } else {
        String::new()
    };
    println!(
        "The breakout check of VLANs {vlans} forgot its verdicts: every device is tested anew at its next connection{ended}."
    );
    Ok(ExitCode::SUCCESS)
}

/// The options `--upnp` and `--natpmp` of `wanderlan breakout` (`None`: not
/// given) on one breakout.
fn switch_ports(b: &mut config::Breakout, upnp: Option<bool>, natpmp: Option<bool>) {
    if let Some(upnp) = upnp {
        b.switch_upnp(upnp);
    }
    if let Some(natpmp) = natpmp {
        b.natpmp = natpmp;
    }
}

/// What `wanderlan breakout` says where a change (from `before`) switched
/// UPnP on and left NAT-PMP off, which the user did not say.
fn upnp_said(before: &config::Breakouts, breakouts: &config::Breakouts) -> String {
    let alone: config::VlanSet = breakouts
        .iter()
        .filter(|(vid, b)| b.upnp && !b.natpmp && before.get(vid).is_none_or(|b| !b.upnp))
        .map(|(vid, _)| *vid)
        .collect();
    if alone.is_empty() {
        return String::new();
    }
    format!("; UPnP of VLANs {alone} runs without NAT-PMP (--natpmp on adds it)")
}

/// What `wanderlan breakout` says of the breakout checks of a site after a
/// change: the VLANs whose new connections it tests, and those of `vlans`
/// where it stays off though its settings were given (`tuned`).
fn checks_said(breakouts: &config::Breakouts, vlans: &config::VlanSet, tuned: bool) -> String {
    let checked: config::VlanSet = breakouts
        .iter()
        .filter(|(_, b)| b.check.on())
        .map(|(vid, _)| *vid)
        .collect();
    let mut said = if checked.is_empty() {
        String::new()
    } else {
        format!(
            "; the breakout check tests the new connections of VLANs {checked} against the firewall of its server"
        )
    };
    let strict: config::VlanSet = breakouts
        .iter()
        .filter(|(_, b)| b.check.strict())
        .map(|(vid, _)| *vid)
        .collect();
    if !strict.is_empty() {
        said.push_str(&format!(
            ", those of VLANs {strict} wait for its verdict (strict: while the server does not answer, nothing new leaves)"
        ));
    }
    let idle: config::VlanSet = vlans
        .iter()
        .filter(|vid| breakouts.get(vid).is_some_and(|b| !b.check.on()))
        .collect();
    if tuned && !idle.is_empty() {
        said.push_str(&format!(
            " (the breakout check of VLANs {idle} is off: --check firewall, behind or destination turns it on)"
        ));
    }
    said
}

/// `wanderlan upnp`.
pub(crate) async fn upnp(socket: &Path, action: Option<UpnpAction>) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let st: Status = client.call(Request::Status).await?;
    let with: Vec<&api::BreakoutStatus> = st.breakout.iter().filter(|b| b.upnp.is_some()).collect();
    match action.unwrap_or(UpnpAction::List { json: false }) {
        UpnpAction::List { json: true } => {
            println!("{}", serde_json::to_string_pretty(&with)?);
            Ok(ExitCode::SUCCESS)
        }
        UpnpAction::List { json: false } => {
            if with.is_empty() {
                println!(
                    "No breakout of this site has UPnP. Example: wanderlan breakout {} 44 on --upnp on",
                    st.site.as_deref().unwrap_or("<site>")
                );
                return Ok(ExitCode::SUCCESS);
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            for b in with {
                println!("VLAN {} ({}):", b.vid, b.router);
                let Some(u) = &b.upnp else { continue };
                for line in crate::tui::format::upnp_lines(u, now) {
                    println!("  {line}");
                }
                for d in &u.devices {
                    let state = d.missing_since.map_or_else(
                        || "there".to_string(),
                        |t| {
                            format!(
                                "not seen for {}",
                                api::duration_words(now.saturating_sub(t))
                            )
                        },
                    );
                    println!(
                        "  device {} ({}): {state}",
                        d.address,
                        d.mac.as_deref().unwrap_or("MAC not known yet")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        UpnpAction::Close { vlan, what, port } => {
            let routers: Vec<String> = with
                .iter()
                .filter(|b| b.vid == vlan)
                .map(|b| b.router.clone())
                .collect();
            if routers.is_empty() {
                bail!("VLAN {vlan} of this site has no breakout with UPnP");
            }
            let (port, device) = match (wanderlan_core::upnp::Proto::parse(&what), port) {
                (Some(proto), Some(port)) => (Some((proto, port)), None),
                (Some(_), None) => {
                    bail!("give the port too, e.g. wanderlan upnp close {vlan} {what} 18080")
                }
                (None, None) => {
                    let address: std::net::Ipv4Addr = what
                        .parse()
                        .map_err(|_| anyhow!("{what}: neither tcp, udp nor an IPv4 address"))?;
                    (None, Some(address.to_string()))
                }
                (None, Some(_)) => bail!("{what}: tcp or udp before the port"),
            };
            let mut closed = Vec::new();
            for router in routers {
                let answer: api::UpnpClosed = client
                    .call(Request::UpnpClose(api::UpnpCloseParams {
                        router,
                        port,
                        device: device.clone(),
                    }))
                    .await?;
                closed.extend(answer.closed);
            }
            if closed.is_empty() {
                println!("Nothing to close: no such port at VLAN {vlan}.");
                return Ok(ExitCode::FAILURE);
            }
            for m in &closed {
                println!(
                    "Closed {} {} → {}:{}",
                    m.proto.upper(),
                    m.external,
                    m.client,
                    m.port
                );
            }
            println!("A device that still wants a port asks for it again; for good: --upnp off.");
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// One family of a breakout in words.
fn breakout_family(f: &api::BreakoutFamily) -> String {
    match (&f.dev, &f.reason) {
        (Some(dev), _) => match &f.gateway {
            Some(g) if g != "direct" => format!("out of {dev} via {g}"),
            _ => format!("out of {dev}"),
        },
        (None, Some(why)) => format!("through the tunnel ({why})"),
        (None, None) => "through the tunnel".into(),
    }
}

/// The breakout lines of `wanderlan status` and `wanderlan breakout`.
pub(crate) fn print_breakouts(st: &Status) {
    for b in &st.breakout {
        let segment = if b.bridge == st.bridge {
            String::new()
        } else {
            format!(" ({})", b.bridge)
        };
        println!(
            "  VLAN {}{segment}: IPv4 {}, IPv6 {}{}",
            b.vid,
            breakout_family(&b.ipv4),
            breakout_family(&b.ipv6),
            if b.except.is_empty() {
                String::new()
            } else {
                format!(", except {}", b.except.join(", "))
            }
        );
        if b.ready {
            println!(
                "    {}: {} out, {} back",
                b.router,
                format_rate(b.rx_bps),
                format_rate(b.tx_bps)
            );
            if b.ipv6.dev.is_some() {
                println!("    {}", crate::tui::format::routers6(&b.routers6));
            }
            if let Some(why) = &b.routers6_full {
                println!("    WARNING: {why}");
            }
        } else if b.ipv4.dev.is_some() || b.ipv6.dev.is_some() {
            println!("    {}: being set up", b.router);
        }
        if let Some(why) = &b.blocked {
            println!("    WARNING: {why}");
        }
        for note in &b.notes {
            println!("    WARNING: {note}");
        }
        if let Some(fastpath) = &b.fastpath {
            println!("    fast path: {fastpath}");
        }
        if let Some(upnp) = &b.upnp {
            for line in crate::tui::format::upnp_lines(upnp, now()) {
                println!("    {line}");
            }
        }
        print_check(b.check.as_ref(), "    ");
    }
}

/// Seconds since the epoch.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The breakout check of a breakout, where it is on: its setting, why it is
/// closed or pauses, its counters, the connections it cut lately, and where
/// tests got no answer the advice to reject.
fn print_check(check: Option<&api::BreakoutCheckStatus>, indent: &str) {
    let Some(check) = check else { return };
    for line in crate::tui::format::check_lines(check, now()) {
        println!("{indent}{line}");
    }
}

/// The breakouts of the clients of this site (a server), as they report
/// them.
fn print_client_breakouts(st: &Status) {
    println!("Local breakout of the clients of this site, as they report it:");
    for c in &st.client_breakouts {
        let age = crate::tui::format::age(c.age_secs);
        if c.stale {
            println!("  {} (no report for {age}: it may be old):", c.site);
        } else {
            println!("  {} ({age} ago):", c.site);
        }
        if c.breakouts.is_empty() {
            println!("    none of its breakouts in place (not taken over, or skipped)");
        }
        for b in &c.breakouts {
            let segment = b
                .segment
                .as_ref()
                .map_or_else(String::new, |s| format!(" ({s})"));
            println!(
                "    VLAN {}{segment}: IPv4 {}, IPv6 {}",
                b.vid,
                breakout_family(&b.ipv4),
                breakout_family(&b.ipv6)
            );
            if b.ready {
                println!("      in place");
            } else if b.ipv4.dev.is_some() || b.ipv6.dev.is_some() {
                println!("      being set up");
            }
            if let Some(why) = &b.blocked {
                println!("      WARNING: {why}");
            }
            for note in &b.notes {
                println!("      WARNING: {note}");
            }
            print_check(b.check.as_ref(), "      ");
        }
    }
}

/// `wanderlan breakout --json`: the parts of the status it shows.
#[derive(serde::Serialize)]
struct Breakouts<'a> {
    breakout: &'a [api::BreakoutStatus],
    client_breakouts: &'a [api::ClientBreakouts],
    uplinks: &'a [api::UplinkStatus],
}

/// `wanderlan breakout` without arguments.
async fn show_breakout(socket: &Path, json: bool) -> Result<ExitCode> {
    let client = connect(socket).await?;
    let st: Status = client.call(Request::Status).await?;
    if json {
        let shown = Breakouts {
            breakout: &st.breakout,
            client_breakouts: &st.client_breakouts,
            uplinks: &st.uplinks,
        };
        println!("{}", serde_json::to_string_pretty(&shown)?);
        return Ok(ExitCode::SUCCESS);
    }
    if st.breakout.is_empty() {
        if st.client_breakouts.is_empty() {
            println!(
                "This site has no local breakout. Example: wanderlan breakout {} 10 on",
                st.site.as_deref().unwrap_or("<site>")
            );
        } else {
            print_client_breakouts(&st);
        }
        return Ok(ExitCode::SUCCESS);
    }
    println!(
        "Local breakout of {}:",
        st.site.as_deref().unwrap_or("this site")
    );
    print_breakouts(&st);
    if !st.client_breakouts.is_empty() {
        println!();
        print_client_breakouts(&st);
    }
    if !st.uplinks.is_empty() {
        println!("\nUplinks of this box:");
        for u in st
            .uplinks
            .iter()
            .filter(|u| u.gateway4.is_some() || u.gateway6.is_some())
        {
            let mark = match (u.default4, u.default6) {
                (true, true) => " (default route)",
                (true, false) => " (IPv4 default route)",
                (false, true) => " (IPv6 default route)",
                (false, false) => "",
            };
            println!(
                "  {}{mark}: {}{}",
                u.name,
                u.addresses.join(", "),
                if u.up { "" } else { " (down)" }
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upnp_comes_on_without_nat_pmp_unless_it_is_asked_for() {
        let after = |upnp: bool, natpmp: bool, asked: Option<bool>, natpmp_asked: Option<bool>| {
            let mut b = config::Breakout {
                upnp,
                natpmp,
                ..config::Breakout::default()
            };
            switch_ports(&mut b, asked, natpmp_asked);
            (b.upnp, b.natpmp)
        };
        // Switched on: without it, or with it where it is asked for.
        assert_eq!(after(false, true, Some(true), None), (true, false));
        assert_eq!(after(false, true, Some(true), Some(true)), (true, true));
        assert_eq!(after(false, true, Some(true), Some(false)), (true, false));
        // On already (a file without `natpmp` means with it): as it was.
        assert_eq!(after(true, true, Some(true), None), (true, true));
        assert_eq!(after(true, false, Some(true), None), (true, false));
        // Switched off, or not named: nothing of it changes.
        assert_eq!(after(true, true, Some(false), None), (false, true));
        assert_eq!(after(false, true, None, None), (false, true));
    }

    #[test]
    fn it_says_which_connections_wait() {
        let check = config::BreakoutCheck {
            mode: config::CheckMode::Firewall,
            ..config::BreakoutCheck::default()
        };
        let strict = config::BreakoutCheck {
            pace: config::CheckPace::Strict,
            ..check
        };
        let breakout = |check| config::Breakout {
            check,
            ..config::Breakout::default()
        };
        let all = config::Breakouts::from([(20, breakout(strict)), (30, breakout(check))]);
        let said = checks_said(&all, &[20].into_iter().collect(), true);
        assert!(
            said.contains("connections of VLANs 20,30 against"),
            "{said}"
        );
        assert!(
            said.contains("those of VLANs 20 wait for its verdict"),
            "{said}"
        );
        let fast = config::Breakouts::from([(30, breakout(check))]);
        let said = checks_said(&fast, &[30].into_iter().collect(), false);
        assert!(!said.contains("wait"), "{said}");
    }

    #[test]
    fn it_says_that_nat_pmp_is_off() {
        let breakout = |upnp, natpmp| config::Breakout {
            upnp,
            natpmp,
            ..config::Breakout::default()
        };
        let one = |b| config::Breakouts::from([(44, b)]);
        let said = "; UPnP of VLANs 44 runs without NAT-PMP (--natpmp on adds it)";
        // A new breakout with UPnP, or UPnP switched on.
        let new = one(breakout(true, false));
        assert_eq!(upnp_said(&config::Breakouts::new(), &new), said);
        assert_eq!(upnp_said(&one(breakout(false, true)), &new), said);
        // Not where UPnP was on, is off, or NAT-PMP is on.
        assert_eq!(upnp_said(&new, &new), "");
        assert_eq!(upnp_said(&new, &one(breakout(false, false))), "");
        assert_eq!(
            upnp_said(&config::Breakouts::new(), &one(breakout(true, true))),
            ""
        );
    }
}
