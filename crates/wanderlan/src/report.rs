//! Text that the command line and the terminal UI share: the reports of
//! `wanderlan kernel`, `perf` and `speedtest`, the BPF programs in place,
//! and rates.

/// The programs of wanderlan as lines: interface, direction, where they
/// hang, what they are; below one that programs of other software run
/// before, those.
pub fn program_lines(programs: &[wanderlan_core::api::BpfProgram]) -> Vec<String> {
    let width = programs
        .iter()
        .map(|p| p.interface.len())
        .max()
        .unwrap_or_default();
    programs
        .iter()
        .flat_map(|p| {
            let attach = if p.attach == "tcx" { "TCX" } else { "cls_bpf" };
            let name = if p.name.is_empty() {
                "(not known)"
            } else {
                p.name.as_str()
            };
            let mut lines = vec![format!(
                "  {:<width$}  {:<7}  {attach:<7}  {name}",
                p.interface, p.direction
            )];
            if !p.before.is_empty() {
                lines.push(format!(
                    "  {:<width$}  after other software: {}",
                    "",
                    p.before.join(", ")
                ));
            }
            lines
        })
        .collect()
}

/// The report of `wanderlan kernel` as lines.
pub fn kernel_lines(report: &wanderlan_core::kernel::Report) -> Vec<String> {
    use wanderlan_core::kernel::Verdict;
    let mut out = vec![format!(
        "Linux {} ({})",
        report.release,
        std::env::consts::ARCH
    )];
    out.push(String::new());
    let width = report
        .functions
        .iter()
        .map(|f| f.name.len())
        .max()
        .unwrap_or_default();
    for f in &report.functions {
        let verdict = match f.verdict {
            Verdict::Ok => "ok",
            Verdict::Fallback => "ok, another way",
            Verdict::Missing if f.required => "MISSING",
            Verdict::Missing => "not possible",
            Verdict::Unknown => "unknown",
        };
        out.push(format!("{:<width$}  {verdict}: {}", f.name, f.text));
    }
    out.push(String::new());
    out.push("Modules:".into());
    for (name, have) in &report.modules {
        out.push(format!("  {name:<18} {}", have.label()));
    }
    out.push(match &report.config {
        Some(from) => format!("Kernel configuration: {from}"),
        None => "Kernel configuration: not found (/boot/config-<release>, /proc/config.gz); options without a module are not checked".into(),
    });
    if !report.programs.is_empty() {
        out.push(String::new());
        out.push("BPF programs of wanderlan:".into());
        out.extend(program_lines(&report.programs));
    }
    if !report.hints.is_empty() {
        out.push(String::new());
        out.push("Also on this box:".into());
        out.extend(report.hints.iter().map(|h| format!("  {h}")));
    }
    out.push(String::new());
    let missing = report.missing();
    out.push(if missing.is_empty() {
        "wanderlan runs on this kernel.".into()
    } else {
        format!(
            "wanderlan cannot run on this kernel: {}.",
            missing
                .iter()
                .map(|f| format!("{} ({})", f.name, f.text))
                .collect::<Vec<_>>()
                .join("; ")
        )
    });
    out
}

/// A rate in bit/s, short.
pub(crate) fn format_rate(bps: u64) -> String {
    crate::tui::format::rate_unit(bps)
}

/// Why a join was rolled back and what to check: the inviting site `via`
/// (joined at `target`) took this site in but did not answer its probes in
/// time; `note` what the daemon said meanwhile about it, with the site's
/// own ports (the command line and the terminal UI say it so).
pub fn join_rolled_back(via: &str, target: std::net::SocketAddr, note: Option<&str>) -> String {
    if let Some(note) = note {
        return format!(
            "The join was rolled back: {note} Join again once that is fixed (the invitation works again)."
        );
    }
    // (Without the note, from a daemon before it: the port joined at names
    // the site's ports where it is the default control port; another one
    // may be that of a forward, which says nothing of them.)
    let port = target.port();
    let ports = if port == wanderlan_core::config::DEFAULT_CONTROL_PORT {
        format!(
            "TCP and UDP {port}, and UDP {} for an encrypted tunnel (the default) or {} for a plain one",
            port.saturating_add(2),
            port.saturating_add(1)
        )
    } else {
        "TCP and UDP on its control port, and UDP on its WireGuard port for an encrypted tunnel (the default) or on its tunnel port for a plain one".into()
    };
    format!(
        "\"{via}\" did not answer in time; the join was rolled back. Check that this box reaches it at {}: {ports}, through the port forward of a router in front of it (if any) and in both firewalls; then join again (the invitation works again).",
        target.ip()
    )
}

/// The findings of `wanderlan perf` as lines (also the terminal UI's).
pub fn perf_lines(perf: &wanderlan_core::api::Perf) -> Vec<String> {
    use wanderlan_core::api::FindingLevel;
    let mut out = Vec::new();
    for finding in &perf.findings {
        let mark = match finding.level {
            FindingLevel::Problem => "PROBLEM",
            FindingLevel::Hint => "hint   ",
            FindingLevel::Ok => "ok     ",
        };
        out.push(format!("{mark} {}", finding.text));
        if let Some(fix) = &finding.fix {
            out.push(format!("        → {fix}"));
        }
    }
    out
}

/// The result of `wanderlan speedtest` as lines (also the terminal UI's):
/// the table, what it means, and the test before for comparison.
pub fn speedtest_lines(result: &wanderlan_core::api::SpeedtestResult) -> Vec<String> {
    let test = &result.test;
    let mut out = table_lines(test);
    let verdict = speedtest_verdict(test);
    if !verdict.is_empty() {
        out.push(String::new());
        out.extend(verdict);
    }
    if let Some(before) = &result.previous {
        out.push(String::new());
        out.extend(comparison(test, before));
    }
    out
}

/// What arrived in one direction: TCP (`frame` none) or the tunnel with the
/// smallest or the largest frames, if it did not fail.
fn speed_run(
    test: &wanderlan_core::api::Speedtest,
    up: bool,
    tunnel: Option<bool>,
) -> Option<&wanderlan_core::api::SpeedRun> {
    let runs = test
        .runs
        .iter()
        .filter(|r| r.up == up && r.error.is_none() && r.frame.is_some() == tunnel.is_some());
    match tunnel {
        None => runs.into_iter().next(),
        Some(false) => runs.min_by_key(|r| r.frame),
        Some(true) => runs.max_by_key(|r| r.frame),
    }
}

/// `part` of `whole` in percent.
fn percent(part: u64, whole: u64) -> u64 {
    part.saturating_mul(100).checked_div(whole).unwrap_or(0)
}

/// How the tunnel of a speed test is wrapped: the family of the peer's
/// address (IPv6 takes 20 bytes more), inside WireGuard or not. Its largest
/// probe ([`wanderlan_core::mtu::Encap::probe_max`]) carries a full frame.
fn encap_of(test: &wanderlan_core::api::Speedtest) -> wanderlan_core::mtu::Encap {
    use wanderlan_core::mtu::{Encap, Family};
    Encap {
        family: test.address.parse().map_or(Family::V4, Family::of),
        wireguard: test.encrypted,
    }
}

/// From this share of what one TCP connection reached (percent) the tunnel
/// carries clearly more, not about as much: TCP did not fill the way.
const MORE_THAN_TCP: u64 = 120;

/// What a speed test means, one finding per direction (and both together),
/// in the form of `wanderlan perf`: the CPU of the receiver as the limit, a
/// sender that could not send faster, a tunnel far below TCP with losses
/// ([`lossy_tunnel`]), the transport as the limit, or a tunnel that carries
/// more than one TCP connection reached.
pub fn speedtest_verdict(test: &wanderlan_core::api::Speedtest) -> Vec<String> {
    let peer = &test.peer;
    let mut out = Vec::new();
    let mut say = |level: &str, text: String, fix: Option<String>| {
        out.push(format!("{level} {text}"));
        if let Some(fix) = fix {
            out.push(format!("        → {fix}"));
        }
    };
    for up in [true, false] {
        let (way, receiver) = if up {
            (format!("here → {peer}"), peer.clone())
        } else {
            (format!("{peer} → here"), "this box".to_string())
        };
        let (Some(tcp), Some(fit)) = (speed_run(test, up, None), speed_run(test, up, Some(false)))
        else {
            continue;
        };
        let share = percent(fit.bits_per_second, tcp.bits_per_second);
        let lost = match (fit.sent, fit.arrived) {
            (Some(sent), Some(arrived)) if sent > 0 => {
                Some(percent(sent.saturating_sub(arrived), sent))
            }
            _ => None,
        };
        let core = fit.busiest_core.or(tcp.busiest_core);
        if let Some((n, busy)) = core.filter(|(_, busy)| *busy >= 90) {
            say(
                "PROBLEM",
                format!(
                    "{way}: core {n} of {receiver} does {busy} % network work at {}: its CPU is the limit, not the network",
                    format_rate(fit.bits_per_second)
                ),
                Some(format!(
                    "`wanderlan perf` on {receiver} during a test; `wanderlan tune {peer}`"
                )),
            );
        } else if lost == Some(0) && share < 85 {
            say(
                "hint   ",
                format!(
                    "{way}: everything arrived, the sending box could not send faster ({share} % of TCP); the network may carry more"
                ),
                None,
            );
        } else if share <= 50 && lost.is_some_and(|l| l >= 1) && core.is_none_or(|(_, b)| b < 60) {
            let (why, fix) = lossy_tunnel(test, up, tcp);
            say(
                "PROBLEM",
                format!("{way}: the tunnel carries {share} % of TCP and loses frames{why}"),
                Some(fix),
            );
        } else if share >= MORE_THAN_TCP {
            // One connection (CUBIC) shrinks its window at each loss and
            // grows it back by the round trip: over a long one it fills
            // less of the way than the paced frames do. BBR does not
            // shrink it so: where it sent, only that is named. No advice to
            // change the senders: wanderlan is meant to carry one
            // connection as it is.
            let (with, why) = match tcp.congestion.as_deref() {
                Some(bbr) if bbr.starts_with("bbr") => (format!(" with {bbr}"), ""),
                _ => (
                    String::new(),
                    ", after each loss it grows back only slowly, round trip by round trip",
                ),
            };
            say(
                "ok     ",
                format!(
                    "{way}: the tunnel carries {}, more than one TCP connection reached ({}, {share} %): the tunnel is not the limit; one TCP connection{with} does not fill this way{why}",
                    format_rate(fit.bits_per_second),
                    format_rate(tcp.bits_per_second)
                ),
                None,
            );
        } else if share >= 85 {
            say(
                "ok     ",
                format!(
                    "{way}: the tunnel carries about as much as TCP ({share} %): the transport is the limit, not wanderlan"
                ),
                None,
            );
        } else {
            say(
                "hint   ",
                format!("{way}: the tunnel carries {share} % of TCP"),
                Some(format!(
                    "`wanderlan perf` on {receiver} during a test says what limits"
                )),
            );
        }
        // Frames split outside: two parts, put together on one core.
        if let Some(full) = speed_run(test, up, Some(true))
            && full.frame != fit.frame
            && percent(full.bits_per_second, fit.bits_per_second) < 80
        {
            say(
                "hint   ",
                format!(
                    "{way}: full frames carry {} % less than frames that fit (split outside); TCP is clamped to fit, UDP (streaming, games) is not",
                    100 - percent(full.bits_per_second, fit.bits_per_second)
                ),
                Some(format!(
                    "a transport MTU of at least {} avoids it",
                    encap_of(test).probe_max()
                )),
            );
        }
    }
    if let (Some(a), Some(b)) = (speed_run(test, true, None), speed_run(test, false, None)) {
        let (slow, fast, way) = if a.bits_per_second < b.bits_per_second {
            (a, b, format!("here → {peer}"))
        } else {
            (b, a, format!("{peer} → here"))
        };
        let share = percent(slow.bits_per_second, fast.bits_per_second);
        if share < 75 && slow.congestion != fast.congestion {
            let (text, fix) = other_congestion(&way, 100 - share, slow, fast);
            say("hint   ", text, Some(fix));
        } else if share < 75 && slow.busiest_core.is_none_or(|(_, busy)| busy < 90) {
            say(
                "hint   ",
                format!(
                    "{way} is {} % slower already over TCP: an asymmetric uplink (DSL, cable, LTE) or a busy link, not the tunnel",
                    100 - share
                ),
                None,
            );
        }
    }
    out
}

/// What a tunnel far below TCP with losses means, after "the tunnel carries
/// N % of TCP and loses frames", and what to try. A plain tunnel that runs
/// direct is a flow per inner connection, each one way: through NAT it is
/// one flow from tunnel port to tunnel port. A client tunnel runs one way
/// both ways; between servers each end sends as set there, so back the
/// peer's setting counts, which this box does not know. One that is one
/// flow already (encrypted: WireGuard's, whatever its mode; plain through
/// NAT) gets its UDP packets lost where TCP gets through: compared with UDP
/// without the tunnel on the same way.
fn lossy_tunnel(
    test: &wanderlan_core::api::Speedtest,
    up: bool,
    tcp: &wanderlan_core::api::SpeedRun,
) -> (String, String) {
    use wanderlan_core::config::TunnelMode;
    let peer = &test.peer;
    if !test.encrypted && !up && test.between_servers {
        return (
            String::new(),
            format!(
                "if {peer} sends direct (a flow per inner connection, each one way; between servers each end sets how it sends): compare with `wanderlan settings tunnel-mode <this site> nat` on {peer} (it sends from its tunnel port then, one flow), then test again (auto sets it back)"
            ),
        );
    }
    if !test.encrypted && test.mode != Some(TunnelMode::Nat) {
        // (Not known from a daemon before.)
        let runs = if test.mode == Some(TunnelMode::Direct) {
            "it runs direct"
        } else {
            "if it runs direct"
        };
        return (
            String::new(),
            format!(
                "{runs} (a flow per inner connection, each one way): compare with `wanderlan settings tunnel-mode {peer} nat` (always through NAT, one flow from tunnel port to tunnel port), then test again (auto sets it back)"
            ),
        );
    }
    let packets = if test.encrypted {
        "WireGuard's UDP packets"
    } else {
        "the tunnel's UDP packets"
    };
    // Here they go to the port of the peer, back they come from it.
    let port = test.port.map_or_else(String::new, |p| {
        format!(" ({} port {p} of {peer})", if up { "to" } else { "from" })
    });
    // At the rate TCP had, in datagrams as large as the path takes; back
    // the peer sends (`-R`: from here, also from behind NAT).
    let mbit = tcp.bits_per_second.div_ceil(1_000_000).max(1);
    let size = test
        .pmtu
        .unwrap_or(1500)
        .min(1500)
        .saturating_sub(encap_of(test).family.ip_udp());
    let (way, back, receiver) = if up {
        (format!("from this box to {peer}"), "", peer.as_str())
    } else {
        (format!("from {peer} to this box"), " -R", "this box")
    };
    (
        format!(": TCP gets through, but {packets}{port} are lost on the way"),
        format!(
            "compare UDP without the tunnel {way} (`iperf3 -s` on {peer}, here `iperf3 -c {}{back} -u -b {mbit}M -l {size}`): if that is lost too, a VPN or a policer on the way limits UDP; `wanderlan perf` on {receiver} during a test says whether it drops them itself",
            test.address
        ),
    )
}

/// The congestion control a TCP run sent with (none named where a peer of
/// an older version sent).
fn congestion_of(run: &wanderlan_core::api::SpeedRun) -> &str {
    run.congestion
        .as_deref()
        .unwrap_or("one not named (a peer of an older version)")
}

/// The hint where TCP is much slower one way (`slower` percent) and the
/// two ways sent with different congestion controls: that may make the
/// difference, not the uplink alone. The text and the fix.
fn other_congestion(
    way: &str,
    slower: u64,
    slow: &wanderlan_core::api::SpeedRun,
    fast: &wanderlan_core::api::SpeedRun,
) -> (String, String) {
    (
        format!(
            "{way} is {slower} % slower over TCP, which sent with {} that way and with {} the other: the congestion control may make the difference, not the uplink alone",
            congestion_of(slow),
            congestion_of(fast)
        ),
        "the same on both boxes (`wanderlan settings tcp-congestion`; a peer of an older version sends with its own), then test again".into(),
    )
}

/// The test before next to this one: the tunnel with frames that fit and
/// TCP, each way.
fn comparison(
    test: &wanderlan_core::api::Speedtest,
    before: &wanderlan_core::api::PreviousSpeedtest,
) -> Vec<String> {
    let peer = &test.peer;
    let age =
        wanderlan_core::times::format_duration(std::time::Duration::from_secs(before.age_secs));
    let mut out = vec![format!("Before ({age} ago):")];
    let mut transport_moved = false;
    // TCP sent with another congestion control (the setting, a peer of a
    // newer version): its change says little of the transport.
    let mut congestion = Vec::new();
    for (tunnel, label) in [(Some(false), "tunnel"), (None, "TCP")] {
        for up in [true, false] {
            let way = if up {
                format!("here → {peer}")
            } else {
                format!("{peer} → here")
            };
            let (Some(old), Some(new)) = (
                speed_run(&before.test, up, tunnel),
                speed_run(test, up, tunnel),
            ) else {
                continue;
            };
            let other = tunnel.is_none() && old.congestion != new.congestion;
            if other {
                congestion.push(format!(
                    "  TCP {way} sent with {} now and with {} before: the congestion control changed, not necessarily the transport.",
                    congestion_of(new),
                    congestion_of(old)
                ));
            }
            let (old, new) = (old.bits_per_second, new.bits_per_second);
            let change = i128::from(new) * 100 / i128::from(old.max(1)) - 100;
            if tunnel.is_none() && !other && change.abs() > 15 {
                transport_moved = true;
            }
            out.push(format!(
                "  {label:<6} {way:<22} {} → {} ({change:+} %)",
                format_rate(old),
                format_rate(new)
            ));
        }
    }
    out.extend(congestion);
    if transport_moved {
        out.push(
            "  The transport itself measured differently (TCP): compare the tunnel with care."
                .into(),
        );
    }
    out
}

/// The table of a speed test and what it measured.
fn table_lines(test: &wanderlan_core::api::Speedtest) -> Vec<String> {
    use wanderlan_core::api::SpeedRun;
    let mut out = Vec::new();
    let peer = &test.peer;
    out.push(format!(
        "Speed test with \"{peer}\" ({}), {} s per measurement:",
        test.address, test.seconds
    ));
    let cell = |run: Option<&SpeedRun>| -> String {
        let Some(run) = run else {
            return String::new();
        };
        if let Some(error) = &run.error {
            return format!("failed: {error}");
        }
        let mut text = format_rate(run.bits_per_second);
        if let (Some(sent), Some(arrived)) = (run.sent, run.arrived)
            && sent > 0
        {
            let lost = sent.saturating_sub(arrived) * 1000 / sent;
            if lost == 0 {
                // All arrived: the sender was the limit, not the way.
                text = format!("≥ {text}");
            } else {
                text.push_str(&format!(", {}.{} % lost", lost / 10, lost % 10));
            }
        }
        if let Some(congestion) = &run.congestion {
            text.push_str(&format!(" with {congestion}"));
        }
        if let Some((core, share)) = run.busiest_core {
            text.push_str(&format!(" (core {core}: {share} %)"));
        }
        text
    };
    let mut rows: Vec<Option<u16>> = Vec::new();
    for run in &test.runs {
        if !rows.contains(&run.frame) {
            rows.push(run.frame);
        }
    }
    let up_head = format!("here → {peer}");
    let down_head = format!("{peer} → here");
    out.push(format!("  {:<22} {:<42} {down_head}", "", up_head));
    for frame in rows {
        let label = frame.map_or_else(
            || "TCP (transport)".to_string(),
            |f| format!("tunnel, {f} B frames"),
        );
        let find = |up: bool| test.runs.iter().find(|r| r.frame == frame && r.up == up);
        out.push(format!(
            "  {label:<22} {:<42} {}",
            cell(find(true)),
            cell(find(false))
        ));
    }
    if let Some(pmtu) = test.pmtu
        && pmtu < encap_of(test).probe_max()
    {
        out.push(format!(
            "Path MTU {pmtu}: full frames are split in two outside; the smaller frames fit."
        ));
    }
    let mut legend = "Frames speed up while they arrive: what arrives per second is what the way takes (\"lost\": what it could not take; ≥: all arrived, the sender was the limit). Core: the busiest core of the receiver and its share of network work.".to_string();
    // (Not from a peer of an older version.)
    if let Some(congestion) = test.runs.iter().find_map(|r| r.congestion.as_ref()) {
        legend.push_str(&format!(
            " \"with {congestion}\": the congestion control of the sending box's TCP; the devices behind the boxes use their own."
        ));
    }
    out.push(legend);
    out
}

/// Formats a bit rate.
pub fn rate(bps: u64) -> String {
    format!("{}bit/s", crate::tui::format::rate(bps))
}

#[cfg(test)]
mod tests {
    use wanderlan_core::api::{SpeedRun, Speedtest};

    use super::*;

    fn run(frame: Option<u16>, up: bool, mbit: u64, lost: u64, core: Option<u32>) -> SpeedRun {
        SpeedRun {
            frame,
            up,
            bits_per_second: mbit * 1_000_000,
            sent: frame.map(|_| 1000),
            arrived: frame.map(|_| 1000 - lost * 10),
            sender_limited: false,
            busiest_core: core.map(|share| (3, share)),
            congestion: None,
            error: None,
        }
    }

    fn test(runs: Vec<SpeedRun>) -> Speedtest {
        Speedtest {
            peer: "office".into(),
            address: "10.8.0.2".into(),
            seconds: 5,
            pmtu: None,
            encrypted: false,
            mode: None,
            between_servers: false,
            port: None,
            runs,
        }
    }

    #[test]
    fn the_verdict_names_what_limits() {
        use wanderlan_core::config::TunnelMode;
        // Here → office: the tunnel far below TCP with losses (a try with
        // nat, where it may run direct); back: a core of this box at its
        // limit.
        let lossy = test(vec![
            run(None, true, 900, 0, None),
            run(None, false, 880, 0, None),
            run(Some(1400), true, 60, 5, Some(20)),
            run(Some(1400), false, 590, 1, Some(97)),
        ]);
        let lines = speedtest_verdict(&lossy);
        assert!(
            lines[0].starts_with("PROBLEM here → office: the tunnel carries 6 %"),
            "{lines:#?}"
        );
        assert!(
            lines[1].starts_with("        → if it runs direct")
                && lines[1].contains("tunnel-mode office nat"),
            "{lines:#?}"
        );
        assert!(
            lines[2].starts_with("PROBLEM office → here: core 3 of this box"),
            "{lines:#?}"
        );
        let direct = Speedtest {
            mode: Some(TunnelMode::Direct),
            port: Some(51822),
            ..lossy.clone()
        };
        assert!(
            speedtest_verdict(&direct)[1].starts_with("        → it runs direct (a flow"),
            "{direct:#?}"
        );
        // One flow already: inside WireGuard (whatever its mode), or plain
        // through NAT. TCP gets through, their UDP packets are lost.
        let wireguard = Speedtest {
            encrypted: true,
            port: Some(51823),
            pmtu: Some(1438),
            ..lossy.clone()
        };
        let lines = speedtest_verdict(&wireguard);
        assert_eq!(
            lines[..2],
            [
                "PROBLEM here → office: the tunnel carries 6 % of TCP and loses frames: TCP gets through, but WireGuard's UDP packets (to port 51823 of office) are lost on the way",
                "        → compare UDP without the tunnel from this box to office (`iperf3 -s` on office, here `iperf3 -c 10.8.0.2 -u -b 900M -l 1410`): if that is lost too, a VPN or a policer on the way limits UDP; `wanderlan perf` on office during a test says whether it drops them itself",
            ],
        );
        // Back they come from the peer's port, and the peer sends: `-R`
        // from here (the second test over the internet, through a VPN).
        let back = Speedtest {
            encrypted: true,
            port: Some(51823),
            pmtu: Some(1438),
            ..test(vec![
                run(None, true, 122, 0, None),
                run(None, false, 79, 0, None),
                run(Some(1340), true, 212, 13, None),
                run(Some(1340), false, 6, 85, None),
            ])
        };
        let lines = speedtest_verdict(&back);
        assert_eq!(
            lines[1..3],
            [
                "PROBLEM office → here: the tunnel carries 7 % of TCP and loses frames: TCP gets through, but WireGuard's UDP packets (from port 51823 of office) are lost on the way",
                "        → compare UDP without the tunnel from office to this box (`iperf3 -s` on office, here `iperf3 -c 10.8.0.2 -R -u -b 79M -l 1410`): if that is lost too, a VPN or a policer on the way limits UDP; `wanderlan perf` on this box during a test says whether it drops them itself",
            ],
            "{lines:#?}"
        );
        let nat = Speedtest {
            mode: Some(TunnelMode::Nat),
            port: Some(51822),
            ..lossy
        };
        let lines = speedtest_verdict(&nat);
        assert!(
            lines[0].ends_with(
                "the tunnel's UDP packets (to port 51822 of office) are lost on the way"
            ) && lines[1].contains("-l 1472"),
            "{lines:#?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("tunnel-mode")),
            "{lines:#?}"
        );
        // Between servers each end sets how it sends: here through NAT (one
        // flow); back as set at office, which this box does not know.
        let servers = Speedtest {
            mode: Some(TunnelMode::Nat),
            between_servers: true,
            port: Some(51822),
            ..test(vec![
                run(None, true, 900, 0, None),
                run(None, false, 900, 0, None),
                run(Some(1400), true, 60, 5, None),
                run(Some(1400), false, 60, 5, None),
            ])
        };
        let lines = speedtest_verdict(&servers);
        assert!(
            lines[0].ends_with(
                "the tunnel's UDP packets (to port 51822 of office) are lost on the way"
            ),
            "{lines:#?}"
        );
        assert_eq!(
            lines[3],
            "        → if office sends direct (a flow per inner connection, each one way; between servers each end sets how it sends): compare with `wanderlan settings tunnel-mode <this site> nat` on office (it sends from its tunnel port then, one flow), then test again (auto sets it back)"
        );
        // Far more than one TCP connection reached (a long round trip): not
        // the tunnel.
        let lines = speedtest_verdict(&test(vec![
            run(None, true, 82, 0, None),
            run(None, false, 56, 0, None),
            run(Some(1404), true, 226, 30, None),
            run(Some(1404), false, 101, 55, None),
        ]));
        assert_eq!(
            lines[0],
            "ok      here → office: the tunnel carries 226.0 Mbit/s, more than one TCP connection reached (82.0 Mbit/s, 275 %): the tunnel is not the limit; one TCP connection does not fill this way, after each loss it grows back only slowly, round trip by round trip",
        );
        assert!(
            lines[1].starts_with("ok      office → here: the tunnel carries 101.0 Mbit/s"),
            "{lines:#?}"
        );
        // As much as TCP: the transport is the limit; an asymmetric uplink.
        let lines = speedtest_verdict(&test(vec![
            run(None, true, 900, 0, None),
            run(None, false, 300, 0, None),
            run(Some(1400), true, 860, 1, None),
            run(Some(1400), false, 290, 1, None),
        ]));
        assert!(lines[0].starts_with("ok      here → office"), "{lines:#?}");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("office → here is 67 % slower already over TCP")),
            "{lines:#?}"
        );
    }

    #[test]
    fn the_path_mtu_counts_by_the_family_of_the_tunnel() {
        let split = |address: &str, encrypted: bool, pmtu: u16| {
            let mut t = test(vec![run(None, true, 900, 0, None)]);
            t.address = address.into();
            t.encrypted = encrypted;
            t.pmtu = Some(pmtu);
            table_lines(&t).iter().any(|l| l.starts_with("Path MTU"))
        };
        // A full frame takes 1554 bytes over IPv4, 1574 over IPv6, 1614
        // and 1634 through WireGuard.
        assert!(!split("10.8.0.2", false, 1554));
        assert!(split("10.8.0.2", false, 1553));
        assert!(split("2001:db8::2", false, 1560));
        assert!(!split("2001:db8::2", false, 1574));
        assert!(split("10.8.0.2", true, 1613));
        assert!(!split("10.8.0.2", true, 1614));
        assert!(split("2001:db8::2", true, 1633));
    }

    #[test]
    fn tcp_sent_with_different_congestion_controls_is_not_blamed_on_the_uplink() {
        let tcp = |up: bool, mbit: u64, congestion: Option<&str>| SpeedRun {
            congestion: congestion.map(str::to_string),
            ..run(None, up, mbit, 0, None)
        };
        // A peer of an older version names none.
        let t = test(vec![tcp(true, 200, Some("bbr")), tcp(false, 40, None)]);
        assert_eq!(
            speedtest_verdict(&t)[0],
            "hint    office → here is 80 % slower over TCP, which sent with one not named (a peer of an older version) that way and with bbr the other: the congestion control may make the difference, not the uplink alone"
        );
        let table = table_lines(&t);
        assert!(table[2].contains("with bbr"), "{table:#?}");
        assert!(
            table[3].ends_with("the congestion control of the sending box's TCP; the devices behind the boxes use their own."),
            "{table:#?}"
        );
        // Before, this box sent with cubic: TCP's change is that of the
        // congestion control.
        let before = wanderlan_core::api::PreviousSpeedtest {
            age_secs: 60,
            test: test(vec![tcp(true, 40, Some("cubic")), tcp(false, 40, None)]),
        };
        let lines = comparison(&t, &before);
        assert!(
            lines.contains(&"  TCP here → office sent with bbr now and with cubic before: the congestion control changed, not necessarily the transport.".to_string()),
            "{lines:#?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("The transport itself")),
            "{lines:#?}"
        );
        // A tunnel above one TCP connection of BBR: no window that grows
        // back after each loss.
        let lines = speedtest_verdict(&test(vec![
            tcp(true, 82, Some("bbr")),
            run(Some(1404), true, 226, 30, None),
        ]));
        assert_eq!(
            lines,
            [
                "ok      here → office: the tunnel carries 226.0 Mbit/s, more than one TCP connection reached (82.0 Mbit/s, 275 %): the tunnel is not the limit; one TCP connection with bbr does not fill this way"
            ]
        );
    }
}
