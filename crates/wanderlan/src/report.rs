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

/// The result of `wanderlan speedtest` as lines (also the terminal UI's).
pub fn speedtest_lines(test: &wanderlan_core::api::Speedtest) -> Vec<String> {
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
        && pmtu < wanderlan_core::mtu::PROBE_MAX
    {
        out.push(format!(
            "Path MTU {pmtu}: full frames are split in two outside; the smaller frames fit."
        ));
    }
    out.push(
        "Frames are sent as fast as the sender can: what arrives per second is what the way takes (\"lost\": what it could not take; ≥: all arrived, the sender was the limit). Core: the busiest core of the receiver and its share of network work.".into(),
    );
    out
}

/// Formats a bit rate.
pub fn rate(bps: u64) -> String {
    format!("{}bit/s", crate::tui::format::rate(bps))
}
