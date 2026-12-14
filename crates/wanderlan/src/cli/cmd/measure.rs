//! Measurements: `wanderlan perf`, `tune` and `speedtest`.

use std::path::Path;
use std::process::ExitCode;

use anyhow::Result;
use wanderlan_core::api::Request;

use crate::cli::connect;
use crate::report::{format_rate, perf_lines, speedtest_lines};

/// `wanderlan perf`.
pub(crate) async fn perf(socket: &Path, seconds: u32, json: bool) -> Result<ExitCode> {
    use wanderlan_core::api::{Perf, PerfParams};
    let client = connect(socket).await?;
    if !json {
        println!("Watching for {seconds} s …");
    }
    let perf: Perf = client
        .call(Request::Perf(PerfParams {
            seconds: Some(seconds),
        }))
        .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&perf)?);
        return Ok(ExitCode::SUCCESS);
    }
    for line in perf_lines(&perf) {
        println!("{line}");
    }
    Ok(ExitCode::SUCCESS)
}

/// `wanderlan tune <site>`.
pub(crate) async fn tune(socket: &Path, site: &str, json: bool) -> Result<ExitCode> {
    use wanderlan_core::api::{Tune, TuneParams, TuneSide};
    let client = connect(socket).await?;
    if !json {
        println!(
            "Measuring with RPS off and on, both ways, and on without the IRQ cores where a card has interrupts of its own (about 30-45 s; with rps-tunnel auto as long again) …"
        );
    }
    let tune: Tune = client
        .call(Request::Tune(TuneParams {
            site: site.to_string(),
            detach: false,
        }))
        .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&tune)?);
        return Ok(ExitCode::SUCCESS);
    }
    let line = |who: &str, side: &TuneSide| {
        let nic = side.nic.as_deref().unwrap_or("?");
        let mut measured = format!(
            "received with RPS off {}, on {}",
            format_rate(side.off_bps),
            format_rate(side.on_bps)
        );
        if let Some(bps) = side.noirq_bps {
            measured.push_str(&format!(", on without IRQ cores {}", format_rate(bps)));
        }
        match (side.rps, &side.why_not) {
            // Not measured (only the tunnel interfaces were).
            (None, Some(why)) if side.off_bps == 0 && side.on_bps == 0 => {
                println!("  {who:<12} {nic}: unchanged, {why}");
            }
            // (With a reason: kept from before, the calibration did not
            // decide.)
            (Some(on), why) => println!(
                "  {who:<12} {nic}: RPS {}{} ({measured})",
                match (on, side.noirq) {
                    (true, true) => "on without IRQ cores",
                    (true, false) => "on",
                    (false, _) => "off",
                },
                why.as_deref()
                    .map_or_else(String::new, |w| format!(" as before, {w}"))
            ),
            (None, why) => println!(
                "  {who:<12} {nic}: unchanged{} ({measured})",
                why.as_deref()
                    .map_or_else(String::new, |w| format!(", {w}"))
            ),
        }
    };
    println!("Receive work calibrated with \"{}\":", tune.peer);
    line("here", &tune.here);
    line(&tune.peer, &tune.there);
    if let (Some(here), Some(there)) = (&tune.here_tunnel, &tune.there_tunnel) {
        println!("The tunnel interfaces (after unpacking), on top of that:");
        line("here", here);
        line(&tune.peer, there);
    }
    println!(
        "RPS stays on only where it received at least 10 % more than without; on without the IRQ cores (the cores that take the card's interrupts) only where that received 10 % more again."
    );
    Ok(ExitCode::SUCCESS)
}

/// `wanderlan speedtest <site>`.
pub(crate) async fn speedtest(
    socket: &Path,
    site: &str,
    seconds: u32,
    json: bool,
) -> Result<ExitCode> {
    use wanderlan_core::api::{SpeedtestParams, SpeedtestResult};
    let client = connect(socket).await?;
    if !json {
        println!("Measuring for about {} s …", seconds * 6 + 5);
    }
    let test: SpeedtestResult = client
        .call(Request::Speedtest(SpeedtestParams {
            site: site.to_string(),
            seconds: Some(seconds),
        }))
        .await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&test)?);
        return Ok(ExitCode::SUCCESS);
    }
    for line in speedtest_lines(&test) {
        println!("{line}");
    }
    Ok(ExitCode::SUCCESS)
}
