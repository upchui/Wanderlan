//! The command line of `wanderland`. Also read by the manual of wanderlan
//! (`crates/wanderlan/src/cli/manual.rs` includes this file), so it needs
//! nothing but clap and wanderlan-core.

use std::path::PathBuf;

use clap::Parser;

/// Command line of the daemon.
#[derive(Debug, Parser)]
#[command(name = "wanderland", version = wanderlan_core::version_line(), about)]
pub struct Args {
    /// Directory containing network.toml and local.toml.
    #[arg(long, default_value = "/etc/wanderlan")]
    pub config_dir: PathBuf,
    /// Directory for state (confirmed copies of the configuration).
    #[arg(long, default_value = "/var/lib/wanderlan")]
    pub state_dir: PathBuf,
    /// Socket of the API.
    #[arg(long, env = wanderlan_core::api::SOCKET_ENV, default_value = wanderlan_core::api::SOCKET_PATH)]
    pub socket: PathBuf,
    /// Seconds between periodic reconciliations.
    #[arg(long, default_value_t = 30)]
    pub reconcile_interval: u64,
    /// Run in this terminal. Without it, a start from an interactive shell
    /// only prints a hint: the daemon normally runs as a systemd service.
    #[arg(long)]
    pub foreground: bool,
    /// Remove everything a daemon left behind (bridges, tunnels, BPF
    /// programs, rules) and exit. systemd runs it after every end of the
    /// service; refused while a daemon runs.
    #[arg(long)]
    pub cleanup: bool,
    /// The next start may come soon (the systemd unit says so): what this
    /// stop or cleanup takes away drops the packets of the connections of
    /// the local breakouts for a while (setting `breakout_keep`, a minute at
    /// most), so that they outlive a restart. `--end-pause` removes that
    /// once it is over.
    #[arg(long)]
    pub keep_connections: bool,
    /// Wait until the pause of a restart is over, remove what is left of it
    /// and exit (the unit wanderland-pause runs it).
    #[arg(long)]
    pub end_pause: bool,
}
