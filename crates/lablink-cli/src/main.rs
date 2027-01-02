//! `lablink`: command-line client for `lablinkd`.
//!
//! The CLI never discovers anything itself: every command asks the daemon,
//! which owns network state. Output is deterministic; every command that
//! returns data supports `--json`. Exit codes are documented in
//! `docs/AUTOMATION.md` and defined in `lablink_core::exit`.

mod complete;
mod guard;
mod output;
mod ros_cmds;
mod ros_env;
mod scp_cmds;
mod setup_cmds;
mod update;

use clap::{Parser, Subcommand, ValueEnum};
use lablink_core::client::{Client, ClientError};
use lablink_core::exit;
use lablink_core::model::*;
use lablink_core::protocol::{DeviceChanges, ErrorCode, Request};
use lablink_core::ssh::{build_args, push_remote_command, Mode, OutputMode, Target};
use serde_json::json;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "lablink", version, about = "LabLink: find lab machines and robots and SSH to them by name", long_about = None, after_help = "Run lablink without a subcommand to open the desktop app. lablink-gui also opens it directly.")]
struct Cli {
    /// Daemon socket [default: $LABLINK_SOCKET, else $XDG_RUNTIME_DIR/lablink/lablinkd.sock]
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Interactive GUI onboarding helper. Passwords go directly to OpenSSH.
    #[command(hide = true)]
    OnboardSsh {
        #[arg(long)]
        session: PathBuf,
    },
    /// Health of the devices at your current site, or of one device
    /// (`name` or `site/name`; the exit code reflects that device's color).
    Status {
        device: Option<String>,
        /// Only this site's devices.
        #[arg(long, conflicts_with = "all")]
        site: Option<String>,
        /// Every site's devices (AWAY sites are shown, never as failures).
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Full identity and health detail for the devices at your current site.
    Devices {
        /// Only this site's devices.
        #[arg(long, conflicts_with = "all")]
        site: Option<String>,
        /// Every site's devices.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Every site and whether you are there (ACTIVE, AWAY or UNKNOWN).
    Sites {
        #[arg(long)]
        json: bool,
    },
    /// Every configured tailnet (or one) with all its machines: address,
    /// online, SSH, identity, last seen. Exit 10 when one is not connected.
    Tailnets {
        /// Tailnet id.
        id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// The site you are at, the evidence for it, and site actions.
    Site {
        #[command(subcommand)]
        action: Option<SiteAction>,
        #[arg(long)]
        json: bool,
    },
    /// Full identity and health detail for one device.
    Inspect {
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// Run staged discovery now and show the result.
    Discover {
        /// Deliberately scan one additional CIDR once (private, IPv4, <= /22 by default,
        /// and directly attached). Never added to the allowlist.
        #[arg(long, value_name = "CIDR")]
        scan_cidr: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Hosts seen on the network that are not tracked devices.
    Discovered {
        #[arg(long)]
        json: bool,
    },
    /// Connection history (state transitions only).
    History {
        device: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long)]
        json: bool,
    },
    /// Print a device's current IP (e.g. `scp f user@$(lablink resolve jetson-a):`).
    /// Only for a device whose host key LabLink verified at that address:
    /// scp/rsync use the address without LabLink's pinned identity.
    Resolve {
        device: String,
        #[arg(long)]
        json: bool,
        /// Print the address even if its identity is not verified or the
        /// device's site is AWAY.
        #[arg(long)]
        force: bool,
    },
    /// Open an interactive SSH session with the system OpenSSH client.
    Ssh {
        device: String,
        /// Login name (default: the one that last authenticated, else the first configured).
        #[arg(long, short = 'l')]
        user: Option<String>,
        /// Try even if the device is currently offline.
        #[arg(long)]
        force: bool,
        /// Connect although LabLink has not pinned the device's host key:
        /// OpenSSH's own known_hosts policy (and prompt) decides.
        #[arg(long)]
        unpinned: bool,
        /// Do not print the connection line.
        #[arg(long, short)]
        quiet: bool,
        /// One ssh option for the local ssh, placed before the host (repeatable),
        /// with its value attached: `--ssh-opt=-N --ssh-opt=-L8765:127.0.0.1:8765
        /// --ssh-opt=-oExitOnForwardFailure=yes`. LabLink's host-key options
        /// still come first and cannot be weakened.
        #[arg(long = "ssh-opt", value_name = "OPT", allow_hyphen_values = true)]
        ssh_opts: Vec<String>,
        /// Remote command, after `--`: `lablink ssh DEV -- ls -la`. One word is
        /// a command line, several words are quoted one by one. Never read as
        /// ssh options, not even words that start with `-`: use `--ssh-opt` or
        /// `~/.ssh/config` for those.
        #[arg(last = true)]
        ssh_args: Vec<String>,
    },
    /// Run one command on a device; the remote exit code is preserved.
    Exec {
        device: String,
        /// Command line, interpreted by the remote login shell. Input piped
        /// into `lablink exec` (stdin not a terminal) reaches the command.
        command: String,
        #[arg(long, short = 'l')]
        user: Option<String>,
        /// Kill the command after this many seconds (exit 124).
        #[arg(long, default_value_t = 60)]
        timeout: u64,
        /// Capture output and print a JSON result.
        #[arg(long)]
        json: bool,
        /// Allow password/passphrase prompts on this terminal (disables BatchMode).
        #[arg(long)]
        interactive_auth: bool,
        /// Never pass stdin to the command (as `ssh -n`), e.g. inside a
        /// `while read` loop.
        #[arg(long, short = 'n')]
        no_stdin: bool,
        /// Try even if the device is currently offline.
        #[arg(long)]
        force: bool,
        /// Run although LabLink has not pinned the device's host key:
        /// OpenSSH's own known_hosts policy decides.
        #[arg(long)]
        unpinned: bool,
    },
    /// Copy files to or from a device with the system scp, through the same
    /// address and pinned host key as `lablink ssh` (e.g. `lablink scp -r
    /// ./bags jetson:~/data/`, `lablink scp jetson:~/log.txt .`)
    Scp {
        /// Sources, then the destination. The device side is `device:path`
        /// (`user@device:path`, `site/name:path`); a local file with a colon is `./a:b`.
        #[arg(required = true, num_args = 2.., value_name = "PATH")]
        paths: Vec<String>,
        /// Login name, as in `lablink ssh` (default: the one that last
        /// authenticated, else the first configured). The bandwidth limit is --limit.
        #[arg(long, short = 'l')]
        user: Option<String>,
        /// Copy folders and their contents.
        #[arg(long, short)]
        recursive: bool,
        /// Keep modification times and modes.
        #[arg(long, short)]
        preserve: bool,
        /// Compress in transit.
        #[arg(long, short = 'C')]
        compress: bool,
        /// Bandwidth limit in Kbit/s.
        #[arg(long, value_name = "KBIT")]
        limit: Option<std::num::NonZeroU32>,
        /// Use the original scp protocol instead of SFTP, for devices without an
        /// SFTP server (remote paths are then expanded by the remote shell).
        #[arg(long)]
        legacy: bool,
        /// Do not print the connection line.
        #[arg(long, short)]
        quiet: bool,
        /// Try even if the device is currently offline or its site is AWAY.
        #[arg(long)]
        force: bool,
    },
    /// Pin a device's current SSH host key after you have verified it.
    Trust {
        device: String,
        /// Pin without asking whatever the device presents now (trust on
        /// first use). Prefer --fingerprint.
        #[arg(long)]
        yes: bool,
        /// Pin exactly this key, verified on the device itself (`SHA256:...`;
        /// repeat for more keys). Nothing is pinned unless the device presents it.
        #[arg(long = "fingerprint", value_name = "SHA256:...")]
        fingerprints: Vec<String>,
        /// Replace existing pins (required after a legitimate reinstall).
        #[arg(long)]
        replace: bool,
        #[arg(long)]
        json: bool,
    },
    /// Forget a device's pinned keys, addresses and runtime settings. An
    /// adopted device is removed; a configured one starts over unpinned.
    Forget {
        device: String,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Stop tracking a device: an adopted device is deleted, a configured one
    /// is deleted from config.yaml (with a backup) and the daemon restarted.
    /// Nothing on the device itself is changed. Use `forget` to only reset trust.
    Remove {
        device: String,
        /// Do not ask for confirmation.
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// Change runtime settings for a device (stored in the cache, not the config file).
    Set {
        device: String,
        /// Display label; empty string clears.
        #[arg(long)]
        label: Option<String>,
        /// SSH login name; empty string clears.
        #[arg(long)]
        user: Option<String>,
        /// on|off
        #[arg(long, value_parser = parse_on_off)]
        monitoring: Option<bool>,
        #[arg(long)]
        notes: Option<String>,
        /// generic_linux, jetson, gpu_workstation, ros2_host, network_only, or none.
        #[arg(long, value_parser = parse_profile_or_none)]
        profile: Option<String>,
        /// on|off: whether LabLink uses SSH on this device (adopted devices only).
        #[arg(long, value_parser = parse_on_off)]
        ssh: Option<bool>,
        /// Re-run the SSH login check now.
        #[arg(long, hide = true)]
        recheck: bool,
        #[arg(long)]
        json: bool,
    },
    /// Start tracking a discovered host under a logical name (never pins its host key).
    Adopt {
        ip: String,
        name: String,
        /// Display label.
        #[arg(long)]
        label: Option<String>,
        /// SSH login name.
        #[arg(long)]
        user: Option<String>,
        /// generic_linux, jetson, gpu_workstation, ros2_host or network_only.
        #[arg(long, value_parser = parse_profile)]
        profile: Option<String>,
        /// The host has no SSH server LabLink should use (robots, PLCs, switches).
        #[arg(long)]
        no_ssh: bool,
        /// Site the device belongs to [default: the site of its network, else the active site]
        #[arg(long)]
        site: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Daemon resource usage and activity counters.
    Metrics {
        #[arg(long)]
        json: bool,
    },
    /// Check that the daemon is running.
    Ping {
        #[arg(long)]
        json: bool,
    },
    /// Read-only health checks (SSH, GPU, disk, ROS 2, DDS, reachability) of lab machines.
    /// Exit 0 when every device is GREEN, else 10 (yellow), 12 (gray) or 11 (red).
    /// Expected-off (`availability: on_demand`) devices never count.
    /// Devices of AWAY sites never count as failures.
    Doctor {
        /// Devices to check (`name` or `site/name`) [default: the current site's devices
        /// with checks or a profile, else all its monitored devices]
        devices: Vec<String>,
        /// Check this site's devices.
        #[arg(long, conflicts_with = "all")]
        site: Option<String>,
        /// Check every site's devices.
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
        /// Overall time limit per device, in seconds.
        #[arg(long, default_value_t = 25)]
        timeout: u64,
        /// Treat this `availability: on_demand` device as one that must be up now: it is
        /// RED if down instead of "asleep/off (expected)" (repeatable)
        #[arg(long = "expect", value_name = "DEVICE")]
        expect: Vec<String>,
        /// Config file holding the `checks:` and `availability` settings [default: $XDG_CONFIG_HOME/lablink/config.yaml]
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Connect ROS 2 between this computer and a robot: diagnose, repair and
    /// verify with real messages. Optional; this computer needs no ROS installation.
    Ros {
        #[command(subcommand)]
        action: ros_cmds::RosAction,
    },
    /// Validate a configuration file.
    CheckConfig {
        /// [default: $XDG_CONFIG_HOME/lablink/config.yaml]
        path: Option<PathBuf>,
    },
    /// First-run setup: name your site, choose networks, write the config, start the
    /// service, install completion. Run it again with --force at another site to add that site.
    Init {
        /// Name of the place you are setting up (e.g. "Robotics Lab").
        #[arg(long, value_name = "NAME")]
        site: Option<String>,
        /// Allow a network for passive monitoring (CIDR or NAME=CIDR); repeatable.
        #[arg(long = "network", value_name = "CIDR")]
        networks: Vec<String>,
        /// Allow a network and active scanning on it (private, at most /22); repeatable.
        #[arg(long = "scan", value_name = "CIDR")]
        scan: Vec<String>,
        /// Ask nothing; use only the options given (no networks unless --network/--scan).
        #[arg(long, short = 'y')]
        yes: bool,
        /// Do not install or start the systemd user service.
        #[arg(long)]
        no_service: bool,
        /// Do not install bash completion.
        #[arg(long)]
        no_completions: bool,
        /// Replace an existing configuration (the old file is kept as a backup).
        #[arg(long)]
        force: bool,
        /// [default: $XDG_CONFIG_HOME/lablink/config.yaml]
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Version of this CLI and of the running daemon. `--require RANGE` exits 7 when this CLI's version is outside RANGE
    Version {
        #[arg(long)]
        json: bool,
        /// Exit 0 only if this CLI's version is in RANGE (comma-separated comparators, all must hold, e.g. ">=0.4.3,<0.4.4"); otherwise exit 7 (refused by policy).
        #[arg(long, value_name = "RANGE")]
        require: Option<String>,
    },
    #[cfg_attr(
        target_os = "macos",
        command(
            about = "Update LabLink.app from a .app or .dmg (`--app`), or `--rollback`. `--check` only reports"
        )
    )]
    /// Upgrade to the latest release with the official installer (verifies the checksum, then installs the package with apt). `--check` only reports; exit 10 when a newer release is available
    Update {
        /// Only report whether a newer release exists; change nothing.
        #[arg(long)]
        check: bool,
        /// Move an older per-user installation (tarball, source build) aside into a restorable backup.
        #[arg(long, conflicts_with = "check")]
        migrate: bool,
        /// Hold this machine at the installed version: `lablink update` (and the official installer) refuse with exit 7 until `--unhold`. `--check` still reports.
        #[arg(long, conflicts_with_all = ["check", "migrate", "unhold"])]
        hold: bool,
        /// Why the machine is held (shown whenever an update is refused).
        #[arg(long, requires = "hold", value_name = "TEXT")]
        reason: Option<String>,
        /// Remove the update hold.
        #[arg(long, conflicts_with_all = ["check", "migrate"])]
        unhold: bool,
        /// Run this local installer script instead of downloading it (testing).
        #[arg(long, hide = true)]
        installer: Option<PathBuf>,
        /// Install this LabLink.app or .dmg over the installed app.
        #[cfg(target_os = "macos")]
        #[arg(long, value_name = "PATH", conflicts_with_all = ["check", "migrate", "hold", "unhold", "rollback"])]
        app: Option<PathBuf>,
        /// Put back the app the last update replaced.
        #[cfg(target_os = "macos")]
        #[arg(long, conflicts_with_all = ["check", "migrate", "hold", "unhold"])]
        rollback: bool,
        /// The disk image's checksum [default: from SHA256SUMS beside it]
        #[cfg(target_os = "macos")]
        #[arg(long, value_name = "HEX", requires = "app")]
        sha256: Option<String>,
    },
    /// Install your SSH public key on a device whose host key is pinned (runs ssh-copy-id).
    CopyId {
        device: String,
        #[arg(long, short = 'l')]
        user: Option<String>,
        /// Public key to install [default: ~/.ssh/id_ed25519.pub, id_ecdsa.pub, id_rsa.pub]
        #[arg(long, short = 'i')]
        identity: Option<PathBuf>,
    },
    /// Write a portable copy of the configuration and devices (no keys, passwords or secrets).
    Export {
        /// Write to this file instead of stdout.
        #[arg(long, short = 'o')]
        output: Option<PathBuf>,
        /// Leave pinned host-key fingerprints out.
        #[arg(long)]
        no_fingerprints: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Merge an export into this machine's configuration (shows the changes first).
    Import {
        file: PathBuf,
        /// Also pin the host keys listed in the file (only for files you made yourself).
        #[arg(long)]
        trust_pins: bool,
        /// Also take service-check commands (shell commands run on devices) from the file.
        #[arg(long)]
        allow_commands: bool,
        /// Replace existing entries with the same name, and the daemon settings.
        #[arg(long)]
        replace: bool,
        /// Apply without asking.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Show what would change and write nothing.
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Create a sanitized diagnostic archive for bug reports.
    SupportBundle {
        /// Directory for the archive [default: current directory]
        #[arg(long, short = 'o')]
        output_dir: Option<PathBuf>,
        /// Skip the read-only doctor run.
        #[arg(long)]
        no_doctor: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Install lablinkd as a systemd user service (runs as you, no root).
    #[cfg_attr(
        target_os = "macos",
        command(about = "Install lablinkd as a launchd agent (runs as you, no root).")
    )]
    InstallService {
        /// Print the unit file instead of installing it.
        #[arg(long)]
        print: bool,
        /// Write the unit but do not enable/start it.
        #[arg(long)]
        no_enable: bool,
        /// With --print: the daemon path to put in the unit (packaging).
        #[arg(long, hide = true)]
        daemon_path: Option<PathBuf>,
    },
    /// Stop, disable and remove the systemd user service.
    #[cfg_attr(
        target_os = "macos",
        command(about = "Stop and remove the launchd agent.")
    )]
    UninstallService,
    /// Put this app's lablink on PATH with a link (no sudo; never overwrites).
    #[cfg(target_os = "macos")]
    InstallCli {
        /// Directory for the link [default: ~/.local/bin]
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Remove the link made by install-cli.
    #[cfg(target_os = "macos")]
    UninstallCli {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Remove LabLink.app, its agent, CLI link, completions and logs.
    #[cfg(target_os = "macos")]
    Uninstall {
        /// Also delete the configuration and state (pins); never ~/.ssh.
        #[arg(long)]
        purge: bool,
    },
    /// Print the shell completion script to stdout.
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Install shell completion for the current user (no root needed).
    InstallCompletions,
    /// Internal: print completion candidates (used by the completion script).
    #[command(hide = true, name = "__complete")]
    Complete {
        #[arg(long)]
        cword: Option<usize>,
        #[arg(last = true, allow_hyphen_values = true)]
        words: Vec<String>,
    },
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Shell {
    Bash,
}

#[derive(Subcommand, Debug)]
enum SiteAction {
    /// Use this site from now on (manual override), or `auto` to detect it again.
    Use {
        /// Site id, or `auto`.
        site: String,
    },
    /// Create a site for where you are now (records the attached networks'
    /// gateway and Wi-Fi name so LabLink can recognize the place later).
    Add {
        /// Display name, e.g. "Makerspace".
        name: String,
        /// Site id used in `site/device` references [default: derived from the name]
        #[arg(long)]
        id: Option<String>,
        /// Allow a network for passive monitoring (CIDR or NAME=CIDR); repeatable.
        #[arg(long = "network", value_name = "CIDR")]
        networks: Vec<String>,
        /// Allow a network and active scanning on it (private, at most /22); repeatable.
        #[arg(long = "scan", value_name = "CIDR")]
        scan: Vec<String>,
        /// Only use this site when chosen by hand, never by automatic detection.
        #[arg(long)]
        no_auto_detect: bool,
        #[arg(long)]
        config: Option<PathBuf>,
    },
    /// Change a site's display name.
    Rename {
        site: String,
        name: String,
        #[arg(long)]
        config: Option<PathBuf>,
    },
}

fn parse_profile(s: &str) -> Result<String, String> {
    lablink_core::profile::Profile::parse(s)
        .map(|p| p.as_str().to_string())
        .ok_or_else(|| {
            let names: Vec<&str> = lablink_core::profile::Profile::ALL
                .iter()
                .map(|p| p.as_str())
                .collect();
            format!("expected one of: {}", names.join(", "))
        })
}

fn parse_profile_or_none(s: &str) -> Result<String, String> {
    if s == "none" || s.is_empty() {
        Ok(String::new())
    } else {
        parse_profile(s)
    }
}

fn parse_on_off(s: &str) -> Result<bool, String> {
    match s {
        "on" | "true" | "yes" | "1" => Ok(true),
        "off" | "false" | "no" | "0" => Ok(false),
        _ => Err("expected on or off".into()),
    }
}

/// A failure with its exit code.
struct Fail {
    code: i32,
    kind: &'static str,
    message: String,
    /// For an ambiguous device name: what it could mean.
    candidates: Vec<lablink_core::protocol::Candidate>,
}

impl Fail {
    fn new(code: i32, kind: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            kind,
            message: message.into(),
            candidates: Vec::new(),
        }
    }
}

impl From<ClientError> for Fail {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::Unavailable { path, source } => {
                Fail::new(exit::DAEMON_UNAVAILABLE, "daemon_unavailable", {
                    // Why it is down (the service's state and the daemon's
                    // last message) saves a trip to the journal.
                    let why = lablink_setup::service::explain_down(std::path::Path::new(&path));
                    let start = if cfg!(target_os = "macos") {
                        "lablink install-service"
                    } else {
                        "systemctl --user start lablinkd"
                    };
                    format!("lablinkd is not running (socket {path}: {source}); {}. Start it with `{start}` or run `lablinkd`.", why.join("; "))
                })
            }
            ClientError::Protocol(m) => Fail::new(exit::FAILURE, "protocol", m),
            ClientError::Api(a) => {
                let kind = match a.code {
                    ErrorCode::BadRequest => "bad_request",
                    ErrorCode::DeviceNotFound => "device_not_found",
                    ErrorCode::Unreachable => "unreachable",
                    ErrorCode::IdentityMismatch => "identity_mismatch",
                    ErrorCode::Refused => "refused",
                    ErrorCode::Conflict => "conflict",
                    ErrorCode::Busy => "busy",
                    ErrorCode::Internal => "internal",
                    ErrorCode::Ambiguous => "ambiguous",
                };
                let mut f = Fail::new(a.code.exit_code(), kind, a.message);
                f.candidates = a.candidates;
                f
            }
        }
    }
}

type R = Result<i32, Fail>;

fn print_json<T: serde::Serialize>(v: &T) {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_else(|_| "{}".into());
    s.push('\n');
    let _ = std::io::stdout().write_all(s.as_bytes());
}

fn color_exit(c: Color) -> i32 {
    match c {
        Color::Green => exit::OK,
        Color::Yellow => exit::STATUS_YELLOW,
        Color::Red => exit::STATUS_RED,
        Color::Gray => exit::STATUS_GRAY,
    }
}

fn main() {
    // Behave like a normal Unix filter: `lablink status | head` must not panic.
    // SAFETY: restoring the default disposition of SIGPIPE before any I/O.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // Completion must never fail loudly, so it bypasses clap's error output.
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == "__complete")
    {
        complete::entry(
            std::env::args_os()
                .skip(2)
                .map(|a| a.to_string_lossy().into_owned())
                .collect(),
        );
        std::process::exit(0);
    }
    let cli = Cli::parse();
    for v in lablink_core::paths::ignored_relative_settings() {
        eprintln!(
            "lablink: ignoring ${v}: it is not an absolute path; the default location is used"
        );
    }
    let Some(cmd) = cli.cmd else {
        launch_gui(cli.socket.as_deref());
    };
    let socket = cli
        .socket
        .clone()
        .unwrap_or_else(lablink_core::paths::default_socket_path);
    let client = Client::new(&socket);
    let command = command_name(&cmd);
    let json_mode = matches!(
        &cmd,
        Cmd::Status { json: true, .. }
            | Cmd::Devices { json: true, .. }
            | Cmd::Sites { json: true }
            | Cmd::Tailnets { json: true, .. }
            | Cmd::Site { json: true, .. }
            | Cmd::Inspect { json: true, .. }
            | Cmd::Discover { json: true, .. }
            | Cmd::Discovered { json: true }
            | Cmd::History { json: true, .. }
            | Cmd::Resolve { json: true, .. }
            | Cmd::Exec { json: true, .. }
            | Cmd::Trust { json: true, .. }
            | Cmd::Forget { json: true, .. }
            | Cmd::Remove { json: true, .. }
            | Cmd::Set { json: true, .. }
            | Cmd::Adopt { json: true, .. }
            | Cmd::Metrics { json: true }
            | Cmd::Ping { json: true }
            | Cmd::Doctor { json: true, .. }
            | Cmd::Version { json: true, .. }
    ) || matches!(&cmd, Cmd::Ros { action } if ros_cmds::json_mode(action));
    let code = match run(cmd, &client) {
        Ok(c) => c,
        Err(f) => {
            if json_mode {
                print_json(&json!({
                    "schema_version": SCHEMA_VERSION,
                    "status": "lablink_error",
                    "exit_code": f.code,
                    "error": { "code": f.kind, "message": f.message, "candidates": f.candidates },
                }));
            }
            let api = lablink_core::protocol::ApiError {
                code: ErrorCode::Ambiguous,
                message: f.message.clone(),
                candidates: f.candidates.clone(),
            };
            match api.ambiguity_text(command) {
                Some(t) => eprint!("{t}"),
                // Messages name paths and other text LabLink did not write.
                None => eprintln!("lablink: {}", output::printable(&f.message)),
            }
            f.code
        }
    };
    std::process::exit(code);
}

/// Use the GUI from this installation, never an unrelated binary on PATH.
/// Replacing the process preserves GUI signals and its exit status.
fn launch_gui(socket: Option<&std::path::Path>) -> ! {
    use std::os::unix::process::CommandExt;
    let have_display = ["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
        .iter()
        .any(|v| std::env::var_os(v).is_some_and(|x| !x.is_empty()));
    if !have_display {
        eprintln!(
            "lablink: no graphical session found (DISPLAY and WAYLAND_DISPLAY are not set), so the desktop app cannot open here.\nUse a subcommand instead, for example `lablink status`; `lablink --help` lists them all."
        );
        std::process::exit(exit::USAGE);
    }
    let result = (|| {
        let executable = std::env::current_exe()?;
        let gui = executable
            .parent()
            .ok_or_else(|| std::io::Error::other("cannot locate the LabLink installation"))?
            .join("lablink-gui");
        let mut command = std::process::Command::new(gui);
        if let Some(socket) = socket {
            command.env("LABLINK_SOCKET", socket);
        }
        Err::<(), _>(command.exec())
    })();
    eprintln!(
        "lablink: could not open the desktop app: {}. Install lablink-gui beside lablink, or use a CLI subcommand (lablink --help).",
        result.unwrap_err()
    );
    std::process::exit(exit::REFUSED);
}

/// `lablink adopt` takes an address. Given a hostname, say what it resolves
/// to and the exact command to run, instead of only refusing it.
fn adopt_hostname_hint(input: &str, name: &str) -> Fail {
    use lablink_setup::manual::{resolve, Target};
    let msg = match Target::parse(input) {
        Ok(Target::Host(h)) => match resolve(&h) {
            Ok(ips) => format!(
                "adopt takes an IP address; {h} resolves to {}. Run `lablink adopt {} {name}`, or add it by name in the app (Add device) so LabLink follows the name if the address changes.",
                ips.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(", "),
                ips[0]
            ),
            Err(e) => format!(
                "adopt takes an IP address, and {h} does not resolve on this computer ({e}). Use the device's IP address, or add it by name in the app (Add device)."
            ),
        },
        Ok(Target::Ip(_)) => format!("'{input}' is not a device address"),
        Err(e) => e,
    };
    Fail::new(exit::USAGE, "bad_request", msg)
}

/// The subcommand's name, for messages that suggest a command line.
fn command_name(c: &Cmd) -> &'static str {
    match c {
        Cmd::Status { .. } => "status",
        Cmd::Devices { .. } => "devices",
        Cmd::Sites { .. } => "sites",
        Cmd::Tailnets { .. } => "tailnets",
        Cmd::Site { .. } => "site",
        Cmd::Inspect { .. } => "inspect",
        Cmd::Discover { .. } => "discover",
        Cmd::Discovered { .. } => "discovered",
        Cmd::History { .. } => "history",
        Cmd::Resolve { .. } => "resolve",
        Cmd::Ssh { .. } => "ssh",
        Cmd::Exec { .. } => "exec",
        Cmd::Scp { .. } => "scp",
        Cmd::Trust { .. } => "trust",
        Cmd::Forget { .. } => "forget",
        Cmd::Remove { .. } => "remove",
        Cmd::Set { .. } => "set",
        Cmd::Adopt { .. } => "adopt",
        Cmd::Metrics { .. } => "metrics",
        Cmd::Ping { .. } => "ping",
        Cmd::Doctor { .. } => "doctor",
        Cmd::Ros { .. } => "ros",
        Cmd::CheckConfig { .. } => "check-config",
        Cmd::Init { .. } => "init",
        Cmd::Version { .. } => "version",
        Cmd::Update { .. } => "update",
        Cmd::CopyId { .. } => "copy-id",
        Cmd::OnboardSsh { .. } => "onboard-ssh",
        Cmd::Export { .. } => "export",
        Cmd::Import { .. } => "import",
        Cmd::SupportBundle { .. } => "support-bundle",
        Cmd::InstallService { .. } => "install-service",
        Cmd::UninstallService => "uninstall-service",
        #[cfg(target_os = "macos")]
        Cmd::InstallCli { .. } => "install-cli",
        #[cfg(target_os = "macos")]
        Cmd::UninstallCli { .. } => "uninstall-cli",
        #[cfg(target_os = "macos")]
        Cmd::Uninstall { .. } => "uninstall",
        Cmd::Completions { .. } => "completions",
        Cmd::InstallCompletions => "install-completions",
        Cmd::Complete { .. } => "__complete",
    }
}

fn run(cmd: Cmd, client: &Client) -> R {
    let socket = client.socket_path().to_path_buf();
    // Security-sensitive: these resolve, pin or trust host keys, or start SSH,
    // so an older daemon (missing fixes) is refused. The read-only views warn.
    let gated = matches!(
        &cmd,
        Cmd::Discover { .. }
            | Cmd::Resolve { .. }
            | Cmd::Ssh { .. }
            | Cmd::Exec { .. }
            | Cmd::Scp { .. }
            | Cmd::Trust { .. }
            | Cmd::Forget { .. }
            | Cmd::Remove { .. }
            | Cmd::Set { .. }
            | Cmd::Adopt { .. }
            | Cmd::Doctor { .. }
            | Cmd::CopyId { .. }
            | Cmd::OnboardSsh { .. }
    ) || matches!(&cmd, Cmd::Ros { action } if ros_cmds::needs_daemon(action));
    if gated
        || matches!(
            &cmd,
            Cmd::Status { .. } | Cmd::Devices { .. } | Cmd::Inspect { .. }
        )
    {
        setup_cmds::check_daemon_build(client, gated)
            .map_err(|why| Fail::new(exit::REFUSED, "daemon_build_mismatch", why))?;
    }
    match cmd {
        Cmd::Status {
            device,
            site,
            all,
            json,
        } => {
            let r: StatusReport = client.call_typed(&Request::Status {
                device: device.clone(),
                site: site.clone(),
                all,
            })?;
            if json {
                print_json(&r);
            } else {
                let multi = r.sites.len() > 1;
                if device.is_none() {
                    print!("{}", output::scope_header(&r, site.as_deref(), all));
                }
                if !r.devices.is_empty() {
                    print!("{}", output::status_table(&r.devices));
                }
                if device.is_some() {
                    for d in &r.devices {
                        for reason in &d.reasons {
                            println!("  - {reason}");
                        }
                        if let Some(e) = lablink_core::explain::explain(d) {
                            println!();
                            print!("{}", lablink_core::explain::render_text(&e));
                        }
                    }
                } else if r.devices.is_empty() {
                    if r.sites.iter().all(|s| s.devices.total == 0) {
                        println!(
                            "no devices yet: run `lablink discover`, then `lablink adopt <ip> <name>`"
                        );
                    }
                } else if std::io::stdout().is_terminal()
                    && r.devices
                        .iter()
                        .any(|d| d.color != Color::Green && d.in_reach())
                {
                    println!(
                        "\n`lablink status <device>` explains what is wrong and what to do next."
                    );
                }
                if device.is_none() && multi && site.is_none() && !all {
                    print!("{}", output::other_sites(&r));
                }
                print!("{}", output::tailnets_section(&r.tailnets));
            }
            Ok(match (&device, r.devices.first()) {
                (Some(_), Some(d)) => color_exit(d.color),
                _ => exit::OK,
            })
        }
        Cmd::Devices { site, all, json } => {
            let v = client.call(&Request::Devices { site, all })?;
            if json {
                print_json(&v);
            } else {
                let devices: Vec<DeviceDetail> = serde_json::from_value(v["devices"].clone())
                    .map_err(|e| Fail::new(exit::FAILURE, "protocol", e.to_string()))?;
                if devices.is_empty() {
                    println!(
                        "no devices configured (add them to {})",
                        lablink_core::paths::default_config_path().display()
                    );
                }
                for (i, d) in devices.iter().enumerate() {
                    if i > 0 {
                        println!();
                    }
                    print!("{}", output::device_detail(d));
                }
            }
            Ok(exit::OK)
        }
        Cmd::Inspect { device, json } => {
            let d: DeviceDetail = client.call_typed(&Request::Inspect { device })?;
            if json {
                print_json(&d);
            } else {
                print!("{}", output::device_detail(&d));
            }
            Ok(exit::OK)
        }
        Cmd::Discover { scan_cidr, json } => {
            if !json && std::io::stderr().is_terminal() {
                eprintln!("lablink: running staged discovery (this can take up to a minute)...");
            }
            let c = client.clone().with_timeout(Duration::from_secs(150));
            let r: DiscoverReport = c.call_typed(&Request::Discover { scan_cidr })?;
            if json {
                print_json(&r);
            } else {
                let rows: Vec<Vec<String>> = r
                    .stages
                    .iter()
                    .map(|s| {
                        vec![
                            s.stage.clone(),
                            s.result.to_uppercase(),
                            format!("{} ms", s.duration_ms),
                            s.detail.clone(),
                        ]
                    })
                    .collect();
                print!(
                    "{}",
                    output::table(&["STAGE", "RESULT", "TIME", "DETAIL"], &rows)
                );
                println!();
                print!("{}", output::status_table(&r.devices));
                if !r.discovered.is_empty() {
                    println!("\nunmatched hosts (adopt with `lablink adopt <ip> <name>`):");
                    print!("{}", output::discovered_table(&r.discovered));
                }
            }
            Ok(exit::OK)
        }
        Cmd::Discovered { json } => {
            let v = client.call(&Request::Discovered)?;
            if json {
                print_json(&v);
            } else {
                let hosts: Vec<DiscoveredHost> = serde_json::from_value(v["discovered"].clone())
                    .map_err(|e| Fail::new(exit::FAILURE, "protocol", e.to_string()))?;
                if hosts.is_empty() {
                    println!("no unmatched hosts");
                } else {
                    print!("{}", output::discovered_table(&hosts));
                }
            }
            Ok(exit::OK)
        }
        Cmd::History {
            device,
            limit,
            json,
        } => {
            let v = client.call(&Request::History {
                device: device.clone(),
                limit,
            })?;
            if json {
                print_json(&v);
            } else {
                let events: Vec<HistoryEvent> = serde_json::from_value(v["events"].clone())
                    .map_err(|e| Fail::new(exit::FAILURE, "protocol", e.to_string()))?;
                print!("{}", output::history_lines(&events, device.is_none()));
            }
            Ok(exit::OK)
        }
        Cmd::Resolve {
            device,
            json,
            force,
        } => {
            let r: ResolveResult = client.call_typed(&Request::Resolve {
                device,
                batch: false,
            })?;
            if r.site_away && !force {
                return Err(Fail::new(
                    exit::DEVICE_UNREACHABLE,
                    "unreachable",
                    format!(
                        "'{}' belongs to {}, which is AWAY: its last address ({}) may belong to another machine here. Switch with `lablink site use {}`, or pass --force",
                        shown(&r),
                        r.site_name,
                        r.ip,
                        r.id.split('/').next().unwrap_or_default()
                    ),
                ));
            }
            if r.identity != IdentityState::Verified && !force {
                return Err(Fail::new(
                    exit::REFUSED,
                    "unverified",
                    format!(
                        "'{}' at {} is not identity-verified ({}): tools given this address (scp, rsync, ssh) would not check who answers. Use `lablink ssh`/`lablink exec`, verify it with `lablink trust {}`, or pass --force",
                        shown(&r),
                        r.ip,
                        format!("{:?}", r.identity).to_lowercase(),
                        shown(&r)
                    ),
                ));
            }
            if json {
                print_json(&r);
            } else {
                println!("{}", r.ip);
            }
            Ok(exit::OK)
        }
        Cmd::Ssh {
            device,
            user,
            force,
            unpinned,
            quiet,
            ssh_opts,
            ssh_args,
        } => cmd_ssh(
            client,
            &device,
            user,
            (force, unpinned),
            quiet,
            &ssh_opts,
            &ssh_args,
        ),
        Cmd::Scp {
            paths,
            user,
            recursive,
            preserve,
            compress,
            limit,
            legacy,
            quiet,
            force,
        } => scp_cmds::cmd_scp(
            client,
            &paths,
            user,
            &scp_cmds::Flags {
                recursive,
                preserve,
                compress,
                legacy,
                quiet,
                limit: limit.map(|l| l.get()),
            },
            force,
        ),
        Cmd::Exec {
            device,
            command,
            user,
            timeout,
            json,
            interactive_auth,
            no_stdin,
            force,
            unpinned,
        } => cmd_exec(
            client,
            &device,
            &command,
            user,
            timeout,
            json,
            (interactive_auth, no_stdin),
            (force, unpinned),
        ),
        Cmd::Trust {
            device,
            yes,
            fingerprints,
            replace,
            json,
        } => cmd_trust(client, &device, yes, &fingerprints, replace, json),
        Cmd::Forget { device, yes, json } => cmd_forget(client, &device, yes, json),
        Cmd::Remove { device, yes, json } => cmd_remove(client, &device, yes, json),
        Cmd::Set {
            device,
            label,
            user,
            monitoring,
            notes,
            profile,
            ssh,
            recheck,
            json,
        } => {
            let s: DeviceStatus = client.call_typed(&Request::Set {
                device,
                changes: DeviceChanges {
                    identity_file: None,
                    label,
                    username: user,
                    monitoring,
                    notes,
                    profile,
                    ssh,
                    recheck,
                },
            })?;
            if json {
                print_json(&s);
            } else {
                print!("{}", output::status_table(std::slice::from_ref(&s)));
            }
            Ok(exit::OK)
        }
        Cmd::Sites { json } => {
            let r: lablink_core::site::SitesReport = client.call_typed(&Request::Sites)?;
            if json {
                print_json(&r);
            } else {
                print!("{}", output::sites_table(&r));
            }
            Ok(exit::OK)
        }
        Cmd::Tailnets { id, json } => {
            let r: StatusReport = client.call_typed(&Request::Status {
                device: None,
                site: None,
                all: false,
            })?;
            let nets: Vec<_> = r
                .tailnets
                .into_iter()
                .filter(|t| id.as_ref().is_none_or(|i| t.id.eq_ignore_ascii_case(i)))
                .collect();
            if nets.is_empty() {
                return Err(match id {
                    Some(i) => Fail::new(
                        exit::DEVICE_NOT_FOUND,
                        "device_not_found",
                        format!("no tailnet '{i}' in the configuration"),
                    ),
                    None => Fail::new(
                        exit::FAILURE,
                        "no_tailnets",
                        "no tailnets in the configuration (see docs/TAILNETS.md)",
                    ),
                });
            }
            if json {
                print_json(&json!({ "schema_version": SCHEMA_VERSION, "tailnets": nets }));
            } else {
                print!("{}", output::tailnets_section(&nets).trim_start());
            }
            let up = |t: &lablink_core::model::TailnetStatus| {
                t.state == lablink_core::model::TailnetState::Connected
            };
            Ok(if nets.iter().all(up) {
                exit::OK
            } else {
                color_exit(Color::Yellow)
            })
        }
        Cmd::Site { action: None, json } => {
            let r: lablink_core::site::SitesReport = client.call_typed(&Request::Sites)?;
            if json {
                print_json(&json!({
                    "schema_version": SCHEMA_VERSION,
                    "mode": r.mode,
                    "active": r.active(),
                    "sites": r.sites,
                    "signals": r.signals,
                }));
            } else {
                print!("{}", output::site_detail(&r));
            }
            Ok(exit::OK)
        }
        Cmd::Site {
            action: Some(SiteAction::Use { site }),
            json,
        } => {
            let want = (!site.eq_ignore_ascii_case("auto")).then_some(site);
            let r: lablink_core::site::SitesReport =
                client.call_typed(&Request::SetSiteMode { site: want })?;
            if json {
                print_json(&r);
            } else {
                print!("{}", output::sites_table(&r));
            }
            Ok(exit::OK)
        }
        Cmd::Site {
            action:
                Some(SiteAction::Add {
                    name,
                    id,
                    networks,
                    scan,
                    no_auto_detect,
                    config,
                }),
            ..
        } => setup_cmds::cmd_site_add(&name, id, networks, scan, no_auto_detect, config),
        Cmd::Site {
            action: Some(SiteAction::Rename { site, name, config }),
            ..
        } => setup_cmds::cmd_site_rename(&site, &name, config),
        Cmd::Adopt {
            ip,
            name,
            label,
            user,
            profile,
            no_ssh,
            site,
            json,
        } => {
            if ip.trim().parse::<std::net::IpAddr>().is_err() {
                return Err(adopt_hostname_hint(&ip, &name));
            }
            let s: DeviceStatus = client.call_typed(&Request::Adopt {
                ip,
                name,
                label,
                username: user,
                profile,
                ssh: no_ssh.then_some(false),
                site,
            })?;
            if json {
                print_json(&s);
            } else {
                print!("{}", output::status_table(std::slice::from_ref(&s)));
                println!("site: {} ({})", s.site_name, s.site);
                if s.ssh_port == PortState::Disabled {
                    println!("tracking {} on the network only (no SSH)", s.name);
                } else {
                    println!(
                        "next: compare and pin its host key with `lablink trust {}`",
                        s.name
                    );
                }
            }
            Ok(exit::OK)
        }
        Cmd::Metrics { json } => {
            let m: MetricsReport = client.call_typed(&Request::Metrics)?;
            if json {
                print_json(&m);
            } else {
                let o = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_else(|| "?".into());
                println!(
                    "lablinkd {} pid {} up {}s",
                    m.daemon.version, m.daemon.pid, m.daemon.uptime_s
                );
                println!(
                    "rss {} KiB, threads {}, fds {}, cpu user {} ms / sys {} ms",
                    o(m.rss_kib),
                    o(m.threads),
                    o(m.open_fds),
                    o(m.cpu_user_ms),
                    o(m.cpu_system_ms)
                );
                println!(
                    "tokio tasks {}, monitored devices {}",
                    m.tokio_alive_tasks, m.monitored_devices
                );
                for (k, v) in &m.counters {
                    println!("  {k:<22} {v}");
                }
            }
            Ok(exit::OK)
        }
        Cmd::Ping { json } => {
            let v = client.call(&Request::Ping)?;
            if json {
                print_json(&v);
            } else {
                println!(
                    "lablinkd {} (pid {}, up {}s) at {}",
                    v["version"].as_str().unwrap_or("?"),
                    v["pid"],
                    v["uptime_s"],
                    client.socket_path().display()
                );
            }
            Ok(exit::OK)
        }
        Cmd::Doctor {
            devices,
            site,
            all,
            json,
            timeout,
            expect,
            config,
        } => {
            if timeout == 0 {
                return Err(Fail::new(
                    exit::USAGE,
                    "bad_request",
                    "--timeout must be at least 1 second",
                ));
            }
            let explicit = config.is_some();
            let path = config.unwrap_or_else(lablink_core::paths::default_config_path);
            let (checks, availability) = lablink_core::doctor::load_config_maps(&path, explicit)
                .map_err(|e| Fail::new(exit::USAGE, "invalid_config", e))?;
            let opts = lablink_core::doctor::Options {
                devices,
                timeout: Duration::from_secs(timeout),
                site,
                all,
                availability,
                expect,
                untyped: None,
            };
            let report = lablink_core::doctor::run(client, &checks, &opts).map_err(|e| match e {
                lablink_core::doctor::DoctorError::Client(c) => Fail::from(c),
                lablink_core::doctor::DoctorError::UnknownDevice(n) => Fail::new(
                    exit::DEVICE_NOT_FOUND,
                    "device_not_found",
                    format!("unknown device '{n}'"),
                ),
                lablink_core::doctor::DoctorError::NoDevices => Fail::new(
                    exit::USAGE,
                    "bad_request",
                    "no devices to check at the current site: name devices, use --site or --all, add `checks:` to a site in the config, or monitor a device",
                ),
            })?;
            if json {
                print_json(&report);
            } else {
                print!(
                    "{}",
                    lablink_core::doctor::render_human(&report, output::use_color())
                );
            }
            Ok(report.exit_code())
        }
        Cmd::Ros { action } => ros_cmds::cmd_ros(client, action),
        Cmd::CheckConfig { path } => {
            let p = path.unwrap_or_else(lablink_core::paths::default_config_path);
            match lablink_core::Config::load(&p) {
                Ok(c) => {
                    println!(
                        "{}: OK ({} sites, {} networks, {} devices)",
                        output::printable(&p.display().to_string()),
                        c.sites.len(),
                        c.network_count(),
                        c.device_count()
                    );
                    let legacy = std::fs::read_to_string(&p)
                        .map(|t| lablink_core::config::uses_legacy_layout(&t))
                        .unwrap_or(false);
                    if legacy {
                        println!("  note: single-site layout, read as site '{}' ('{}'); LabLink writes the `sites:` layout the next time it saves this file", lablink_core::config::DEFAULT_SITE_ID, lablink_core::config::DEFAULT_SITE_NAME);
                    }
                    for site in &c.sites {
                        println!(
                            "  site {:<16} {}{}",
                            site.id,
                            site.name,
                            if site.auto_detect {
                                ""
                            } else {
                                "  (manual only)"
                            }
                        );
                        if site.networks.is_empty() && c.sites.len() > 1 && site.auto_detect {
                            println!("    warning: no networks, so automatic detection can only pick this site from its devices' MACs or host keys");
                        }
                        for n in &site.networks {
                            println!(
                                "    network {:<14} {:<20} {}",
                                n.name,
                                n.cidr,
                                if n.active_scan {
                                    "active scan"
                                } else {
                                    "passive only"
                                }
                            );
                        }
                        for (dev, specs) in &site.checks {
                            let known = site.device(dev).is_some();
                            println!(
                                "    checks {:<15} {} check(s){}",
                                dev,
                                specs.len(),
                                if known {
                                    ""
                                } else {
                                    "  (warning: not in devices; fine only for an adopted device)"
                                }
                            );
                        }
                    }
                    Ok(exit::OK)
                }
                Err(e) => Err(Fail::new(exit::USAGE, "invalid_config", e.to_string())),
            }
        }
        Cmd::InstallService {
            print,
            no_enable,
            daemon_path,
        } => {
            use lablink_setup::service;
            let svc = |e| Fail::new(exit::FAILURE, "service", e);
            if print {
                let daemon = match daemon_path {
                    Some(p) => p,
                    None => service::find_daemon().map_err(svc)?,
                };
                print!("{}", service::definition_text(&daemon).map_err(svc)?);
                return Ok(exit::OK);
            }
            for line in service::install(!no_enable).map_err(svc)? {
                println!("{line}");
            }
            if !no_enable {
                // `enable --now` returns once the process is forked: only a
                // ping shows that the daemon is serving.
                let socket = lablink_core::paths::default_socket_path();
                let mut watch = service::ExitWatch::default();
                let ready = service::wait_ready(
                    &socket,
                    service::READY_TIMEOUT,
                    || service::unit_state().and_then(|st| watch.failed(&st)),
                    || service::explain_down(&socket),
                )
                .map_err(|e| svc(format!("the LabLink daemon did not start: {e}")))?;
                println!("{ready}");
            }
            Ok(exit::OK)
        }
        Cmd::UninstallService => {
            for line in lablink_setup::service::uninstall()
                .map_err(|e| Fail::new(exit::FAILURE, "service", e))?
            {
                println!("{line}");
            }
            Ok(exit::OK)
        }
        #[cfg(target_os = "macos")]
        Cmd::InstallCli { dir } => setup_cmds::cmd_install_cli(dir),
        #[cfg(target_os = "macos")]
        Cmd::UninstallCli { dir } => setup_cmds::cmd_uninstall_cli(dir),
        #[cfg(target_os = "macos")]
        Cmd::Uninstall { purge } => setup_cmds::cmd_uninstall(purge),
        Cmd::Init {
            site,
            networks,
            scan,
            yes,
            no_service,
            no_completions,
            force,
            config,
        } => setup_cmds::cmd_init(
            &socket,
            site,
            networks,
            scan,
            yes,
            no_service,
            no_completions,
            force,
            config,
        ),
        Cmd::Version { json, require } => match require {
            Some(range) => setup_cmds::cmd_version_require(client, json, &range),
            None => setup_cmds::cmd_version(client, json),
        },
        Cmd::Update {
            check,
            migrate,
            hold,
            reason,
            unhold,
            installer,
            #[cfg(target_os = "macos")]
            app,
            #[cfg(target_os = "macos")]
            rollback,
            #[cfg(target_os = "macos")]
            sha256,
        } => {
            let state = lablink_core::paths::default_state_dir();
            if hold {
                update::cmd_hold(&state, reason)
            } else if unhold {
                update::cmd_unhold(&state)
            } else {
                #[cfg(target_os = "macos")]
                if rollback || app.is_some() {
                    return update::cmd_app(&state, app.as_deref(), sha256.as_deref());
                }
                update::cmd_update(&state, check, migrate, installer)
            }
        }
        Cmd::OnboardSsh { session } => {
            lablink_setup::onboarding::run_helper(client, &session)
                .map_err(|e| Fail::new(exit::FAILURE, "onboarding", e))?;
            Ok(exit::OK)
        }
        Cmd::CopyId {
            device,
            user,
            identity,
        } => setup_cmds::cmd_copy_id(client, &device, user, identity),
        Cmd::Export {
            output,
            no_fingerprints,
            config,
        } => setup_cmds::cmd_export(client, output, no_fingerprints, config),
        Cmd::Import {
            file,
            trust_pins,
            allow_commands,
            replace,
            yes,
            dry_run,
            config,
        } => setup_cmds::cmd_import(
            &file,
            lablink_setup::export::ImportOptions {
                trust_pins,
                allow_commands,
                replace,
            },
            yes,
            dry_run,
            config,
        ),
        Cmd::SupportBundle {
            output_dir,
            no_doctor,
            config,
        } => setup_cmds::cmd_support_bundle(&socket, output_dir, no_doctor, config),
        Cmd::Completions { shell: Shell::Bash } => {
            print!("{}", complete::bash_script());
            Ok(exit::OK)
        }
        Cmd::InstallCompletions => {
            complete::install().map_err(|e| Fail::new(exit::FAILURE, "completions", e))
        }
        Cmd::Complete { .. } => Ok(exit::OK),
    }
}

/// `(force, unpinned)`: try an AWAY or offline device; connect without a
/// LabLink pin (OpenSSH's own known_hosts policy decides).
fn resolve_target(
    client: &Client,
    device: &str,
    user: Option<String>,
    (force, unpinned): (bool, bool),
    batch: bool,
) -> Result<(ResolveResult, Target), Fail> {
    let r: ResolveResult = client.call_typed(&Request::Resolve {
        device: device.into(),
        batch,
    })?;
    if let Some(asked) = &r.fallback_for {
        eprintln!(
            "lablink: '{asked}' does not answer at its own address; using the same machine (same pinned host key) at {}",
            r.id
        );
    }
    if r.host_key_alias.is_none() && !unpinned {
        return Err(Fail::new(
            exit::REFUSED,
            "unpinned",
            format!(
                "LabLink has not pinned the host key of '{}' ({}), so it cannot tell that machine from an impostor at the same address. Check its fingerprint and pin it with `lablink trust {}`, or pass --unpinned to let OpenSSH ask you",
                shown(&r),
                r.ip,
                shown(&r)
            ),
        ));
    }
    if r.site_away && !force {
        return Err(Fail::new(
            exit::DEVICE_UNREACHABLE,
            "unreachable",
            format!(
                "'{}' belongs to {}, which is AWAY: you do not appear to be there, and its last address ({}) may belong to another machine here. Switch with `lablink site use {}`, or pass --force to try anyway",
                shown(&r),
                r.site_name,
                r.ip,
                r.id.split('/').next().unwrap_or_default()
            ),
        ));
    }
    if r.network == NetworkState::Offline && !force {
        return Err(Fail::new(
            exit::DEVICE_UNREACHABLE,
            "unreachable",
            format!("'{}' is offline (last known address {}); `lablink status {}` for details, or pass --force to try anyway", shown(&r), r.ip, shown(&r)),
        ));
    }
    let mut t = Target::from_resolve(&r).map_err(|e| {
        // Only a real key mismatch is exit 6; an unusable local path is a refusal.
        if r.identity == lablink_core::model::IdentityState::Mismatch {
            Fail::new(exit::IDENTITY_MISMATCH, "identity_mismatch", e)
        } else {
            Fail::new(exit::REFUSED, "refused", e)
        }
    })?;
    if let Some(u) = user {
        if !lablink_core::config::valid_username(&u) {
            return Err(Fail::new(
                exit::USAGE,
                "bad_request",
                format!("invalid username '{u}'"),
            ));
        }
        t.username = Some(u);
    }
    Ok((r, t))
}

/// How to name the resolved device: `site/name` when another site has a
/// device of the same name (so the user sees which one was chosen).
fn shown(r: &ResolveResult) -> String {
    if r.shared_name && !r.id.is_empty() {
        r.id.clone()
    } else {
        r.name.clone()
    }
}

/// `user@`, when LabLink names one.
fn login(t: &Target) -> String {
    t.username
        .as_deref()
        .map_or(String::new(), |u| format!("{u}@"))
}

fn describe_identity(r: &ResolveResult) -> &'static str {
    if r.host_key_alias.is_some() {
        "host key pinned by LabLink"
    } else {
        "host key NOT pinned: OpenSSH's own known_hosts policy applies"
    }
}

fn cmd_ssh(
    client: &Client,
    device: &str,
    user: Option<String>,
    force: (bool, bool),
    quiet: bool,
    ssh_opts: &[String],
    extra: &[String],
) -> R {
    use std::os::unix::process::CommandExt;
    for o in ssh_opts {
        lablink_core::ssh::validate_ssh_opt(o)
            .map_err(|m| Fail::new(exit::USAGE, "bad_request", m))?;
    }
    let (r, t) = resolve_target(client, device, user, force, false)?;
    let mut args = build_args(&t, &Mode::Interactive, ssh_opts);
    push_remote_command(&mut args, extra);
    if !quiet {
        let who = login(&t);
        eprintln!(
            "lablink: {} -> {who}{}:{} ({}){}",
            shown(&r),
            r.ip,
            r.port,
            describe_identity(&r),
            r.network_path
                .as_ref()
                .map(|n| format!(" through tailnet {n}"))
                .unwrap_or_default()
        );
    }
    let err = match lablink_core::program::command(&t.binary) {
        Ok(mut c) => c.args(&args).exec(),
        Err(e) => e,
    };
    Err(Fail::new(
        exit::FAILURE,
        "exec",
        format!("cannot run {}: {err}", t.binary),
    ))
}

#[allow(clippy::too_many_arguments)]
fn cmd_exec(
    client: &Client,
    device: &str,
    command: &str,
    user: Option<String>,
    timeout: u64,
    json: bool,
    (interactive, no_stdin): (bool, bool),
    force: (bool, bool),
) -> R {
    if timeout == 0 {
        return Err(Fail::new(
            exit::USAGE,
            "bad_request",
            "--timeout must be at least 1 second",
        ));
    }
    if interactive && json {
        return Err(Fail::new(
            exit::USAGE,
            "bad_request",
            "--interactive-auth cannot be combined with --json",
        ));
    }
    let (r, t) = resolve_target(client, device, user, force, !interactive)?;
    let mut args = build_args(
        &t,
        &Mode::Exec {
            command: command.into(),
            batch: !interactive,
        },
        &[],
    );
    // Piped input (`printf ... | lablink exec dev 'sudo -S ...'`) goes to
    // the remote command; a terminal or --no-stdin keeps ssh's -n.
    let piped = !no_stdin && !std::io::stdin().is_terminal();
    if piped {
        lablink_core::ssh::forward_stdin(&mut args);
    }
    let mode = match (json, piped) {
        (true, true) => OutputMode::CaptureWithStdin,
        (true, false) => OutputMode::Capture,
        (false, _) => OutputMode::InheritAndCaptureStderr,
    };
    let out = lablink_core::ssh::run_captured_interruptible(
        &t.binary,
        &args,
        Duration::from_secs(timeout),
        mode,
        !interactive,
    )
    .map_err(|e| {
        Fail::new(
            exit::FAILURE,
            "exec",
            format!("cannot run {}: {e}", t.binary),
        )
    })?;
    let code = if out.timed_out {
        exit::EXEC_TIMEOUT
    } else if let Some(c) = out.exit_code {
        c
    } else {
        128 + out.signal.unwrap_or(0)
    };
    let interrupted = !out.timed_out && out.signal.is_some_and(|s| s == 2 || s == 15);
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let failure = (code == exit::SSH_ERROR && !out.timed_out)
        .then(|| lablink_core::ssh::classify_ssh_failure(&stderr));
    let ssh_error = failure.as_ref().map(|f| f.describe());
    let advice = failure.as_ref().map(|f| f.advice(&r.name));
    let security_failure = matches!(
        failure,
        Some(
            lablink_core::ssh::SshFailure::HostKeyChanged
                | lablink_core::ssh::SshFailure::HostKeyUnknown
        )
    );
    if security_failure {
        let _ = client.call(&Request::Set {
            device: if r.id.is_empty() {
                r.name.clone()
            } else {
                r.id.clone()
            },
            changes: lablink_core::protocol::DeviceChanges {
                recheck: true,
                ..Default::default()
            },
        });
    }
    if code == exit::SSH_ERROR && !out.timed_out && !json {
        // stderr went to the terminal; the daemon's view explains the state.
        let hint = if security_failure {
            advice.clone().unwrap_or_default()
        } else {
            client
                .call_typed::<StatusReport>(&Request::Status {
                    device: Some(if r.id.is_empty() {
                        r.name.clone()
                    } else {
                        r.id.clone()
                    }),
                    site: None,
                    all: false,
                })
                .ok()
                .and_then(|s| s.devices.first().and_then(lablink_core::explain::explain))
                .map(|e| format!("{}: {}", e.headline, e.next_step))
                .unwrap_or_else(|| {
                    format!(
                        "run `lablink status {}` for what LabLink knows about it",
                        r.name
                    )
                })
        };
        eprintln!("lablink: ssh exited 255. {hint}");
    }
    if json {
        let status = if out.timed_out {
            "timeout"
        } else if interrupted {
            "interrupted"
        } else if code == 0 {
            "ok"
        } else if code == exit::SSH_ERROR {
            "ssh_error"
        } else {
            "remote_error"
        };
        print_json(&json!({
            "schema_version": SCHEMA_VERSION,
            "device": r.name,
            "id": r.id,
            "ip": r.ip,
            "user": t.username,
            "command": command,
            "status": status,
            "exit_code": code,
            "timed_out": out.timed_out,
            "remote_may_still_run": out.timed_out || interrupted,
            "duration_ms": out.duration.as_millis() as u64,
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": stderr,
            "stdout_truncated": out.stdout_truncated,
            "stderr_truncated": out.stderr_truncated,
            "ssh_error": ssh_error,
            "advice": advice,
            "identity_pinned": r.host_key_alias.is_some(),
        }));
    } else if out.timed_out {
        eprintln!(
            "lablink: command timed out after {timeout}s on {}: the local ssh was stopped, \
             but the remote command may still be running (bound it on the device, e.g. `timeout {timeout} <cmd>`)",
            shown(&r)
        );
    } else if interrupted {
        eprintln!(
            "lablink: interrupted: the local ssh was stopped, \
             but the remote command may still be running on {}",
            shown(&r)
        );
    } else if r.shared_name && !device.contains('/') {
        // The name alone was ambiguous; with its site it was not.
        eprintln!(
            "lablink: ran on {} (the device of that name at your current site)",
            r.id
        );
    }
    Ok(code)
}

fn cmd_forget(client: &Client, device: &str, yes: bool, json: bool) -> Result<i32, Fail> {
    if !yes {
        if json || !std::io::stdin().is_terminal() {
            eprintln!("lablink: nothing forgotten; pass --yes to forget '{device}'");
            return Ok(exit::REFUSED);
        }
        print!(
            "Forget the pinned keys, addresses and settings of '{device}'? It must be trusted again before use. [y/N] "
        );
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            eprintln!("lablink: nothing forgotten");
            return Ok(exit::REFUSED);
        }
    }
    let v = client.call(&Request::Forget {
        device: device.to_string(),
    })?;
    if json {
        print_json(&v);
    } else {
        let id = v["device"].as_str().unwrap_or(device);
        if v["removed"].as_bool() == Some(true) {
            println!("forgot {id}: removed");
        } else {
            println!("forgot {id}: pins and addresses cleared; run `lablink trust {id} --fingerprint SHA256:...` before using it");
        }
    }
    Ok(exit::OK)
}

fn cmd_remove(client: &Client, device: &str, yes: bool, json: bool) -> Result<i32, Fail> {
    if !yes {
        if json || !std::io::stdin().is_terminal() {
            eprintln!("lablink: nothing removed; pass --yes to remove '{device}'");
            return Ok(exit::REFUSED);
        }
        print!(
            "Remove '{device}' from LabLink? Its pinned keys, addresses and settings on this computer are deleted; nothing on the device is changed. [y/N] "
        );
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            eprintln!("lablink: nothing removed");
            return Ok(exit::REFUSED);
        }
    }
    let path = lablink_core::paths::default_config_path();
    let r = lablink_setup::remove::remove_device(client, &path, device)
        .map_err(|e| Fail::new(exit::FAILURE, "remove", e))?;
    if json {
        let (kind, backup, restart) = match &r {
            lablink_setup::remove::Removed::Adopted { .. } => ("adopted", None, None),
            lablink_setup::remove::Removed::Configured {
                backup, restart, ..
            } => (
                "configured",
                backup.as_ref().map(|b| b.display().to_string()),
                Some(restart.clone()),
            ),
        };
        print_json(&serde_json::json!({
            "device": r.id(),
            "removed": true,
            "kind": kind,
            "backup": backup,
            "restart": restart,
        }));
    } else {
        println!("{}", r.summary());
    }
    Ok(exit::OK)
}

fn cmd_trust(
    client: &Client,
    device: &str,
    yes: bool,
    fingerprints: &[String],
    replace: bool,
    json: bool,
) -> R {
    if let Some(f) = fingerprints
        .iter()
        .find(|f| f.strip_prefix("SHA256:").is_none_or(str::is_empty))
    {
        return Err(Fail::new(
            exit::USAGE,
            "bad_request",
            format!(
                "'{f}' is not a SHA256 fingerprint (as `ssh-keygen -lf` prints it: SHA256:...)"
            ),
        ));
    }
    let preview: TrustReport = client.call_typed(&Request::Trust {
        device: device.into(),
        confirm: None,
        replace,
    })?;
    // With --fingerprint, what the user verified; otherwise what was shown.
    let fps: Vec<String> = if fingerprints.is_empty() {
        preview
            .scanned
            .iter()
            .map(|k| k.fingerprint.clone())
            .collect()
    } else {
        fingerprints.to_vec()
    };
    let render = |r: &TrustReport| {
        let mut s = format!("{} at {} presents:\n", r.device, r.ip);
        for k in &r.scanned {
            s.push_str(&format!("  {:<22} {}\n", k.key_type, k.fingerprint));
        }
        if !r.pinned_before.is_empty() {
            s.push_str("currently pinned:\n");
            for k in &r.pinned_before {
                s.push_str(&format!(
                    "  {:<22} {} [{}]\n",
                    k.key_type,
                    k.fingerprint,
                    k.source.clone().unwrap_or_default()
                ));
            }
        }
        s
    };
    if !yes && fingerprints.is_empty() {
        if json || !std::io::stdin().is_terminal() {
            if json {
                print_json(&preview);
            } else {
                print!("{}", render(&preview));
            }
            eprintln!("lablink: nothing pinned; verify a fingerprint on the device itself (e.g. `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`), then pin exactly that key: `lablink trust {} --fingerprint SHA256:...`", preview.device);
            return Ok(exit::REFUSED);
        }
        print!("{}", render(&preview));
        print!(
            "Verify these fingerprints on the device itself. Pin them for '{}'? [y/N] ",
            preview.device
        );
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        let _ = std::io::stdin().read_line(&mut answer);
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            eprintln!("lablink: nothing pinned");
            return Ok(exit::REFUSED);
        }
    }
    // Pin exactly the device that was previewed, even if the active site
    // changed in between.
    let r: TrustReport = client.call_typed(&Request::Trust {
        device: preview.device.clone(),
        confirm: Some(fps),
        replace,
    })?;
    if json {
        print_json(&r);
    } else {
        println!(
            "{}: {} ({} key(s) pinned)",
            r.device,
            r.action,
            r.pinned_now.len()
        );
        for k in &r.pinned_now {
            println!("  {:<22} {}", k.key_type, k.fingerprint);
        }
    }
    Ok(exit::OK)
}
