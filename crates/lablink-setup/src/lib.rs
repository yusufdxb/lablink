//! LabLink setup and maintenance actions shared by the CLI and the GUI:
//! first-run setup, the user service (systemd, or launchd on macOS), shell completion, local network
//! detection, safe config writes, export/import and support bundles.
//!
//! Nothing here probes the network: discovery stays in the daemon.

pub mod bundle;
#[cfg(target_os = "macos")]
pub mod cli_link;
pub mod completions;
pub mod configfile;
pub mod export;
pub mod ifaces;
pub mod init;
#[cfg(target_os = "macos")]
pub mod launchd;
#[cfg(target_os = "macos")]
pub mod macos_app;
pub mod manual;
pub mod onboarding;
pub mod remove;
pub mod service;
