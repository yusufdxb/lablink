//! The `tailscale` command of a tailnet.
//!
//! On Linux it is the configured program, found on `PATH`. On macOS the
//! command is inside the Tailscale app, which is not on `PATH`, and launchd
//! gives the daemon only the system directories anyway. So the app is looked
//! for where it is installed, and because `/Applications` is a shared place,
//! it is also required to carry Tailscale's own code signature: the bundle
//! must be intact and signed as one of Tailscale's two distributions (Mac
//! App Store, or the download signed with Tailscale's Developer ID).

use lablink_core::config::TailnetConfig;

/// The command and its leading arguments, checked now.
#[cfg(not(target_os = "macos"))]
pub fn find(t: &TailnetConfig) -> Result<Vec<String>, String> {
    Ok(last_found(t))
}

/// What [`find`] last returned, without any check or I/O.
#[cfg(not(target_os = "macos"))]
pub fn last_found(t: &TailnetConfig) -> Vec<String> {
    vec![t.binary.clone()]
}

#[cfg(target_os = "macos")]
pub use macos::{find, last_found};

#[cfg(target_os = "macos")]
mod macos {
    use super::*;
    use lablink_core::ssh::{run_captured, OutputMode};
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::Duration;

    const BUNDLE: &str = "/Applications/Tailscale.app";
    const EXECUTABLE: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
    const TEAM: &str = "W5364U7YZB";
    /// Bundle identifier and `codesign` requirement of each distribution.
    /// The numbers are Apple's certificate extensions for the Mac App Store,
    /// and for a Developer ID and its issuer.
    const DISTRIBUTIONS: [(&str, &str); 2] = [
        (
            "io.tailscale.ipn.macos",
            "=anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] and identifier \"io.tailscale.ipn.macos\"",
        ),
        (
            "io.tailscale.ipn.macsys",
            "=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"W5364U7YZB\" and identifier \"io.tailscale.ipn.macsys\"",
        ),
    ];

    /// The app's program shows its window unless it is told to be the
    /// command; under launchd nothing else tells it.
    fn words(program: &str) -> Vec<String> {
        ["/usr/bin/env", "TAILSCALE_BE_CLI=1", program]
            .map(String::from)
            .into()
    }

    /// The bundle whose signature was found good, by identity and change
    /// times of its directory and program. The check runs again when the app
    /// is updated or replaced.
    type Stamp = [(u64, u64, i64, i64); 2];
    static VERIFIED: Mutex<Option<Stamp>> = Mutex::new(None);
    /// The program last found for the default `binary`.
    static FOUND: Mutex<Option<String>> = Mutex::new(None);

    fn stamp() -> std::io::Result<Stamp> {
        let one = |p: &str| {
            std::fs::symlink_metadata(p).map(|m| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec()))
        };
        Ok([one(BUNDLE)?, one(EXECUTABLE)?])
    }

    /// `bundle` is intact and signed as one of Tailscale's distributions.
    pub(super) fn signed_by_tailscale(bundle: &str) -> Result<(), String> {
        let codesign = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            run_captured(
                "/usr/bin/codesign",
                &args,
                Duration::from_secs(20),
                OutputMode::Capture,
                true,
            )
            .map_err(|e| format!("cannot run codesign: {e}"))
        };
        for (identifier, requirement) in DISTRIBUTIONS {
            let args = ["--verify", "--strict", "--deep", "-R", requirement, bundle];
            if codesign(&args)?.exit_code != Some(0) {
                continue;
            }
            // The store signs every app with Apple's certificate: the team
            // is recorded in the signature itself.
            let info = codesign(&["-dv", "--verbose=2", bundle])?;
            let text = String::from_utf8_lossy(&info.stderr);
            let has = |line: String| text.lines().any(|l| l == line);
            if has(format!("Identifier={identifier}")) && has(format!("TeamIdentifier={TEAM}")) {
                return Ok(());
            }
        }
        Err(format!(
            "{bundle} does not carry Tailscale's code signature"
        ))
    }

    fn app() -> Result<String, String> {
        if !Path::new(EXECUTABLE).exists() {
            return Err(format!(
                "Tailscale is not installed: no `tailscale` on PATH and no {BUNDLE}"
            ));
        }
        lablink_core::program::trusted_executable(Path::new(EXECUTABLE))
            .map_err(|e| e.to_string())?;
        let now = stamp().map_err(|e| format!("cannot check {BUNDLE}: {e}"))?;
        // Held during the check: concurrent callers wait for one result.
        let mut verified = VERIFIED.lock().unwrap_or_else(|p| p.into_inner());
        if *verified != Some(now) {
            *verified = None;
            signed_by_tailscale(BUNDLE)?;
            *verified = Some(now);
        }
        Ok(EXECUTABLE.into())
    }

    pub fn find(t: &TailnetConfig) -> Result<Vec<String>, String> {
        let on_path = lablink_core::program::find(&t.binary);
        if !t.is_default_binary() {
            let p = on_path.map_err(|e| format!("cannot run {}: {e}", t.binary))?;
            return Ok(words(&p.display().to_string()));
        }
        // A link to the app counts as the app. The path ends up in an ssh
        // ProxyCommand, so one that a shell would not take literally is out.
        let program = on_path
            .ok()
            .filter(|p| std::fs::canonicalize(p).is_ok_and(|c| !c.starts_with(BUNDLE)))
            .map(|p| p.display().to_string())
            .filter(|p| lablink_core::config::valid_program(p));
        let program = match program {
            Some(p) => p,
            None => app()?,
        };
        *FOUND.lock().unwrap_or_else(|p| p.into_inner()) = Some(program.clone());
        Ok(words(&program))
    }

    pub fn last_found(t: &TailnetConfig) -> Vec<String> {
        if !t.is_default_binary() {
            return words(&t.binary);
        }
        let found = FOUND.lock().unwrap_or_else(|p| p.into_inner()).clone();
        words(found.as_deref().unwrap_or(EXECUTABLE))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// A genuine app of someone else, and an unsigned copy of the layout.
    #[test]
    fn only_tailscale_s_signature_is_accepted() {
        assert!(macos::signed_by_tailscale("/System/Applications/Calculator.app").is_err());
        let d = tempfile::tempdir().unwrap();
        let fake = d.path().join("Tailscale.app");
        std::fs::create_dir_all(fake.join("Contents/MacOS")).unwrap();
        std::fs::write(fake.join("Contents/MacOS/Tailscale"), "#!/bin/sh\n").unwrap();
        assert!(macos::signed_by_tailscale(&fake.display().to_string()).is_err());
    }

    /// [this Mac] The installed app is found without any help from `PATH`.
    #[test]
    fn the_installed_app_is_found() {
        if !std::path::Path::new("/Applications/Tailscale.app").exists() {
            eprintln!("SKIP: the Tailscale app is not installed");
            return;
        }
        macos::signed_by_tailscale("/Applications/Tailscale.app").unwrap();
        let cfg = lablink_core::Config::parse("tailnets: [{id: own, name: Own}]\n", "t").unwrap();
        let words = find(&cfg.tailnets[0]).unwrap();
        assert_eq!(words[..2], ["/usr/bin/env", "TAILSCALE_BE_CLI=1"]);
        assert_eq!(last_found(&cfg.tailnets[0]), words);
    }
}
