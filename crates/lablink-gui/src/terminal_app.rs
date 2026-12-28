//! macOS: run `lablink <args>` in Terminal.app or iTerm.
//!
//! No AppleScript (so no Automation permission): a private one-shot
//! `.command` script is created and handed to `open -a`. The script only runs
//! the explicit `lablink` path with quoted arguments; it holds no credentials.
//! It deletes itself as soon as it starts, and leftovers (the terminal never
//! opened it) are swept on the next launch.
//!
//! Compiled everywhere so the quoting and file handling are tested on Linux too.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Old scripts that were never run are removed after this long.
const STALE: Duration = Duration::from_secs(3600);

/// Settings Terminal's own environment does not have; they are carried over.
const CARRIED: [&str; 3] = ["LABLINK_CONFIG", "LABLINK_STATE_DIR", "LABLINK_SOCKET"];

/// `'...'` for a POSIX shell. Rejects what cannot be quoted safely.
pub fn sh_quote(s: &str) -> Result<String, String> {
    if s.chars().any(|c| c == '\0' || c == '\n' || c == '\r') {
        return Err("argument contains a control character".into());
    }
    Ok(format!("'{}'", s.replace('\'', r"'\''")))
}

fn utf8(p: &Path) -> Result<&str, String> {
    p.to_str()
        .filter(|_| p.is_absolute())
        .ok_or_else(|| format!("{}: not an absolute UTF-8 path", p.display()))
}

/// Script text. `env` are `(NAME, value)` pairs to carry over (names are
/// ours). With `pid_file` the script records its process id there and becomes
/// lablink (same process, so its end can be watched and it is the terminal's
/// foreground job); without, a failure keeps the window open.
pub fn script(
    lablink: &Path,
    args: &[&str],
    env: &[(&str, String)],
    pid_file: Option<&Path>,
) -> Result<String, String> {
    let mut command = sh_quote(utf8(lablink)?)?;
    for a in args {
        command.push(' ');
        command.push_str(&sh_quote(a)?);
    }
    let mut s = String::from("#!/bin/sh\nrm -f -- \"$0\"\n");
    for (k, v) in env {
        s.push_str(&format!("export {k}={}\n", sh_quote(v)?));
    }
    match pid_file {
        Some(p) => {
            s.push_str(&format!("echo $$ > {}\n", sh_quote(utf8(p)?)?));
            s.push_str(&format!("exec {command}\n"));
        }
        None => s.push_str(&format!(
            "{command}\nst=$?\nif [ \"$st\" -ne 0 ]; then\n  printf '\\nLabLink exited with status %s. Press Return to close.\\n' \"$st\"\n  read -r reply\nfi\nexit \"$st\"\n"
        )),
    }
    Ok(s)
}

/// A private directory we own (0700, not a symlink), created if needed.
fn private_dir(dir: &Path) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("{}: {e}", dir.display());
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).map_err(fail)?;
    }
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(fail(e)),
    }
    let m = fs::symlink_metadata(dir).map_err(fail)?;
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    if !m.is_dir() || m.uid() != me {
        return Err(format!(
            "{} is not a directory owned by you (symlinks are refused)",
            dir.display()
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(fail)?;
    // Everything above it must be ours too: a script another user could swap
    // before the terminal runs it would run as this user.
    if let Some(why) = lablink_core::paths::writable_by_others(dir) {
        return Err(format!("refusing to launch from {}: {why}", dir.display()));
    }
    Ok(())
}

fn sweep(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let old = e
            .metadata()
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| m.modified().ok())
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .is_some_and(|age| age > STALE);
        if old && e.file_name().to_string_lossy().ends_with(".command") {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// Create the script (0700) in `dir`, never in place of another file.
pub fn write_script(dir: &Path, text: &str) -> Result<PathBuf, String> {
    private_dir(dir)?;
    sweep(dir);
    for attempt in 0..8u32 {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let path = dir.join(format!(
            "lablink-{}-{nanos:09}-{attempt}.command",
            std::process::id()
        ));
        if fs::symlink_metadata(&path).is_ok() {
            continue;
        }
        return lablink_core::program::write_executable(&path, text, 0o700)
            .map(|()| path)
            .map_err(|e| e.to_string());
    }
    Err("could not create a unique launch script".into())
}

/// Open `app` ("Terminal" or "iTerm") on `lablink <args>`. Waits for
/// `open(1)`, so call it off the UI thread.
pub fn open(
    app: &str,
    lablink: &Path,
    args: &[&str],
    pid_file: Option<&Path>,
) -> Result<(), String> {
    let env: Vec<(&str, String)> = CARRIED
        .into_iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| (k, v)))
        .collect();
    let text = script(lablink, args, &env, pid_file)?;
    let dir = lablink_core::paths::default_state_dir().join("launch");
    let path = write_script(&dir, &text)?;
    let out = std::process::Command::new("/usr/bin/open")
        .arg("-a")
        .arg(app)
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .output();
    let why = match out {
        Ok(o) if o.status.success() => return Ok(()),
        Ok(o) => format!(
            "could not open {app} (open exited with {}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => format!("could not run /usr/bin/open: {e}"),
    };
    let _ = fs::remove_file(&path);
    Err(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn executable(path: &Path, text: &str) {
        lablink_core::program::write_executable(path, text, 0o700).unwrap();
    }

    #[test]
    fn script_quotes_every_argument_and_needs_an_absolute_path() {
        assert!(sh_quote("a\nb").is_err());
        assert!(sh_quote("a\0b").is_err());
        let s = script(
            Path::new("/Applications/Lab Link/lablink"),
            &["ssh", "home/we ird';id"],
            &[("LABLINK_CONFIG", "/c f".into())],
            None,
        )
        .unwrap();
        assert!(s.contains("export LABLINK_CONFIG='/c f'\n"));
        assert!(s.contains(r"'/Applications/Lab Link/lablink' 'ssh' 'home/we ird'\'';id'"));
        assert!(script(Path::new("lablink"), &["ssh"], &[], None).is_err());
    }

    #[test]
    fn script_files_are_private_exclusive_and_swept_when_stale() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("launch");
        let p = write_script(&dir, "#!/bin/sh\n").unwrap();
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        let q = write_script(&dir, "#!/bin/sh\n").unwrap();
        assert_ne!(p, q);
        let old = SystemTime::now() - Duration::from_secs(2 * 3600);
        fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(old)
            .unwrap();
        write_script(&dir, "#!/bin/sh\n").unwrap();
        assert!(!p.exists());
        assert!(q.exists());
        let link = t.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        assert!(write_script(&link, "x").is_err(), "a symlinked directory");
    }

    #[test]
    fn generated_script_runs_the_target_and_removes_itself() {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("out");
        let fake = t.path().join("fake lablink");
        executable(
            &fake,
            &format!(
                "#!/bin/sh\nprintf '%s|' \"$$\" \"$@\" > '{}'\n",
                out.display()
            ),
        );
        let arg = "we ird';touch pwned";
        let pid = t.path().join("pid");
        for pid_file in [None, Some(pid.as_path())] {
            let text = script(&fake, &["ssh", arg], &[], pid_file).unwrap();
            let p = write_script(&t.path().join("launch"), &text).unwrap();
            let st = std::process::Command::new(&p)
                .current_dir(t.path())
                .status()
                .unwrap();
            assert!(st.success());
            let got = fs::read_to_string(&out).unwrap();
            assert!(got.ends_with(&format!("|ssh|{arg}|")), "{got}");
            assert!(!t.path().join("pwned").exists());
            assert!(!p.exists());
        }
        // The recorded process is lablink itself.
        let got = fs::read_to_string(&out).unwrap();
        assert_eq!(
            got.split('|').next().unwrap(),
            fs::read_to_string(&pid).unwrap().trim()
        );
    }
}
