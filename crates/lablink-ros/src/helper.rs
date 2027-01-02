//! The compiled relay (`native/`): which program fits, whether it is the one
//! this LabLink was released with, and how it gets to a robot.
//!
//! It is built for one ROS distribution and one processor. LabLink carries
//! the SHA-256 of each, written into it when it was built, and starts no
//! other: a helper left by another version, damaged or replaced, is not used.
//! The robot has none. Each session brings it along, over the same SSH
//! connection the relay uses: it is checked there, tried, and deleted in the
//! moment it starts, so nothing stays on the robot, whatever happens. Where
//! it cannot run, the Python relay does, and says why.

use lablink_core::ssh::shell_quote;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// `<file name>=<sha256>`, separated by commas, from the release build.
const MANIFEST: Option<&str> = option_env!("LABLINK_ROS_HELPERS");
const MAX_BYTES: u64 = 8 * 1024 * 1024;
/// Says that it runs at all: every library and symbol is there.
const CHECK: &str = "--check </dev/null 2>&1";

/// A helper of this release, on this computer, found unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Helper {
    pub name: String,
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
}

/// Normalize `uname -m` into a canonical Linux architecture tag.
pub fn normalize_arch(uname_m: &str) -> Option<&'static str> {
    match uname_m.trim() {
        "x86_64" | "amd64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        _ => None,
    }
}

/// Installed beside the program that asks: `bin/` and `lib/lablink/`.
fn installed() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?.canonicalize().ok()?;
    let up = exe.parent()?.parent()?;
    // `LabLink.app/Contents/MacOS/lablink`
    let bundle = up.join("Resources/ros-helpers");
    Some(if cfg!(target_os = "macos") && bundle.is_dir() {
        bundle
    } else {
        up.join("lib/lablink")
    })
}

/// The helper for `distro` on `arch` (as `uname -m` says), or why there is
/// none, for a person.
pub fn find(distro: &str, arch: Option<&str>) -> Result<Helper, String> {
    let dir = installed().ok_or("LabLink does not know where it is installed")?;
    find_in(MANIFEST.unwrap_or(""), &dir, distro, arch)
}

/// The one for this computer's end, where it can start.
pub fn find_here(spec: &crate::spec::EnvSpec) -> Result<Helper, String> {
    let Some(prefix) = spec.runtime.root() else {
        return find(&spec.distro, Some(std::env::consts::ARCH));
    };
    let dir = installed().ok_or("LabLink does not know where it is installed")?;
    if !crate::env::valid_distro(&spec.distro) {
        return Err("invalid distribution".into());
    }
    let name = format!("lablink-ros-relay-{}-macos-arm64", spec.distro);
    let h = named(MANIFEST.unwrap_or(""), &dir, &name)?;
    let path = crate::managed::Home::default().place_helper(prefix, &h)?;
    Ok(Helper { path, ..h })
}

fn find_in(manifest: &str, dir: &Path, distro: &str, arch: Option<&str>) -> Result<Helper, String> {
    let raw = arch.ok_or("the processor is not known; connect again")?;
    let arch = normalize_arch(raw)
        .ok_or_else(|| format!("no compiled relay for {} processors", clean(raw)))?;
    if manifest.is_empty() {
        return Err("this LabLink was built without compiled relays".into());
    }
    if !crate::env::valid_distro(distro) {
        return Err("invalid distribution".into());
    }
    named(manifest, dir, &format!("lablink-ros-relay-{distro}-{arch}")).map_err(|e| {
        match e.as_str() {
            NOT_LISTED => format!("no compiled relay for ROS 2 {distro} on {arch}"),
            _ => e,
        }
    })
}

const NOT_LISTED: &str = "this LabLink has no compiled relay for it";

fn named(manifest: &str, dir: &Path, name: &str) -> Result<Helper, String> {
    let want = manifest
        .split(',')
        .filter_map(|e| e.split_once('='))
        .find(|(n, _)| *n == name)
        .map(|(_, h)| h.to_ascii_lowercase())
        .filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or(NOT_LISTED)?;
    let path = dir.join(name);
    let gone =
        |e: std::io::Error| format!("the compiled relay {} cannot be read: {e}", path.display());
    let len = std::fs::metadata(&path).map_err(gone)?.len();
    if len > MAX_BYTES {
        return Err(format!("{} is not the one of this LabLink", path.display()));
    }
    let data = std::fs::read(&path).map_err(gone)?;
    let mut have = String::new();
    for b in Sha256::digest(&data).iter() {
        let _ = write!(have, "{b:02x}");
    }
    if have != want {
        return Err(format!(
            "{} is not the one of this LabLink (damaged, or of another version); install LabLink again",
            path.display()
        ));
    }
    Ok(Helper {
        name: name.to_string(),
        path,
        sha256: want,
        size: data.len() as u64,
    })
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || "_-.".contains(*c))
        .take(30)
        .collect()
}

/// `bash`: say why the other program runs. LabLink reads it from stderr.
pub fn fallback(why: &str) -> String {
    format!(
        "echo {} >&2; ",
        shell_quote(&format!("@@relay-fallback {why}"))
    )
}

impl Helper {
    /// `bash`: become the relay, here, where the file is at `path`. Goes on
    /// with `$why` set when that is not possible.
    pub fn exec_here(&self, path: &str, cfg: &str) -> String {
        let p = shell_quote(path);
        format!(
            "if why=$({p} {CHECK}); then exec -a {} {p} {cfg}; fi; \
             echo \"@@relay-fallback it does not run here: $(printf %s \"$why\" | tail -n 1 | cut -c1-200)\" >&2; ",
            self.name
        )
    }

    /// `bash`, on the robot: take the program from the start of the standard
    /// input, check it, and become it. The file is open, and gone, before it
    /// starts. Exactly its bytes are read in every case, also when they cannot
    /// be stored: the relay's own stream follows them.
    pub fn exec_from_stdin(&self, cfg: &str) -> String {
        let (name, sha, size) = (&self.name, &self.sha256, self.size);
        format!(
            "umask 077; f=; why=; trap 'rm -f \"$f\"' EXIT; trap 'exit 1' HUP INT TERM; got=; \
             for d in \"${{XDG_RUNTIME_DIR:-}}\" /tmp /var/tmp \"$HOME\"; do \
               {{ [ -n \"$d\" ] && [ -d \"$d\" ]; }} || continue; \
               g=$(mktemp \"$d/.lablink-relay.XXXXXXXX\" 2>/dev/null) || continue; \
               if ! head -c {size} /dev/zero > \"$g\" 2>/dev/null; then rm -f \"$g\"; continue; fi; \
               if [ -z \"$got\" ]; then got=1; f=$g; head -c {size} | {{ cat > \"$f\"; cat >/dev/null; }} 2>/dev/null; \
                 if ! echo '{sha}  '\"$f\" | sha256sum -c --status - 2>/dev/null; then why='the compiled relay did not arrive intact'; break; fi; \
               else cp \"$f\" \"$g\" 2>/dev/null; rm -f \"$f\"; f=$g; fi; \
               chmod 700 \"$f\"; why=$(\"$f\" {CHECK}); r=$?; \
               if [ $r = 0 ]; then exec 9<\"$f\"; rm -f \"$f\"; trap - EXIT HUP INT TERM; exec -a {name} /proc/self/fd/9 {cfg}; fi; \
               why=\"the compiled relay does not run there: $(printf %s \"$why\" | tail -n 1 | cut -c1-200)\"; \
               [ $r = 126 ] || break; \
             done; \
             [ -n \"$got\" ] || {{ head -c {size} >/dev/null; why='no directory there has room for the compiled relay'; }}; \
             rm -f \"$f\"; trap - EXIT HUP INT TERM; \
             echo \"@@relay-fallback $why\" >&2; "
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    fn sum(data: &[u8]) -> String {
        Sha256::digest(data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// A program that says it is fine, and then what it read and was given.
    const GOOD: &str =
        "#!/bin/bash\n[ \"$1\" = --check ] && { echo ok; exit 0; }\necho \"ran $1 $(cat)\"\n";

    fn lab(program: &str) -> (tempfile::TempDir, Helper) {
        let d = tempfile::tempdir().unwrap();
        let name = "lablink-ros-relay-humble-x86_64";
        std::fs::write(d.path().join(name), program).unwrap();
        let m = format!("other=00,{name}={}", sum(program.as_bytes()));
        let h = find_in(&m, d.path(), "humble", Some("x86_64")).unwrap();
        (d, h)
    }

    #[test]
    fn only_the_helper_of_this_release_is_used() {
        let (d, h) = lab(GOOD);
        assert_eq!(h.size, GOOD.len() as u64);
        let m = format!("{}={}", h.name, h.sha256);
        let find = |m: &str, distro: &str, arch| find_in(m, d.path(), distro, arch).unwrap_err();
        assert!(find("", "humble", Some("x86_64")).contains("without compiled"));
        assert!(find(&m, "jazzy", Some("x86_64")).contains("no compiled relay for ROS 2 jazzy"));
        assert!(find(&m, "humble", Some("aarch64")).contains("on aarch64"));
        assert!(find(&m, "humble", Some("riscv64")).contains("riscv64"));
        assert!(find(&m, "humble", None).contains("not known"));
        assert!(find(&m, "../../x", Some("x86_64")).contains("invalid"));
        // Damaged, or left over from another version.
        std::fs::write(&h.path, "#!/bin/bash\necho evil\n").unwrap();
        assert!(find(&m, "humble", Some("x86_64")).contains("not the one of this LabLink"));
        std::fs::remove_file(&h.path).unwrap();
        assert!(find(&m, "humble", Some("x86_64")).contains("cannot be read"));
    }

    /// Runs what the robot runs, with `input` in place of the SSH session.
    fn robot(h: &Helper, home: &Path, input: &[u8]) -> (String, String) {
        let s = format!("{}echo \"python $(cat)\"", h.exec_from_stdin("'{\"a\":1}'"));
        let mut c = Command::new("bash")
            .args(["--norc", "--noprofile", "-c", &s])
            .env("HOME", home)
            .env("XDG_RUNTIME_DIR", home)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input).unwrap();
        let o = c.wait_with_output().unwrap();
        let t = |b: Vec<u8>| String::from_utf8(b).unwrap().trim().to_string();
        (t(o.stdout), t(o.stderr))
    }

    #[test]
    #[cfg(target_os = "linux")] // what a robot runs: GNU head, /proc
    fn it_travels_with_the_session_and_leaves_nothing() {
        let home = tempfile::tempdir().unwrap();
        let left = || std::fs::read_dir(home.path()).unwrap().count();
        // A script cannot be run from a deleted file: a real program can.
        let program = std::fs::read("/bin/echo").unwrap();
        let (d, _) = lab(GOOD);
        let name = "lablink-ros-relay-humble-x86_64";
        std::fs::write(d.path().join(name), &program).unwrap();
        let m = format!("{name}={}", sum(&program));
        let h = find_in(&m, d.path(), "humble", Some("x86_64")).unwrap();
        let mut input = program.clone();
        input.extend(b"stream");
        assert_eq!(
            robot(&h, home.path(), &input),
            ("{\"a\":1}".into(), "".into())
        );
        assert_eq!(left(), 0);
        // Damaged under way: refused, and the stream after it is untouched.
        input[100] ^= 1;
        let (out, err) = robot(&h, home.path(), &input);
        assert_eq!(out, "python stream");
        assert!(err.contains("@@relay-fallback the compiled relay did not arrive intact"));
        assert_eq!(left(), 0);
    }

    /// Nowhere to put it: its bytes must not be taken for the relay's stream.
    #[test]
    #[cfg(target_os = "linux")] // what a robot runs: GNU head, /proc
    fn without_room_for_it_the_stream_stays_whole() {
        let home = tempfile::tempdir().unwrap();
        let (_d, h) = lab(GOOD);
        let big = Helper {
            size: 3_000_000,
            ..h
        };
        let mut input = vec![b'x'; 3_000_000];
        input.extend(b"stream");
        // A limit on the size of files stands in for a full disk.
        let s = format!(
            "ulimit -f 1000; trap '' XFSZ; {}echo \"python $(cat)\"",
            big.exec_from_stdin("x")
        );
        let mut c = Command::new("bash")
            .args(["--norc", "--noprofile", "-c", &s])
            .env("HOME", home.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(&input).unwrap();
        let o = c.wait_with_output().unwrap();
        assert_eq!(String::from_utf8_lossy(&o.stdout), "python stream\n");
        assert!(String::from_utf8_lossy(&o.stderr).contains("has room"));
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
    }

    #[test]
    fn one_that_does_not_run_says_so_and_gives_way() {
        let home = tempfile::tempdir().unwrap();
        let bad = "#!/bin/bash\necho 'built for ROS 2 jazzy, not humble'; exit 1\n";
        let (_d, h) = lab(bad);
        let (out, err) = robot(&h, home.path(), format!("{bad}stream").as_bytes());
        // Other systems' `head` reads ahead in a pipe; a robot has GNU's.
        if cfg!(target_os = "linux") {
            assert_eq!(out, "python stream");
        }
        assert!(
            err.contains("does not run there: built for ROS 2 jazzy, not humble"),
            "{err}"
        );
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), 0);
        // The same on this computer.
        std::fs::remove_file(&h.path).unwrap();
        lablink_core::program::write_executable(&h.path, bad, 0o755).unwrap();
        let s = h.exec_here(&h.path.display().to_string(), "x");
        let o = Command::new("bash")
            .args(["-c", &format!("{s}echo python")])
            .output()
            .unwrap();
        assert_eq!(o.stdout, b"python\n");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("@@relay-fallback it does not run here")
        );
    }
}
