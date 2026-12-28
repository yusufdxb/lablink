//! ROS 2 on a computer whose system has none: an environment LabLink installs
//! and looks after (macOS), or one of the user's that they pointed it to.
//!
//! The managed one is made by Pixi from RoboStack's packages. Everything is
//! pinned in this program: Pixi by the SHA-256 of its release, every package
//! by the URL and SHA-256 in `managed/<distro>/pixi.lock`. It lives in one
//! directory of LabLink's own, changes no shell file, no system Python and no
//! other Pixi environment, needs no administrator, and is gone when that
//! directory is.

use crate::env::valid_distro;
use lablink_core::program;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

const PIXI_VERSION: &str = "0.87.0";
const PIXI_SHA256: &str = "7883851c1e442d13745b3a1c83c18a760869e55519e6e85177c359faf48d29f1";

/// Distribution, manifest, lock file.
const DISTROS: [(&str, &str, &str); 2] = [
    (
        "humble",
        include_str!("../managed/humble/pixi.toml"),
        include_str!("../managed/humble/pixi.lock"),
    ),
    (
        "jazzy",
        include_str!("../managed/jazzy/pixi.toml"),
        include_str!("../managed/jazzy/pixi.lock"),
    ),
];

const LIMIT: Duration = Duration::from_secs(45 * 60);
/// What an installation takes, roughly, before it begins.
const NEEDS_BYTES: u64 = 3 << 30;

/// A ROS 2 installation in a directory of its own (a conda prefix).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Install {
    pub distro: String,
    pub prefix: String,
    pub managed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "state", content = "why")]
pub enum State {
    Missing,
    /// An installation that was interrupted; it goes on where it stopped.
    Unfinished,
    /// It lost files.
    Broken(String),
    Ready,
    /// Works; this LabLink has newer packages for it.
    Outdated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Ready {
    lock_sha256: String,
    pixi: String,
    installed_ms: u64,
}

/// Whether this LabLink can install one here.
pub fn supported() -> bool {
    cfg!(all(target_os = "macos", target_arch = "aarch64"))
}

pub fn distros() -> impl Iterator<Item = &'static str> {
    DISTROS.iter().map(|d| d.0)
}

fn sources(distro: &str) -> Result<(&'static str, &'static str), String> {
    DISTROS
        .iter()
        .find(|d| d.0 == distro)
        .map(|d| (d.1, d.2))
        .ok_or_else(|| {
            format!("LabLink has no ROS 2 environment for '{distro}' (it has humble and jazzy)")
        })
}

/// `~/Library/Application Support/LabLink/ros`, or `lablink-ros` in
/// `$LABLINK_ROS_DIR`: whatever is deleted is in a directory of this name. A
/// LabLink with a state directory of its own (a trial, a test) keeps its ROS
/// there too, so that it never changes the real one's.
pub fn root() -> PathBuf {
    std::env::var_os("LABLINK_ROS_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join("lablink-ros"))
        .or_else(|| {
            std::env::var_os("LABLINK_STATE_DIR")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join("Application Support/ros"))
        })
        .unwrap_or_else(|| {
            lablink_core::paths::home().join("Library/Application Support/LabLink/ros")
        })
}

/// One directory of ours, whichever way it is reached.
pub struct Home {
    pub dir: PathBuf,
}

impl Default for Home {
    fn default() -> Self {
        Home { dir: root() }
    }
}

fn hex(data: &[u8]) -> String {
    let mut s = String::new();
    for b in Sha256::digest(data).iter() {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn private_dir(p: &Path) -> Result<(), String> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(p)
        .map_err(|e| format!("cannot create {}: {e}", p.display()))
}

/// Replaces `p` in one step.
fn put(p: &Path, text: &str) -> Result<(), String> {
    let t = p.with_extension("new");
    std::fs::write(&t, text)
        .and_then(|()| std::fs::rename(&t, p))
        .map_err(|e| format!("cannot write {}: {e}", p.display()))
}

/// A directory with spaces is fine; quotes and control characters are not.
pub fn valid_prefix(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 512
        && !s.split('/').any(|c| c == "..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+@ ".contains(c))
}

/// Nobody but the user (and root) could have replaced what LabLink starts
/// in `p`.
pub fn trusted_prefix(p: &Path) -> Result<(), String> {
    for program in ["bin/ros2", "bin/python3"] {
        program::trusted_executable(&p.join(program)).map_err(|e| {
            format!(
                "not using ROS in {}: {e}. `chmod -R go-w` on that folder makes it yours alone",
                p.display()
            )
        })?;
    }
    Ok(())
}

/// Which distribution is installed in the prefix `p`.
pub fn distro_in(p: &Path) -> Option<String> {
    if !p.join("setup.bash").is_file() || !p.join("bin/ros2").is_file() {
        return None;
    }
    let mut found = None;
    for e in std::fs::read_dir(p.join("conda-meta")).ok()?.flatten() {
        let n = e.file_name().into_string().ok()?;
        if let Some((d, _)) = n.strip_prefix("ros-").and_then(|r| r.split_once("-rclpy-")) {
            found = Some(d.to_string());
        }
    }
    found.filter(|d| valid_distro(d))
}

impl Home {
    fn env_dir(&self, distro: &str) -> PathBuf {
        self.dir.join("envs").join(distro)
    }

    pub fn prefix(&self, distro: &str) -> PathBuf {
        self.env_dir(distro).join(".pixi/envs/default")
    }

    fn marker(&self, distro: &str) -> PathBuf {
        self.env_dir(distro).join("ready.json")
    }

    fn chosen_file(&self) -> PathBuf {
        self.dir.join("existing.json")
    }

    /// Environments of the user's own that they told LabLink to use.
    pub fn chosen(&self) -> BTreeMap<String, String> {
        std::fs::read_to_string(self.chosen_file())
            .ok()
            .and_then(|t| serde_json::from_str::<BTreeMap<String, String>>(&t).ok())
            .unwrap_or_default()
    }

    /// Use the user's own environment at `prefix`. LabLink never changes it.
    pub fn choose(&self, prefix: &Path) -> Result<Install, String> {
        let p = prefix
            .canonicalize()
            .map_err(|e| format!("cannot open {}: {e}", prefix.display()))?;
        let s = p.display().to_string();
        if !valid_prefix(&s) {
            return Err(format!("LabLink cannot use a path like {s}"));
        }
        trusted_prefix(&p)?;
        let distro = distro_in(&p).ok_or_else(|| {
            format!("{s} is not a ROS 2 environment (a Pixi or Conda prefix with bin/ros2 and setup.bash)")
        })?;
        private_dir(&self.dir)?;
        let mut all = self.chosen();
        all.insert(distro.clone(), s.clone());
        put(
            &self.chosen_file(),
            &serde_json::to_string_pretty(&all).unwrap_or_default(),
        )?;
        Ok(Install {
            distro,
            prefix: s,
            managed: false,
        })
    }

    /// Stop using the user's own environment for `distro`.
    pub fn unchoose(&self, distro: &str) -> Result<bool, String> {
        let mut all = self.chosen();
        let had = all.remove(distro).is_some();
        if had {
            put(
                &self.chosen_file(),
                &serde_json::to_string_pretty(&all).unwrap_or_default(),
            )?;
        }
        Ok(had)
    }

    /// What can be used now: the user's choice before LabLink's own.
    pub fn installs(&self) -> Vec<Install> {
        let mut v: Vec<Install> = self
            .chosen()
            .into_iter()
            .filter(|(d, p)| {
                let at = Path::new(p);
                valid_prefix(p)
                    && distro_in(at).as_deref() == Some(d.as_str())
                    && trusted_prefix(at).is_ok()
            })
            .map(|(distro, prefix)| Install {
                distro,
                prefix,
                managed: false,
            })
            .collect();
        for d in distros() {
            // One that lost files is not offered, so that connecting offers
            // to install it again.
            let whole = || {
                matches!(self.state(d, true), State::Ready | State::Outdated)
                    && trusted_prefix(&self.prefix(d)).is_ok()
            };
            if !v.iter().any(|i| i.distro == d) && whole() {
                v.push(Install {
                    distro: d.into(),
                    prefix: self.prefix(d).display().to_string(),
                    managed: true,
                });
            }
        }
        v
    }

    fn ready(&self, distro: &str) -> Option<Ready> {
        let r = serde_json::from_str(&std::fs::read_to_string(self.marker(distro)).ok()?).ok()?;
        self.prefix(distro).join("bin/ros2").is_file().then_some(r)
    }

    /// `thorough`: also look for every file of every package.
    pub fn state(&self, distro: &str, thorough: bool) -> State {
        if !self.env_dir(distro).exists() {
            return State::Missing;
        }
        let Some(r) = self.ready(distro) else {
            return State::Unfinished;
        };
        if thorough {
            match missing_files(&self.prefix(distro)) {
                Ok(0) => {}
                Ok(n) => return State::Broken(format!("{n} files are missing")),
                Err(e) => return State::Broken(e),
            }
        }
        match sources(distro) {
            Ok((_, lock)) if hex(lock.as_bytes()) != r.lock_sha256 => State::Outdated,
            _ => State::Ready,
        }
    }

    /// One installation or removal at a time, whoever asks.
    fn lock(&self) -> Result<std::fs::File, String> {
        private_dir(&self.dir)?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(self.dir.join("lock"))
            .map_err(|e| format!("cannot lock {}: {e}", self.dir.display()))?;
        // SAFETY: flock on a valid descriptor owned by `f`.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("another LabLink window or command is changing the ROS environments; wait until it is done".into());
        }
        Ok(f)
    }

    /// Install or finish `distro`. Interrupted at any point, the next call
    /// goes on from what is there; until it is complete nothing uses it.
    pub fn install(
        &self,
        distro: &str,
        say: &dyn Fn(&str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Install, String> {
        let (manifest, lock_text) = sources(distro)?;
        if !supported() {
            return Err("LabLink installs a ROS 2 environment only on a Mac with Apple silicon; on Linux use your distribution's packages".into());
        }
        if os_major().is_some_and(|v| v < 14) {
            return Err("the ROS 2 packages for the Mac need macOS 14 or newer".into());
        }
        let _lock = self.lock()?;
        let dir = self.env_dir(distro);
        let done = Install {
            distro: distro.into(),
            prefix: self.prefix(distro).display().to_string(),
            managed: true,
        };
        if self.state(distro, true) == State::Ready {
            only_mine(&dir)?;
            return Ok(done);
        }
        if let Some(free) = free_bytes(&self.dir) {
            if free < NEEDS_BYTES {
                return Err(format!(
                    "not enough room: {} GB are free, the installation needs about {} GB while it runs",
                    free >> 30,
                    NEEDS_BYTES >> 30
                ));
            }
        }
        private_dir(&dir)?;
        let _ = std::fs::remove_file(self.marker(distro));
        put(&dir.join("pixi.toml"), manifest)?;
        put(&dir.join("pixi.lock"), lock_text)?;
        let pixi = self.pixi(say, cancelled)?;
        say(&format!("Downloading and installing ROS 2 {distro}"));
        self.run_pixi(&pixi, distro, "default", say, cancelled)?;
        say("Checking the installation");
        let lost = missing_files(&self.prefix(distro))?;
        if lost > 0 {
            return Err(format!(
                "{lost} files are missing after the installation; repair it"
            ));
        }
        only_mine(&dir)?;
        trusted_prefix(&self.prefix(distro))?;
        self.try_out(distro)?;
        let r = Ready {
            lock_sha256: hex(lock_text.as_bytes()),
            pixi: PIXI_VERSION.into(),
            installed_ms: lablink_core::time::now_ms(),
        };
        put(
            &self.marker(distro),
            &serde_json::to_string_pretty(&r).unwrap_or_default(),
        )?;
        Ok(done)
    }

    /// Start over with the environment itself; packages that were downloaded
    /// before are used again.
    pub fn repair(
        &self,
        distro: &str,
        say: &dyn Fn(&str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Install, String> {
        sources(distro)?;
        {
            let _lock = self.lock()?;
            say("Removing the damaged environment");
            let _ = std::fs::remove_file(self.marker(distro));
            remove_tree(&self.env_dir(distro))?;
        }
        self.install(distro, say, cancelled)
    }

    /// The tools to build message packages of the user's own.
    pub fn install_build_tools(
        &self,
        distro: &str,
        say: &dyn Fn(&str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<PathBuf, String> {
        self.install(distro, say, cancelled)?;
        let _lock = self.lock()?;
        let p = self.env_dir(distro).join(".pixi/envs/build");
        let pixi = self.pixi(say, cancelled)?;
        say("Installing the build tools");
        self.run_pixi(&pixi, distro, "build", say, cancelled)?;
        only_mine(&p)?;
        Ok(p)
    }

    /// Remove the managed environment; with the last one also Pixi and the
    /// downloaded packages. The user's own environments are only forgotten.
    pub fn remove(&self, distro: &str) -> Result<bool, String> {
        sources(distro)?;
        let _lock = self.lock()?;
        let dir = self.env_dir(distro);
        let had = dir.exists();
        let _ = std::fs::remove_file(self.marker(distro));
        remove_tree(&dir)?;
        if !distros().any(|d| self.env_dir(d).exists()) {
            for d in ["tools", "cache", "pixi-home", "envs", "run"] {
                remove_tree(&self.dir.join(d))?;
            }
        }
        Ok(had)
    }

    /// Pixi itself: this release, checked, for LabLink alone.
    fn pixi(&self, say: &dyn Fn(&str), cancelled: &dyn Fn() -> bool) -> Result<PathBuf, String> {
        let tools = self.dir.join("tools").join(format!("pixi-{PIXI_VERSION}"));
        let bin = tools.join("pixi");
        let archive = tools.join("pixi.tar.gz");
        // Unpacked again from the checked archive each time: cheap, and what
        // runs is what was checked.
        let good = |p: &Path| std::fs::read(p).is_ok_and(|b| hex(&b) == PIXI_SHA256);
        if !good(&archive) {
            say("Downloading the package manager (Pixi)");
            private_dir(&tools)?;
            let part = tools.join("pixi.part");
            let url = format!("https://github.com/prefix-dev/pixi/releases/download/v{PIXI_VERSION}/pixi-aarch64-apple-darwin.tar.gz");
            let mut c = program::command("curl").map_err(|e| format!("cannot run curl: {e}"))?;
            c.args([
                "-sSfL",
                "--proto",
                "=https",
                "--retry",
                "3",
                "--connect-timeout",
                "20",
                "-o",
            ])
            .arg(&part)
            .arg(&url);
            supervise(c, Duration::from_secs(600), cancelled, &mut || {})
                .map_err(|e| format!("could not download Pixi: {e}"))?;
            if !good(&part) {
                let _ = std::fs::remove_file(&part);
                return Err(
                    "the downloaded Pixi is not the release LabLink expects; nothing was installed"
                        .into(),
                );
            }
            std::fs::rename(&part, &archive).map_err(|e| e.to_string())?;
        }
        let mut c = program::command("tar").map_err(|e| format!("cannot run tar: {e}"))?;
        c.arg("-xzf")
            .arg(&archive)
            .arg("-C")
            .arg(&tools)
            .arg("pixi");
        supervise(c, Duration::from_secs(60), cancelled, &mut || {})
            .map_err(|e| format!("could not unpack Pixi: {e}"))?;
        Ok(bin)
    }

    fn run_pixi(
        &self,
        pixi: &Path,
        distro: &str,
        which: &str,
        say: &dyn Fn(&str),
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), String> {
        let dir = self.env_dir(distro);
        let total = sources(distro).map_or(0, |(_, l)| package_count(l, which));
        let mut c = std::process::Command::new(pixi);
        c.args([
            "install",
            "--frozen",
            "--no-config",
            "--no-progress",
            "-e",
            which,
        ])
        .arg("--manifest-path")
        .arg(dir.join("pixi.toml"));
        // Nothing of the user's: another configuration, a mirror or a login
        // would make this another environment than the one that was tested.
        c.env_clear()
            .env("HOME", lablink_core::paths::home())
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("LC_ALL", "C")
            .env("PIXI_HOME", self.dir.join("pixi-home"))
            .env("PIXI_CACHE_DIR", self.dir.join("cache"))
            .env(
                "RATTLER_AUTH_FILE",
                self.dir.join("pixi-home/no-credentials.json"),
            );
        for k in [
            "TMPDIR",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "NO_PROXY",
            "no_proxy",
            "SSL_CERT_FILE",
        ] {
            if let Some(v) = std::env::var_os(k) {
                c.env(k, v);
            }
        }
        let (meta, cache) = (
            dir.join(".pixi/envs").join(which).join("conda-meta"),
            self.dir.join("cache/pkgs"),
        );
        let mut last = String::new();
        let mut tick = || {
            let count = |p: &Path, ext: &str| {
                std::fs::read_dir(p).map_or(0, |d| {
                    d.flatten()
                        .filter(|e| ext.is_empty() == e.path().is_dir())
                        .filter(|e| {
                            ext.is_empty() || e.path().extension().is_some_and(|x| x == ext)
                        })
                        .count()
                })
            };
            let (linked, fetched) = (count(&meta, "json").min(total), count(&cache, ""));
            let now = if linked > 0 {
                format!("Installing ROS 2 {distro}: {linked} of {total} packages")
            } else {
                format!(
                    "Downloading ROS 2 {distro}: {} of {total} packages",
                    fetched.min(total)
                )
            };
            if now != last {
                say(&now);
                last = now;
            }
        };
        supervise(c, LIMIT, cancelled, &mut tick)
            .map_err(|e| format!("could not install ROS 2 {distro}: {e}"))
    }

    /// It is only ready when ROS starts in it with both kinds of DDS.
    fn try_out(&self, distro: &str) -> Result<(), String> {
        let q = crate::script::QueryEnv {
            root: Some(self.prefix(distro).display().to_string()),
            ..crate::script::QueryEnv::new(distro)
        };
        let body = format!(
            "{}for r in rmw_cyclonedds_cpp rmw_fastrtps_cpp; do RMW_IMPLEMENTATION=$r python3 -I -c 'import rclpy, sros2, std_msgs.msg, sensor_msgs.msg; assert rclpy.get_rmw_implementation_identifier()' || exit 1; done",
            q.tool_prelude()
        );
        let mut c = program::command("bash").map_err(|e| e.to_string())?;
        c.args(["--norc", "--noprofile", "-c", &body])
            .current_dir("/");
        supervise(c, Duration::from_secs(180), &|| false, &mut || {})
            .map_err(|e| format!("ROS 2 {distro} was installed but does not start: {e}"))
    }

    /// Bytes on disk, for a person.
    pub fn size(&self, distro: &str) -> u64 {
        tree_size(&self.env_dir(distro))
    }

    /// Where a compiled relay finds the libraries of `prefix`: a directory of
    /// LabLink's with the program and a link `lib`, which is its `rpath`.
    pub fn place_helper(
        &self,
        prefix: &str,
        helper: &crate::helper::Helper,
    ) -> Result<PathBuf, String> {
        let dir = self
            .dir
            .join("run")
            .join(&hex(format!("{prefix}\n{}", helper.sha256).as_bytes())[..16]);
        private_dir(&dir)?;
        let (lib, at) = (Path::new(prefix).join("lib"), dir.join("lib"));
        if std::fs::read_link(&at).ok().as_deref() != Some(lib.as_path()) {
            let _ = std::fs::remove_file(&at);
            match std::os::unix::fs::symlink(&lib, &at) {
                Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                    return Err(e.to_string())
                }
                _ => {}
            }
        }
        let to = dir.join(&helper.name);
        if !std::fs::read(&to).is_ok_and(|b| hex(&b) == helper.sha256) {
            let data = std::fs::read(&helper.path).map_err(|e| e.to_string())?;
            if hex(&data) != helper.sha256 {
                return Err("the compiled relay changed while it was copied".into());
            }
            let part = dir.join(format!(".{}", crate::probe::token()));
            std::fs::write(&part, &data)
                .and_then(|()| {
                    std::fs::set_permissions(
                        &part,
                        std::os::unix::fs::PermissionsExt::from_mode(0o700),
                    )
                })
                .and_then(|()| std::fs::rename(&part, &to))
                .map_err(|e| format!("cannot write {}: {e}", to.display()))?;
        }
        Ok(to)
    }
}

/// Runs `c` in a process group of its own, so that cancelling ends all of it.
fn supervise(
    mut c: std::process::Command,
    limit: Duration,
    cancelled: &dyn Fn() -> bool,
    tick: &mut dyn FnMut(),
) -> Result<(), String> {
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| e.to_string())?;
    let err = child.stderr.take();
    let said = std::thread::spawn(move || {
        let mut keep: Vec<u8> = vec![];
        let mut buf = [0u8; 4096];
        if let Some(mut e) = err {
            while let Ok(n) = e.read(&mut buf) {
                if n == 0 {
                    break;
                }
                keep.extend(&buf[..n]);
                let cut = keep.len().saturating_sub(16 * 1024);
                keep.drain(..cut);
            }
        }
        String::from_utf8_lossy(&keep).into_owned()
    });
    let t = Instant::now();
    let mut next = Instant::now();
    let why = loop {
        match child.try_wait() {
            Ok(Some(s)) if s.success() => return Ok(()),
            Ok(Some(_)) => break None,
            Ok(None) => {}
            Err(e) => break Some(e.to_string()),
        }
        if cancelled() {
            break Some("cancelled".into());
        }
        if t.elapsed() > limit {
            break Some(format!(
                "it took longer than {} minutes",
                limit.as_secs() / 60
            ));
        }
        if next <= Instant::now() {
            tick();
            next = Instant::now() + Duration::from_millis(500);
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    if let Some(w) = why {
        // SAFETY: the process group of a child that is not reaped yet.
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let _ = child.wait();
        return Err(w);
    }
    let text = said.join().unwrap_or_default();
    let mut lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines.drain(..lines.len().saturating_sub(4));
    Err(lablink_core::printable(&lines.join(" "))
        .chars()
        .take(600)
        .collect())
}

/// Packages of environment `which` in a lock file of Pixi.
fn package_count(lock: &str, which: &str) -> usize {
    let mut inside = false;
    let mut n = 0;
    for l in lock.lines() {
        if l == "packages:" {
            break;
        }
        if l.starts_with("  ") && !l.starts_with("   ") {
            inside = l.trim() == format!("{which}:");
        } else if inside && l.trim_start().starts_with("- conda:") {
            n += 1;
        }
    }
    n
}

/// How many files the packages of `prefix` should have and do not.
fn missing_files(prefix: &Path) -> Result<usize, String> {
    #[derive(Deserialize)]
    struct Meta {
        #[serde(default)]
        files: Vec<String>,
    }
    let dir = prefix.join("conda-meta");
    let list =
        std::fs::read_dir(&dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    let (mut lost, mut packages) = (0, 0);
    for e in list.flatten() {
        let p = e.path();
        if p.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let m: Meta = std::fs::read_to_string(&p)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .ok_or_else(|| format!("{} is damaged", p.display()))?;
        packages += 1;
        // Python writes its compiled files itself, and may replace them.
        lost += m
            .files
            .iter()
            .filter(|f| !f.ends_with(".pyc") && prefix.join(f).symlink_metadata().is_err())
            .count();
    }
    if packages == 0 {
        return Err("no packages are installed".into());
    }
    Ok(lost)
}

/// Nobody else may write below `p`. Packages bring files their group may
/// write, and on macOS every account of the computer is in that group.
fn only_mine(p: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let fail = |e: std::io::Error| format!("cannot protect {}: {e}", p.display());
    let m = p.symlink_metadata().map_err(fail)?;
    if m.is_symlink() {
        return Ok(());
    }
    let mode = m.permissions().mode();
    if mode & 0o022 != 0 {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode & 0o7755))
            .map_err(fail)?;
    }
    if m.is_dir() {
        for e in std::fs::read_dir(p).map_err(fail)? {
            only_mine(&e.map_err(fail)?.path())?;
        }
    }
    Ok(())
}

fn remove_tree(p: &Path) -> Result<(), String> {
    match std::fs::remove_dir_all(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("cannot remove {}: {e}", p.display()))
        }
        _ => Ok(()),
    }
}

fn tree_size(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = p.symlink_metadata() else {
        return 0;
    };
    if !m.is_dir() {
        return m.blocks() * 512;
    }
    std::fs::read_dir(p).map_or(0, |d| d.flatten().map(|e| tree_size(&e.path())).sum())
}

fn free_bytes(p: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    // SAFETY: a zeroed statvfs is valid, and `c` outlives the call.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    #[allow(clippy::unnecessary_cast)]
    Some(s.f_bavail as u64 * s.f_frsize as u64)
}

fn os_major() -> Option<u32> {
    let out = program::command("sw_vers")
        .ok()?
        .arg("-productVersion")
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .split('.')
        .next()?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn home() -> (tempfile::TempDir, Home) {
        let t = tempfile::tempdir().unwrap();
        let h = Home {
            dir: t
                .path()
                .canonicalize()
                .unwrap()
                .join("Application Support/ros"),
        };
        (t, h)
    }

    fn fake(p: &Path, distro: &str) {
        std::fs::create_dir_all(p.join("bin")).unwrap();
        std::fs::create_dir_all(p.join("conda-meta")).unwrap();
        std::fs::write(p.join("setup.bash"), "").unwrap();

        lablink_core::program::write_executable(&p.join("bin/python3"), "#!/bin/sh\n", 0o755)
            .unwrap();

        lablink_core::program::write_executable(&p.join("bin/ros2"), "#!/bin/sh\n", 0o755).unwrap();
        let m = format!("{{\"files\":[\"bin/ros2\",\"x{}.pyc\"]}}", 1);
        std::fs::write(
            p.join(format!("conda-meta/ros-{distro}-rclpy-3.3.22-1.json")),
            m,
        )
        .unwrap();
    }

    #[test]
    fn everything_is_pinned() {
        for (d, manifest, lock) in DISTROS {
            assert!(package_count(lock, "default") > 100, "{d}");
            assert!(package_count(lock, "build") > package_count(lock, "default"));
            assert!(
                manifest.contains(&format!("ros-{d}-sros2")) && manifest.contains("cryptography")
            );
            // Each package in the list has a hash.
            let list = lock.split("\npackages:\n").nth(1).unwrap();
            let (n, s) = (
                list.matches("- conda: https://").count(),
                list.matches("\n  sha256: ").count(),
            );
            assert!(n > 100 && n == s, "{d}: {n} packages, {s} hashes");
        }
    }

    #[test]
    fn unfinished_and_damaged_ones_are_not_used() {
        let (_t, h) = home();
        assert_eq!(h.state("humble", true), State::Missing);
        fake(&h.prefix("humble"), "humble");
        assert_eq!(h.state("humble", false), State::Unfinished);
        assert!(h.installs().is_empty(), "not ready, so not offered");
        let r = |lock: &str| {
            serde_json::json!({"lock_sha256": lock, "pixi": "x", "installed_ms": 1}).to_string()
        };
        std::fs::write(
            h.marker("humble"),
            r(&hex(sources("humble").unwrap().1.as_bytes())),
        )
        .unwrap();
        assert_eq!(h.state("humble", true), State::Ready);
        assert!(h.installs()[0].managed);
        std::fs::write(h.marker("humble"), r("0")).unwrap();
        assert_eq!(h.state("humble", true), State::Outdated);
        assert_eq!(h.installs().len(), 1, "an older one still works");
        // It lost a file: not offered any more, so that it is repaired.
        let lib = h.prefix("humble").join("lib/librclcpp.dylib");
        std::fs::create_dir_all(lib.parent().unwrap()).unwrap();
        std::fs::write(&lib, "").unwrap();
        std::fs::write(
            h.prefix("humble")
                .join("conda-meta/ros-humble-rclcpp-1.json"),
            r#"{"files":["lib/librclcpp.dylib"]}"#,
        )
        .unwrap();
        assert_eq!(h.installs().len(), 1);
        std::fs::remove_file(&lib).unwrap();
        assert!(h.installs().is_empty());
        std::fs::remove_file(h.prefix("humble").join("setup.bash")).unwrap();
        std::fs::remove_file(h.prefix("humble").join("bin/ros2")).unwrap();
        assert_eq!(h.state("humble", true), State::Unfinished);
    }

    #[test]
    fn the_users_environment_comes_first_and_survives_removal() {
        let (t, h) = home();
        let own = t.path().canonicalize().unwrap().join("my env");
        fake(&own, "jazzy");
        assert!(h.choose(t.path()).unwrap_err().contains("ros2"));
        let i = h.choose(&own).unwrap();
        assert_eq!((i.distro.as_str(), i.managed), ("jazzy", false));
        assert_eq!(h.installs(), [i]);
        assert!(!h.remove("jazzy").unwrap());
        assert!(own.join("bin/ros2").exists());
        assert!(h.unchoose("jazzy").unwrap() && h.installs().is_empty());
        // Others could replace what LabLink would run: now, or later on.
        // (A group of the user alone, as on Ubuntu, is trusted; macOS has none.)
        h.choose(&own).unwrap();
        let shared = if cfg!(target_os = "macos") {
            0o775
        } else {
            0o777
        };
        std::fs::set_permissions(
            own.join("bin/python3"),
            std::fs::Permissions::from_mode(shared),
        )
        .unwrap();
        assert!(h.installs().is_empty());
        std::fs::set_permissions(own.join("bin/ros2"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
        assert!(h.choose(&own).is_err());
    }

    #[test]
    fn cancelling_ends_the_whole_group_and_failures_say_why() {
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", "sleep 30 & sleep 30"]);
        let t = Instant::now();
        assert_eq!(
            supervise(c, Duration::from_secs(20), &|| true, &mut || {}),
            Err("cancelled".into())
        );
        assert!(t.elapsed() < Duration::from_secs(5));
        let mut c = std::process::Command::new("/bin/sh");
        c.args(["-c", "echo no route to host >&2; exit 3"]);
        assert_eq!(
            supervise(c, Duration::from_secs(20), &|| false, &mut || {}),
            Err("no route to host".into())
        );
    }

    #[test]
    fn what_was_installed_is_the_users_alone() {
        let (_t, h) = home();
        let p = h.prefix("humble");
        fake(&p, "humble");
        let mode = |m| std::fs::Permissions::from_mode(m);
        std::fs::set_permissions(p.join("bin/python3"), mode(0o775)).unwrap();
        std::fs::set_permissions(p.join("bin"), mode(0o777)).unwrap();
        std::os::unix::fs::symlink("/usr/bin/true", p.join("link")).unwrap();
        assert!(trusted_prefix(&p).unwrap_err().contains("chmod -R go-w"));
        only_mine(&h.env_dir("humble")).unwrap();
        trusted_prefix(&p).unwrap();
        let m = p.join("bin/python3").metadata().unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn prefixes() {
        assert!(valid_prefix(
            "/Users/u/Library/Application Support/LabLink/ros"
        ));
        for bad in ["relative", "/a/../b", "/a'b", "/a\"b", "/a$(id)", "/a\nb"] {
            assert!(!valid_prefix(bad), "{bad}");
        }
    }
}
