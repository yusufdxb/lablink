//! LabLink.app on macOS: replace the installed app (from a `.app` or a
//! `.dmg`), roll that back, and uninstall. Configuration, pins and SSH keys
//! are never written; updates compare their SHA-256 before and after.

use crate::launchd::Profile;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The `.app` that holds `exe` (`X.app/Contents/MacOS/<program>`).
pub fn bundle_of(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    let app = contents.parent()?;
    (macos.file_name()? == "MacOS"
        && contents.file_name()? == "Contents"
        && app.extension()? == "app")
        .then(|| app.to_path_buf())
}

/// A build made with `LABLINK_QUAL_ENV_FILE`: it carries its own
/// environment and must never take over the normal installation.
pub fn is_qualification(app: &Path) -> bool {
    std::fs::read_to_string(app.join("Contents/Info.plist"))
        .is_ok_and(|s| s.contains("<key>LSEnvironment</key>"))
}

/// Whether `path` is inside `app`, seen through links on both sides.
pub fn is_inside(path: &Path, app: &Path) -> bool {
    let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    real(path).starts_with(real(app))
}

/// Run a system tool; its standard output and error.
fn tool(name: &str, args: &[&OsStr]) -> Result<(String, String), String> {
    let out = lablink_core::program::command(name)
        .map_err(|e| format!("cannot run {name}: {e}"))?
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {name}: {e}"))?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    if out.status.success() {
        Ok((text(&out.stdout), text(&out.stderr)))
    } else {
        Err(format!(
            "{name} failed ({}): {}",
            out.status,
            lablink_core::printable(text(&out.stderr).trim())
        ))
    }
}

fn os(s: &str) -> &OsStr {
    OsStr::new(s)
}

/// SHA-256 of each file, in the order given.
fn sha256(files: &[PathBuf]) -> Result<Vec<String>, String> {
    if files.is_empty() {
        return Ok(Vec::new());
    }
    let mut args = vec![os("-a"), os("256"), os("--")];
    args.extend(files.iter().map(|f| f.as_os_str()));
    let (out, _) = tool("shasum", &args)?;
    let sums: Vec<String> = out
        .lines()
        .filter_map(|l| l.trim_start_matches('\\').split_whitespace().next())
        .map(str::to_string)
        .collect();
    if sums.len() == files.len() {
        Ok(sums)
    } else {
        Err("shasum did not report every file".into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInfo {
    pub version: String,
    pub commit: String,
    pub bundle_id: String,
    pub team: Option<String>,
}

/// The first line `program` of `app` prints for `arg`. No daemon is asked:
/// `lablink version` gets a socket that does not exist.
fn says(app: &Path, program: &str, arg: &str) -> Result<String, String> {
    let p = app.join("Contents/MacOS").join(program);
    let out = Command::new(&p)
        .arg(arg)
        .env("LABLINK_SOCKET", "/nonexistent/lablink.sock")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run {}: {e}", p.display()))?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string())
}

/// The `commit=` line of the sealed build record.
fn recorded_commit(app: &Path) -> Result<(String, String), String> {
    let text = std::fs::read_to_string(app.join("Contents/Resources/BUILDINFO"))
        .map_err(|e| format!("{}: no BUILDINFO: {e}", app.display()))?;
    let commit = text
        .lines()
        .find_map(|l| l.strip_prefix("commit="))
        .filter(|c| !c.is_empty())
        .ok_or_else(|| format!("{}: BUILDINFO names no commit", app.display()))?
        .to_string();
    Ok((commit, text))
}

/// Bundle identifier and signing team of a sealed app, without running
/// anything in it.
fn signer(app: &Path) -> Result<(String, Option<String>), String> {
    if !app.join("Contents/MacOS/lablinkd").is_file() {
        return Err(format!("{} is not a LabLink app", app.display()));
    }
    tool(
        "codesign",
        &[os("--verify"), os("--strict"), app.as_os_str()],
    )
    .map_err(|e| format!("{}: signature check failed: {e}", app.display()))?;
    let (_, details) = tool("codesign", &[os("-dv"), app.as_os_str()])?;
    let field = |k: &str| details.lines().find_map(|l| l.strip_prefix(k));
    Ok((
        field("Identifier=")
            .ok_or("the app's signature names no identifier")?
            .to_string(),
        field("TeamIdentifier=")
            .filter(|t| *t != "not set")
            .map(str::to_string),
    ))
}

/// Marked by a browser as downloaded, and not yet allowed by the user.
fn blocked_download(path: &Path) -> bool {
    // "flags;time;program;id", flags in hex; 0x40: the user allowed it.
    tool(
        "xattr",
        &[os("-p"), os("com.apple.quarantine"), path.as_os_str()],
    )
    .ok()
    .and_then(|(mark, _)| u32::from_str_radix(mark.split(';').next()?.trim(), 16).ok())
    .is_some_and(|flags| flags & 0x40 == 0)
}

/// The new app is the same app, from whoever signed the installed one.
fn same_app(
    (old_id, old_team): (&str, Option<&str>),
    (new_id, new_team): (&str, Option<&str>),
) -> Result<(), String> {
    if old_id != new_id {
        return Err(format!(
            "this app is {old_id}, the new one {new_id}: not the same app"
        ));
    }
    if old_team.is_some() && old_team != new_team {
        return Err(format!(
            "this app is signed by team {}, the new one by {}; nothing was changed",
            old_team.unwrap_or_default(),
            new_team.unwrap_or("no team")
        ));
    }
    Ok(())
}

/// A sealed LabLink app: its signature holds, and what it is.
pub fn inspect(app: &Path) -> Result<AppInfo, String> {
    let (bundle_id, team) = signer(app)?;
    let daemon = says(app, "lablinkd", "--version")?;
    let version = daemon
        .strip_prefix("lablinkd ")
        .and_then(|v| v.split_whitespace().next())
        .ok_or_else(|| format!("{}: lablinkd names no version", app.display()))?;
    Ok(AppInfo {
        version: version.to_string(),
        commit: recorded_commit(app)?.0,
        bundle_id,
        team,
    })
}

/// [`inspect`], and that all programs are the one build `BUILDINFO` records.
pub fn verify(app: &Path) -> Result<AppInfo, String> {
    let info = inspect(app)?;
    for (program, arg) in [("lablink", "version"), ("lablink-gui", "--version")] {
        let want = format!("{program} {} (commit {})", info.version, info.commit);
        let got = says(app, program, arg)?;
        if got != want {
            return Err(format!(
                "{program} says '{got}', not '{want}': not one build"
            ));
        }
    }
    // `lablinkd --version` names no commit; the program carries it.
    let daemon = std::fs::read(app.join("Contents/MacOS/lablinkd")).map_err(|e| e.to_string())?;
    if !daemon
        .windows(info.commit.len())
        .any(|w| w == info.commit.as_bytes())
    {
        return Err("lablinkd is not the build BUILDINFO records".into());
    }
    let (_, buildinfo) = recorded_commit(app)?;
    for b in ["lablink", "lablinkd"] {
        let want = buildinfo
            .lines()
            .find_map(|l| l.strip_suffix(b)?.strip_suffix("  "))
            .ok_or_else(|| format!("BUILDINFO has no checksum for {b}"))?;
        if sha256(&[app.join("Contents/MacOS").join(b)])?[0] != want {
            return Err(format!("{b} does not match its checksum in BUILDINFO"));
        }
    }
    Ok(info)
}

/// The checksum a disk image must have: `--sha256`, else its line in the
/// `SHA256SUMS` beside it.
fn expected_sum(dmg: &Path, given: Option<&str>) -> Result<String, String> {
    if let Some(s) = given {
        return Ok(s.trim().to_ascii_lowercase());
    }
    let sums = dmg.with_file_name("SHA256SUMS");
    let name = dmg
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or("bad disk image name")?;
    let text = std::fs::read_to_string(&sums).map_err(|e| {
        format!(
            "a disk image needs its checksum: pass --sha256, or put SHA256SUMS beside it ({}: {e})",
            sums.display()
        )
    })?;
    text.lines()
        .find_map(|l| {
            let (sum, file) = l.split_once(char::is_whitespace)?;
            let file = file.trim_start().trim_start_matches('*');
            (file.strip_prefix("./").unwrap_or(file) == name).then(|| sum.to_string())
        })
        .ok_or_else(|| format!("{} has no line for {name}", sums.display()))
}

struct Mounted {
    dir: tempfile::TempDir,
}

impl Mounted {
    fn attach(dmg: &Path, sum: &str) -> Result<Self, String> {
        let got = sha256(&[dmg.to_path_buf()])?.remove(0);
        if got != sum {
            return Err(format!(
                "{} has checksum {got}, expected {sum}; nothing was changed",
                dmg.display()
            ));
        }
        let dir = tempfile::Builder::new()
            .prefix("lablink-dmg-")
            .tempdir()
            .map_err(|e| e.to_string())?;
        tool(
            "hdiutil",
            &[
                os("attach"),
                os("-readonly"),
                os("-nobrowse"),
                os("-mountpoint"),
                dir.path().as_os_str(),
                dmg.as_os_str(),
            ],
        )?;
        Ok(Self { dir })
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let p = self.dir.path().as_os_str();
        if tool("hdiutil", &[os("detach"), p]).is_err() {
            let _ = tool("hdiutil", &[os("detach"), os("-force"), p]);
        }
    }
}

/// Exchange two directories in one step: there is always an app at `b`.
fn swap(a: &Path, b: &Path) -> Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|e| e.to_string());
    let (ca, cb) = (c(a)?, c(b)?);
    // SAFETY: both are NUL-terminated paths that live across the call.
    if unsafe { libc::renamex_np(ca.as_ptr(), cb.as_ptr(), libc::RENAME_SWAP) } == 0 {
        Ok(())
    } else {
        Err(format!(
            "cannot swap {} into place: {}",
            a.display(),
            std::io::Error::last_os_error()
        ))
    }
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), String> {
    tool("ditto", &[from.as_os_str(), to.as_os_str()]).map(drop)
}

/// The files an update must leave exactly as they are.
pub fn trusted_files(roots: &[PathBuf]) -> Result<BTreeMap<PathBuf, String>, String> {
    fn walk(p: &Path, depth: u8, out: &mut Vec<PathBuf>) {
        // Follows links: what a link leads to is what is used.
        let Ok(m) = std::fs::metadata(p) else {
            return;
        };
        if m.is_file() {
            out.push(p.to_path_buf());
        } else if m.is_dir() && depth < 4 {
            for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
                walk(&e.path(), depth + 1, out);
            }
        }
    }
    let mut files = Vec::new();
    for r in roots {
        walk(r, 0, &mut files);
    }
    files.sort();
    files.dedup();
    let sums = sha256(&files)?;
    Ok(files.into_iter().zip(sums).collect())
}

/// Restarts the daemon onto the app now installed; an error puts the old
/// app back.
pub type Restart<'a> = dyn Fn(&AppInfo) -> Result<Vec<String>, String> + 'a;

pub struct Updater<'a> {
    /// The installed app.
    pub app: PathBuf,
    /// Where the replaced app is kept for a rollback.
    pub keep: PathBuf,
    /// Configuration, pins and SSH files.
    pub trust: Vec<PathBuf>,
    pub restart: &'a Restart<'a>,
}

impl Updater<'_> {
    fn previous(&self) -> PathBuf {
        // `.noindex`: Spotlight never lists a second LabLink.
        self.keep.join("previous.noindex").join("LabLink.app")
    }

    /// Install `source`, a LabLink `.app` or `.dmg`.
    pub fn install(&self, source: &Path, sha: Option<&str>) -> Result<Vec<String>, String> {
        let is_dmg = source.extension().is_some_and(|e| e == "dmg");
        let mounted = is_dmg
            .then(|| Mounted::attach(source, &expected_sum(source, sha)?))
            .transpose()?;
        if !is_dmg && sha.is_some() {
            return Err(
                "--sha256 is for a disk image; an .app is checked by its signature and BUILDINFO"
                    .into(),
            );
        }
        let candidate = match &mounted {
            Some(m) => m.dir.path().join("LabLink.app"),
            None => source.to_path_buf(),
        };
        // Before anything in it runs: asking for its version is running it.
        let (old, new) = (signer(&self.app)?, signer(&candidate)?);
        same_app((&old.0, old.1.as_deref()), (&new.0, new.1.as_deref()))?;
        // macOS would block the programs of an unsigned download. Allowing it
        // is the user's decision, so the mark is never removed here.
        if new.1.is_none() && blocked_download(source) {
            return Err(format!(
                "{} is an unsigned download, which macOS blocks until you allow it. \
                 Nothing was changed. Quit LabLink, replace the app in Finder, open it, \
                 allow it under System Settings, Privacy & Security, Open Anyway, \
                 then run `lablink install-service`",
                source.display()
            ));
        }
        let new = verify(&candidate)?;
        self.replace(&candidate, new)
    }

    /// Put the kept app back (and keep the current one in its place).
    pub fn rollback(&self) -> Result<Vec<String>, String> {
        let previous = self.previous();
        if !previous.is_dir() {
            return Err(format!("no previous app kept in {}", self.keep.display()));
        }
        let (old, kept) = (signer(&self.app)?, signer(&previous)?);
        same_app((&old.0, old.1.as_deref()), (&kept.0, kept.1.as_deref()))?;
        let info = inspect(&previous)?;
        self.replace(&previous, info)
    }

    fn replace(&self, source: &Path, new: AppInfo) -> Result<Vec<String>, String> {
        let old = inspect(&self.app)?;
        same_app(
            (&old.bundle_id, old.team.as_deref()),
            (&new.bundle_id, new.team.as_deref()),
        )?;
        if old == new {
            return Ok(vec![format!(
                "already installed: {} (commit {})",
                new.version, new.commit
            )]);
        }
        let before = trusted_files(&self.trust)?;
        let dir = self.app.parent().ok_or("the app has no parent directory")?;
        // Same directory, so the swap is one rename on one volume.
        let staging = tempfile::Builder::new()
            .prefix(".lablink-update-")
            .tempdir_in(dir)
            .map_err(|e| format!("cannot write in {}: {e}", dir.display()))?;
        let staged = staging.path().join("LabLink.app");
        copy_tree(source, &staged)?;
        if inspect(&staged)? != new {
            return Err("the copy differs from the source".into());
        }
        swap(&staged, &self.app)?;
        // `staged` is the old app from here on.
        let mut log = vec![format!(
            "installed {} (commit {}) over {} (commit {}) at {}",
            new.version,
            new.commit,
            old.version,
            old.commit,
            self.app.display()
        )];
        match (self.restart)(&new) {
            Ok(lines) => log.extend(lines),
            Err(why) => {
                swap(&staged, &self.app)?;
                let after = match (self.restart)(&old) {
                    Ok(_) => String::new(),
                    Err(e) => format!("; restarting the previous daemon also failed: {e}"),
                };
                return Err(format!(
                    "the new app did not come up ({why}); {} (commit {}) is installed again{after}",
                    old.version, old.commit
                ));
            }
        }
        let previous = self.previous();
        let keep_dir = previous.parent().ok_or("bad rollback path")?;
        std::fs::create_dir_all(keep_dir)
            .map_err(|e| format!("cannot create {}: {e}", keep_dir.display()))?;
        if previous.exists() {
            std::fs::remove_dir_all(&previous)
                .map_err(|e| format!("cannot remove {}: {e}", previous.display()))?;
        }
        if std::fs::rename(&staged, &previous).is_err() {
            // Another volume.
            copy_tree(&staged, &previous)?;
        }
        log.push(format!(
            "kept the previous app (undo: lablink update --rollback): {}",
            previous.display()
        ));
        // Every file that was there is byte for byte the same. A restarted
        // daemon may create its own empty state (known_hosts): only said.
        let after = trusted_files(&self.trust)?;
        let changed: Vec<String> = before
            .iter()
            .filter(|(file, sum)| after.get(*file) != Some(*sum))
            .map(|(file, _)| file.display().to_string())
            .collect();
        if !changed.is_empty() {
            return Err(format!(
                "{}; but these configuration or SSH files changed meanwhile (the update writes none of them): {}",
                log.join("; "),
                changed.join(", ")
            ));
        }
        for file in after.keys().filter(|f| !before.contains_key(*f)) {
            log.push(format!("new since the update began: {}", file.display()));
        }
        log.push(format!(
            "{} configuration, pin and SSH files unchanged; quit and reopen LabLink if it is open",
            before.len()
        ));
        Ok(log)
    }
}

/// Where the replaced app of this profile is kept.
pub fn keep_dir(home: &Path, profile: Option<&Profile>) -> PathBuf {
    let base = home.join("Library/Application Support/LabLink");
    match profile {
        Some(p) if p.isolated() => base.join(&p.label).join("rollback"),
        _ => base.join("rollback"),
    }
}

/// What one installation consists of.
pub struct Uninstall {
    pub app: PathBuf,
    pub home: PathBuf,
    /// The agent this process may manage, if any.
    pub profile: Option<Profile>,
    pub config: PathBuf,
    pub state: PathBuf,
    /// Also delete configuration and state (never `~/.ssh`).
    pub purge: bool,
}

/// What LabLink writes in a state directory.
const STATE_FILES: [&str; 9] = [
    "cache.db",
    "cache.db-shm",
    "cache.db-wal",
    "files-preferences.json",
    "known_hosts",
    "known_hosts.lock",
    "known_hosts.old",
    "lablinkd.lock",
    "s.sock",
];
const STATE_DIRS: [&str; 7] = [
    "Application Support",
    "actions",
    "gateway",
    "launch",
    "remote",
    "ros",
    "run",
];

impl Uninstall {
    /// `agent` stops and removes the launchd agent. Returns what was removed
    /// and what stays.
    pub fn run(
        &self,
        account_home: Option<&Path>,
        agent: impl FnOnce() -> Result<Vec<String>, String>,
    ) -> Result<Vec<String>, String> {
        let app = &self.app;
        if app.extension().is_none_or(|e| e != "app")
            || !app.join("Contents/MacOS/lablinkd").is_file()
        {
            return Err(format!("{} is not a LabLink app", app.display()));
        }
        if is_qualification(app) && !self.profile.as_ref().is_some_and(Profile::isolated) {
            return Err("this is a qualification build: set the variables it was built with (LABLINK_LAUNCHD_LABEL, ...) to uninstall it".into());
        }
        let mut log = Vec::new();
        let isolated = self.profile.as_ref().is_some_and(Profile::isolated);
        let runs_this =
            |p: &Profile| crate::launchd::installed_program(p).is_some_and(|d| is_inside(&d, app));
        if self.purge
            && self
                .profile
                .as_ref()
                .is_some_and(|p| p.plist_path().exists() && !runs_this(p))
        {
            return Err("another copy of LabLink is installed and uses the same configuration and pins: --purge would delete them; uninstall without it, or purge from that copy".into());
        }
        match &self.profile {
            Some(p) if runs_this(p) => log.extend(agent()?),
            Some(p) if p.plist_path().exists() => log.push(format!(
                "left the agent {}: it runs another copy of LabLink",
                p.label
            )),
            Some(_) => {}
            None => {
                // Removing the app under a loaded agent would leave it broken.
                let live = account_home.map(|h| Profile {
                    label: crate::launchd::LABEL.into(),
                    env: Vec::new(),
                    home: h.to_path_buf(),
                });
                if live.as_ref().is_some_and(runs_this) {
                    return Err("the launchd agent runs this app, but this environment may not manage it; run uninstall from a plain Terminal".into());
                }
                log.push("launchd not touched: this environment may not manage an agent".into());
            }
        }
        match crate::cli_link::uninstall(&self.home.join(".local/bin"), Some(app)) {
            Ok(Some(l)) => log.push(format!("removed {}", l.display())),
            Ok(None) => {}
            Err(why) => log.push(why),
        }
        let mut files = Vec::new();
        let mut dirs = Vec::new();
        let logs = self.home.join("Library/Logs/LabLink");
        match &self.profile {
            Some(p) if isolated => files.push(p.log_path()),
            _ => {
                files.push(logs.join("lablinkd.log"));
                files.push(
                    self.home
                        .join(".local/share/bash-completion/completions/lablink"),
                );
            }
        }
        dirs.push(keep_dir(&self.home, self.profile.as_ref()));
        if self.purge {
            // Overrides can name anything, so a whole directory goes only
            // when it is recognisably LabLink's.
            if self.config == self.home.join(".config/lablink/config.yaml") {
                dirs.extend(self.config.parent().map(Path::to_path_buf));
            } else {
                files.push(self.config.clone());
            }
            let holds_home = [Some(self.home.as_path()), account_home]
                .into_iter()
                .flatten()
                .any(|h| h.starts_with(&self.state));
            if self.state == self.home.join(".local/state/lablink") {
                dirs.push(self.state.clone());
            } else if !holds_home && self.state.join("lablinkd.lock").is_file() {
                // Other things can be in a directory somebody named: only
                // what LabLink writes goes, and the directory when it is
                // empty. Names like `run` prove nothing, except in a profile
                // made for one LabLink.
                files.extend(STATE_FILES.iter().map(|n| self.state.join(n)));
                for n in STATE_DIRS.map(|n| self.state.join(n)) {
                    if isolated {
                        dirs.push(n);
                    } else if n.exists() {
                        log.push(format!(
                            "not deleted (not certainly LabLink's): {}",
                            n.display()
                        ));
                    }
                }
            } else if self.state.exists() {
                log.push(format!(
                    "not deleted (not certainly LabLink's): {}",
                    self.state.display()
                ));
            }
            // ROS that LabLink installed (`lablink ros env`).
            dirs.push(self.home.join("Library/Application Support/LabLink/ros"));
        }
        dirs.push(app.clone());
        for f in files {
            if std::fs::symlink_metadata(&f).is_ok() {
                std::fs::remove_file(&f)
                    .map_err(|e| format!("cannot remove {}: {e}", f.display()))?;
                log.push(format!("removed {}", f.display()));
            }
        }
        for d in dirs {
            if d.is_dir() {
                std::fs::remove_dir_all(&d)
                    .map_err(|e| format!("cannot remove {}: {e}", d.display()))?;
                log.push(format!("removed {}", d.display()));
            }
        }
        // Gone only when empty: other installations may share them.
        if self.purge {
            let _ = std::fs::remove_dir(&self.state);
        }
        let _ = std::fs::remove_dir(&logs);
        let support = self.home.join("Library/Application Support/LabLink");
        if let Some(p) = self.profile.as_ref().filter(|p| p.isolated()) {
            let _ = std::fs::remove_dir(support.join(&p.label));
        }
        let _ = std::fs::remove_dir(&support);
        let mut left = vec![
            self.config.clone(),
            self.state.clone(),
            self.home.join(".ssh"),
            logs,
            support,
        ];
        left.push(
            self.home
                .join("Library/Preferences/local.lablink.LabLink.plist"),
        );
        for p in left.into_iter().filter(|p| p.exists()) {
            log.push(format!("left in place: {}", p.display()));
        }
        Ok(log)
    }
}

#[cfg(test)]
mod tests;
