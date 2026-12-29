//! `lablink install-cli` / `uninstall-cli` (macOS): put the app's CLI on PATH
//! with a user-level symlink (no sudo, no copy). The link points into the
//! app bundle, so an update that replaces the bundle keeps it working. It is
//! never created over an existing file or link, and removal only deletes a
//! link that points at a LabLink app's CLI.

use std::path::{Path, PathBuf};

/// `<...>/<name>.app/Contents/MacOS/lablink`, the only kind of target offered.
fn is_bundle_cli(p: &Path) -> bool {
    p.file_name().is_some_and(|n| n == "lablink") && crate::macos_app::bundle_of(p).is_some()
}

pub fn default_dir() -> PathBuf {
    lablink_core::paths::home().join(".local").join("bin")
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Created(PathBuf),
    AlreadyLinked(PathBuf),
}

/// Link `dir/lablink` to `exe`, the bundle's own CLI.
pub fn install(dir: &Path, exe: &Path) -> Result<Outcome, String> {
    if !is_bundle_cli(exe) {
        return Err(format!(
            "{} is not inside a LabLink .app; run the installed app's own lablink (LabLink.app/Contents/MacOS/lablink)",
            exe.display()
        ));
    }
    let s = exe.to_string_lossy();
    if s.starts_with("/Volumes/") || s.contains("/AppTranslocation/") {
        return Err(format!(
            "{s} is on a disk image or a temporary copy; move LabLink.app to Applications first"
        ));
    }
    let link = dir.join("lablink");
    match std::fs::symlink_metadata(&link) {
        Ok(m)
            if m.file_type().is_symlink()
                && std::fs::read_link(&link).ok().as_deref() == Some(exe) =>
        {
            return Ok(Outcome::AlreadyLinked(link));
        }
        Ok(_) => {
            return Err(format!(
            "{} already exists; not overwriting it (remove it yourself if you want LabLink there)",
            link.display()
        ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot inspect {}: {e}", link.display())),
    }
    if std::fs::symlink_metadata(dir).is_err() {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    if let Some(why) = lablink_core::paths::writable_by_others(dir) {
        return Err(format!("{} is not private enough: {why}", dir.display()));
    }
    std::os::unix::fs::symlink(exe, &link)
        .map_err(|e| format!("cannot create {}: {e}", link.display()))?;
    Ok(Outcome::Created(link))
}

/// Remove `dir/lablink` if it is a link to a LabLink app's CLI, and, with
/// `only_app`, to that app's. `Ok(None)`: there is nothing there.
pub fn uninstall(dir: &Path, only_app: Option<&Path>) -> Result<Option<PathBuf>, String> {
    let link = dir.join("lablink");
    match std::fs::symlink_metadata(&link) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot inspect {}: {e}", link.display())),
        Ok(m) if m.file_type().is_symlink() => {
            let target = std::fs::read_link(&link).map_err(|e| e.to_string())?;
            let ours = is_bundle_cli(&target)
                && only_app.is_none_or(|a| crate::macos_app::is_inside(&target, a));
            if !ours {
                return Err(format!(
                    "{} points at {}, not at this LabLink app; leaving it alone",
                    link.display(),
                    target.display()
                ));
            }
            std::fs::remove_file(&link)
                .map_err(|e| format!("cannot remove {}: {e}", link.display()))?;
            Ok(Some(link))
        }
        Ok(_) => Err(format!(
            "{} is not a link LabLink created; leaving it alone",
            link.display()
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn app(d: &Path, name: &str) -> PathBuf {
        let p = d.join(name).join("Contents/MacOS");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("lablink"), "x").unwrap();
        p.join("lablink")
    }

    #[test]
    fn links_to_the_bundle_cli_idempotently_and_removes_only_its_own_link() {
        let d = tempfile::tempdir().unwrap();
        let exe = app(d.path(), "LabLink.app");
        let bin = d.path().join("bin");
        let link = bin.join("lablink");
        assert_eq!(install(&bin, &exe).unwrap(), Outcome::Created(link.clone()));
        assert_eq!(std::fs::read_link(&link).unwrap(), exe);
        assert_eq!(
            install(&bin, &exe).unwrap(),
            Outcome::AlreadyLinked(link.clone())
        );
        let other = d.path().join("Other.app");
        assert!(uninstall(&bin, Some(&other)).is_err(), "another app's link");
        let mine = d.path().join("LabLink.app");
        assert_eq!(uninstall(&bin, Some(&mine)).unwrap(), Some(link));
        assert_eq!(uninstall(&bin, None).unwrap(), None);
        assert!(exe.exists(), "the app is untouched");
    }

    #[test]
    fn never_overwrites_a_file_or_a_foreign_link() {
        let d = tempfile::tempdir().unwrap();
        let exe = app(d.path(), "LabLink.app");
        let bin = d.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let link = bin.join("lablink");
        std::fs::write(&link, "mine").unwrap();
        assert!(install(&bin, &exe).is_err());
        assert!(uninstall(&bin, None).is_err());
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "mine");
        std::fs::remove_file(&link).unwrap();
        symlink("/usr/bin/true", &link).unwrap();
        assert!(install(&bin, &exe).is_err());
        assert!(uninstall(&bin, None).is_err());
        std::fs::remove_file(&link).unwrap();
        symlink(app(d.path(), "Old.app"), &link).unwrap();
        assert!(install(&bin, &exe).is_err(), "not silently re-pointed");
        assert!(uninstall(&bin, None).is_ok());
    }

    #[test]
    fn refuses_a_non_bundle_target_a_disk_image_and_a_world_writable_directory() {
        let d = tempfile::tempdir().unwrap();
        let bin = d.path().join("bin");
        assert!(install(&bin, Path::new("/usr/local/bin/lablink")).is_err());
        assert!(install(
            &bin,
            Path::new("/Volumes/L/LabLink.app/Contents/MacOS/lablink")
        )
        .is_err());
        assert!(!bin.exists());
        let exe = app(d.path(), "LabLink.app");
        std::fs::create_dir(&bin).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o707)).unwrap();
        assert!(install(&bin, &exe).is_err());
    }
}
