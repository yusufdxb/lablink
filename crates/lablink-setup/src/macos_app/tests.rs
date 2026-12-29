//! Temp homes and small fake apps (shell scripts for programs), really
//! signed with codesign, swapped, mounted and removed.

use super::*;
use std::cell::RefCell;

/// Like the real programs, the daemon prints no commit but carries it.
fn script(path: &Path, name: &str, commit: &str) {
    let says = if name == "lablinkd" {
        format!("echo '{name} 9.0.0'\n# {commit}\n")
    } else {
        format!("echo '{name} 9.0.0 (commit {commit})'\n")
    };
    let _ = std::fs::remove_file(path); // an existing file is not replaced
    lablink_core::program::write_executable(path, format!("#!/bin/sh\n{says}"), 0o755).unwrap();
}

/// A signed `dir/LabLink.app` of build `commit`.
fn app(dir: &Path, commit: &str) -> PathBuf {
    let app = dir.join("LabLink.app");
    let macos = app.join("Contents/MacOS");
    std::fs::create_dir_all(&macos).unwrap();
    std::fs::create_dir_all(app.join("Contents/Resources")).unwrap();
    std::fs::write(
        app.join("Contents/Info.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.lablink.test</string>
<key>CFBundleExecutable</key><string>lablink-gui</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>"#,
    )
    .unwrap();
    for b in ["lablink", "lablinkd", "lablink-gui"] {
        script(&macos.join(b), b, commit);
    }
    let sign = |p: &Path| {
        tool(
            "codesign",
            &[os("--force"), os("--sign"), os("-"), p.as_os_str()],
        )
        .unwrap();
    };
    sign(&macos.join("lablink"));
    sign(&macos.join("lablinkd"));
    let sums = sha256(&[macos.join("lablink"), macos.join("lablinkd")]).unwrap();
    std::fs::write(
        app.join("Contents/Resources/BUILDINFO"),
        format!(
            "version=9.0.0\ncommit={commit}\n{}  lablink\n{}  lablinkd\n",
            sums[0], sums[1]
        ),
    )
    .unwrap();
    sign(&app);
    app
}

fn ok(_: &AppInfo) -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

struct World {
    d: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let d = tempfile::tempdir().unwrap();
        for f in [
            ".config/lablink/config.yaml",
            ".local/state/lablink/known_hosts",
            ".ssh/id_ed25519",
        ] {
            let p = d.path().join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, f).unwrap();
        }
        app(&d.path().join("Applications"), "aaa");
        Self { d }
    }
    fn p(&self, rel: &str) -> PathBuf {
        self.d.path().join(rel)
    }
    fn app(&self) -> PathBuf {
        self.p("Applications/LabLink.app")
    }
    fn trust(&self) -> Vec<PathBuf> {
        vec![
            self.p(".config/lablink"),
            self.p(".local/state/lablink/known_hosts"),
            self.p(".ssh"),
        ]
    }
    fn updater<'a>(&self, restart: &'a Restart<'a>) -> Updater<'a> {
        Updater {
            app: self.app(),
            keep: keep_dir(self.d.path(), None),
            trust: self.trust(),
            restart,
        }
    }
    fn installed(&self) -> String {
        verify(&self.app()).unwrap().commit
    }
}

#[test]
fn an_app_installs_and_rolls_back_without_touching_trust_files() {
    let w = World::new();
    let before = trusted_files(&w.trust()).unwrap();
    assert_eq!(before.len(), 3);
    let u = w.updater(&ok);
    assert!(u.rollback().is_err(), "nothing kept yet");
    let new = app(&w.p("new"), "bbb");
    let log = u.install(&new, None).unwrap().join("\n");
    assert!(log.contains("3 configuration"), "{log}");
    assert_eq!(w.installed(), "bbb");
    assert!(u.install(&new, None).unwrap()[0].contains("already installed"));
    u.rollback().unwrap();
    assert_eq!(w.installed(), "aaa");
    u.rollback().unwrap();
    assert_eq!(w.installed(), "bbb", "a second rollback goes forward again");
    assert_eq!(trusted_files(&w.trust()).unwrap(), before);
    // No staging directory is left beside the app.
    assert_eq!(std::fs::read_dir(w.p("Applications")).unwrap().count(), 1);
}

#[test]
fn a_new_daemon_that_does_not_come_up_is_swapped_back() {
    let w = World::new();
    let seen = RefCell::new(Vec::new());
    let restart = |i: &AppInfo| {
        seen.borrow_mut().push(i.commit.clone());
        if i.commit == "bbb" {
            Err("no answer".to_string())
        } else {
            Ok(Vec::new())
        }
    };
    let e = w
        .updater(&restart)
        .install(&app(&w.p("new"), "bbb"), None)
        .unwrap_err();
    assert!(e.contains("installed again"), "{e}");
    assert_eq!(w.installed(), "aaa");
    assert_eq!(*seen.borrow(), ["bbb", "aaa"]);
}

#[test]
fn a_changed_candidate_is_refused_before_anything_moves() {
    let w = World::new();
    let new = app(&w.p("new"), "bbb");
    script(&new.join("Contents/MacOS/lablink"), "lablink", "evil");
    assert!(w.updater(&ok).install(&new, None).is_err());
    assert_eq!(w.installed(), "aaa");
    assert!(!keep_dir(w.d.path(), None).exists());
}

#[test]
fn an_unsigned_download_needs_the_users_permission_first() {
    let w = World::new();
    let new = app(&w.p("new"), "bbb");
    let mark = |flags: &str| {
        let value = format!("{flags};00000000;Safari;");
        let args = [os("-w"), os("com.apple.quarantine"), os(&value)];
        tool("xattr", &[&args[..], &[new.as_os_str()]].concat()).unwrap();
    };
    mark("0083");
    let e = w.updater(&ok).install(&new, None).unwrap_err();
    assert!(e.contains("Open Anyway"), "{e}");
    assert_eq!(w.installed(), "aaa");
    assert!(blocked_download(&new), "the mark stays");
    mark("01c3");
    w.updater(&ok).install(&new, None).unwrap();
    assert_eq!(w.installed(), "bbb");
}

#[test]
fn a_disk_image_needs_a_matching_checksum() {
    let w = World::new();
    app(&w.p("image"), "bbb");
    let dmg = w.p("LabLink-test.dmg");
    tool(
        "hdiutil",
        &[
            os("create"),
            os("-srcfolder"),
            w.p("image").as_os_str(),
            os("-format"),
            os("UDZO"),
            os("-volname"),
            os("LabLinkTest"),
            dmg.as_os_str(),
        ],
    )
    .unwrap();
    let u = w.updater(&ok);
    assert!(u.install(&dmg, None).is_err(), "no SHA256SUMS");
    assert!(u.install(&dmg, Some(&"0".repeat(64))).is_err());
    assert_eq!(w.installed(), "aaa");
    let sum = sha256(std::slice::from_ref(&dmg)).unwrap().remove(0);
    std::fs::write(w.p("SHA256SUMS"), format!("{sum}  ./LabLink-test.dmg\n")).unwrap();
    u.install(&dmg, None).unwrap();
    assert_eq!(w.installed(), "bbb");
}

#[test]
fn uninstall_keeps_configuration_unless_purged_and_other_copies_agent() {
    let w = World::new();
    let home = w.d.path().to_path_buf();
    let profile = Profile {
        label: crate::launchd::LABEL.into(),
        env: Vec::new(),
        home: home.clone(),
    };
    let plist = |daemon: &Path| {
        std::fs::create_dir_all(w.p("Library/LaunchAgents")).unwrap();
        std::fs::write(
            profile.plist_path(),
            crate::launchd::plist_text(&profile, daemon).unwrap(),
        )
        .unwrap();
    };
    std::fs::create_dir_all(w.p("Library/Logs/LabLink")).unwrap();
    std::fs::write(profile.log_path(), "x").unwrap();
    crate::cli_link::install(&w.p(".local/bin"), &w.app().join("Contents/MacOS/lablink")).unwrap();
    let mut u = Uninstall {
        app: w.app(),
        home: home.clone(),
        profile: Some(profile.clone()),
        config: w.p(".config/lablink/config.yaml"),
        state: w.p(".local/state/lablink"),
        purge: false,
    };
    // Another copy's agent stays.
    plist(Path::new("/elsewhere/LabLink.app/Contents/MacOS/lablinkd"));
    let called = RefCell::new(false);
    let log = u
        .run(Some(&home), || {
            *called.borrow_mut() = true;
            Ok(Vec::new())
        })
        .unwrap()
        .join("\n");
    assert!(!*called.borrow() && log.contains("another copy"), "{log}");
    assert!(!w.app().exists() && !w.p(".local/bin/lablink").exists());
    assert!(!profile.log_path().exists());
    assert!(u.config.is_file() && w.p(".ssh/id_ed25519").is_file());
    assert!(log.contains("left in place"), "{log}");

    // This copy's agent goes; --purge takes configuration and state, not ssh.
    app(&w.p("Applications"), "aaa");
    plist(&w.app().join("Contents/MacOS/lablinkd"));
    u.purge = true;
    u.profile = None;
    assert!(
        u.run(Some(&home), || Ok(Vec::new())).is_err(),
        "an agent that cannot be managed blocks the removal"
    );
    u.profile = Some(profile.clone());
    u.run(Some(&home), || {
        *called.borrow_mut() = true;
        Ok(Vec::new())
    })
    .unwrap();
    assert!(*called.borrow());
    assert!(!w.p(".config/lablink").exists() && !u.state.exists());
    assert!(w.p(".ssh/id_ed25519").is_file());
}

#[test]
fn a_new_state_file_is_mentioned_and_a_changed_one_is_an_error() {
    let w = World::new();
    let made = w.p(".local/state/lablink/remote");
    let trust = {
        let mut t = w.trust();
        t.push(made.clone());
        t
    };
    let creates = |_: &AppInfo| {
        std::fs::write(&made, "").unwrap();
        Ok(Vec::new())
    };
    let mut u = w.updater(&creates);
    u.trust = trust.clone();
    let log = u
        .install(&app(&w.p("new"), "bbb"), None)
        .unwrap()
        .join("\n");
    assert!(log.contains("new since the update began"), "{log}");

    let key = w.p(".ssh/id_ed25519");
    let changes = |_: &AppInfo| {
        std::fs::write(&key, "other").unwrap();
        Ok(Vec::new())
    };
    let mut u = w.updater(&changes);
    u.trust = trust;
    let e = u.rollback().unwrap_err();
    assert!(
        e.contains("changed meanwhile") && e.contains("id_ed25519"),
        "{e}"
    );
}

#[test]
fn purge_never_removes_a_directory_an_override_merely_points_into() {
    let w = World::new();
    let home = w.d.path().to_path_buf();
    std::fs::write(w.p("lab.yaml"), "x").unwrap();
    std::fs::write(w.p("lablinkd.lock"), "").unwrap();
    std::fs::write(w.p("mine"), "keep").unwrap();
    let u = Uninstall {
        app: w.app(),
        home: home.clone(),
        profile: None,
        config: w.p("lab.yaml"),
        state: home.clone(),
        purge: true,
    };
    let log = u.run(None, || Ok(Vec::new())).unwrap().join("\n");
    assert!(log.contains("not deleted"), "{log}");
    assert!(!w.p("lab.yaml").exists());
    assert!(w.p("mine").is_file() && w.p(".ssh/id_ed25519").is_file());
}

/// Asking a program for its version is running it.
#[test]
fn nothing_of_another_app_runs_before_it_is_known_to_be_the_same() {
    let w = World::new();
    let new = app(&w.p("new"), "bbb");
    let ran = w.p("ran");
    let daemon = new.join("Contents/MacOS/lablinkd");
    std::fs::write(&daemon, format!("#!/bin/sh\ntouch '{}'\n", ran.display())).unwrap();
    let plist = new.join("Contents/Info.plist");
    let text = std::fs::read_to_string(&plist).unwrap();
    std::fs::write(
        &plist,
        text.replace("local.lablink.test", "local.other.app"),
    )
    .unwrap();
    for p in [&daemon, &new] {
        tool(
            "codesign",
            &[os("--force"), os("--sign"), os("-"), p.as_os_str()],
        )
        .unwrap();
    }
    let e = w.updater(&ok).install(&new, None).unwrap_err();
    assert!(e.contains("not the same app"), "{e}");
    assert!(!ran.exists(), "the other app was run");
}

#[test]
fn purge_in_a_named_directory_takes_only_what_lablink_wrote() {
    let w = World::new();
    let home = w.d.path().to_path_buf();
    let lab = w.p("lab");
    std::fs::create_dir_all(lab.join("ros")).unwrap();
    for f in ["lablinkd.lock", "known_hosts", "thesis.tex"] {
        std::fs::write(lab.join(f), "x").unwrap();
    }
    let u = Uninstall {
        app: w.app(),
        home: home.clone(),
        profile: None,
        config: w.p(".config/lablink/config.yaml"),
        state: lab.clone(),
        purge: true,
    };
    u.run(None, || Ok(Vec::new())).unwrap();
    assert!(lab.join("thesis.tex").exists());
    assert!(!lab.join("known_hosts").exists());
    assert!(lab.join("ros").exists(), "a name that proves nothing");
}

#[test]
fn purging_a_spare_copy_keeps_the_pins_of_the_one_in_use() {
    let w = World::new();
    let home = w.d.path().to_path_buf();
    let profile = Profile {
        label: crate::launchd::LABEL.into(),
        env: Vec::new(),
        home: home.clone(),
    };
    std::fs::create_dir_all(w.p("Library/LaunchAgents")).unwrap();
    let other = Path::new("/elsewhere/LabLink.app/Contents/MacOS/lablinkd");
    std::fs::write(
        profile.plist_path(),
        crate::launchd::plist_text(&profile, other).unwrap(),
    )
    .unwrap();
    let u = Uninstall {
        app: w.app(),
        home: home.clone(),
        profile: Some(profile),
        config: w.p(".config/lablink/config.yaml"),
        state: w.p(".local/state/lablink"),
        purge: true,
    };
    assert!(u.run(Some(&home), || Ok(Vec::new())).is_err());
    assert!(w.app().exists() && u.state.join("known_hosts").exists());
}
