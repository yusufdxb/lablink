//! [integration, simulated + localhost] End-to-end tests of the `lablink`
//! binary: a real daemon runs in-process on a simulated network, the CLI runs
//! as a subprocess, and `ssh` is replaced by a shell script that executes the
//! "remote" command locally and records its arguments.

use lablink_core::exit;
use lablink_daemon::testing::{fake_key, fast_config, FakeHost, FakeNet, PortMode, TestDaemon};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

const FAKE_SSH: &str = r#"#!/bin/sh
# Fake OpenSSH client for tests: record argv, then run the "remote" command locally.
printf '%s\n' "$@" > "$FAKE_SSH_ARGS"
# A `bin` directory beside this script shadows the host's programs.
PATH="${0%/*}/bin:$PATH"
if [ -n "$FAKE_SSH_FAIL" ]; then echo "$FAKE_SSH_FAIL" >&2; exit 255; fi
# Like OpenSSH, -n (among the options before --) means stdin is /dev/null.
n=; for a; do [ "$a" = -- ] && break; [ "$a" = -n ] && n=1; done
[ -n "$n" ] && exec </dev/null
case " $* " in
  *" -T "*) for last; do :; done; exec /bin/sh -c "$last" ;;
  *) exit 0 ;;
esac
"#;

struct Env {
    _dir: tempfile::TempDir,
    daemon: TestDaemon,
    net: std::sync::Arc<FakeNet>,
    args_file: PathBuf,
}

fn setup(extra_devices: &str) -> Env {
    setup_in(extra_devices, "state")
}

fn setup_in(extra_devices: &str, state_name: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let ssh = dir.path().join("fake-ssh");

    lablink_core::program::write_executable(&ssh, FAKE_SSH, 0o755).unwrap();
    let net = FakeNet::new(&["10.9.0.2/24"]);
    net.add(
        "10.9.0.31",
        FakeHost::ssh_host(vec![fake_key("jetson-a")], "02:4c:4c:00:00:01"),
    );
    let fp = fake_key("jetson-a").fingerprint;
    let cfg = fast_config(&format!(
        "ssh:\n  binary: {}\nnetworks:\n  - name: lab\n    cidr: 10.9.0.0/24\ndevices:\n  - name: jetson-a\n    usernames: [ops]\n    expected_ips: [10.9.0.31]\n    host_key_fingerprints: [\"{fp}\"]\n{extra_devices}",
        ssh.display()
    ));
    let state = dir.path().join(state_name);
    let daemon = TestDaemon::start(cfg, net.clone(), state, true).unwrap();
    let args_file = dir.path().join("ssh-args");
    Env {
        _dir: dir,
        daemon,
        net,
        args_file,
    }
}

fn lablink(env: Option<&Env>, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_lablink"));
    // Never read the developer's own config file.
    c.args(args)
        .env("NO_COLOR", "1")
        .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml");
    match env {
        Some(e) => {
            c.env("LABLINK_SOCKET", &e.daemon.socket)
                .env("FAKE_SSH_ARGS", &e.args_file);
        }
        None => {
            c.env("LABLINK_SOCKET", "/nonexistent/lablink/test.sock");
        }
    }
    c.output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout)
        .unwrap_or_else(|e| panic!("bad JSON ({e}): {}", String::from_utf8_lossy(&o.stdout)))
}

fn wait_color(e: &Env, dev: &str, color: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let o = lablink(Some(e), &["status", dev, "--json"]);
        if json(&o)["devices"][0]["color"] == color {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{dev} never became {color}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn recorded_args(e: &Env) -> Vec<String> {
    std::fs::read_to_string(&e.args_file)
        .unwrap()
        .lines()
        .map(String::from)
        .collect()
}

#[test]
fn bare_command_launches_paired_gui_without_a_daemon_and_preserves_status() {
    let dir = tempfile::tempdir().unwrap();
    let cli = dir.path().join("lablink");
    let gui = dir.path().join("lablink-gui");
    let program = std::fs::read(env!("CARGO_BIN_EXE_lablink")).unwrap();
    lablink_core::program::write_executable(&cli, program, 0o755).unwrap();
    lablink_core::program::write_executable(
        &gui,
        "#!/bin/sh\nprintf '%s\\n' \"$LABLINK_SOCKET\"\nexit 37\n",
        0o755,
    )
    .unwrap();
    for args in [vec![], vec!["--socket", "/tmp/socket with spaces;$(false)"]] {
        let output = Command::new(&cli)
            .args(&args)
            .env("LABLINK_SOCKET", "/nonexistent/lablink/test.sock")
            .env("DISPLAY", ":99")
            .output()
            .unwrap();
        assert_eq!(code(&output), 37);
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim_end(),
            args.get(1)
                .copied()
                .unwrap_or("/nonexistent/lablink/test.sock")
        );
    }
    // No graphical session (for example over SSH): a plain message and
    // exit 2, never the windowing library's raw error.
    let output = Command::new(&cli)
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .output()
        .unwrap();
    assert_eq!(code(&output), exit::USAGE);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(err.contains("no graphical session found"), "{err}");
    assert!(err.contains("lablink status"), "{err}");
    std::fs::remove_file(gui).unwrap();
    let output = Command::new(cli).env("DISPLAY", ":99").output().unwrap();
    assert_eq!(code(&output), exit::REFUSED);
    assert!(String::from_utf8_lossy(&output.stderr).contains("Install lablink-gui beside lablink"));
}

#[test]
fn adopt_given_a_hostname_names_its_address_and_the_command_to_run() {
    let o = lablink(None, &["adopt", "localhost", "bench"]);
    assert_eq!(code(&o), exit::USAGE);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("localhost resolves to"), "{err}");
    assert!(err.contains("lablink adopt "), "{err}");
    assert!(err.contains(" bench`"), "{err}");
}

#[test]
fn existing_subcommands_and_help_remain_available_without_a_gui() {
    let help = lablink(None, &["--help"]);
    assert_eq!(code(&help), 0);
    assert!(String::from_utf8_lossy(&help.stdout).contains("without a subcommand"));
    for command in [
        "status",
        "devices",
        "sites",
        "site",
        "inspect",
        "discover",
        "discovered",
        "history",
        "resolve",
        "ssh",
        "exec",
        "trust",
        "set",
        "adopt",
        "metrics",
        "ping",
        "doctor",
        "check-config",
        "init",
        "version",
        "copy-id",
        "export",
        "import",
        "support-bundle",
        "install-service",
        "uninstall-service",
        "completions",
        "install-completions",
        "onboard-ssh",
    ] {
        let output = lablink(None, &[command, "--help"]);
        assert_eq!(
            code(&output),
            0,
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert_eq!(code(&lablink(None, &["not-a-command"])), exit::USAGE);
}

#[test]
fn daemon_unavailable_is_exit_3_with_json_error() {
    for args in [
        &["status"][..],
        &["status", "jetson-a"],
        &["exec", "jetson-a", "true"],
        &["ssh", "jetson-a"],
        &["discover"],
    ] {
        let o = lablink(None, args);
        assert_eq!(code(&o), exit::DAEMON_UNAVAILABLE, "{args:?}");
        assert!(String::from_utf8_lossy(&o.stderr).contains("lablinkd is not running"));
    }
    let o = lablink(None, &["status", "--json"]);
    let v = json(&o);
    assert_eq!(v["status"], "lablink_error");
    assert_eq!(v["exit_code"], 3);
    assert_eq!(v["error"]["code"], "daemon_unavailable");
}

#[test]
fn status_json_schema_is_stable() {
    let e = setup("  - name: never\n    expected_ips: [10.9.0.99]\n");
    wait_color(&e, "jetson-a", "green");
    let v = json(&lablink(Some(&e), &["status", "--json"]));
    assert_eq!(v["schema_version"], 1);
    assert!(
        v["daemon"]["version"].is_string()
            && v["daemon"]["pid"].is_u64()
            && v["daemon"]["uptime_s"].is_u64()
    );
    let expected: std::collections::BTreeSet<&str> = [
        "name",
        "label",
        "color",
        "ip",
        "discovery",
        "network",
        "ssh_port",
        "ssh_auth",
        "identity",
        "latency_ms",
        "last_seen_ms",
        "username",
        "interface",
        "network_name",
        "via",
        "monitoring",
        "reasons",
        "services",
        // Added in 0.3.0 (additive).
        "profile",
        "capabilities",
        "id",
        "site",
        "site_name",
        "site_state",
    ]
    .into_iter()
    .collect();
    let allowed = |k: &str, v: &str| -> bool {
        match k {
            "color" => ["green", "yellow", "red", "gray"].contains(&v),
            "network" => ["unknown", "online", "degraded", "offline"].contains(&v),
            "ssh_port" => ["unknown", "open", "closed", "filtered", "disabled"].contains(&v),
            "ssh_auth" => ["unknown", "ok", "failed", "unavailable", "disabled"].contains(&v),
            "identity" => ["unknown", "unverified", "verified", "mismatch"].contains(&v),
            "discovery" => ["never_seen", "located", "searching"].contains(&v),
            "site_state" => ["active", "away", "unknown"].contains(&v),
            _ => true,
        }
    };
    for d in v["devices"].as_array().unwrap() {
        let keys: std::collections::BTreeSet<&str> =
            d.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, expected);
        for k in [
            "color",
            "network",
            "ssh_port",
            "ssh_auth",
            "identity",
            "discovery",
            "site_state",
        ] {
            assert!(allowed(k, d[k].as_str().unwrap()), "{k}={}", d[k]);
        }
        assert!(d["reasons"].is_array() && d["monitoring"].is_boolean());
        assert!(d["latency_ms"].is_null() || d["latency_ms"].is_u64());
        assert!(d["last_seen_ms"].is_null() || d["last_seen_ms"].is_u64());
    }
    let jetson_a = &v["devices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "jetson-a")
        .unwrap();
    assert_eq!(jetson_a["ip"], "10.9.0.31");
    assert_eq!(jetson_a["identity"], "verified");
    assert_eq!(jetson_a["ssh_auth"], "ok");
    // Human output has the documented header.
    let h = String::from_utf8(lablink(Some(&e), &["status"]).stdout).unwrap();
    assert!(h.starts_with("DEVICE    STATE"), "{h}");
    assert!(h.contains("jetson-a  GREEN  10.9.0.31"), "{h}");
}

#[test]
fn status_exit_codes_follow_color() {
    let e = setup("  - name: never\n    expected_ips: [10.9.0.99]\n  - name: closed\n    expected_ips: [10.9.0.40]\n");
    e.net.add(
        "10.9.0.40",
        FakeHost {
            port: PortMode::Refused,
            ..FakeHost::ssh_host(vec![], "aa:00:00:00:00:40")
        },
    );
    wait_color(&e, "jetson-a", "green");
    wait_color(&e, "closed", "yellow");
    assert_eq!(code(&lablink(Some(&e), &["status", "jetson-a"])), exit::OK);
    assert_eq!(
        code(&lablink(Some(&e), &["status", "closed"])),
        exit::STATUS_YELLOW
    );
    assert_eq!(
        code(&lablink(Some(&e), &["status", "never"])),
        exit::STATUS_GRAY
    );
    assert_eq!(
        code(&lablink(Some(&e), &["status", "nope"])),
        exit::DEVICE_NOT_FOUND
    );
    assert_eq!(
        code(&lablink(Some(&e), &["status"])),
        exit::OK,
        "fleet status succeeds whatever the colors"
    );
    e.net.host("10.9.0.31", |h| h.up = false);
    wait_color(&e, "jetson-a", "red");
    assert_eq!(
        code(&lablink(Some(&e), &["status", "jetson-a"])),
        exit::STATUS_RED
    );
}

#[test]
fn exec_preserves_exit_code_output_and_pins_host_key() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let o = lablink(
        Some(&e),
        &["exec", "jetson-a", "echo out; echo err >&2; exit 42"],
    );
    assert_eq!(code(&o), 42);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "out\n");
    assert_eq!(String::from_utf8_lossy(&o.stderr), "err\n");
    let a = recorded_args(&e);
    for want in [
        "HostName=10.9.0.31",
        "HostKeyAlias=lablink.default.jetson-a",
        "StrictHostKeyChecking=yes",
        "BatchMode=yes",
        "UpdateHostKeys=no",
        "-T",
    ] {
        assert!(a.contains(&want.to_string()), "{want} missing from {a:?}");
    }
    // A command the user runs keeps the user's own forwarding settings.
    assert!(!a.iter().any(|x| x == "ForwardAgent=no"), "{a:?}");
    let kh = a
        .iter()
        .find(|x| x.starts_with("UserKnownHostsFile="))
        .unwrap();
    assert!(
        Path::new(
            kh.trim_start_matches("UserKnownHostsFile=")
                .trim_matches('"')
        )
        .exists(),
        "known_hosts must exist before ssh runs"
    );
    let l = a.iter().position(|x| x == "-l").unwrap();
    assert_eq!(a[l + 1], "ops");
    assert_eq!(
        &a[a.len() - 3..],
        &[
            "--".to_string(),
            "jetson-a".into(),
            "echo out; echo err >&2; exit 42".into()
        ]
    );

    let v = json(&lablink(
        Some(&e),
        &["exec", "jetson-a", "printf hi; exit 3", "--json"],
    ));
    assert_eq!(v["status"], "remote_error");
    assert_eq!(v["exit_code"], 3);
    assert_eq!(v["stdout"], "hi");
    assert_eq!(v["identity_pinned"], true);
    let v = json(&lablink(Some(&e), &["exec", "jetson-a", "true", "--json"]));
    assert_eq!(v["status"], "ok");
    assert_eq!(v["exit_code"], 0);
}

fn lablink_with_stdin(env: &Env, args: &[&str], input: &str) -> Output {
    use std::io::Write as _;
    let mut c = Command::new(env!("CARGO_BIN_EXE_lablink"));
    c.args(args)
        .env("NO_COLOR", "1")
        .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml")
        .env("LABLINK_SOCKET", &env.daemon.socket)
        .env("FAKE_SSH_ARGS", &env.args_file)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn exec_passes_piped_stdin_unless_no_stdin() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let sep = |a: &[String]| a.iter().position(|x| x == "--").unwrap();

    // `printf pw | lablink exec dev 'sudo -S ...'`: the input reaches the command.
    let o = lablink_with_stdin(
        &e,
        &["exec", "jetson-a", "read -r x; echo got=$x"],
        "secret\n",
    );
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "got=secret\n");
    let a = recorded_args(&e);
    assert!(!a[..sep(&a)].contains(&"-n".to_string()), "{a:?}");

    // --json captures output but still forwards the input.
    let v = json(&lablink_with_stdin(
        &e,
        &["exec", "jetson-a", "cat", "--json"],
        "abc",
    ));
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["stdout"], "abc");

    // -n / --no-stdin behaves like `ssh -n` (safe inside `while read` loops).
    for flag in ["-n", "--no-stdin"] {
        let o = lablink_with_stdin(&e, &["exec", flag, "jetson-a", "cat; echo end"], "leak\n");
        assert_eq!(code(&o), 0);
        assert_eq!(String::from_utf8_lossy(&o.stdout), "end\n");
        let a = recorded_args(&e);
        assert!(a[..sep(&a)].contains(&"-n".to_string()), "{a:?}");
    }
}

/// Run `lablink exec` with `input` written to its stdin by a thread, so a
/// multi-megabyte pipe cannot deadlock against the captured stdout. When
/// `hold_open` the writer keeps the pipe open (never EOF) until the process
/// has exited. Fails the test if the process outlives `limit`.
fn exec_with_input(
    env: &Env,
    args: &[&str],
    input: Vec<u8>,
    hold_open: bool,
    limit: Duration,
) -> Output {
    use std::io::{Read as _, Write as _};
    let mut c = Command::new(env!("CARGO_BIN_EXE_lablink"));
    c.args(args)
        .env("NO_COLOR", "1")
        .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml")
        .env("LABLINK_SOCKET", &env.daemon.socket)
        .env("FAKE_SSH_ARGS", &env.args_file)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
        // A reader that exits early closes the pipe: ignore EPIPE.
        let _ = stdin.write_all(&input);
        if hold_open {
            let _ = done_rx.recv();
        }
        drop(stdin);
    });
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let t_out = std::thread::spawn(move || {
        let mut v = Vec::new();
        out.read_to_end(&mut v).unwrap();
        v
    });
    let t_err = std::thread::spawn(move || {
        let mut v = Vec::new();
        err.read_to_end(&mut v).unwrap();
        v
    });
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = done_tx.send(());
            panic!("lablink exec still running after {limit:?} (stdin held open: {hold_open})");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = done_tx.send(());
    writer.join().unwrap();
    Output {
        status,
        stdout: t_out.join().unwrap(),
        stderr: t_err.join().unwrap(),
    }
}

fn local_sha256(data: &[u8]) -> String {
    use std::io::Write as _;
    let mut c = Command::new("sha256sum")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut si = c.stdin.take().unwrap();
    let d = data.to_vec();
    let w = std::thread::spawn(move || si.write_all(&d).unwrap());
    let o = c.wait_with_output().unwrap();
    w.join().unwrap();
    String::from_utf8_lossy(&o.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .to_string()
}

/// Deterministic pseudo-random bytes (xorshift), no extra dependency.
fn noise(n: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

#[test]
fn exec_forwards_small_empty_large_and_binary_stdin() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let lim = Duration::from_secs(60);

    // small
    let o = exec_with_input(
        &e,
        &["exec", "jetson-a", "read -r x; echo \"got=[$x]\""],
        b"hello\n".to_vec(),
        false,
        lim,
    );
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stdout), "got=[hello]\n");

    // empty (EOF at once): the remote read fails, status 1 is preserved
    let o = exec_with_input(
        &e,
        &["exec", "jetson-a", "read -r x; echo rc=$?"],
        Vec::new(),
        false,
        lim,
    );
    assert_eq!(String::from_utf8_lossy(&o.stdout), "rc=1\n");

    // 8 MiB: sha256 of what the remote saw equals sha256 of what was sent
    let big = noise(8 << 20);
    let want = local_sha256(&big);
    let o = exec_with_input(
        &e,
        &["exec", "jetson-a", "sha256sum"],
        big.clone(),
        false,
        lim,
    );
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .next()
            .unwrap(),
        want
    );

    // binary: every byte value, NUL included, round-trips unchanged
    let bin: Vec<u8> = (0..4u32).flat_map(|_| 0..=255u8).collect();
    let o = exec_with_input(&e, &["exec", "jetson-a", "cat"], bin.clone(), false, lim);
    assert_eq!(code(&o), 0);
    assert_eq!(o.stdout, bin);
}

#[test]
fn exec_json_forwards_stdin_too() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let o = exec_with_input(
        &e,
        &["exec", "--json", "jetson-a", "tr a-z A-Z"],
        b"piped\n".to_vec(),
        false,
        Duration::from_secs(30),
    );
    let v = json(&o);
    assert_eq!(v["exit_code"], 0);
    assert_eq!(v["stdout"], "PIPED\n");
}

/// Hang guard: a remote command that never reads stdin returns promptly even
/// though the local stdin is an open pipe whose writer never closes it.
#[test]
fn exec_without_reading_stdin_returns_while_stdin_stays_open() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    for extra in [&["exec"][..], &["exec", "--json"][..]] {
        let mut a: Vec<&str> = extra.to_vec();
        a.extend(["jetson-a", "echo done"]);
        let o = exec_with_input(&e, &a, b"unread\n".to_vec(), true, Duration::from_secs(10));
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stdout).contains("done"));
    }
}

#[test]
fn exec_no_stdin_flag_does_not_forward_even_when_piped() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    for flag in ["-n", "--no-stdin"] {
        let o = exec_with_input(
            &e,
            &["exec", flag, "jetson-a", "cat; echo end"],
            noise(1 << 20),
            true,
            Duration::from_secs(10),
        );
        assert_eq!(String::from_utf8_lossy(&o.stdout), "end\n", "{flag}");
        let a = recorded_args(&e);
        let sep = a.iter().position(|x| x == "--").unwrap();
        assert!(a[..sep].contains(&"-n".to_string()), "{a:?}");
    }
}

/// A terminal on stdin is never forwarded (ssh keeps -n) and never waited on.
#[test]
fn exec_with_a_terminal_stdin_does_not_forward_or_hang() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    if Command::new("script").arg("--version").output().is_err() {
        eprintln!("skipped: no `script` to provide a pseudo-terminal");
        return;
    }
    let cmd = format!(
        "{} exec jetson-a 'cat; echo end'",
        env!("CARGO_BIN_EXE_lablink")
    );
    let mut c = Command::new("script");
    // util-linux takes the command with -c; the BSD `script` of macOS takes
    // it as arguments after the typescript file.
    if cfg!(target_os = "macos") {
        c.args(["-q", "/dev/null", "/bin/sh", "-c", &cmd]);
    } else {
        c.args(["-qec", &cmd, "/dev/null"]);
    }
    c.env("NO_COLOR", "1")
        .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml")
        .env("LABLINK_SOCKET", &e.daemon.socket)
        .env("FAKE_SSH_ARGS", &e.args_file)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("lablink exec on a terminal stdin did not finish");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let a = recorded_args(&e);
    let sep = a.iter().position(|x| x == "--").unwrap();
    assert!(a[..sep].contains(&"-n".to_string()), "{a:?}");
}

#[test]
fn a_session_host_key_failure_gives_security_advice_and_rechecks_identity() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let out = lablink(Some(&e), &["exec", "jetson-a", "echo 'WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!' >&2; echo 'Host key verification failed.' >&2; exit 255"]);
    assert_eq!(code(&out), exit::SSH_ERROR);
    let text = String::from_utf8_lossy(&out.stderr);
    assert!(
        text.contains("lablink: ssh exited 255. SECURITY STOP: do not connect."),
        "{text}"
    );
    assert!(!text.contains("systemctl enable --now ssh"), "{text}");
}

#[test]
fn exec_timeout_is_124_and_kills_the_command() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let t = Instant::now();
    let o = lablink(
        Some(&e),
        &["exec", "jetson-a", "sleep 30", "--timeout", "1", "--json"],
    );
    assert_eq!(code(&o), exit::EXEC_TIMEOUT);
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let v = json(&o);
    assert_eq!(v["status"], "timeout");
    assert_eq!(v["timed_out"], true);
}

#[test]
fn interrupted_exec_does_not_claim_the_remote_command_stopped() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    for as_json in [false, true] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_lablink"));
        c.args(["exec", "jetson-a", "sleep 30"])
            .env("NO_COLOR", "1")
            .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml")
            .env("LABLINK_SOCKET", &e.daemon.socket)
            .env("FAKE_SSH_ARGS", &e.args_file)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if as_json {
            c.arg("--json");
        }
        let child = c.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        let t = Instant::now();
        Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status()
            .unwrap();
        let o = child.wait_with_output().unwrap();
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        assert_eq!(code(&o), 128 + 15);
        if as_json {
            let v = json(&o);
            assert_eq!(v["status"], "interrupted");
            assert_eq!(v["remote_may_still_run"], true);
        } else {
            let err = String::from_utf8_lossy(&o.stderr);
            assert!(err.contains("remote command may still be running"), "{err}");
            assert!(
                !err.contains("terminated") && !err.contains("killed"),
                "{err}"
            );
        }
    }
}

#[test]
fn an_unreadable_state_path_is_a_refusal_not_a_host_key_mismatch() {
    let e = setup_in("", "st\"ate%x");
    let t = Instant::now();
    let o = loop {
        let o = lablink(Some(&e), &["exec", "jetson-a", "true", "--json"]);
        if code(&o) != exit::DEVICE_UNREACHABLE || t.elapsed() > Duration::from_secs(15) {
            break o;
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(
        code(&o),
        exit::REFUSED,
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    let v = json(&o);
    assert_eq!(v["error"]["code"], "refused");
}

#[test]
fn ssh_uses_interactive_mode_with_pinned_identity() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let o = lablink(Some(&e), &["ssh", "jetson-a"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr)
        .contains("jetson-a -> ops@10.9.0.31:22 (host key pinned by LabLink)"));
    let a = recorded_args(&e);
    assert!(!a.contains(&"BatchMode=yes".to_string()));
    assert!(a.contains(&"StrictHostKeyChecking=yes".to_string()));
    assert_eq!(a.last().unwrap(), "jetson-a");
}

/// Run `lablink ssh jetson-a -- <remote>` and return the argv the fake ssh saw.
fn ssh_with_remote(remote: &[&str]) -> Vec<String> {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let mut args = vec!["ssh", "-q", "jetson-a", "--"];
    args.extend_from_slice(remote);
    let o = lablink(Some(&e), &args);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    recorded_args(&e)
}

/// Everything the user put after `--` comes after `-- jetson-a`, and the
/// destination is the last thing before it: nothing can reach local ssh as an
/// option or as the host.
fn assert_remote_after_host(a: &[String], remote: &[&str]) {
    let dd = a.iter().position(|x| x == "--").expect("-- present");
    assert_eq!(a[dd + 1], "jetson-a", "{a:?}");
    assert_eq!(a.iter().filter(|x| *x == "--").count(), 1, "{a:?}");
    for r in remote {
        assert!(
            !a[..dd].contains(&r.to_string()),
            "remote arg {r:?} reached ssh before the host: {a:?}"
        );
    }
    assert!(a[..dd].contains(&"StrictHostKeyChecking=yes".to_string()));
}

#[test]
fn ssh_remote_command_with_flags_goes_after_host() {
    let a = ssh_with_remote(&["ls", "-la"]);
    assert_remote_after_host(&a, &["ls", "-la"]);
    assert_eq!(&a[a.len() - 3..], ["--", "jetson-a", "'ls' '-la'"]);
}

#[test]
fn ssh_single_argument_is_a_command_line() {
    let a = ssh_with_remote(&["echo hi"]);
    assert_remote_after_host(&a, &["echo hi"]);
    assert_eq!(&a[a.len() - 3..], ["--", "jetson-a", "echo hi"]);
}

#[test]
fn ssh_remote_args_with_spaces_stay_one_word() {
    let a = ssh_with_remote(&["echo", "a b", "it's"]);
    assert_remote_after_host(&a, &["echo"]);
    let remote = a[a.len() - 1].clone();
    assert_eq!(a[a.len() - 2], "jetson-a");
    assert_eq!(remote, "'echo' 'a b' 'it'\\''s'");
}

#[test]
fn ssh_remote_args_that_look_like_options_or_hosts_are_inert() {
    for remote in [
        vec!["-v"],
        vec!["--help"],
        vec!["-oProxyCommand=touch /tmp/pwned"],
        vec!["-J", "evil.example"],
        vec!["user@evil.example"],
        vec!["-T", "echo hi"],
    ] {
        let a = ssh_with_remote(&remote);
        assert_remote_after_host(&a, &remote);
        let dd = a.iter().position(|x| x == "--").unwrap();
        assert!(a.len() > dd + 2, "remote command missing: {a:?}");
    }
}

/// The help is part of the documented interface: it says what this build does
/// with words after `--`, and names no other build.
#[test]
fn help_describes_the_public_interface() {
    let help = |args: &[&str]| {
        let o = lablink(None, args);
        assert_eq!(code(&o), 0, "{args:?}");
        let text = String::from_utf8_lossy(&o.stdout).into_owned();
        assert!(!text.contains("private build"), "{args:?}: {text}");
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    let ssh = help(&["ssh", "--help"]);
    assert!(
        ssh.contains("Never read as ssh options") && ssh.contains("use `--ssh-opt`"),
        "{ssh}"
    );
    assert!(!ssh.contains("are ssh options instead"), "{ssh}");
    let exec = help(&["exec", "--help"]);
    assert!(exec.contains("-n, --no-stdin"), "{exec}");
    assert!(exec.contains("reaches the command"), "{exec}");
    for sub in ["scp", "trust", "status", "ros"] {
        help(&[sub, "--help"]);
    }
}

/// `lablink exec` in a shell's `while read` loop: with `-n` every line is
/// handled, with its own exit code and quoting; without it the first command
/// may read the rest of the list, as with ssh.
#[test]
fn exec_in_a_read_loop_handles_every_line_with_no_stdin() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let run = |flag: &str| {
        let script = format!(
            r#"printf '0 a\n3 b  c\n0 it'"'"'s\n' | while read -r rc word; do
  "$LL" exec {flag} jetson-a "cat >/dev/null; printf '<%s>' \"$word\"; exit $rc"; echo "=$?"
done"#
        );
        let o = Command::new("/bin/sh")
            .args(["-c", &script])
            .env("LL", env!("CARGO_BIN_EXE_lablink"))
            .env("NO_COLOR", "1")
            .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml")
            .env("LABLINK_SOCKET", &e.daemon.socket)
            .env("FAKE_SSH_ARGS", &e.args_file)
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    assert_eq!(run("-n"), "<a>=0\n<b  c>=3\n<it's>=0\n");
    assert_eq!(run(""), "<a>=0\n", "piped input belongs to the command");
}

#[test]
fn ssh_opt_goes_before_the_host_and_cannot_weaken_pinning() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let o = lablink(
        Some(&e),
        &[
            "ssh",
            "-q",
            "--ssh-opt=-N",
            "--ssh-opt=-oExitOnForwardFailure=yes",
            "--ssh-opt=-L8765:127.0.0.1:8765",
            "--ssh-opt=-oStrictHostKeyChecking=no",
            "jetson-a",
            "--",
            "ls",
            "-la",
        ],
    );
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let a = recorded_args(&e);
    let dd = a.iter().position(|x| x == "--").unwrap();
    assert_eq!(a[dd + 1], "jetson-a", "{a:?}");
    for w in ["-N", "-oExitOnForwardFailure=yes", "-L8765:127.0.0.1:8765"] {
        let i = a
            .iter()
            .position(|x| x == w)
            .unwrap_or_else(|| panic!("{w} missing: {a:?}"));
        assert!(i < dd, "{w} must precede the host: {a:?}");
    }
    let strict = a
        .iter()
        .position(|x| x == "StrictHostKeyChecking=yes")
        .unwrap();
    let weak = a
        .iter()
        .position(|x| x == "-oStrictHostKeyChecking=no")
        .unwrap();
    assert!(strict < weak, "user options cannot weaken pinning: {a:?}");
    assert_eq!(
        &a[dd + 2..],
        ["'ls' '-la'"],
        "remote command stays after the host"
    );
}

#[test]
fn ssh_opt_rejects_values_that_are_not_one_option_token() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    for bad in ["ls", "--", "-", "-o", "-L", "-J", "", "-N\nx"] {
        let arg = format!("--ssh-opt={bad}");
        let o = lablink(Some(&e), &["ssh", "-q", &arg, "jetson-a"]);
        assert_eq!(
            code(&o),
            exit::USAGE,
            "{bad:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("one ssh option"),
            "{bad:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert!(
        !e.args_file.exists(),
        "ssh must not run for a refused option"
    );
}

#[test]
fn offline_and_mismatch_are_refused_before_ssh_runs() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    e.net.host("10.9.0.31", |h| h.up = false);
    wait_color(&e, "jetson-a", "red");
    let o = lablink(Some(&e), &["exec", "jetson-a", "true", "--json"]);
    assert_eq!(code(&o), exit::DEVICE_UNREACHABLE);
    assert_eq!(json(&o)["error"]["code"], "unreachable");
    assert!(!e.args_file.exists(), "ssh must not have been started");
    let o = lablink(Some(&e), &["exec", "jetson-a", "true", "--force"]);
    assert_eq!(code(&o), 0, "--force runs anyway");

    // Host key changes at the static IP: mismatch, RED, refused with exit 6.
    e.net.host("10.9.0.31", |h| {
        h.up = true;
        h.keys = vec![fake_key("impostor")];
        h.port = PortMode::Refused;
    });
    wait_color(&e, "jetson-a", "yellow");
    e.net.host("10.9.0.31", |h| h.port = PortMode::Open);
    wait_color(&e, "jetson-a", "red");
    std::fs::remove_file(&e.args_file).unwrap();
    for args in [
        &["exec", "jetson-a", "true"][..],
        &["ssh", "jetson-a"],
        &["exec", "jetson-a", "true", "--force"],
    ] {
        let o = lablink(Some(&e), args);
        assert_eq!(
            code(&o),
            exit::IDENTITY_MISMATCH,
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert!(
        !e.args_file.exists(),
        "ssh must never run against a mismatched identity"
    );
}

#[test]
fn discover_refusals_and_resolve() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let o = lablink(
        Some(&e),
        &["discover", "--scan-cidr", "10.0.0.0/8", "--json"],
    );
    assert_eq!(code(&o), exit::REFUSED);
    assert!(json(&o)["error"]["message"]
        .as_str()
        .unwrap()
        .contains("scan limit"));
    let o = lablink(Some(&e), &["discover", "--json"]);
    assert_eq!(code(&o), 0);
    assert!(json(&o)["stages"].as_array().unwrap().len() >= 5);
    let o = lablink(Some(&e), &["resolve", "jetson-a"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "10.9.0.31\n");
}

#[test]
fn trust_requires_confirmation_when_not_interactive() {
    let e = setup("  - name: fresh\n    expected_ips: [10.9.0.51]\n");
    e.net.add(
        "10.9.0.51",
        FakeHost::ssh_host(vec![fake_key("fresh")], "aa:00:00:00:00:51"),
    );
    wait_color(&e, "fresh", "yellow");
    let o = lablink(Some(&e), &["trust", "fresh"]);
    assert_eq!(code(&o), exit::REFUSED);
    assert!(String::from_utf8_lossy(&o.stdout).contains(&fake_key("fresh").fingerprint));
    let o = lablink(Some(&e), &["trust", "fresh", "--yes", "--json"]);
    assert_eq!(code(&o), 0);
    assert_eq!(json(&o)["action"], "pinned");
    wait_color(&e, "fresh", "green");
}

/// The two-step flow pins exactly the key the user verified: a host that
/// changes between the preview and the confirmation gets nothing pinned
/// (final qualification WSC2-F1: `--yes` pinned whatever answered then).
#[test]
fn trust_pins_only_the_fingerprint_the_user_verified() {
    let e = setup("  - name: fresh\n    expected_ips: [10.9.0.51]\n");
    e.net.add(
        "10.9.0.51",
        FakeHost::ssh_host(vec![fake_key("fresh")], "aa:00:00:00:00:51"),
    );
    wait_color(&e, "fresh", "yellow");
    let real = fake_key("fresh").fingerprint;
    let o = lablink(Some(&e), &["trust", "fresh"]);
    assert_eq!(code(&o), exit::REFUSED);
    assert!(String::from_utf8_lossy(&o.stderr).contains("--fingerprint"));
    // An impostor answers before the confirmation.
    e.net
        .host("10.9.0.51", |h| h.keys = vec![fake_key("impostor")]);
    let o = lablink(Some(&e), &["trust", "fresh", "--fingerprint", &real]);
    assert_ne!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stdout));
    let o = lablink(Some(&e), &["inspect", "fresh", "--json"]);
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains(&fake_key("impostor").fingerprint),
        "impostor pinned"
    );
    // Not a fingerprint: refused before anything is asked.
    let o = lablink(Some(&e), &["trust", "fresh", "--fingerprint", "MD5:aa"]);
    assert_eq!(code(&o), exit::USAGE);
    // The real host is back, next to an extra key the user never checked.
    e.net.host("10.9.0.51", |h| {
        h.keys = vec![fake_key("fresh"), fake_key("extra")]
    });
    let o = lablink(Some(&e), &["trust", "fresh", "--fingerprint", &real]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let out = String::from_utf8_lossy(&o.stdout).to_string();
    assert!(out.contains(&real), "{out}");
    assert!(!out.contains(&fake_key("extra").fingerprint), "{out}");
}

/// Without a pin, LabLink cannot tell the device from an impostor at the
/// same address: ssh/exec need `lablink trust` first or an explicit
/// --unpinned, and `resolve` prints only identity-verified addresses (scp and
/// rsync would use the address without LabLink's pin).
#[test]
fn unpinned_devices_need_trust_or_an_explicit_opt_in() {
    let e = setup("  - name: fresh\n    expected_ips: [10.9.0.51]\n");
    e.net.add(
        "10.9.0.51",
        FakeHost::ssh_host(vec![fake_key("fresh")], "aa:00:00:00:00:51"),
    );
    wait_color(&e, "jetson-a", "green");
    wait_color(&e, "fresh", "yellow");
    for args in [&["exec", "fresh", "true"][..], &["ssh", "fresh"]] {
        let o = lablink(Some(&e), args);
        assert_eq!(code(&o), exit::REFUSED, "{args:?}");
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("lablink trust fresh"),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    // The doctor's automated session refuses the unpinned device too.
    let o = lablink(Some(&e), &["doctor", "fresh", "--json"]);
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("host key not pinned"),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert!(!e.args_file.exists(), "ssh must not have been started");
    let o = lablink(Some(&e), &["exec", "fresh", "true", "--unpinned"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!recorded_args(&e)
        .iter()
        .any(|a| a.starts_with("HostKeyAlias")));

    let o = lablink(Some(&e), &["resolve", "fresh", "--json"]);
    assert_eq!(code(&o), exit::REFUSED);
    assert_eq!(json(&o)["error"]["code"], "unverified");
    let o = lablink(Some(&e), &["resolve", "fresh", "--force"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "10.9.0.51\n");
    let o = lablink(Some(&e), &["resolve", "jetson-a"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "10.9.0.31\n");
}

#[test]
fn check_config_reports_errors_with_exit_2() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("bad.yaml");
    std::fs::write(
        &p,
        "networks:\n  - name: everything\n    cidr: 10.0.0.0/8\n    active_scan: true\n",
    )
    .unwrap();
    let o = lablink(None, &["check-config", p.to_str().unwrap()]);
    assert_eq!(code(&o), exit::USAGE);
    assert!(String::from_utf8_lossy(&o.stderr).contains("above the scan limit"));
    std::fs::write(&p, "devices:\n  - name: ok\n").unwrap();
    assert_eq!(
        code(&lablink(None, &["check-config", p.to_str().unwrap()])),
        0
    );
}

#[test]
fn a_path_in_an_error_cannot_forge_lines_or_drive_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let odd = dir
        .path()
        .join("x\nlablink: config.yaml: OK (1 sites\x1b[2K");
    std::fs::create_dir(&odd).unwrap();
    let p = odd.join("bad.yaml");
    std::fs::write(&p, "devices: [").unwrap();
    let o = lablink(None, &["check-config", p.to_str().unwrap()]);
    assert_eq!(code(&o), exit::USAGE);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(err.lines().count(), 1, "{err:?}");
    assert!(!err.contains('\x1b'), "{err:?}");
    assert!(
        err.contains("x\\nlablink: ") && err.contains("\\u{1b}[2K"),
        "{err:?}"
    );
}

/// Make the "remote" `df` report this use, whatever the host's disk holds.
fn fake_df(e: &Env, used_pct: u32) {
    let bin = e._dir.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let df = bin.join("df");
    let _ = std::fs::remove_file(&df); // of an earlier call

    lablink_core::program::write_executable(&df, format!(
            "#!/bin/sh\necho 'Filesystem 1024-blocks Used Available Capacity Mounted on'\necho '/dev/fixture 100 {used_pct} {} {used_pct}% /'\n",
            100 - used_pct
        ), 0o755).unwrap();
}

#[test]
fn doctor_runs_read_only_checks_through_the_exec_path() {
    let e = setup("");
    fake_df(&e, 42);
    wait_color(&e, "jetson-a", "green");
    let cfg = e._dir.path().join("doctor.yaml");
    // The fake ssh runs the remote script locally: `disk` passes, `jetson_gpu`
    // fails because this machine is not a Jetson.
    std::fs::write(
        &cfg,
        "checks:\n  jetson-a:\n    - disk: { warn_pct: 100, fail_pct: 100 }\n    - jetson_gpu\n",
    )
    .unwrap();
    let c = cfg.to_str().unwrap();
    let o = lablink(Some(&e), &["doctor", "--json", "--config", c]);
    assert_eq!(
        code(&o),
        exit::STATUS_RED,
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let v = json(&o);
    assert_eq!(v["verdict"], "not_ready");
    let d = &v["devices"][0];
    assert_eq!(
        (d["name"].as_str(), d["color"].as_str()),
        (Some("jetson-a"), Some("red"))
    );
    let ids: Vec<&str> = d["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["ssh", "disk", "jetson_gpu"]);
    let st = |i: usize| d["checks"][i]["status"].as_str().unwrap().to_string();
    assert_eq!(
        (st(0).as_str(), st(1).as_str(), st(2).as_str()),
        ("ok", "ok", "fail")
    );
    assert!(d["checks"][0]["detail"]
        .as_str()
        .unwrap()
        .contains("host key pinned"));
    assert!(d["checks"][1]["detail"]
        .as_str()
        .unwrap()
        .ends_with("42% used"));
    assert!(d["checks"][2]["detail"]
        .as_str()
        .unwrap()
        .contains("not a Jetson"));
    // One batch session, same argument shape as `lablink exec`.
    let args = recorded_args(&e);
    assert!(args.iter().any(|a| a == "BatchMode=yes"));
    assert!(args.iter().any(|a| a == "-T"));
    assert!(args.iter().any(|a| a.starts_with("sh -c ")), "{args:?}");
    // An automated session never forwards the agent, X11 or ports, whatever
    // the user's ~/.ssh/config says.
    for o in lablink_core::ssh::AUTOMATED_SESSION_OPTIONS {
        assert!(args.iter().any(|a| a == o), "{o} missing from {args:?}");
    }

    std::fs::write(
        &cfg,
        "checks:\n  jetson-a:\n    - disk: { warn_pct: 100, fail_pct: 100 }\n",
    )
    .unwrap();
    let o = lablink(Some(&e), &["doctor", "jetson-a", "--config", c]);
    assert_eq!(code(&o), exit::OK, "{}", String::from_utf8_lossy(&o.stdout));
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(text.starts_with("LAB READY\n\njetson-a"), "{text}");
    assert!(text.contains("  SSH        OK\n  Disk       OK "), "{text}");
    // The same check on a full disk is red.
    fake_df(&e, 100);
    let o = lablink(Some(&e), &["doctor", "jetson-a", "--json", "--config", c]);
    assert_eq!(code(&o), exit::STATUS_RED);
    let disk = &json(&o)["devices"][0]["checks"][1];
    assert_eq!(disk["id"], "disk");
    assert_eq!(disk["status"], "fail");
    assert!(
        disk["detail"].as_str().unwrap().ends_with("100% used"),
        "{disk}"
    );
    // Unknown device and a bad config.
    let o = lablink(Some(&e), &["doctor", "nosuch", "--config", c]);
    assert_eq!(code(&o), exit::DEVICE_NOT_FOUND);
    std::fs::write(
        &cfg,
        "checks:\n  jetson-a:\n    - disk: { path: \"/a/../b\" }\n",
    )
    .unwrap();
    let o = lablink(Some(&e), &["doctor", "--config", c]);
    assert_eq!(code(&o), exit::USAGE);
    assert_eq!(code(&lablink(None, &["doctor"])), exit::DAEMON_UNAVAILABLE);
}

/// `availability: on_demand` turns a machine that did not answer into
/// "asleep/off (expected)" (exit 0, never RED); `--expect` and every failure
/// that is not a no-answer keep it RED.
#[test]
fn doctor_reports_an_unreachable_on_demand_device_as_expected_off() {
    let e = setup("");
    wait_color(&e, "jetson-a", "green");
    let cfg = e._dir.path().join("doctor.yaml");
    let c = cfg.to_str().unwrap();
    let on_demand = "checks:\n  jetson-a:\n    - disk\n";
    let doctor = |extra: &[&str], fail: &str| {
        let mut args = vec!["doctor", "--json", "--config", c];
        args.extend_from_slice(extra);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_lablink"));
        cmd.args(&args)
            .env("NO_COLOR", "1")
            .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml")
            .env("LABLINK_SOCKET", &e.daemon.socket)
            .env("FAKE_SSH_ARGS", &e.args_file)
            .env("FAKE_SSH_FAIL", fail);
        cmd.output().unwrap()
    };
    let asleep = "Connection closed by UNKNOWN port 65535";

    // Default `always`: RED, exactly as before.
    std::fs::write(&cfg, on_demand).unwrap();
    let o = doctor(&[], asleep);
    assert_eq!(code(&o), exit::STATUS_RED);
    let v = json(&o);
    assert_eq!(v["devices"][0]["color"], "red");
    assert_eq!(v["devices"][0]["expected_off"], false);
    assert_eq!(v["devices"][0]["availability"], "always");

    // on_demand + no answer: off, not red, exit 0.
    // The doctor reads availability from the same --config file.
    std::fs::write(
        &cfg,
        "devices:\n  - name: jetson-a\n    availability: on_demand\n    expected_ips: [10.9.0.31]\nchecks:\n  jetson-a:\n    - disk\n",
    )
    .unwrap();
    for why in [
        asleep,
        "ssh: connect to host 10.9.0.31 port 22: Connection timed out",
        "ssh: connect to host 10.9.0.31 port 22: No route to host",
    ] {
        let o = doctor(&[], why);
        assert_eq!(
            code(&o),
            exit::OK,
            "{why}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        let v = json(&o);
        assert_eq!(v["verdict"], "standby");
        let d = &v["devices"][0];
        assert_eq!(
            (
                d["color"].as_str(),
                d["expected_off"].as_bool(),
                d["availability"].as_str()
            ),
            (Some("gray"), Some(true), Some("on_demand"))
        );
        assert!(d["checks"][0]["detail"]
            .as_str()
            .unwrap()
            .starts_with("asleep/off (expected): "));
    }
    // Human output.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_lablink"));
    cmd.args(["doctor", "--config", c])
        .env("NO_COLOR", "1")
        .env("LABLINK_SOCKET", &e.daemon.socket)
        .env("FAKE_SSH_ARGS", &e.args_file)
        .env("FAKE_SSH_FAIL", asleep);
    let o = cmd.output().unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    assert_eq!(code(&o), exit::OK, "{text}");
    assert!(text.starts_with("LAB STANDBY\n"), "{text}");
    assert!(
        text.contains("asleep/off (expected)") && !text.contains("RED"),
        "{text}"
    );

    // --expect: it should be up, so it is RED.
    let o = doctor(&["--expect", "jetson-a"], asleep);
    assert_eq!(code(&o), exit::STATUS_RED);
    let d = &json(&o)["devices"][0];
    assert_eq!(
        (d["color"].as_str(), d["expected_off"].as_bool()),
        (Some("red"), Some(false))
    );
    assert_eq!(json(&o)["verdict"], "not_ready");
    // An unknown --expect name is an error.
    assert_eq!(
        code(&doctor(&["--expect", "nosuch"], asleep)),
        exit::DEVICE_NOT_FOUND
    );

    // Security and answered failures stay RED even for on_demand.
    for why in [
        "jetson-a: Permission denied (publickey).",
        "ssh: connect to host 10.9.0.31 port 22: Connection refused",
        "@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@",
        "Host key verification failed.",
    ] {
        let o = doctor(&[], why);
        assert_eq!(code(&o), exit::STATUS_RED, "{why}");
        assert_eq!(json(&o)["devices"][0]["expected_off"], false, "{why}");
    }
}

/// `lablink forget` asks first (refuses without a terminal unless --yes),
/// then clears the pin so the device must be trusted again.
#[test]
fn forget_needs_confirmation_and_clears_the_pin() {
    let e = setup("  - name: fresh\n    expected_ips: [10.9.0.51]\n");
    e.net.add(
        "10.9.0.51",
        FakeHost::ssh_host(vec![fake_key("fresh")], "aa:00:00:00:00:51"),
    );
    wait_color(&e, "fresh", "yellow");
    let fp = fake_key("fresh").fingerprint;
    let o = lablink(Some(&e), &["trust", "fresh", "--fingerprint", &fp]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let o = lablink(Some(&e), &["forget", "fresh"]);
    assert_eq!(code(&o), exit::REFUSED);
    let pinned =
        || json(&lablink(Some(&e), &["inspect", "fresh", "--json"]))["pinned_keys"].to_string();
    assert!(pinned().contains(&fp));
    let o = lablink(Some(&e), &["forget", "fresh", "--yes"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stdout).contains("lablink trust"));
    assert_eq!(pinned(), "[]");
    let o = lablink(Some(&e), &["forget", "nosuch", "--yes"]);
    assert_ne!(code(&o), 0);
}

fn update_with(script: &str, args: &[&str]) -> (Output, std::path::PathBuf, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let (o, out) = update_in(dir.path(), script, args);
    (o, out, dir)
}

/// Run `lablink update` with a fixture installer; the state dir is `dir/state`
/// (never the real one, which may hold an update hold).
fn update_in(dir: &Path, script: &str, args: &[&str]) -> (Output, std::path::PathBuf) {
    let installer = dir.join("install-linux.sh");
    std::fs::write(&installer, script).unwrap();
    let out = dir.join("ran");
    let _ = std::fs::remove_file(&out);
    let mut all = vec!["update", "--installer", installer.to_str().unwrap()];
    all.extend_from_slice(args);
    let o = offline_lablink(dir, &all)
        .env("UPDATE_FIXTURE_OUT", &out)
        .output()
        .unwrap();
    (o, out)
}

/// A `lablink` command with no daemon, no config and a private state dir.
fn offline_lablink(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_lablink"));
    c.args(args)
        .env("NO_COLOR", "1")
        .env("LABLINK_CONFIG", "/nonexistent/lablink/config.yaml")
        .env("LABLINK_SOCKET", "/nonexistent/lablink/test.sock")
        .env("LABLINK_STATE_DIR", dir.join("state"));
    c
}

const FIXTURE_INSTALLER: &str = "main() {\n    readonly RELEASE_VERSION='99.0.0'\n    printf '%s\\n' ran \"$@\" > \"$UPDATE_FIXTURE_OUT\"\n    exit 7\n}\nmain \"$@\"\n";

/// Off Linux, `lablink update` without `--check` refuses (issue #68): exit 1,
/// the documented message, and the installer never runs.
fn assert_update_unsupported(o: &Output, ran: &Path) {
    assert_eq!(code(o), exit::FAILURE, "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("supports Linux (Ubuntu) only"), "{err}");
    assert!(
        !ran.exists(),
        "a refused update must never run the installer"
    );
}

#[test]
fn update_check_reports_a_newer_release_without_running_it() {
    let (o, ran, _d) = update_with(FIXTURE_INSTALLER, &["--check"]);
    assert_eq!(code(&o), 10, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("LabLink 99.0.0 is available"));
    assert!(!ran.exists(), "--check must never run the installer");
}

#[test]
fn update_check_when_up_to_date() {
    let (o, ran, _d) = update_with(&FIXTURE_INSTALLER.replace("99.0.0", "0.0.1"), &["--check"]);
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("is up to date"));
    assert!(!ran.exists());
}

#[test]
fn update_runs_the_installer_with_bash_and_returns_its_exit_code() {
    if !cfg!(target_os = "linux") {
        for args in [&[][..], &["--migrate"][..]] {
            let (o, ran, _d) = update_with(FIXTURE_INSTALLER, args);
            assert_update_unsupported(&o, &ran);
        }
        return;
    }
    let (o, ran, _d) = update_with(FIXTURE_INSTALLER, &[]);
    assert_eq!(code(&o), 7, "{o:?}");
    assert_eq!(std::fs::read_to_string(&ran).unwrap(), "ran\n");
    let (o, ran, _d) = update_with(FIXTURE_INSTALLER, &["--migrate"]);
    assert_eq!(code(&o), 7, "{o:?}");
    assert_eq!(std::fs::read_to_string(&ran).unwrap(), "ran\n--migrate\n");
}

#[test]
fn update_refuses_an_installer_without_a_release() {
    let (o, ran, _d) = update_with("echo nothing\n", &["--check"]);
    assert_eq!(code(&o), 1, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("names no release"));
    assert!(!ran.exists());
    let (o, ran, _d) = update_with("echo nothing\n", &[]);
    if !cfg!(target_os = "linux") {
        return assert_update_unsupported(&o, &ran);
    }
    assert_eq!(code(&o), 1, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("names no release"));
    assert!(!ran.exists());
}

#[test]
fn update_check_and_migrate_conflict() {
    let (o, _ran, _d) = update_with(FIXTURE_INSTALLER, &["--check", "--migrate"]);
    assert_eq!(code(&o), 2, "{o:?}");
}

/// An update hold refuses `lablink update` (exit 7, installer never runs),
/// `--check` still reports, and `--unhold` lifts it.
#[test]
fn update_hold_refuses_until_unhold() {
    let d = tempfile::tempdir().unwrap();
    let o = offline_lablink(
        d.path(),
        &["update", "--hold", "--reason", "frozen for a field test"],
    )
    .output()
    .unwrap();
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(d.path().join("state/update-hold").exists());

    for args in [&[][..], &["--migrate"][..]] {
        let (o, ran) = update_in(d.path(), FIXTURE_INSTALLER, args);
        assert_eq!(code(&o), exit::REFUSED, "{o:?}");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("held") && err.contains("frozen for a field test"),
            "{err}"
        );
        assert!(!ran.exists(), "a held update must never run the installer");
    }

    let (o, ran) = update_in(d.path(), FIXTURE_INSTALLER, &["--check"]);
    assert_eq!(code(&o), 10, "{o:?}");
    let out = String::from_utf8_lossy(&o.stdout);
    assert!(
        out.contains("99.0.0 is available") && out.contains("held"),
        "{out}"
    );
    assert!(!ran.exists());

    let o = offline_lablink(d.path(), &["update", "--unhold"])
        .output()
        .unwrap();
    assert_eq!(code(&o), 0, "{o:?}");
    let (o, ran) = update_in(d.path(), FIXTURE_INSTALLER, &[]);
    if !cfg!(target_os = "linux") {
        return assert_update_unsupported(&o, &ran);
    }
    assert_eq!(code(&o), 7, "fixture installer's own exit code: {o:?}");
    assert!(ran.exists(), "after --unhold the installer runs again");
}

/// A hold file written by hand (or one that cannot be parsed) still holds,
/// and the JSON error names the refusal.
#[test]
fn hand_written_update_hold_refuses() {
    let d = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(d.path().join("state")).unwrap();
    std::fs::write(d.path().join("state/update-hold"), "pinned by hand\n").unwrap();
    let (o, ran) = update_in(d.path(), FIXTURE_INSTALLER, &[]);
    assert_eq!(code(&o), exit::REFUSED, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("pinned by hand"));
    assert!(!ran.exists());
}

#[test]
fn update_hold_flag_conflicts() {
    let d = tempfile::tempdir().unwrap();
    for args in [
        &["update", "--hold", "--unhold"][..],
        &["update", "--hold", "--check"][..],
        &["update", "--reason", "x"][..],
        &["update", "--unhold", "--migrate"][..],
    ] {
        let o = offline_lablink(d.path(), args).output().unwrap();
        assert_eq!(code(&o), exit::USAGE, "{args:?}: {o:?}");
    }
    assert!(!d.path().join("state/update-hold").exists());
}

#[test]
fn version_require_matches_or_refuses() {
    let d = tempfile::tempdir().unwrap();
    let v = lablink_core::VERSION;
    let run = |args: &[&str]| offline_lablink(d.path(), args).output().unwrap();
    let o = run(&["version", "--require", &format!(">={v}")]);
    assert_eq!(code(&o), 0, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stdout).contains("satisfies"));
    let o = run(&["version", "--require", &format!("<{v}")]);
    assert_eq!(code(&o), exit::REFUSED, "{o:?}");
    assert!(String::from_utf8_lossy(&o.stderr).contains("does not satisfy"));
    let o = run(&["version", "--require", ">=0.0.1,<0.0.2", "--json"]);
    assert_eq!(code(&o), exit::REFUSED, "{o:?}");
    let j = json(&o);
    assert_eq!(j["satisfied"], false);
    assert_eq!(j["version"], v);
    assert_eq!(j["require"], ">=0.0.1,<0.0.2");
    assert_eq!(j["exit_code"], exit::REFUSED);
    let o = run(&["version", "--require", v, "--json"]);
    assert_eq!(code(&o), 0, "{o:?}");
    assert_eq!(json(&o)["satisfied"], true);
    let o = run(&["version", "--require", "^0.4", "--json"]);
    assert_eq!(code(&o), exit::USAGE, "{o:?}");
    assert_eq!(json(&o)["error"]["code"], "bad_request");
}
