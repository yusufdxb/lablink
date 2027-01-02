//! Shared disposable loopback OpenSSH and mock daemon fixtures for integration tests.

#![allow(dead_code)]

use lablink_files::{transfer::Hooks, ConflictAction, Direction, Job, Progress};
use lablink_ssh::Target;
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    os::unix::{net::UnixListener, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tempfile::TempDir;

pub struct Server {
    pub root: TempDir,
    pub child: Child,
    pub target: Target,
}
impl Server {
    pub fn new(sftp: bool) -> Option<Self> {
        Self::with_sftp_policy(sftp.then_some(""))
    }
    /// Options apply only to this disposable loopback server's internal SFTP.
    pub fn with_sftp_policy(options: Option<&str>) -> Option<Self> {
        let binary = std::env::var_os("LABLINK_TEST_SSHD")
            .map(PathBuf::from)
            .or_else(|| {
                [
                    "/usr/sbin/sshd",
                    "/usr/local/sbin/sshd",
                    "/usr/libexec/sshd",
                ]
                .into_iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
            });
        let Some(binary) = binary else {
            assert!(
                std::env::var_os("LABLINK_REQUIRE_SFTP_TESTS").is_none(),
                "sshd is required"
            );
            eprintln!("SKIP SFTP fixture: sshd not installed");
            return None;
        };
        let root = tempfile::tempdir().unwrap();
        let key = |name: &str| {
            let path = root.path().join(name);
            assert!(Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&path)
                .status()
                .unwrap()
                .success());
            path
        };
        let host = key("host");
        let identity = key("identity");
        let pubkey = std::fs::read_to_string(root.path().join("host.pub")).unwrap();
        let fields: Vec<_> = pubkey.split_whitespace().collect();
        let known = root.path().join("known_hosts");
        std::fs::write(
            &known,
            format!("lablink.fixture {} {}\n", fields[0], fields[1]),
        )
        .unwrap();
        let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
            .unwrap()
            .trim()
            .to_owned();
        let config = root.path().join("sshd_config");
        let subsystem = options
            .map(|options| format!("Subsystem sftp internal-sftp {options}\n"))
            .unwrap_or_default();
        let (port, child) = 'bind: {
            let mut attempts = 0;
            loop {
                attempts += 1;
                assert!(attempts <= 8, "fixture exhausted loopback bind retries");
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = listener.local_addr().unwrap().port();
                drop(listener);
                std::fs::write(&config, format!("Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\nStrictModes no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nPermitRootLogin yes\nAllowUsers {user}\nLogLevel VERBOSE\n{subsystem}", host.display(), root.path().join("sshd.pid").display(), identity.with_extension("pub").display())).unwrap();
                let log_path = root.path().join("sshd.log");
                let log = std::fs::File::create(&log_path).unwrap();
                let mut child = Command::new(&binary)
                    .args(["-D", "-e", "-f"])
                    .arg(&config)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(log)
                    .process_group(0)
                    .spawn()
                    .unwrap();
                let start = Instant::now();
                let listening = format!("Server listening on 127.0.0.1 port {port}.");
                loop {
                    let log = std::fs::read_to_string(&log_path).unwrap();
                    if let Some(status) = child.try_wait().unwrap() {
                        // Selecting an ephemeral port cannot reserve it for
                        // sshd. A competing fixture may bind before this child.
                        if log.contains("Address already in use") {
                            break;
                        }
                        panic!("fixture sshd exited {status}: {log}");
                    }
                    // A successful TCP probe alone can be another fixture.
                    // Require THIS child's acknowledgement of its own bind.
                    if log.contains(&listening) && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                        break 'bind (port, child);
                    }
                    if start.elapsed() >= Duration::from_secs(5) {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("fixture startup timed out: {log}");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        };
        let target = Target {
            binary: "ssh".into(),
            ip: "127.0.0.1".into(),
            port,
            ssh_host: "fixture".into(),
            username: Some(user),
            host_key_alias: Some("lablink.fixture".into()),
            known_hosts_file: Some(known),
            connect_timeout_s: 2,
            options: BTreeMap::from([
                ("IdentityFile".into(), identity.display().to_string()),
                ("IdentitiesOnly".into(), "yes".into()),
                ("LogLevel".into(), "ERROR".into()),
                ("StrictHostKeyChecking".into(), "no".into()),
            ]),
            proxy_command: None,
        };
        Some(Self {
            root,
            child,
            target,
        })
    }
    pub fn path(&self, name: &str) -> PathBuf {
        std::fs::canonicalize(self.root.path()).unwrap().join(name)
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        // SAFETY: only our fixture's private process group.
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}
/// Everything in a folder, hidden files too.
pub fn names(folder: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}
pub fn hooks(action: ConflictAction) -> Hooks {
    Hooks {
        progress: Arc::new(Mutex::new(Progress::default())),
        items: Arc::new(Mutex::new(Vec::new())),
        verify: None,
        records: None,
        checkpoint: None,
        conflict: Arc::new(move |_, _| {
            let (sender, receiver) = tokio::sync::oneshot::channel();
            sender.send(action).unwrap();
            receiver
        }),
    }
}
pub fn upload(source: &Path, dest: &Path) -> Job {
    Job {
        id: 1,
        device: "fixture".into(),
        direction: Direction::Upload,
        local: source.into(),
        remote: dest.to_str().unwrap().into(),
    }
}
pub fn download(source: &Path, dest: &Path) -> Job {
    Job {
        id: 2,
        device: "fixture".into(),
        direction: Direction::Download,
        local: dest.into(),
        remote: source.to_str().unwrap().into(),
    }
}

/// LabLink asks `ssh -G` which options a client supports and believes exit 0.
/// A stand-in that hides ssh's exit status makes it pass options that the real
/// client then refuses (macOS: GSSAPIKeyExchange).
pub fn assert_rejects_unknown_options(ssh: &Path) {
    let o = Command::new(ssh)
        .args(["-F", "/dev/null", "-G", "-oNoSuchOption=x", "fixture"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!o.status.success(), "{} hides ssh's failure", ssh.display());
}

pub struct Daemon {
    pub socket: PathBuf,
    pub resolved: Arc<Mutex<serde_json::Value>>,
    pub stop: Arc<AtomicBool>,
    pub thread: Option<std::thread::JoinHandle<()>>,
}
impl Daemon {
    pub fn new(server: &Server) -> Self {
        let socket = server.path("daemon.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let t = &server.target;
        let resolved = Arc::new(Mutex::new(serde_json::json!({"ok":true,"result":{
            "schema_version":1,"name":"fixture","id":"test/fixture","ip":t.ip,"port":t.port,"ssh_host":t.ssh_host,"username":t.username,
            "identity":"verified","color":"green","network":"online","host_key_alias":t.host_key_alias,"known_hosts_file":t.known_hosts_file,
            "ssh_binary":t.binary,"connect_timeout_s":t.connect_timeout_s,"ssh_options":t.options,"proxy_command":null
        }})));
        let stop = Arc::new(AtomicBool::new(false));
        let (state, done) = (resolved.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // BSD and macOS hand the listener's O_NONBLOCK to the accepted
                        // socket; Linux does not.
                        stream.set_nonblocking(false).unwrap();
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        let mut line = String::new();
                        BufReader::new(&stream).read_line(&mut line).unwrap();
                        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                        if request["method"] == "ping" {
                            writeln!(stream, "{}", serde_json::json!({"ok":true,"result":{
                                "version":lablink_core::VERSION,"protocol_version":lablink_core::protocol::PROTOCOL_VERSION,
                                "git_sha":lablink_core::GIT_SHA,"files_protocol_version":lablink_core::protocol::FILES_PROTOCOL_VERSION
                            }})).unwrap();
                            continue;
                        }
                        assert_eq!(request["method"], "resolve_files");
                        let data = state.lock().unwrap().clone();
                        let _ = writeln!(stream, "{data}");
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2))
                    }
                    Err(e) => panic!("{e}"),
                }
            }
        });
        Self {
            socket,
            resolved,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for Daemon {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.thread.take().unwrap().join().unwrap();
    }
}
