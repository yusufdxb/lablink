//! OpenSSH owns SSH. russh-sftp only parses the SFTP v3 stream on its pipes.
use crate::records::{self, Entry, Record};
use crate::{fs, Error, Kind, Result};
use lablink_core::ssh::{build_args, Mode, Target};
use lablink_core::{
    client::Client,
    model::{IdentityState, ResolveResult},
    protocol::Request,
};
use russh_sftp::client::{Config, RawSftpSession};
use russh_sftp::protocol::FileAttributes;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::{
    path::{Path, PathBuf},
    pin::Pin,
    process::Stdio,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    process::{Child, ChildStdin, ChildStdout, Command},
};
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub struct IdentityGuard {
    socket: PathBuf,
    device: String,
    target: Target,
    trust: Vec<u8>,
    refusal: Arc<Mutex<Option<String>>>,
}
impl IdentityGuard {
    pub fn resolve(socket: &Path, device: &str) -> Result<Self> {
        let client = Client::new(socket).with_timeout(Duration::from_secs(3));
        let ping: serde_json::Value = client
            .call_typed(&Request::Ping)
            .map_err(|e| Error::Refused(format!("Files daemon compatibility check failed: {e}")))?;
        if lablink_core::daemon_build_status(&ping) == "different"
            || ping["files_protocol_version"].as_u64()
                != Some(lablink_core::protocol::FILES_PROTOCOL_VERSION as u64)
        {
            return Err(Error::Refused("Files requires a matching LabLink daemon version and Files protocol. Start the matching feature daemon with an isolated development socket and select that socket for this GUI.".into()));
        }
        let r: ResolveResult = client.call_typed(&Request::ResolveFiles {
                device: device.into(),
            })
            .map_err(|e| match &e {
                lablink_core::client::ClientError::Api(api) if api.code == lablink_core::protocol::ErrorCode::BadRequest =>
                    Error::Refused("Files requires a matching LabLink daemon version. Start the matching feature daemon with an isolated development socket and select that socket for this GUI.".into()),
                _ => Error::Refused(format!("Files resolution refused: {e}")),
            })?;
        if r.identity != IdentityState::Verified
            || r.host_key_alias.is_none()
            || r.known_hosts_file.is_none()
        {
            return Err(Error::Refused(
                "Files requires a verified, pinned identity".into(),
            ));
        }
        if r.id.is_empty() || !r.id.contains('/') {
            return Err(Error::Refused(
                "Files daemon returned an invalid site-aware device identity".into(),
            ));
        }
        let target = Target::from_resolve(&r).map_err(Error::Refused)?;
        let trust = trust_digest(&target)?;
        Ok(Self {
            socket: socket.into(),
            device: r.id,
            target,
            trust,
            refusal: Arc::new(Mutex::new(None)),
        })
    }
    pub fn target(&self) -> &Target {
        &self.target
    }
    pub fn check(&self) -> Result<()> {
        let mut refusal = self.refusal.lock().unwrap();
        if let Some(message) = &*refusal {
            return Err(Error::Refused(message.clone()));
        }
        let result = Self::resolve(&self.socket, &self.device).and_then(|current| {
            if self.target != current.target || self.trust != current.trust {
                return Err(Error::Refused(
                    "Device route or trust changed; reconnect and review the transfer".into(),
                ));
            }
            Ok(())
        });
        if let Err(error) = &result {
            *refusal = Some(error.to_string());
        }
        result
    }
}
fn trust_digest(target: &Target) -> Result<Vec<u8>> {
    let path = target
        .known_hosts_file
        .as_ref()
        .ok_or_else(|| Error::Refused("Missing pinned host keys".into()))?;
    // Hash the complete private trust file, including gateway pins. Never log it.
    let metadata = std::fs::metadata(path)?;
    if metadata.len() > 4 * 1024 * 1024 {
        return Err(Error::Refused("Trust file exceeds safety limit".into()));
    }
    let mut data = Vec::new();
    std::fs::File::open(path)?
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut data)?;
    if data.len() > 4 * 1024 * 1024 {
        return Err(Error::Refused("Trust file exceeds safety limit".into()));
    }
    Ok(Sha256::digest(&data).to_vec())
}

struct Pipes {
    input: ChildStdin,
    output: ChildStdout,
}
impl AsyncRead for Pipes {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.output).poll_read(cx, buf)
    }
}
impl AsyncWrite for Pipes {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.input).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.input).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.input).poll_shutdown(cx)
    }
}

/// How far the temporary file of an upload got.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteStageState {
    CreationUnconfirmed,
    Created,
    PublicationRequested,
    Published,
    PublicationUncertain,
    /// Something else is at its path or in it. Never deleted.
    Substituted,
}
impl RemoteStageState {
    pub fn diagnostic(self) -> &'static str {
        match self {
            Self::CreationUnconfirmed => "The connection ended while this temporary file was created; it may not exist. LabLink removes it the next time it opens this device's files.",
            Self::Created => "Temporary file of an unfinished upload. LabLink removes it the next time it opens this device's files.",
            Self::PublicationRequested | Self::PublicationUncertain => "The connection ended while the upload was completed; the file may be there. LabLink removes this temporary file the next time it opens this device's files.",
            Self::Published => "The upload is complete. Its temporary second name could not be removed; LabLink tries again the next time it opens this device's files.",
            Self::Substituted => "This is not the temporary file as LabLink left it, or the finished file is no longer at its place. LabLink does not delete it.",
        }
    }
}
/// The temporary file of an upload on the other computer, and what is needed
/// to know it again before it is removed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RemoteStage {
    pub path: String,
    pub state: RemoteStageState,
    /// Where the complete file goes, and its size.
    destination: String,
    size: u64,
    /// Owner, group and permissions the server gave it.
    made: Option<(Option<u32>, Option<u32>, Option<u32>)>,
}
impl RemoteStage {
    /// Whether what is at the path now is the file of this upload. A complete
    /// upload may have been changed under its real name since: then both
    /// names must still show the same file.
    fn is_ours(&self, found: &FileAttributes, destination: Option<&FileAttributes>) -> bool {
        if self.state == RemoteStageState::Substituted || fs::remote_kind(found) != Kind::File {
            return false;
        }
        // The upload was reported as complete. If its real name is gone, this may
        // be the only copy: a power cut can take the name and leave this one.
        if self.state == RemoteStageState::Published && destination.is_none() {
            return false;
        }
        let Some(made) = self.made else {
            return found.size == Some(0); // nothing is sent before the answer
        };
        (made == identity(found) && found.size.is_some_and(|s| s <= self.size))
            || matches!(
                self.state,
                RemoteStageState::Published
                    | RemoteStageState::PublicationRequested
                    | RemoteStageState::PublicationUncertain
            ) && destination.is_some_and(|d| {
                identity(d) == identity(found) && d.size == found.size && d.mtime == found.mtime
            })
    }
}
fn identity(a: &FileAttributes) -> (Option<u32>, Option<u32>, Option<u32>) {
    (a.uid, a.gid, a.permissions)
}
struct Tracked {
    stage: RemoteStage,
    record: Option<Record>,
}
enum Removal {
    Done,
    NotOurs,
}

pub struct Connection {
    pub sftp: RawSftpSession,
    child: Child,
    diagnostic: Arc<Mutex<Vec<u8>>>,
    stderr_task: tokio::task::JoinHandle<()>,
    pub hardlink: bool,
    pub fsync: bool,
    account: Option<String>,
    staging: Mutex<Vec<Tracked>>,
}
impl Connection {
    pub async fn connect(target: &Target, cancel: &CancellationToken) -> Result<Self> {
        if target.host_key_alias.is_none() || target.known_hosts_file.is_none() {
            return Err(Error::Refused("Files requires pinned host keys".into()));
        }
        let mut command = Command::from(lablink_core::program::command(&target.binary)?);
        command
            .args(build_args(target, &Mode::Sftp, &[]))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Kill the whole private process group, including a gateway ProxyCommand.
        command.as_std_mut().process_group(0);
        let mut child = command.spawn()?;
        let pipes = Pipes {
            input: child.stdin.take().unwrap(),
            output: child.stdout.take().unwrap(),
        };
        let mut stderr = child.stderr.take().unwrap();
        let diagnostic = Arc::new(Mutex::new(Vec::new()));
        let captured = diagnostic.clone();
        let stderr_task = tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            while let Ok(n) = stderr.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let mut data = captured.lock().unwrap();
                let take = n.min(8192usize.saturating_sub(data.len()));
                data.extend_from_slice(&buf[..take]);
            }
        });
        let sftp = RawSftpSession::new_with_config(
            pipes,
            Config {
                max_packet_len: 256 * 1024,
                max_concurrent_reads: 1,
                max_concurrent_writes: 1,
                // Several requests are under way: on a link that turns slow, the
                // last waits for all before it. A dead link ends ssh itself.
                request_timeout_secs: 30,
                ..Config::default()
            },
        );
        let mut connection = Self {
            sftp,
            child,
            diagnostic,
            stderr_task,
            hardlink: false,
            fsync: false,
            account: target.username.clone(),
            staging: Mutex::new(Vec::new()),
        };
        let init = tokio::select! {
            _ = cancel.cancelled() => return Err(Error::Cancelled),
            result = tokio::time::timeout(Duration::from_secs(target.connect_timeout_s.saturating_add(12)), connection.sftp.init()) => result,
        };
        match init {
            Ok(Ok(version)) if version.version == 3 => {
                connection.hardlink = version
                    .extensions
                    .get("hardlink@openssh.com")
                    .is_some_and(|v| v == "1");
                connection.fsync = version
                    .extensions
                    .get("fsync@openssh.com")
                    .is_some_and(|v| v == "1");
                Ok(connection)
            }
            _ => Err(connection.connection_error()),
        }
    }
    pub fn process_id(&self) -> Option<u32> {
        self.child.id()
    }
    /// Close the private SSH transport immediately. Existing requests fail.
    pub fn abort(&self) {
        let _ = self.sftp.close_session();
        if let Some(pid) = self.child.id() {
            // SAFETY: only the process group created for this connection.
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
    }
    /// Remove the temporary files that uploads on this connection left behind.
    /// What cannot be removed now keeps its record for a later connection.
    pub async fn cleanup(&self) {
        let paths: Vec<_> = self.stage_diagnostics();
        for stage in paths {
            let _ = self.discard_stage(&stage.path).await;
        }
    }
    /// Remove one temporary file of this connection. An error leaves it, and
    /// its record, as they are.
    pub(crate) async fn discard_stage(&self, path: &str) -> Result<()> {
        let Some(stage) = self
            .stage_diagnostics()
            .into_iter()
            .find(|s| s.path == path)
        else {
            return Ok(());
        };
        if stage.state == RemoteStageState::Substituted {
            return Ok(());
        }
        match self.remove(&stage).await? {
            Removal::Done => self.forget_stage(path),
            Removal::NotOurs => self.stage_state(path, RemoteStageState::Substituted),
        }
        Ok(())
    }
    /// Remove what earlier uploads to this device left behind when they were
    /// cut off. Only files with a record of this computer are considered.
    pub async fn remove_left_over(&self, records: &Path, device: &str) {
        for (record, stage) in records::left_over(records, device, self.account.as_deref()) {
            match self.remove(&stage).await {
                Ok(Removal::Done) => record.delete(),
                Ok(Removal::NotOurs) => record.set_aside(),
                // Its folder is gone, or on a disk that is not there now.
                Err(_) if record.is_old() => record.delete(),
                Err(_) => {}
            }
        }
    }
    async fn remove(&self, stage: &RemoteStage) -> Result<Removal> {
        fs::remote_dir(&self.sftp, crate::remote_parent(&stage.path)).await?;
        let Some(found) = fs::remote_metadata(&self.sftp, &stage.path).await? else {
            return Ok(Removal::Done);
        };
        let destination = fs::remote_metadata(&self.sftp, &stage.destination).await?;
        if !stage.is_ours(&found, destination.as_ref()) {
            return Ok(Removal::NotOurs);
        }
        self.sftp.remove(stage.path.clone()).await?;
        Ok(Removal::Done)
    }
    /// Record before OPEN is sent: a lost reply cannot prove creation failed.
    pub(crate) fn plan_stage(
        &self,
        path: &str,
        destination: &str,
        size: u64,
        records: Option<(&Path, &str)>,
    ) -> Result<()> {
        let stage = RemoteStage {
            path: path.into(),
            state: RemoteStageState::CreationUnconfirmed,
            destination: destination.into(),
            size,
            made: None,
        };
        let record = match records {
            Some((directory, device)) => Some(Record::create(
                directory,
                &Entry {
                    device: device.into(),
                    account: self.account.clone(),
                    stage: stage.clone(),
                },
            )?),
            None => None,
        };
        self.staging.lock().unwrap().push(Tracked { stage, record });
        Ok(())
    }
    /// The server created the file: how it looks is how it is known again.
    pub(crate) fn stage_made(&self, path: &str, device: &str, attrs: &FileAttributes) {
        if let Some(t) = self.tracked().iter_mut().find(|t| t.stage.path == path) {
            t.stage.made = Some(identity(attrs));
            self.note(t, device);
        }
    }
    /// From `PublicationRequested` on the file may have its real name, also if
    /// this program ends now: the record has to say so.
    pub(crate) fn stage_recorded(&self, path: &str, device: &str, state: RemoteStageState) {
        self.stage_state(path, state);
        if let Some(t) = self.tracked().iter().find(|t| t.stage.path == path) {
            self.note(t, device);
        }
    }
    fn note(&self, t: &Tracked, device: &str) {
        if let Some(record) = &t.record {
            // Without this line the file is only kept more often.
            let _ = record.write(&Entry {
                device: device.into(),
                account: self.account.clone(),
                stage: t.stage.clone(),
            });
        }
    }
    fn tracked(&self) -> std::sync::MutexGuard<'_, Vec<Tracked>> {
        self.staging.lock().unwrap()
    }
    pub(crate) fn stage_state(&self, path: &str, state: RemoteStageState) {
        if let Some(t) = self.tracked().iter_mut().find(|t| t.stage.path == path) {
            t.stage.state = state;
            if state == RemoteStageState::Substituted {
                if let Some(record) = t.record.take() {
                    record.set_aside();
                }
            }
        }
    }
    /// Nothing of it is on the server.
    pub(crate) fn forget_stage(&self, path: &str) {
        self.tracked().retain(|t| {
            let other = t.stage.path != path;
            if let (false, Some(record)) = (other, &t.record) {
                record.delete();
            }
            other
        });
    }
    /// The temporary files of this connection that may still exist.
    pub fn stage_diagnostics(&self) -> Vec<RemoteStage> {
        self.tracked().iter().map(|t| t.stage.clone()).collect()
    }
    pub fn retained_stages(&self) -> Vec<String> {
        self.tracked()
            .iter()
            .filter(|t| t.stage.state != RemoteStageState::CreationUnconfirmed)
            .map(|t| t.stage.path.clone())
            .collect()
    }
    fn connection_error(&self) -> Error {
        let data = self.diagnostic.lock().unwrap();
        let text = String::from_utf8_lossy(&data).to_lowercase();
        // Classify locally; never display arbitrary ssh output/config/credentials.
        let msg = if text.contains("host key verification failed")
            || text.contains("host identification has changed")
        {
            "SSH host-key verification failed. Connection refused; review LabLink identity."
        } else if text.contains("subsystem request failed") {
            "Unsupported server: SFTP subsystem is unavailable. Ask the server administrator to enable SFTP."
        } else if text.contains("permission denied") {
            "SSH authentication failed. Configure the existing OpenSSH key or agent; Files cannot prompt for passwords."
        } else {
            "SFTP connection failed or timed out. Check device connectivity, authentication, and SFTP availability."
        };
        Error::Refused(msg.into())
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        self.abort();
        let _ = self.child.start_kill();
        // Reap promptly even when the current-thread runtime is about to end.
        // This runs only on background workers, never on the GUI thread.
        for _ in 0..100 {
            match self.child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        self.stderr_task.abort();
    }
}

/// Revalidate throughout long copies, including conflict waits and stalled I/O.
pub async fn guarded<T>(
    guard: Option<IdentityGuard>,
    cancel: &CancellationToken,
    operation: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::pin!(operation);
    let mut interval = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(Error::Cancelled),
            _ = interval.tick(), if guard.is_some() => {
                let copy = guard.clone().unwrap();
                let check = tokio::task::spawn_blocking(move || copy.check());
                tokio::select! {
                    _ = cancel.cancelled() => return Err(Error::Cancelled),
                    result = check => result.map_err(|_| Error::Refused("Identity monitor stopped".into()))??,
                }
                // A valid but slow daemon can take longer than the period.
                // With biased select, accumulated interval ticks would keep
                // winning and prevent the transfer future from being polled.
                // Preserve refusal/cancellation precedence, then allow useful
                // work until the next check rather than catching up ticks.
                interval.reset();
            },
            result = &mut operation => return result,
        }
    }
}
