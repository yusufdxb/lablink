//! Which temporary files this computer has made on other computers and not
//! removed yet. A record is written before the file is created and deleted
//! with it, so that an upload cut off by a lost connection or a closed app can
//! be cleaned up later. Only a record allows that, never a file's name.
use crate::transport::RemoteStage;
use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Records looked at in one go, and the size of one.
const MOST: usize = 256;
const LARGEST: u64 = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub device: String,
    pub account: Option<String>,
    pub stage: RemoteStage,
}

/// One record. It is locked while its upload runs, also against other LabLink
/// windows; the lock ends with the process.
#[derive(Debug)]
pub(crate) struct Record {
    file: File,
    path: PathBuf,
}

pub fn directory() -> PathBuf {
    lablink_core::paths::default_state_dir().join("files-uploads")
}

fn lock(file: &File) -> bool {
    // SAFETY: a live descriptor of this process; the call does not block.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

impl Record {
    pub(crate) fn create(directory: &Path, entry: &Entry) -> Result<Self> {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)?;
        let id = uuid::Uuid::new_v4();
        let (hidden, path) = (
            directory.join(format!(".{id}.new")),
            directory.join(format!("{id}.json")),
        );
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(&hidden)?;
        let mut record = Self {
            file,
            path: hidden.clone(),
        };
        // It gets its name when it is locked and complete: nobody else ever
        // sees the record of a running upload without its lock.
        let ready = if lock(&record.file) {
            record.write(entry)
        } else {
            Err(Error::Refused("Cannot lock the record of an upload".into()))
        }
        .and_then(|()| Ok(std::fs::rename(&hidden, &path)?));
        if let Err(e) = ready {
            let _ = std::fs::remove_file(&hidden);
            return Err(e);
        }
        record.path = path;
        Ok(record)
    }
    /// The last complete line counts, so a crash while writing loses nothing.
    pub(crate) fn write(&self, entry: &Entry) -> Result<()> {
        let mut line = serde_json::to_vec(entry)
            .map_err(|_| Error::Refused("Cannot record an upload".into()))?;
        line.push(b'\n');
        (&self.file).write_all(&line)?;
        Ok(())
    }
    pub(crate) fn delete(&self) {
        let _ = std::fs::remove_file(&self.path);
    }
    /// The file is not what LabLink made. The record stays to be read, and is
    /// not acted on again.
    pub(crate) fn set_aside(&self) {
        let _ = std::fs::rename(&self.path, self.path.with_extension("kept"));
    }
    /// After a month of trying in vain it is given up.
    pub(crate) fn is_old(&self) -> bool {
        let month = std::time::Duration::from_secs(30 * 24 * 3600);
        let written = self.file.metadata().and_then(|m| m.modified()).ok();
        written.is_some_and(|t| t.elapsed().is_ok_and(|age| age > month))
    }
    fn read(&self) -> Option<Entry> {
        let mut text = String::new();
        File::open(&self.path)
            .ok()?
            .take(LARGEST)
            .read_to_string(&mut text)
            .ok()?;
        text.lines()
            .rev()
            .find_map(|line| serde_json::from_str(line).ok())
    }
}

/// The records of uploads to this device that ended without cleaning up.
/// Those of uploads still running, in any window, are locked and left out.
pub(crate) fn left_over(
    directory: &Path,
    device: &str,
    account: Option<&str>,
) -> Vec<(Record, RemoteStage)> {
    let Ok(files) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    files
        .flatten()
        .map(|f| f.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .filter_map(|path| {
            let file = std::fs::OpenOptions::new().append(true).open(&path).ok()?;
            let named = || std::fs::symlink_metadata(&path).ok();
            let (held, there) = (file.metadata().ok()?, named()?);
            if (held.dev(), held.ino()) != (there.dev(), there.ino()) || !lock(&file) {
                return None;
            }
            named()?; // another window finished it in the meantime
            let record = Record { file, path };
            let entry = record.read()?;
            (entry.device == device && entry.account.as_deref() == account)
                .then_some((record, entry.stage))
        })
        .take(MOST)
        .collect()
}
