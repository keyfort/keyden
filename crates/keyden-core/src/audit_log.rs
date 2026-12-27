//! Append-only audit log persisted as JSONL.
//!
//! Each line is one sealed [`AuditEvent`]. Appends fsync; verification
//! re-hashes the whole chain. This is the durable form of the in-memory
//! chain primitives in `audit.rs`.

use crate::audit::{event_hash, verify_chain, AuditEvent, CALL_ENDED, CALL_STARTED, STARTED_HASH};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum AuditLogError {
    #[error("audit log io error on {0}: {1}")]
    Io(PathBuf, std::io::Error),
    #[error("audit log corrupt at line {0}: {1}")]
    Corrupt(usize, String),
}

/// Append-only JSONL audit log.
#[derive(Debug)]
pub struct AuditLog {
    file: File,
    path: PathBuf,
    last_hash: Option<String>,
}

impl AuditLog {
    /// Open (or create) the log and resume the chain from the last event.
    pub fn open(path: &Path) -> Result<Self, AuditLogError> {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options
            .open(path)
            .map_err(|e| AuditLogError::Io(path.to_path_buf(), e))?;
        drop_torn_tail(path)?;
        let last_hash = last_hash_on_disk(path)?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            last_hash,
        })
    }

    /// Seal and append an event. Returns the sealed event (with
    /// `prev_hash`/`hash` populated) so callers can export the exact
    /// bytes that went into the chain.
    pub fn append(&mut self, mut event: AuditEvent) -> Result<AuditEvent, AuditLogError> {
        event.prev_hash = self.last_hash.clone();
        let hash = event_hash(&event, self.last_hash.as_deref());
        event.hash = Some(hash.clone());
        let line =
            serde_json::to_string(&event).map_err(|e| AuditLogError::Corrupt(0, e.to_string()))?;
        let before = self.file.metadata().map(|m| m.len());
        writeln!(self.file, "{}", line)
            .and_then(|()| self.file.sync_data())
            .map_err(|e| {
                // Take back a partial line, as after a full disk, so the
                // next event does not land on top of it.
                if let Ok(len) = before {
                    let _ = self.file.set_len(len);
                }
                AuditLogError::Io(self.path.clone(), e)
            })?;
        self.last_hash = Some(hash);
        Ok(event)
    }

    /// Make every later append fail, to test what happens without a log.
    #[doc(hidden)]
    pub fn fail_writes(&mut self) {
        if let Ok(read_only) = File::open(&self.path) {
            self.file = read_only;
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Every event ends in a newline, so an unfinished last line means the
/// process or machine stopped mid-write. That event was never
/// acknowledged. Set it aside instead of refusing to start.
fn drop_torn_tail(path: &Path) -> Result<(), AuditLogError> {
    let io = |e| AuditLogError::Io(path.to_path_buf(), e);
    let bytes = std::fs::read(path).map_err(io)?;
    if bytes.is_empty() || bytes.ends_with(b"\n") {
        return Ok(());
    }
    let keep = bytes.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let aside = path.with_extension("jsonl.torn");
    crate::home::write_private_atomic(&aside, &bytes[keep..]).map_err(io)?;
    OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|f| f.set_len(keep as u64))
        .map_err(io)
}

fn last_hash_on_disk(path: &Path) -> Result<Option<String>, AuditLogError> {
    if !path.exists() {
        return Ok(None);
    }
    let file = File::open(path).map_err(|e| AuditLogError::Io(path.to_path_buf(), e))?;
    let reader = BufReader::new(file);
    let mut last = None;
    for (i, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| AuditLogError::Io(path.to_path_buf(), e))?;
        if line.trim().is_empty() {
            continue;
        }
        let ev: AuditEvent = serde_json::from_str(&line)
            .map_err(|e| AuditLogError::Corrupt(i + 1, e.to_string()))?;
        last = ev.hash.clone();
    }
    Ok(last)
}

/// Calls that were about to be sent and have no recorded end.
pub fn open_calls(path: &Path) -> Result<Vec<AuditEvent>, AuditLogError> {
    let io = |e| AuditLogError::Io(path.to_path_buf(), e);
    let reader = BufReader::new(File::open(path).map_err(io)?);
    // In the order they started.
    let mut open: Vec<AuditEvent> = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line.map_err(io)?;
        // Cheap test first: most lines are neither kind.
        if !line.contains(CALL_ENDED) {
            continue;
        }
        let ev: AuditEvent = serde_json::from_str(&line)
            .map_err(|e| AuditLogError::Corrupt(i + 1, e.to_string()))?;
        if ev.event == CALL_STARTED {
            open.push(ev);
        } else if ev.event == CALL_ENDED {
            let start = ev.extra.get(STARTED_HASH);
            // The match is almost always among the latest.
            if let Some(at) = open.iter().rposition(|s| s.hash.as_ref() == start) {
                open.remove(at);
            }
        }
    }
    Ok(open)
}

/// Read and verify an entire audit log file. Returns event count.
pub fn verify_file(path: &Path) -> Result<usize, AuditLogError> {
    let file = File::open(path).map_err(|e| AuditLogError::Io(path.to_path_buf(), e))?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| AuditLogError::Io(path.to_path_buf(), e))?;
        if line.trim().is_empty() {
            continue;
        }
        let ev: AuditEvent = serde_json::from_str(&line)
            .map_err(|e| AuditLogError::Corrupt(i + 1, e.to_string()))?;
        events.push(ev);
    }
    match verify_chain(&events) {
        None => Ok(events.len()),
        Some(i) => Err(AuditLogError::Corrupt(i + 1, "hash chain broken".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_verify() {
        let dir = std::env::temp_dir().join(format!("keyden-audit-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");

        {
            let mut log = AuditLog::open(&path).unwrap();
            let mut e1 = AuditEvent::new("access.request");
            e1.principal_id = Some("w1".into());
            log.append(e1).unwrap();
            let mut e2 = AuditEvent::new("access.allow");
            e2.decision = Some("allow".into());
            log.append(e2).unwrap();
        }
        assert_eq!(verify_file(&path).unwrap(), 2);

        // Reopen — chain must resume, not restart.
        let mut log = AuditLog::open(&path).unwrap();
        log.append(AuditEvent::new("access.deny")).unwrap();
        assert_eq!(verify_file(&path).unwrap(), 3);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tamper_detected() {
        let dir = std::env::temp_dir().join(format!("keyden-audit-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        {
            let mut log = AuditLog::open(&path).unwrap();
            log.append(AuditEvent::new("a")).unwrap();
        }
        // Corrupt the file directly.
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "{{\"event\":\"forged\"}}").unwrap();
        drop(f);
        assert!(verify_file(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_line_cut_off_by_a_crash_does_not_stop_the_broker() {
        let dir = std::env::temp_dir().join(format!("keyden-torn-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("audit.jsonl");
        AuditLog::open(&path)
            .unwrap()
            .append(AuditEvent::new("one"))
            .unwrap();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        write!(f, "{{\"ts\":\"20").unwrap();
        AuditLog::open(&path)
            .unwrap()
            .append(AuditEvent::new("two"))
            .unwrap();
        assert_eq!(verify_file(&path).unwrap(), 2);
        assert!(dir.join("audit.jsonl.torn").exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
