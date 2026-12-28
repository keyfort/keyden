//! Callers, secrets, and grants that have been stopped.
//!
//! Both lists are checked before policy, on every call.

use keyden_core::json_file;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

/// Callers that are denied everything, whatever policy says.
#[derive(Debug)]
pub(crate) struct DisabledStore {
    path: PathBuf,
    ids: BTreeSet<String>,
}

impl DisabledStore {
    pub(crate) fn load(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let ids = json_file::load(&path)?;
        Ok(Self { path, ids })
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    /// Whether a caller is stopped, itself or through whoever started it.
    pub(crate) fn covers(&self, id: &str) -> bool {
        self.ids
            .iter()
            .any(|stopped| keyden_core::session::is_or_belongs_to(id, stopped))
    }

    pub(crate) fn list(&self) -> Vec<String> {
        self.ids.iter().cloned().collect()
    }

    /// Returns true if this changed anything.
    pub(crate) fn set(&mut self, id: &str, disabled: bool) -> io::Result<bool> {
        let changed = if disabled {
            self.ids.insert(id.to_string())
        } else {
            self.ids.remove(id)
        };
        if changed {
            json_file::save(&self.path, &self.ids)?;
        }
        Ok(changed)
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Revoked {
    /// `backend/path` refs denied to everyone, grant holders included.
    #[serde(default)]
    secrets: BTreeSet<String>,
    /// Ids of grant tokens that no longer work.
    #[serde(default)]
    grant_jtis: BTreeSet<String>,
}

/// A std mutex, because identity resolution reads this without awaiting.
#[derive(Debug)]
pub(crate) struct Revocations {
    path: PathBuf,
    revoked: Mutex<Revoked>,
}

impl Revocations {
    pub(crate) fn load(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let revoked = Mutex::new(json_file::load(&path)?);
        Ok(Self { path, revoked })
    }

    pub(crate) fn is_secret_revoked(&self, secret_ref: &str) -> bool {
        self.revoked.lock().unwrap().secrets.contains(secret_ref)
    }

    pub(crate) fn is_grant_revoked(&self, jti: &str) -> bool {
        self.revoked.lock().unwrap().grant_jtis.contains(jti)
    }

    pub(crate) fn revoke_secret(&self, secret_ref: &str) -> io::Result<()> {
        self.add(|r| r.secrets.insert(secret_ref.to_string()))
    }

    pub(crate) fn revoke_grant_jti(&self, jti: &str) -> io::Result<()> {
        self.add(|r| r.grant_jtis.insert(jti.to_string()))
    }

    fn add(&self, insert: impl FnOnce(&mut Revoked) -> bool) -> io::Result<()> {
        let mut revoked = self.revoked.lock().unwrap();
        if insert(&mut revoked) {
            json_file::save(&self.path, &*revoked)?;
        }
        Ok(())
    }

    /// Revoked secrets, then revoked grant ids.
    pub(crate) fn list(&self) -> (Vec<String>, Vec<String>) {
        let revoked = self.revoked.lock().unwrap();
        (
            revoked.secrets.iter().cloned().collect(),
            revoked.grant_jtis.iter().cloned().collect(),
        )
    }
}
