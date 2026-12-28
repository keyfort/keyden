//! The local Keyden home directory, shared by the CLI and the broker.
//!
//! `keyden init` creates it and `keyden-server` reads it, so a local
//! install needs no environment variables:
//!
//! ```text
//! ~/.keyden/
//!   credentials.json   operator and agent credentials (0600)
//!   signing-key.pem    Ed25519 key for tokens and receipts (0600)
//!   services.yaml      services agents may call
//!   policies/          what each caller may do
//!   state/             audit log, approvals, revocations, webhooks
//! ```

use base64::Engine as _;
use keyden_types::SecretValue;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

/// Prefix of the credential held by the person running Keyden.
pub const OPERATOR_PREFIX: &str = "kd_op_";
/// Prefix of the credential that starts agent sessions.
pub const AGENT_PREFIX: &str = "kd_agent_";

/// Policy written by `keyden init`. It has no rules, so every request is
/// denied until a service is added.
pub const DEFAULT_POLICY: &str = "\
# Keyden denies every request that no rule allows.
# `keyden service add` writes one policy file per service next to this one.
policyVersion: 1
name: default
rules: []
";

/// Paths inside a Keyden home directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeydenHome {
    root: PathBuf,
}

impl KeydenHome {
    #[must_use]
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// `KEYDEN_HOME`, or `~/.keyden`. `None` when neither can be resolved.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let non_empty = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty());
        non_empty("KEYDEN_HOME")
            .map(Self::at)
            .or_else(|| non_empty("HOME").map(|h| Self::at(PathBuf::from(h).join(".keyden"))))
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }
    #[must_use]
    pub fn credentials(&self) -> PathBuf {
        self.root.join("credentials.json")
    }
    #[must_use]
    pub fn signing_key(&self) -> PathBuf {
        self.root.join("signing-key.pem")
    }
    #[must_use]
    pub fn services(&self) -> PathBuf {
        self.root.join("services.yaml")
    }
    #[must_use]
    pub fn policies(&self) -> PathBuf {
        self.root.join("policies")
    }
    #[must_use]
    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }
    #[must_use]
    pub fn audit_log(&self) -> PathBuf {
        self.state().join("audit.jsonl")
    }
    #[must_use]
    pub fn server_log(&self) -> PathBuf {
        self.state().join("server.log")
    }
    #[must_use]
    pub fn server_info(&self) -> PathBuf {
        self.state().join("server.json")
    }

    /// True once `keyden init` has run here.
    #[must_use]
    pub fn is_initialized(&self) -> bool {
        self.credentials().is_file()
    }

    /// Create whatever is missing and leave everything else alone, so
    /// running it again never replaces a key or a policy. Returns the
    /// paths it created.
    pub fn init(&self) -> io::Result<Vec<PathBuf>> {
        let mut created = Vec::new();
        for dir in [self.root.clone(), self.policies(), self.state()] {
            if !dir.is_dir() {
                create_private_dir(&dir)?;
            }
        }
        if !self.signing_key().exists() {
            let pem = crate::token::generate_signing_key_pem().map_err(io::Error::other)?;
            write_private_new(&self.signing_key(), pem.as_bytes())?;
            created.push(self.signing_key());
        }
        if !self.policies().join("default.yaml").exists() {
            write_private_new(
                &self.policies().join("default.yaml"),
                DEFAULT_POLICY.as_bytes(),
            )?;
            created.push(self.policies().join("default.yaml"));
        }
        if !self.services().exists() {
            write_private_new(&self.services(), b"services: []\n")?;
            created.push(self.services());
        }
        // Last, because its presence marks the home as initialized.
        if !self.credentials().exists() {
            LocalCredentials::generate().save_new(&self.credentials())?;
            created.push(self.credentials());
        }
        Ok(created)
    }
}

/// The two local credentials. They are separate so that an agent can
/// never approve its own request.
#[derive(Debug, Clone)]
pub struct LocalCredentials {
    pub operator: SecretValue,
    pub agent: SecretValue,
}

#[derive(Serialize, Deserialize)]
struct CredentialsFile {
    version: u32,
    operator_token: String,
    agent_token: String,
}

impl LocalCredentials {
    #[must_use]
    pub fn generate() -> Self {
        Self {
            operator: SecretValue::new_str(random_token(OPERATOR_PREFIX)),
            agent: SecretValue::new_str(random_token(AGENT_PREFIX)),
        }
    }

    /// Build from raw tokens, checking that each has its own prefix.
    pub fn new(operator: &str, agent: &str) -> Result<Self, String> {
        for (token, prefix) in [(operator, OPERATOR_PREFIX), (agent, AGENT_PREFIX)] {
            // 32 characters is well past guessing at the broker's rate limit.
            if !token.starts_with(prefix) || token.len() < prefix.len() + 32 {
                return Err(format!(
                    "expected a token starting with {prefix} followed by at least 32 characters"
                ));
            }
        }
        Ok(Self {
            operator: SecretValue::new_str(operator),
            agent: SecretValue::new_str(agent),
        })
    }

    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let file: CredentialsFile = serde_json::from_str(&raw).map_err(|e| {
            // Position only: serde's message can quote file contents.
            let (line, col) = (e.line(), e.column());
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("not a valid credentials file (line {line}, column {col})"),
            )
        })?;
        Self::new(&file.operator_token, &file.agent_token)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn save_new(&self, path: &Path) -> io::Result<()> {
        let file = CredentialsFile {
            version: 1,
            operator_token: self.operator.expose_str().unwrap_or_default().to_string(),
            agent_token: self.agent.expose_str().unwrap_or_default().to_string(),
        };
        let text = serde_json::to_string_pretty(&file).map_err(io::Error::other)?;
        write_private_new(path, format!("{text}\n").as_bytes())
    }
}

/// Proof that a broker holds `token`, without revealing it.
///
/// Any program can listen on the port a broker uses, so the CLI asks for
/// this before it sends a credential. The port is included because
/// otherwise an impostor could pass the question on to the real broker.
#[must_use]
pub fn broker_proof(token_digest: &[u8; 32], port: u16, nonce: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(token_digest)
        .expect("HMAC accepts any key length");
    mac.update(format!("keyden-broker-proof:{port}:{nonce}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// A random 256-bit token with a recognizable prefix.
#[must_use]
pub fn random_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    format!(
        "{prefix}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// Create a directory that only this user can open.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

/// Create a 0600 file, failing if it exists.
fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    io::Write::write_all(&mut options.open(path)?, bytes)
}

/// Replace a file atomically with 0600 permissions, so a crash cannot
/// leave a half-written policy or services file.
pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = path.with_file_name(format!(".{name}.{}.tmp", uuid::Uuid::now_v7().simple()));
    let result = write_private_new(&tmp, bytes).and_then(|()| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home() -> KeydenHome {
        KeydenHome::at(std::env::temp_dir().join(format!("keyden-home-{}", uuid::Uuid::now_v7())))
    }

    #[test]
    fn init_is_private_and_never_replaces_existing_files() {
        let home = temp_home();
        assert!(!home.is_initialized());
        assert_eq!(home.init().unwrap().len(), 4);
        assert!(home.is_initialized());

        #[cfg(unix)]
        for path in [home.credentials(), home.signing_key()] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", path.display());
        }

        let before = std::fs::read(home.credentials()).unwrap();
        let key = std::fs::read(home.signing_key()).unwrap();
        assert!(home.init().unwrap().is_empty());
        assert_eq!(std::fs::read(home.credentials()).unwrap(), before);
        assert_eq!(std::fs::read(home.signing_key()).unwrap(), key);
        std::fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn generated_policy_denies_everything_and_passes_lint() {
        let home = temp_home();
        home.init().unwrap();
        let policies = crate::policy::load_policies(&home.policies()).unwrap();
        assert_eq!(policies.len(), 1);
        assert!(crate::policy::lint(&policies).is_empty());
        std::fs::remove_dir_all(home.root()).unwrap();
    }

    #[test]
    fn credentials_round_trip_and_reject_swapped_or_short_tokens() {
        let home = temp_home();
        home.init().unwrap();
        let creds = LocalCredentials::load(&home.credentials()).unwrap();
        let (op, agent) = (
            creds.operator.expose_str().unwrap(),
            creds.agent.expose_str().unwrap(),
        );
        assert!(LocalCredentials::new(op, agent).is_ok());
        assert!(LocalCredentials::new(agent, op).is_err());
        assert!(LocalCredentials::new("kd_op_short", agent).is_err());
        assert!(!format!("{creds:?}").contains(op));
        std::fs::remove_dir_all(home.root()).unwrap();
    }
}
