//! Keeping Keyden's own files away from the command that `run` starts.
//!
//! The command runs as the same user, so without this it could read the
//! operator credential in `~/.keyden` and approve its own requests. It
//! could also start another `keyden-server` that reads the keychain, which
//! trusts that program. The operating system blocks both: Seatbelt on
//! macOS, and bubblewrap on Linux. Without them the command does not start,
//! unless `--no-isolation` says that it may.
//!
//! This is a guard rail, not a sandbox for hostile code. The command can
//! still change files such as shell startup scripts, which run outside it.

use crate::output::{error, exit};
use keyden_core::home::KeydenHome;
use std::path::{Path, PathBuf};

/// What to execute, with any isolation wrapped around it.
pub(crate) struct Program {
    pub(crate) path: PathBuf,
    pub(crate) args: Vec<String>,
}

impl Program {
    pub(crate) fn new(command: &[String], isolate: bool) -> anyhow::Result<Self> {
        let path = find(&command[0])
            .ok_or_else(|| error(127, format!("command not found: {}", command[0]), None))?;
        let args = command[1..].to_vec();
        let home = KeydenHome::from_env().filter(KeydenHome::is_initialized);
        let Some(home) = home.filter(|_| isolate) else {
            return Ok(Self { path, args });
        };
        // The rules apply to real paths, so resolve links first.
        let hidden = home.root().canonicalize()?;
        // Fail closed: a person has to say that the command may read the
        // credential that approves requests.
        let Some(mut wrapped) = wrapper(&hidden)? else {
            return Err(error(
                exit::ERROR,
                "cannot keep this command away from ~/.keyden: bubblewrap is not installed",
                "install the `bubblewrap` package, or pass --no-isolation to let the command read it",
            ));
        };
        wrapped.args.push(path.to_string_lossy().into_owned());
        wrapped.args.extend(args);
        Ok(wrapped)
    }
}

fn find(command: &str) -> Option<PathBuf> {
    if command.contains('/') {
        return Some(PathBuf::from(command));
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(command))
        .find(|p| is_executable(p))
}

fn is_executable(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    path.is_file()
}

#[cfg(target_os = "macos")]
fn wrapper(hidden: &Path) -> anyhow::Result<Option<Program>> {
    let quote = |p: &Path| -> anyhow::Result<String> {
        let text = p
            .to_str()
            .filter(|t| !t.contains(['"', '\\', '\n']))
            .ok_or_else(|| anyhow::anyhow!("cannot isolate a path like {}", p.display()))?;
        Ok(format!("\"{text}\""))
    };
    let mut profile = format!(
        "(version 1)(allow default)(deny file-read* file-write* (subpath {}))",
        quote(hidden)?
    );
    if let Some(server) = super::server::server_binary()
        .ok()
        .and_then(|p| p.canonicalize().ok())
    {
        profile.push_str(&format!(
            "(deny file-read* process-exec (literal {}))",
            quote(&server)?
        ));
    }
    let program = Program {
        path: PathBuf::from("/usr/bin/sandbox-exec"),
        args: vec!["-p".into(), profile],
    };
    // It fails when this terminal is itself inside a sandbox.
    probe(&program)?;
    Ok(Some(program))
}

#[cfg(target_os = "linux")]
fn wrapper(hidden: &Path) -> anyhow::Result<Option<Program>> {
    let Some(path) = find("bwrap") else {
        return Ok(None);
    };
    let hidden = hidden.to_string_lossy().into_owned();
    let args = [
        "--dev-bind",
        "/",
        "/",
        "--tmpfs",
        &hidden,
        "--die-with-parent",
        "--",
    ]
    .map(String::from)
    .to_vec();
    let program = Program { path, args };
    probe(&program)?;
    Ok(Some(program))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn wrapper(_: &Path) -> anyhow::Result<Option<Program>> {
    Ok(None)
}

/// Try the isolation on a command that does nothing. Starting the real one
/// unprotected without saying so would be worse than stopping here.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn probe(program: &Program) -> anyhow::Result<()> {
    let works = std::process::Command::new(&program.path)
        .args(&program.args)
        .arg("/usr/bin/true")
        .output()
        .is_ok_and(|o| o.status.success());
    if works {
        return Ok(());
    }
    Err(error(
        exit::ERROR,
        "cannot isolate the command on this system",
        "run it outside other sandboxes, or pass --no-isolation to let it read ~/.keyden",
    ))
}
