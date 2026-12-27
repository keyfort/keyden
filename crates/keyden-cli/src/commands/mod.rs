//! One module per command group.

pub(crate) mod approvals;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod ca;
pub(crate) mod doctor;
pub(crate) mod guide;
pub(crate) mod incident;
pub(crate) mod inject;
pub(crate) mod isolate;
pub(crate) mod oauth;
pub(crate) mod policy;
pub(crate) mod receipt;
pub(crate) mod run;
pub(crate) mod server;
pub(crate) mod service;
pub(crate) mod sessions;
pub(crate) mod watch;
pub(crate) mod webhook;

use keyden_core::home::KeydenHome;

/// The home directory, or an error when `HOME` is not set.
pub(crate) fn home() -> anyhow::Result<KeydenHome> {
    KeydenHome::from_env()
        .ok_or_else(|| anyhow::anyhow!("cannot find a home directory; set KEYDEN_HOME"))
}

/// Open a URL in the default browser.
pub(crate) fn open_browser(url: &str) -> std::io::Result<()> {
    let mut cmd = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else {
        std::process::Command::new("xdg-open")
    };
    let status = cmd
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(std::io::Error::other("the browser did not open"))
    }
}
