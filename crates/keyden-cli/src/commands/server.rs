//! `init`, `start`, `stop`, `status`, `ui`, and `logs`.

use super::home;
use crate::client::BrokerClient;
use crate::output::{self, bold, dim, done, error, exit, next_steps, note, yellow};
use keyden_core::home::{write_private_atomic, KeydenHome};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

const START_TIMEOUT: Duration = Duration::from_secs(15);
const STOP_TIMEOUT: Duration = Duration::from_secs(10);

/// Written by `keyden start` so other commands find the broker.
#[derive(Debug, Serialize, Deserialize)]
struct ServerInfo {
    pid: i32,
    url: String,
}

fn read_info(home: &KeydenHome) -> Option<ServerInfo> {
    serde_json::from_slice(&std::fs::read(home.server_info()).ok()?).ok()
}

/// The recorded broker, if that process is still `keyden-server`. Ids are
/// reused, so the name is checked before anything trusts the id.
fn running(home: &KeydenHome) -> Option<ServerInfo> {
    let info = read_info(home).filter(|i| i.pid > 1)?;
    let out = std::process::Command::new("ps")
        .args(["-p", &info.pid.to_string(), "-o", "comm="])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .contains("keyden-server")
        .then_some(info)
}

/// Address of the broker `keyden start` launched, when it is running.
pub(crate) fn running_url() -> Option<String> {
    running(&KeydenHome::from_env()?).map(|i| i.url)
}

fn ensure_home(home: &KeydenHome) -> anyhow::Result<bool> {
    let created = home
        .init()
        .map_err(|e| anyhow::anyhow!("cannot set up {}: {e}", home.root().display()))?;
    Ok(!created.is_empty())
}

pub(crate) fn init() -> anyhow::Result<()> {
    let home = home()?;
    let created = home
        .init()
        .map_err(|e| anyhow::anyhow!("cannot set up {}: {e}", home.root().display()))?;
    if output::json_mode() {
        return output::print_json(&json!({
            "home": home.root(),
            "created": created,
        }));
    }
    if created.is_empty() {
        done(format!("{} is already set up", home.root().display()));
    } else {
        done(format!("Created {}", home.root().display()));
        for path in created {
            let name = path.strip_prefix(home.root()).unwrap_or(&path);
            println!("  {}", dim(&name.display().to_string()));
        }
    }
    next_steps(&[("keyden start", "start the broker")]);
    Ok(())
}

/// `keyden-server` beside this binary, else on `PATH`.
pub(super) fn server_binary() -> anyhow::Result<PathBuf> {
    const NAME: &str = "keyden-server";
    let beside = std::env::current_exe()
        .ok()
        .and_then(|p| p.canonicalize().ok())
        .and_then(|p| p.parent().map(|d| d.join(NAME)));
    let on_path = std::env::var_os("PATH")
        .map(|p| {
            std::env::split_paths(&p)
                .map(|d| d.join(NAME))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    beside
        .into_iter()
        .chain(on_path)
        .find(|p| p.is_file())
        .ok_or_else(|| {
            error(
                exit::ERROR,
                "keyden-server is not installed next to keyden or on PATH",
                "reinstall with the install script, or build it with `cargo build -p keyden-server`",
            )
        })
}

pub(crate) async fn start(port: u16, foreground: bool) -> anyhow::Result<()> {
    let home = home()?;
    let first_run = ensure_home(&home)?;
    if let Some(info) = running(&home) {
        if !healthy(&info.url).await {
            return Err(error(
                exit::ERROR,
                format!(
                    "the broker (process {}) is running but not answering",
                    info.pid
                ),
                "it may still be stopping; try again in a few seconds, or see `keyden logs`",
            ));
        }
        if output::json_mode() {
            return output::print_json(&json!({ "status": "already_running", "url": info.url }));
        }
        done(format!("The broker is already running at {}", info.url));
        return Ok(());
    }
    let url = format!("http://127.0.0.1:{port}");
    if std::net::TcpListener::bind(("127.0.0.1", port)).is_err() {
        return Err(error(
            exit::ERROR,
            format!("port {port} is in use by another program"),
            "pick another one with `keyden start --port 8401`",
        ));
    }

    let mut cmd = std::process::Command::new(server_binary()?);
    cmd.env("KEYDEN_HOME", home.root())
        .env("KEYDEN_BIND", "127.0.0.1")
        .env("KEYDEN_PORT", port.to_string())
        .current_dir(home.root());
    if foreground {
        return run_foreground(&home, cmd, url);
    }

    let log_path = home.server_log();
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let log = options
        .open(&log_path)
        .map_err(|e| anyhow::anyhow!("cannot open {}: {e}", log_path.display()))?;
    let log_start = log.metadata().map(|m| m.len()).unwrap_or(0);
    cmd.stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .env("NO_COLOR", "1");
    // Its own process group, so Ctrl-C in this terminal does not stop it.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn()?;
    save_info(&home, child.id(), &url)?;

    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        if healthy(&url).await {
            break;
        }
        let exited = child.try_wait()?.is_some();
        if exited || Instant::now() > deadline {
            let _ = child.kill();
            let _ = std::fs::remove_file(home.server_info());
            let log = std::fs::read(&log_path).unwrap_or_default();
            let tail = String::from_utf8_lossy(log.get(log_start as usize..).unwrap_or_default())
                .trim()
                .to_string();
            return Err(error(
                exit::ERROR,
                format!("the broker did not start:\n\n{}\n", output::clean(&tail)),
                "run `keyden doctor` to check the installation",
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    if output::json_mode() {
        return output::print_json(&json!({ "status": "started", "url": url }));
    }
    if first_run {
        done(format!("Created {}", home.root().display()));
    }
    done(format!("Broker running at {}", bold(&url)));
    let has_services = BrokerClient::operator(Some(&url))?
        .get("/admin/v1/services")
        .await
        .is_ok_and(|r| r["data"].as_array().is_some_and(|d| !d.is_empty()));
    if has_services {
        next_steps(&[
            ("keyden run -- claude", "start an agent"),
            ("keyden ui", "open the console"),
        ]);
    } else {
        next_steps(&[
            ("keyden service add stripe", "add a service"),
            ("keyden ui", "or do it in the console"),
        ]);
    }
    Ok(())
}

fn save_info(home: &KeydenHome, pid: u32, url: &str) -> anyhow::Result<()> {
    let info = ServerInfo {
        pid: i32::try_from(pid)?,
        url: url.to_string(),
    };
    write_private_atomic(&home.server_info(), &serde_json::to_vec(&info)?)?;
    Ok(())
}

fn run_foreground(
    home: &KeydenHome,
    mut cmd: std::process::Command,
    url: String,
) -> anyhow::Result<()> {
    note(format!("broker at {url}; press Ctrl-C to stop"));
    #[cfg(unix)]
    {
        // Becoming the server keeps this process id, so `stop` works.
        save_info(home, std::process::id(), &url)?;
        let e = std::os::unix::process::CommandExt::exec(&mut cmd);
        let _ = std::fs::remove_file(home.server_info());
        Err(e.into())
    }
    #[cfg(not(unix))]
    {
        let _ = home;
        std::process::exit(cmd.status()?.code().unwrap_or(1));
    }
}

async fn healthy(url: &str) -> bool {
    reqwest::Client::new()
        .get(format!("{url}/healthz"))
        .timeout(Duration::from_secs(1))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

pub(crate) async fn stop() -> anyhow::Result<()> {
    let home = home()?;
    let Some(info) = running(&home) else {
        let _ = std::fs::remove_file(home.server_info());
        if output::json_mode() {
            return output::print_json(&json!({ "status": "not_running" }));
        }
        println!("The broker is not running.");
        return Ok(());
    };
    terminate(info.pid)?;
    let deadline = Instant::now() + STOP_TIMEOUT;
    while running(&home).is_some() {
        if Instant::now() > deadline {
            return Err(error(
                exit::ERROR,
                format!("the broker (process {}) has not stopped yet", info.pid),
                "it may be finishing requests; try again in a moment",
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = std::fs::remove_file(home.server_info());
    if output::json_mode() {
        return output::print_json(&json!({ "status": "stopped" }));
    }
    done("Broker stopped. Agent sessions have ended");
    Ok(())
}

#[cfg(unix)]
fn terminate(pid: i32) -> anyhow::Result<()> {
    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(pid),
        nix::sys::signal::Signal::SIGTERM,
    )
    .map_err(|e| anyhow::anyhow!("cannot stop process {pid}: {e}"))
}

#[cfg(not(unix))]
fn terminate(_: i32) -> anyhow::Result<()> {
    anyhow::bail!("`keyden stop` needs macOS or Linux")
}

pub(crate) async fn status(url: Option<&str>) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    let ready = client.get("/readyz").await?;
    let stats = client.get("/admin/v1/stats").await?;
    let services = client.get("/admin/v1/services").await?;
    let count = |p: &str| {
        stats
            .pointer(p)
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0)
    };
    let names: Vec<&str> = services["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s["name"].as_str())
        .collect();
    let (pending, sessions) = (
        count("/approvals/pending"),
        count("/inventory/live_sessions"),
    );
    if output::json_mode() {
        return output::print_json(&json!({
            "url": client.base(),
            "version": ready["version"],
            "services": names,
            "live_sessions": sessions,
            "pending_approvals": pending,
        }));
    }
    done(format!(
        "Broker {} at {}",
        ready["version"].as_str().unwrap_or(""),
        bold(client.base())
    ));
    let list = if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    };
    println!("  services   {list}");
    println!("  sessions   {sessions} live");
    if pending > 0 {
        println!("  approvals  {}", yellow(&format!("{pending} waiting")));
        next_steps(&[("keyden approvals", "review what is waiting")]);
    } else {
        println!("  approvals  none waiting");
        if names.is_empty() {
            next_steps(&[("keyden service add stripe", "add a service")]);
        }
    }
    Ok(())
}

pub(crate) async fn ui(url: Option<&str>, print: bool) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    // Only a local operator can mint a sign-in code.
    let link = if client.is_local() {
        let code = client.post("/v1/console/code", json!({})).await?;
        let code = code["code"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("the broker did not return a sign-in code"))?;
        // In the fragment, so it never reaches a server log.
        format!("{}/ui/#code={code}", client.base())
    } else {
        format!("{}/ui/", client.base())
    };
    if output::json_mode() {
        return output::print_json(&json!({ "url": link, "expires_in": 60 }));
    }
    if print {
        println!("{link}");
        note("this link signs in once and expires in 60 seconds");
        return Ok(());
    }
    // Other users can read command lines, and the code signs in as the
    // operator. So the browser gets a private file that leads to the link.
    let opened = home().and_then(|home| {
        let page = home.state().join("open-console.html");
        let html = format!(
            "<!doctype html><meta charset=utf-8><meta name=referrer content=no-referrer>\
             <title>Keyden</title><script>location.replace({})</script>",
            serde_json::to_string(&link)?
        );
        write_private_atomic(&page, html.as_bytes())?;
        Ok(super::open_browser(&format!("file://{}", page.display()))?)
    });
    if opened.is_err() {
        println!("{link}");
        note("no browser opened here; open the link yourself within 60 seconds");
        return Ok(());
    }
    done("Opened the console in your browser");
    Ok(())
}

pub(crate) fn logs(lines: usize) -> anyhow::Result<()> {
    let path = home()?.server_log();
    let text = std::fs::read(&path).map_err(|_| {
        error(
            exit::ERROR,
            format!("there is no log at {} yet", path.display()),
            "start the broker with `keyden start`",
        )
    })?;
    let text = String::from_utf8_lossy(&text);
    let all: Vec<&str> = text.lines().collect();
    for line in &all[all.len().saturating_sub(lines)..] {
        println!("{}", output::clean(line));
    }
    Ok(())
}
