//! Sending `gh` and `git` through the session (RFC-0003, section 6).
//!
//! Both have a fixed address and a setting that changes where they connect.
//! Those settings live in a private directory that goes away with the run.

use super::{forward, ProxyState};
use axum::{
    body::Body,
    extract::{Request, State},
    http::{header, Method, StatusCode},
    response::{IntoResponse, Response},
    Router,
};
use keyden_core::home::create_private_dir;
use serde_json::{json, Value};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const GITHUB_API: &str = "api.github.com";
/// The largest reply that is read to see whether Keyden wrote it.
const MAX_ERROR_BYTES: usize = 256 * 1024;

/// Settings for the tools that a session can serve.
pub(super) struct Tools {
    dir: PathBuf,
    env: Vec<(String, String)>,
}

impl Drop for Tools {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Tools {
    /// Variables for the command.
    pub(super) fn env(&self) -> &[(String, String)] {
        &self.env
    }

    /// Set up what `plan` has services for. `local_base` is the address of
    /// the run proxy.
    pub(super) fn start(
        plan: &[Value],
        local_base: &str,
        state: &Arc<ProxyState>,
    ) -> anyhow::Result<Self> {
        let mut tools = Self {
            dir: std::env::temp_dir().join(format!("keyden-{}", super::random_nonce())),
            env: Vec::new(),
        };
        create_private_dir(&tools.dir)?;
        let find =
            |test: &dyn Fn(&Value) -> bool| plan.iter().filter(|s| test(s)).collect::<Vec<_>>();

        let git = find(&|s| s["protocol"] == "git");
        if !git.is_empty() {
            tools.set_up_git(&git, local_base)?;
        }
        let api = find(&|s| s["protocol"] == "http" && s["host"] == GITHUB_API);
        if let Some(service) = api.first().and_then(|s| s["name"].as_str()) {
            tools.set_up_gh(service, state)?;
        }
        Ok(tools)
    }

    fn set_up_git(&mut self, services: &[&Value], local_base: &str) -> io::Result<()> {
        let own = std::env::var_os("GIT_CONFIG_GLOBAL").map(PathBuf::from);
        let theirs = own.map_or_else(
            || {
                let xdg = config_home().map(|c| c.join("git/config"));
                let home = std::env::home_dir().map(|h| h.join(".gitconfig"));
                xdg.into_iter().chain(home).collect()
            },
            |file| vec![file],
        );
        let file = self.dir.join("gitconfig");
        std::fs::write(&file, git_config(services, local_base, &theirs))?;
        self.set("GIT_CONFIG_GLOBAL", &file);
        // An agent cannot answer, so failing at once is better.
        self.env.push(("GIT_TERMINAL_PROMPT".into(), "0".into()));
        Ok(())
    }

    #[cfg(unix)]
    fn set_up_gh(&mut self, service: &str, state: &Arc<ProxyState>) -> io::Result<()> {
        let socket = self.dir.join("gh.sock");
        let listener = tokio::net::UnixListener::bind(&socket)?;
        let gh = Arc::new(Gh {
            service: service.to_string(),
            proxy: Arc::clone(state),
        });
        let app = Router::new().fallback(gh_request).with_state(gh);
        // Ends with this process, which outlives the command.
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let config = self.dir.join("gh");
        create_private_dir(&config)?;
        let own = std::env::var_os("GH_CONFIG_DIR")
            .map(PathBuf::from)
            .or_else(|| config_home().map(|c| c.join("gh")))
            .and_then(|dir| std::fs::read_to_string(dir.join("config.yml")).ok());
        std::fs::write(
            config.join("config.yml"),
            gh_config(own.as_deref().unwrap_or(""), &socket),
        )?;
        self.set("GH_CONFIG_DIR", &config);
        Ok(())
    }

    #[cfg(not(unix))]
    fn set_up_gh(&mut self, _: &str, _: &Arc<ProxyState>) -> io::Result<()> {
        Ok(())
    }

    fn set(&mut self, name: &str, path: &Path) {
        self.env
            .push((name.into(), path.to_string_lossy().into_owned()));
    }
}

fn config_home() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::home_dir().map(|h| h.join(".config")))
}

/// Our rules come first: of two equally long matches, git takes the first.
/// `pushInsteadOf` is there because it wins over `insteadOf` for a push.
fn git_config(services: &[&Value], local_base: &str, theirs: &[PathBuf]) -> String {
    let quote = |text: &str| format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
    let mut out = String::new();
    for service in services {
        let (Some(name), Some(host)) = (service["name"].as_str(), service["host"].as_str()) else {
            continue;
        };
        out.push_str(&format!(
            "[url {}]\n",
            quote(&format!("{local_base}/p/{name}/"))
        ));
        for address in [
            format!("https://{host}/"),
            format!("git@{host}:"),
            format!("ssh://git@{host}/"),
        ] {
            let address = quote(&address);
            out.push_str(&format!(
                "\tinsteadOf = {address}\n\tpushInsteadOf = {address}\n"
            ));
        }
    }
    for path in theirs {
        out.push_str(&format!(
            "[include]\n\tpath = {}\n",
            quote(&path.to_string_lossy())
        ));
    }
    out
}

/// The person's own settings, with the socket set.
fn gh_config(own: &str, socket: &Path) -> String {
    let mut out: String = own
        .lines()
        .filter(|line| !line.starts_with("http_unix_socket:"))
        .map(|line| format!("{line}\n"))
        .collect();
    // JSON text is valid YAML.
    out.push_str(&format!(
        "http_unix_socket: {}\n",
        json!(socket.to_string_lossy())
    ));
    out
}

struct Gh {
    service: String,
    proxy: Arc<ProxyState>,
}

/// Where `gh` is sent for downloads. They need no credential.
fn is_download_host(host: &str) -> bool {
    host == "codeload.github.com" || host.ends_with(".githubusercontent.com")
}

async fn gh_request(State(gh): State<Arc<Gh>>, request: Request) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let host = host.strip_suffix(":443").unwrap_or(&host).to_string();
    let (parts, body) = request.into_parts();
    let target = parts.uri.path_and_query().map_or("/", |t| t.as_str());

    if host == GITHUB_API {
        let path = format!("p/{}{target}", gh.service);
        let response = forward(&gh.proxy, &parts.method, &path, &parts.headers, body).await;
        return in_words_of_github(response).await;
    }
    if is_download_host(&host) && matches!(parts.method, Method::GET | Method::HEAD) {
        let request = gh
            .proxy
            .http
            .request(parts.method, format!("https://{host}{target}"));
        return super::relay(request.send().await);
    }
    gh_error(
        StatusCode::FORBIDDEN,
        &format!("Keyden does not pass requests to {host}"),
    )
}

/// `gh` shows the field `message` of an error. Keyden's errors have another
/// form, so without this it would show only a number.
async fn in_words_of_github(response: Response) -> Response {
    let status = response.status();
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|t| t.as_bytes().starts_with(b"application/json"));
    if !(status.is_client_error() || status.is_server_error()) || !is_json {
        return response;
    }
    let (parts, body) = response.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_ERROR_BYTES).await else {
        return gh_error(StatusCode::BAD_GATEWAY, "the error could not be read");
    };
    let error = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .filter(|v| v["error"]["request_id"].is_string());
    match error.as_ref().and_then(|v| v["error"]["message"].as_str()) {
        Some(message) => gh_error(not_a_login_prompt(status), &format!("Keyden: {message}")),
        None if status == StatusCode::UNAUTHORIZED => gh_error(
            not_a_login_prompt(status),
            "GitHub did not accept the credential that Keyden has for it",
        ),
        None => Response::from_parts(parts, Body::from(bytes)),
    }
}

/// After a 401 `gh` advises a new login, which cannot help here.
fn not_a_login_prompt(status: StatusCode) -> StatusCode {
    match status {
        StatusCode::UNAUTHORIZED => StatusCode::FORBIDDEN,
        other => other,
    }
}

fn gh_error(status: StatusCode, message: &str) -> Response {
    (status, axum::Json(json!({ "message": message }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rewrite_comes_before_the_users_own_settings() {
        let service = json!({"name": "github-git", "host": "github.com"});
        let theirs = [PathBuf::from("/home/a \"b\"/.gitconfig")];
        let text = git_config(&[&service], "http://127.0.0.1:9/r/n", &theirs);
        assert!(text.starts_with("[url \"http://127.0.0.1:9/r/n/p/github-git/\"]\n"));
        for address in [
            "https://github.com/",
            "git@github.com:",
            "ssh://git@github.com/",
        ] {
            assert!(text.contains(&format!("\tinsteadOf = \"{address}\"\n")));
            assert!(text.contains(&format!("\tpushInsteadOf = \"{address}\"\n")));
        }
        assert!(text.ends_with("[include]\n\tpath = \"/home/a \\\"b\\\"/.gitconfig\"\n"));
    }

    #[test]
    fn gh_keeps_its_settings_and_loses_its_own_socket() {
        let own = "version: 1\nhttp_unix_socket: /old\naliases:\n    co: pr checkout";
        assert_eq!(
            gh_config(own, Path::new("/tmp/x/gh.sock")),
            "version: 1\naliases:\n    co: pr checkout\nhttp_unix_socket: \"/tmp/x/gh.sock\"\n"
        );
    }

    #[test]
    fn only_githubs_download_hosts_are_relayed() {
        assert!(is_download_host("codeload.github.com"));
        assert!(is_download_host("release-assets.githubusercontent.com"));
        for host in [
            "githubusercontent.com",
            "evilgithubusercontent.com",
            "github.com",
            "",
        ] {
            assert!(!is_download_host(host), "{host}");
        }
    }

    #[tokio::test]
    async fn gh_sees_why_keyden_refused() {
        let refusal =
            json!({"error": {"code": "X", "message": "denied by rule 'r'", "request_id": "1"}});
        let from_keyden = (StatusCode::UNAUTHORIZED, axum::Json(refusal)).into_response();
        let from_github = (
            StatusCode::NOT_FOUND,
            axum::Json(json!({"message": "Not Found"})),
        );
        let bad_login = (
            StatusCode::UNAUTHORIZED,
            axum::Json(json!({"message": "Bad credentials"})),
        );
        for (response, status, message) in [
            (
                bad_login.into_response(),
                403,
                "GitHub did not accept the credential that Keyden has for it",
            ),
            (from_keyden, 403, "Keyden: denied by rule 'r'"),
            (from_github.into_response(), 404, "Not Found"),
        ] {
            let shown = in_words_of_github(response).await;
            assert_eq!(shown.status(), status);
            let bytes = axum::body::to_bytes(shown.into_body(), 1000).await.unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(body["message"], message);
        }
    }
}
