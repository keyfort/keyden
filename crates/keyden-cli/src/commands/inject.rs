//! Commands that hand a secret to this process: `get`, `list`, and `run --secret`.

use crate::client::BrokerClient;
use crate::output;
use keyden_types::SecretRef;
use std::path::PathBuf;

/// Print a `/v1/inject` `format=raw` response body to stdout.
/// Shape: `{"value": {"value": "...", "encoding"?: "base64"}}` —
/// the outer `value` is the format payload, the inner one the secret.
fn print_secret_value(body: &serde_json::Value) -> anyhow::Result<()> {
    let payload = body
        .get("value")
        .ok_or_else(|| anyhow::anyhow!("broker response missing 'value'"))?;
    let inner = payload
        .get("value")
        .ok_or_else(|| anyhow::anyhow!("broker response missing secret payload"))?;
    // Binary secrets come back base64-encoded with an encoding marker.
    if payload.get("encoding").and_then(|e| e.as_str()) == Some("base64") {
        println!("{}", inner.as_str().unwrap_or_default());
    } else {
        match inner {
            serde_json::Value::String(s) => println!("{s}"),
            other => println!("{other}"),
        }
    }
    Ok(())
}

pub(crate) async fn get(url: Option<&str>, secret_ref: &str) -> anyhow::Result<()> {
    let r = SecretRef::parse(secret_ref)?;
    let body = BrokerClient::caller(url)?
        .post(
            "/v1/inject",
            serde_json::json!({ "secret_ref": r.as_full_with_version(), "format": "raw" }),
        )
        .await?;
    if output::json_mode() {
        return output::print_json(&body);
    }
    print_secret_value(&body)
}

pub(crate) async fn list(url: Option<&str>, prefix: &str) -> anyhow::Result<()> {
    let client = BrokerClient::caller(url)?;
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut body = serde_json::json!({ "prefix": prefix, "limit": 100 });
        if let Some(c) = &cursor {
            body["starting_after"] = serde_json::json!(c);
        }
        let page = client.post("/v1/list", body).await?;
        names.extend(
            page["data"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|i| i["name"].as_str().map(str::to_string)),
        );
        cursor = page["next_cursor"].as_str().map(str::to_string);
        if page["has_more"] != true || cursor.is_none() {
            break;
        }
    }
    if output::json_mode() {
        return output::print_json(&serde_json::json!({ "data": names }));
    }
    for name in names {
        println!("{name}");
    }
    Ok(())
}

struct SecretEnv {
    secret_ref: String,
    env_name: String,
    /// Optional dotted path into a JSON secret value.
    field: Option<String>,
}

/// Parse `<secret_ref>=<ENV_VAR>` or `<secret_ref>=<ENV_VAR>:<json.path>`.
/// `:` separates the optional field path — env var names can't contain
/// it, and secret refs never contain `=` before the separator.
fn parse_secret_env(spec: &str) -> anyhow::Result<SecretEnv> {
    let (secret_ref, rest) = spec
        .split_once('=')
        .ok_or_else(|| anyhow::anyhow!("--secret must be REF=ENV[:FIELD], got '{spec}'"))?;
    let (env_name, field) = match rest.split_once(':') {
        Some((e, f)) => (e, Some(f.to_string())),
        None => (rest, None),
    };
    let valid_env = !env_name.is_empty()
        && env_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !env_name.chars().next().unwrap().is_ascii_digit();
    if !valid_env {
        anyhow::bail!("invalid env var name '{env_name}' in --secret '{spec}'");
    }
    SecretRef::parse(secret_ref)?;
    Ok(SecretEnv {
        secret_ref: secret_ref.to_string(),
        env_name: env_name.to_string(),
        field,
    })
}

/// Resolve the fetched secret payload to an env value: plain strings
/// pass through, JSON objects support `:field.path` extraction or
/// compact-JSON serialization, base64 payloads decode to bytes.
fn env_value(
    payload: &serde_json::Value,
    field: Option<&str>,
) -> anyhow::Result<std::ffi::OsString> {
    let inner = payload
        .get("value")
        .ok_or_else(|| anyhow::anyhow!("broker response missing secret payload"))?;
    if payload.get("encoding").and_then(|e| e.as_str()) == Some("base64") {
        let b64 = inner
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("binary secret is not a string"))?;
        let bytes = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| anyhow::anyhow!("bad base64 secret: {e}"))?
        };
        return Ok(os_string_from_bytes(&bytes));
    }
    match field {
        Some(path) => {
            let mut cur = inner;
            for seg in path.split('.') {
                cur = cur
                    .get(seg)
                    .ok_or_else(|| anyhow::anyhow!("secret has no field '{path}'"))?;
            }
            match cur {
                serde_json::Value::String(s) => Ok(std::ffi::OsString::from(s)),
                serde_json::Value::Null => anyhow::bail!("secret field '{path}' is null"),
                other => Ok(std::ffi::OsString::from(other.to_string())),
            }
        }
        None => match inner {
            serde_json::Value::String(s) => Ok(std::ffi::OsString::from(s)),
            serde_json::Value::Null => anyhow::bail!("secret value is null"),
            other => Ok(std::ffi::OsString::from(other.to_string())),
        },
    }
}

/// `keyden run --secret ref=ENV -- cmd args` — fetch each secret via
/// the broker, inject as env vars, exec the command. The child gets
/// the secrets; keyden's own memory is the only other place they
/// exist, and nothing is ever printed.
pub(crate) async fn run(
    url: Option<&str>,
    specs: Vec<String>,
    workdir: Option<PathBuf>,
    command: Vec<String>,
) -> anyhow::Result<i32> {
    let client = BrokerClient::caller(url)?;
    if specs.is_empty() {
        anyhow::bail!("nothing to inject — pass at least one --secret REF=ENV");
    }
    let mut envs = Vec::with_capacity(specs.len());
    for spec in &specs {
        let se = parse_secret_env(spec)?;
        let body = client
            .post(
                "/v1/inject",
                serde_json::json!({
                    "secret_ref": se.secret_ref,
                    "format": "raw",
                }),
            )
            .await
            .map_err(|e| anyhow::anyhow!("fetch {} for ${}: {e}", se.secret_ref, se.env_name))?;
        let payload = body
            .get("value")
            .ok_or_else(|| anyhow::anyhow!("broker response missing 'value'"))?;
        let value = env_value(payload, se.field.as_deref())?;
        envs.push((se.env_name, value));
    }

    let mut proc = std::process::Command::new(&command[0]);
    proc.args(&command[1..]);
    for (k, v) in envs {
        proc.env(k, v);
    }
    if let Some(wd) = workdir {
        proc.current_dir(wd);
    }
    let status = proc.status()?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(unix)]
fn os_string_from_bytes(bytes: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn os_string_from_bytes(bytes: &[u8]) -> std::ffi::OsString {
    std::ffi::OsString::from(String::from_utf8_lossy(bytes).into_owned())
}
