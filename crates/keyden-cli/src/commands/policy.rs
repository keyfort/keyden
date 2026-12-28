//! `keyden policy`: what callers may do.

use crate::cli::{PolicyCmd, PolicyTestArgs};
use crate::client::{urlencode, BrokerClient};
use crate::output::{self, bold, done, error, exit, next_steps, note};
use keyden_core::policy;
use keyden_types::{Operation, Principal, PrincipalType, SecretRef};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub(crate) async fn run(url: Option<&str>, cmd: PolicyCmd) -> anyhow::Result<()> {
    match cmd {
        PolicyCmd::List => list(url).await,
        PolicyCmd::Show { file: None } => list(url).await,
        PolicyCmd::Show { file: Some(file) } => {
            let found = fetch(&BrokerClient::operator(url)?, &file).await?;
            let found = found.ok_or_else(|| not_found(&file))?;
            if output::json_mode() {
                return output::print_json(&found);
            }
            print!("{}", found["content"].as_str().unwrap_or(""));
            Ok(())
        }
        PolicyCmd::Edit { file } => edit(url, &file).await,
        PolicyCmd::Reload => {
            let resp = BrokerClient::operator(url)?
                .post("/admin/v1/policies/reload", json!({}))
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            done(format!("Loaded {} policy file(s)", resp["files_loaded"]));
            Ok(())
        }
        PolicyCmd::Lint { dir } => lint(dir),
        PolicyCmd::Test(args) => test(*args),
    }
}

fn not_found(file: &str) -> anyhow::Error {
    error(
        exit::ERROR,
        format!("there is no policy file named {file}"),
        "see the names with `keyden policy list`",
    )
}

async fn files(client: &BrokerClient) -> anyhow::Result<Value> {
    client.get("/admin/v1/policies/files").await
}

async fn fetch(client: &BrokerClient, file: &str) -> anyhow::Result<Option<Value>> {
    let resp = files(client).await?;
    Ok(resp["data"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|f| f["file"].as_str() == Some(file))
        .cloned())
}

async fn list(url: Option<&str>) -> anyhow::Result<()> {
    let resp = files(&BrokerClient::operator(url)?).await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    let rows: Vec<Vec<String>> = resp["data"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|f| {
            vec![
                f["file"].as_str().unwrap_or("?").to_string(),
                f["rules"].to_string(),
                f["name"].as_str().unwrap_or("?").to_string(),
            ]
        })
        .collect();
    output::table(&["file", "rules", "name"], &rows);
    next_steps(&[("keyden policy edit FILE", "change one")]);
    Ok(())
}

async fn edit(url: Option<&str>, file: &str) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    if !output::interactive() {
        anyhow::bail!("policy edit needs a terminal");
    }
    let stem = file
        .trim_end_matches(".yaml")
        .trim_end_matches(".yml")
        .to_string();
    let original = fetch(&client, file).await?.map_or_else(
        || format!("policyVersion: 1\nname: {stem}\nrules: []\n"),
        |f| f["content"].as_str().unwrap_or("").to_string(),
    );
    let draft = std::env::temp_dir().join(format!("keyden-{}.yaml", uuid::Uuid::now_v7()));
    keyden_core::home::write_private_atomic(&draft, original.as_bytes())?;
    let editor = ["VISUAL", "EDITOR"]
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
        .unwrap_or_else(|| "vi".into());
    loop {
        // `$EDITOR` may carry arguments, as in `code --wait`.
        let mut parts = editor.split_whitespace();
        let status = std::process::Command::new(parts.next().unwrap_or("vi"))
            .args(parts)
            .arg(&draft)
            .status()
            .map_err(|e| anyhow::anyhow!("cannot run {editor}: {e}"))?;
        if !status.success() {
            anyhow::bail!("the editor reported an error; nothing changed");
        }
        let text = std::fs::read_to_string(&draft)?;
        if text == original {
            let _ = std::fs::remove_file(&draft);
            println!("No changes.");
            return Ok(());
        }
        let saved = client
            .put(
                &format!("/admin/v1/policies/files/{}", urlencode(file)),
                json!({ "content": text }),
            )
            .await;
        match saved {
            Ok(_) => {
                let _ = std::fs::remove_file(&draft);
                done(format!("Saved {} and activated it", bold(file)));
                return Ok(());
            }
            Err(e) => {
                output::report(&e);
                if !output::confirm("Edit it again?", true)? {
                    note(format!("your draft is at {}", draft.display()));
                    anyhow::bail!("the running policy is unchanged");
                }
            }
        }
    }
}

/// The directory given, else the local home, else `./policies`.
fn local_dir(explicit: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(dir);
    }
    let home = super::home()?;
    Ok(if home.is_initialized() {
        home.policies()
    } else {
        PathBuf::from("policies")
    })
}

fn lint(dir: Option<PathBuf>) -> anyhow::Result<()> {
    let dir = local_dir(dir)?;
    let files = policy::load_policies(&dir)?;
    if files.is_empty() {
        anyhow::bail!("no policy files in {}", dir.display());
    }
    let errors = policy::lint(&files);
    if output::json_mode() {
        output::print_json(&json!({ "files": files.len(), "errors": errors }))?;
    } else {
        for e in &errors {
            println!("{} {e}", output::red("✗"));
        }
    }
    if !errors.is_empty() {
        anyhow::bail!("{} problem(s) in {}", errors.len(), dir.display());
    }
    if !output::json_mode() {
        done(format!("{} policy file(s) are valid", files.len()));
    }
    Ok(())
}

fn test(args: PolicyTestArgs) -> anyhow::Result<()> {
    let PolicyTestArgs {
        principal_id,
        principal_type,
        attrs,
        secret,
        op,
        delivery,
        action,
        at,
        source_ip,
        dir,
    } = args;
    let d = local_dir(dir)?;
    let files = policy::load_policies(&d).map_err(|e| anyhow::anyhow!("{}", e))?;
    let errors = policy::lint(&files);
    if !errors.is_empty() {
        for e in &errors {
            eprintln!("lint error: {}", e);
        }
        anyhow::bail!("policy files failed lint — fix before testing");
    }

    let mut attributes = BTreeMap::new();
    for a in attrs {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--attr must be key=value, got '{}'", a))?;
        attributes.insert(k.to_string(), v.to_string());
    }
    let principal = Principal {
        id: principal_id,
        principal_type: match principal_type.as_str() {
            "agent" => PrincipalType::Agent,
            "human" => PrincipalType::Human,
            _ => PrincipalType::Workload,
        },
        attributes,
    };
    let secret_ref = SecretRef::parse(&secret)?;
    let operation = Operation::parse(&op).ok_or_else(|| anyhow::anyhow!("unknown op '{}'", op))?;

    let delivery = delivery
        .as_deref()
        .map(|d| {
            policy::Delivery::parse(d).ok_or_else(|| anyhow::anyhow!("unknown delivery '{}'", d))
        })
        .transpose()?;
    let timestamp = match &at {
        Some(s) => time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
            .map(std::time::SystemTime::from)
            .map_err(|e| anyhow::anyhow!("--at must be RFC3339: {e}"))?,
        None => std::time::SystemTime::now(),
    };
    let source_ip = source_ip
        .as_deref()
        .map(|s| s.parse::<std::net::IpAddr>())
        .transpose()
        .map_err(|e| anyhow::anyhow!("--source-ip invalid: {e}"))?;
    let parsed_action = match action.as_deref() {
        Some(raw) => Some(policy::parse_action(raw).ok_or_else(|| {
            anyhow::anyhow!("--action must look like 'METHOD host/path', got '{raw}'")
        })?),
        None => None,
    };
    let mut eval = policy::EvalContext::at(timestamp, source_ip);
    eval.action = parsed_action;
    let decision = policy::evaluate(&files, &principal, &secret_ref, operation, delivery, &eval);
    if output::json_mode() {
        return output::print_json(&json!({
            "decision": format!("{:?}", decision.kind),
            "reason": decision.reason,
            "matched_rule": decision.matched_rule,
            "policy_file": decision.policy_file,
        }));
    }
    println!("decision:      {:?}", decision.kind);
    println!("reason:        {}", decision.reason);
    if let Some(r) = &decision.matched_rule {
        println!("matched_rule:  {}", r);
    }
    if let Some(f) = &decision.policy_file {
        println!("policy_file:   {}", f);
    }
    Ok(())
}
