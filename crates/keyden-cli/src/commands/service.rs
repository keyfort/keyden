//! `keyden service`: the APIs agents may call.

use crate::cli::{ServiceAddArgs, ServiceCmd};
use crate::client::{session_proxy, urlencode, BrokerClient};
use crate::output::{self, bold, dim, done, error, exit, next_steps, note, red, yellow};
use keyden_types::SecretValue;
use serde_json::{json, Value};

pub(crate) async fn run(url: Option<&str>, cmd: ServiceCmd) -> anyhow::Result<()> {
    match cmd {
        ServiceCmd::Add(args) => add(url, args).await,
        ServiceCmd::List => list(url).await,
        ServiceCmd::Remove {
            name,
            delete_key,
            yes,
        } => remove(url, &name, delete_key, yes).await,
        ServiceCmd::Reload => {
            let resp = BrokerClient::operator(url)?
                .post("/admin/v1/services/reload", json!({}))
                .await?;
            if output::json_mode() {
                return output::print_json(&resp);
            }
            let count = resp["services"].as_array().map_or(0, Vec::len);
            done(format!("Loaded {count} service(s)"));
            Ok(())
        }
        ServiceCmd::SetKey { name, key_stdin } => set_key(url, &name, key_stdin).await,
    }
}

/// Read a key from a pipe or a hidden prompt.
fn read_key(name: &str, from_stdin: bool) -> anyhow::Result<SecretValue> {
    let raw = if from_stdin {
        std::io::read_to_string(std::io::stdin())?
    } else if output::interactive() {
        rpassword::prompt_password(format!("Paste the {name} key (hidden): "))?
    } else {
        return Err(error(
            exit::ERROR,
            "a key is needed and there is no terminal to ask in",
            "pipe it in with --key-stdin, or point at a stored one with --secret-ref",
        ));
    };
    let key = raw.trim();
    if key.is_empty() {
        anyhow::bail!("no key was given; nothing changed");
    }
    Ok(SecretValue::new_str(key))
}

async fn catalog(client: &BrokerClient) -> anyhow::Result<Vec<Value>> {
    let resp = client.get("/admin/v1/services/catalog").await?;
    Ok(resp["data"].as_array().cloned().unwrap_or_default())
}

async fn add(url: Option<&str>, args: ServiceAddArgs) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    let apps = catalog(&client).await?;
    let ids: Vec<&str> = apps.iter().filter_map(|a| a["id"].as_str()).collect();
    let Some(name) = args.name.clone() else {
        if output::json_mode() {
            return output::print_json(&json!({ "apps": apps }));
        }
        println!("Built-in apps: {}", ids.join(", "));
        next_steps(&[
            ("keyden service add stripe", "add a built-in app"),
            (
                "keyden service add billing --upstream https://billing.example.com",
                "add any other API",
            ),
        ]);
        return Ok(());
    };
    let app = if args.upstream.is_none() {
        let found = apps
            .iter()
            .find(|a| a["id"].as_str() == Some(name.as_str()));
        if found.is_none() {
            return Err(anyhow::Error::from(output::CliError {
                message: format!("'{name}' is not a built-in app"),
                hint: Some(format!(
                    "pass its address with --upstream https://…, or pick one of: {}",
                    ids.join(", ")
                )),
                code: exit::ERROR,
            }));
        }
        found
    } else {
        None
    };
    // Uses the key or sign-in of a service that is already there.
    let shares_login = app.is_some_and(|a| a["login_of"].is_string());
    if shares_login && (args.oauth || args.key_stdin || args.secret_ref.is_some()) {
        anyhow::bail!("{name} uses the login of another service and takes no key of its own");
    }
    if args.oauth && app.is_some_and(|a| a["oauth"] != true) {
        anyhow::bail!("{name} does not support OAuth; leave out --oauth to use a key");
    }

    let mut body = json!({
        "name": name,
        "secret_ref": args.secret_ref,
        "starter_policy": !args.no_policy,
        "use_key": !args.oauth,
        "dry_run": true,
    });
    if app.is_some() {
        body["catalog_id"] = json!(name);
    } else {
        body["upstream"] = json!(args.upstream);
        body["header_name"] = json!(args.header);
        body["header_template"] = json!(args.template);
        body["allow_private_ip"] = json!(args.allow_private);
    }

    // The broker checks everything first, so a mistake shows up before
    // anyone is asked for a key.
    let plan = client
        .post("/admin/v1/services", body.clone())
        .await
        .map_err(|e| {
            if e.to_string().contains("blocked by egress policy") {
                error(
                    exit::ERROR,
                    format!("{e}"),
                    "if this internal address is the one you mean, add --allow-private",
                )
            } else {
                e
            }
        })?;
    if !output::json_mode() {
        describe_plan(&name, &plan);
    }
    if !args.yes && output::interactive() && !output::confirm("Add this service?", true)? {
        println!("Nothing changed.");
        return Ok(());
    }
    if !args.oauth && !shares_login && (args.secret_ref.is_none() || args.key_stdin) {
        let key = read_key(&name, args.key_stdin)?;
        body["secret_value"] = json!(key.expose_str().unwrap_or_default());
    }
    body["dry_run"] = json!(false);
    let added = client.post("/admin/v1/services", body).await?;
    if output::json_mode() {
        return output::print_json(&added);
    }
    done(format!("Added {}", bold(&name)));
    let secret_ref = added["service"]["secret_ref"].as_str().unwrap_or("?");
    match added["secret"].as_str() {
        Some("stored") => println!("  key     stored at {secret_ref}"),
        Some("found") => println!("  key     found at {secret_ref}"),
        Some("connect") => println!("  key     {}", yellow("not connected yet")),
        Some("missing") => println!(
            "  key     {}",
            red(&format!("nothing is stored at {secret_ref}"))
        ),
        _ => println!(
            "  key     {}",
            yellow(&format!("could not check {secret_ref}"))
        ),
    }
    match added["policy"]["status"].as_str() {
        Some("created") => println!(
            "  policy  {}",
            added["policy"]["file"].as_str().unwrap_or("?")
        ),
        Some("kept") => println!(
            "  policy  kept your existing {}",
            added["policy"]["file"].as_str().unwrap_or("?")
        ),
        _ => println!(
            "  policy  {}",
            yellow("none; agents are blocked until you write one")
        ),
    }
    let env = added["service"]["base_url_env"][0].as_str();
    if added["service"]["protocol"] == "git" {
        println!("  agents  use `git` as usual");
    } else if let Some(var) = env {
        println!("  agents  reach it at ${var}");
    }
    if args.oauth {
        next_steps(&[(
            &format!("keyden oauth connect {name}"),
            "sign in to the provider",
        )]);
    } else {
        let check = if added["service"]["protocol"] == "git" {
            format!("keyden check {name} GIT /push/OWNER/REPO/heads/main")
        } else {
            format!("keyden check {name} GET /")
        };
        let mut steps = vec![(check.as_str(), "see what policy says about a call")];
        if added["service"]["upstream"] == "https://api.github.com" {
            steps.push(("keyden service add github-git", "let agents clone and push"));
        }
        steps.push(("keyden run -- claude", "start an agent"));
        next_steps(&steps);
    }
    Ok(())
}

fn describe_plan(name: &str, plan: &Value) {
    println!("{}", bold(name));
    println!(
        "  calls   {}",
        plan["service"]["upstream"].as_str().unwrap_or("?")
    );
    println!(
        "  key     {}",
        plan["service"]["secret_ref"].as_str().unwrap_or("?")
    );
    let policy = &plan["policy"];
    let file = policy["file"].as_str().unwrap_or("");
    match policy["status"].as_str() {
        Some("planned") => {
            // The generated file explains itself in its second comment.
            let summary: Vec<&str> = policy["content"]
                .as_str()
                .unwrap_or("")
                .lines()
                .skip(1)
                .take_while(|l| l.starts_with("# "))
                .map(|l| l.trim_start_matches("# "))
                .collect();
            println!("  policy  {}", summary.join(" "));
            println!("          {}", dim(&format!("written to {file}")));
        }
        Some("kept") => println!("  policy  your existing {file}"),
        _ => println!("  policy  {}", yellow("none, so agents stay blocked")),
    }
    println!();
}

async fn list(url: Option<&str>) -> anyhow::Result<()> {
    if let Some(proxy) = session_proxy() {
        return list_in_session(&proxy).await;
    }
    let client = BrokerClient::operator(url)?;
    let resp = client.get("/admin/v1/services?verify=true").await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    let rows: Vec<Vec<String>> = resp["data"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|s| {
            let text = |k: &str| s[k].as_str().unwrap_or("-").to_string();
            let key = match s["secret"].as_str() {
                Some("found") => "ready",
                Some("connect") => "not connected",
                Some("missing") => "missing",
                _ => "could not check",
            };
            vec![
                text("name"),
                text("upstream"),
                key.to_string(),
                text("secret_ref"),
                s["base_url_env"][0].as_str().unwrap_or("-").to_string(),
            ]
        })
        .collect();
    if rows.is_empty() {
        println!("No services yet.");
        next_steps(&[("keyden service add stripe", "add one")]);
        return Ok(());
    }
    output::table(
        &["name", "calls", "key", "stored at", "agent variable"],
        &rows,
    );
    Ok(())
}

/// Inside `keyden run`: the services this session may use.
async fn list_in_session(proxy: &str) -> anyhow::Result<()> {
    let resp = reqwest::get(format!("{proxy}/v1/sessions/me/services"))
        .await
        .map_err(|_| error(exit::UNREACHABLE, "this agent session has ended", None))?;
    let body = crate::client::parse(resp).await?;
    if output::json_mode() {
        return output::print_json(&body);
    }
    let rows: Vec<Vec<String>> = body["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s["name"].as_str())
        .map(|name| vec![name.to_string(), format!("{proxy}/p/{name}")])
        .collect();
    output::table(&["service", "base url"], &rows);
    Ok(())
}

async fn remove(url: Option<&str>, name: &str, delete_key: bool, yes: bool) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    if !yes {
        if !output::interactive() {
            return Err(error(
                exit::ERROR,
                "removing a service needs confirmation",
                "pass --yes to remove it without asking",
            ));
        }
        let what = if delete_key {
            format!("Remove {name} and permanently delete its key?")
        } else {
            format!("Remove {name}?")
        };
        if !output::confirm(&what, false)? {
            println!("Nothing changed.");
            return Ok(());
        }
    }
    let resp = client
        .delete(&format!(
            "/admin/v1/services/{}?delete_secret={delete_key}",
            urlencode(name)
        ))
        .await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    done(format!("Removed {}", bold(name)));
    let secret_ref = resp["secret_ref"].as_str().unwrap_or("?");
    if resp["secret_deleted"] == true {
        println!("  key     deleted from {secret_ref}");
    } else if delete_key {
        println!("  key     nothing was stored at {secret_ref}");
    } else {
        println!("  key     still at {secret_ref}");
    }
    if resp["policy"] == "kept" {
        note(format!(
            "kept {} because it was edited",
            resp["policy_file"].as_str().unwrap_or("its policy")
        ));
    }
    Ok(())
}

async fn set_key(url: Option<&str>, name: &str, from_stdin: bool) -> anyhow::Result<()> {
    let client = BrokerClient::operator(url)?;
    let key = read_key(name, from_stdin)?;
    let resp = client
        .put(
            &format!("/admin/v1/services/{}/secret", urlencode(name)),
            json!({ "value": key.expose_str().unwrap_or_default() }),
        )
        .await?;
    if output::json_mode() {
        return output::print_json(&resp);
    }
    done(format!(
        "Replaced the {} key at {}. Running agents use it from their next call",
        bold(name),
        resp["secret_ref"].as_str().unwrap_or("?")
    ));
    Ok(())
}
