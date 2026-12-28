//! `keyden doctor`: find what is wrong and say how to fix it.

use super::home;
use crate::client::BrokerClient;
use crate::output::{self, dim, green, red, yellow};
use keyden_core::home::{KeydenHome, LocalCredentials};
use serde_json::{json, Value};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Level {
    Ok,
    Warn,
    Fail,
}

struct Finding {
    level: Level,
    what: String,
    fix: Option<String>,
}

#[derive(Default)]
struct Report(Vec<Finding>);

impl Report {
    fn ok(&mut self, what: impl Into<String>) {
        self.0.push(Finding {
            level: Level::Ok,
            what: what.into(),
            fix: None,
        });
    }
    fn add(&mut self, level: Level, what: impl Into<String>, fix: impl Into<String>) {
        self.0.push(Finding {
            level,
            what: what.into(),
            fix: Some(fix.into()),
        });
    }
}

pub(crate) async fn run(url: Option<&str>) -> anyhow::Result<i32> {
    let mut report = Report::default();
    let home = home()?;
    check_home(&home, &mut report);
    check_broker(url, &mut report).await;
    check_environment(&mut report);

    let failed = report.0.iter().any(|f| f.level == Level::Fail);
    if output::json_mode() {
        let checks: Vec<Value> = report
            .0
            .iter()
            .map(|f| {
                json!({
                    "status": match f.level {
                        Level::Ok => "ok",
                        Level::Warn => "warning",
                        Level::Fail => "failed",
                    },
                    "check": f.what,
                    "fix": f.fix,
                })
            })
            .collect();
        output::print_json(&json!({ "ok": !failed, "checks": checks }))?;
        return Ok(i32::from(failed));
    }
    for f in &report.0 {
        let mark = match f.level {
            Level::Ok => green("✓"),
            Level::Warn => yellow("!"),
            Level::Fail => red("✗"),
        };
        println!("{mark} {}", f.what);
        if let Some(fix) = &f.fix {
            println!("  {}", dim(fix));
        }
    }
    println!();
    println!(
        "{}",
        if failed {
            "Fix the items marked ✗, then run `keyden doctor` again."
        } else {
            "Everything needed is in place."
        }
    );
    Ok(i32::from(failed))
}

fn check_home(home: &KeydenHome, report: &mut Report) {
    let root = home.root().display();
    if !home.is_initialized() {
        report.add(
            Level::Fail,
            format!("{root} is not set up"),
            "run `keyden start`",
        );
        return;
    }
    match LocalCredentials::load(&home.credentials()) {
        Ok(_) => report.ok(format!("{root} is set up")),
        Err(e) => report.add(
            Level::Fail,
            format!("{} cannot be read: {e}", home.credentials().display()),
            "restore the file, or move it away and run `keyden init` for new credentials",
        ),
    }
    #[cfg(unix)]
    for path in [home.credentials(), home.signing_key()] {
        use std::os::unix::fs::PermissionsExt;
        let open = std::fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0);
        if open {
            report.add(
                Level::Fail,
                format!("{} can be read by other users", path.display()),
                format!("run `chmod 600 {}`", path.display()),
            );
        }
    }
    match keyden_core::policy::load_policies(&home.policies()) {
        Ok(files) => {
            let errors = keyden_core::policy::lint(&files);
            if errors.is_empty() {
                report.ok(format!("{} policy file(s) are valid", files.len()));
            } else {
                report.add(
                    Level::Fail,
                    format!("policy problem: {}", errors.join("; ")),
                    format!("edit the files in {}", home.policies().display()),
                );
            }
        }
        Err(e) => report.add(
            Level::Fail,
            format!("policies do not load: {e}"),
            format!("edit the files in {}", home.policies().display()),
        ),
    }
}

async fn check_broker(url: Option<&str>, report: &mut Report) {
    let client = match BrokerClient::operator(url) {
        Ok(c) => c,
        Err(e) => return report.add(Level::Fail, e.to_string(), "see the message above"),
    };
    let ready = match client.get("/readyz").await {
        Ok(r) => r,
        Err(e) => return report.add(Level::Fail, e.to_string(), "run `keyden start`"),
    };
    let server = ready["version"].as_str().unwrap_or("?");
    report.ok(format!("broker {server} answers at {}", client.base()));
    if server != env!("CARGO_PKG_VERSION") {
        report.add(
            Level::Warn,
            format!(
                "the broker is {server} but this CLI is {}",
                env!("CARGO_PKG_VERSION")
            ),
            "run `keyden stop` and `keyden start` to use the installed version",
        );
    }
    let services = match client.get("/admin/v1/services?verify=true").await {
        Ok(s) => s["data"].as_array().cloned().unwrap_or_default(),
        Err(e) => {
            return report.add(
                Level::Fail,
                format!("the broker refused this terminal: {e}"),
                "check KEYDEN_TOKEN, KEYDEN_ADMIN_TOKEN and KEYDEN_HOME in this shell",
            )
        }
    };
    if services.is_empty() {
        report.add(
            Level::Warn,
            "no services yet, so agents have nothing to call",
            "run `keyden service add stripe`",
        );
    }
    for s in &services {
        let name = s["name"].as_str().unwrap_or("?");
        let at = s["secret_ref"].as_str().unwrap_or("?");
        if s["starter_policy_outdated"] == true {
            let oauth = if s["credential_type"] == "oauth" {
                " --oauth"
            } else {
                ""
            };
            report.add(
                Level::Warn,
                format!("{name} has the policy that an earlier version wrote, which has since been corrected"),
                format!(
                    "run `keyden service remove {name}`, then \
                     `keyden service add {name}{oauth} --secret-ref {at}`. The key stays where it is"
                ),
            );
        }
        match s["secret"].as_str() {
            Some("found") => report.ok(format!("{name} has its key")),
            Some("connect") => report.add(
                Level::Warn,
                format!("{name} is not connected"),
                format!("run `keyden oauth connect {name}`"),
            ),
            Some("missing") => report.add(
                Level::Fail,
                format!("{name} has no key at {at}"),
                format!("run `keyden service set-key {name}`"),
            ),
            _ => report.add(
                Level::Fail,
                format!("{name}: its key at {at} could not be read"),
                "for the keychain, look for a system prompt and choose Always Allow; otherwise check the backend's credentials",
            ),
        }
    }
}

fn check_environment(report: &mut Report) {
    let exposed: Vec<String> = std::env::vars()
        .filter(|(k, v)| {
            !k.starts_with("KEYDEN_")
                && !v.is_empty()
                && v != keyden_core::session::PLACEHOLDER
                && super::run::is_credential_env(k)
        })
        .map(|(k, _)| k)
        .collect();
    let (api_keys, others): (Vec<String>, Vec<String>) = exposed
        .into_iter()
        .partition(|name| super::run::is_api_key_env(name));
    if api_keys.is_empty() {
        report.ok("no API keys in this shell's environment");
    } else {
        report.add(
            Level::Warn,
            format!("this shell holds API keys: {}", api_keys.join(", ")),
            "`keyden run` hides them from agents. To let agents use one safely, \
             add it with `keyden service add` and unset it here",
        );
    }
    if !others.is_empty() {
        report.ok(format!(
            "`keyden run` hides other credentials from agents: {}",
            others.join(", ")
        ));
    }
}
