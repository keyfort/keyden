//! keyden — CLI for the Keyden credential broker.
//!
//! Sprint 1 scope: `whoami`, `policy lint`, `policy test`, `get` against
//! the `static` connector. Server-backed commands land in later sprints.

use clap::{Parser, Subcommand};
use keyden_connectors::Connector;
use keyden_core::policy;
use keyden_types::{Operation, Principal, PrincipalType, SecretRef};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "keyden",
    version,
    about = "Credential broker for workloads and AI agents"
)]
struct Cli {
    /// Broker base URL (default http://127.0.0.1:8400)
    #[arg(long, env = "KEYDEN_URL", global = true)]
    url: Option<String>,

    /// Policy directory for policy subcommands
    #[arg(long, env = "KEYDEN_POLICY_DIR", global = true)]
    policy_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show the current principal (from KEYDEN_TOKEN or dev env)
    Whoami,
    /// Fetch a secret (dev: static connector only in v0)
    Get {
        /// Secret ref, e.g. static/dev/test
        secret_ref: String,
    },
    /// List secret metadata under a backend prefix
    List {
        /// Backend prefix, e.g. aws-sm/prod
        prefix: String,
    },
    /// Audit log tooling
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Dev CA tooling (mTLS development certificates)
    #[command(subcommand)]
    Ca(CaCmd),
    /// Policy tooling
    #[command(subcommand)]
    Policy(PolicyCmd),
}

#[derive(Subcommand)]
enum CaCmd {
    /// Initialize a dev CA: root CA + server + client certs in a directory
    Init {
        /// Output directory (default: ./certs)
        #[arg(default_value = "certs")]
        dir: PathBuf,
    },
    /// Issue a workload/client certificate from an existing dev CA
    Issue {
        /// CA directory containing ca.crt/ca.key (from `keyden ca init`)
        #[arg(long, default_value = "certs")]
        ca_dir: PathBuf,
        /// Workload name (becomes CN)
        name: String,
        /// Output directory for the issued cert
        #[arg(long, default_value = ".")]
        out: PathBuf,
        /// SPIFFE URI SAN, e.g. spiffe://keyden.dev/ns/prod/sa/api
        #[arg(long)]
        spiffe_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Verify the hash chain of an audit log file
    Verify {
        /// Path to audit.jsonl
        #[arg(default_value = "audit.jsonl")]
        path: PathBuf,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Validate policy files without loading them
    Lint {
        /// Policy directory (default: ./policies or KEYDEN_POLICY_DIR)
        dir: Option<PathBuf>,
    },
    /// Dry-run policy evaluation for a principal + secret
    Test {
        #[arg(long)]
        principal_id: String,
        #[arg(long, default_value = "workload")]
        principal_type: String,
        /// Attribute as key=value (repeatable)
        #[arg(long = "attr")]
        attrs: Vec<String>,
        /// Secret ref to test
        #[arg(long)]
        secret: String,
        /// Operation: read|list|write|rotate
        #[arg(long, default_value = "read")]
        op: String,
        /// Delivery mode: inject|proxy (omit for list/non-delivery ops)
        #[arg(long)]
        delivery: Option<String>,
        /// Simulate request time (RFC3339, e.g. 2026-01-05T10:00:00Z) for when.time rules
        #[arg(long)]
        at: Option<String>,
        /// Simulate client IP for when.source_cidr rules
        #[arg(long)]
        source_ip: Option<String>,
        /// Policy directory
        dir: Option<PathBuf>,
    },
}

fn policy_dir(cli_dir: Option<PathBuf>, explicit: Option<PathBuf>) -> PathBuf {
    explicit
        .or(cli_dir)
        .or_else(|| std::env::var("KEYDEN_POLICY_DIR").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("policies"))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Command::Whoami => {
            cmd_whoami();
            Ok(())
        }
        Command::Get { secret_ref } => cmd_get(&secret_ref).await,
        Command::List { prefix } => cmd_list(&prefix).await,
        Command::Audit(a) => cmd_audit(a),
        Command::Ca(c) => cmd_ca(c),
        Command::Policy(p) => cmd_policy(cli.policy_dir, p),
    }
}

fn dev_principal() -> Principal {
    // Dev-mode principal until IssueToken lands. Attributes come from env
    // so `policy test` can simulate real principals.
    let mut attributes = BTreeMap::new();
    for (k, v) in std::env::vars() {
        if let Some(rest) = k.strip_prefix("KEYDEN_ATTR_") {
            attributes.insert(rest.to_lowercase(), v);
        }
    }
    Principal {
        id: std::env::var("KEYDEN_PRINCIPAL_ID").unwrap_or_else(|_| "dev".into()),
        principal_type: match std::env::var("KEYDEN_PRINCIPAL_TYPE")
            .unwrap_or_else(|_| "workload".into())
            .as_str()
        {
            "agent" => PrincipalType::Agent,
            "human" => PrincipalType::Human,
            _ => PrincipalType::Workload,
        },
        attributes,
    }
}

fn cmd_whoami() {
    let p = dev_principal();
    println!("id:          {}", p.id);
    println!("type:        {:?}", p.principal_type);
    if p.attributes.is_empty() {
        println!("attributes:  (none)");
    } else {
        for (k, v) in &p.attributes {
            println!("  {} = {}", k, v);
        }
    }
    if std::env::var("KEYDEN_TOKEN").is_err() {
        eprintln!("note: no KEYDEN_TOKEN set — showing dev principal (set env or use `keyden login` when available)");
    }
}

async fn cmd_get(secret_ref: &str) -> anyhow::Result<()> {
    let r = SecretRef::parse(secret_ref)?;
    if r.backend != "static" {
        anyhow::bail!(
            "backend '{}' is not available in the CLI yet — use the broker server \
             (sprint 3+). For now only 'static/' works.",
            r.backend
        );
    }
    let ctx = keyden_types::RequestContext::for_test(dev_principal());
    let conn = keyden_connectors::StaticConnector;
    let value = conn.fetch(&ctx, &r).await?;
    // Print value to stdout — this is the explicit human/CI path.
    match value.expose_str() {
        Some(s) => println!("{s}"),
        None => {
            // Binary secret — print base64 so it survives the terminal.
            use base64::Engine;
            println!(
                "{}",
                base64::engine::general_purpose::STANDARD.encode(value.expose())
            );
        }
    }
    Ok(())
}

async fn cmd_list(_prefix: &str) -> anyhow::Result<()> {
    anyhow::bail!("list is not implemented until the broker server lands (sprint 5+)")
}

fn cmd_ca(c: CaCmd) -> anyhow::Result<()> {
    match c {
        CaCmd::Init { dir } => {
            let ca = keyden_pki::DevCa::generate()?;
            ca.init_dir(&dir)?;
            println!("dev CA initialized in {}", dir.display());
            println!("  ca.crt / ca.key      — root CA");
            println!("  server.crt/.key      — broker server cert (localhost)");
            println!("  client.crt/.key      — example workload cert");
            Ok(())
        }
        CaCmd::Issue {
            ca_dir,
            name,
            out,
            spiffe_id,
        } => {
            let ca = keyden_pki::DevCa::load(&ca_dir)
                .map_err(|e| anyhow::anyhow!("cannot load CA from {}: {e}", ca_dir.display()))?;
            let mut sans = vec![rcgen::SanType::DnsName(
                rcgen::Ia5String::try_from(name.as_str())
                    .map_err(|_| anyhow::anyhow!("invalid name '{name}'"))?,
            )];
            if let Some(uri) = &spiffe_id {
                sans.push(rcgen::SanType::URI(
                    rcgen::Ia5String::try_from(uri.as_str())
                        .map_err(|_| anyhow::anyhow!("invalid spiffe id '{uri}'"))?,
                ));
            }
            let leaf = ca.issue(&name, sans)?;
            std::fs::create_dir_all(&out)?;
            std::fs::write(out.join(format!("{name}.crt")), &leaf.cert_pem)?;
            std::fs::write(out.join(format!("{name}.key")), &leaf.key_pem)?;
            println!("issued {name}.crt / {name}.key in {}", out.display());
            if let Some(u) = &spiffe_id {
                println!("  SPIFFE SAN: {u}");
            }
            Ok(())
        }
    }
}

fn cmd_audit(a: AuditCmd) -> anyhow::Result<()> {
    match a {
        AuditCmd::Verify { path } => {
            let n =
                keyden_core::audit_log::verify_file(&path).map_err(|e| anyhow::anyhow!("{}", e))?;
            println!("OK — {} event(s), hash chain intact", n);
            Ok(())
        }
    }
}

fn cmd_policy(global_dir: Option<PathBuf>, p: PolicyCmd) -> anyhow::Result<()> {
    match p {
        PolicyCmd::Lint { dir } => {
            let d = policy_dir(global_dir, dir);
            let files = policy::load_policies(&d).map_err(|e| anyhow::anyhow!("{}", e))?;
            if files.is_empty() {
                eprintln!("no policy files found in {}", d.display());
                std::process::exit(1);
            }
            let errors = policy::lint(&files);
            if errors.is_empty() {
                println!("OK — {} policy file(s) valid", files.len());
                Ok(())
            } else {
                for e in &errors {
                    eprintln!("error: {}", e);
                }
                std::process::exit(1);
            }
        }
        PolicyCmd::Test {
            principal_id,
            principal_type,
            attrs,
            secret,
            op,
            delivery,
            at,
            source_ip,
            dir,
        } => {
            let d = policy_dir(global_dir, dir);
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
            let operation =
                Operation::parse(&op).ok_or_else(|| anyhow::anyhow!("unknown op '{}'", op))?;

            let delivery = delivery
                .as_deref()
                .map(|d| {
                    policy::Delivery::parse(d)
                        .ok_or_else(|| anyhow::anyhow!("unknown delivery '{}'", d))
                })
                .transpose()?;
            let timestamp = match &at {
                Some(s) => {
                    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339)
                        .map(std::time::SystemTime::from)
                        .map_err(|e| anyhow::anyhow!("--at must be RFC3339: {e}"))?
                }
                None => std::time::SystemTime::now(),
            };
            let source_ip = source_ip
                .as_deref()
                .map(|s| s.parse::<std::net::IpAddr>())
                .transpose()
                .map_err(|e| anyhow::anyhow!("--source-ip invalid: {e}"))?;
            let decision = policy::evaluate(
                &files,
                &principal,
                &secret_ref,
                operation,
                delivery,
                &policy::EvalContext::at(timestamp, source_ip),
            );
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
    }
}
