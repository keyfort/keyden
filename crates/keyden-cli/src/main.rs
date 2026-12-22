//! keyden — CLI for the Keyden credential broker.
//!
//! `get`/`list` talk to the broker over HTTP(S) when `--url` or
//! `KEYDEN_URL` is set (bearer token via `KEYDEN_TOKEN`, optional mTLS
//! client certs via `KEYDEN_TLS_CERT`/`KEYDEN_TLS_KEY`/`KEYDEN_TLS_CA`).
//! Without a URL, `get` falls back to the local `static/` connector
//! for offline dev; everything else requires the broker.

mod run;

use clap::{Parser, Subcommand};
use keyden_connectors::Connector;
use keyden_core::policy;
use keyden_types::{Operation, Principal, PrincipalType, SecretRef};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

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
    /// Request an approval grant for a secret (broker required)
    Request {
        /// Secret ref, e.g. aws-sm/prod/api-key
        secret_ref: String,
        /// Justification shown to approvers (required)
        #[arg(long)]
        reason: String,
        /// Requested grant TTL, e.g. 30m, 1h, 2h (default 1h, capped by policy)
        #[arg(long)]
        ttl: Option<String>,
        /// Delivery mode to approve: inject|proxy (repeatable; default both)
        #[arg(long)]
        delivery: Vec<String>,
    },
    /// List approvals — your own requests; --queue shows the approver
    /// pending queue (requires KEYDEN_ADMIN_TOKEN)
    Approvals {
        /// Filter: pending|approved|denied|expired
        #[arg(long)]
        status: Option<String>,
        /// List the admin approver queue instead of your own requests
        #[arg(long)]
        queue: bool,
    },
    /// Approve a pending request (approver identity + admin token)
    Approve {
        /// Approval ID
        id: String,
        /// Optional note recorded with the decision
        #[arg(long)]
        note: Option<String>,
    },
    /// Deny a pending request (approver identity + admin token)
    Deny {
        /// Approval ID
        id: String,
        /// Optional note recorded with the decision
        #[arg(long)]
        note: Option<String>,
    },
    /// Run a command. Default is secretless: start a session, point the
    /// child at `/p/{service}`, end the session on exit. `--secret`
    /// keeps the legacy inject-into-env path.
    Run {
        /// Secret mapping: <secret_ref>=<ENV_VAR> or
        /// <secret_ref>=<ENV_VAR>:<json.path> (repeatable). When set,
        /// `run` uses the legacy inject path.
        #[arg(long = "secret", value_name = "REF=ENV[:FIELD]")]
        secrets: Vec<String>,
        /// Service alias to include in a secretless session (repeatable).
        /// Default: every service registered on the broker.
        #[arg(long = "service", value_name = "NAME")]
        services: Vec<String>,
        /// Secretless session lifetime, e.g. 30m, 1h, 2h (default 1h).
        #[arg(long)]
        ttl: Option<String>,
        /// Optional session label recorded by the broker.
        #[arg(long)]
        label: Option<String>,
        /// Working directory for the command
        #[arg(long)]
        workdir: Option<PathBuf>,
        /// Command and arguments (everything after `--`)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Authentication helpers
    #[command(subcommand)]
    Auth(AuthCmd),
    /// Webhook endpoint management (admin token required)
    #[command(subcommand)]
    Webhook(WebhookCmd),
    /// Audit log tooling
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Dev CA tooling (mTLS development certificates)
    #[command(subcommand)]
    Ca(CaCmd),
    /// Policy tooling
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// List, inspect, pause, or end agent sessions
    #[command(subcommand)]
    Sessions(SessionsCmd),
    /// OAuth connect, status, refresh, and disconnect (admin token required)
    #[command(subcommand)]
    Oauth(OauthCmd),
    /// Dry-run one `/p/{service}` call without sending it upstream
    Check {
        /// Service alias, e.g. stripe
        service: String,
        /// HTTP method
        method: String,
        /// Upstream path, e.g. /v1/refunds
        path: String,
        /// Optional JSON body for `when.body` and GraphQL classification
        #[arg(long)]
        body: Option<String>,
    },
    /// Dry-run policy evaluation against the broker — "would
    /// principal X be allowed secret Y?" with a per-rule trace
    /// (admin token required)
    Explain {
        /// Principal id to simulate
        principal_id: String,
        /// Secret ref to test
        secret_ref: String,
        /// Principal type: workload|agent|human
        #[arg(long, default_value = "workload")]
        principal_type: String,
        /// Attribute as key=value (repeatable)
        #[arg(long = "attr")]
        attrs: Vec<String>,
        /// Operation: read|list
        #[arg(long, default_value = "read")]
        op: String,
        /// Delivery mode: inject|proxy
        #[arg(long)]
        delivery: Option<String>,
        /// HTTP action for capability rules, e.g. "POST api.stripe.com/v1/refunds"
        #[arg(long)]
        action: Option<String>,
    },
    /// Mint a dual-approved, time-boxed break-glass grant
    /// (admin token required; API.md §10)
    Breakglass {
        /// Principal the grant is minted for
        principal_id: String,
        /// Secret ref the grant covers
        secret_ref: String,
        /// Principal type: workload|agent|human
        #[arg(long, default_value = "workload")]
        principal_type: String,
        /// Delivery mode: inject|proxy (default both)
        #[arg(long)]
        delivery: Option<String>,
        /// Grant TTL, e.g. 30m, 1h (default 1h, hard cap 4h)
        #[arg(long)]
        ttl: Option<String>,
        /// Written justification (required, lands in audit)
        #[arg(long)]
        justification: String,
        /// Second admin identity co-approving (required, must differ
        /// from the caller)
        #[arg(long)]
        second_approver: String,
    },
    /// Revoke access — kill switch (admin token required; API.md §2.6)
    Revoke {
        /// Target value: principal id (default), approval id, or
        /// backend/path secret ref
        value: String,
        /// Target type: principal|approval|secret_ref
        #[arg(long, default_value = "principal")]
        target_type: String,
        /// Reason recorded in the audit chain
        #[arg(long)]
        reason: Option<String>,
    },
    /// Principal kill-switch management (admin token required)
    #[command(subcommand)]
    Principal(PrincipalCmd),
    /// Signed action receipt verification (`X-Keyden-Receipt`)
    #[command(subcommand)]
    Receipt(ReceiptCmd),
}

#[derive(Subcommand)]
enum SessionsCmd {
    /// List sessions started by the current principal
    List {
        /// Filter: live|active|paused|ended|expired|all (default live)
        #[arg(long, default_value = "live")]
        status: String,
        /// Page size (default 50, max 100)
        #[arg(long)]
        limit: Option<usize>,
        /// Cursor from a previous page
        #[arg(long)]
        starting_after: Option<String>,
    },
    /// Show one session
    Get {
        /// Session id
        id: String,
    },
    /// Rename a session or change its remaining lifetime
    Update {
        /// Session id
        id: String,
        /// New label
        #[arg(long)]
        label: Option<String>,
        /// Remaining lifetime such as 15m or 1h
        #[arg(long)]
        ttl: Option<String>,
    },
    /// Pause a session. The token fails closed until resume.
    Pause {
        /// Session id
        id: String,
    },
    /// Resume a paused session
    Resume {
        /// Session id
        id: String,
    },
    /// Remove one service from a session. The last service stays.
    RemoveService {
        /// Session id
        id: String,
        /// Service alias to drop
        service: String,
    },
    /// End a session
    End {
        /// Session id
        id: String,
    },
}

#[derive(Subcommand)]
enum OauthCmd {
    /// Show connection status for every OAuth service
    Status,
    /// Print the provider consent URL for a service
    Connect {
        /// Service alias, e.g. github-oauth
        service: String,
        /// Open the consent URL in the default browser
        #[arg(long)]
        open: bool,
    },
    /// Force a token refresh
    Refresh {
        /// Service alias
        service: String,
    },
    /// Delete the stored token set
    Disconnect {
        /// Service alias
        service: String,
    },
}

#[derive(Subcommand)]
enum ReceiptCmd {
    /// Verify an `X-Keyden-Receipt` JWS offline against a Keyden JWKS file or URL
    Verify {
        /// Compact JWS string, `@path/to/file`, or `-` for stdin
        jws: String,
        /// Path to a saved JWKS JSON file or an http(s) JWKS URL
        /// (default: $KEYDEN_URL/.well-known/jwks.json)
        #[arg(long)]
        jwks: Option<String>,
        /// Path to keyden's audit.jsonl — cross-checks the receipt's
        /// audit.event_hash against the hash-chained log
        #[arg(long)]
        audit_log: Option<String>,
        /// Print verified claims as pretty JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AuthCmd {
    /// Exchange a GitHub Actions OIDC token for a keyden token.
    /// Runs inside a workflow job with `permissions: id-token: write`.
    Github {
        /// OIDC audience — must match the workflow's `audience:` input
        /// and KEYDEN_GITHUB_AUDIENCE on the broker
        #[arg(long, env = "KEYDEN_GITHUB_AUDIENCE", default_value = "keyden")]
        audience: String,
    },
}

#[derive(Subcommand)]
enum WebhookCmd {
    /// List registered webhook endpoints (signing secrets hidden)
    List,
    /// Register a webhook endpoint — prints the signing secret once
    Add {
        /// HTTPS endpoint URL (http allowed for loopback only)
        /// NOTE: named `endpoint`, not `url` — a field named `url`
        /// collides with the global --url arg id in clap.
        endpoint: String,
        /// Event names to subscribe (repeatable; default: all known)
        #[arg(long)]
        events: Vec<String>,
    },
    /// Delete a webhook endpoint
    Remove {
        /// Endpoint ID (wh_...)
        id: String,
    },
    /// Send a signed test event to an endpoint
    Test {
        /// Endpoint ID (wh_...)
        id: String,
    },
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
    /// Query the broker's audit log (admin token required)
    Query {
        /// Only events at/after this time — RFC3339 or duration
        /// like 30m, 1h, 7d
        #[arg(long)]
        since: Option<String>,
        /// Exact event name filter, e.g. access.denied
        #[arg(long)]
        event: Option<String>,
        /// Principal id filter
        #[arg(long)]
        principal: Option<String>,
        /// Decision filter: allow|deny|require_approval
        #[arg(long)]
        decision: Option<String>,
        /// Secret ref substring filter
        #[arg(long)]
        secret: Option<String>,
        /// Page size (default 50, max 1000)
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Verify the broker's audit hash chain via the admin API
    /// (admin token required)
    VerifyRemote,
}

#[derive(Subcommand)]
enum PrincipalCmd {
    /// Disable a principal — denies all data-plane access
    /// regardless of policy
    Disable {
        /// Principal id
        id: String,
    },
    /// Re-enable a previously disabled principal
    Enable {
        /// Principal id
        id: String,
    },
    /// List disabled principal ids
    Disabled,
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Validate policy files without loading them
    Lint {
        /// Policy directory (default: ./policies or KEYDEN_POLICY_DIR)
        dir: Option<PathBuf>,
    },
    /// Dry-run policy evaluation for a principal + secret
    Test(Box<PolicyTestArgs>),
}

#[derive(clap::Args)]
struct PolicyTestArgs {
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
    /// HTTP action for capability rules, e.g. "POST api.stripe.com/v1/refunds"
    #[arg(long)]
    action: Option<String>,
    /// Simulate request time (RFC3339, e.g. 2026-01-05T10:00:00Z) for when.time rules
    #[arg(long)]
    at: Option<String>,
    /// Simulate client IP for when.source_cidr rules
    #[arg(long)]
    source_ip: Option<String>,
    /// Policy directory
    dir: Option<PathBuf>,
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
        Command::Whoami => cmd_whoami(cli.url.as_deref()).await,
        Command::Get { secret_ref } => cmd_get(cli.url.as_deref(), &secret_ref).await,
        Command::List { prefix } => cmd_list(cli.url.as_deref(), &prefix).await,
        Command::Request {
            secret_ref,
            reason,
            ttl,
            delivery,
        } => cmd_request(cli.url.as_deref(), &secret_ref, &reason, ttl, delivery).await,
        Command::Approvals { status, queue } => {
            cmd_approvals(cli.url.as_deref(), status, queue).await
        }
        Command::Approve { id, note } => {
            cmd_decision(cli.url.as_deref(), &id, "approved", note).await
        }
        Command::Deny { id, note } => cmd_decision(cli.url.as_deref(), &id, "denied", note).await,
        Command::Run {
            secrets,
            services,
            ttl,
            label,
            workdir,
            command,
        } => {
            if secrets.is_empty() {
                run::cmd_run_secretless(cli.url.as_deref(), services, ttl, label, workdir, command)
                    .await
            } else {
                if !services.is_empty() || ttl.is_some() || label.is_some() {
                    anyhow::bail!(
                        "--service, --ttl, and --label apply to secretless run; omit --secret"
                    );
                }
                cmd_run(cli.url.as_deref(), secrets, workdir, command).await
            }
        }
        Command::Auth(a) => cmd_auth(cli.url.as_deref(), a).await,
        Command::Webhook(w) => cmd_webhook(cli.url.as_deref(), w).await,
        Command::Audit(a) => cmd_audit(cli.url.as_deref(), a).await,
        Command::Ca(c) => cmd_ca(c),
        Command::Policy(p) => cmd_policy(cli.policy_dir, p),
        Command::Sessions(s) => cmd_sessions(cli.url.as_deref(), s).await,
        Command::Oauth(o) => cmd_oauth(cli.url.as_deref(), o).await,
        Command::Check {
            service,
            method,
            path,
            body,
        } => {
            cmd_check(
                cli.url.as_deref(),
                &service,
                &method,
                &path,
                body.as_deref(),
            )
            .await
        }
        Command::Explain {
            principal_id,
            secret_ref,
            principal_type,
            attrs,
            op,
            delivery,
            action,
        } => {
            cmd_explain(
                cli.url.as_deref(),
                &principal_id,
                &secret_ref,
                &principal_type,
                &attrs,
                &op,
                delivery.as_deref(),
                action.as_deref(),
            )
            .await
        }
        Command::Breakglass {
            principal_id,
            secret_ref,
            principal_type,
            delivery,
            ttl,
            justification,
            second_approver,
        } => {
            cmd_breakglass(
                cli.url.as_deref(),
                BreakglassArgs {
                    principal_id: &principal_id,
                    secret_ref: &secret_ref,
                    principal_type: &principal_type,
                    delivery: delivery.as_deref(),
                    ttl: ttl.as_deref(),
                    justification: &justification,
                    second_approver: &second_approver,
                },
            )
            .await
        }
        Command::Principal(p) => cmd_principal(cli.url.as_deref(), p).await,
        Command::Receipt(r) => cmd_receipt(cli.url.as_deref(), r).await,
        Command::Revoke {
            value,
            target_type,
            reason,
        } => cmd_revoke(cli.url.as_deref(), &value, &target_type, reason.as_deref()).await,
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

async fn cmd_whoami(url: Option<&str>) -> anyhow::Result<()> {
    if let Some(base) = url {
        let client = BrokerClient::new(base)?;
        let resp = client
            .http
            .get(format!("{}/v1/whoami", client.base))
            .bearer_auth(client.token.as_deref().unwrap_or(""))
            .send()
            .await?;
        if !resp.status().is_success() {
            anyhow::bail!("whoami failed: {}", resp.status());
        }
        let json: serde_json::Value = resp.json().await?;
        println!("id:          {}", json["id"].as_str().unwrap_or("?"));
        println!("type:        {}", json["type"].as_str().unwrap_or("?"));
        if let Some(attrs) = json["attributes"].as_object() {
            for (k, v) in attrs {
                println!("  {k} = {}", v.as_str().unwrap_or("?"));
            }
        }
        return Ok(());
    }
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
    Ok(())
}

// ---------- Broker HTTP client ----------

/// Thin client over the broker REST API. Auth: `KEYDEN_TOKEN` bearer
/// (human/CLI flow, ADR-0008) and/or mTLS client certs
/// (`KEYDEN_TLS_CERT` + `KEYDEN_TLS_KEY`, CA via `KEYDEN_TLS_CA`).
pub(crate) struct BrokerClient {
    http: reqwest::Client,
    base: String,
    token: Option<String>,
    admin_token: Option<String>,
    has_mtls: bool,
}

impl BrokerClient {
    pub(crate) fn new(base: &str) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(30));

        // Optional mTLS client identity for the data & admin planes.
        let cert_path = std::env::var("KEYDEN_TLS_CERT").ok();
        let key_path = std::env::var("KEYDEN_TLS_KEY").ok();
        let mut has_mtls = false;
        match (cert_path, key_path) {
            (Some(c), Some(k)) => {
                let mut pem = std::fs::read(&c)
                    .map_err(|e| anyhow::anyhow!("read KEYDEN_TLS_CERT {c}: {e}"))?;
                pem.extend_from_slice(
                    &std::fs::read(&k)
                        .map_err(|e| anyhow::anyhow!("read KEYDEN_TLS_KEY {k}: {e}"))?,
                );
                let identity = reqwest::Identity::from_pem(&pem)
                    .map_err(|e| anyhow::anyhow!("invalid client cert/key PEM: {e}"))?;
                builder = builder.identity(identity);
                has_mtls = true;
            }
            (Some(_), None) | (None, Some(_)) => {
                anyhow::bail!("KEYDEN_TLS_CERT and KEYDEN_TLS_KEY must be set together");
            }
            (None, None) => {}
        }
        if let Ok(ca) = std::env::var("KEYDEN_TLS_CA") {
            let pem =
                std::fs::read(&ca).map_err(|e| anyhow::anyhow!("read KEYDEN_TLS_CA {ca}: {e}"))?;
            let cert = reqwest::Certificate::from_pem(&pem)
                .map_err(|e| anyhow::anyhow!("invalid CA PEM: {e}"))?;
            builder = builder.add_root_certificate(cert);
        }

        Ok(Self {
            http: builder.build()?,
            base: base.trim_end_matches('/').to_string(),
            token: std::env::var("KEYDEN_TOKEN").ok().filter(|t| !t.is_empty()),
            admin_token: std::env::var("KEYDEN_ADMIN_TOKEN")
                .ok()
                .filter(|t| !t.is_empty()),
            has_mtls,
        })
    }

    fn has_admin_auth(&self) -> bool {
        self.admin_token.is_some() || self.token.is_some() || self.has_mtls
    }

    fn authed(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        let req = req.header("Idempotency-Key", uuid::Uuid::now_v7().to_string());
        let req = match &self.token {
            Some(t) => req.bearer_auth(t),
            None => req,
        };
        match &self.admin_token {
            Some(t) => req.header("X-Admin-Token", t),
            None => req,
        }
    }

    /// GET a JSON endpoint (admin endpoints included — attaches Bearer
    /// token, mTLS identity, and/or X-Admin-Token as configured).
    pub(crate) async fn get(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .authed(self.http.get(format!("{}{path}", self.base)))
            .send()
            .await?;
        let status = resp.status();
        let json: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let msg = json
                .pointer("/error/message")
                .and_then(|m| m.as_str())
                .unwrap_or("broker request failed");
            let code = json
                .pointer("/error/code")
                .and_then(|c| c.as_str())
                .unwrap_or("ERROR");
            anyhow::bail!("{code}: {msg}");
        }
        Ok(json)
    }

    /// DELETE a JSON endpoint with full auth headers (Bearer / mTLS / X-Admin-Token).
    pub(crate) async fn delete(&self, path: &str) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .authed(self.http.delete(format!("{}{path}", self.base)))
            .send()
            .await?;
        let status = resp.status();
        let json: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let msg = json
                .pointer("/error/message")
                .and_then(|m| m.as_str())
                .unwrap_or("broker request failed");
            let code = json
                .pointer("/error/code")
                .and_then(|c| c.as_str())
                .unwrap_or("ERROR");
            anyhow::bail!("{code}: {msg}");
        }
        Ok(json)
    }

    /// PATCH a JSON body, unwrap the Stripe-style error envelope.
    pub(crate) async fn patch(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .authed(self.http.patch(format!("{}{path}", self.base)))
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let json: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let msg = json
                .pointer("/error/message")
                .and_then(|m| m.as_str())
                .unwrap_or("broker request failed");
            let code = json
                .pointer("/error/code")
                .and_then(|c| c.as_str())
                .unwrap_or("ERROR");
            anyhow::bail!("{code}: {msg}");
        }
        Ok(json)
    }

    /// POST a JSON body, unwrap the Stripe-style error envelope.
    pub(crate) async fn post(
        &self,
        path: &str,
        body: serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        let resp = self
            .authed(self.http.post(format!("{}{path}", self.base)))
            .json(&body)
            .send()
            .await?;
        let status = resp.status();
        let json: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let msg = json
                .pointer("/error/message")
                .and_then(|m| m.as_str())
                .unwrap_or("broker request failed");
            let code = json
                .pointer("/error/code")
                .and_then(|c| c.as_str())
                .unwrap_or("ERROR");
            anyhow::bail!("{code}: {msg}");
        }
        Ok(json)
    }
}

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

async fn cmd_get(url: Option<&str>, secret_ref: &str) -> anyhow::Result<()> {
    let r = SecretRef::parse(secret_ref)?;
    if let Some(base) = url {
        let client = BrokerClient::new(base)?;
        let body = client
            .post(
                "/v1/inject",
                serde_json::json!({
                    "secret_ref": r.as_full(),
                    "format": "raw",
                }),
            )
            .await?;
        return print_secret_value(&body);
    }
    if r.backend != "static" {
        anyhow::bail!(
            "backend '{}' requires the broker — pass --url or set KEYDEN_URL \
             (optionally KEYDEN_TOKEN for bearer auth)",
            r.backend
        );
    }
    let ctx = keyden_types::RequestContext::for_test(dev_principal());
    let conn = keyden_connectors::StaticConnector::default();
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

async fn cmd_list(url: Option<&str>, prefix: &str) -> anyhow::Result<()> {
    let Some(base) = url else {
        anyhow::bail!("list requires the broker — pass --url or set KEYDEN_URL");
    };
    let client = BrokerClient::new(base)?;
    // Cursor-paginate through all pages (API.md §1).
    let mut starting_after: Option<String> = None;
    loop {
        let mut body = serde_json::json!({
            "prefix": prefix,
            "limit": 100,
        });
        if let Some(cursor) = &starting_after {
            body["starting_after"] = serde_json::json!(cursor);
        }
        let page = client.post("/v1/list", body).await?;
        if let Some(data) = page.get("data").and_then(|d| d.as_array()) {
            for item in data {
                if let Some(name) = item.get("name").and_then(|n| n.as_str()) {
                    println!("{name}");
                }
            }
        }
        if page.get("has_more").and_then(|h| h.as_bool()) == Some(true) {
            starting_after = page
                .get("next_cursor")
                .and_then(|c| c.as_str())
                .map(str::to_string);
            if starting_after.is_none() {
                break;
            }
        } else {
            break;
        }
    }
    Ok(())
}

pub(crate) fn require_url(url: Option<&str>) -> anyhow::Result<&str> {
    url.ok_or_else(|| {
        anyhow::anyhow!("this command requires the broker — pass --url or set KEYDEN_URL")
    })
}

async fn cmd_request(
    url: Option<&str>,
    secret_ref: &str,
    reason: &str,
    ttl: Option<String>,
    delivery: Vec<String>,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    SecretRef::parse(secret_ref)?; // validate early
    let ttl_seconds = ttl
        .as_deref()
        .map(|t| {
            keyden_core::policy::parse_duration_secs(t)
                .ok_or_else(|| anyhow::anyhow!("--ttl must look like 30m, 1h, 1h30m"))
        })
        .transpose()?;
    let mut body = serde_json::json!({
        "secret_ref": secret_ref,
        "justification": reason,
    });
    if let Some(s) = ttl_seconds {
        body["ttl_seconds"] = serde_json::json!(s);
    }
    if !delivery.is_empty() {
        body["delivery_modes"] = serde_json::json!(delivery);
    }
    let resp = client.post("/v1/approvals", body).await?;
    println!(
        "approval {} — {}",
        resp["id"].as_str().unwrap_or("?"),
        resp["status"].as_str().unwrap_or("?")
    );
    println!("poll: {}", resp["poll_url"].as_str().unwrap_or(""));
    Ok(())
}

async fn cmd_approvals(
    url: Option<&str>,
    status: Option<String>,
    queue: bool,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    let path = if queue {
        require_admin(&client, "view the approver queue")?;
        match &status {
            Some(s) => format!("/admin/v1/approvals?status={s}"),
            None => "/admin/v1/approvals".to_string(),
        }
    } else {
        match &status {
            Some(s) => format!("/v1/approvals?status={s}"),
            None => "/v1/approvals".to_string(),
        }
    };
    let resp = client.get(&path).await?;
    let data = resp
        .get("data")
        .and_then(|d| d.as_array())
        .cloned()
        .unwrap_or_default();
    if data.is_empty() {
        println!("no approvals");
        return Ok(());
    }
    for a in data {
        let binding = a["approval_binding"].as_str().unwrap_or("secret");
        println!(
            "{}  {:<10} {:<13} {:<36} requester={}",
            a["id"].as_str().unwrap_or("?"),
            a["status"].as_str().unwrap_or("?"),
            binding,
            a["secret_ref"].as_str().unwrap_or("?"),
            a["requester"]["id"].as_str().unwrap_or("?"),
        );
        if let Some(br) = a.get("bound_request").filter(|v| v.is_object()) {
            let method = br["method"].as_str().unwrap_or("?");
            let host = br["host"].as_str().unwrap_or("?");
            let path = br["path"].as_str().unwrap_or("?");
            let body_sha = br["body_sha256"].as_str().unwrap_or("?");
            let short_body = &body_sha[..body_sha.len().min(12)];
            println!("    action: {method} {host}{path}  body_sha256={short_body}…");
            if let Some(rh) = a["request_hash"].as_str() {
                let short_rh = &rh[..rh.len().min(16)];
                println!("    request_hash: {short_rh}… (single-use)");
            }
        }
        if let Some(j) = a["justification"].as_str() {
            println!("    {}", j);
        }
    }
    Ok(())
}

async fn cmd_decision(
    url: Option<&str>,
    id: &str,
    decision: &str,
    note: Option<String>,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    require_admin(&client, "decide approvals")?;
    let mut body = serde_json::json!({ "decision": decision });
    if let Some(n) = note {
        body["note"] = serde_json::json!(n);
    }
    let resp = client
        .post(&format!("/admin/v1/approvals/{id}/decision"), body)
        .await?;
    println!(
        "approval {} → {}",
        id,
        resp["status"].as_str().unwrap_or("?")
    );
    if resp["grant_token"].is_string() {
        println!("grant issued — the requester collects it via GET /v1/approvals/{id} or POST /v1/approvals/{id}/use");
    } else if resp["approval_binding"].as_str() == Some("exact_request")
        && resp["status"].as_str() == Some("approved")
    {
        println!("bound single-use approval granted — any waiting /p/{{service}} request resumes immediately, or replay with X-Keyden-Approval-Id: {id}");
    }
    Ok(())
}

// ---------- run / auth ----------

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

#[cfg(unix)]
fn os_string_from_bytes(bytes: &[u8]) -> std::ffi::OsString {
    use std::os::unix::ffi::OsStringExt;
    std::ffi::OsString::from_vec(bytes.to_vec())
}

#[cfg(not(unix))]
fn os_string_from_bytes(bytes: &[u8]) -> std::ffi::OsString {
    std::ffi::OsString::from(String::from_utf8_lossy(bytes).into_owned())
}

/// `keyden run --secret ref=ENV -- cmd args` — fetch each secret via
/// the broker, inject as env vars, exec the command. The child gets
/// the secrets; keyden's own memory is the only other place they
/// exist, and nothing is ever printed.
async fn cmd_run(
    url: Option<&str>,
    specs: Vec<String>,
    workdir: Option<PathBuf>,
    command: Vec<String>,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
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
    std::process::exit(status.code().unwrap_or(1));
}

async fn cmd_auth(url: Option<&str>, cmd: AuthCmd) -> anyhow::Result<()> {
    match cmd {
        AuthCmd::Github { audience } => cmd_auth_github(url, &audience).await,
    }
}

/// `keyden auth github` — GitHub Actions OIDC → keyden token.
/// Reads ACTIONS_ID_TOKEN_REQUEST_URL/TOKEN (set in every Actions
/// job), requests an OIDC JWT for `audience`, exchanges it at
/// POST /v1/token/github, prints the keyden token to stdout.
async fn cmd_auth_github(url: Option<&str>, audience: &str) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let req_url = std::env::var("ACTIONS_ID_TOKEN_REQUEST_URL").map_err(|_| {
        anyhow::anyhow!(
            "ACTIONS_ID_TOKEN_REQUEST_URL not set — `keyden auth github` runs \
             inside GitHub Actions jobs (needs `permissions: id-token: write`)"
        )
    })?;
    let req_token = std::env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
        .map_err(|_| anyhow::anyhow!("ACTIONS_ID_TOKEN_REQUEST_TOKEN not set"))?;

    let resp = reqwest::Client::new()
        .get(&req_url)
        .query(&[("audience", audience)])
        .header(
            reqwest::header::AUTHORIZATION,
            format!("bearer {req_token}"),
        )
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await?
        .error_for_status()?;
    let body: serde_json::Value = resp.json().await?;
    let github_token = body
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("GitHub OIDC response missing 'value'"))?;

    let client = BrokerClient::new(base)?;
    let out = client
        .post(
            "/v1/token/github",
            serde_json::json!({ "github_token": github_token }),
        )
        .await?;
    let token = out
        .get("access_token")
        .and_then(|t| t.as_str())
        .ok_or_else(|| anyhow::anyhow!("broker response missing access_token"))?;
    if let Some(p) = out.get("principal") {
        eprintln!(
            "keyden token issued for {} ({})",
            p["id"].as_str().unwrap_or("?"),
            p["attributes"]["repository"].as_str().unwrap_or("?")
        );
    }
    println!("{token}");
    Ok(())
}

async fn cmd_webhook(url: Option<&str>, cmd: WebhookCmd) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    require_admin(&client, "manage webhooks")?;
    match cmd {
        WebhookCmd::List => {
            let resp = client.get("/admin/v1/webhooks").await?;
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                println!("no webhook endpoints");
                return Ok(());
            }
            for w in data {
                println!(
                    "{}  {:<8} {:<50} events={}",
                    w["id"].as_str().unwrap_or("?"),
                    if w["enabled"].as_bool() == Some(true) {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    w["url"].as_str().unwrap_or("?"),
                    w["events"]
                        .as_array()
                        .map(|e| e
                            .iter()
                            .filter_map(|v| v.as_str())
                            .collect::<Vec<_>>()
                            .join(","))
                        .unwrap_or_default(),
                );
            }
        }
        WebhookCmd::Add { endpoint, events } => {
            let mut body = serde_json::json!({ "url": endpoint });
            if !events.is_empty() {
                body["events"] = serde_json::json!(events);
            }
            let resp = client.post("/admin/v1/webhooks", body).await?;
            println!("webhook {} registered", resp["id"].as_str().unwrap_or("?"));
            println!("url:    {}", resp["url"].as_str().unwrap_or("?"));
            println!("secret: {}", resp["secret"].as_str().unwrap_or("?"));
            eprintln!("store this secret — it is shown only once and verifies X-Broker-Signature");
        }
        WebhookCmd::Remove { id } => {
            client.delete(&format!("/admin/v1/webhooks/{id}")).await?;
            println!("webhook {id} deleted");
        }
        WebhookCmd::Test { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/webhooks/{id}/test"),
                    serde_json::json!({}),
                )
                .await?;
            println!("test event queued for {id}");
            let _ = resp;
        }
    }
    Ok(())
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

async fn cmd_audit(url: Option<&str>, a: AuditCmd) -> anyhow::Result<()> {
    match a {
        AuditCmd::Verify { path } => {
            let n =
                keyden_core::audit_log::verify_file(&path).map_err(|e| anyhow::anyhow!("{}", e))?;
            println!("OK — {} event(s), hash chain intact", n);
            Ok(())
        }
        AuditCmd::Query {
            since,
            event,
            principal,
            decision,
            secret,
            limit,
        } => {
            let base = require_url(url)?;
            let client = BrokerClient::new(base)?;
            require_admin(&client, "query the audit log")?;
            let mut qs = vec![format!("limit={limit}")];
            if let Some(s) = &since {
                qs.push(format!("since={}", urlencode(s)));
            }
            if let Some(e) = &event {
                qs.push(format!("event={}", urlencode(e)));
            }
            if let Some(p) = &principal {
                qs.push(format!("principal_id={}", urlencode(p)));
            }
            if let Some(d) = &decision {
                qs.push(format!("decision={}", urlencode(d)));
            }
            if let Some(s) = &secret {
                qs.push(format!("secret_ref={}", urlencode(s)));
            }
            let resp = client
                .get(&format!("/admin/v1/audit?{}", qs.join("&")))
                .await?;
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                println!("no audit events match");
                return Ok(());
            }
            for ev in &data {
                println!(
                    "{}  {:<28} {:<22} {}",
                    ev["ts"].as_str().unwrap_or("?"),
                    ev["event"].as_str().unwrap_or("?"),
                    ev["principal_id"].as_str().unwrap_or("-"),
                    ev["decision"].as_str().unwrap_or(""),
                );
            }
            if resp["has_more"].as_bool() == Some(true) {
                println!("... more events (has_more=true)");
            }
            Ok(())
        }
        AuditCmd::VerifyRemote => {
            let base = require_url(url)?;
            let client = BrokerClient::new(base)?;
            require_admin(&client, "verify the audit chain")?;
            let resp = client.get("/admin/v1/audit/verify").await?;
            if resp["valid"].as_bool() == Some(true) {
                println!(
                    "OK — {} event(s), hash chain intact",
                    resp["events"].as_u64().unwrap_or(0)
                );
                Ok(())
            } else {
                anyhow::bail!(
                    "audit chain BROKEN: {}",
                    resp["error"].as_str().unwrap_or("unknown")
                )
            }
        }
    }
}

async fn cmd_oauth(url: Option<&str>, cmd: OauthCmd) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    require_admin(&client, "manage OAuth connections")?;
    match cmd {
        OauthCmd::Status => {
            let resp = client.get("/admin/v1/oauth").await?;
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                println!("no oauth services");
                return Ok(());
            }
            for row in data {
                println!(
                    "{:<24} {:<16} {:<16} account={} expires={}",
                    row["service"].as_str().unwrap_or("?"),
                    row["provider"].as_str().unwrap_or("?"),
                    row["status"].as_str().unwrap_or("?"),
                    row["account"].as_str().unwrap_or("-"),
                    row["expires_at"]
                        .as_i64()
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "-".into()),
                );
            }
            Ok(())
        }
        OauthCmd::Connect { service, open } => {
            let resp = client
                .get(&format!(
                    "/admin/v1/oauth/{}/authorize",
                    urlencode(&service)
                ))
                .await?;
            let authorize_url = resp["start_url"]
                .as_str()
                .or_else(|| resp["authorize_url"].as_str())
                .ok_or_else(|| anyhow::anyhow!("broker response missing start_url"))?;
            println!("{authorize_url}");
            if open {
                open_browser(authorize_url)?;
            } else {
                eprintln!("open this URL, approve access, then run: keyden oauth status");
            }
            Ok(())
        }
        OauthCmd::Refresh { service } => {
            let resp = client
                .post(
                    &format!("/admin/v1/oauth/{}/refresh", urlencode(&service)),
                    serde_json::json!({}),
                )
                .await?;
            println!(
                "refreshed {} expires={}",
                service,
                resp["expires_at"]
                    .as_i64()
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into())
            );
            Ok(())
        }
        OauthCmd::Disconnect { service } => {
            client
                .delete(&format!("/admin/v1/oauth/{}", urlencode(&service)))
                .await?;
            println!("disconnected {service}");
            Ok(())
        }
    }
}

fn open_browser(url: &str) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    let mut cmd = std::process::Command::new("open");
    #[cfg(target_os = "linux")]
    let mut cmd = std::process::Command::new("xdg-open");
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.args(["/C", "start", "", url]);
        c
    };
    #[cfg(not(target_os = "windows"))]
    cmd.arg(url);
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| anyhow::anyhow!("open browser: {e}"))
}

fn require_admin(client: &BrokerClient, what: &str) -> anyhow::Result<()> {
    if !client.has_admin_auth() {
        anyhow::bail!(
            "authenticate with KEYDEN_TOKEN (OIDC), mTLS (KEYDEN_TLS_CERT/KEY), \
             or KEYDEN_ADMIN_TOKEN to {what}"
        );
    }
    Ok(())
}

/// Minimal percent-encoding for query values (alphanumerics and a few
/// safe chars pass through; everything else becomes %XX).
fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
async fn cmd_explain(
    url: Option<&str>,
    principal_id: &str,
    secret_ref: &str,
    principal_type: &str,
    attrs: &[String],
    op: &str,
    delivery: Option<&str>,
    action: Option<&str>,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    require_admin(&client, "run policy explain")?;
    let mut attributes = serde_json::Map::new();
    for a in attrs {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| anyhow::anyhow!("--attr must be key=value"))?;
        attributes.insert(k.to_string(), serde_json::json!(v));
    }
    let mut body = serde_json::json!({
        "principal_id": principal_id,
        "principal_type": principal_type,
        "attributes": attributes,
        "secret_ref": secret_ref,
        "operation": op,
    });
    if let Some(d) = delivery {
        body["delivery_mode"] = serde_json::json!(d);
    }
    if let Some(act) = action {
        body["action"] = serde_json::json!(act);
    }
    let resp = client.post("/admin/v1/explain", body).await?;
    let d = &resp["decision"];
    println!(
        "decision: {} — {}",
        d["kind"].as_str().unwrap_or("?"),
        d["reason"].as_str().unwrap_or("")
    );
    if let Some(rule) = d["matched_rule"].as_str() {
        println!("matched rule: {rule}");
    }
    if let Some(rules) = resp["rules"].as_array() {
        println!();
        for r in rules {
            println!(
                "  {:<20} {:<18} {:<5} {}",
                r["rule"].as_str().unwrap_or("?"),
                r["effect"].as_str().unwrap_or("?"),
                if r["matched"].as_bool() == Some(true) {
                    "HIT"
                } else {
                    "-"
                },
                r["reason"].as_str().unwrap_or(""),
            );
        }
    }
    Ok(())
}

struct BreakglassArgs<'a> {
    principal_id: &'a str,
    secret_ref: &'a str,
    principal_type: &'a str,
    delivery: Option<&'a str>,
    ttl: Option<&'a str>,
    justification: &'a str,
    second_approver: &'a str,
}

async fn cmd_breakglass(url: Option<&str>, a: BreakglassArgs<'_>) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    require_admin(&client, "issue break-glass grants")?;
    let ttl_secs = a
        .ttl
        .map(|t| {
            keyden_core::policy::parse_duration_secs(t)
                .ok_or_else(|| anyhow::anyhow!("--ttl must look like 30m, 1h, 2h"))
        })
        .transpose()?;
    let mut body = serde_json::json!({
        "principal_id": a.principal_id,
        "principal_type": a.principal_type,
        "secret_ref": a.secret_ref,
        "justification": a.justification,
        "second_approver": a.second_approver,
    });
    if let Some(d) = a.delivery {
        body["delivery_mode"] = serde_json::json!(d);
    }
    if let Some(s) = ttl_secs {
        body["ttl_secs"] = serde_json::json!(s);
    }
    let resp = client.post("/admin/v1/breakglass", body).await?;
    println!("break-glass grant issued");
    println!(
        "  principal:   {}",
        resp["principal_id"].as_str().unwrap_or("?")
    );
    println!(
        "  secret_ref:  {}",
        resp["secret_ref"].as_str().unwrap_or("?")
    );
    println!(
        "  deliveries:  {}",
        resp["delivery_modes"]
            .as_array()
            .map(|a| a
                .iter()
                .filter_map(|v| v.as_str())
                .collect::<Vec<_>>()
                .join(", "))
            .unwrap_or_default()
    );
    println!("  ttl_secs:    {}", resp["ttl_secs"].as_u64().unwrap_or(0));
    println!(
        "  expires_at:  {}",
        resp["expires_at"].as_u64().unwrap_or(0)
    );
    println!(
        "grant_token: {}",
        resp["grant_token"].as_str().unwrap_or("?")
    );
    eprintln!("use as: KEYDEN_TOKEN=<grant_token> keyden get <secret_ref>");
    Ok(())
}

async fn cmd_revoke(
    url: Option<&str>,
    value: &str,
    target_type: &str,
    reason: Option<&str>,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    require_admin(&client, "revoke access")?;
    let mut body = serde_json::json!({
        "target": { "type": target_type, "value": value },
    });
    if let Some(r) = reason {
        body["reason"] = serde_json::json!(r);
    }
    let resp = client.post("/admin/v1/revoke", body).await?;
    println!(
        "revoked {} '{}'",
        resp["target"]["type"].as_str().unwrap_or(target_type),
        resp["target"]["value"].as_str().unwrap_or(value),
    );
    Ok(())
}

async fn cmd_principal(url: Option<&str>, cmd: PrincipalCmd) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    require_admin(&client, "manage principals")?;
    match cmd {
        PrincipalCmd::Disable { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/principals/{id}/disable"),
                    serde_json::json!({}),
                )
                .await?;
            println!(
                "principal {} disabled (changed={})",
                resp["id"].as_str().unwrap_or(&id),
                resp["changed"].as_bool().unwrap_or(false)
            );
        }
        PrincipalCmd::Enable { id } => {
            let resp = client
                .post(
                    &format!("/admin/v1/principals/{id}/enable"),
                    serde_json::json!({}),
                )
                .await?;
            println!(
                "principal {} enabled (changed={})",
                resp["id"].as_str().unwrap_or(&id),
                resp["changed"].as_bool().unwrap_or(false)
            );
        }
        PrincipalCmd::Disabled => {
            let resp = client.get("/admin/v1/principals/disabled").await?;
            let data = resp
                .get("data")
                .and_then(|d| d.as_array())
                .cloned()
                .unwrap_or_default();
            if data.is_empty() {
                println!("no disabled principals");
            } else {
                for id in data {
                    println!("{}", id.as_str().unwrap_or("?"));
                }
            }
        }
    }
    Ok(())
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
        PolicyCmd::Test(args) => {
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
            } = *args;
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
            let parsed_action = match action.as_deref() {
                Some(raw) => Some(policy::parse_action(raw).ok_or_else(|| {
                    anyhow::anyhow!("--action must look like 'METHOD host/path', got '{raw}'")
                })?),
                None => None,
            };
            let mut eval = policy::EvalContext::at(timestamp, source_ip);
            eval.action = parsed_action;
            let decision =
                policy::evaluate(&files, &principal, &secret_ref, operation, delivery, &eval);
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

async fn cmd_receipt(url: Option<&str>, cmd: ReceiptCmd) -> anyhow::Result<()> {
    match cmd {
        ReceiptCmd::Verify {
            jws,
            jwks,
            audit_log,
            json,
        } => {
            let raw_jws = if jws == "-" {
                use std::io::Read;
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else if let Some(path) = jws.strip_prefix('@') {
                std::fs::read_to_string(path)?
            } else {
                jws
            };
            let raw_jws = raw_jws.trim();

            let jwks_doc: serde_json::Value = match jwks {
                Some(ref src) if src.starts_with("http://") || src.starts_with("https://") => {
                    reqwest::Client::new()
                        .get(src)
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?
                }
                Some(ref path) => {
                    let text = std::fs::read_to_string(path)?;
                    serde_json::from_str(&text)?
                }
                None => {
                    let base = require_url(url)?;
                    let client = BrokerClient::new(base)?;
                    client.get("/.well-known/jwks.json").await?
                }
            };

            let claims = keyden_core::token::verify_receipt_with_jwks(raw_jws, &jwks_doc)
                .map_err(|e| anyhow::anyhow!("receipt verification failed: {e}"))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&claims)?);
            } else {
                println!("VALID keyden-action-v1 receipt");
                println!(
                    "  principal:    {} ({})",
                    claims["principal"]["id"].as_str().unwrap_or("?"),
                    claims["principal"]["type"].as_str().unwrap_or("?"),
                );
                if let Some(svc) = claims["service"].as_str() {
                    println!("  service:      {svc}");
                }
                println!(
                    "  secret_ref:   {}",
                    claims["secret_ref"].as_str().unwrap_or("?")
                );
                println!(
                    "  request:      {} {}",
                    claims["request"]["method"].as_str().unwrap_or("?"),
                    claims["request"]["upstream"].as_str().unwrap_or("?"),
                );
                println!(
                    "  request_hash: {}",
                    claims["request"]["request_hash"].as_str().unwrap_or("?")
                );
                println!(
                    "  decision:     {} (rule={})",
                    claims["policy"]["decision"].as_str().unwrap_or("?"),
                    claims["policy"]["matched_rule"].as_str().unwrap_or("-"),
                );
                if let Some(approvals) = claims["approvals"].as_array() {
                    if !approvals.is_empty() {
                        for a in approvals {
                            let id = a["approval_id"].as_str().unwrap_or("?");
                            let who: Vec<&str> = a["approver_ids"]
                                .as_array()
                                .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
                                .unwrap_or_default();
                            println!("  approval:     {id} approved_by=[{}]", who.join(", "));
                        }
                    }
                }
                println!(
                    "  upstream:     HTTP {} ({}ms)",
                    claims["upstream"]["status"].as_u64().unwrap_or(0),
                    claims["latency_ms"].as_u64().unwrap_or(0),
                );
                println!(
                    "  audit_hash:   {}",
                    claims["audit"]["event_hash"].as_str().unwrap_or("?")
                );
            }

            // ---- Optional audit-chain cross-check ----
            if let Some(log_path) = audit_log {
                use std::io::{BufRead, BufReader};
                let file = std::fs::File::open(&log_path)
                    .map_err(|e| anyhow::anyhow!("cannot open audit log {log_path}: {e}"))?;
                let mut events = Vec::new();
                for (i, line) in BufReader::new(file).lines().enumerate() {
                    let line = line?;
                    if line.trim().is_empty() {
                        continue;
                    }
                    let ev: keyden_core::audit::AuditEvent = serde_json::from_str(&line)
                        .map_err(|e| anyhow::anyhow!("audit log line {}: {e}", i + 1))?;
                    events.push(ev);
                }
                match keyden_core::audit::verify_chain(&events) {
                    None => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "audit_chain": "intact",
                                    "audit_events": events.len(),
                                })
                            );
                        } else {
                            println!("  audit chain: INTACT ({} events)", events.len());
                        }
                    }
                    Some(bad) => {
                        return Err(anyhow::anyhow!("audit chain BROKEN at event {}", bad + 1));
                    }
                }
                let want = claims["audit"]["event_hash"].as_str().unwrap_or("");
                let found = events.iter().find(|e| e.hash.as_deref() == Some(want));
                match found {
                    Some(ev) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::json!({
                                    "audit_event": {
                                        "event": ev.event,
                                        "request_id": ev.request_id,
                                        "principal_id": ev.principal_id,
                                        "secret_ref": ev.secret_ref,
                                        "ts": ev.ts,
                                    }
                                })
                            );
                        } else {
                            println!(
                                "  audit event: {} (ts={}, principal={}, secret={})",
                                ev.event,
                                ev.ts,
                                ev.principal_id.as_deref().unwrap_or("?"),
                                ev.secret_ref.as_deref().unwrap_or("?"),
                            );
                        }
                    }
                    None => {
                        return Err(anyhow::anyhow!(
                            "receipt audit.event_hash not found in audit log — receipt does not match this log"
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}

async fn cmd_sessions(url: Option<&str>, cmd: SessionsCmd) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    match cmd {
        SessionsCmd::List {
            status,
            limit,
            starting_after,
        } => {
            let mut params = Vec::new();
            if status != "all" {
                params.push(format!("status={}", urlencoding_lite(&status)));
            }
            if let Some(limit) = limit {
                params.push(format!("limit={limit}"));
            }
            if let Some(cursor) = starting_after {
                params.push(format!("starting_after={}", urlencoding_lite(&cursor)));
            }
            let q = if params.is_empty() {
                "/v1/sessions".to_string()
            } else {
                format!("/v1/sessions?{}", params.join("&"))
            };
            let body = client.get(&q).await?;
            let rows = body
                .get("data")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if rows.is_empty() {
                println!("no sessions");
                return Ok(());
            }
            for row in rows {
                println!(
                    "{}  {}  {}  {}  {}",
                    row.get("id").and_then(|v| v.as_str()).unwrap_or("?"),
                    row.get("status").and_then(|v| v.as_str()).unwrap_or("?"),
                    row.get("label").and_then(|v| v.as_str()).unwrap_or("-"),
                    row.get("request_count")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0),
                    row.get("services")
                        .and_then(|v| v.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|s| s.as_str())
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .unwrap_or_default()
                );
            }
            if body.get("has_more").and_then(|v| v.as_bool()) == Some(true) {
                if let Some(cursor) = body.get("next_cursor").and_then(|v| v.as_str()) {
                    println!("more sessions: --starting-after {cursor}");
                }
            }
            Ok(())
        }
        SessionsCmd::Get { id } => {
            let body = client.get(&format!("/v1/sessions/{id}")).await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            Ok(())
        }
        SessionsCmd::Update { id, label, ttl } => {
            if label.is_none() && ttl.is_none() {
                anyhow::bail!("update requires --label or --ttl");
            }
            let mut body = serde_json::Map::new();
            if let Some(label) = label {
                body.insert("label".into(), serde_json::json!(label));
            }
            if let Some(ttl) = ttl {
                body.insert("ttl".into(), serde_json::json!(ttl));
            }
            let out = client
                .patch(
                    &format!("/v1/sessions/{id}"),
                    serde_json::Value::Object(body),
                )
                .await?;
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        SessionsCmd::Pause { id } => {
            let body = client
                .post(&format!("/v1/sessions/{id}/pause"), serde_json::json!({}))
                .await?;
            println!(
                "paused {}",
                body.get("id").and_then(|v| v.as_str()).unwrap_or(&id)
            );
            Ok(())
        }
        SessionsCmd::Resume { id } => {
            let body = client
                .post(&format!("/v1/sessions/{id}/resume"), serde_json::json!({}))
                .await?;
            println!(
                "resumed {}",
                body.get("id").and_then(|v| v.as_str()).unwrap_or(&id)
            );
            Ok(())
        }
        SessionsCmd::RemoveService { id, service } => {
            let body = client
                .delete(&format!("/v1/sessions/{id}/services/{service}"))
                .await?;
            println!("{}", serde_json::to_string_pretty(&body)?);
            Ok(())
        }
        SessionsCmd::End { id } => {
            let body = client.delete(&format!("/v1/sessions/{id}")).await?;
            println!(
                "ended {}",
                body.get("id").and_then(|v| v.as_str()).unwrap_or(&id)
            );
            Ok(())
        }
    }
}

async fn cmd_check(
    url: Option<&str>,
    service: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> anyhow::Result<()> {
    let base = require_url(url)?;
    let client = BrokerClient::new(base)?;
    let mut req = serde_json::json!({
        "service": service,
        "method": method,
        "path": path,
    });
    if let Some(raw) = body {
        req["body"] = serde_json::from_str(raw)?;
    }
    let out = client.post("/v1/check", req).await?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

fn urlencoding_lite(value: &str) -> String {
    value
        .chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' => c.to_string(),
            _ => format!("%{:02X}", c as u8),
        })
        .collect()
}
