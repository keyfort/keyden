//! Command-line definitions.

use clap::{Args, Parser, Subcommand, ValueHint};
use keyden_core::session::AgentName;
use std::path::PathBuf;

/// Grouped by what a person is trying to do. A test keeps this in step
/// with the commands below.
const HELP: &str = "\
{about}

{usage-heading} {usage}

Set up
  start        Start the broker, creating ~/.keyden on first use
  stop         Stop the broker
  status       Show the broker, services, and anything waiting for you
  ui           Open the console, already signed in
  doctor       Check the installation and explain how to fix problems
  logs         Show the broker's log
  init         Create ~/.keyden without starting anything

Services and policy
  service      Add, list, and remove the APIs agents may call
  policy       Show, edit, check, and test policies
  oauth        Connect services that use OAuth

Run agents
  run          Run a command that can use services but never sees a key
  check        Ask what a call would do, without sending it
  sessions     List, pause, and end agent sessions
  guide        Print instructions an agent can follow

Approve and verify
  watch        Follow agents live and decide requests, full screen
  approvals    See requests waiting for a decision
  approve      Approve a request
  deny         Deny a request
  audit        Query and verify the audit log
  receipt      Verify a signed receipt offline

Incident response
  principal    Disable or re-enable a caller
  revoke       Revoke a caller, an approval, or a secret
  explain      Show how policy treats a caller and a secret
  breakglass   Emergency access that needs two operators

Servers and CI
  auth         Exchange a CI identity for a Keyden token
  whoami       Show the identity this terminal uses
  webhook      Manage webhook endpoints
  ca           Create development certificates for mTLS
  get          Print a secret, where policy allows it
  list         List secret names in a backend
  request      Ask for a time-boxed grant on a secret
  completions  Print a shell completion script

Options
{options}

Start here:  keyden start  →  keyden service add stripe  →  keyden run -- claude
Docs:        https://docs.keyden.io
";

#[derive(Parser)]
#[command(
    name = "keyden",
    version,
    about = "Let agents use production APIs without giving them the keys.",
    help_template = HELP,
    disable_help_subcommand = true,
    max_term_width = 100
)]
pub(crate) struct Cli {
    /// Broker address [default: the local broker]
    #[arg(long, env = "KEYDEN_URL", global = true, hide_env = true)]
    pub(crate) url: Option<String>,

    /// Print JSON for scripts
    #[arg(long, global = true)]
    pub(crate) json: bool,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Start the broker, creating ~/.keyden on first use
    Start {
        /// Port on 127.0.0.1
        #[arg(long, default_value_t = 8400)]
        port: u16,
        /// Stay attached and log to this terminal
        #[arg(long)]
        foreground: bool,
    },
    /// Stop the broker
    Stop,
    /// Show the broker, services, and anything waiting for you
    Status,
    /// Open the console, already signed in
    Ui {
        /// Print the sign-in link instead of opening a browser
        #[arg(long)]
        print: bool,
    },
    /// Check the installation and explain how to fix problems
    Doctor,
    /// Show the broker's log
    Logs {
        /// Number of lines
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },
    /// Create ~/.keyden without starting anything
    Init,

    /// Add, list, and remove the APIs agents may call
    #[command(subcommand, visible_alias = "services")]
    Service(ServiceCmd),
    /// Show, edit, check, and test policies
    #[command(subcommand)]
    Policy(PolicyCmd),
    /// Connect services that use OAuth
    #[command(subcommand)]
    Oauth(OauthCmd),

    /// Run a command that can use services but never sees a key
    #[command(
        after_help = "Examples:\n  keyden run -- claude\n  keyden run --service stripe --ttl 30m -- python agent.py\n\nThe command gets a base URL for each service, such as STRIPE_API_BASE, and\nplaceholder keys. The session ends when the command exits."
    )]
    Run {
        /// Service the command may use (repeatable) [default: all]
        #[arg(long = "service", value_name = "NAME")]
        services: Vec<String>,
        /// Longest the session may last, such as 30m or 2h [default: 1h]
        #[arg(long)]
        ttl: Option<String>,
        /// Name for this session in the console and audit log
        #[arg(long)]
        label: Option<String>,
        /// Which agent this is, for policies, approvals, and the kill switch
        /// [default: the command's name]
        #[arg(long, value_name = "NAME", value_parser = agent_name)]
        agent: Option<AgentName>,
        /// Directory to run in
        #[arg(long, value_hint = ValueHint::DirPath)]
        workdir: Option<PathBuf>,
        /// Let the command see this variable even though it looks like a
        /// credential (repeatable)
        #[arg(long, value_name = "NAME")]
        keep_env: Vec<String>,
        /// Let the command read ~/.keyden. Needed for tools that start
        /// their own macOS sandbox
        #[arg(long)]
        no_isolation: bool,
        /// Legacy: put a secret in the command's environment. The command
        /// can read it
        #[arg(long = "secret", value_name = "REF=ENV[:FIELD]", conflicts_with_all = ["services", "ttl", "label", "keep_env", "no_isolation"])]
        secrets: Vec<String>,
        /// Command and arguments, after --
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true, value_hint = ValueHint::CommandWithArguments)]
        command: Vec<String>,
    },
    /// Ask what a call would do, without sending it
    #[command(
        after_help = "Exits 0 when the call is allowed or would wait for approval, and 5 when it is denied.\n\nExample:\n  keyden check stripe POST /v1/refunds --body '{\"amount\": 500}'"
    )]
    Check {
        /// Service name
        service: String,
        /// HTTP method
        method: String,
        /// Path on the service, such as /v1/refunds
        path: String,
        /// JSON body, for policies that look at it
        #[arg(long)]
        body: Option<String>,
        /// Answer for this agent, as in `keyden run --agent`
        #[arg(long, value_name = "NAME", value_parser = agent_name)]
        agent: Option<AgentName>,
    },
    /// List, pause, and end agent sessions
    #[command(subcommand)]
    Sessions(SessionsCmd),
    /// Print instructions an agent can follow
    Guide,

    /// Follow agents live and decide requests, full screen
    #[command(visible_alias = "top")]
    Watch,
    /// See requests waiting for a decision
    Approvals {
        /// pending, approved, denied, expired, or all
        #[arg(long, default_value = "pending")]
        status: String,
        /// Only requests this identity made
        #[arg(long)]
        mine: bool,
    },
    /// Approve a request
    Approve(DecisionArgs),
    /// Deny a request
    Deny(DecisionArgs),
    /// Query and verify the audit log
    #[command(subcommand)]
    Audit(AuditCmd),
    /// Verify a signed receipt offline
    #[command(subcommand)]
    Receipt(ReceiptCmd),

    /// Disable or re-enable a caller
    #[command(subcommand)]
    Principal(PrincipalCmd),
    /// Revoke a caller, an approval, or a secret
    Revoke {
        /// Caller id, approval id, or secret ref
        value: String,
        /// What the value names: principal, approval, or secret_ref
        #[arg(long, default_value = "principal")]
        target_type: String,
        /// Reason, kept in the audit log
        #[arg(long)]
        reason: Option<String>,
    },
    /// Show how policy treats a caller and a secret
    Explain(ExplainArgs),
    /// Emergency access that needs two operators
    #[command(subcommand)]
    Breakglass(BreakglassCmd),

    /// Exchange a CI identity for a Keyden token
    #[command(subcommand)]
    Auth(AuthCmd),
    /// Show the identity this terminal uses
    Whoami,
    /// Manage webhook endpoints
    #[command(subcommand)]
    Webhook(WebhookCmd),
    /// Create development certificates for mTLS
    #[command(subcommand)]
    Ca(CaCmd),
    /// Print a secret, where policy allows it
    Get {
        /// Secret ref, such as aws-sm/prod/api-key
        secret_ref: String,
    },
    /// List secret names in a backend
    List {
        /// Prefix, such as aws-sm/prod/
        prefix: String,
    },
    /// Ask for a time-boxed grant on a secret
    Request {
        /// Secret ref
        secret_ref: String,
        /// Why you need it. Approvers see this
        #[arg(long)]
        reason: String,
        /// How long, such as 30m
        #[arg(long)]
        ttl: Option<String>,
        /// inject or proxy (repeatable)
        #[arg(long)]
        delivery: Vec<String>,
    },
    /// Print a shell completion script
    #[command(after_help = "Example:\n  keyden completions zsh > ~/.zfunc/_keyden")]
    Completions { shell: clap_complete::Shell },
}

fn agent_name(name: &str) -> Result<AgentName, String> {
    name.to_string().try_into()
}

#[derive(Args)]
pub(crate) struct DecisionArgs {
    /// Request id or its last characters [default: the only pending one]
    pub(crate) id: Option<String>,
    /// Note kept with the decision
    #[arg(long)]
    pub(crate) note: Option<String>,
    /// Decide without asking for confirmation
    #[arg(short, long)]
    pub(crate) yes: bool,
}

#[derive(Args)]
pub(crate) struct ExplainArgs {
    /// Caller id
    pub(crate) principal_id: String,
    /// Secret ref
    pub(crate) secret_ref: String,
    /// agent, workload, or human
    #[arg(long, default_value = "workload")]
    pub(crate) principal_type: String,
    /// Attribute as key=value (repeatable)
    #[arg(long = "attr")]
    pub(crate) attrs: Vec<String>,
    /// read, list, write, or rotate
    #[arg(long, default_value = "read")]
    pub(crate) op: String,
    /// inject or proxy
    #[arg(long)]
    pub(crate) delivery: Option<String>,
    /// Request to test, such as "POST api.stripe.com/v1/refunds"
    #[arg(long)]
    pub(crate) action: Option<String>,
}

#[derive(Args)]
pub(crate) struct BreakglassArgs {
    /// Caller that receives the grant
    pub(crate) principal_id: String,
    /// Secret ref
    pub(crate) secret_ref: String,
    /// agent, workload, or human
    #[arg(long, default_value = "workload")]
    pub(crate) principal_type: String,
    /// inject or proxy [default: both]
    #[arg(long)]
    pub(crate) delivery: Option<String>,
    /// How long, at most 4h [default: 1h]
    #[arg(long)]
    pub(crate) ttl: Option<String>,
    /// Why the normal path cannot be used
    #[arg(long)]
    pub(crate) justification: String,
}

#[derive(Subcommand)]
pub(crate) enum BreakglassCmd {
    /// Ask for emergency access. Another operator has to confirm it
    Request(BreakglassArgs),
    /// List requests waiting for a second operator
    #[command(visible_alias = "ls")]
    List,
    /// Confirm another operator's request and print the grant
    Confirm {
        /// Request id
        id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum ServiceCmd {
    /// Add a service
    #[command(
        after_help = "Examples:\n  keyden service add stripe\n  keyden service add github --oauth\n  keyden service add billing --upstream https://billing.example.com --header x-api-key\n  op read op://prod/stripe/key | keyden service add stripe --key-stdin --yes\n  keyden service add stripe --secret-ref aws-sm/prod/stripe\n\nThe key is typed at a hidden prompt or piped in. It is never an argument, so it\nstays out of your shell history. Without a name, this lists the built-in apps."
    )]
    Add(ServiceAddArgs),
    /// List services
    #[command(visible_alias = "ls")]
    List,
    /// Remove a service
    #[command(visible_alias = "rm")]
    Remove {
        /// Service name
        name: String,
        /// Also delete its key from the secret backend
        #[arg(long)]
        delete_key: bool,
        /// Remove without asking for confirmation
        #[arg(short, long)]
        yes: bool,
    },
    /// Load changes made to services.yaml, and accept changed MCP tools
    Reload,
    /// Replace a service's key
    SetKey {
        /// Service name
        name: String,
        /// Read the key from standard input
        #[arg(long)]
        key_stdin: bool,
    },
}

#[derive(Args)]
pub(crate) struct ServiceAddArgs {
    /// Built-in app, or any name together with --upstream
    pub(crate) name: Option<String>,
    /// Address of a service that is not built in
    #[arg(long, value_name = "URL", value_hint = ValueHint::Url)]
    pub(crate) upstream: Option<String>,
    /// Header that carries the key [default: Authorization]
    #[arg(long, requires = "upstream")]
    pub(crate) header: Option<String>,
    /// Header value with {secret} in it
    #[arg(long, requires = "upstream")]
    pub(crate) template: Option<String>,
    /// Allow an upstream on a private or loopback address
    #[arg(long, requires = "upstream")]
    pub(crate) allow_private: bool,
    /// Where the key is kept, such as aws-sm/prod/stripe [default: OS keychain]
    #[arg(long, value_name = "REF")]
    pub(crate) secret_ref: Option<String>,
    /// Read the key from standard input
    #[arg(long, conflicts_with = "oauth")]
    pub(crate) key_stdin: bool,
    /// Connect with OAuth instead of a key
    #[arg(long, conflicts_with = "upstream")]
    pub(crate) oauth: bool,
    /// Do not write a starter policy. Agents stay blocked until you write one
    #[arg(long)]
    pub(crate) no_policy: bool,
    /// Add without asking for confirmation
    #[arg(short, long)]
    pub(crate) yes: bool,
}

#[derive(Subcommand)]
pub(crate) enum PolicyCmd {
    /// List policy files the broker is using
    #[command(visible_alias = "ls")]
    List,
    /// Print a policy file
    Show {
        /// File name, such as service-stripe.yaml. Without one, lists them
        file: Option<String>,
    },
    /// Edit a policy in $EDITOR and activate it once it is valid
    Edit {
        /// File name. A new name creates a file
        file: String,
    },
    /// Load changes made to the files on disk
    Reload,
    /// Check policy files without a broker
    Lint {
        /// Directory [default: ~/.keyden/policies]
        #[arg(env = "KEYDEN_POLICY_DIR", hide_env = true, value_hint = ValueHint::DirPath)]
        dir: Option<PathBuf>,
    },
    /// Test a decision against policy files, without a broker
    Test(Box<PolicyTestArgs>),
}

#[derive(Subcommand)]
pub(crate) enum SessionsCmd {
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
pub(crate) enum OauthCmd {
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
pub(crate) enum ReceiptCmd {
    /// Verify an `X-Keyden-Receipt` JWS offline against a Keyden JWKS file or URL
    Verify {
        /// Compact JWS string, `@path/to/file`, or `-` for stdin
        jws: String,
        /// Path to a saved JWKS JSON file or an http(s) JWKS URL
        /// (default: $KEYDEN_URL/.well-known/jwks.json)
        #[arg(long)]
        jwks: Option<String>,
        /// Path to keyden's audit.jsonl: cross-checks the receipt's
        /// audit.event_hash against the hash-chained log
        #[arg(long)]
        audit_log: Option<String>,
        /// Compare with this request body: text, `@path/to/file`, or `-` for
        /// stdin
        #[arg(long)]
        body: Option<String>,
        /// Compare with this query string. Use "" for a request without one
        #[arg(long)]
        query: Option<String>,
        /// Compare with this header, as `Name: value`. Can be repeated
        #[arg(long = "header", value_name = "NAME: VALUE")]
        headers: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum AuthCmd {
    /// Exchange a GitHub Actions OIDC token for a keyden token.
    /// Runs inside a workflow job with `permissions: id-token: write`.
    Github {
        /// OIDC audience: must match the workflow's `audience:` input
        /// and KEYDEN_GITHUB_AUDIENCE on the broker
        #[arg(long, env = "KEYDEN_GITHUB_AUDIENCE", default_value = "keyden")]
        audience: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum WebhookCmd {
    /// List registered webhook endpoints (signing secrets hidden)
    List,
    /// Register a webhook endpoint: prints the signing secret once
    Add {
        /// HTTPS endpoint URL (http allowed for loopback only)
        // Not named `url`: that would collide with the global --url.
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
pub(crate) enum CaCmd {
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
pub(crate) enum AuditCmd {
    /// Verify the hash chain of an audit log file
    Verify {
        /// Log file [default: ~/.keyden/state/audit.jsonl]
        path: Option<PathBuf>,
    },
    /// Query the broker's audit log, newest first
    #[command(
        after_help = "Examples:\n  keyden audit query --decision deny --since 1h\n  keyden audit query --secret stripe --outcome unknown\n  keyden audit query --all --json\n\nPlain HTTP requests and the entry written before each call is sent are left out,\nbecause another entry says how the call ended. --all shows them."
    )]
    Query {
        /// Only events at/after this time: RFC3339 or duration
        /// like 30m, 1h, 7d
        #[arg(long)]
        since: Option<String>,
        /// Exact event name filter, e.g. access.denied
        #[arg(long)]
        event: Option<String>,
        /// Principal id filter
        #[arg(long)]
        principal: Option<String>,
        /// What was decided. `approval` finds calls that a person approved,
        /// `require_approval` calls that were held for one
        #[arg(long, value_parser = ["allow", "approval", "grant", "deny", "require_approval", "quota_exceeded", "error"])]
        decision: Option<String>,
        /// Show every entry
        #[arg(long)]
        all: bool,
        /// How a call ended: answered, not_sent, or unknown. `open` lists
        /// calls that have not ended yet
        #[arg(long, value_parser = ["answered", "not_sent", "unknown", "open"])]
        outcome: Option<String>,
        /// Secret ref substring filter
        #[arg(long)]
        secret: Option<String>,
        /// Page size (default 50, max 1000)
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Verify the broker's audit hash chain via the admin API
    ///
    VerifyRemote,
}

#[derive(Subcommand)]
pub(crate) enum PrincipalCmd {
    /// Disable a principal: denies all data-plane access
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

#[derive(Args)]
pub(crate) struct PolicyTestArgs {
    #[arg(long)]
    pub(crate) principal_id: String,
    #[arg(long, default_value = "workload")]
    pub(crate) principal_type: String,
    /// Attribute as key=value (repeatable)
    #[arg(long = "attr")]
    pub(crate) attrs: Vec<String>,
    /// Secret ref to test
    #[arg(long)]
    pub(crate) secret: String,
    /// Operation: read|list|write|rotate
    #[arg(long, default_value = "read")]
    pub(crate) op: String,
    /// Delivery mode: inject|proxy (omit for list/non-delivery ops)
    #[arg(long)]
    pub(crate) delivery: Option<String>,
    /// HTTP action for capability rules, e.g. "POST api.stripe.com/v1/refunds"
    #[arg(long)]
    pub(crate) action: Option<String>,
    /// Simulate request time (RFC3339, e.g. 2026-01-05T10:00:00Z) for when.time rules
    #[arg(long)]
    pub(crate) at: Option<String>,
    /// Simulate client IP for when.source_cidr rules
    #[arg(long)]
    pub(crate) source_ip: Option<String>,
    /// Directory [default: ~/.keyden/policies]
    #[arg(env = "KEYDEN_POLICY_DIR", hide_env = true, value_hint = ValueHint::DirPath)]
    pub(crate) dir: Option<PathBuf>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn definitions_are_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn grouped_help_lists_every_command_with_its_own_summary() {
        for sub in Cli::command().get_subcommands() {
            let name = sub.get_name();
            let about = sub.get_about().unwrap().to_string();
            assert!(
                HELP.lines().any(|l| {
                    let l = l.trim();
                    l.starts_with(&format!("{name} ")) && l.ends_with(&about)
                }),
                "`{name}` is missing from the grouped help, or its summary is not: {about}"
            );
        }
    }
}
