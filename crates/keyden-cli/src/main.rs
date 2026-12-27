//! `keyden`: the command line for the Keyden broker.
//!
//! `cli` defines the commands, `commands` implements them, `client`
//! talks to the broker, and `output` prints.

mod cli;
mod client;
mod commands;
mod output;

use clap::{CommandFactory, Parser};
use cli::{Cli, Command};
use commands::{
    approvals, audit, auth, ca, doctor, guide, incident, inject, oauth, policy, receipt, run,
    server, service, sessions, watch, webhook,
};

/// `keyden … | head` closes the pipe early. That is the reader's choice,
/// not a crash, so leave quietly instead of printing a panic.
fn exit_quietly_on_closed_pipe() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let closed = info
            .payload()
            .downcast_ref::<String>()
            .is_some_and(|m| m.contains("failed printing to") && m.contains("Broken pipe"));
        if closed {
            std::process::exit(0);
        }
        default(info);
    }));
}

#[tokio::main]
async fn main() {
    exit_quietly_on_closed_pipe();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    output::set_json(cli.json);
    let code = match dispatch(cli).await {
        Ok(code) => code,
        Err(e) => output::report(&e),
    };
    std::process::exit(code);
}

/// Run one command and return the process exit code.
async fn dispatch(cli: Cli) -> anyhow::Result<i32> {
    let url = cli.url.as_deref();
    match cli.command {
        Command::Start { port, foreground } => server::start(port, foreground).await?,
        Command::Stop => server::stop().await?,
        Command::Status => server::status(url).await?,
        Command::Ui { print } => server::ui(url, print).await?,
        Command::Doctor => return doctor::run(url).await,
        Command::Logs { lines } => server::logs(lines)?,
        Command::Init => server::init()?,
        Command::Service(cmd) => service::run(url, cmd).await?,
        Command::Policy(cmd) => policy::run(url, cmd).await?,
        Command::Oauth(cmd) => oauth::oauth(url, cmd).await?,
        Command::Run {
            services,
            ttl,
            label,
            workdir,
            keep_env,
            no_isolation,
            secrets,
            command,
        } => {
            return if secrets.is_empty() {
                {
                    let options = run::Options {
                        services,
                        ttl,
                        label,
                        workdir,
                        keep_env,
                        isolate: !no_isolation,
                    };
                    run::run(url, options, command).await
                }
            } else {
                inject::run(url, secrets, workdir, command).await
            };
        }
        Command::Check {
            service,
            method,
            path,
            body,
        } => return sessions::check(url, &service, &method, &path, body.as_deref()).await,
        Command::Sessions(cmd) => sessions::run(url, cmd).await?,
        Command::Guide => guide::run()?,
        Command::Watch => watch::run(url).await?,
        Command::Approvals { status, mine } => approvals::list(url, &status, mine).await?,
        Command::Approve(args) => approvals::decide(url, args, true).await?,
        Command::Deny(args) => approvals::decide(url, args, false).await?,
        Command::Audit(cmd) => audit::audit(url, cmd).await?,
        Command::Receipt(cmd) => receipt::receipt(url, cmd).await?,
        Command::Principal(cmd) => incident::principal(url, cmd).await?,
        Command::Revoke {
            value,
            target_type,
            reason,
        } => incident::revoke(url, &value, &target_type, reason.as_deref()).await?,
        Command::Explain {
            principal_id,
            secret_ref,
            principal_type,
            attrs,
            op,
            delivery,
            action,
        } => {
            incident::explain(
                url,
                &principal_id,
                &secret_ref,
                &principal_type,
                &attrs,
                &op,
                delivery.as_deref(),
                action.as_deref(),
            )
            .await?;
        }
        Command::Breakglass(args) => incident::breakglass(url, args).await?,
        Command::Auth(cmd) => auth::auth(url, cmd).await?,
        Command::Whoami => auth::whoami(url).await?,
        Command::Webhook(cmd) => webhook::webhook(url, cmd).await?,
        Command::Ca(cmd) => ca::ca(cmd)?,
        Command::Get { secret_ref } => inject::get(url, &secret_ref).await?,
        Command::List { prefix } => inject::list(url, &prefix).await?,
        Command::Request {
            secret_ref,
            reason,
            ttl,
            delivery,
        } => approvals::request(url, &secret_ref, &reason, ttl, delivery).await?,
        Command::Completions { shell } => {
            clap_complete::generate(shell, &mut Cli::command(), "keyden", &mut std::io::stdout());
        }
    }
    Ok(0)
}
