//! Terminal output: colour, tables, prompts, JSON, and errors.
//!
//! Results go to stdout. Progress, notes, and prompts go to stderr, so
//! piping a command never mixes the two.

use std::fmt;
use std::io::{BufRead, IsTerminal, Write};
use std::sync::OnceLock;

static JSON: OnceLock<bool> = OnceLock::new();

pub(crate) fn set_json(on: bool) {
    let _ = JSON.set(on);
}

/// True when `--json` was passed.
pub(crate) fn json_mode() -> bool {
    JSON.get().copied().unwrap_or(false)
}

pub(crate) fn print_json(value: &serde_json::Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

/// Exit codes that scripts can rely on.
pub(crate) mod exit {
    pub(crate) const ERROR: i32 = 1;
    /// The broker is not running or not reachable.
    pub(crate) const UNREACHABLE: i32 = 3;
    /// The credential is missing, wrong, or not allowed to do this.
    pub(crate) const AUTH: i32 = 4;
    /// Policy would refuse the call (`keyden check`).
    pub(crate) const DENIED: i32 = 5;
}

/// An error with the next step the person should take.
#[derive(Debug)]
pub(crate) struct CliError {
    pub(crate) message: String,
    pub(crate) hint: Option<String>,
    pub(crate) code: i32,
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

pub(crate) fn error(
    code: i32,
    message: impl Into<String>,
    hint: impl Into<Option<&'static str>>,
) -> anyhow::Error {
    CliError {
        message: message.into(),
        hint: hint.into().map(str::to_string),
        code,
    }
    .into()
}

/// Print an error and return the exit code for it.
pub(crate) fn report(err: &anyhow::Error) -> i32 {
    let cli = err.downcast_ref::<CliError>();
    let code = cli.map_or(exit::ERROR, |e| e.code);
    let hint = cli.and_then(|e| e.hint.as_deref());
    if json_mode() {
        let body = serde_json::json!({
            "error": { "message": format!("{err:#}"), "hint": hint, "exit_code": code }
        });
        eprintln!("{body}");
        return code;
    }
    eprintln!("{} {err:#}", paint(Stream::Err, "31;1", "error:"));
    if let Some(hint) = hint {
        eprintln!("{} {hint}", paint(Stream::Err, "36", " help:"));
    }
    code
}

#[derive(Clone, Copy)]
pub(crate) enum Stream {
    Out,
    Err,
}

pub(crate) fn use_color(stream: Stream) -> bool {
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
        || std::env::var_os("TERM").is_some_and(|v| v == "dumb")
    {
        return false;
    }
    match stream {
        Stream::Out => std::io::stdout().is_terminal(),
        Stream::Err => std::io::stderr().is_terminal(),
    }
}

pub(crate) fn paint(stream: Stream, code: &str, text: &str) -> String {
    if use_color(stream) {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

pub(crate) fn bold(text: &str) -> String {
    paint(Stream::Out, "1", text)
}
pub(crate) fn dim(text: &str) -> String {
    paint(Stream::Out, "2", text)
}
pub(crate) fn green(text: &str) -> String {
    paint(Stream::Out, "32", text)
}
pub(crate) fn yellow(text: &str) -> String {
    paint(Stream::Out, "33", text)
}
pub(crate) fn red(text: &str) -> String {
    paint(Stream::Out, "31", text)
}

/// A completed step.
pub(crate) fn done(text: impl fmt::Display) {
    println!("{} {text}", green("✓"));
}

/// Something worth knowing that is not a result.
pub(crate) fn note(text: impl fmt::Display) {
    eprintln!("{} {text}", paint(Stream::Err, "33", "note:"));
}

/// Commands to run next, lined up with what each one does.
pub(crate) fn next_steps(steps: &[(&str, &str)]) {
    println!("\n{}", bold("Next"));
    let width = steps.iter().map(|(c, _)| c.len()).max().unwrap_or(0);
    for (command, what) in steps {
        println!(
            "  {}  {}",
            paint(Stream::Out, "36", &format!("{command:<width$}")),
            dim(what)
        );
    }
}

/// Colour for a cell that is a decision or a state, and nothing else.
fn status(word: &str) -> String {
    match word {
        "allow" | "approval" | "grant" | "active" | "ready" => green(word),
        "deny" | "quota_exceeded" | "error" | "missing" => red(word),
        "require_approval" | "paused" | "pending" => yellow(word),
        _ => word.to_string(),
    }
}

/// Left-aligned columns. Text from the broker is cleaned so that a
/// request path or label cannot send control codes to the terminal.
pub(crate) fn table(headers: &[&str], rows: &[Vec<String>]) {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| r.iter().map(|c| clean(c)).collect())
        .collect();
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(i, h)| {
            rows.iter()
                .map(|r| r[i].chars().count())
                .chain([h.chars().count()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |cells: &[String]| {
        let last = cells.len().saturating_sub(1);
        cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                // Pad first: colour codes have no width.
                let pad = widths[i].saturating_sub(c.chars().count());
                if i == last {
                    c.clone()
                } else {
                    format!("{}{}  ", status(c), " ".repeat(pad))
                }
            })
            .collect::<String>()
    };
    let head: Vec<String> = headers.iter().map(|h| h.to_uppercase()).collect();
    println!("{}", dim(&line(&head)));
    for row in &rows {
        println!("{}", line(row));
    }
}

/// Show control codes and invisible characters instead of obeying them.
pub(crate) fn clean(text: &str) -> String {
    keyden_core::payload::reveal_hidden(text)
}

/// True when a person can answer a prompt.
pub(crate) fn interactive() -> bool {
    !json_mode() && std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Ask a yes/no question. Enter picks `default`.
pub(crate) fn confirm(question: &str, default: bool) -> anyhow::Result<bool> {
    let choices = if default { "[Y/n]" } else { "[y/N]" };
    loop {
        match prompt(&format!("{question} {choices} "))?
            .to_ascii_lowercase()
            .as_str()
        {
            "" => return Ok(default),
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => eprintln!("Please answer y or n."),
        }
    }
}

/// Ask for a line of text. End of input is an error, not an answer.
pub(crate) fn prompt(question: &str) -> anyhow::Result<String> {
    eprint!("{question}");
    std::io::stderr().flush()?;
    let mut line = String::new();
    if std::io::stdin().lock().read_line(&mut line)? == 0 {
        anyhow::bail!("input ended before an answer was given");
    }
    Ok(line.trim().to_string())
}

/// `3m`, `2h`, or `5d` for a unix timestamp in the past.
pub(crate) fn ago(unix: u64) -> String {
    let secs = keyden_core::approvals::unix_now().saturating_sub(unix);
    match secs {
        0..=59 => format!("{secs}s"),
        60..=3599 => format!("{}m", secs / 60),
        3600..=86_399 => format!("{}h", secs / 3600),
        _ => format!("{}d", secs / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_control_codes_are_removed() {
        assert_eq!(
            clean("/v1/\x1b[2J\x07refunds\n"),
            "/v1/\\u{1B}[2J\\u{7}refunds\n"
        );
    }

    #[test]
    fn errors_carry_their_exit_code() {
        let e = error(exit::AUTH, "no", "log in");
        assert_eq!(e.downcast_ref::<CliError>().unwrap().code, exit::AUTH);
    }
}
