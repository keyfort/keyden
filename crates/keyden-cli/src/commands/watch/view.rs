//! Drawing the live view.
//!
//! Uses the terminal's own sixteen colours, so it follows the person's
//! theme, and never relies on colour alone.

use super::model::{Command, Model, Panel, PANELS};
use crate::commands::approvals::{short_id, text};
use crate::output::{ago, clean};
use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};
use serde_json::Value;

struct Theme(bool);

impl Theme {
    fn fg(&self, color: Color) -> Style {
        if self.0 {
            Style::new().fg(color)
        } else {
            Style::new()
        }
    }
    fn dim(&self) -> Style {
        self.fg(Color::DarkGray)
    }
    fn bold(&self) -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }
    /// Colour for a decision or status word.
    fn status(&self, word: &str) -> Style {
        match word {
            "active" | "allow" | "approval" | "approved" | "grant" | "ok" => self.fg(Color::Green),
            "deny" | "denied" | "ended" | "Deny" | "quota_exceeded" => self.fg(Color::Red),
            "paused" | "pending" | "require_approval" | "RequireApproval" => self.fg(Color::Yellow),
            _ => self.dim(),
        }
    }
}

fn title(panel: Panel) -> &'static str {
    match panel {
        Panel::Approvals => "Waiting for you",
        Panel::Sessions => "Sessions",
        Panel::Services => "Services",
        Panel::Activity => "Activity",
    }
}

pub(super) fn draw(frame: &mut Frame<'_>, model: &mut Model, color: bool) {
    let theme = Theme(color);
    let [body, footer] =
        Layout::vertical([Constraint::Min(0), Constraint::Length(1)]).areas(frame.area());
    let side = (body.width * 2 / 5).clamp(24, 52);
    let [left, right] =
        Layout::horizontal([Constraint::Length(side), Constraint::Min(0)]).areas(body);
    // The focused panel gets the spare room, as in lazygit.
    let heights = PANELS.map(|p| {
        if p == model.focus {
            Constraint::Fill(3)
        } else {
            Constraint::Fill(1)
        }
    });
    let areas: [Rect; 4] = Layout::vertical(heights).areas(left);
    for (panel, area) in PANELS.into_iter().zip(areas) {
        draw_panel(frame, model, &theme, panel, area);
    }
    draw_detail(frame, model, &theme, right);
    frame.render_widget(footer_line(model, &theme), footer);
    if let Some(command) = &model.asking {
        draw_question(frame, command, &theme);
    } else if model.help {
        draw_help(frame, &theme);
    }
}

fn frame_block(theme: &Theme, name: String, focused: bool) -> Block<'static> {
    let block = Block::bordered().border_type(BorderType::Rounded);
    if focused {
        block
            .title(Span::styled(name, theme.bold()))
            .border_style(theme.fg(Color::Green).add_modifier(Modifier::BOLD))
    } else {
        block.title(name).border_style(theme.dim())
    }
}

fn draw_panel(frame: &mut Frame<'_>, model: &Model, theme: &Theme, panel: Panel, area: Rect) {
    let rows = model.rows(panel);
    let focused = panel == model.focus;
    let mut block = frame_block(
        theme,
        format!(" {} {} ", panel as usize + 1, title(panel)),
        focused,
    );
    if !rows.is_empty() {
        let count = Line::from(format!(" {} ", rows.len())).right_aligned();
        block = block.title(if panel == Panel::Approvals {
            count.style(theme.fg(Color::Yellow).add_modifier(Modifier::BOLD))
        } else {
            count
        });
    }
    if rows.is_empty() {
        let empty = match panel {
            Panel::Approvals => "Nothing is waiting",
            Panel::Sessions => "No agents are running",
            Panel::Services => "Add one: keyden service add",
            Panel::Activity => "Nothing yet",
        };
        frame.render_widget(Paragraph::new(empty).style(theme.dim()).block(block), area);
        return;
    }
    let items: Vec<ListItem<'_>> = rows
        .iter()
        .map(|r| row_line(panel, r, theme).into())
        .collect();
    let highlight = if focused {
        Style::new().add_modifier(Modifier::REVERSED)
    } else {
        Style::new()
    };
    let list = List::new(items).block(block).highlight_style(highlight);
    let mut state = ListState::default().with_selected(model.selected(panel));
    frame.render_stateful_widget(list, area, &mut state);
}

/// How long ago, which needs no time zone.
fn age(ts: &str) -> String {
    time::OffsetDateTime::parse(ts, &time::format_description::well_known::Rfc3339)
        .ok()
        .and_then(|t| u64::try_from(t.unix_timestamp()).ok())
        .map_or_else(|| clean(ts), ago)
}

fn or<'a>(row: &'a Value, pointer: &str, fallback: &'a str) -> &'a str {
    row.pointer(pointer)
        .and_then(Value::as_str)
        .unwrap_or(fallback)
}

fn row_line<'a>(panel: Panel, row: &'a Value, theme: &Theme) -> Line<'a> {
    match panel {
        Panel::Approvals => {
            let bound = &row["bound_request"];
            if let Some(summary) = bound["summary"].as_str() {
                Line::from(clean(summary))
            } else if bound.is_object() {
                Line::from(vec![
                    Span::styled(clean(text(bound, "/method")), theme.fg(Color::Yellow)),
                    Span::raw(format!(" {}", clean(text(bound, "/path")))),
                ])
            } else {
                Line::from(format!("grant {}", clean(text(row, "/secret_ref"))))
            }
        }
        Panel::Sessions => {
            let status = or(row, "/status", "?");
            Line::from(vec![
                Span::styled(format!("{status:<7}"), theme.status(status)),
                Span::raw(clean(or(row, "/label", "unnamed"))),
                Span::styled(
                    format!("  {} calls", row["request_count"].as_u64().unwrap_or(0)),
                    theme.dim(),
                ),
            ])
        }
        Panel::Services => Line::from(vec![
            Span::raw(clean(text(row, "/name"))),
            Span::styled(
                format!("  {}", clean(or(row, "/upstream", ""))),
                theme.dim(),
            ),
        ]),
        Panel::Activity => {
            let decision = or(row, "/decision", "");
            let what = match row.pointer("/extra/path").and_then(Value::as_str) {
                Some(path) => format!("{} {path}", or(row, "/extra/method", "")),
                None => text(row, "/event").to_string(),
            };
            Line::from(vec![
                Span::styled(format!("{:>3} ", age(text(row, "/ts"))), theme.dim()),
                Span::styled(
                    if decision.is_empty() {
                        String::new()
                    } else {
                        format!("{decision} ")
                    },
                    theme.status(decision),
                ),
                Span::raw(clean(&what)),
            ])
        }
    }
}

fn field(name: &str, value: &str, theme: &Theme) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{name:<11}"), theme.dim()),
        Span::raw(clean(value)),
    ])
}

/// Everything an approver must read before deciding.
fn request_lines(row: &Value, theme: &Theme) -> Vec<Line<'static>> {
    let bound = &row["bound_request"];
    let mut lines = Vec::new();
    if let Some(summary) = bound["summary"].as_str() {
        lines.push(Line::styled(clean(summary), theme.bold()));
        lines.push(Line::default());
    }
    if bound.is_object() {
        lines.push(Line::styled(
            clean(&format!(
                "{} {}{}",
                text(bound, "/method"),
                text(bound, "/host"),
                text(bound, "/path")
            )),
            theme.bold(),
        ));
    } else {
        lines.push(Line::styled(
            clean(&format!("Grant for {}", text(row, "/secret_ref"))),
            theme.bold(),
        ));
        lines.push(field("reason", text(row, "/justification"), theme));
    }
    lines.push(Line::default());
    lines.push(field("from", text(row, "/requester/id"), theme));
    lines.push(field(
        "asked",
        &format!("{} ago", age(text(row, "/created_at"))),
        theme,
    ));
    lines.push(field("id", short_id(row), theme));
    let headers = bound["headers"].as_object().filter(|h| !h.is_empty());
    if let Some(headers) = headers {
        lines.push(Line::default());
        lines.push(Line::styled("Headers", theme.dim()));
        for (name, value) in headers {
            let value = value.as_str().unwrap_or("?");
            lines.push(Line::from(clean(&format!("  {name}: {value}"))));
        }
    }
    let body = &bound["body"];
    if body.is_object() {
        lines.push(Line::default());
        lines.push(Line::styled("Body", theme.dim()));
        let size = body["size"].as_u64().unwrap_or(0);
        match body["text"].as_str() {
            Some(raw) => lines.extend(pretty(raw).lines().map(|l| Line::from(format!("  {l}")))),
            None => lines.push(Line::styled(
                format!("  {size} bytes that are not text"),
                theme.fg(Color::Yellow),
            )),
        }
        if body["truncated"] == true {
            lines.push(Line::styled(
                format!(
                    "  Only the first part of {size} bytes is shown. Approving covers all of it."
                ),
                theme.fg(Color::Yellow),
            ));
        }
    }
    lines
}

fn pretty(raw: &str) -> String {
    let text = serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| serde_json::to_string_pretty(&v).ok())
        .unwrap_or_else(|| raw.to_string());
    clean(&text)
}

/// Every plain field of a record, for panels without a layout of their own.
fn record_lines(row: &Value, theme: &Theme) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let nested = row["extra"].as_object();
    let top = row.as_object().into_iter().flatten();
    for (name, value) in top.chain(nested.into_iter().flatten()) {
        let shown = match value {
            Value::Null | Value::Object(_) => continue,
            Value::String(s) if s.is_empty() => continue,
            Value::String(s) => s.clone(),
            Value::Array(items) => items
                .iter()
                .map(|i| i.as_str().map_or_else(|| i.to_string(), str::to_string))
                .collect::<Vec<_>>()
                .join(", "),
            other => other.to_string(),
        };
        if name == "object" {
            continue;
        }
        lines.push(Line::from(vec![
            Span::styled(format!("{:<18}", clean(name)), theme.dim()),
            Span::raw(clean(&shown)),
        ]));
    }
    lines
}

fn draw_detail(frame: &mut Frame<'_>, model: &mut Model, theme: &Theme, area: Rect) {
    let lines = match model.current() {
        Some(row) if model.focus == Panel::Approvals => request_lines(row, theme),
        Some(row) => record_lines(row, theme),
        None if model.focus == Panel::Approvals => vec![
            Line::from("When an agent needs a decision, its request appears here in full."),
            Line::default(),
            Line::styled("Start an agent with: keyden run -- claude", theme.dim()),
        ],
        None => Vec::new(),
    };
    let block = frame_block(theme, " Details ".into(), false);
    let inner = block.inner(area);
    let text = Paragraph::new(lines).wrap(Wrap { trim: false });
    let total = u16::try_from(text.line_count(inner.width)).unwrap_or(u16::MAX);
    model.max_scroll = total.saturating_sub(inner.height);
    model.scroll = model.scroll.min(model.max_scroll);
    // An approver must know there is more to read.
    let block = if model.scroll < model.max_scroll {
        block.title_bottom(Line::styled(" more below: J ", theme.fg(Color::Yellow)).right_aligned())
    } else {
        block
    };
    frame.render_widget(text.scroll((model.scroll, 0)).block(block), area);
}

fn footer_line(model: &Model, theme: &Theme) -> Line<'static> {
    if let Some(e) = &model.offline {
        return Line::styled(
            format!(" Not connected: {}", clean(e)),
            theme.fg(Color::Red),
        );
    }
    match &model.notice {
        Some(Ok(done)) => return Line::styled(format!(" ✓ {done}"), theme.fg(Color::Green)),
        Some(Err(e)) => {
            return Line::styled(format!(" Failed: {}", clean(e)), theme.fg(Color::Red))
        }
        None => {}
    }
    let mut keys: Vec<(&str, &str)> = match model.focus {
        _ if model.current().is_none() => vec![],
        Panel::Approvals => vec![("a", "approve"), ("d", "deny")],
        Panel::Sessions => vec![("p", "pause or resume"), ("x", "end")],
        _ => vec![],
    };
    keys.extend([
        ("↑↓", "select"),
        ("1-4", "panel"),
        ("?", "keys"),
        ("q", "quit"),
    ]);
    let mut spans = vec![Span::raw(" ")];
    for (key, what) in keys {
        spans.push(Span::styled(
            key.to_string(),
            theme.fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ));
        spans.push(Span::raw(format!(" {what}   ")));
    }
    spans.push(Span::styled(clean(&model.url), theme.dim()));
    Line::from(spans)
}

fn popup(frame: &mut Frame<'_>, theme: &Theme, name: &str, lines: Vec<Line<'_>>) {
    let area = frame.area();
    let width = area.width.saturating_sub(4).min(64);
    let text = Paragraph::new(lines).wrap(Wrap { trim: false });
    let rows = u16::try_from(text.line_count(width.saturating_sub(4))).unwrap_or(u16::MAX);
    let height = rows.saturating_add(2).min(area.height);
    let place = Rect {
        x: (area.width - width) / 2,
        y: (area.height - height) / 2,
        width,
        height,
    };
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(theme.fg(Color::Yellow))
        .title(Span::styled(format!(" {name} "), theme.bold()))
        .padding(ratatui::widgets::Padding::horizontal(1));
    frame.render_widget(Clear, place);
    frame.render_widget(text.block(block), place);
}

fn draw_question(frame: &mut Frame<'_>, command: &Command, theme: &Theme) {
    let (name, about) = match command {
        Command::Decide { request, approve } => {
            let bound = &request["bound_request"];
            let what = if bound.is_object() {
                format!(
                    "{} {}{}",
                    text(bound, "/method"),
                    text(bound, "/host"),
                    text(bound, "/path")
                )
            } else {
                format!("Grant for {}", text(request, "/secret_ref"))
            };
            (if *approve { "Approve once?" } else { "Deny?" }, what)
        }
        Command::Pause { resume: true, .. } => (
            "Resume this session?",
            "The agent can make calls again.".into(),
        ),
        Command::Pause { .. } => (
            "Pause this session?",
            "Every call fails until you resume it.".into(),
        ),
        Command::End { .. } => (
            "End this session?",
            "The agent loses access and has to be started again.".into(),
        ),
    };
    let keys = Line::from(vec![
        Span::styled("y", theme.fg(Color::Cyan).add_modifier(Modifier::BOLD)),
        Span::raw(" yes   "),
        Span::styled("any other key", theme.fg(Color::Cyan)),
        Span::raw(" no"),
    ]);
    popup(
        frame,
        theme,
        name,
        vec![Line::from(clean(&about)), Line::default(), keys],
    );
}

fn draw_help(frame: &mut Frame<'_>, theme: &Theme) {
    let keys = [
        ("1 2 3 4, Tab", "go to a panel"),
        ("↑ ↓, j k", "select a row"),
        ("J K, PgDn PgUp", "scroll the details"),
        ("a, d", "approve or deny a request"),
        ("p, x", "pause or end a session"),
        ("q, Esc", "quit"),
    ];
    let lines = keys
        .iter()
        .map(|(k, what)| {
            Line::from(vec![
                Span::styled(format!("{k:<16}"), theme.fg(Color::Cyan)),
                Span::raw(*what),
            ])
        })
        .collect();
    popup(frame, theme, "Keys", lines);
}

#[cfg(test)]
mod tests {
    use super::super::model::{tests::request, Snapshot};
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn screen(model: &mut Model, width: u16, height: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw(f, model, false)).unwrap();
        terminal.backend().to_string()
    }

    fn model(path: &str) -> Model {
        let mut m = Model::new("http://127.0.0.1:8400".into());
        m.update(Ok(Snapshot {
            approvals: vec![request("0193abcdef12", path)],
            ..Default::default()
        }));
        m
    }

    #[test]
    fn a_request_is_shown_in_full_with_its_keys() {
        let shown = screen(&mut model("/v1/refunds"), 110, 30);
        for want in [
            "POST api.stripe.com/v1/refunds",
            "stripe-account: acct_1",
            "\"amount\": 4200",
            "a approve",
            "d deny",
        ] {
            assert!(shown.contains(want), "missing {want}:\n{shown}");
        }
    }

    #[test]
    fn hidden_characters_are_visible() {
        let shown = screen(&mut model("/v1/\u{202E}x"), 110, 30);
        assert!(shown.contains("\\u{202E}"), "{shown}");
    }

    #[test]
    fn a_long_request_says_there_is_more() {
        let shown = screen(&mut model(&"/x".repeat(400)), 80, 14);
        assert!(shown.contains("more below"), "{shown}");
    }

    #[test]
    fn small_terminals_do_not_crash() {
        for (w, h) in [(1, 1), (20, 4), (40, 8)] {
            let mut m = model("/v1/refunds");
            screen(&mut m, w, h);
            m.help = true;
            screen(&mut m, w, h);
        }
    }
}
