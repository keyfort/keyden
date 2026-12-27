//! State of the live view, and what each key does to it.

use crate::commands::approvals::text;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use serde_json::Value;

#[derive(Default)]
pub(super) struct Snapshot {
    pub(super) approvals: Vec<Value>,
    pub(super) sessions: Vec<Value>,
    pub(super) services: Vec<Value>,
    pub(super) activity: Vec<Value>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Panel {
    Approvals,
    Sessions,
    Services,
    Activity,
}

pub(super) const PANELS: [Panel; 4] = [
    Panel::Approvals,
    Panel::Sessions,
    Panel::Services,
    Panel::Activity,
];

/// Something to ask the broker to do.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Command {
    Decide { request: Box<Value>, approve: bool },
    Pause { id: String, resume: bool },
    End { id: String },
}

pub(super) struct Model {
    pub(super) url: String,
    pub(super) data: Snapshot,
    pub(super) focus: Panel,
    /// The chosen row in each panel, by id. Rows move as requests arrive,
    /// and the choice must not jump to a different one.
    chosen: [Option<String>; 4],
    pub(super) scroll: u16,
    /// Set while drawing: how far the detail can scroll.
    pub(super) max_scroll: u16,
    /// The question on screen, holding exactly what a yes would do.
    pub(super) asking: Option<Command>,
    pub(super) help: bool,
    pub(super) notice: Option<Result<String, String>>,
    pub(super) offline: Option<String>,
    pub(super) quit: bool,
}

fn key_of(panel: Panel, row: &Value) -> &str {
    match panel {
        Panel::Approvals | Panel::Sessions => text(row, "/id"),
        Panel::Services => text(row, "/name"),
        Panel::Activity => text(row, "/hash"),
    }
}

impl Model {
    pub(super) fn new(url: String) -> Self {
        Self {
            url,
            data: Snapshot::default(),
            focus: Panel::Approvals,
            chosen: Default::default(),
            scroll: 0,
            max_scroll: 0,
            asking: None,
            help: false,
            notice: None,
            offline: None,
            quit: false,
        }
    }

    pub(super) fn update(&mut self, data: Result<Snapshot, String>) {
        match data {
            Ok(data) => {
                self.data = data;
                self.offline = None;
            }
            Err(e) => self.offline = Some(e),
        }
        for panel in PANELS {
            let index = self.selected(panel);
            // Remember the row shown as chosen, so it stays chosen.
            self.chosen[panel as usize] =
                index.map(|i| key_of(panel, &self.rows(panel)[i]).to_string());
        }
    }

    pub(super) fn rows(&self, panel: Panel) -> &[Value] {
        match panel {
            Panel::Approvals => &self.data.approvals,
            Panel::Sessions => &self.data.sessions,
            Panel::Services => &self.data.services,
            Panel::Activity => &self.data.activity,
        }
    }

    pub(super) fn selected(&self, panel: Panel) -> Option<usize> {
        let rows = self.rows(panel);
        let chosen = self.chosen[panel as usize].as_deref();
        rows.iter()
            .position(|r| Some(key_of(panel, r)) == chosen)
            .or_else(|| (!rows.is_empty()).then_some(0))
    }

    pub(super) fn current(&self) -> Option<&Value> {
        self.selected(self.focus).map(|i| &self.rows(self.focus)[i])
    }

    fn step(&mut self, by: isize) {
        let rows = self.rows(self.focus);
        let Some(now) = self.selected(self.focus) else {
            return;
        };
        let next = now.saturating_add_signed(by).min(rows.len() - 1);
        self.chosen[self.focus as usize] = Some(key_of(self.focus, &rows[next]).to_string());
        self.scroll = 0;
    }

    fn focus(&mut self, panel: Panel) {
        self.focus = panel;
        self.scroll = 0;
    }

    fn scroll_by(&mut self, by: i16) {
        self.scroll = self.scroll.saturating_add_signed(by).min(self.max_scroll);
    }

    pub(super) fn key(&mut self, key: KeyEvent) -> Option<Command> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return None;
        }
        if let Some(command) = self.asking.take() {
            // Only y agrees. Enter does not, because it is easy to press
            // just as a question appears.
            return matches!(key.code, KeyCode::Char('y')).then_some(command);
        }
        if self.help {
            self.help = false;
            return None;
        }
        self.notice = None;
        let position = self.focus as usize;
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char(c @ '1'..='4') => self.focus(PANELS[c as usize - '1' as usize]),
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => {
                self.focus(PANELS[(position + 1) % 4]);
            }
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => {
                self.focus(PANELS[(position + 3) % 4]);
            }
            KeyCode::Down | KeyCode::Char('j') => self.step(1),
            KeyCode::Up | KeyCode::Char('k') => self.step(-1),
            KeyCode::PageDown | KeyCode::Char('J') => self.scroll_by(5),
            KeyCode::PageUp | KeyCode::Char('K') => self.scroll_by(-5),
            KeyCode::Char(c) => self.asking = self.ask(c),
            _ => {}
        }
        None
    }

    fn ask(&self, key: char) -> Option<Command> {
        let row = self.current()?;
        let id = || text(row, "/id").to_string();
        match (self.focus, key) {
            (Panel::Approvals, 'a' | 'd') => Some(Command::Decide {
                request: Box::new(row.clone()),
                approve: key == 'a',
            }),
            (Panel::Sessions, 'p') => Some(Command::Pause {
                id: id(),
                resume: row["status"] == "paused",
            }),
            (Panel::Sessions, 'x') => Some(Command::End { id: id() }),
            _ => None,
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::json;

    pub(in super::super) fn request(id: &str, path: &str) -> Value {
        json!({
            "id": id, "status": "pending", "created_at": "2026-12-27T10:00:00Z",
            "requester": { "id": "agent:local" },
            "bound_request": {
                "method": "POST", "host": "api.stripe.com", "path": path,
                "headers": { "stripe-account": "acct_1" },
                "body": { "text": "{\"amount\":4200}", "size": 15, "truncated": false },
            },
        })
    }

    fn press(model: &mut Model, c: char) -> Option<Command> {
        model.key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE))
    }

    fn with(approvals: Vec<Value>) -> Result<Snapshot, String> {
        Ok(Snapshot {
            approvals,
            ..Default::default()
        })
    }

    #[test]
    fn a_request_arriving_mid_decision_cannot_be_approved_by_mistake() {
        let mut m = Model::new(String::new());
        m.update(with(vec![request("one", "/v1/refunds")]));
        assert_eq!(press(&mut m, 'a'), None);
        // Another request now sits above the first.
        m.update(with(vec![
            request("two", "/v1/payouts"),
            request("one", "/v1/refunds"),
        ]));
        assert_eq!(text(m.current().unwrap(), "/id"), "one");
        let Some(Command::Decide { request, approve }) = press(&mut m, 'y') else {
            panic!("no decision");
        };
        assert!(approve);
        assert_eq!(text(&request, "/id"), "one");
    }

    #[test]
    fn anything_but_y_cancels() {
        let mut m = Model::new(String::new());
        m.update(with(vec![request("one", "/")]));
        for code in [KeyCode::Enter, KeyCode::Esc, KeyCode::Char('n')] {
            press(&mut m, 'a');
            assert_eq!(m.key(KeyEvent::new(code, KeyModifiers::NONE)), None);
            assert!(m.asking.is_none() && !m.quit);
        }
    }

    #[test]
    fn a_decided_request_leaves_the_next_one_selected_but_undecided() {
        let mut m = Model::new(String::new());
        m.update(with(vec![request("one", "/"), request("two", "/")]));
        m.update(with(vec![request("two", "/")]));
        assert_eq!(text(m.current().unwrap(), "/id"), "two");
        assert!(m.asking.is_none());
    }
}
