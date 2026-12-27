//! `keyden watch`: a full-screen view of what agents are doing.
//!
//! `model` holds the state and what each key does, `view` draws it, and
//! this file connects them to the terminal and the broker.

mod model;
mod view;

use super::approvals::{data, send_decision, text};
use crate::client::{urlencode, BrokerClient};
use crate::output::{self, error, exit};
use model::{Command, Model, Snapshot};
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const REFRESH: Duration = Duration::from_secs(2);

enum Message {
    Input(Event),
    Data(Result<Snapshot, String>),
    Done(Result<String, String>),
}

async fn fetch(client: &BrokerClient) -> Result<Snapshot, String> {
    let get = |path: &'static str| async move {
        client
            .get(path)
            .await
            .map(|v| data(&v))
            .map_err(|e| format!("{e:#}"))
    };
    let (approvals, sessions, services, mut activity) = tokio::try_join!(
        get("/admin/v1/approvals?status=pending"),
        get("/admin/v1/sessions?status=live&limit=100"),
        get("/admin/v1/services"),
        get("/admin/v1/audit?limit=100"),
    )?;
    // Every call has a more telling event of its own.
    activity.retain(|e| text(e, "/event") != "http.request");
    Ok(Snapshot {
        approvals,
        sessions,
        services,
        activity,
    })
}

async fn perform(client: &BrokerClient, command: Command) -> anyhow::Result<String> {
    match command {
        Command::Decide { request, approve } => {
            let resp = send_decision(client, &request, approve, None).await?;
            Ok(match (approve, resp["status"].as_str()) {
                (false, _) => "Denied".into(),
                (true, Some("pending")) => "Recorded. Another approver is still needed".into(),
                (true, _) => "Approved, for this one request".into(),
            })
        }
        Command::Pause { id, resume } => {
            let verb = if resume { "resume" } else { "pause" };
            client
                .post(
                    &format!("/admin/v1/sessions/{}/{verb}", urlencode(&id)),
                    json!({}),
                )
                .await?;
            Ok(format!("Session {verb}d"))
        }
        Command::End { id } => {
            client
                .delete(&format!("/admin/v1/sessions/{}", urlencode(&id)))
                .await?;
            Ok("Session ended".into())
        }
    }
}

/// Puts the terminal back however this ends.
struct Screen(ratatui::DefaultTerminal);

impl Drop for Screen {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

pub(crate) async fn run(url: Option<&str>) -> anyhow::Result<()> {
    if !output::interactive() {
        return Err(error(
            exit::ERROR,
            "`keyden watch` needs a terminal",
            "for scripts, use `keyden approvals --json`",
        ));
    }
    let client = Arc::new(BrokerClient::operator(url)?);
    // Fail with a normal error before taking over the screen.
    let first = fetch(&client).await.map_err(|e| anyhow::anyhow!(e))?;
    let mut model = Model::new(client.base().to_string());
    model.update(Ok(first));

    let (tx, mut rx) = mpsc::unbounded_channel();
    let poll = {
        let (tx, client) = (tx.clone(), Arc::clone(&client));
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(REFRESH).await;
                if tx.send(Message::Data(fetch(&client).await)).is_err() {
                    return;
                }
            }
        })
    };
    let mut screen = Screen(ratatui::try_init()?);
    let input = tx.clone();
    std::thread::spawn(move || {
        while let Ok(event) = event::read() {
            if input.send(Message::Input(event)).is_err() {
                return;
            }
        }
    });

    let color = output::use_color(output::Stream::Out);
    while !model.quit {
        screen
            .0
            .draw(|frame| view::draw(frame, &mut model, color))?;
        let Some(message) = rx.recv().await else {
            break;
        };
        match message {
            Message::Input(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                if let Some(command) = model.key(key) {
                    let (tx, client) = (tx.clone(), Arc::clone(&client));
                    tokio::spawn(async move {
                        let done = perform(&client, command)
                            .await
                            .map_err(|e| format!("{e:#}"));
                        let _ = tx.send(Message::Done(done));
                        let _ = tx.send(Message::Data(fetch(&client).await));
                    });
                }
            }
            Message::Input(_) => {}
            Message::Data(data) => model.update(data),
            Message::Done(result) => model.notice = Some(result),
        }
    }
    poll.abort();
    Ok(())
}
