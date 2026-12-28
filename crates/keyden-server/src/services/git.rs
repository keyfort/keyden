//! Calls to a git host over smart HTTP (RFC-0003, section 6).

use crate::error::{invalid, ApiError};
use crate::services::call::{Action, Call};
use crate::services::credential::RenderedCredential;
use crate::services::gateway::{authorize, with_approval};
use crate::services::receipts::perform;
use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use base64::Engine as _;
use keyden_core::git::{error_packet, fetch_path, Endpoint, Push, Step};
use keyden_core::payload::Payload;
use keyden_core::policy;

/// Largest reply, which limits a clone.
pub(crate) const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024 * 1024;

/// The method of a git action in policy.
pub(crate) const METHOD: &str = "GIT";

pub(crate) async fn handle_git(call: Call<'_>) -> Result<Response, ApiError> {
    let id = &call.ctx.request_id;
    let relative = call
        .path
        .strip_prefix(&call.service.path_prefix)
        .unwrap_or(call.path);
    let endpoint = Endpoint::parse(call.method, relative, call.query).ok_or_else(|| {
        invalid(
            id,
            "this service only takes git's own requests; Git LFS is not supported yet",
        )
    })?;
    if endpoint.step != Step::Push {
        return match run(call, call, fetch_path(&endpoint.repo), Payload::Empty).await {
            Ok(response) => Ok(response),
            Err(e) => Ok(refuse_read(endpoint.step, &e)),
        };
    }

    if call.headers.contains_key(header::CONTENT_ENCODING) {
        return Err(invalid(id, "a compressed push cannot be checked"));
    }
    let push = Push::parse(call.body).map_err(|reason| invalid(id, reason))?;
    let refused = |message: &str| {
        let body = push.refusal(message);
        Ok(git_reply("application/x-git-receive-pack-result", body))
    };
    let (path, payload) = match push.updates.as_slice() {
        // Before a large push, git tests the connection with an empty one.
        [] => (fetch_path(&endpoint.repo), Payload::Empty),
        [update] => (
            update.policy_path(&endpoint.repo),
            Payload::Fields(update.fields()),
        ),
        // One rule or one approval would have to answer for all of them.
        updates => {
            return refused(&format!(
                "Keyden: this push changes {} refs. Push one branch or tag at a time.",
                updates.len()
            ))
        }
    };
    // The commit ids fix the content. git may pack the same commits
    // differently when it tries again, so the pack is not part of what
    // someone approves.
    let commands = call.body.slice(..push.commands.len());
    let judged = Call {
        body: &commands,
        ..call
    };
    match run(judged, call, path, payload).await {
        Ok(response) => Ok(response),
        Err(e) => refused(&explain(&e)),
    }
}

/// Authorize what `judged` describes, and send `sent`.
async fn run(
    judged: Call<'_>,
    sent: Call<'_>,
    path: String,
    payload: Payload,
) -> Result<Response, ApiError> {
    let target = policy::Action {
        method: METHOD.into(),
        host: judged.service.host.clone(),
        path: path.clone(),
    };
    let action = Action::new(judged, target, (METHOD, &path), payload, None);
    let permit = authorize(judged, &action).await?;
    let approval = permit.approval_header();
    let (exchange, record) = perform(sent, &action, permit).await?;
    let status = exchange.status;
    let receipt = record.answered(judged, &action, &exchange, &[]).await;
    if status == reqwest::StatusCode::UNAUTHORIZED {
        // git would ask for a password, which nobody has.
        return Err(ApiError::new(
            &judged.ctx.request_id,
            StatusCode::FORBIDDEN,
            "BACKEND_ERROR",
            format!(
                "{} did not accept the credential of service '{}'",
                judged.service.host, judged.service_name
            ),
        ));
    }
    Ok(with_approval(exchange.stream(receipt), approval))
}

fn explain(e: &ApiError) -> String {
    format!("Keyden: {}", e.message)
}

/// git shows the text of a refused `GET`, but only the status of a refused
/// `POST`. That one is told in git's own protocol.
fn refuse_read(step: Step, e: &ApiError) -> Response {
    let message = explain(e);
    if step == Step::ListRefs {
        // 401 would make git ask for a password.
        let status = match e.status {
            StatusCode::UNAUTHORIZED => StatusCode::FORBIDDEN,
            other => other,
        };
        return (status, message).into_response();
    }
    git_reply(
        "application/x-git-upload-pack-result",
        error_packet(&message),
    )
}

fn git_reply(content_type: &'static str, body: Vec<u8>) -> Response {
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// Git hosts take a token as the password of a Basic login, whatever scheme
/// their API uses for it.
pub(crate) fn as_basic_login(credential: &mut RenderedCredential) -> Result<(), String> {
    let (_, value) = credential
        .headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
        .ok_or("a git service needs a credential in the Authorization header")?;
    let token = match value.split_once(' ') {
        Some((scheme, _)) if scheme.eq_ignore_ascii_case("basic") => return Ok(()),
        Some((_, token)) => token.trim().to_string(),
        None => value.clone(),
    };
    let login = format!("x-access-token:{token}");
    *value = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(login)
    );
    credential.extra_needles.push(token);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_becomes_the_password_of_a_basic_login() {
        for scheme in ["Bearer ", "token ", ""] {
            let mut credential = RenderedCredential {
                headers: vec![("Authorization".into(), format!("{scheme}t0ken"))],
                query_param: None,
                extra_needles: Vec::new(),
                oauth_access_token: None,
            };
            as_basic_login(&mut credential).unwrap();
            assert_eq!(
                credential.headers[0].1,
                "Basic eC1hY2Nlc3MtdG9rZW46dDBrZW4="
            );
            // The reply must not show the token either.
            assert_eq!(credential.extra_needles, ["t0ken"]);
            let before = credential.headers.clone();
            as_basic_login(&mut credential).unwrap();
            assert_eq!(credential.headers, before);
        }
    }
}
