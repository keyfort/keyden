//! Operator endpoints and the browser consent flow.

use super::*;
use axum::{
    extract::{Query, State},
    response::{Html, IntoResponse, Redirect, Response},
    Extension, Json,
};
use std::time::SystemTime;

impl OAuthBroker {
    /// `GET /admin/v1/oauth/providers` — configured providers without secrets.
    pub async fn list_providers(
        State(state): State<Arc<AppState>>,
        Extension(ctx): Extension<RequestContext>,
        Extension(caller_auth): Extension<crate::authn::CallerAuth>,
        headers: HeaderMap,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        crate::authz::require_admin(
            &state,
            &ctx,
            caller_auth,
            &headers,
            keyden_core::rbac::AdminPermission::ServicesRead,
        )
        .await?;
        let providers = state.services.read().unwrap().oauth_providers();
        let mut data = Vec::new();
        for provider in providers {
            let client_configured = state
                .oauth
                .client_credentials(&state, &ctx, &provider)
                .await
                .is_ok();
            let redirect_uri = state.oauth.redirect_uri(&state, &ctx, &provider).await.ok();
            data.push(json!({
                "object": "oauth_provider",
                "name": provider.name,
                "scopes": provider.scopes,
                "pkce": provider.pkce,
                "redirect_uri": redirect_uri,
                "client_configured": client_configured,
            }));
        }
        Ok(Json(json!({ "object": "list", "data": data })))
    }

    // ---------- admin handlers ----------

    /// `GET /admin/v1/oauth` — connection status for every oauth service.
    pub async fn list_connections(
        State(state): State<Arc<AppState>>,
        Extension(ctx): Extension<RequestContext>,
        Extension(caller_auth): Extension<crate::authn::CallerAuth>,
        headers: HeaderMap,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        crate::authz::require_admin(
            &state,
            &ctx,
            caller_auth,
            &headers,
            keyden_core::rbac::AdminPermission::ServicesRead,
        )
        .await?;
        let services = state.services.read().unwrap().all();
        let mut data = Vec::new();
        for (name, svc) in services {
            if matches!(
                svc.credential(),
                crate::services::ServiceCredential::OAuth { .. }
            ) {
                data.push(
                    state
                        .oauth
                        .connection_status(&state, &ctx, &name, &svc)
                        .await,
                );
            }
        }
        Ok(Json(json!({ "object": "list", "data": data })))
    }

    /// `GET /admin/v1/oauth/{service}/authorize` — mint the consent URL.
    pub async fn authorize(
        State(state): State<Arc<AppState>>,
        Extension(ctx): Extension<RequestContext>,
        Extension(caller_auth): Extension<crate::authn::CallerAuth>,
        headers: HeaderMap,
        axum::extract::Path(service_name): axum::extract::Path<String>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        crate::authz::require_admin(
            &state,
            &ctx,
            caller_auth,
            &headers,
            keyden_core::rbac::AdminPermission::ServicesWrite,
        )
        .await?;
        let service = oauth_service(&state, &ctx, &service_name)?;
        let provider = service.oauth_provider().cloned().ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                format!("service '{service_name}' is not an oauth service"),
            )
        })?;
        let (client_id, _) = state
            .oauth
            .client_credentials(&state, &ctx, &provider)
            .await?;
        let redirect_uri = state.oauth.redirect_uri(&state, &ctx, &provider).await?;

        let nonce = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 16]>());
        // Bind the callback to this service, provider, operator, and
        // the exact redirect_uri sent here. The callback is public, so
        // these fields are the only trustworthy record of the connect.
        let state_payload = json!({
            "service": service_name,
            "provider": provider.name,
            "principal": ctx.principal.id,
            "redirect_uri": redirect_uri,
            "nonce": nonce,
            "exp": now_secs() + STATE_TTL_SECS,
        });
        let signed = state.oauth.sign_state(&state_payload);
        let code_challenge = if provider.pkce {
            let verifier = state.oauth.pkce_verifier(&signed);
            Some(Self::pkce_challenge(&verifier))
        } else {
            None
        };

        let mut url = reqwest::Url::parse(&provider.authorize_url).map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL",
                format!(
                    "oauth provider '{}': invalid authorize_url: {e}",
                    provider.name
                ),
            )
        })?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("response_type", "code");
            qp.append_pair("client_id", &client_id);
            qp.append_pair("redirect_uri", &redirect_uri);
            qp.append_pair("state", &signed);
            if !provider.scopes.is_empty() {
                qp.append_pair("scope", &provider.scopes.join(&provider.scope_separator));
            }
            if let Some(c) = &code_challenge {
                qp.append_pair("code_challenge", c);
                qp.append_pair("code_challenge_method", "S256");
            }
            for (k, v) in &provider.extra_auth_params {
                qp.append_pair(k, v);
            }
        }
        let start_url = start_url_for(&headers, &redirect_uri, &signed);
        Ok(Json(json!({
            "object": "oauth_authorize",
            "service": service_name,
            "provider": provider.name,
            "authorize_url": url.as_str(),
            "start_url": start_url,
            "expires_in_secs": STATE_TTL_SECS,
        })))
    }

    /// `GET /oauth/start?state` — public browser entry. Verifies the
    /// signed state, sets the HttpOnly state cookie, and redirects to
    /// the provider. CLI and console open this URL so the callback
    /// cookie is present (OneCLI `oauth_state` posture).
    pub async fn start(
        State(state): State<Arc<AppState>>,
        Query(params): Query<StartParams>,
        headers: HeaderMap,
    ) -> Response {
        let fail = |reason: &str| {
            html_page(
                StatusCode::BAD_REQUEST,
                "OAuth connection failed",
                &format!(
                    "Keyden could not start the OAuth flow: {}. You can close this window and retry from the console.",
                    html_escape(reason)
                ),
                Some((false, "")),
            )
        };
        let Some(raw_state) = params.state.filter(|s| !s.is_empty()) else {
            return fail("missing state");
        };
        let Some(payload) = state.oauth.verify_state(&raw_state) else {
            return fail("invalid or expired state");
        };
        let service_name = payload
            .get("service")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let signed_provider = payload
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let signed_redirect = payload
            .get("redirect_uri")
            .and_then(Value::as_str)
            .map(str::to_string);
        let found = {
            let registry = state.services.read().unwrap();
            registry
                .service(&service_name)
                .and_then(|s| s.oauth_provider().cloned())
        };
        let Some(provider) = found else {
            return fail("unknown oauth service in state");
        };
        if signed_provider != provider.name {
            return fail("state provider does not match this service");
        }
        let ctx = RequestContext {
            request_id: uuid::Uuid::now_v7().to_string(),
            principal: keyden_types::Principal {
                id: "oauth-start".into(),
                principal_type: keyden_types::PrincipalType::Human,
                attributes: BTreeMap::new(),
            },
            source_ip: None,
            timestamp: SystemTime::now(),
        };
        let Ok((client_id, _)) = state
            .oauth
            .client_credentials(&state, &ctx, &provider)
            .await
        else {
            return fail("oauth client is not configured");
        };
        let redirect_uri = match signed_redirect {
            Some(uri) if !uri.is_empty() => uri,
            _ => match state.oauth.redirect_uri(&state, &ctx, &provider).await {
                Ok(uri) => uri,
                Err(_) => return fail("oauth redirect_uri is not configured"),
            },
        };
        let Ok(authorize_url) = provider_authorize_url(
            &state.oauth,
            &provider,
            &client_id,
            &redirect_uri,
            &raw_state,
        ) else {
            return fail("invalid authorize_url");
        };
        let secure = request_is_https(&headers, &redirect_uri);
        let mut resp = Redirect::temporary(&authorize_url).into_response();
        if let Ok(value) = axum::http::HeaderValue::from_str(&state_cookie(&raw_state, secure)) {
            resp.headers_mut()
                .insert(axum::http::header::SET_COOKIE, value);
        }
        resp
    }

    /// `DELETE /admin/v1/oauth/{service}` — disconnect: delete the
    /// stored token set and clear connection status.
    pub async fn disconnect(
        State(state): State<Arc<AppState>>,
        Extension(ctx): Extension<RequestContext>,
        Extension(caller_auth): Extension<crate::authn::CallerAuth>,
        headers: HeaderMap,
        axum::extract::Path(service_name): axum::extract::Path<String>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        let admin = crate::authz::require_admin(
            &state,
            &ctx,
            caller_auth,
            &headers,
            keyden_core::rbac::AdminPermission::ServicesWrite,
        )
        .await?;
        let service = oauth_service(&state, &ctx, &service_name)?;
        let secret_ref = service.secret_ref().clone();
        let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{}' not configured", secret_ref.backend),
            )
        })?;
        // Serialize with in-flight refreshes so a refresh cannot
        // re-store a token set after the delete.
        let refresh_lock = state.oauth.lock_for(&secret_ref.as_full()).await;
        let _refresh_guard = refresh_lock.lock().await;
        connector
            .delete(&ctx, &secret_ref)
            .await
            .map_err(|e| match e {
                ConnectorError::NotFound(m) => {
                    api_error(&ctx.request_id, StatusCode::NOT_FOUND, "NOT_FOUND", m)
                }
                other => api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("oauth disconnect failed: {other}"),
                ),
            })?;
        state
            .oauth
            .status
            .lock()
            .await
            .remove(&secret_ref.as_full());
        let mut ev = AuditEvent::new("oauth.disconnect");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.secret_ref = Some(secret_ref.as_full_with_version());
        admin.annotate_audit(&mut ev);
        crate::audit::record_audit(&state, ev).await;
        Ok(Json(json!({
            "object": "oauth_disconnect",
            "service": service_name,
            "disconnected": true,
        })))
    }

    /// `POST /admin/v1/oauth/{service}/refresh` — operator-triggered
    /// refresh (ops recovery, testing).
    pub async fn refresh_now(
        State(state): State<Arc<AppState>>,
        Extension(ctx): Extension<RequestContext>,
        Extension(caller_auth): Extension<crate::authn::CallerAuth>,
        headers: HeaderMap,
        axum::extract::Path(service_name): axum::extract::Path<String>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        crate::authz::require_admin(
            &state,
            &ctx,
            caller_auth,
            &headers,
            keyden_core::rbac::AdminPermission::ServicesWrite,
        )
        .await?;
        let service = oauth_service(&state, &ctx, &service_name)?;
        // Force refresh by expiring the stored set's usable window:
        // render_credential refreshes only when unusable, so do the
        // refresh path explicitly here.
        let provider = service.oauth_provider().cloned().ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_REQUEST,
                "VALIDATION",
                format!("service '{service_name}' is not an oauth service"),
            )
        })?;
        let secret_ref = service.secret_ref().clone();
        let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
            api_error(
                &ctx.request_id,
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
                format!("backend '{}' not configured", secret_ref.backend),
            )
        })?;
        let lock = state.oauth.lock_for(&secret_ref.as_full()).await;
        let _guard = lock.lock().await;
        // Re-read inside the lock: a concurrent /p refresh may already
        // have spent a rotating refresh token.
        let fetched = connector.fetch(&ctx, &secret_ref).await.map_err(|e| {
            api_error(
                &ctx.request_id,
                StatusCode::BAD_GATEWAY,
                "BACKEND_ERROR",
                format!("oauth token fetch failed: {e}"),
            )
        })?;
        let current = TokenSet::parse(&fetched)
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
        if current.needs_reconnect {
            return Err(api_error(
                &ctx.request_id,
                StatusCode::UNAUTHORIZED,
                "OAUTH_RECONNECT",
                "oauth connection needs reconnect",
            ));
        }
        let refreshed = match state
            .oauth
            .refresh_locked(&state, &ctx, service.secret_ref(), &provider, &current)
            .await
        {
            Ok(set) => set,
            Err(e) => {
                let mut ev = AuditEvent::new("oauth.refresh_failed");
                ev.request_id = Some(ctx.request_id.clone());
                ev.principal_id = Some(ctx.principal.id.clone());
                ev.secret_ref = Some(secret_ref.as_full_with_version());
                ev.extra.insert("provider".into(), provider.name.clone());
                ev.extra.insert("manual".into(), "true".into());
                crate::audit::record_audit(&state, ev).await;
                return Err(e);
            }
        };
        let json = refreshed
            .to_json()
            .map_err(|e| api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e))?;
        connector
            .store(&ctx, &secret_ref, &SecretValue::new_str(json))
            .await
            .map_err(|e| {
                api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("oauth token store failed: {e}"),
                )
            })?;
        let mut ev = AuditEvent::new("oauth.refresh");
        ev.request_id = Some(ctx.request_id.clone());
        ev.principal_id = Some(ctx.principal.id.clone());
        ev.secret_ref = Some(secret_ref.as_full_with_version());
        ev.extra.insert("provider".into(), provider.name.clone());
        ev.extra.insert("manual".into(), "true".into());
        crate::audit::record_audit(&state, ev).await;
        Ok(Json(json!({
            "object": "oauth_refresh",
            "service": service_name,
            "refreshed": true,
            "expires_at": refreshed.expires_at,
        })))
    }

    /// `GET /oauth/callback?code&state` — public provider redirect.
    /// Authenticated solely by the HMAC-signed, expiring state.
    /// Thin wrapper: the body lives in `callback_inner` so the handler
    /// future stays small (rustc incremental ICE workaround).
    pub async fn callback(
        State(state): State<Arc<AppState>>,
        Query(params): Query<CallbackParams>,
        headers: HeaderMap,
    ) -> Response {
        Self::callback_inner(state, params, headers).await
    }

    async fn callback_inner(
        state: Arc<AppState>,
        params: CallbackParams,
        headers: HeaderMap,
    ) -> Response {
        let fail = |reason: &str| {
            html_page(
                StatusCode::BAD_REQUEST,
                "OAuth connection failed",
                &format!(
                    "Keyden could not complete the OAuth flow: {}. You can close this window and retry from the console.",
                    html_escape(reason)
                ),
                Some((false, "")),
            )
        };
        if let Some(err) = &params.error {
            return fail(&format!("provider returned error '{err}'"));
        }
        let (Some(code), Some(raw_state)) = (params.code, params.state) else {
            return fail("missing code or state");
        };
        let Some(payload) = state.oauth.verify_state(&raw_state) else {
            return fail("invalid or expired state");
        };
        let cookie_state = cookie_value(&headers, STATE_COOKIE);
        if cookie_state
            .as_deref()
            .is_none_or(|got| !crate::authz::ct_eq(got.as_bytes(), raw_state.as_bytes()))
        {
            return fail("missing or mismatched oauth state cookie");
        }
        let service_name = payload
            .get("service")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let signed_provider = payload
            .get("provider")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let signed_redirect = payload
            .get("redirect_uri")
            .and_then(Value::as_str)
            .map(str::to_string);
        let actor = payload
            .get("principal")
            .and_then(Value::as_str)
            .unwrap_or("oauth-callback")
            .to_string();

        // Extract only what the flow needs — never hold `Arc<Service>`
        // inside this future.
        let found = {
            let registry = state.services.read().unwrap();
            registry
                .service(&service_name)
                .map(|s| (s.secret_ref().clone(), s.oauth_provider().cloned()))
        };
        let Some((secret_ref, provider)) = found else {
            return fail("unknown service in state");
        };
        let Some(provider) = provider else {
            return fail("service is not an oauth service");
        };
        if signed_provider != provider.name {
            return fail("state provider does not match this service");
        }

        // Callback has no admin session. The operator who started
        // authorize is in the signed state (OneCLI posture).
        let ctx = RequestContext {
            request_id: uuid::Uuid::now_v7().to_string(),
            principal: keyden_types::Principal {
                id: actor,
                principal_type: keyden_types::PrincipalType::Human,
                attributes: BTreeMap::new(),
            },
            source_ip: None,
            timestamp: SystemTime::now(),
        };

        let code_verifier = if provider.pkce {
            Some(state.oauth.pkce_verifier(&raw_state))
        } else {
            None
        };

        match state
            .oauth
            .exchange_code(
                &state,
                &ctx,
                &provider,
                &code,
                code_verifier.as_deref(),
                signed_redirect.as_deref(),
            )
            .await
        {
            Ok(set) => {
                // Serialize with in-flight refreshes: whoever stores
                // last must be this fresh connect, never a stale
                // refresh of the previous token set.
                let refresh_lock = state.oauth.lock_for(&secret_ref.as_full()).await;
                let _refresh_guard = refresh_lock.lock().await;
                let store_result = async {
                    let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
                        api_error(
                            &ctx.request_id,
                            StatusCode::NOT_FOUND,
                            "NOT_FOUND",
                            format!("backend '{}' not configured", secret_ref.backend),
                        )
                    })?;
                    let json = set.to_json().map_err(|e| {
                        api_error(&ctx.request_id, StatusCode::BAD_GATEWAY, "BACKEND_ERROR", e)
                    })?;
                    connector
                        .store(&ctx, &secret_ref, &SecretValue::new_str(json))
                        .await
                        .map_err(|e| {
                            api_error(
                                &ctx.request_id,
                                StatusCode::BAD_GATEWAY,
                                "BACKEND_ERROR",
                                format!("oauth token store failed: {e}"),
                            )
                        })
                }
                .await;
                match store_result {
                    Ok(()) => {
                        let mut ev = AuditEvent::new("oauth.connect");
                        ev.request_id = Some(ctx.request_id.clone());
                        ev.principal_id = Some(ctx.principal.id.clone());
                        ev.secret_ref = Some(secret_ref.as_full_with_version());
                        ev.extra.insert("provider".into(), provider.name.clone());
                        ev.extra.insert("service".into(), service_name.clone());
                        crate::audit::record_audit(&state, ev).await;
                        let mut resp_headers = HeaderMap::new();
                        if let Ok(value) = axum::http::HeaderValue::from_str(&clear_state_cookie())
                        {
                            resp_headers.insert(axum::http::header::SET_COOKIE, value);
                        }
                        state.oauth.status.lock().await.insert(
                            secret_ref.as_full(),
                            ConnectionStatus {
                                needs_reconnect: false,
                                expires_at: set.expires_at,
                                last_refresh_at: Some(now_secs()),
                                last_error: None,
                            },
                        );
                        let mut resp = html_page(
                            StatusCode::OK,
                            "OAuth connected",
                            &format!(
                                "<strong>{}</strong> ({}) is connected. You can close this window and return to the Keyden console.",
                                html_escape(&service_name),
                                html_escape(&provider.name)
                            ),
                            Some((true, &service_name)),
                        );
                        resp.headers_mut().extend(resp_headers);
                        resp
                    }
                    Err(e) => {
                        let mut ev = AuditEvent::new("oauth.connect_failed");
                        ev.request_id = Some(ctx.request_id.clone());
                        ev.secret_ref = Some(secret_ref.as_full_with_version());
                        ev.extra.insert("provider".into(), provider.name.clone());
                        ev.extra.insert("service".into(), service_name.clone());
                        ev.principal_id = Some(ctx.principal.id.clone());
                        ev.extra.insert("error".into(), e.message.clone());
                        crate::audit::record_audit(&state, ev).await;
                        html_page(
                            StatusCode::BAD_REQUEST,
                            "OAuth connection failed",
                            "Keyden could not complete the OAuth flow: token storage failed. You can close this window and retry from the console.",
                            Some((false, &service_name)),
                        )
                    }
                }
            }
            Err(e) => {
                let mut ev = AuditEvent::new("oauth.connect_failed");
                ev.request_id = Some(ctx.request_id.clone());
                ev.secret_ref = Some(secret_ref.as_full_with_version());
                ev.extra.insert("provider".into(), provider.name.clone());
                ev.extra.insert("service".into(), service_name.clone());
                ev.principal_id = Some(ctx.principal.id.clone());
                ev.extra.insert("error".into(), e.message.clone());
                crate::audit::record_audit(&state, ev).await;
                fail("token exchange failed")
            }
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct CallbackParams {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct StartParams {
    state: Option<String>,
}

fn provider_authorize_url(
    broker: &OAuthBroker,
    provider: &OAuthProviderConfig,
    client_id: &str,
    redirect_uri: &str,
    signed_state: &str,
) -> Result<String, String> {
    let mut url = reqwest::Url::parse(&provider.authorize_url)
        .map_err(|e| format!("invalid authorize_url: {e}"))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("response_type", "code");
        qp.append_pair("client_id", client_id);
        qp.append_pair("redirect_uri", redirect_uri);
        qp.append_pair("state", signed_state);
        if !provider.scopes.is_empty() {
            qp.append_pair("scope", &provider.scopes.join(&provider.scope_separator));
        }
        if provider.pkce {
            let verifier = broker.pkce_verifier(signed_state);
            qp.append_pair("code_challenge", &OAuthBroker::pkce_challenge(&verifier));
            qp.append_pair("code_challenge_method", "S256");
        }
        for (k, v) in &provider.extra_auth_params {
            qp.append_pair(k, v);
        }
    }
    Ok(url.to_string())
}

fn start_url_for(headers: &HeaderMap, redirect_uri: &str, signed_state: &str) -> String {
    let origin = request_origin(headers).unwrap_or_else(|| {
        reqwest::Url::parse(redirect_uri)
            .ok()
            .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or("localhost")))
            .unwrap_or_else(|| "http://localhost".into())
    });
    format!("{origin}/oauth/start?state={}", url_encode(signed_state))
}

fn request_origin(headers: &HeaderMap) -> Option<String> {
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())?;
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("http");
    Some(format!("{proto}://{host}"))
}

fn request_is_https(headers: &HeaderMap, redirect_uri: &str) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|p| p.eq_ignore_ascii_case("https"))
        || redirect_uri.starts_with("https://")
}

fn state_cookie(state: &str, secure: bool) -> String {
    let mut cookie = format!(
        "{STATE_COOKIE}={state}; Path=/oauth; HttpOnly; SameSite=Lax; Max-Age={STATE_TTL_SECS}"
    );
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn clear_state_cookie() -> String {
    format!("{STATE_COOKIE}=; Path=/oauth; HttpOnly; SameSite=Lax; Max-Age=0")
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(axum::http::header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        if let Some(value) = part.strip_prefix(&format!("{name}=")) {
            return Some(value.to_string());
        }
    }
    None
}

fn oauth_service(
    state: &AppState,
    ctx: &RequestContext,
    name: &str,
) -> Result<Arc<Service>, ApiError> {
    state.services.read().unwrap().service(name).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("unknown service '{name}'"),
        )
    })
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn html_page(
    status: StatusCode,
    title: &str,
    body_html: &str,
    result: Option<(bool, &str)>,
) -> Response {
    let script = match result {
        Some((ok, service)) => format!(
            "<script>(function(){{var p={{type:'keyden-oauth',ok:{ok},service:{}}};\
             try{{if(window.opener)window.opener.postMessage(p,window.location.origin);}}catch(e){{}}\
             if(window.opener)setTimeout(function(){{window.close();}},400);}})();</script>",
            serde_json::to_string(service).unwrap_or_else(|_| "\"\"".into())
        ),
        None => String::new(),
    };
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title>\
         <style>body{{font-family:system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#222}}\
         code{{background:#f4f4f4;padding:.1rem .3rem;border-radius:4px}}</style></head>\
         <body><h2>{title}</h2><p>{body_html}</p><p><a href=\"/ui/\">Return to Keyden console</a></p>{script}</body></html>"
    );
    (status, Html(html)).into_response()
}
