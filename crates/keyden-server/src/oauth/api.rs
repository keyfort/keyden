//! Operator endpoints and the browser consent flow.

use super::*;
use crate::authz::{perm, Admin};
use axum::{
    extract::{Query, State},
    response::{Html, IntoResponse, Redirect, Response},
    Json,
};
use std::time::SystemTime;

/// A callback whose signed state and cookie have been checked.
struct Consent {
    code: String,
    raw_state: String,
    service_name: String,
    secret_ref: SecretRef,
    provider: Arc<OAuthProviderConfig>,
    redirect_uri: Option<String>,
    actor: String,
}

/// Accept a callback only if this broker started it, in this browser, for
/// a service that still uses the same provider.
fn verify_callback(
    state: &AppState,
    params: CallbackParams,
    headers: &HeaderMap,
) -> Result<Consent, String> {
    if let Some(e) = params.error {
        return Err(format!("provider returned error '{e}'"));
    }
    let (Some(code), Some(raw_state)) = (params.code, params.state) else {
        return Err("missing code or state".into());
    };
    let payload = state
        .oauth
        .verify_state(&raw_state)
        .ok_or("invalid or expired state")?;
    let same_browser = cookie_value(headers, STATE_COOKIE)
        .is_some_and(|got| crate::authz::ct_eq(got.as_bytes(), raw_state.as_bytes()));
    if !same_browser {
        return Err("missing or mismatched oauth state cookie".into());
    }
    let field = |name: &str| payload[name].as_str().map(str::to_string);
    let service_name = field("service").unwrap_or_default();
    let (secret_ref, provider) = {
        let services = state.services.read().unwrap();
        let service = services
            .service(&service_name)
            .ok_or("unknown service in state")?;
        let provider = service
            .oauth_provider()
            .ok_or("service is not an oauth service")?;
        (service.secret_ref().clone(), Arc::clone(provider))
    };
    if field("provider").as_deref() != Some(provider.name.as_str()) {
        return Err("state provider does not match this service".into());
    }
    Ok(Consent {
        code,
        raw_state,
        service_name,
        secret_ref,
        provider,
        redirect_uri: field("redirect_uri"),
        actor: field("principal").unwrap_or_else(|| "oauth-callback".into()),
    })
}

/// Trade the code for tokens and store them. An error comes with what the
/// person at the browser may see.
async fn connect(
    state: &AppState,
    ctx: &RequestContext,
    consent: &Consent,
) -> Result<(), (&'static str, ApiError)> {
    let verifier = consent
        .provider
        .pkce
        .then(|| state.oauth.pkce_verifier(&consent.raw_state));
    let set = state
        .oauth
        .exchange_code(
            state,
            ctx,
            &consent.provider,
            &consent.code,
            verifier.as_deref(),
            consent.redirect_uri.as_deref(),
        )
        .await
        .map_err(|e| ("token exchange failed", e))?;

    // A refresh of the old tokens may be running. This must be stored last.
    let key = consent.secret_ref.as_full();
    let lock = state.oauth.lock_for(&key).await;
    let _guard = lock.lock().await;
    store_tokens(state, ctx, &consent.secret_ref, &set)
        .await
        .map_err(|e| ("token storage failed", e))?;
    state.oauth.status.lock().await.insert(
        key,
        ConnectionStatus {
            needs_reconnect: false,
            expires_at: set.expires_at,
            last_refresh_at: Some(now_secs()),
            last_error: None,
        },
    );
    Ok(())
}

async fn store_tokens(
    state: &AppState,
    ctx: &RequestContext,
    secret_ref: &SecretRef,
    set: &TokenSet,
) -> Result<(), ApiError> {
    let id = &ctx.request_id;
    let backend = &secret_ref.backend;
    let connector = state
        .connectors
        .get(backend)
        .ok_or_else(|| not_found(id, format!("backend '{backend}' not configured")))?;
    let json = set.to_json().map_err(|e| backend_failed(id, e))?;
    connector
        .store(ctx, secret_ref, &SecretValue::new_str(json))
        .await
        .map_err(|e| backend_failed(id, format!("oauth token store failed: {e}")))
}

fn callback_failed(reason: &str, service: &str) -> Response {
    html_page(
        StatusCode::BAD_REQUEST,
        "OAuth connection failed",
        &format!(
            "Keyden could not complete the OAuth flow: {}. You can close this window and retry from the console.",
            html_escape(reason)
        ),
        Some((false, service)),
    )
}

impl OAuthBroker {
    /// `GET /admin/v1/oauth/providers` — configured providers without secrets.
    pub async fn list_providers(
        Admin { state, ctx, .. }: Admin<perm::ServicesRead>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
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
        Admin { state, ctx, .. }: Admin<perm::ServicesRead>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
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
        Admin { state, ctx, .. }: Admin<perm::ServicesWrite>,
        headers: HeaderMap,
        axum::extract::Path(service_name): axum::extract::Path<String>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        let service = oauth_service(&state, &ctx, &service_name)?;
        let provider = service.oauth_provider().cloned().ok_or_else(|| {
            invalid(
                &ctx.request_id,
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
            internal(
                &ctx.request_id,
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
        Admin {
            state,
            ctx,
            grant: admin,
            ..
        }: Admin<perm::ServicesWrite>,
        axum::extract::Path(service_name): axum::extract::Path<String>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        let service = oauth_service(&state, &ctx, &service_name)?;
        let secret_ref = service.secret_ref().clone();
        let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
            not_found(
                &ctx.request_id,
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
                ConnectorError::NotFound(m) => not_found(&ctx.request_id, m),
                other => {
                    backend_failed(&ctx.request_id, format!("oauth disconnect failed: {other}"))
                }
            })?;
        state
            .oauth
            .status
            .lock()
            .await
            .remove(&secret_ref.as_full());
        let mut ev = admin.event(&ctx, "oauth.disconnect");
        ev.secret_ref = Some(secret_ref.as_full_with_version());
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
        Admin { state, ctx, .. }: Admin<perm::ServicesWrite>,
        axum::extract::Path(service_name): axum::extract::Path<String>,
    ) -> Result<Json<serde_json::Value>, ApiError> {
        let service = oauth_service(&state, &ctx, &service_name)?;
        // Force refresh by expiring the stored set's usable window:
        // render_credential refreshes only when unusable, so do the
        // refresh path explicitly here.
        let provider = service.oauth_provider().cloned().ok_or_else(|| {
            invalid(
                &ctx.request_id,
                format!("service '{service_name}' is not an oauth service"),
            )
        })?;
        let secret_ref = service.secret_ref().clone();
        let connector = state.connectors.get(&secret_ref.backend).ok_or_else(|| {
            not_found(
                &ctx.request_id,
                format!("backend '{}' not configured", secret_ref.backend),
            )
        })?;
        let lock = state.oauth.lock_for(&secret_ref.as_full()).await;
        let _guard = lock.lock().await;
        // Re-read inside the lock: a concurrent /p refresh may already
        // have spent a rotating refresh token.
        let fetched = connector.fetch(&ctx, &secret_ref).await.map_err(|e| {
            backend_failed(&ctx.request_id, format!("oauth token fetch failed: {e}"))
        })?;
        let current = TokenSet::parse(&fetched).map_err(|e| backend_failed(&ctx.request_id, e))?;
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
                let mut ev = AuditEvent::by(&ctx, "oauth.refresh_failed");
                ev.secret_ref = Some(secret_ref.as_full_with_version());
                ev.set("provider", provider.name.clone());
                ev.set("manual", "true");
                crate::audit::record_audit(&state, ev).await;
                return Err(e);
            }
        };
        let json = refreshed
            .to_json()
            .map_err(|e| backend_failed(&ctx.request_id, e))?;
        connector
            .store(&ctx, &secret_ref, &SecretValue::new_str(json))
            .await
            .map_err(|e| {
                backend_failed(&ctx.request_id, format!("oauth token store failed: {e}"))
            })?;
        let mut ev = AuditEvent::by(&ctx, "oauth.refresh");
        ev.secret_ref = Some(secret_ref.as_full_with_version());
        ev.set("provider", provider.name.clone());
        ev.set("manual", "true");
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

    /// Finish a sign-in that `authorize` started.
    async fn callback_inner(
        state: Arc<AppState>,
        params: CallbackParams,
        headers: HeaderMap,
    ) -> Response {
        let consent = match verify_callback(&state, params, &headers) {
            Ok(consent) => consent,
            Err(reason) => return callback_failed(&reason, ""),
        };
        let (service, provider) = (&consent.service_name, &consent.provider.name);
        // There is no operator session here. Whoever started this is named
        // in the signed state.
        let ctx = RequestContext {
            request_id: uuid::Uuid::now_v7().to_string(),
            principal: keyden_types::Principal {
                id: consent.actor.clone(),
                principal_type: keyden_types::PrincipalType::Human,
                attributes: BTreeMap::new(),
            },
            source_ip: None,
            timestamp: SystemTime::now(),
        };
        let record = |event: &str, error: Option<&str>| {
            let mut ev = AuditEvent::by(&ctx, event);
            ev.secret_ref = Some(consent.secret_ref.as_full_with_version());
            ev.set("provider", provider).set("service", service);
            if let Some(error) = error {
                ev.set("error", error);
            }
            ev
        };

        if let Err((reason, e)) = connect(&state, &ctx, &consent).await {
            let ev = record("oauth.connect_failed", Some(&e.message));
            crate::audit::record_audit(&state, ev).await;
            return callback_failed(reason, service);
        }
        crate::audit::record_audit(&state, record("oauth.connect", None)).await;

        let mut resp = html_page(
            StatusCode::OK,
            "OAuth connected",
            &format!(
                "<strong>{}</strong> ({}) is connected. You can close this window and return to the Keyden console.",
                html_escape(service),
                html_escape(provider)
            ),
            Some((true, service)),
        );
        if let Ok(value) = axum::http::HeaderValue::from_str(&clear_state_cookie()) {
            resp.headers_mut()
                .insert(axum::http::header::SET_COOKIE, value);
        }
        resp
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
    state
        .services
        .read()
        .unwrap()
        .service(name)
        .ok_or_else(|| not_found(&ctx.request_id, format!("unknown service '{name}'")))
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
