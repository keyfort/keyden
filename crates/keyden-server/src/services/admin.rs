//! Admin API for services: list, add, remove, set key, reload.

use crate::error::{api_error, ApiError};
use crate::services::registry::{Service, ServiceRegistry};
use crate::state::AppState;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Extension, Json,
};
use keyden_connectors::{Connector, ConnectorError};
use keyden_core::{audit::AuditEvent, home, rbac::AdminPermission, starter_policy};
use keyden_types::{RequestContext, SecretRef, SecretValue};
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug, Default, Deserialize)]
pub struct ListServicesQuery {
    /// Also check that each key can be read from its backend.
    #[serde(default)]
    verify: bool,
}

/// `GET /admin/v1/services/catalog`: apps that need no upstream or header.
pub async fn admin_service_catalog(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::ServicesRead,
    )
    .await?;
    let data: Vec<_> = crate::app_catalog::APPS
        .iter()
        .map(|app| {
            json!({
                "object": "catalog_app",
                "id": app.id,
                "upstream": app.upstream,
                "oauth": app.auth == crate::app_catalog::CatalogAuth::Oauth,
            })
        })
        .collect();
    Ok(Json(json!({ "object": "list", "data": data })))
}

/// `GET /admin/v1/services` — list configured `/p/{service}` aliases.
pub async fn admin_list_services(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    axum::extract::Query(query): axum::extract::Query<ListServicesQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::ServicesRead,
    )
    .await?;
    let mut data = state.services.read().unwrap().describe();
    if query.verify {
        for row in &mut data {
            let service = row["name"]
                .as_str()
                .and_then(|n| state.services.read().unwrap().service(n));
            if let Some(service) = service {
                row["secret"] = secret_status(&state, &ctx, &service).await.into();
            }
        }
    }
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "has_more": false,
    })))
}

/// `POST /admin/v1/services/reload` — re-read `KEYDEN_SERVICES_FILE`
/// and atomically swap the registry (hot-reload, no restart).
pub async fn admin_reload_services(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin_grant = crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        keyden_core::rbac::AdminPermission::ServicesWrite,
    )
    .await?;
    let path = state.config.services_file.clone().ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            "KEYDEN_SERVICES_FILE is not configured",
        )
    })?;
    let registry = ServiceRegistry::load(
        Some(&path),
        state.config.egress_policy(),
        state.config.proxy_timeout,
    )
    .map_err(|e| {
        api_error(
            &ctx.request_id,
            StatusCode::BAD_REQUEST,
            "VALIDATION",
            format!("services reload failed: {e}"),
        )
    })?;
    let names = registry
        .names()
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();
    *state.services.write().unwrap() = registry;
    // Reset TOFU schema pins on reload so updated service definitions start fresh.
    {
        let mut pins = state.mcp.pins.lock().unwrap();
        for n in &names {
            pins.clear_service(n);
        }
    }
    let mut ev = AuditEvent::new("services.reload");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("count".into(), names.len().to_string());
    admin_grant.annotate_audit(&mut ev);
    crate::audit::record_audit(&state, ev).await;
    Ok(Json(json!({
        "object": "service_reload",
        "services": names,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateServiceRequest {
    /// Built-in catalog id (`github`, `notion`, `stripe`, …).
    #[serde(default)]
    pub catalog_id: Option<String>,
    /// Service alias. Defaults to the catalog id, or `{id}-oauth` when
    /// that alias is already used by a different credential type.
    #[serde(default)]
    pub name: Option<String>,
    /// Backend path that will hold the API key or OAuth token set.
    /// Optional when `secret_value` is given and the OS keychain is
    /// available: the key then goes to `keychain/{name}`.
    #[serde(default)]
    pub secret_ref: Option<String>,
    /// The key itself. Write-only: it goes to the secret backend and no
    /// endpoint returns it.
    #[serde(default)]
    pub secret_value: Option<SecretInput>,
    /// Required for a custom API-key service.
    #[serde(default)]
    pub upstream: Option<String>,
    /// Header name for a custom API-key service. Default `Authorization`.
    #[serde(default)]
    pub header_name: Option<String>,
    /// Header value with `{secret}` in it. Default `Bearer {secret}` for
    /// `Authorization` and `{secret}` for any other header.
    #[serde(default)]
    pub header_template: Option<String>,
    /// Allow an upstream on a private or loopback address.
    #[serde(default)]
    pub allow_private_ip: bool,
    /// Use a catalog app with a key even though it supports OAuth.
    #[serde(default)]
    pub use_key: bool,
    /// Also write the starter policy, so agents can use the service.
    #[serde(default)]
    pub starter_policy: bool,
    /// Report what would be written without writing it.
    #[serde(default)]
    pub dry_run: bool,
}

/// A secret in a request body. `Debug` never prints it.
#[derive(Debug, Clone)]
pub struct SecretInput(pub SecretValue);

impl<'de> Deserialize<'de> for SecretInput {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(serde::de::Error::custom("the key is empty"));
        }
        Ok(Self(SecretValue::new_str(trimmed)))
    }
}

pub(crate) fn valid_service_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(crate) fn yaml_mapping_mut(
    doc: &mut serde_yaml::Value,
) -> Result<&mut serde_yaml::Mapping, String> {
    if doc.is_null() {
        *doc = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
    }
    doc.as_mapping_mut()
        .ok_or_else(|| "services file must be a YAML mapping".to_string())
}

pub(crate) fn yaml_seq_mut<'a>(
    map: &'a mut serde_yaml::Mapping,
    key: &str,
) -> Result<&'a mut Vec<serde_yaml::Value>, String> {
    let key = serde_yaml::Value::String(key.to_string());
    if !map.contains_key(&key) {
        map.insert(key.clone(), serde_yaml::Value::Sequence(Vec::new()));
    }
    map.get_mut(&key)
        .and_then(serde_yaml::Value::as_sequence_mut)
        .ok_or_else(|| format!("services file '{key:?}' must be a list"))
}

pub(crate) fn yaml_has_named(seq: &[serde_yaml::Value], name: &str) -> bool {
    seq.iter().any(|item| {
        item.get("name")
            .and_then(serde_yaml::Value::as_str)
            .is_some_and(|n| n == name)
    })
}

pub(crate) fn catalog_provider_value(
    app: &crate::app_catalog::CatalogApp,
    redirect_uri: &str,
) -> Result<serde_yaml::Value, String> {
    let oauth = app
        .oauth
        .ok_or_else(|| format!("catalog app '{}' is not OAuth", app.id))?;
    let mut extra = serde_yaml::Mapping::new();
    for (k, v) in oauth.extra_auth_params {
        extra.insert(
            serde_yaml::Value::String((*k).to_string()),
            serde_yaml::Value::String((*v).to_string()),
        );
    }
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), app.id.into());
    map.insert("authorize_url".into(), oauth.authorize_url.into());
    map.insert("token_url".into(), oauth.token_url.into());
    map.insert(
        "client_id".into(),
        format!("env:{}", oauth.client_id_env).into(),
    );
    map.insert(
        "client_secret".into(),
        format!("env:{}", oauth.client_secret_env).into(),
    );
    map.insert("redirect_uri".into(), redirect_uri.into());
    map.insert(
        "scopes".into(),
        serde_yaml::Value::Sequence(
            oauth
                .scopes
                .iter()
                .map(|s| serde_yaml::Value::String((*s).to_string()))
                .collect(),
        ),
    );
    map.insert("scope_separator".into(), oauth.scope_separator.into());
    map.insert("token_auth".into(), oauth.token_auth.into());
    map.insert("token_format".into(), oauth.token_format.into());
    map.insert("pkce".into(), oauth.pkce.into());
    if let Some(url) = oauth.account_url {
        map.insert("account_url".into(), url.into());
    }
    if !extra.is_empty() {
        map.insert(
            "extra_auth_params".into(),
            serde_yaml::Value::Mapping(extra),
        );
    }
    Ok(serde_yaml::Value::Mapping(map))
}

pub(crate) fn catalog_service_value(
    app: &crate::app_catalog::CatalogApp,
    name: &str,
    secret_ref: &str,
    use_key: bool,
) -> serde_yaml::Value {
    let mut cred = serde_yaml::Mapping::new();
    match app.auth {
        crate::app_catalog::CatalogAuth::Oauth if !use_key => {
            cred.insert("type".into(), "oauth".into());
            cred.insert("provider".into(), app.id.into());
        }
        _ => {
            cred.insert("type".into(), "header".into());
            cred.insert("name".into(), app.header.0.into());
            cred.insert("template".into(), app.header.1.into());
        }
    }
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("upstream".into(), app.upstream.into());
    map.insert("secret_ref".into(), secret_ref.into());
    map.insert("credential".into(), serde_yaml::Value::Mapping(cred));
    if !app.extra_headers.is_empty() {
        let mut headers = serde_yaml::Mapping::new();
        for (k, v) in app.extra_headers {
            headers.insert((*k).into(), (*v).into());
        }
        map.insert("extra_headers".into(), serde_yaml::Value::Mapping(headers));
    }
    serde_yaml::Value::Mapping(map)
}

pub(crate) fn custom_api_key_service_value(
    name: &str,
    upstream: &str,
    secret_ref: &str,
    req: &CreateServiceRequest,
) -> Result<serde_yaml::Value, String> {
    let text = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let header = text(&req.header_name).unwrap_or_else(|| "Authorization".into());
    let template = text(&req.header_template).unwrap_or_else(|| {
        if header.eq_ignore_ascii_case("authorization") {
            "Bearer {secret}".into()
        } else {
            "{secret}".into()
        }
    });
    if !template.contains("{secret}") {
        return Err("header_template must contain {secret}".into());
    }
    let mut cred = serde_yaml::Mapping::new();
    cred.insert("type".into(), "header".into());
    cred.insert("name".into(), header.into());
    cred.insert("template".into(), template.into());
    let mut map = serde_yaml::Mapping::new();
    map.insert("name".into(), name.into());
    map.insert("upstream".into(), upstream.into());
    map.insert("secret_ref".into(), secret_ref.into());
    map.insert("credential".into(), serde_yaml::Value::Mapping(cred));
    if req.allow_private_ip {
        map.insert("allow_private_ip".into(), true.into());
    }
    Ok(serde_yaml::Value::Mapping(map))
}

pub(crate) fn default_oauth_redirect(bind: std::net::SocketAddr) -> String {
    std::env::var("KEYDEN_OAUTH_REDIRECT_URI")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("http://{bind}/oauth/callback"))
}

pub(crate) fn apply_create_to_yaml(
    text: &str,
    req: &CreateServiceRequest,
    redirect_uri: &str,
    existing_names: &[String],
) -> Result<(String, String), String> {
    let mut doc: serde_yaml::Value = if text.trim().is_empty() {
        serde_yaml::Value::Mapping(serde_yaml::Mapping::new())
    } else {
        serde_yaml::from_str(text).map_err(|e| format!("invalid YAML: {e}"))?
    };
    let map = yaml_mapping_mut(&mut doc)?;

    let catalog = req
        .catalog_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|id| crate::app_catalog::find(id).ok_or_else(|| format!("unknown catalog app '{id}'")))
        .transpose()?;

    let name = req
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            let Some(app) = catalog else {
                return String::new();
            };
            if existing_names.iter().any(|n| n == app.id) && !req.use_key {
                format!("{}-oauth", app.id)
            } else {
                app.id.to_string()
            }
        });
    if !valid_service_name(&name) {
        return Err("service name must match [a-zA-Z0-9._-]".into());
    }
    if matches!(name.as_str(), "catalog" | "reload") {
        return Err(format!("'{name}' is reserved; pick another name"));
    }
    if existing_names.iter().any(|n| n == &name) {
        return Err(format!("service '{name}' already exists"));
    }
    let secret_ref = match req.secret_ref.as_deref().map(str::trim) {
        Some(r) if !r.is_empty() => r.to_string(),
        _ => format!("keychain/{name}"),
    };
    let secret_ref = secret_ref.as_str();
    SecretRef::parse(secret_ref).map_err(|e| format!("invalid secret_ref: {e}"))?;

    if let Some(app) = catalog {
        if app.auth == crate::app_catalog::CatalogAuth::Oauth && !req.use_key {
            let providers = yaml_seq_mut(map, "oauth_providers")?;
            if !yaml_has_named(providers, app.id) {
                providers.push(catalog_provider_value(app, redirect_uri)?);
            }
        }
        yaml_seq_mut(map, "services")?.push(catalog_service_value(
            app,
            &name,
            secret_ref,
            req.use_key,
        ));
    } else {
        let upstream = req
            .upstream
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "upstream is required for a custom API key service".to_string())?;
        yaml_seq_mut(map, "services")?.push(custom_api_key_service_value(
            &name, upstream, secret_ref, req,
        )?);
    }

    let rendered = serde_yaml::to_string(&doc).map_err(|e| format!("cannot write YAML: {e}"))?;
    Ok((name, rendered))
}

/// Serializes changes to the services file and the policy directory.
/// tokio Mutex so the guard is Send across the handler's awaits.
pub(crate) static CONFIG_WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn invalid(ctx: &RequestContext, message: impl Into<String>) -> ApiError {
    api_error(
        &ctx.request_id,
        StatusCode::BAD_REQUEST,
        "VALIDATION",
        message,
    )
}

fn internal(ctx: &RequestContext, message: impl Into<String>) -> ApiError {
    api_error(
        &ctx.request_id,
        StatusCode::INTERNAL_SERVER_ERROR,
        "INTERNAL",
        message,
    )
}

fn services_path(state: &AppState, ctx: &RequestContext) -> Result<PathBuf, ApiError> {
    state.config.services_file.clone().ok_or_else(|| {
        invalid(
            ctx,
            "this broker has no services file; run `keyden init` or set KEYDEN_SERVICES_FILE",
        )
    })
}

fn read_services(path: &Path, ctx: &RequestContext) -> Result<String, ApiError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(invalid(ctx, format!("cannot read {}: {e}", path.display()))),
    }
}

fn parse_registry(
    state: &AppState,
    ctx: &RequestContext,
    yaml: &str,
) -> Result<ServiceRegistry, ApiError> {
    ServiceRegistry::from_yaml_with(
        yaml,
        state.config.egress_policy(),
        state.config.proxy_timeout,
    )
    .map_err(|e| invalid(ctx, format!("services update failed: {e}")))
}

/// Swap in a registry and forget MCP schema pins, which belong to the
/// previous definitions.
fn install_registry(state: &AppState, registry: ServiceRegistry) {
    let names: Vec<String> = registry.names().iter().map(|s| s.to_string()).collect();
    *state.services.write().unwrap() = registry;
    let mut pins = state.mcp.pins.lock().unwrap();
    for n in &names {
        pins.clear_service(n);
    }
}

/// Whether a service's key is in its backend. The value is discarded.
async fn secret_status(state: &AppState, ctx: &RequestContext, service: &Service) -> &'static str {
    let r = service.secret_ref();
    let Some(backend) = state.connectors.get(&r.backend) else {
        return "unverified";
    };
    // A status check must not hang a page on a slow or locked backend.
    match tokio::time::timeout(std::time::Duration::from_secs(5), backend.fetch(ctx, r)).await {
        Ok(Ok(_)) => "found",
        Ok(Err(ConnectorError::NotFound(_))) if service.oauth_provider().is_some() => "connect",
        Ok(Err(ConnectorError::NotFound(_))) => "missing",
        _ => "unverified",
    }
}

/// A generated policy names the secret and is a glob, so only plain
/// characters are safe to write into it.
fn is_plain_ref(r: &SecretRef) -> bool {
    r.as_full()
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-/@:+=".contains(&b))
}

fn store_error(ctx: &RequestContext, r: &SecretRef, e: ConnectorError) -> ApiError {
    match e {
        ConnectorError::Unimplemented(_) => invalid(
            ctx,
            format!(
                "the {} backend is read-only here; store the key there yourself and pass its secret_ref",
                r.backend
            ),
        ),
        other => api_error(
            &ctx.request_id,
            StatusCode::BAD_GATEWAY,
            "BACKEND_ERROR",
            format!("could not store the key at {}: {other}", r.as_full()),
        ),
    }
}

fn connector<'a>(
    state: &'a AppState,
    ctx: &RequestContext,
    r: &SecretRef,
) -> Result<&'a dyn Connector, ApiError> {
    state.connectors.get(&r.backend).ok_or_else(|| {
        let available: Vec<&str> = state.connectors.iter().map(|c| c.name()).collect();
        invalid(
            ctx,
            format!(
                "secret backend '{}' is not configured; available: {}",
                r.backend,
                available.join(", ")
            ),
        )
    })
}

/// `POST /admin/v1/services`: add a catalog app or a custom API-key
/// service, optionally with its key and a starter policy. Everything is
/// validated before anything is written.
pub async fn admin_create_service(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    Json(req): Json<CreateServiceRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin_grant = crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::ServicesWrite,
    )
    .await?;
    if req.starter_policy {
        crate::approvals_api::require_admin(
            &state,
            &ctx,
            caller_auth,
            &headers,
            AdminPermission::PoliciesWrite,
        )
        .await?;
    }
    let path = services_path(&state, &ctx)?;
    let _write_guard = CONFIG_WRITE_LOCK.lock().await;
    let original = read_services(&path, &ctx)?;
    let existing: Vec<String> = {
        let services = state.services.read().unwrap();
        services.names().iter().map(|s| s.to_string()).collect()
    };
    let redirect = default_oauth_redirect(state.config.bind);
    let (name, rendered) = apply_create_to_yaml(&original, &req, &redirect, &existing)
        .map_err(|e| invalid(&ctx, e))?;
    let registry = parse_registry(&state, &ctx, &rendered)?;
    let service = registry
        .service(&name)
        .ok_or_else(|| internal(&ctx, "the new service did not load"))?;
    let secret_ref = service.secret_ref().clone();
    let backend = connector(&state, &ctx, &secret_ref)?;

    let policy = if req.starter_policy {
        if !is_plain_ref(&secret_ref) {
            return Err(invalid(
                &ctx,
                "secret_ref has characters a starter policy cannot use; add the service without one",
            ));
        }
        let file = starter_policy::file_name(&name);
        let content = service.starter_policy(&name);
        // An existing file holds someone's edits, so it wins.
        let kept = state.config.policy_dir.join(&file).exists();
        Some((file, content, kept))
    } else {
        None
    };
    let policy_json = policy.as_ref().map(|(file, content, kept)| {
        json!({
            "file": file,
            "content": content,
            "status": match (req.dry_run, kept) {
                (_, true) => "kept",
                (true, false) => "planned",
                (false, false) => "created",
            },
        })
    });
    let describe = |registry: &ServiceRegistry| {
        registry
            .describe()
            .into_iter()
            .find(|row| row["name"].as_str() == Some(name.as_str()))
    };
    if req.dry_run {
        return Ok(Json(json!({
            "object": "service_create",
            "dry_run": true,
            "service": describe(&registry),
            "policy": policy_json,
        })));
    }

    // Key first: if the backend refuses it, nothing else has changed.
    let secret_status = match &req.secret_value {
        Some(value) => {
            backend
                .store(&ctx, &secret_ref, &value.0)
                .await
                .map_err(|e| store_error(&ctx, &secret_ref, e))?;
            "stored"
        }
        None => secret_status(&state, &ctx, &service).await,
    };
    home::write_private_atomic(&path, rendered.as_bytes())
        .map_err(|e| internal(&ctx, format!("cannot write {}: {e}", path.display())))?;
    if let Some((file, content, false)) = &policy {
        if let Err(e) = crate::policy_files::save(&state, file, content) {
            // Leave no half-added service behind.
            let _ = home::write_private_atomic(&path, original.as_bytes());
            return Err(internal(&ctx, format!("cannot write the policy: {e}")));
        }
    }
    let created = describe(&registry);
    let names: Vec<String> = registry.names().iter().map(|s| s.to_string()).collect();
    install_registry(&state, registry);

    let mut ev = AuditEvent::new("services.create");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("service".into(), name.clone());
    ev.extra.insert("secret".into(), secret_status.into());
    if let Some((file, _, false)) = &policy {
        ev.extra.insert("policy_file".into(), file.clone());
    }
    admin_grant.annotate_audit(&mut ev);
    crate::audit::record_audit(&state, ev).await;
    Ok(Json(json!({
        "object": "service_create",
        "service": created,
        "services": names,
        "secret": secret_status,
        "policy": policy_json,
    })))
}

#[derive(Debug, Deserialize)]
pub struct RemoveServiceQuery {
    /// Also delete the key from the secret backend.
    #[serde(default)]
    delete_secret: bool,
}

/// `DELETE /admin/v1/services/{name}`: remove a service. Its starter
/// policy goes too, unless someone edited it.
pub async fn admin_remove_service(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    axum::extract::Query(query): axum::extract::Query<RemoveServiceQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin_grant = crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::ServicesWrite,
    )
    .await?;
    let path = services_path(&state, &ctx)?;
    let _write_guard = CONFIG_WRITE_LOCK.lock().await;
    let service = find_service(&state, &ctx, &name)?;
    let original = read_services(&path, &ctx)?;
    let mut doc: serde_yaml::Value =
        serde_yaml::from_str(&original).map_err(|e| invalid(&ctx, format!("invalid YAML: {e}")))?;
    let list = yaml_mapping_mut(&mut doc)
        .and_then(|map| yaml_seq_mut(map, "services"))
        .map_err(|e| invalid(&ctx, e))?;
    list.retain(|item| item.get("name").and_then(serde_yaml::Value::as_str) != Some(&name));
    let rendered = serde_yaml::to_string(&doc)
        .map_err(|e| internal(&ctx, format!("cannot write YAML: {e}")))?;
    let registry = parse_registry(&state, &ctx, &rendered)?;

    let secret_deleted = if query.delete_secret {
        match connector(&state, &ctx, service.secret_ref())?
            .delete(&ctx, service.secret_ref())
            .await
        {
            Ok(()) => true,
            Err(ConnectorError::NotFound(_)) => false,
            Err(e) => {
                return Err(api_error(
                    &ctx.request_id,
                    StatusCode::BAD_GATEWAY,
                    "BACKEND_ERROR",
                    format!("could not delete the key: {e}"),
                ))
            }
        }
    } else {
        false
    };
    home::write_private_atomic(&path, rendered.as_bytes())
        .map_err(|e| internal(&ctx, format!("cannot write {}: {e}", path.display())))?;
    install_registry(&state, registry);

    let file = starter_policy::file_name(&name);
    let policy_status = match std::fs::read_to_string(state.config.policy_dir.join(&file)) {
        Err(_) => "none",
        Ok(text) if text == service.starter_policy(&name) => {
            match crate::policy_files::remove(&state, &file) {
                Ok(()) => "removed",
                Err(_) => "kept",
            }
        }
        Ok(_) => "kept",
    };
    let mut ev = AuditEvent::new("services.remove");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.extra.insert("service".into(), name.clone());
    ev.extra
        .insert("secret_deleted".into(), secret_deleted.to_string());
    ev.extra.insert("policy".into(), policy_status.into());
    admin_grant.annotate_audit(&mut ev);
    crate::audit::record_audit(&state, ev).await;
    Ok(Json(json!({
        "object": "service_remove",
        "name": name,
        "secret_ref": service.secret_ref().as_full(),
        "secret_deleted": secret_deleted,
        "policy_file": file,
        "policy": policy_status,
    })))
}

#[derive(Debug, Deserialize)]
pub struct SetSecretRequest {
    value: SecretInput,
}

/// `PUT /admin/v1/services/{name}/secret`: replace a service's key.
pub async fn admin_set_secret(
    State(state): State<Arc<AppState>>,
    Extension(ctx): Extension<RequestContext>,
    Extension(caller_auth): Extension<crate::authn::CallerAuth>,
    headers: HeaderMap,
    axum::extract::Path(name): axum::extract::Path<String>,
    Json(req): Json<SetSecretRequest>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let admin_grant = crate::approvals_api::require_admin(
        &state,
        &ctx,
        caller_auth,
        &headers,
        AdminPermission::ServicesWrite,
    )
    .await?;
    let service = find_service(&state, &ctx, &name)?;
    if service.oauth_provider().is_some() {
        return Err(invalid(
            &ctx,
            format!("{name} uses OAuth; run `keyden oauth connect {name}` instead"),
        ));
    }
    let secret_ref = service.secret_ref();
    connector(&state, &ctx, secret_ref)?
        .store(&ctx, secret_ref, &req.value.0)
        .await
        .map_err(|e| store_error(&ctx, secret_ref, e))?;
    let mut ev = AuditEvent::new("services.set_secret");
    ev.request_id = Some(ctx.request_id.clone());
    ev.principal_id = Some(ctx.principal.id.clone());
    ev.secret_ref = Some(secret_ref.as_full());
    ev.extra.insert("service".into(), name.clone());
    admin_grant.annotate_audit(&mut ev);
    crate::audit::record_audit(&state, ev).await;
    Ok(Json(json!({
        "object": "service_secret",
        "name": name,
        "secret_ref": secret_ref.as_full(),
    })))
}

fn find_service(
    state: &AppState,
    ctx: &RequestContext,
    name: &str,
) -> Result<Arc<Service>, ApiError> {
    state.services.read().unwrap().service(name).ok_or_else(|| {
        api_error(
            &ctx.request_id,
            StatusCode::NOT_FOUND,
            "NOT_FOUND",
            format!("no service named '{name}'"),
        )
    })
}
