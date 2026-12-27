//! HTTP route table.

use crate::data_plane::{inject, list_secrets};
use crate::explain::explain_access;
use crate::health::{healthz, metrics, policy_status, readyz, whoami};
use crate::request_context::request_id_middleware;
use crate::state::AppState;
use crate::tokens_api::{issue_github_token, issue_oidc_token, issue_token, jwks};
use crate::{
    admin, approvals_api, oauth, policy_files, services, sessions_api, slack, stats, ui, webhooks,
};
use axum::{
    middleware::{self},
    routing::get,
    Router,
};
use std::sync::Arc;

pub(crate) fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/ui", get(ui::redirect_to_slash))
        .route("/ui/", get(ui::serve_index))
        .route("/ui/{*path}", get(ui::serve_path))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/v1/policy/status", get(policy_status))
        .route("/admin/v1/explain", axum::routing::post(explain_access))
        .route("/v1/whoami", get(whoami))
        .route("/v1/token", axum::routing::post(issue_token))
        .route("/v1/token/github", axum::routing::post(issue_github_token))
        .route("/v1/token/oidc", axum::routing::post(issue_oidc_token))
        .route("/.well-known/jwks.json", get(jwks))
        .route(
            "/slack/interactions",
            axum::routing::post(slack::handle_interactions),
        )
        .route("/v1/inject", axum::routing::post(inject))
        .route(
            "/v1/broker/proof",
            axum::routing::post(crate::local_auth::prove),
        )
        .route(
            "/v1/console/code",
            axum::routing::post(crate::local_auth::create_code),
        )
        .route(
            "/v1/console/login",
            axum::routing::post(crate::local_auth::login),
        )
        .route(
            "/v1/console/session",
            axum::routing::delete(crate::local_auth::logout),
        )
        .route("/v1/list", axum::routing::post(list_secrets))
        .route("/v1/check", axum::routing::post(services::check))
        .route(
            "/v1/sessions",
            get(sessions_api::list_own_sessions).post(sessions_api::create_session),
        )
        .route(
            "/v1/sessions/me",
            get(sessions_api::session_me).delete(sessions_api::session_me_end),
        )
        .route(
            "/v1/sessions/me/services",
            get(sessions_api::session_me_services),
        )
        .route(
            "/v1/sessions/{id}",
            get(sessions_api::get_own_session)
                .patch(sessions_api::patch_own_session)
                .delete(sessions_api::end_session),
        )
        .route(
            "/v1/sessions/{id}/pause",
            axum::routing::post(sessions_api::pause_own_session),
        )
        .route(
            "/v1/sessions/{id}/resume",
            axum::routing::post(sessions_api::resume_own_session),
        )
        .route(
            "/v1/sessions/{id}/services/{service}",
            axum::routing::delete(sessions_api::remove_own_service),
        )
        .route(
            "/p/{*rest}",
            axum::routing::any(services::handle).layer(axum::extract::DefaultBodyLimit::max(
                services::forward::MAX_BODY_BYTES,
            )),
        )
        .route(
            "/r/{*rest}",
            axum::routing::any(services::handle_address).layer(
                axum::extract::DefaultBodyLimit::max(services::forward::MAX_BODY_BYTES),
            ),
        )
        .route(
            "/v1/approvals",
            get(approvals_api::list_my_approvals).post(approvals_api::request_approval),
        )
        .route("/v1/approvals/{id}", get(approvals_api::get_approval))
        .route(
            "/v1/approvals/{id}/use",
            axum::routing::post(approvals_api::use_approval),
        )
        .route(
            "/admin/v1/approvals",
            get(approvals_api::admin_list_approvals),
        )
        .route(
            "/admin/v1/approvals/{id}/decision",
            axum::routing::post(approvals_api::admin_decision),
        )
        .route(
            "/admin/v1/webhooks",
            get(webhooks::list_webhooks).post(webhooks::create_webhook),
        )
        .route(
            "/admin/v1/webhooks/{id}",
            axum::routing::delete(webhooks::delete_webhook),
        )
        .route(
            "/admin/v1/webhooks/{id}/test",
            axum::routing::post(webhooks::test_webhook),
        )
        // ---- Admin plane (API.md §3) ----
        .route("/admin/v1/stats", get(stats::admin_stats))
        .route("/admin/v1/sessions", get(sessions_api::admin_list_sessions))
        .route(
            "/admin/v1/sessions/{id}",
            get(sessions_api::admin_get_session)
                .patch(sessions_api::admin_patch_session)
                .delete(sessions_api::admin_end_session),
        )
        .route(
            "/admin/v1/sessions/{id}/pause",
            axum::routing::post(sessions_api::admin_pause_session),
        )
        .route(
            "/admin/v1/sessions/{id}/resume",
            axum::routing::post(sessions_api::admin_resume_session),
        )
        .route(
            "/admin/v1/sessions/{id}/services/{service}",
            axum::routing::delete(sessions_api::admin_remove_service),
        )
        .route(
            "/admin/v1/services",
            get(services::admin_list_services).post(services::admin_create_service),
        )
        .route(
            "/admin/v1/services/catalog",
            get(services::admin_service_catalog),
        )
        .route(
            "/admin/v1/services/{name}",
            axum::routing::delete(services::admin_remove_service),
        )
        .route(
            "/admin/v1/services/{name}/secret",
            axum::routing::put(services::admin_set_secret),
        )
        .route(
            "/admin/v1/services/reload",
            axum::routing::post(services::admin_reload_services),
        )
        // ---- OAuth credential broker (RFC-0005) ----
        .route("/admin/v1/oauth", get(oauth::OAuthBroker::list_connections))
        .route(
            "/admin/v1/oauth/providers",
            get(oauth::OAuthBroker::list_providers),
        )
        .route(
            "/admin/v1/oauth/{service}/authorize",
            get(oauth::OAuthBroker::authorize),
        )
        .route(
            "/admin/v1/oauth/{service}",
            axum::routing::delete(oauth::OAuthBroker::disconnect),
        )
        .route(
            "/admin/v1/oauth/{service}/refresh",
            axum::routing::post(oauth::OAuthBroker::refresh_now),
        )
        // Public OAuth start + callback. Start binds a browser cookie
        // to the signed state; the callback requires both.
        .route("/oauth/start", get(oauth::OAuthBroker::start))
        .route("/oauth/callback", get(oauth::OAuthBroker::callback))
        .route("/admin/v1/audit", get(admin::audit::list_audit))
        .route("/admin/v1/agents", get(admin::audit::list_agents))
        .route("/admin/v1/audit/verify", get(admin::audit::verify_audit))
        .route("/admin/v1/policies", get(admin::policies::list_policies))
        .route("/admin/v1/policies/files", get(policy_files::list))
        .route(
            "/admin/v1/policies/files/{file}",
            axum::routing::put(policy_files::put).delete(policy_files::delete),
        )
        .route(
            "/admin/v1/policies/reload",
            axum::routing::post(admin::policies::reload_policies),
        )
        .route(
            "/admin/v1/policies/lint",
            axum::routing::post(admin::policies::lint_policy),
        )
        .route(
            "/admin/v1/connectors",
            get(admin::connectors::list_connectors),
        )
        .route(
            "/admin/v1/principals/disabled",
            get(admin::principals::list_disabled),
        )
        .route(
            "/admin/v1/principals/{id}/disable",
            axum::routing::post(admin::principals::disable_principal),
        )
        .route(
            "/admin/v1/principals/{id}/enable",
            axum::routing::post(admin::principals::enable_principal),
        )
        .route(
            "/admin/v1/breakglass",
            get(admin::breakglass::list).post(admin::breakglass::request),
        )
        .route(
            "/admin/v1/breakglass/{id}/confirm",
            axum::routing::post(admin::breakglass::confirm),
        )
        .route(
            "/admin/v1/revoke",
            axum::routing::post(admin::revocations::revoke),
        )
        .route(
            "/admin/v1/revocations",
            get(admin::revocations::list_revocations),
        )
        .route("/admin/v1/rbac", get(admin::rbac::get_rbac))
        .route(
            "/admin/v1/rbac/reload",
            axum::routing::post(admin::rbac::reload_rbac),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            request_id_middleware,
        ))
        .with_state(state)
}
