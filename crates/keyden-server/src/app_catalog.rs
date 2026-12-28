//! Built-in app templates for console Add service (RFC-0005).
//! Adding a later app is one catalog row; the console icon lives in
//! `web/src/lib/integrationCatalog.ts`.

use crate::services::ServiceProtocol;
use keyden_core::starter_policy::StarterKind;

/// How most APIs take a key.
const BEARER: (&str, &str) = ("Authorization", "Bearer {secret}");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogAuth {
    Oauth,
    ApiKey,
}

#[derive(Debug, Clone, Copy)]
pub struct CatalogOauth {
    pub authorize_url: &'static str,
    pub token_url: &'static str,
    pub scopes: &'static [&'static str],
    pub scope_separator: &'static str,
    pub token_auth: &'static str,
    pub token_format: &'static str,
    pub pkce: bool,
    pub account_url: Option<&'static str>,
    pub extra_auth_params: &'static [(&'static str, &'static str)],
    pub client_id_env: &'static str,
    pub client_secret_env: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct CatalogApp {
    pub id: &'static str,
    pub auth: CatalogAuth,
    pub upstream: &'static str,
    pub extra_headers: &'static [(&'static str, &'static str)],
    pub oauth: Option<CatalogOauth>,
    /// Header and value template when the app is used with a key.
    pub header: (&'static str, &'static str),
    /// Shape of the starter policy.
    pub starter: StarterKind,
    /// Use the login of this other app, which has to be added first.
    pub login_of: Option<&'static str>,
    pub protocol: ServiceProtocol,
}

pub const APPS: &[CatalogApp] = &[
    CatalogApp {
        id: "github",
        auth: CatalogAuth::Oauth,
        upstream: "https://api.github.com",
        extra_headers: &[],
        oauth: Some(CatalogOauth {
            authorize_url: "https://github.com/login/oauth/authorize",
            token_url: "https://github.com/login/oauth/access_token",
            scopes: &["repo", "read:user"],
            scope_separator: " ",
            token_auth: "post",
            token_format: "json",
            pkce: true,
            account_url: Some("https://api.github.com/user"),
            extra_auth_params: &[("prompt", "select_account")],
            client_id_env: "GITHUB_OAUTH_CLIENT_ID",
            client_secret_env: "GITHUB_OAUTH_CLIENT_SECRET",
        }),
        header: BEARER,
        // `gh` reads through GraphQL, which is a POST.
        starter: StarterKind::Listed {
            reads: &["GET *", "HEAD *", "POST graphql/query"],
            writes: &[
                "PUT *",
                "PATCH *",
                "POST graphql/mutation",
                "POST repos/*",
                "POST user/*",
                "POST orgs/*",
                "POST gists*",
            ],
            deletes: &["DELETE *"],
        },
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
    CatalogApp {
        id: "github-git",
        auth: CatalogAuth::Oauth,
        upstream: "https://github.com",
        extra_headers: &[],
        oauth: None,
        header: BEARER,
        starter: StarterKind::GIT,
        login_of: Some("github"),
        protocol: ServiceProtocol::Git,
    },
    CatalogApp {
        id: "google",
        auth: CatalogAuth::Oauth,
        upstream: "https://www.googleapis.com",
        extra_headers: &[],
        oauth: Some(CatalogOauth {
            authorize_url: "https://accounts.google.com/o/oauth2/v2/auth",
            token_url: "https://oauth2.googleapis.com/token",
            scopes: &[
                "openid",
                "email",
                "https://www.googleapis.com/auth/drive.readonly",
            ],
            scope_separator: " ",
            token_auth: "post",
            token_format: "form",
            pkce: true,
            account_url: None,
            extra_auth_params: &[("access_type", "offline"), ("prompt", "consent")],
            client_id_env: "GOOGLE_OAUTH_CLIENT_ID",
            client_secret_env: "GOOGLE_OAUTH_CLIENT_SECRET",
        }),
        header: BEARER,
        starter: StarterKind::Rest,
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
    CatalogApp {
        id: "slack",
        auth: CatalogAuth::Oauth,
        upstream: "https://slack.com/api",
        extra_headers: &[],
        oauth: Some(CatalogOauth {
            authorize_url: "https://slack.com/oauth/v2/authorize",
            token_url: "https://slack.com/api/oauth.v2.access",
            scopes: &["channels:read", "chat:write"],
            scope_separator: ",",
            token_auth: "post",
            token_format: "form",
            pkce: false,
            account_url: None,
            extra_auth_params: &[],
            client_id_env: "SLACK_OAUTH_CLIENT_ID",
            client_secret_env: "SLACK_OAUTH_CLIENT_SECRET",
        }),
        header: BEARER,
        // Slack does not promise that a method which writes refuses GET.
        starter: StarterKind::Listed {
            reads: &[
                "GET api.test",
                "GET auth.test",
                "GET conversations.info",
                "GET conversations.list",
                "GET conversations.members",
                "POST api.test",
                "POST auth.test",
                "POST conversations.info",
                "POST conversations.list",
                "POST conversations.members",
            ],
            writes: &["* chat.*"],
            deletes: &["* chat.delete"],
        },
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
    CatalogApp {
        id: "notion",
        auth: CatalogAuth::Oauth,
        upstream: "https://api.notion.com",
        extra_headers: &[("Notion-Version", "2022-06-28")],
        oauth: Some(CatalogOauth {
            authorize_url: "https://api.notion.com/v1/oauth/authorize",
            token_url: "https://api.notion.com/v1/oauth/token",
            scopes: &[],
            scope_separator: " ",
            token_auth: "basic",
            token_format: "json",
            pkce: false,
            account_url: None,
            extra_auth_params: &[],
            client_id_env: "NOTION_OAUTH_CLIENT_ID",
            client_secret_env: "NOTION_OAUTH_CLIENT_SECRET",
        }),
        header: BEARER,
        starter: StarterKind::Rest,
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
    CatalogApp {
        id: "linear",
        auth: CatalogAuth::Oauth,
        upstream: "https://api.linear.app",
        extra_headers: &[],
        oauth: Some(CatalogOauth {
            authorize_url: "https://linear.app/oauth/authorize",
            token_url: "https://api.linear.app/oauth/token",
            scopes: &["read", "write"],
            scope_separator: ",",
            token_auth: "post",
            token_format: "form",
            pkce: true,
            account_url: None,
            extra_auth_params: &[],
            client_id_env: "LINEAR_OAUTH_CLIENT_ID",
            client_secret_env: "LINEAR_OAUTH_CLIENT_SECRET",
        }),
        header: ("Authorization", "{secret}"),
        starter: StarterKind::Graphql,
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
    CatalogApp {
        id: "stripe",
        auth: CatalogAuth::ApiKey,
        upstream: "https://api.stripe.com",
        extra_headers: &[],
        oauth: None,
        header: BEARER,
        starter: StarterKind::Rest,
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
    CatalogApp {
        id: "openai",
        auth: CatalogAuth::ApiKey,
        upstream: "https://api.openai.com",
        extra_headers: &[],
        oauth: None,
        header: BEARER,
        starter: StarterKind::Model,
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
    CatalogApp {
        id: "anthropic",
        auth: CatalogAuth::ApiKey,
        upstream: "https://api.anthropic.com",
        extra_headers: &[],
        oauth: None,
        header: ("x-api-key", "{secret}"),
        starter: StarterKind::Model,
        login_of: None,
        protocol: ServiceProtocol::Http,
    },
];

pub fn find(id: &str) -> Option<&'static CatalogApp> {
    APPS.iter().find(|app| app.id.eq_ignore_ascii_case(id))
}

/// Starter policy shape for an upstream host.
pub fn starter_for_host(host: &str) -> StarterKind {
    APPS.iter()
        .find(|app| {
            app.upstream
                .strip_prefix("https://")
                .and_then(|rest| rest.split('/').next())
                .is_some_and(|h| h.eq_ignore_ascii_case(host))
        })
        .map_or(StarterKind::Rest, |app| app.starter)
}
