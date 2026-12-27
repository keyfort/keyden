//! Registry and request-building unit tests.

use crate::services::admin::{apply_create_to_yaml, CreateServiceRequest};
use crate::services::approval::parse_prefer_wait;
use crate::services::gateway::host_without_port;
use crate::services::registry::{ServiceCredential, ServiceRegistry};
use axum::http::{HeaderMap, HeaderValue};

#[test]
fn prefer_wait_header_parsing() {
    let mut h = HeaderMap::new();
    assert_eq!(parse_prefer_wait(&h), None);

    h.insert("prefer", HeaderValue::from_static("wait=45"));
    assert_eq!(parse_prefer_wait(&h), Some(45));

    h.insert(
        "prefer",
        HeaderValue::from_static("respond-async, WAIT=0; foo=bar"),
    );
    assert_eq!(parse_prefer_wait(&h), Some(0));
}

#[test]
fn registry_rejects_bad_service_definitions() {
    let ok = r#"
services:
  - name: stripe
    upstream: https://api.stripe.com
    secret_ref: static/prod/stripe
    credential:
      type: header
      name: Authorization
      template: "Bearer {secret}"
"#;
    let reg = ServiceRegistry::from_yaml(ok).unwrap();
    assert_eq!(reg.names(), vec!["stripe"]);

    let bad_creds = r#"
services:
  - name: stripe
    upstream: https://user:pass@api.stripe.com
    secret_ref: static/prod/stripe
    credential: { type: basic }
"#;
    assert!(ServiceRegistry::from_yaml(bad_creds).is_err());

    let bad_name = r#"
services:
  - name: ../escape
    upstream: https://api.stripe.com
    secret_ref: static/prod/stripe
    credential: { type: basic }
"#;
    assert!(ServiceRegistry::from_yaml(bad_name).is_err());

    // Cloud metadata is ALWAYS rejected even with allow_private_ip: true.
    let imds = r#"
services:
  - name: imds
    upstream: http://169.254.169.254
    secret_ref: static/prod/stripe
    credential: { type: basic }
    allow_private_ip: true
"#;
    assert!(ServiceRegistry::from_yaml(imds).is_err());

    // Loopback is rejected under PublicOnly unless allow_private_ip: true.
    let loopback_denied = r#"
services:
  - name: local
    upstream: http://127.0.0.1:8080
    secret_ref: static/prod/stripe
    credential: { type: basic }
"#;
    assert!(ServiceRegistry::from_yaml(loopback_denied).is_err());

    let loopback_opt_in = r#"
services:
  - name: local
    upstream: http://127.0.0.1:8080
    secret_ref: static/prod/stripe
    credential: { type: basic }
    allow_private_ip: true
"#;
    assert!(ServiceRegistry::from_yaml(loopback_opt_in).is_ok());
}

#[test]
fn registry_parses_oauth_and_extra_headers() {
    let yaml = r#"
oauth_providers:
  - name: notion
    authorize_url: https://api.notion.com/v1/oauth/authorize
    token_url: https://api.notion.com/v1/oauth/token
    client_id: "secret:static/prod/notion-id"
    client_secret: "secret:static/prod/notion-secret"
    redirect_uri: https://keyden.example.com/oauth/callback
    scopes: ["read_content"]
    token_auth: basic
services:
  - name: notion
    upstream: https://api.notion.com
    secret_ref: static/prod/notion-token
    credential: { type: oauth, provider: notion }
    extra_headers:
      Notion-Version: "2022-06-28"
  - name: webapp
    upstream: https://app.example.com
    secret_ref: static/prod/session
    credential: { type: cookie }
    extra_headers:
      X-Org-Id: "acme"
"#;
    let reg = ServiceRegistry::from_yaml(yaml).unwrap();
    assert_eq!(reg.names(), vec!["notion", "webapp"]);
    let notion = reg.service("notion").unwrap();
    assert!(matches!(
        notion.credential(),
        ServiceCredential::OAuth { .. }
    ));
    assert!(notion.oauth_provider.is_some());
    assert_eq!(
        notion.extra_headers,
        vec![("notion-version".to_string(), "2022-06-28".to_string())]
    );
    let providers = reg.oauth_providers();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].name, "notion");
}

#[test]
fn registry_keeps_oauth_providers_without_a_service() {
    let yaml = r#"
oauth_providers:
  - name: linear
    authorize_url: https://linear.app/oauth/authorize
    token_url: https://api.linear.app/oauth/token
    client_id: "secret:static/prod/linear-id"
    client_secret: "secret:static/prod/linear-secret"
    redirect_uri: https://keyden.example.com/oauth/callback
services: []
"#;
    let reg = ServiceRegistry::from_yaml(yaml).unwrap();
    assert!(reg.is_empty());
    let providers = reg.oauth_providers();
    assert_eq!(providers.len(), 1);
    assert_eq!(providers[0].name, "linear");
}

#[test]
fn registry_rejects_oauth_without_provider_and_bad_extra_headers() {
    // oauth credential with no matching provider → load error.
    let missing = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential: { type: oauth, provider: ghost }
"#;
    assert!(ServiceRegistry::from_yaml(missing).is_err());

    // extra_headers colliding with credential/hop-by-hop names → error.
    let collide = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential:
      type: header
      name: Authorization
      template: "Bearer {secret}"
    extra_headers:
      Authorization: "Bearer other"
"#;
    assert!(ServiceRegistry::from_yaml(collide).is_err());

    let hop = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential: { type: basic }
    extra_headers:
      Content-Length: "10"
"#;
    assert!(ServiceRegistry::from_yaml(hop).is_err());

    let crlf = r#"
services:
  - name: x
    upstream: https://api.example.com
    secret_ref: static/prod/x
    credential: { type: basic }
    extra_headers:
      X-Org-Id: "acme\r\nX-Injected: 1"
"#;
    assert!(ServiceRegistry::from_yaml(crlf).is_err());
}

#[test]
fn address_form_host_strips_port() {
    assert_eq!(host_without_port("API.stripe.com:443"), "api.stripe.com");
    assert_eq!(host_without_port("api.stripe.com."), "api.stripe.com");
    assert_eq!(host_without_port("::1"), "::1");
}

#[test]
fn create_service_appends_catalog_oauth_and_provider() {
    let req = CreateServiceRequest {
        catalog_id: Some("notion".into()),
        secret_ref: Some("static/oauth/notion".into()),
        ..Default::default()
    };
    let (name, yaml) = apply_create_to_yaml(
        "services: []\n",
        &req,
        "http://127.0.0.1:8400/oauth/callback",
        &[],
    )
    .unwrap();
    assert_eq!(name, "notion");
    let reg = ServiceRegistry::from_yaml(&yaml).unwrap();
    let notion = reg.service("notion").unwrap();
    assert!(matches!(
        notion.credential(),
        ServiceCredential::OAuth { .. }
    ));
    assert_eq!(reg.oauth_providers()[0].name, "notion");
    assert_eq!(
        notion.extra_headers,
        vec![("notion-version".to_string(), "2022-06-28".to_string())]
    );
}

#[test]
fn only_authorization_defaults_to_a_bearer_prefix() {
    let template = |header: Option<&str>, explicit: Option<&str>| {
        let req = CreateServiceRequest {
            name: Some("x".into()),
            upstream: Some("https://api.example.com".into()),
            header_name: header.map(str::to_string),
            header_template: explicit.map(str::to_string),
            ..Default::default()
        };
        let (_, yaml) = apply_create_to_yaml("", &req, "http://x/cb", &[])?;
        match ServiceRegistry::from_yaml(&yaml)?
            .service("x")
            .unwrap()
            .credential()
        {
            ServiceCredential::Header { template, .. } => Ok(template.clone().unwrap()),
            other => Err(format!("{other:?}")),
        }
    };
    assert_eq!(template(None, None).unwrap(), "Bearer {secret}");
    assert_eq!(template(Some("x-api-key"), None).unwrap(), "{secret}");
    assert_eq!(
        template(Some("Authorization"), Some("token {secret}")).unwrap(),
        "token {secret}"
    );
    assert!(template(None, Some("no placeholder")).is_err());
}

#[test]
fn anthropic_uses_its_own_key_header() {
    let req = CreateServiceRequest {
        catalog_id: Some("anthropic".into()),
        ..Default::default()
    };
    let (name, yaml) = apply_create_to_yaml("", &req, "http://x/cb", &[]).unwrap();
    let reg = ServiceRegistry::from_yaml(&yaml).unwrap();
    let service = reg.service(&name).unwrap();
    assert_eq!(service.secret_ref().as_full(), "keychain/anthropic");
    assert!(matches!(
        service.credential(),
        ServiceCredential::Header { name, .. } if name == "x-api-key"
    ));
}

#[test]
fn unknown_service_fields_are_refused() {
    let file = |top: &str, service: &str, credential: &str| {
        format!(
            "{top}\nservices:\n  - name: a\n    upstream: https://a.example.com\n    \
             secret_ref: static/a\n    {service}\n    credential: {{ {credential} }}\n"
        )
    };
    let basic = "type: basic";
    assert!(ServiceRegistry::from_yaml(&file("", "", basic)).is_ok());
    for (yaml, field) in [
        (file("oauth_provider: []", "", basic), "oauth_provider"),
        (file("", "approval_wait: 5", basic), "approval_wait"),
        (file("", "mcp: { pin_schema: strict }", basic), "pin_schema"),
        (file("", "env: { base_urls: [] }", basic), "base_urls"),
        (file("", "", "type: header, name: X-Key, tmpl: x"), "tmpl"),
        (file("", "", "type: basic, name: X-Key"), "name"),
        (file("", "", "type: cookie, name: X-Key"), "name"),
        (file("", "", "type: headers, name: X-Key"), "name"),
    ] {
        let Err(e) = ServiceRegistry::from_yaml(&yaml) else {
            panic!("{field} was accepted");
        };
        assert!(e.contains(&format!("unknown field `{field}`")), "{e}");
    }
}

/// The service files in the repository load. `examples/services.yaml` names
/// certificates that do not exist here, so only its fields are checked.
#[test]
fn service_files_in_the_repository_have_known_fields() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for file in [
        "examples/services.yaml",
        "examples/oauth-providers.yaml",
        "deploy/test-services.yaml",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        serde_yaml::from_str::<super::registry::ServicesFile>(&text)
            .unwrap_or_else(|e| panic!("{file}: {e}"));
    }
}
