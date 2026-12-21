//! Live integration test against a real Vault dev server.
//!
//! Requires env vars (see below) and a running Vault with KV v2 + AppRole
//! configured. Ignored by default — run explicitly:
//!
//! ```sh
//! KEYDEN_VAULT_ADDR=http://127.0.0.1:8200 \
//! KEYDEN_VAULT_ROLE_ID=... KEYDEN_VAULT_SECRET_ID=... \
//! cargo test -p keyden-connectors --features hashicorp-vault --test vault_live -- --ignored
//! ```

#![cfg(feature = "hashicorp-vault")]

use keyden_connectors::vault::VaultConnector;
use keyden_connectors::Connector;
use keyden_types::{Principal, PrincipalType, RequestContext, SecretRef};
use std::collections::BTreeMap;

fn ctx() -> RequestContext {
    RequestContext {
        request_id: "test-req".into(),
        principal: Principal {
            id: "test".into(),
            principal_type: PrincipalType::Workload,
            attributes: BTreeMap::new(),
        },
        source_ip: None,
        timestamp: std::time::SystemTime::now(),
    }
}

#[tokio::test]
#[ignore = "requires live Vault + env config"]
async fn approle_fetch_kv_v2() {
    let conn = VaultConnector::new().expect("KEYDEN_VAULT_* env required");
    let r = SecretRef::parse("vault/secret/data/app/db").unwrap();
    let v = conn.fetch(&ctx(), &r).await.expect("fetch failed");
    // Single-key secret returns the raw value, not JSON.
    assert_eq!(v.expose_str(), Some("pg-hunter2"));
}

#[tokio::test]
#[ignore = "requires live Vault + env config"]
async fn approle_fetch_single_key_raw() {
    let conn = VaultConnector::new().expect("KEYDEN_VAULT_* env required");
    let r = SecretRef::parse("vault/secret/data/app/api-key").unwrap();
    let v = conn.fetch(&ctx(), &r).await.expect("fetch failed");
    // Two keys → JSON object.
    let json: serde_json::Value = serde_json::from_slice(v.expose()).unwrap();
    assert_eq!(json["username"], "svc-user");
    assert_eq!(json["password"], "s3cr3t-value");
}

#[tokio::test]
#[ignore = "requires live Vault + env config"]
async fn version_pin() {
    let conn = VaultConnector::new().expect("KEYDEN_VAULT_* env required");
    let r = SecretRef::parse("vault/secret/data/app/db#1").unwrap();
    conn.fetch(&ctx(), &r)
        .await
        .expect("version-pinned fetch failed");
}

#[tokio::test]
#[ignore = "requires live Vault + env config"]
async fn list_metadata() {
    let conn = VaultConnector::new().expect("KEYDEN_VAULT_* env required");
    let metas = conn
        .list(&ctx(), "secret/metadata/app")
        .await
        .expect("list failed");
    let names: Vec<&str> = metas.iter().map(|m| m.name.as_str()).collect();
    assert!(
        names.iter().any(|n| n.contains("api-key")),
        "names: {names:?}"
    );
    assert!(names.iter().any(|n| n.contains("db")), "names: {names:?}");
}

#[tokio::test]
#[ignore = "requires live Vault + env config"]
async fn not_found_is_typed() {
    let conn = VaultConnector::new().expect("KEYDEN_VAULT_* env required");
    let r = SecretRef::parse("vault/secret/data/app/nonexistent").unwrap();
    let err = conn.fetch(&ctx(), &r).await.expect_err("should 404");
    assert!(
        matches!(err, keyden_connectors::ConnectorError::NotFound(_)),
        "got {err:?}"
    );
}
