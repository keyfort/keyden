//! TLS listener: certificates are identity, not a condition to connect.

use super::*;
use crate::tls::{load_tls, MtlsConnectInfo, MtlsListener};

#[tokio::test]
async fn certificates_identify_callers_and_their_absence_grants_nothing() {
    let dir = std::env::temp_dir().join(format!("keyden-tls-{}", uuid::Uuid::now_v7()));
    keyden_pki::DevCa::generate()
        .unwrap()
        .init_dir(&dir)
        .unwrap();
    let other = dir.join("other");
    keyden_pki::DevCa::generate()
        .unwrap()
        .init_dir(&other)
        .unwrap();
    let config = Config {
        tls_cert: Some(dir.join("server.crt")),
        tls_key: Some(dir.join("server.key")),
        tls_client_ca: Some(dir.join("ca.crt")),
        // Even here, a TLS caller must identify itself.
        dev_mode: true,
        ..Config::for_test(&dir)
    };
    let tls = load_tls(&config).unwrap();
    let state = AppState::new(
        config,
        vec![],
        ConnectorRegistry::new(vec![]),
        services::ServiceRegistry::default(),
        keyden_core::rbac::AdminRbacPolicy::empty(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = build_router(Arc::new(state));
    tokio::spawn(async move {
        axum::serve(
            MtlsListener::new(listener, tls),
            app.into_make_service_with_connect_info::<MtlsConnectInfo>(),
        )
        .await
        .unwrap();
    });

    let client = |identity: Option<&std::path::Path>| {
        let ca = std::fs::read(dir.join("ca.crt")).unwrap();
        let mut b = reqwest::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(&ca).unwrap());
        if let Some(from) = identity {
            let mut pem = std::fs::read(from.join("client.crt")).unwrap();
            pem.extend(std::fs::read(from.join("client.key")).unwrap());
            b = b.identity(reqwest::Identity::from_pem(&pem).unwrap());
        }
        b.build().unwrap()
    };
    let url = |path: &str| format!("https://localhost:{port}{path}");

    // Clients that connect and say nothing do not hold up the others.
    let mut silent = Vec::new();
    for _ in 0..8 {
        silent.push(tokio::net::TcpStream::connect(("127.0.0.1", port)).await);
    }

    let anonymous = client(None);
    for (path, status) in [("/healthz", 200), ("/v1/whoami", 401), ("/metrics", 200)] {
        let got = anonymous.get(url(path)).send().await.unwrap().status();
        assert_eq!(got, status, "{path}");
    }
    let known = client(Some(&dir));
    assert_eq!(
        known.get(url("/v1/whoami")).send().await.unwrap().status(),
        200
    );
    // A certificate from another CA fails outright.
    assert!(client(Some(&other))
        .get(url("/healthz"))
        .send()
        .await
        .is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
