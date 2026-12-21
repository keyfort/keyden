//! Embedded single-binary Keyden Web Console (`/ui/`).
//!
//! Serves the prebuilt Vite SPA from `web/dist` compiled directly into
//! the `keyden-server` binary via `rust-embed`. Static assets are served
//! without principal authentication so operators can reach the sign-in
//! screen; every `/admin/v1/*` API call remains protected by Admin RBAC
//! (`require_admin`).

use axum::{
    extract::Path,
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
};
use rust_embed::Embed;

#[derive(Embed)]
#[folder = "../../web/dist"]
struct UiAssets;

const CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

/// `GET /ui` -> `308 Permanent Redirect` to `/ui/` so relative asset paths resolve cleanly.
pub async fn redirect_to_slash() -> Redirect {
    Redirect::permanent("/ui/")
}

/// `GET /ui/` -> `index.html`.
pub async fn serve_index() -> Response {
    serve_asset("index.html")
}

/// `GET /ui/{*path}` -> exact embedded file or SPA fallback to `index.html`.
pub async fn serve_path(Path(path): Path<String>) -> Response {
    let clean = path.trim_start_matches('/');
    if clean.is_empty() {
        return serve_asset("index.html");
    }
    if UiAssets::get(clean).is_some() {
        return serve_asset(clean);
    }
    // Never return index.html for missing hashed static assets.
    if clean.starts_with("assets/") || clean.contains('.') {
        return with_security_headers(
            (StatusCode::NOT_FOUND, "UI asset not found").into_response(),
            "no-store",
        );
    }
    serve_asset("index.html")
}

fn serve_asset(path: &str) -> Response {
    let Some(file) = UiAssets::get(path) else {
        return with_security_headers(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Keyden Web Console bundle missing (run `cd web && npm run build`)",
            )
                .into_response(),
            "no-store",
        );
    };

    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let mut resp = (StatusCode::OK, file.data.into_owned()).into_response();
    if let Ok(ct) = HeaderValue::from_str(mime.as_ref()) {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    with_security_headers(resp, cache)
}

fn with_security_headers(mut resp: Response, cache_control: &'static str) -> Response {
    let h = resp.headers_mut();
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_HEADER),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}
