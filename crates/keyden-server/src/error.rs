//! The JSON error envelope (API.md §1).

use axum::{
    http::{header, HeaderValue, StatusCode},
    response::IntoResponse,
    response::Response,
    Json,
};
use serde_json::json;

/// Uniform API error (API.md §1): `{"error": {"code", "message",
/// "request_id", "details"}}` plus optional extra headers (e.g.
/// `Retry-After` on 429). `message` must never contain secret material.
pub(crate) struct ApiError {
    pub(crate) status: StatusCode,
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) request_id: String,
    pub(crate) details: Option<Box<serde_json::Value>>,
    pub(crate) headers: Vec<(header::HeaderName, String)>,
}

impl ApiError {
    pub(crate) fn new(
        request_id: &str,
        status: StatusCode,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            request_id: request_id.to_string(),
            details: None,
            headers: Vec::new(),
        }
    }

    pub(crate) fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(Box::new(details));
        self
    }

    pub(crate) fn retry_after(mut self, secs: u64) -> Self {
        self.headers.push((header::RETRY_AFTER, secs.to_string()));
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let details = self.details.map(|d| *d).unwrap_or_else(|| json!({}));
        let mut resp = (
            self.status,
            Json(json!({
                "error": {
                    "code": self.code,
                    "message": self.message,
                    "request_id": self.request_id,
                    "details": details,
                }
            })),
        )
            .into_response();
        for (name, value) in self.headers {
            if let Ok(v) = HeaderValue::from_str(&value) {
                resp.headers_mut().insert(name, v);
            }
        }
        resp
    }
}

pub(crate) fn api_error(
    request_id: &str,
    status: StatusCode,
    code: &'static str,
    message: impl Into<String>,
) -> ApiError {
    ApiError::new(request_id, status, code, message)
}
