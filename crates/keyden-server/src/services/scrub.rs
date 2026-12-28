//! Removing the injected credential from whatever the API sends back.
//!
//! This is a safety net for APIs that echo a request. It finds the
//! credential as sent and in its common encodings. It cannot recognize a
//! credential that an API transforms in some other way.

use crate::services::credential::RenderedCredential;
use axum::body::Bytes;

/// Compiled set of literal byte needles (each >= 8 bytes, sorted
/// longest-first) with an O(1) first-byte index so clean streaming
/// bytes never scan the needle list.
pub(crate) struct NeedleSet {
    needles: Vec<Vec<u8>>,
    first_byte: [bool; 256],
}

impl NeedleSet {
    pub(crate) fn from_strings(raw: &[String]) -> Self {
        let mut needles: Vec<Vec<u8>> = raw
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .filter(|n| n.len() >= 8)
            .collect();
        needles.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        needles.dedup();
        let mut first_byte = [false; 256];
        for n in &needles {
            first_byte[n[0] as usize] = true;
        }
        Self {
            needles,
            first_byte,
        }
    }

    /// Redact any credential needles in a single byte slice (such as an
    /// upstream response header value, UTF-8 or raw bytes). Borrows the
    /// input with zero allocations when no needle matches.
    pub(crate) fn scrub_bytes<'a>(&self, input: &'a [u8]) -> std::borrow::Cow<'a, [u8]> {
        if self.needles.is_empty() || input.is_empty() {
            return std::borrow::Cow::Borrowed(input);
        }
        let mut out: Vec<u8> = Vec::new();
        let mut emitted = 0usize;
        let mut i = 0usize;
        while i < input.len() {
            if !self.first_byte[input[i] as usize] {
                i += 1;
                continue;
            }
            let tail = &input[i..];
            if let Some(n) = self.needles.iter().find(|n| tail.starts_with(n)) {
                if out.is_empty() {
                    out.reserve(input.len());
                }
                out.extend_from_slice(&input[emitted..i]);
                out.extend_from_slice(b"[REDACTED]");
                i += n.len();
                emitted = i;
            } else {
                i += 1;
            }
        }
        if out.is_empty() {
            std::borrow::Cow::Borrowed(input)
        } else {
            out.extend_from_slice(&input[emitted..]);
            std::borrow::Cow::Owned(out)
        }
    }

    /// Redact credential material from a buffered body in place without
    /// cloning clean responses. Returns `true` iff at least one needle
    /// was replaced.
    #[cfg(test)]
    pub(crate) fn scrub_body(&self, body: &mut Vec<u8>) -> bool {
        if self.needles.is_empty() || body.is_empty() {
            return false;
        }
        if let Some((scrubbed, changed)) = self.scrub_step(body, true) {
            *body = scrubbed;
            changed
        } else {
            false
        }
    }

    /// Single-pass leftmost-longest redaction of `pending`.
    ///
    /// Returns `Some((emitted_bytes, redacted))` when bytes are ready to
    /// flush. When `done == false`, stops at the earliest position `i`
    /// where `pending[i..]` is a strict prefix of any needle (so a longer
    /// secret split across TCP chunks can never slip through or be
    /// partially exposed by a shorter overlapping needle). Clean chunks
    /// with no partial-needle suffix flush with **zero bytes held back**
    /// and **zero extra allocation**, keeping SSE / LLM streaming
    /// latency at zero.
    fn scrub_step(&self, pending: &mut Vec<u8>, done: bool) -> Option<(Vec<u8>, bool)> {
        if pending.is_empty() {
            return None;
        }
        if self.needles.is_empty() {
            return Some((std::mem::take(pending), false));
        }

        let mut out: Vec<u8> = Vec::new();
        let mut emitted = 0usize;
        let mut i = 0usize;

        while i < pending.len() {
            if !self.first_byte[pending[i] as usize] {
                i += 1;
                continue;
            }
            let tail = &pending[i..];
            if !done
                && self
                    .needles
                    .iter()
                    .any(|n| tail.len() < n.len() && n.starts_with(tail))
            {
                // `pending[i..]` could still grow into a full needle on
                // the next chunk — hold back from `i` onward.
                break;
            }
            if let Some(n) = self.needles.iter().find(|n| tail.starts_with(n)) {
                if out.is_empty() {
                    out.reserve(pending.len());
                }
                out.extend_from_slice(&pending[emitted..i]);
                out.extend_from_slice(b"[REDACTED]");
                i += n.len();
                emitted = i;
            } else {
                i += 1;
            }
        }

        let stop = i;
        if stop == 0 {
            return None;
        }
        if out.is_empty() {
            if stop == pending.len() {
                Some((std::mem::take(pending), false))
            } else {
                let emit = pending[..stop].to_vec();
                pending.drain(..stop);
                Some((emit, false))
            }
        } else {
            out.extend_from_slice(&pending[emitted..stop]);
            if stop == pending.len() {
                pending.clear();
            } else {
                pending.drain(..stop);
            }
            Some((out, true))
        }
    }
}

/// Redact credential material from a buffered upstream response body.
/// Needles are matched literally at byte level (leftmost, longest-first)
/// and replaced with `[REDACTED]`. Needles shorter than 8 bytes are
/// ignored. Returns `true` if the body was modified (callers must drop
/// `Content-Length`).
#[cfg(test)]
pub(crate) fn scrub_response_body(body: &mut Vec<u8>, needles: &[String]) -> bool {
    NeedleSet::from_strings(needles).scrub_body(body)
}

/// Maximum upstream response bytes streamed through `/p/{service}`.
/// Streaming removes the memory bound, but a runaway upstream is still
/// capped — 256 MiB comfortably covers large file downloads.
pub(crate) const MAX_STREAM_BODY: usize = 256 * 1024 * 1024;

/// Wrap an upstream response body in a stream that redacts credential
/// needles *across chunk boundaries*. Clean chunks (such as SSE LLM
/// tokens) flush with zero hold-back; only exact partial-needle
/// suffixes are buffered until resolved. Total input is capped at
/// `limit`; exceeding it yields an `Err` item which aborts
/// the response body mid-stream.
pub(crate) fn scrub_response_stream(
    resp: reqwest::Response,
    set: std::sync::Arc<NeedleSet>,
    limit: usize,
) -> impl futures_util::Stream<Item = Result<Bytes, std::io::Error>> {
    futures_util::stream::unfold(
        (resp, Vec::<u8>::new(), false, 0usize),
        move |(mut resp, mut pending, mut done, mut seen)| {
            let set = std::sync::Arc::clone(&set);
            async move {
                loop {
                    if let Some((out, _)) = set.scrub_step(&mut pending, done) {
                        return Some((Ok(Bytes::from(out)), (resp, pending, done, seen)));
                    }
                    if done {
                        return None;
                    }
                    match resp.chunk().await {
                        Ok(Some(c)) => {
                            seen = seen.saturating_add(c.len());
                            if seen > limit {
                                pending.clear();
                                return Some((
                                    Err(std::io::Error::other(format!(
                                        "upstream response exceeds {} MB",
                                        limit / (1024 * 1024)
                                    ))),
                                    (resp, pending, true, seen),
                                ));
                            }
                            pending.extend_from_slice(&c);
                        }
                        Ok(None) => done = true,
                        Err(e) => {
                            pending.clear();
                            return Some((
                                Err(std::io::Error::other(e)),
                                (resp, pending, true, seen),
                            ));
                        }
                    }
                }
            }
        },
    )
}

/// Redact credential material from an upstream response header value
/// (longest needle first so `Bearer <secret>` redacts cleanly instead
/// of leaving `Bearer [REDACTED]`).
#[cfg(test)]
pub(crate) fn scrub_response_header(value: &str, needles: &[String]) -> String {
    let scrubbed = NeedleSet::from_strings(needles).scrub_bytes(value.as_bytes());
    String::from_utf8_lossy(&scrubbed).into_owned()
}

/// Percent-encode a query parameter value the same way `url::form_urlencoded`
/// encodes it on the wire, so echoed query strings in upstream error
/// bodies are also scrubbed.
fn form_urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

/// Forms an API is likely to echo a value in: JSON strings, URLs, and
/// base64.
fn encodings(value: &str) -> Vec<String> {
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
    use base64::Engine as _;
    let json = serde_json::to_string(value).unwrap_or_default();
    let json = json.trim_matches('"').to_string();
    [
        json.replace('/', "\\/"),
        json,
        form_urlencode(value),
        STANDARD.encode(value),
        STANDARD_NO_PAD.encode(value),
        URL_SAFE_NO_PAD.encode(value),
    ]
    .into_iter()
    .filter(|e| e != value)
    .collect()
}

/// Collect every string form of the injected credential for response
/// scrubbing: the raw secret, Basic-auth JSON password, each rendered
/// header value (plus the bare token after `Bearer ` / `Basic `), and
/// each query-param value (plus its form-urlencoded wire form).
pub(crate) fn scrub_needles(
    value: &keyden_types::SecretValue,
    credential_headers: &RenderedCredential,
) -> Vec<String> {
    let mut needles = Vec::new();
    if let Some(s) = value.expose_str() {
        needles.push(s.to_string());
        // If the secret is a Basic-auth JSON object, also scrub the raw
        // password field so an upstream echoing only the password cannot leak it.
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(s) {
            if let Some(pass) = map.get("password").and_then(|v| v.as_str()) {
                needles.push(pass.to_string());
            }
        }
    }
    for (_, v) in &credential_headers.headers {
        needles.push(v.clone());
        if let Some((scheme, rest)) = v.split_once(' ') {
            if scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("basic") {
                let tok = rest.trim();
                if !tok.is_empty() {
                    needles.push(tok.to_string());
                }
            }
        }
    }
    if let Some((_, v)) = &credential_headers.query_param {
        needles.push(v.clone());
        let encoded = form_urlencode(v);
        if encoded != *v {
            needles.push(encoded);
        }
    }
    needles.extend(credential_headers.extra_needles.iter().cloned());
    let encoded: Vec<String> = needles.iter().flat_map(|n| encodings(n)).collect();
    needles.extend(encoded);
    needles.sort();
    needles.dedup();
    needles
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::credential::render_credential;
    use crate::services::registry::ServiceCredential;

    #[test]
    fn scrub_response_body_redacts_secret_forms() {
        let needles = vec![
            "sk_live_1234567890abcdef".to_string(),
            "Bearer sk_live_1234567890abcdef".to_string(),
        ];
        let mut body = br#"{"error":"invalid key Bearer sk_live_1234567890abcdef","key":"sk_live_1234567890abcdef"}"#.to_vec();
        assert!(scrub_response_body(&mut body, &needles));
        let s = String::from_utf8(body).unwrap();
        assert!(!s.contains("sk_live"));
        assert_eq!(s.matches("[REDACTED]").count(), 2);
    }

    #[test]
    fn scrub_response_body_ignores_short_needles() {
        let needles = vec!["abc".to_string()];
        let mut body = b"abc abc abc".to_vec();
        assert!(!scrub_response_body(&mut body, &needles));
        assert_eq!(body, b"abc abc abc");
    }

    #[test]
    fn scrub_response_header_redacts_longest_first() {
        let needles = vec![
            "sk_live_1234567890abcdef".to_string(),
            "Bearer sk_live_1234567890abcdef".to_string(),
        ];
        assert_eq!(
            scrub_response_header("Bearer sk_live_1234567890abcdef", &needles),
            "[REDACTED]"
        );
        assert_eq!(
            scrub_response_header("key=sk_live_1234567890abcdef", &needles),
            "key=[REDACTED]"
        );
        assert_eq!(scrub_response_header("text/plain", &needles), "text/plain");
    }

    fn needle_set(needles: &[&str]) -> NeedleSet {
        let v: Vec<String> = needles.iter().map(|s| (*s).to_string()).collect();
        NeedleSet::from_strings(&v)
    }

    #[test]
    fn scrub_step_flushes_clean_sse_chunks_with_zero_holdback() {
        let set = needle_set(&[
            "Bearer sk_live_1234567890abcdef",
            "sk_live_1234567890abcdef",
        ]);
        // Short SSE token (shorter than the needle!) with no needle prefix
        // must flush 100% immediately with zero bytes held back.
        let mut pending = b"data: {\"delta\":\"Hi\"}\n\n".to_vec();
        let (out, changed) = set
            .scrub_step(&mut pending, false)
            .expect("must flush immediately");
        assert!(!changed);
        assert_eq!(out, b"data: {\"delta\":\"Hi\"}\n\n");
        assert!(pending.is_empty());
    }

    #[test]
    fn scrub_step_holds_back_only_partial_needle_suffix() {
        let set = needle_set(&["sk_live_1234567890abcdef"]);
        let mut pending = b"prefix sk_live_12".to_vec();
        let (out, changed) = set
            .scrub_step(&mut pending, false)
            .expect("clean prefix emits");
        assert!(!changed);
        assert_eq!(out, b"prefix ");
        assert_eq!(pending, b"sk_live_12");
        // Entire pending is a partial needle → hold until resolved.
        assert!(set.scrub_step(&mut pending, false).is_none());
        // Turns out not to be a needle → flushes completely.
        pending.extend_from_slice(b"_not_it");
        let (out2, changed2) = set.scrub_step(&mut pending, false).expect("resolved clean");
        assert!(!changed2);
        assert_eq!(out2, b"sk_live_12_not_it");
        assert!(pending.is_empty());
    }

    #[test]
    fn scrub_step_redacts_needle_split_across_chunks() {
        let set = needle_set(&["sk_live_1234567890abcdef"]);
        let mut pending = b"data sk_live_1234".to_vec();
        let (mut out, changed) = set.scrub_step(&mut pending, false).unwrap();
        assert!(!changed);
        assert_eq!(out, b"data ");
        assert_eq!(pending, b"sk_live_1234");

        pending.extend_from_slice(b"567890abcdef tail");
        let mut saw_redaction = false;
        while let Some((chunk, c)) = set.scrub_step(&mut pending, false) {
            saw_redaction |= c;
            out.extend_from_slice(&chunk);
        }
        if let Some((last, c)) = set.scrub_step(&mut pending, true) {
            saw_redaction |= c;
            out.extend_from_slice(&last);
        }
        assert!(saw_redaction);
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s, "data [REDACTED] tail");
    }

    #[test]
    fn scrub_step_handles_overlapping_needles_without_partial_leak() {
        // Overlapping needles: shorter needle is a suffix of the longer needle.
        // When chunk 1 ends inside the longer needle, the shorter needle MUST NOT
        // fire early and leak the leading prefix.
        let set = needle_set(&["sk_live_1234567890", "12345678"]);
        let mut pending = b"foo sk_live_12345678".to_vec();
        let (mut out, _) = set.scrub_step(&mut pending, false).unwrap();
        assert_eq!(out, b"foo ");
        assert_eq!(pending, b"sk_live_12345678");

        pending.extend_from_slice(b"90 bar");
        let (rest, changed) = set.scrub_step(&mut pending, false).unwrap();
        assert!(changed);
        out.extend_from_slice(&rest);
        assert!(pending.is_empty());
        assert_eq!(String::from_utf8(out).unwrap(), "foo [REDACTED] bar");
    }

    #[test]
    fn scrub_bytes_handles_non_utf8_headers_and_zero_copy_clean_headers() {
        let set = needle_set(&["sk_live_1234567890abcdef"]);
        let clean = b"application/json";
        assert!(matches!(
            set.scrub_bytes(clean),
            std::borrow::Cow::Borrowed(_)
        ));
        let mut raw = vec![0xff, 0xfe, b' '];
        raw.extend_from_slice(b"sk_live_1234567890abcdef");
        raw.push(0x80);
        let scrubbed = set.scrub_bytes(&raw);
        assert_eq!(&scrubbed[..3], &[0xff, 0xfe, b' ']);
        assert_eq!(&scrubbed[3..scrubbed.len() - 1], b"[REDACTED]");
        assert_eq!(*scrubbed.last().unwrap(), 0x80);
    }

    #[test]
    fn scrub_needles_extracts_basic_password_and_urlencoded_query() {
        let secret = keyden_types::SecretValue::new_str(
            r#"{"username":"svc","password":"super_secret_password_99"}"#.to_string(),
        );
        let rendered = render_credential(&ServiceCredential::Basic {}, &secret).unwrap();
        let needles = scrub_needles(&secret, &rendered);
        assert!(needles.iter().any(|n| n == "super_secret_password_99"));
        // Bare base64 token without "Basic " prefix is also included.
        assert!(needles
            .iter()
            .any(|n| !n.starts_with("Basic ") && n.contains("c3ZjOn")));

        let q_secret = keyden_types::SecretValue::new_str("sk_live+abc/def=123".to_string());
        let q_rendered = render_credential(
            &ServiceCredential::Query {
                name: "key".into(),
                template: None,
            },
            &q_secret,
        )
        .unwrap();
        let q_needles = scrub_needles(&q_secret, &q_rendered);
        assert!(q_needles.iter().any(|n| n == "sk_live%2Babc%2Fdef%3D123"));
    }
}
