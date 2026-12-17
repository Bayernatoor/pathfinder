//! Structured JSON HTTP error responses with credential redaction and control-character sanitization.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pathfinder_core::BlockchainError;
use pathfinder_graph::TraceError;
use pathfinder_net::redact_url;
use serde::Serialize;

/// Structured JSON envelope returned for all HTTP errors.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorEnvelope {
    /// Structured error payload.
    pub error: ErrorDetail,
}

/// Machine-readable error code and sanitized human-readable message.
#[derive(Debug, Clone, Serialize)]
pub struct ErrorDetail {
    /// Stable snake_case error code.
    pub code: &'static str,
    /// Human-readable error description (control characters and embedded URL credentials stripped).
    pub message: String,
}

/// Unified HTTP error type for `pathfinder-server` handlers and middleware.
#[derive(Debug)]
pub enum ApiError {
    /// Malformed input, invalid parameters, or integrity check failure (`400 Bad Request`).
    BadRequest {
        /// Machine-readable error code.
        code: &'static str,
        /// Sanitized detail message.
        message: String,
    },
    /// Missing or invalid Bearer API token (`401 Unauthorized`).
    Unauthorized(String),
    /// Disallowed `Host`, `Origin`, or `Sec-Fetch-Site` header (`403 Forbidden`).
    Forbidden(String),
    /// Requested route, transaction, or resource was not found (`404 Not Found`).
    NotFound(String),
    /// HTTP method not allowed for route (`405 Method Not Allowed`).
    MethodNotAllowed(String),
    /// Request body or collection exceeded configured size/count limit (`413 Payload Too Large`).
    PayloadTooLarge(String),
    /// Unsupported or missing `Content-Type` header (`415 Unsupported Media Type`).
    UnsupportedMediaType(String),
    /// Concurrency semaphore saturated or upstream rate limited (`429 Too Many Requests`).
    TooManyRequests(String),
    /// Upstream blockchain backend returned a transport or protocol error (`502 Bad Gateway`).
    BadGateway(String),
    /// Server is running in offline mode or backend lacks required capability (`503 Service Unavailable`).
    ServiceUnavailable(String),
    /// Upstream blockchain backend timed out (`504 Gateway Timeout`).
    GatewayTimeout(String),
    /// Unexpected internal error (`500 Internal Server Error`).
    Internal(String),
}

impl ApiError {
    /// Construct a `400 Bad Request` error.
    #[must_use]
    pub fn bad_request(code: &'static str, message: impl Into<String>) -> Self {
        Self::BadRequest {
            code,
            message: sanitize_error_text(&message.into()),
        }
    }

    /// Map a [`BlockchainError`] to the most accurate HTTP status and error code.
    #[must_use]
    pub fn from_blockchain(err: &BlockchainError) -> Self {
        let msg = sanitize_error_text(&err.to_string());
        match err {
            BlockchainError::NotFound(_) => Self::NotFound(msg),
            BlockchainError::RateLimited { .. } => Self::TooManyRequests(msg),
            BlockchainError::UnsupportedCapability { .. } => Self::ServiceUnavailable(msg),
            BlockchainError::AuthFailed(_) => Self::BadGateway(msg),
            BlockchainError::Cancelled => Self::ServiceUnavailable(msg),
            BlockchainError::Transport(_) if is_timeout_message(&msg) => Self::GatewayTimeout(msg),
            _ => Self::BadGateway(msg),
        }
    }

    /// Map a [`TraceError`] to an HTTP status and error code.
    #[must_use]
    pub fn from_trace(err: &TraceError) -> Self {
        match err {
            TraceError::InvalidConfig(msg) => Self::bad_request("invalid_trace_config", msg),
            TraceError::InvalidSeedOutpoint { .. } => {
                Self::bad_request("invalid_seed_outpoint", err.to_string())
            }
            TraceError::UnsupportedCapability { .. } => {
                Self::ServiceUnavailable(sanitize_error_text(&err.to_string()))
            }
            TraceError::SeedFetchFailed(be) => Self::from_blockchain(be),
            _ => Self::Internal(sanitize_error_text(&err.to_string())),
        }
    }

    /// Return `(StatusCode, code, message)` for logging or SSE error events.
    #[must_use]
    pub fn parts(&self) -> (StatusCode, &'static str, String) {
        match self {
            Self::BadRequest { code, message } => (StatusCode::BAD_REQUEST, code, message.clone()),
            Self::Unauthorized(msg) => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                sanitize_error_text(msg),
            ),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, "forbidden", sanitize_error_text(msg)),
            Self::NotFound(msg) => (StatusCode::NOT_FOUND, "not_found", sanitize_error_text(msg)),
            Self::MethodNotAllowed(msg) => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                sanitize_error_text(msg),
            ),
            Self::PayloadTooLarge(msg) => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                sanitize_error_text(msg),
            ),
            Self::UnsupportedMediaType(msg) => (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                sanitize_error_text(msg),
            ),
            Self::TooManyRequests(msg) => (
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                sanitize_error_text(msg),
            ),
            Self::BadGateway(msg) => (
                StatusCode::BAD_GATEWAY,
                "backend_error",
                sanitize_error_text(msg),
            ),
            Self::ServiceUnavailable(msg) => (
                StatusCode::SERVICE_UNAVAILABLE,
                "service_unavailable",
                sanitize_error_text(msg),
            ),
            Self::GatewayTimeout(msg) => (
                StatusCode::GATEWAY_TIMEOUT,
                "backend_timeout",
                sanitize_error_text(msg),
            ),
            Self::Internal(msg) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                sanitize_error_text(msg),
            ),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = self.parts();
        let body = Json(ErrorEnvelope {
            error: ErrorDetail { code, message },
        });
        let mut resp = (status, body).into_response();
        if status == StatusCode::UNAUTHORIZED {
            resp.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"pathfinder\""),
            );
        }
        resp
    }
}

fn is_timeout_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("timed out") || lower.contains("timeout")
}

/// Sanitize error text by redacting any embedded URL credentials and stripping C0/C1 controls.
#[must_use]
pub fn sanitize_error_text(raw: &str) -> String {
    let redacted = redact_embedded_urls(raw);
    let mut out = String::with_capacity(redacted.len());
    for ch in redacted.chars() {
        if ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

/// Scan `raw` for every `scheme://...` URL (even when immediately preceded by punctuation like
/// `error:http://...` or `url=https://...`) and redact any userinfo credentials cleanly.
fn redact_embedded_urls(raw: &str) -> String {
    if !raw.contains("://") {
        return raw.to_string();
    }

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;

    while let Some(rel_sep) = raw[cursor..].find("://") {
        let sep_pos = cursor + rel_sep;

        // Walk backwards across valid RFC 3986 scheme bytes (`[A-Za-z0-9+.-]`, stopping at `:`).
        let mut scheme_start = sep_pos;
        while scheme_start > cursor && is_scheme_byte(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        // RFC 3986 schemes must begin with an ASCII letter.
        while scheme_start < sep_pos && !bytes[scheme_start].is_ascii_alphabetic() {
            scheme_start += 1;
        }

        if scheme_start == sep_pos {
            // Bare `://` without a valid scheme prefix; emit through separator and continue.
            out.push_str(&raw[cursor..sep_pos + 3]);
            cursor = sep_pos + 3;
            continue;
        }

        // Walk forward from `sep_pos + 3` until a URL delimiter.
        let mut url_end = sep_pos + 3;
        while url_end < bytes.len() && !is_url_delimiter(bytes[url_end]) {
            url_end += 1;
        }

        out.push_str(&raw[cursor..scheme_start]);
        let candidate = &raw[scheme_start..url_end];
        let redacted = redact_single_url(candidate);
        out.push_str(&redacted);
        cursor = url_end;
    }

    out.push_str(&raw[cursor..]);
    out
}

fn redact_single_url(candidate: &str) -> String {
    let via_parser = redact_url(candidate);
    // Belt-and-suspenders: if `redact_url` fell back to `<invalid-url>` or kept an `@` inside
    // the authority section, strip any `userinfo@` segment explicitly.
    if let Some((scheme, rest)) = via_parser.split_once("://") {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (auth, tail) = rest.split_at(auth_end);
        if let Some((_, host_part)) = auth.rsplit_once('@') {
            return format!("{scheme}://[REDACTED]@{host_part}{tail}");
        }
    }
    via_parser
}

const fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

const fn is_url_delimiter(b: u8) -> bool {
    b.is_ascii_whitespace()
        || matches!(
            b,
            b'\'' | b'"' | b'<' | b'>' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',' | b';'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_error_text_redacts_url_credentials_and_controls() {
        let cases = [
            "failed contacting (http://user:secret@192.168.8.131:8332/)\n\x1b[31mbad",
            "error:http://rpcuser:s3cr3t@127.0.0.1:8332/wallet",
            "proxy:socks5h://toruser:torpass@127.0.0.1:9050",
            "url=https://alice:hunter2@node.local:8443/api",
            "[http://u:p@10.0.0.5:8332]",
        ];
        for raw in cases {
            let clean = sanitize_error_text(raw);
            assert!(!clean.contains("secret"), "leaked in: {clean}");
            assert!(!clean.contains("s3cr3t"), "leaked in: {clean}");
            assert!(!clean.contains("torpass"), "leaked in: {clean}");
            assert!(!clean.contains("hunter2"), "leaked in: {clean}");
            assert!(!clean.contains(":p@"), "leaked in: {clean}");
            assert!(!clean.contains('\x1b'), "control char in: {clean}");
        }
    }
}
