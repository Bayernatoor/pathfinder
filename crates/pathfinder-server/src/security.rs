//! HTTP security middleware enforcing anti-DNS-rebinding `Host` allowlists,
//! strict non-wildcard `Origin` / `Sec-Fetch-Site` CSRF defense, constant-time hashed
//! Bearer token authentication, and no-store/framing/SSE-unbuffered response headers.

use std::collections::BTreeSet;
use std::fmt;
use std::hint::black_box;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bitcoin::hashes::{Hash, sha256};

use crate::error::ApiError;
use crate::state::AppState;

const HEADER_SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const HEADER_X_ACCEL_BUFFERING: HeaderName = HeaderName::from_static("x-accel-buffering");

/// Immutable HTTP security policy enforced on every request.
#[derive(Clone)]
pub struct SecurityPolicy {
    allowed_hosts: BTreeSet<String>,
    allowed_origins: BTreeSet<String>,
    api_token_sha256: Option<[u8; 32]>,
}

impl fmt::Debug for SecurityPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityPolicy")
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .field(
                "api_token",
                &self.api_token_sha256.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl SecurityPolicy {
    /// Build a localhost-safe [`SecurityPolicy`] for `bind`, augmented with explicit host/origin
    /// allowlists and an optional Bearer API token.
    #[must_use]
    pub fn for_bind(
        bind: SocketAddr,
        extra_hosts: &[String],
        extra_origins: &[String],
        api_token: Option<String>,
    ) -> Self {
        let mut allowed_hosts = BTreeSet::new();
        allowed_hosts.insert("localhost".to_string());
        allowed_hosts.insert("127.0.0.1".to_string());
        allowed_hosts.insert("::1".to_string());

        let bind_ip = bind.ip();
        if !bind_ip.is_unspecified() {
            allowed_hosts.insert(bind_ip.to_string().to_ascii_lowercase());
        }

        for raw in extra_hosts {
            let host = normalize_host_entry(raw);
            if !host.is_empty() {
                allowed_hosts.insert(host);
            }
        }

        let port = bind.port();
        let mut allowed_origins = BTreeSet::new();
        allowed_origins.insert(format!("http://localhost:{port}"));
        allowed_origins.insert(format!("http://127.0.0.1:{port}"));
        allowed_origins.insert(format!("http://[::1]:{port}"));
        if port == 80 {
            allowed_origins.insert("http://localhost".to_string());
            allowed_origins.insert("http://127.0.0.1".to_string());
            allowed_origins.insert("http://[::1]".to_string());
        }
        if !bind_ip.is_unspecified() {
            match bind_ip {
                IpAddr::V4(v4) => {
                    allowed_origins.insert(format!("http://{v4}:{port}"));
                    if port == 80 {
                        allowed_origins.insert(format!("http://{v4}"));
                    }
                }
                IpAddr::V6(v6) => {
                    allowed_origins.insert(format!("http://[{v6}]:{port}"));
                    if port == 80 {
                        allowed_origins.insert(format!("http://[{v6}]"));
                    }
                }
            }
        }

        for raw in extra_origins {
            let trimmed = raw.trim().trim_end_matches('/');
            // Never permit wildcard `*` CORS origins on a sovereign Bitcoin node API.
            if !trimmed.is_empty()
                && trimmed != "*"
                && (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            {
                allowed_origins.insert(trimmed.to_ascii_lowercase());
            }
        }

        let api_token_sha256 = api_token
            .filter(|t| !t.is_empty() && !t.bytes().any(|b| b <= 0x20 || b >= 0x7f))
            .map(|t| sha256::Hash::hash(t.as_bytes()).to_byte_array());

        Self {
            allowed_hosts,
            allowed_origins,
            api_token_sha256,
        }
    }

    /// Returns `true` when `host_header` matches the anti-DNS-rebinding host allowlist.
    #[must_use]
    pub fn is_host_allowed(&self, host_header: &str) -> bool {
        let Some(host) = extract_host_from_header(host_header) else {
            return false;
        };
        self.allowed_hosts.contains(&host)
    }

    /// Look up the canonical allowlisted origin matching `origin_header` (exact lowercase match;
    /// never reflects untrusted raw header text or trailing slashes).
    #[must_use]
    pub fn match_allowed_origin(&self, origin_header: &str) -> Option<&str> {
        if origin_header.is_empty() || origin_header != origin_header.trim() {
            return None;
        }
        let lower = origin_header.to_ascii_lowercase();
        self.allowed_origins.get(&lower).map(String::as_str)
    }

    /// Returns `true` when `origin_header` exactly matches an allowed browser origin.
    #[must_use]
    pub fn is_origin_allowed(&self, origin_header: &str) -> bool {
        self.match_allowed_origin(origin_header).is_some()
    }

    /// Verify optional Bearer token by hashing both values with SHA-256 and comparing fixed
    /// 32-byte digests in constant time (hides token length and avoids compiler short-circuiting).
    #[must_use]
    pub fn verify_bearer(&self, auth_header: Option<&str>) -> bool {
        let Some(expected_hash) = self.api_token_sha256 else {
            return true;
        };
        let Some(raw) = auth_header else {
            return false;
        };
        let Some(provided) = raw.strip_prefix("Bearer ") else {
            return false;
        };
        if provided.is_empty() {
            return false;
        }
        let provided_hash = sha256::Hash::hash(provided.as_bytes()).to_byte_array();
        ct_eq_32(&provided_hash, &expected_hash)
    }
}

/// Axum middleware enforcing Host, Origin/Sec-Fetch-Site/CORS, optional Bearer auth, and security headers.
pub(crate) async fn security_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let policy = &state.security;

    // 1. Anti-DNS-rebinding Host + Authority validation:
    //    - Reject duplicate or non-UTF-8 `Host` headers.
    //    - Require at least one of `Host` or URI authority (blocks HTTP/1.0 Host-less bypasses).
    //    - Validate every present authority against `allowed_hosts`, and require exact host match
    //      when both `Host` and URI authority are present.
    let mut host_iter = req.headers().get_all(header::HOST).iter();
    let header_host = match (host_iter.next(), host_iter.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return apply_security_headers(
                ApiError::Forbidden("duplicate Host header is not allowed".to_string())
                    .into_response(),
                None,
                false,
                false,
            );
        }
        (Some(val), None) => match val.to_str() {
            Ok(s) => match extract_host_from_header(s) {
                Some(h) if policy.allowed_hosts.contains(&h) => Some(h),
                _ => {
                    return apply_security_headers(
                        ApiError::Forbidden(
                            "Host header is not in the server allowlist".to_string(),
                        )
                        .into_response(),
                        None,
                        false,
                        false,
                    );
                }
            },
            Err(_) => {
                return apply_security_headers(
                    ApiError::Forbidden("invalid non-UTF-8 Host header".to_string())
                        .into_response(),
                    None,
                    false,
                    false,
                );
            }
        },
    };

    let uri_host = match req.uri().authority() {
        Some(auth) => match extract_host_from_header(auth.as_str()) {
            Some(h) if policy.allowed_hosts.contains(&h) => Some(h),
            _ => {
                return apply_security_headers(
                    ApiError::Forbidden("URI authority is not in the server allowlist".to_string())
                        .into_response(),
                    None,
                    false,
                    false,
                );
            }
        },
        None => None,
    };

    match (&header_host, &uri_host) {
        (None, None) => {
            return apply_security_headers(
                ApiError::Forbidden("missing required Host header".to_string()).into_response(),
                None,
                false,
                false,
            );
        }
        (Some(h), Some(u)) if h != u => {
            return apply_security_headers(
                ApiError::Forbidden("Host header does not match URI authority".to_string())
                    .into_response(),
                None,
                false,
                false,
            );
        }
        _ => {}
    }

    // 2. Strict Origin validation (anti-CSRF + explicit non-wildcard CORS; rejects duplicate/non-UTF-8).
    let mut origin_iter = req.headers().get_all(header::ORIGIN).iter();
    let matched_origin: Option<String> = match (origin_iter.next(), origin_iter.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return apply_security_headers(
                ApiError::Forbidden("duplicate Origin header is not allowed".to_string())
                    .into_response(),
                None,
                false,
                false,
            );
        }
        (Some(raw), None) => match raw.to_str() {
            Ok(origin_str) => match policy.match_allowed_origin(origin_str) {
                Some(canonical) => Some(canonical.to_string()),
                None => {
                    return apply_security_headers(
                        ApiError::Forbidden(
                            "Origin header is not in the server allowlist".to_string(),
                        )
                        .into_response(),
                        None,
                        false,
                        false,
                    );
                }
            },
            Err(_) => {
                return apply_security_headers(
                    ApiError::Forbidden("invalid non-UTF-8 Origin header".to_string())
                        .into_response(),
                    None,
                    false,
                    false,
                );
            }
        },
    };

    let is_ui_asset = is_static_ui_request(req.method(), req.uri().path());

    // 3. Defense-in-depth `Sec-Fetch-Site` check on API routes: blocks cross-site browser `GET`
    //    probes (e.g. `fetch(..., {mode: 'no-cors'})` / `<img>`) that omit `Origin`, while still
    //    allowing normal cross-site top-level navigation links into the static UI shell (`GET /`).
    if !is_ui_asset && matched_origin.is_none() {
        for sfs in req.headers().get_all(&HEADER_SEC_FETCH_SITE) {
            if let Ok(val) = sfs.to_str()
                && val.trim().eq_ignore_ascii_case("cross-site")
            {
                return apply_security_headers(
                    ApiError::Forbidden("cross-site requests are not allowed".to_string())
                        .into_response(),
                    None,
                    false,
                    false,
                );
            }
        }
    }

    // 4. Handle genuine CORS preflights cleanly for explicitly allowed origins only.
    if req.method() == Method::OPTIONS
        && matched_origin.is_some()
        && req
            .headers()
            .contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
    {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let headers = resp.headers_mut();
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
        return apply_security_headers(resp, matched_origin.as_deref(), true, false);
    }

    // 5. Optional constant-time Bearer token check on all non-static routes (static UI shell
    //    remains loadable so users can enter their Bearer token in-memory inside the browser UI).
    if !is_ui_asset {
        let mut auth_iter = req.headers().get_all(header::AUTHORIZATION).iter();
        let auth_header = match (auth_iter.next(), auth_iter.next()) {
            (None, _) => None,
            (Some(_), Some(_)) => {
                return apply_security_headers(
                    ApiError::Unauthorized("duplicate Authorization header".to_string())
                        .into_response(),
                    matched_origin.as_deref(),
                    false,
                    false,
                );
            }
            (Some(val), None) => val.to_str().ok(),
        };

        if !policy.verify_bearer(auth_header) {
            return apply_security_headers(
                ApiError::Unauthorized("missing or invalid Bearer API token".to_string())
                    .into_response(),
                matched_origin.as_deref(),
                false,
                false,
            );
        }
    }

    let resp = next.run(req).await;
    apply_security_headers(resp, matched_origin.as_deref(), false, is_ui_asset)
}

fn is_static_ui_request(method: &Method, path: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD) && crate::ui::is_static_ui_path(path)
}

fn apply_security_headers(
    mut resp: Response,
    allowed_origin: Option<&str>,
    is_preflight: bool,
    is_ui_asset: bool,
) -> Response {
    let is_sse = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/event-stream"));

    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, max-age=0"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(if is_ui_asset {
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        } else {
            "default-src 'none'; frame-ancestors 'none'"
        }),
    );
    if is_sse {
        headers.insert(HEADER_X_ACCEL_BUFFERING, HeaderValue::from_static("no"));
    }
    headers.insert(
        header::VARY,
        HeaderValue::from_static(if is_preflight {
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers"
        } else {
            "Origin"
        }),
    );
    if let Some(origin) = allowed_origin
        && let Ok(val) = HeaderValue::from_str(origin)
    {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
    }
    resp
}

fn normalize_host_entry(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    extract_host_from_header(trimmed).unwrap_or_else(|| trimmed.to_ascii_lowercase())
}

fn extract_host_from_header(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed.contains('\\')
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6_str, after) = rest.split_once(']')?;
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if port.parse::<u16>().is_err() {
                return None;
            }
        }
        let ip: IpAddr = ipv6_str.parse().ok()?;
        return Some(ip.to_string().to_ascii_lowercase());
    }
    let host_part = if let Some((h, p)) = trimmed.rsplit_once(':') {
        if h.contains(':') {
            // Unbracketed IPv6 literal without port.
            let ip: IpAddr = trimmed.parse().ok()?;
            return Some(ip.to_string().to_ascii_lowercase());
        }
        if p.parse::<u16>().is_err() {
            return None;
        }
        h
    } else {
        trimmed
    };

    if host_part.is_empty() {
        return None;
    }
    if let Ok(ip) = host_part.parse::<IpAddr>() {
        return Some(ip.to_string().to_ascii_lowercase());
    }
    // Strip at most one trailing DNS root dot (reject double-dot tricks like `localhost..`).
    let normalized = host_part.strip_suffix('.').unwrap_or(host_part);
    if normalized.is_empty() || normalized.ends_with('.') {
        return None;
    }
    Some(normalized.to_ascii_lowercase())
}

/// Constant-time 32-byte digest comparison with `black_box` to deter compiler short-circuiting.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= black_box(a[i]) ^ black_box(b[i]);
    }
    black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn host_and_origin_allowlists_reject_dns_rebinding_and_wildcards() {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
        let policy = SecurityPolicy::for_bind(
            bind,
            &["pathfinder.local".to_string()],
            &["*".to_string(), "http://pathfinder.local".to_string()],
            Some("s3cr3t-token".to_string()),
        );

        assert!(policy.is_host_allowed("127.0.0.1:3030"));
        assert!(policy.is_host_allowed("localhost:3030"));
        assert!(policy.is_host_allowed("localhost.:3030"));
        assert!(!policy.is_host_allowed("localhost..:3030"));
        assert!(policy.is_host_allowed("[::1]:3030"));
        assert!(policy.is_host_allowed("[0:0:0:0:0:0:0:1]:3030"));
        assert!(policy.is_host_allowed("pathfinder.local"));
        assert!(!policy.is_host_allowed("evil.com"));
        assert!(!policy.is_host_allowed("127.0.0.1:notaport"));

        assert_eq!(
            policy.match_allowed_origin("HTTP://127.0.0.1:3030"),
            Some("http://127.0.0.1:3030")
        );
        assert!(policy.is_origin_allowed("http://pathfinder.local"));
        assert!(!policy.is_origin_allowed("http://pathfinder.local/"));
        assert!(!policy.is_origin_allowed("https://evil.com"));
        assert!(!policy.is_origin_allowed("*"));

        assert!(policy.verify_bearer(Some("Bearer s3cr3t-token")));
        assert!(!policy.verify_bearer(Some("Bearer wrong")));
        assert!(!policy.verify_bearer(Some("Bearer ")));
        assert!(!policy.verify_bearer(None));
    }
}
