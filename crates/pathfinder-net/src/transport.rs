//! Shared transport policies, privacy-tier endpoint classification, exact
//! BTC-to-satoshi decimal parsing, bounded HTTP reading, and scripthash helpers.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use bitcoin::Script;
use bitcoin::hashes::{Hash, sha256};
use pathfinder_core::{BlockchainError, PrivacyTier};
use url::Url;

/// Default TCP/HTTP connection timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default per-request RPC/HTTP timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Default maximum response size for single HTTP responses or Electrum JSON lines (16 MiB).
/// A consensus-max 4 MB raw transaction is 8 MB hex; 16 MiB leaves headroom for JSON envelopes
/// while preventing OOM from misbehaving or hostile servers.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum response size for batched JSON-RPC HTTP responses (64 MiB).
pub const DEFAULT_MAX_BATCH_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

/// Default bounded concurrency for fan-out requests.
pub const DEFAULT_MAX_CONCURRENCY: usize = 8;

/// SOCKS5 proxy configuration (for Tor `.onion` hidden services or private tunnels).
#[derive(Clone, PartialEq, Eq)]
pub struct Socks5Config {
    /// Proxy `host:port` (for example, `"127.0.0.1:9050"`).
    pub addr: String,
    /// Optional SOCKS5 username (useful for Tor stream isolation).
    pub username: Option<String>,
    /// Optional SOCKS5 password (redacted in `Debug` output).
    pub password: Option<String>,
}

impl Socks5Config {
    /// Create a SOCKS5 configuration without authentication.
    #[must_use]
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            username: None,
            password: None,
        }
    }

    /// Attach optional username/password credentials (for example, Tor stream isolation).
    #[must_use]
    pub fn with_auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self.password = Some(password.into());
        self
    }

    /// Parse `addr` into `(host, port, embedded_user, embedded_pass)` cleanly, supporting both
    /// bare `host:port` (including bracketed IPv6 `[::1]:9050`) and `socks5h://[user:pass@]host:port`.
    #[cfg(feature = "socks")]
    pub(crate) fn parse_endpoint(
        &self,
    ) -> Result<(String, u16, Option<String>, Option<String>), BlockchainError> {
        let url = self.to_socks5h_url()?;
        let host = url
            .host_str()
            .ok_or_else(|| {
                BlockchainError::Transport("SOCKS5 proxy address missing host".to_string())
            })?
            .to_string();
        let port = url.port().ok_or_else(|| {
            BlockchainError::Transport("SOCKS5 proxy address missing port".to_string())
        })?;
        let user = if self.username.is_some() {
            self.username.clone()
        } else if !url.username().is_empty() {
            Some(url.username().to_string())
        } else {
            None
        };
        let pass = if self.password.is_some() {
            self.password.clone()
        } else {
            url.password().map(str::to_string)
        };
        Ok((host, port, user, pass))
    }

    /// Return a redacted display form of the proxy endpoint (never exposing embedded credentials).
    #[must_use]
    pub fn redacted_addr(&self) -> String {
        if self.addr.contains("://") {
            redact_url(&self.addr)
        } else {
            let synthetic = format!("socks5h://{}", self.addr);
            redact_url(&synthetic)
                .strip_prefix("socks5h://")
                .map_or_else(|| "<invalid-proxy>".to_string(), str::to_string)
        }
    }

    /// Build a `socks5h://` proxy URL so DNS resolution always occurs on the proxy side.
    #[cfg(feature = "socks")]
    pub(crate) fn to_socks5h_url(&self) -> Result<Url, BlockchainError> {
        let base = if self.addr.contains("://") {
            self.addr.clone()
        } else {
            format!("socks5h://{}", self.addr)
        };
        let mut parsed = Url::parse(&base)
            .map_err(|_| BlockchainError::Transport("invalid SOCKS5 proxy address".to_string()))?;
        // Always enforce `socks5h` scheme so hostnames (especially `.onion`) never resolve locally.
        if parsed.scheme() == "socks5" {
            let _ = parsed.set_scheme("socks5h");
        } else if parsed.scheme() != "socks5h" {
            return Err(BlockchainError::Transport(format!(
                "unsupported SOCKS5 proxy scheme '{}'; expected socks5h",
                parsed.scheme()
            )));
        }
        if let Some(ref user) = self.username {
            parsed
                .set_username(user)
                .map_err(|()| BlockchainError::Transport("invalid SOCKS5 username".to_string()))?;
        }
        if let Some(ref pass) = self.password {
            parsed
                .set_password(Some(pass))
                .map_err(|()| BlockchainError::Transport("invalid SOCKS5 password".to_string()))?;
        }
        Ok(parsed)
    }
}

impl fmt::Debug for Socks5Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Config")
            .field("addr", &self.redacted_addr())
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// TLS certificate verification policy for HTTPS and Electrum-over-TLS connections.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TlsVerify {
    /// Verify certificates against embedded WebPKI roots (default; works in scratch/distroless containers).
    #[default]
    SystemWebPki,
    /// Verify certificates against a custom PEM root CA bundle (for example, a StartOS local root CA).
    CustomCaPem(Vec<u8>),
    /// Pin the exact SHA-256 digest of the server's leaf DER certificate (ideal for self-signed Fulcrum certs).
    CertSha256Pin([u8; 32]),
    /// Skip certificate identity verification while keeping encrypted transport.
    ///
    /// Intended strictly for local LAN or ephemeral test servers; vulnerable to MITM on untrusted networks.
    InsecureSkipVerify,
}

impl fmt::Debug for TlsVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SystemWebPki => f.write_str("TlsVerify::SystemWebPki"),
            Self::CustomCaPem(pem) => {
                write!(f, "TlsVerify::CustomCaPem({} bytes)", pem.len())
            }
            Self::CertSha256Pin(pin) => {
                write!(f, "TlsVerify::CertSha256Pin({})", encode_hex(pin))
            }
            Self::InsecureSkipVerify => f.write_str("TlsVerify::InsecureSkipVerify"),
        }
    }
}

/// Parse the canonical hostname/IP from an HTTP(S) endpoint URL using the exact same
/// WHATWG `url::Url` parser used by `reqwest`, while rejecting backslashes in the
/// authority section to prevent URL parser differentials (for example,
/// `https://public.example\@127.0.0.1/api`).
pub fn parse_url_host(raw_url: &str) -> Result<String, BlockchainError> {
    let trimmed = raw_url.trim();
    let Some((_, after_scheme)) = trimmed.split_once("://") else {
        return Err(BlockchainError::Transport(format!(
            "invalid endpoint URL '{}': missing scheme",
            redact_url(trimmed)
        )));
    };
    let raw_authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    if raw_authority.contains('\\') {
        return Err(BlockchainError::Transport(format!(
            "invalid endpoint URL '{}': backslash not permitted in URL authority",
            redact_url(trimmed)
        )));
    }
    let parsed = Url::parse(trimmed).map_err(|e| {
        BlockchainError::Transport(format!(
            "invalid endpoint URL '{}': {e}",
            redact_url(trimmed)
        ))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(BlockchainError::Transport(format!(
            "unsupported endpoint URL scheme '{}'; expected http or https",
            parsed.scheme()
        )));
    }
    let host = parsed.host_str().ok_or_else(|| {
        BlockchainError::Transport(format!(
            "invalid endpoint URL '{}': missing hostname",
            redact_url(trimmed)
        ))
    })?;
    Ok(strip_host_brackets_and_dot(host).to_string())
}

/// Returns `true` when `host` is a Tor v3 `.onion` hostname.
#[must_use]
pub fn is_onion_host(host: &str) -> bool {
    let clean = strip_host_brackets_and_dot(host);
    clean.eq_ignore_ascii_case("onion")
        || clean
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.eq_ignore_ascii_case("onion"))
}

/// Enforce the anti-DNS-leak invariant: `.onion` hosts require an explicit SOCKS5 proxy.
pub fn validate_onion_proxy_policy(host: &str, has_socks5: bool) -> Result<(), BlockchainError> {
    if is_onion_host(host) && !has_socks5 {
        return Err(BlockchainError::Transport(
            "refusing to connect to .onion host without a SOCKS5 proxy (prevents local DNS leak)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Classify an endpoint hostname into its conservative [`PrivacyTier`].
///
/// Loopback, RFC 1918 private LANs, RFC 6598 CGNAT/Tailscale (`100.64.0.0/10`),
/// IPv6 ULA/link-local, and local node suffixes (`.local`, `.lan`, `.home.arpa`,
/// `.internal`, `.embassy`) classify as [`PrivacyTier::SovereignLocal`].
/// `.onion` hosts map to `onion_tier`; all other public hosts map to
/// [`PrivacyTier::PublicThirdParty`].
#[must_use]
pub fn classify_host_privacy_tier(host: &str, onion_tier: PrivacyTier) -> PrivacyTier {
    let clean = strip_host_brackets_and_dot(host);
    if clean.is_empty() {
        return PrivacyTier::PublicThirdParty;
    }

    if let Ok(ip) = clean.parse::<IpAddr>() {
        return if is_local_or_private_ip(ip) {
            PrivacyTier::SovereignLocal
        } else {
            PrivacyTier::PublicThirdParty
        };
    }

    let lower = clean.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
        || lower.ends_with(".internal")
        || lower.ends_with(".embassy")
    {
        return PrivacyTier::SovereignLocal;
    }

    if is_onion_host(&lower) {
        return onion_tier;
    }

    PrivacyTier::PublicThirdParty
}

fn strip_host_brackets_and_dot(host: &str) -> &str {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed.trim_end_matches('.')
}

fn is_local_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_local_or_private_v4(v4),
        IpAddr::V6(v6) => is_local_or_private_v6(v6),
    }
}

fn is_local_or_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || is_cgnat
}

fn is_local_or_private_v6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_local_or_private_v4(mapped);
    }
    let seg0 = ip.segments()[0];
    let is_ula = (seg0 & 0xfe00) == 0xfc00;
    let is_link_local = (seg0 & 0xffc0) == 0xfe80;
    ip.is_loopback() || is_ula || is_link_local
}

/// Remove any embedded userinfo (username/password) from a URL string before logging or formatting errors.
#[must_use]
pub fn redact_url(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut parsed) => {
            if !parsed.username().is_empty() || parsed.password().is_some() {
                let _ = parsed.set_username("REDACTED");
                let _ = parsed.set_password(None);
            }
            parsed.to_string()
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

/// Scan an arbitrary string (such as a transport error or log line) for every `scheme://...`
/// URL and redact any embedded userinfo credentials while preserving surrounding punctuation
/// and IPv6 bracketed hosts.
#[must_use]
pub fn redact_embedded_urls(raw: &str) -> String {
    if !raw.contains("://") {
        return raw.to_string();
    }

    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut cursor = 0usize;

    while let Some(rel_sep) = raw[cursor..].find("://") {
        let sep_pos = cursor + rel_sep;

        // Walk backwards across valid RFC 3986 scheme bytes (`[A-Za-z0-9+.-]`).
        let mut scheme_start = sep_pos;
        while scheme_start > cursor && is_scheme_byte(bytes[scheme_start - 1]) {
            scheme_start -= 1;
        }
        while scheme_start < sep_pos && !bytes[scheme_start].is_ascii_alphabetic() {
            scheme_start += 1;
        }

        if scheme_start == sep_pos {
            out.push_str(&raw[cursor..sep_pos + 3]);
            cursor = sep_pos + 3;
            continue;
        }

        // Scan forward until whitespace or hard quote/angle delimiters so passwords containing
        // `,`, `;`, `(`, `)`, or IPv6 `[::1]` stay inside the candidate URL.
        let mut url_end = sep_pos + 3;
        while url_end < bytes.len()
            && !bytes[url_end].is_ascii_whitespace()
            && !matches!(bytes[url_end], b'\'' | b'"' | b'<' | b'>')
        {
            url_end += 1;
        }

        // Trim only trailing sentence/wrapper punctuation outside balanced brackets/parens.
        while url_end > sep_pos + 3 {
            let last = bytes[url_end - 1];
            let slice = &bytes[sep_pos + 3..url_end];
            let should_trim = match last {
                b',' | b';' | b'.' | b'}' => true,
                b')' => {
                    let opens = slice.iter().filter(|&&b| b == b'(').count();
                    let closes = slice.iter().filter(|&&b| b == b')').count();
                    closes > opens
                }
                b']' => {
                    let opens = slice.iter().filter(|&&b| b == b'[').count();
                    let closes = slice.iter().filter(|&&b| b == b']').count();
                    closes > opens
                }
                _ => false,
            };
            if should_trim {
                url_end -= 1;
            } else {
                break;
            }
        }

        out.push_str(&raw[cursor..scheme_start]);
        let candidate = &raw[scheme_start..url_end];
        out.push_str(&redact_single_embedded_url(candidate));
        cursor = url_end;
    }

    out.push_str(&raw[cursor..]);
    out
}

fn redact_single_embedded_url(candidate: &str) -> String {
    if let Ok(mut parsed) = Url::parse(candidate) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("REDACTED");
            let _ = parsed.set_password(None);
            return parsed.to_string();
        }
        return candidate.to_string();
    }
    if let Some((scheme, rest)) = candidate.split_once("://") {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (auth, tail) = rest.split_at(auth_end);
        if let Some((_, host_part)) = auth.rsplit_once('@') {
            return format!("{scheme}://REDACTED@{host_part}{tail}");
        }
    }
    "<invalid-url>".to_string()
}

const fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

/// Sanitize a `reqwest::Error` so embedded URL credentials (including SOCKS5 proxy credentials
/// and origin-formatted URLs in nested `source()` errors) never leak into error strings,
/// while preserving the root transport/OS cause (e.g. connection refused, timed out) for diagnosis.
pub(crate) fn sanitize_reqwest_error(err: &reqwest::Error) -> String {
    use std::error::Error as StdError;

    let mut msg = err.to_string();
    let mut deepest: Option<String> = None;
    let mut current = err.source();
    let mut depth = 0usize;
    while let Some(src) = current
        && depth < 8
    {
        deepest = Some(src.to_string());
        current = src.source();
        depth += 1;
    }
    if let Some(root) = deepest
        && !root.is_empty()
        && !msg.contains(&root)
    {
        msg.push_str(": ");
        msg.push_str(&root);
    }
    if let Some(url) = err.url()
        && (!url.username().is_empty() || url.password().is_some())
    {
        let raw = url.as_str();
        let redacted = redact_url(raw);
        msg = msg.replace(raw, &redacted);
    }
    redact_embedded_urls(&msg)
}

/// Compute the Electrum 1.4 scripthash for `script`: byte-reversed `SHA-256(scriptPubKey)` lowercase hex.
#[must_use]
pub fn electrum_scripthash(script: &Script) -> String {
    let mut bytes = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    bytes.reverse();
    encode_hex(&bytes)
}

/// Compute the Esplora REST scripthash for `script`: standard big-endian `SHA-256(scriptPubKey)` lowercase hex.
#[must_use]
pub fn esplora_scripthash(script: &Script) -> String {
    let bytes = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    encode_hex(&bytes)
}

/// Encode bytes as lowercase hexadecimal.
#[must_use]
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decode an even-length hexadecimal string into bytes.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, BlockchainError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(BlockchainError::Decode(
            "hex string has odd length".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, BlockchainError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BlockchainError::Decode("invalid hex character".to_string())),
    }
}

/// Parse an exact BTC JSON numeric literal (for example `"0.29"`, `"0.00000001"`, `"1e-8"`)
/// directly into integer `u64` satoshis without `f64` precision drift.
pub fn parse_btc_raw_to_sats(raw: &str) -> Result<u64, BlockchainError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(BlockchainError::Decode("empty BTC amount".to_string()));
    }
    if s.starts_with('-') {
        return Err(BlockchainError::Decode(format!("negative BTC amount: {s}")));
    }
    let s = s.strip_prefix('+').unwrap_or(s);

    let (mantissa, exp10): (&str, i32) = match s.find(['e', 'E']) {
        Some(idx) => {
            let exp_str = &s[idx + 1..];
            let exp = exp_str.parse::<i32>().map_err(|_| {
                BlockchainError::Decode(format!("invalid exponent in BTC amount: {s}"))
            })?;
            (&s[..idx], exp)
        }
        None => (s, 0),
    };

    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((i, f)) => {
            if f.contains('.') {
                return Err(BlockchainError::Decode(format!(
                    "multiple decimal points in BTC amount: {s}"
                )));
            }
            (i, f)
        }
        None => (mantissa, ""),
    };

    if int_part.is_empty() && frac_part.is_empty() {
        return Err(BlockchainError::Decode(format!("invalid BTC amount: {s}")));
    }
    if !int_part.bytes().all(|b| b.is_ascii_digit())
        || !frac_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(BlockchainError::Decode(format!(
            "non-digit character in BTC amount: {s}"
        )));
    }

    // Collect significant digits as a base-10 integer scaled by 10^scale, where
    // satoshis = digits * 10^(8 + exp10 - frac_part.len()).
    let mut digits = Vec::with_capacity(int_part.len() + frac_part.len());
    digits.extend_from_slice(int_part.as_bytes());
    digits.extend_from_slice(frac_part.as_bytes());

    let frac_len = i32::try_from(frac_part.len())
        .map_err(|_| BlockchainError::Decode("BTC fractional part too long".to_string()))?;
    let total_shift = 8i32
        .checked_add(exp10)
        .and_then(|v| v.checked_sub(frac_len))
        .ok_or_else(|| BlockchainError::Decode(format!("exponent overflow in BTC amount: {s}")))?;

    if total_shift < 0 {
        let drop_count = total_shift.unsigned_abs() as usize;
        if drop_count >= digits.len() {
            if digits.iter().any(|&b| b != b'0') {
                return Err(BlockchainError::Decode(format!(
                    "sub-satoshi precision in BTC amount: {s}"
                )));
            }
            return Ok(0);
        }
        let split = digits.len() - drop_count;
        if digits[split..].iter().any(|&b| b != b'0') {
            return Err(BlockchainError::Decode(format!(
                "sub-satoshi precision in BTC amount: {s}"
            )));
        }
        digits.truncate(split);
    }

    let mut value: u64 = 0;
    for &b in &digits {
        let d = u64::from(b - b'0');
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or_else(|| BlockchainError::Decode(format!("BTC amount overflows u64: {s}")))?;
    }

    if total_shift > 0 {
        for _ in 0..total_shift {
            if value == 0 {
                break;
            }
            value = value
                .checked_mul(10)
                .ok_or_else(|| BlockchainError::Decode(format!("BTC amount overflows u64: {s}")))?;
        }
    }

    Ok(value)
}

/// Read an HTTP response body enforcing a hard `max_bytes` cap.
pub(crate) async fn read_bounded_body(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, BlockchainError> {
    if let Some(len) = response.content_length()
        && usize::try_from(len).map_or(true, |n| n > max_bytes)
    {
        return Err(BlockchainError::Decode(format!(
            "HTTP response Content-Length ({len} bytes) exceeds limit ({max_bytes} bytes)"
        )));
    }

    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| BlockchainError::Transport(sanitize_reqwest_error(&e)))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(BlockchainError::Decode(format!(
                "HTTP response body exceeded maximum allowed size ({max_bytes} bytes)"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Build a configured `reqwest::Client` honoring timeouts, SOCKS5 proxy, and TLS policy.
pub(crate) fn build_http_client(
    url: &Url,
    connect_timeout: Duration,
    request_timeout: Duration,
    socks5_proxy: Option<&Socks5Config>,
    tls_verify: &TlsVerify,
) -> Result<reqwest::Client, BlockchainError> {
    let host = url.host_str().unwrap_or("");
    validate_onion_proxy_policy(host, socks5_proxy.is_some())?;

    let is_https = url.scheme().eq_ignore_ascii_case("https");
    #[cfg(not(feature = "tls"))]
    if is_https {
        return Err(BlockchainError::Transport(
            "HTTPS endpoints require the `tls` feature on pathfinder-net".to_string(),
        ));
    }

    // Disable ambient `HTTP_PROXY`/`ALL_PROXY` env auto-detection so local Bitcoin Core
    // credentials and sovereign queries are never silently routed through a system proxy.
    #[cfg_attr(not(any(feature = "tls", feature = "socks")), allow(unused_mut))]
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("pathfinder-net/", env!("CARGO_PKG_VERSION")));

    if let Some(proxy_cfg) = socks5_proxy {
        #[cfg(feature = "socks")]
        {
            let proxy_url = proxy_cfg.to_socks5h_url()?;
            let proxy = reqwest::Proxy::all(proxy_url.as_str()).map_err(|e| {
                BlockchainError::Transport(format!(
                    "invalid SOCKS5 proxy config: {}",
                    sanitize_reqwest_error(&e)
                ))
            })?;
            builder = builder.proxy(proxy);
        }
        #[cfg(not(feature = "socks"))]
        {
            let _ = proxy_cfg;
            return Err(BlockchainError::Transport(
                "SOCKS5 proxy support requires the `socks` feature on pathfinder-net".to_string(),
            ));
        }
    }

    #[cfg(feature = "tls")]
    if is_https {
        let rustls_cfg = crate::tls::build_rustls_client_config(tls_verify, &[b"h2", b"http/1.1"])?;
        builder = builder.use_preconfigured_tls((*rustls_cfg).clone());
    }
    #[cfg(not(feature = "tls"))]
    {
        let _ = (is_https, tls_verify);
    }

    builder.build().map_err(|e| {
        BlockchainError::Transport(format!(
            "failed to build HTTP client: {}",
            sanitize_reqwest_error(&e)
        ))
    })
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;
    use bitcoin::WPubkeyHash;

    use super::*;

    #[test]
    fn btc_decimal_parser_is_exact() {
        assert_eq!(parse_btc_raw_to_sats("0").unwrap(), 0);
        assert_eq!(parse_btc_raw_to_sats("0.00000000").unwrap(), 0);
        assert_eq!(parse_btc_raw_to_sats("0.00000001").unwrap(), 1);
        assert_eq!(parse_btc_raw_to_sats("1e-8").unwrap(), 1);
        assert_eq!(parse_btc_raw_to_sats("0.29").unwrap(), 29_000_000);
        assert_eq!(parse_btc_raw_to_sats("0.10000001").unwrap(), 10_000_001);
        assert_eq!(
            parse_btc_raw_to_sats("21000000").unwrap(),
            2_100_000_000_000_000
        );
        assert_eq!(parse_btc_raw_to_sats("1.5e-5").unwrap(), 1_500);
        assert_eq!(parse_btc_raw_to_sats("0.0000000100").unwrap(), 1);

        assert!(parse_btc_raw_to_sats("-0.01").is_err());
        assert!(parse_btc_raw_to_sats("0.000000001").is_err());
        assert!(parse_btc_raw_to_sats("1e-9").is_err());
        assert!(parse_btc_raw_to_sats("abc").is_err());
    }

    #[test]
    fn host_privacy_tier_and_onion_guard() {
        assert_eq!(
            classify_host_privacy_tier("127.0.0.1", PrivacyTier::SelfHostedTor),
            PrivacyTier::SovereignLocal
        );
        assert_eq!(
            classify_host_privacy_tier("[::1]", PrivacyTier::SelfHostedTor),
            PrivacyTier::SovereignLocal
        );
        assert_eq!(
            classify_host_privacy_tier("192.168.1.42", PrivacyTier::SelfHostedTor),
            PrivacyTier::SovereignLocal
        );
        assert_eq!(
            classify_host_privacy_tier("100.88.12.3", PrivacyTier::SelfHostedTor),
            PrivacyTier::SovereignLocal
        );
        assert_eq!(
            classify_host_privacy_tier("bitcoind.embassy", PrivacyTier::SelfHostedTor),
            PrivacyTier::SovereignLocal
        );
        assert_eq!(
            classify_host_privacy_tier("mynode.local", PrivacyTier::SelfHostedTor),
            PrivacyTier::SovereignLocal
        );
        assert_eq!(
            classify_host_privacy_tier("abc123.onion", PrivacyTier::SelfHostedTor),
            PrivacyTier::SelfHostedTor
        );
        assert_eq!(
            classify_host_privacy_tier("abc123.onion", PrivacyTier::PublicThirdParty),
            PrivacyTier::PublicThirdParty
        );
        assert_eq!(
            classify_host_privacy_tier("mempool.space", PrivacyTier::SelfHostedTor),
            PrivacyTier::PublicThirdParty
        );

        assert!(validate_onion_proxy_policy("abc123.onion", false).is_err());
        assert!(validate_onion_proxy_policy("abc123.onion", true).is_ok());
    }

    #[test]
    fn scripthash_electrum_is_byte_reverse_of_esplora() {
        let script = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x42; 20]));
        let elec = electrum_scripthash(script.as_script());
        let esp = esplora_scripthash(script.as_script());
        assert_eq!(elec.len(), 64);
        assert_eq!(esp.len(), 64);
        let mut elec_bytes = decode_hex(&elec).unwrap();
        elec_bytes.reverse();
        assert_eq!(encode_hex(&elec_bytes), esp);
    }

    #[test]
    fn debug_and_url_redaction_hide_secrets() {
        let cfg = Socks5Config::new("127.0.0.1:9050").with_auth("toruser", "super-secret-pass");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-pass"));
        assert!(dbg.contains("REDACTED"));

        let red = redact_url("http://rpcuser:rpcsecret@127.0.0.1:8332/");
        assert!(!red.contains("rpcsecret"));
        assert!(!red.contains("rpcuser"));

        let cases = [
            "proxy failed: socks5h://toruser:p,s;e(c)ret@127.0.0.1:9050/ (timeout)",
            "error contacting (http://alice:p,secret@127.0.0.1:8332/)",
            "ipv6 [http://bob:h(u)nter2@[::1]:8332/wallet]",
            "origin only https://carol:s;3cr3t@node.local:8443",
        ];
        for raw in cases {
            let clean = redact_embedded_urls(raw);
            for leaked in [
                "p,s;e(c)ret",
                "p,secret",
                "h(u)nter2",
                "s;3cr3t",
                "toruser",
                "alice",
                "bob",
                "carol",
            ] {
                assert!(!clean.contains(leaked), "leaked {leaked} in: {clean}");
            }
            assert!(clean.contains("REDACTED"), "expected REDACTED in: {clean}");
        }
        assert!(redact_embedded_urls("ipv6 [http://bob:pw@[::1]:8332/]").contains("[::1]:8332"));
    }

    #[tokio::test]
    async fn sanitize_reqwest_error_preserves_root_cause_and_redacts_credentials() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let url = format!("http://alice:super-secret-rpc-pass@127.0.0.1:{port}/");
        let err = client.get(&url).send().await.unwrap_err();
        let sanitized = sanitize_reqwest_error(&err);
        assert!(
            !sanitized.contains("super-secret-rpc-pass"),
            "password leaked: {sanitized}"
        );
        assert!(!sanitized.contains("alice"), "username leaked: {sanitized}");
        assert!(
            sanitized.to_ascii_lowercase().contains("refused")
                || sanitized.to_ascii_lowercase().contains("os error"),
            "root OS cause missing: {sanitized}"
        );
    }
}
