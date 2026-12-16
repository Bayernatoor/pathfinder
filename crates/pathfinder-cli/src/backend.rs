//! Sovereign-first blockchain backend factory wiring [`BackendArgs`] to
//! `pathfinder-net` clients, `CompositeDataSource`, and `CachingDataSource`.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use bitcoin::Network;
use pathfinder_core::{BlockchainDataSource, PrivacyTier};
use pathfinder_net::{
    BitcoinRpcClient, BitcoinRpcConfig, CachingDataSource, CompositeDataSource, ElectrumClient,
    ElectrumConfig, ElectrumTransport, EsploraClient, EsploraConfig, RpcAuth, Socks5Config,
    TlsVerify, classify_host_privacy_tier, is_onion_host,
};

use crate::args::BackendArgs;

/// Maximum size for local credential or PEM CA files read by the backend factory (1 MiB).
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Structured clients constructed from [`BackendArgs`] before optional caching/composition.
pub(crate) enum BuiltClients {
    Rpc(BitcoinRpcClient),
    Electrum(ElectrumClient),
    Esplora(EsploraClient),
    RpcElectrum(BitcoinRpcClient, ElectrumClient),
    RpcEsplora(BitcoinRpcClient, EsploraClient),
}

impl BuiltClients {
    pub(crate) fn into_data_source(
        self,
        no_cache: bool,
        warn_public: bool,
    ) -> Result<Box<dyn BlockchainDataSource>, String> {
        let source: Box<dyn BlockchainDataSource> = match self {
            Self::Rpc(rpc) => wrap_optional_cache(rpc, no_cache),
            Self::Electrum(elec) => wrap_optional_cache(elec, no_cache),
            Self::Esplora(esp) => wrap_optional_cache(esp, no_cache),
            Self::RpcElectrum(rpc, elec) => {
                let comp = CompositeDataSource::new(rpc, elec).map_err(|e| {
                    format!("failed to compose Bitcoin Core + Electrum backends: {e}")
                })?;
                wrap_optional_cache(comp, no_cache)
            }
            Self::RpcEsplora(rpc, esp) => {
                let comp = CompositeDataSource::new(rpc, esp).map_err(|e| {
                    format!("failed to compose Bitcoin Core + Esplora backends: {e}")
                })?;
                wrap_optional_cache(comp, no_cache)
            }
        };

        if warn_public && source.privacy_tier() == PrivacyTier::PublicThirdParty {
            eprintln!(
                "[PRIVACY WARNING] Connected to PublicThirdParty backend ({}) - queried txids and scripts are visible to this third party.",
                source.backend_name()
            );
        }

        Ok(source)
    }
}

/// Build the concrete `pathfinder-net` client(s) from [`BackendArgs`].
pub(crate) fn build_clients(args: &BackendArgs) -> Result<BuiltClients, String> {
    if !args.has_any_backend() {
        return Err(concat!(
            "no blockchain backend configured. Configure a sovereign node or explicit indexer:\n",
            "  Bitcoin Core RPC:   --rpc-url http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie\n",
            "  Core + Electrs:     --rpc-url http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --electrum 127.0.0.1:50001\n",
            "  Fulcrum (TLS):      --electrum 127.0.0.1:50002 --electrum-tls --tls-pin-sha256 <64-hex>\n",
            "  Esplora (local):    --esplora http://127.0.0.1:3000\n",
            "  Esplora (public):   --esplora https://mempool.space/api  (leaks queried txids to third party)"
        )
        .to_string());
    }

    if args.electrum.is_some() && args.esplora.is_some() {
        return Err(
            "specify either --electrum or --esplora as the spend-index backend, not both"
                .to_string(),
        );
    }

    if args.timeout_secs == 0 {
        return Err("--timeout-secs must be at least 1".to_string());
    }

    let network: Network = args.network.into();
    let timeout = Duration::from_secs(args.timeout_secs);
    let tls_verify = resolve_tls_verify(args)?;
    let socks5 = args
        .socks5
        .as_deref()
        .map(|s| Socks5Config::new(s.trim().to_string()));

    let rpc_client = match args.rpc_url.as_deref() {
        Some(url) => {
            let trimmed = url.trim();
            let auth = resolve_rpc_auth(args)?;
            let mut cfg = BitcoinRpcConfig::new(trimmed, auth, network);
            cfg.request_timeout = timeout;
            let host = extract_url_host(trimmed).unwrap_or_default();
            cfg.socks5_proxy = socks5_for_host(socks5.as_ref(), &host, args.socks5_local);
            cfg.tls_verify = tls_verify.clone();
            Some(
                BitcoinRpcClient::new(cfg)
                    .map_err(|e| format!("failed to initialize Bitcoin Core RPC client: {e}"))?,
            )
        }
        None => None,
    };

    let electrum_client = match args.electrum.as_deref() {
        Some(endpoint) => {
            let (host, port) = parse_host_port(endpoint)?;
            let transport = if args.electrum_tls {
                ElectrumTransport::Tls(tls_verify.clone())
            } else {
                ElectrumTransport::Tcp
            };
            let electrum_socks = socks5_for_host(socks5.as_ref(), &host, args.socks5_local);
            let mut cfg = ElectrumConfig::new(host, port, transport, network);
            cfg.request_timeout = timeout;
            cfg.socks5_proxy = electrum_socks;
            Some(
                ElectrumClient::new(cfg)
                    .map_err(|e| format!("failed to initialize Electrum client: {e}"))?,
            )
        }
        None => None,
    };

    let esplora_client = match args.esplora.as_deref() {
        Some(base_url) => {
            let trimmed = base_url.trim();
            let mut cfg = EsploraConfig::new(trimmed, network);
            cfg.request_timeout = timeout;
            let host = extract_url_host(trimmed).unwrap_or_default();
            cfg.socks5_proxy = socks5_for_host(socks5.as_ref(), &host, args.socks5_local);
            cfg.tls_verify = tls_verify;
            let has_socks5 = cfg.socks5_proxy.is_some();
            if args.esplora_self_hosted {
                apply_esplora_self_hosted(&mut cfg, trimmed, has_socks5)?;
            }
            Some(
                EsploraClient::new(cfg)
                    .map_err(|e| format!("failed to initialize Esplora client: {e}"))?,
            )
        }
        None => None,
    };

    match (rpc_client, electrum_client, esplora_client) {
        (Some(rpc), Some(elec), None) => Ok(BuiltClients::RpcElectrum(rpc, elec)),
        (Some(rpc), None, Some(esp)) => Ok(BuiltClients::RpcEsplora(rpc, esp)),
        (Some(rpc), None, None) => Ok(BuiltClients::Rpc(rpc)),
        (None, Some(elec), None) => Ok(BuiltClients::Electrum(elec)),
        (None, None, Some(esp)) => Ok(BuiltClients::Esplora(esp)),
        _ => Err("invalid backend combination".to_string()),
    }
}

/// Construct a boxed [`BlockchainDataSource`] from CLI/env [`BackendArgs`].
pub fn build_data_source(
    args: &BackendArgs,
    warn_public: bool,
) -> Result<Box<dyn BlockchainDataSource>, String> {
    build_clients(args)?.into_data_source(args.no_cache, warn_public)
}

/// Select whether to route `host` through the configured SOCKS5 proxy.
///
/// `.onion` and public endpoints ALWAYS use `--socks5` when configured.
/// Loopback, RFC 1918 LAN, Tailscale, and local suffixes (`SovereignLocal`) bypass
/// `--socks5` by default so hybrid sovereign stacks (LAN Bitcoin Core RPC + Tor Electrs)
/// work seamlessly without Tor rejecting private LAN IPs. Pass `--socks5-local` to force
/// local endpoints through the proxy (for example, an SSH `-D` tunnel).
fn socks5_for_host(
    socks5: Option<&Socks5Config>,
    host: &str,
    proxy_local: bool,
) -> Option<Socks5Config> {
    let proxy = socks5?;
    if !proxy_local
        && classify_host_privacy_tier(host, PrivacyTier::SelfHostedTor)
            == PrivacyTier::SovereignLocal
    {
        return None;
    }
    Some(proxy.clone())
}

/// Apply `--esplora-self-hosted` safely:
/// - Never downgrades a loopback/LAN host already classified as `SovereignLocal`.
/// - Requires `.onion` or an explicit `--socks5` tunnel before classifying as `SelfHostedTor`,
///   preventing accidental suppression of `PublicThirdParty` warnings on clearnet public APIs.
fn apply_esplora_self_hosted(
    cfg: &mut EsploraConfig,
    base_url: &str,
    has_socks5: bool,
) -> Result<(), String> {
    let host = extract_url_host(base_url)
        .ok_or_else(|| "invalid --esplora URL: missing hostname".to_string())?;
    if classify_host_privacy_tier(&host, PrivacyTier::PublicThirdParty)
        == PrivacyTier::SovereignLocal
    {
        return Ok(());
    }
    if is_onion_host(&host) || has_socks5 {
        cfg.privacy_tier = Some(PrivacyTier::SelfHostedTor);
        Ok(())
    } else {
        Err(
            "--esplora-self-hosted on a non-local clearnet URL requires --socks5 (or use a .onion / local LAN endpoint)"
                .to_string(),
        )
    }
}

fn extract_url_host(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://").map(|(_, rest)| rest)?;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some(rest) = host_port.strip_prefix('[') {
        rest.split_once(']').map(|(h, _)| h.to_string())
    } else {
        Some(
            host_port
                .rsplit_once(':')
                .map_or(host_port, |(h, _)| h)
                .to_string(),
        )
    }
}

fn wrap_optional_cache<C: BlockchainDataSource + 'static>(
    inner: C,
    no_cache: bool,
) -> Box<dyn BlockchainDataSource> {
    if no_cache {
        Box::new(inner)
    } else {
        Box::new(CachingDataSource::new(inner))
    }
}

fn resolve_rpc_auth(args: &BackendArgs) -> Result<RpcAuth, String> {
    let env_pass = std::env::var("PATHFINDER_RPC_PASS")
        .ok()
        .filter(|s| !s.is_empty());

    if let Some(ref cookie) = args.rpc_cookie {
        if args.rpc_user.is_some() || env_pass.is_some() || args.rpc_pass_file.is_some() {
            return Err(
                "specify either --rpc-cookie or --rpc-user with --rpc-pass-file / PATHFINDER_RPC_PASS, not both"
                    .to_string(),
            );
        }
        return Ok(RpcAuth::CookieFile(cookie.clone()));
    }

    match (&args.rpc_user, env_pass, &args.rpc_pass_file) {
        (Some(_), Some(_), Some(_)) => {
            Err("specify either PATHFINDER_RPC_PASS or --rpc-pass-file, not both".to_string())
        }
        (Some(user), Some(pass), None) => Ok(RpcAuth::UserPass {
            username: user.clone(),
            password: pass,
        }),
        (Some(user), None, Some(pass_file)) => {
            let bytes = read_bounded_file(pass_file, MAX_CONFIG_FILE_BYTES)?;
            let text = String::from_utf8(bytes).map_err(|_| {
                format!(
                    "RPC password file '{}' is not valid UTF-8",
                    pass_file.display()
                )
            })?;
            let password = text.trim_end_matches(['\r', '\n']).to_string();
            Ok(RpcAuth::UserPass {
                username: user.clone(),
                password,
            })
        }
        (Some(_), None, None) => Err(
            "--rpc-user requires --rpc-pass-file or PATHFINDER_RPC_PASS environment variable"
                .to_string(),
        ),
        (None, Some(_), _) | (None, _, Some(_)) => {
            Err("RPC password provided without --rpc-user / PATHFINDER_RPC_USER".to_string())
        }
        (None, None, None) => Ok(RpcAuth::None),
    }
}

fn resolve_tls_verify(args: &BackendArgs) -> Result<TlsVerify, String> {
    match (&args.tls_ca, &args.tls_pin_sha256) {
        (Some(_), Some(_)) => {
            Err("specify either --tls-ca or --tls-pin-sha256, not both".to_string())
        }
        (Some(ca_path), None) => {
            let pem = read_bounded_file(ca_path, MAX_CONFIG_FILE_BYTES)?;
            Ok(TlsVerify::CustomCaPem(pem))
        }
        (None, Some(pin_hex)) => {
            let pin = parse_sha256_pin(pin_hex)?;
            Ok(TlsVerify::CertSha256Pin(pin))
        }
        (None, None) => Ok(TlsVerify::SystemWebPki),
    }
}

/// Parse an Electrum `host:port` string (supporting IPv4, hostnames, `.onion`, and `[::1]:50002`).
pub fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty Electrum endpoint; expected host:port".to_string());
    }
    if trimmed.contains("://") {
        return Err(format!(
            "invalid Electrum endpoint '{trimmed}': omit URI scheme and pass host:port (with --electrum-tls for TLS)"
        ));
    }

    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6_host, after)) = rest.split_once(']') else {
            return Err(format!(
                "invalid IPv6 Electrum endpoint '{trimmed}': missing closing ']'"
            ));
        };
        let Some(p) = after.strip_prefix(':') else {
            return Err(format!(
                "invalid IPv6 Electrum endpoint '{trimmed}': expected [addr]:port"
            ));
        };
        (ipv6_host, p)
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(format!(
                "invalid Electrum endpoint '{trimmed}': missing ':port'"
            ));
        };
        if h.contains(':') {
            return Err(format!(
                "invalid IPv6 Electrum endpoint '{trimmed}': wrap IPv6 literals in brackets, e.g. [::1]:50001"
            ));
        }
        (h, p)
    };

    if host.trim().is_empty() {
        return Err(format!("invalid Electrum endpoint '{trimmed}': empty host"));
    }
    let port = port_str
        .parse::<u16>()
        .map_err(|_| format!("invalid port in Electrum endpoint '{trimmed}'"))?;
    if port == 0 {
        return Err(format!("invalid port 0 in Electrum endpoint '{trimmed}'"));
    }

    Ok((host.to_string(), port))
}

/// Parse a 32-byte SHA-256 certificate digest from hex (allowing optional `sha256:` prefix and `:` separators).
pub fn parse_sha256_pin(raw: &str) -> Result<[u8; 32], String> {
    let cleaned = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or_else(|| raw.trim());
    let hex_only: String = cleaned.chars().filter(|&c| c != ':').collect();
    if hex_only.len() != 64 {
        return Err(format!(
            "invalid --tls-pin-sha256: expected 64 hex characters (32 bytes), got {}",
            hex_only.len()
        ));
    }
    let mut out = [0u8; 32];
    let bytes = hex_only.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[idx * 2])
            .ok_or_else(|| "invalid hex character in --tls-pin-sha256".to_string())?;
        let lo = decode_hex_nibble(bytes[idx * 2 + 1])
            .ok_or_else(|| "invalid hex character in --tls-pin-sha256".to_string())?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

const fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|e| format!("failed to open '{}': {e}", path.display()))?;
    let mut limited = file.take(max_bytes.saturating_add(1));
    let mut buf = Vec::new();
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(format!(
            "file '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_host_port_handles_ipv4_hostname_onion_and_ipv6() {
        assert_eq!(
            parse_host_port("127.0.0.1:50001").unwrap(),
            ("127.0.0.1".to_string(), 50001)
        );
        assert_eq!(
            parse_host_port("abcxyz.onion:50002").unwrap(),
            ("abcxyz.onion".to_string(), 50002)
        );
        assert_eq!(
            parse_host_port("[::1]:50002").unwrap(),
            ("::1".to_string(), 50002)
        );
        assert!(parse_host_port("::1:50002").is_err());
        assert!(parse_host_port("tcp://127.0.0.1:50001").is_err());
        assert!(parse_host_port("127.0.0.1:0").is_err());
    }

    #[test]
    fn parse_sha256_pin_accepts_plain_and_colon_formatted_digests() {
        let plain = "aa".repeat(32);
        assert_eq!(parse_sha256_pin(&plain).unwrap(), [0xaa; 32]);
        let colon = format!("sha256:{}", vec!["0f"; 32].join(":"));
        assert_eq!(parse_sha256_pin(&colon).unwrap(), [0x0f; 32]);
        assert!(parse_sha256_pin("abcd").is_err());
    }

    #[test]
    fn esplora_self_hosted_preserves_localhost_and_rejects_clearnet_without_socks() {
        let mut local_cfg = EsploraConfig::new("http://127.0.0.1:3000", Network::Bitcoin);
        apply_esplora_self_hosted(&mut local_cfg, "http://127.0.0.1:3000", false).unwrap();
        assert_eq!(local_cfg.privacy_tier, None);

        let mut clearnet_cfg = EsploraConfig::new("https://mempool.space/api", Network::Bitcoin);
        assert!(
            apply_esplora_self_hosted(&mut clearnet_cfg, "https://mempool.space/api", false)
                .is_err()
        );

        let mut onion_cfg = EsploraConfig::new("http://example123.onion/api", Network::Bitcoin);
        apply_esplora_self_hosted(&mut onion_cfg, "http://example123.onion/api", true).unwrap();
        assert_eq!(onion_cfg.privacy_tier, Some(PrivacyTier::SelfHostedTor));
    }

    #[test]
    fn socks5_bypasses_lan_and_loopback_unless_socks5_local_is_enabled() {
        let proxy = Socks5Config::new("127.0.0.1:9050");

        // Hybrid sovereign stack: LAN Core bypasses Tor, .onion Electrs uses Tor.
        assert!(socks5_for_host(Some(&proxy), "192.168.8.131", false).is_none());
        assert!(socks5_for_host(Some(&proxy), "127.0.0.1", false).is_none());
        assert!(socks5_for_host(Some(&proxy), "::1", false).is_none());
        assert!(socks5_for_host(Some(&proxy), "bitcoin.local", false).is_none());

        // .onion and public clearnet endpoints always keep the SOCKS5 proxy.
        assert_eq!(
            socks5_for_host(Some(&proxy), "example123.onion", false),
            Some(proxy.clone())
        );
        assert_eq!(
            socks5_for_host(Some(&proxy), "mempool.space", false),
            Some(proxy.clone())
        );

        // Opt-in `--socks5-local` routes LAN/loopback through the proxy (e.g. SSH -D).
        assert_eq!(
            socks5_for_host(Some(&proxy), "192.168.8.131", true),
            Some(proxy)
        );
    }
}
