//! Native Tokio blockchain data sources and decorators for Pathfinder.
//!
//! Implements [`pathfinder_core::BlockchainDataSource`] across sovereign and public
//! backends with `#![forbid(unsafe_code)]`, zero panics in library code, bounded memory/I/O,
//! explicit capability reporting, and privacy-tier awareness:
//!
//! - [`BitcoinRpcClient`]: Sovereign Bitcoin Core JSON-RPC 2.0 client (`verbosity = 2`
//!   inline prevouts with automatic fallback, `.cookie` reload on `401`, and batching).
//! - [`ElectrumClient`]: Electrum Protocol 1.4 client for Electrs, Fulcrum, and ElectrumX
//!   over TCP, `rustls` TLS (WebPKI, custom CA PEM, or leaf SHA-256 pinning), and Tor SOCKS5.
//! - [`EsploraClient`]: Esplora / mempool.space REST client with txid consensus verification,
//!   bounded concurrency, and token-bucket / `429 Retry-After` handling.
//! - [`CompositeDataSource`]: Capability-routing composer (for example, local Bitcoin Core
//!   paired with Electrs/Fulcrum) with network parity and worst-case `PrivacyTier` guarantees.
//! - [`CachingDataSource`]: Reorg-safe, byte-bounded two-tier LRU + singleflight decorator.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod bitcoin_rpc;
pub mod cache;
pub mod composite;
pub mod electrum;
pub mod esplora;
pub mod ratelimit;
#[cfg(feature = "socks")]
pub(crate) mod socks5;
#[cfg(feature = "tls")]
pub(crate) mod tls;
pub mod transport;

pub use bitcoin_rpc::{BitcoinRpcClient, BitcoinRpcConfig, RpcAuth};
pub use cache::{CacheConfig, CacheStats, CachingDataSource, Clock, SystemClock};
pub use composite::{
    CompositeDataSource, FallbackPolicy, merge_capabilities, privacy_exposure_rank,
    worst_privacy_tier,
};
pub use electrum::{ElectrumClient, ElectrumConfig, ElectrumTransport};
pub use esplora::{EsploraClient, EsploraConfig};
pub use ratelimit::{RateLimitConfig, parse_retry_after_ms, parse_retry_after_ms_at};
pub use transport::{
    DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_BATCH_RESPONSE_BYTES, DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_REQUEST_TIMEOUT, Socks5Config, TlsVerify,
    classify_host_privacy_tier, electrum_scripthash, esplora_scripthash, is_onion_host,
    parse_btc_raw_to_sats, parse_url_host, redact_embedded_urls, redact_url,
    validate_onion_proxy_policy,
};
