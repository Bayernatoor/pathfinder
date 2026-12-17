//! Shared application state passed to all Axum handlers and security middleware.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use bitcoin::Network;
use pathfinder_core::BlockchainDataSource;
use tokio::sync::Semaphore;

use crate::backend::ServerBackend;
use crate::config::ServerLimits;
use crate::security::SecurityPolicy;

/// Cheaply cloneable shared state for `pathfinder-server`.
#[derive(Clone)]
pub struct AppState {
    /// Configured blockchain backend (offline or online sovereign/indexer source).
    pub backend: Arc<ServerBackend>,
    /// Immutable HTTP security policy (`Host`, `Origin`, Bearer token).
    pub security: Arc<SecurityPolicy>,
    /// Resource limits for body size, concurrency, and public-tier caps.
    pub limits: ServerLimits,
    /// Bounded concurrency permit pool for multi-hop UTXO trace jobs.
    pub trace_semaphore: Arc<Semaphore>,
    /// Bounded concurrency permit pool for CPU-intensive audit, PSBT, and consolidation jobs.
    pub audit_semaphore: Arc<Semaphore>,
}

impl AppState {
    /// Construct [`AppState`] from explicit backend, security policy, and resource limits.
    #[must_use]
    pub fn new(backend: ServerBackend, security: SecurityPolicy, limits: ServerLimits) -> Self {
        Self {
            backend: Arc::new(backend),
            security: Arc::new(security),
            trace_semaphore: Arc::new(Semaphore::new(limits.max_concurrent_traces.max(1))),
            audit_semaphore: Arc::new(Semaphore::new(limits.max_concurrent_audits.max(1))),
            limits,
        }
    }

    /// Convenience constructor for pure offline mode bound to localhost defaults.
    #[must_use]
    pub fn offline(network: Network) -> Self {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
        Self::new(
            ServerBackend::offline(network),
            SecurityPolicy::for_bind(bind, &[], &[], None),
            ServerLimits::default(),
        )
    }

    /// Convenience constructor wrapping an existing [`BlockchainDataSource`] with localhost defaults.
    #[must_use]
    pub fn with_data_source(source: Arc<dyn BlockchainDataSource>) -> Self {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
        Self::new(
            ServerBackend::from_data_source(source),
            SecurityPolicy::for_bind(bind, &[], &[], None),
            ServerLimits::default(),
        )
    }
}
