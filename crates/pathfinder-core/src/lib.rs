//! `pathfinder-core`: pure-Rust, deterministic, zero-network Bitcoin transaction
//! privacy audit engine, exact integer Boltzmann solver, offline PSBT pre-flight
//! checker, and BIP-329 UTXO consolidation planner.
//!
//! Compiles identically on native targets and `wasm32-unknown-unknown` with
//! `#![forbid(unsafe_code)]`, zero async runtime dependencies, and zero wall-clock
//! timing dependencies.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic))]

pub mod boltzmann;
pub mod export;
pub mod heuristics;
pub mod model;
pub mod planner;
pub mod psbt;
pub mod source;

pub use boltzmann::{
    BoltzmannConfig, BoltzmannOutcome, BoltzmannResult, NotApplicableReason, TruncationReason,
};
pub use model::{
    AuditOptions, AuditPerspective, AuditReport, AuditVerdict, ChangeAssessment, ChangeCandidate,
    Confidence, FindingCategory, HeuristicFinding, HeuristicId, PsbtChangeHint, PsbtWitnessHints,
    ResolvedInput, ResolvedTransaction, SCHEMA_VERSION, ScriptClass, TxPrivacyMetrics, TxStatus,
    VerdictLevel, WalletFingerprint,
};
pub use planner::{
    Bip329Record, Bip329Type, ConsolidationPlan, ConsolidationRequest, PlannerError, PrivacyIsland,
    TagCrossing, WalletUtxo, apply_bip329_records, build_privacy_islands, parse_bip329_jsonl,
    simulate_consolidation, to_bip329_jsonl,
};
pub use psbt::{
    PsbtAuditError, audit_psbt, audit_psbt_str, audit_psbt_with_tip, parse_psbt, parse_psbt_bytes,
};
pub use source::{
    Bip329LabelStore, BlockchainDataSource, BlockchainError, Capability, DataSourceCapabilities,
    LabelProvider, OutspendStatus, PrivacyTier, ScriptHistoryPage, normalize_address_key,
};

/// Run the full three-layer privacy audit (exact Boltzmann engine, transparent heuristics
/// with the 5-rule Conflict Resolution Matrix, and Layer-1 narrative verdict) on a
/// [`ResolvedTransaction`] from the blind on-chain adversary perspective.
#[must_use]
pub fn audit_transaction(
    rtx: &ResolvedTransaction,
    boltzmann_config: &BoltzmannConfig,
) -> AuditReport {
    audit_transaction_with_options(rtx, boltzmann_config, &AuditOptions::default())
}

/// Run the full three-layer privacy audit with explicit [`AuditOptions`] (optional tip height,
/// signed-vsize estimates, PSBT witness hints, and local PSBT metadata).
#[must_use]
pub fn audit_transaction_with_options(
    rtx: &ResolvedTransaction,
    boltzmann_config: &BoltzmannConfig,
    options: &AuditOptions,
) -> AuditReport {
    let boltzmann_outcome = boltzmann::analyze_transaction(rtx, boltzmann_config);
    let (summary, findings, change_analysis, wallet_fingerprint, metadata) =
        heuristics::evaluate_heuristics_with_options(rtx, &boltzmann_outcome, options);

    AuditReport {
        schema_version: SCHEMA_VERSION,
        perspective: options.perspective,
        txid: rtx.txid,
        status: rtx.status.clone(),
        summary,
        findings,
        change_analysis,
        psbt_ground_truth_change: options.psbt_change_outputs.clone(),
        wallet_fingerprint,
        boltzmann: boltzmann_outcome,
        metadata,
    }
}
