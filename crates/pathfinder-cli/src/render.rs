//! Human-first terminal renderers for health checks, single-transaction audits,
//! PSBT pre-flight checks, BIP-329 consolidation plans, and multi-hop UTXO traces.
//!
//! All untrusted external strings (BIP-329 labels, UTXO tags, remote backend error
//! messages) are sanitized to neutralize terminal ANSI/CSI/OSC escape injection.

use std::fmt::Write;

use pathfinder_core::{
    AuditPerspective, AuditReport, BoltzmannOutcome, Confidence, ConsolidationPlan,
    DataSourceCapabilities, NotApplicableReason, PrivacyIsland, PrivacyTier, TruncationReason,
    TxStatus, VerdictLevel,
};
use pathfinder_graph::{
    ClusterMode, PathLinkClass, TraceGraph, TraceSeed, TraceStopReason, TraceWarning,
};
use serde::Serialize;

/// Structured health check snapshot (used for both `text` and `json` outputs).
#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    /// Backend identifier reported by the active data source.
    pub backend: String,
    /// Configured Bitcoin network.
    pub network: String,
    /// Privacy tier of the active backend.
    pub privacy_tier: PrivacyTier,
    /// Reachable primary chain tip height, if `get_tip_height` succeeded.
    pub tip_height: Option<u32>,
    /// Error message when primary probe or network check failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Reachable secondary indexer tip height when running a composite stack.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_tip_height: Option<u32>,
    /// Error message when secondary indexer probe failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secondary_error: Option<String>,
    /// Advertised backend capabilities.
    pub capabilities: DataSourceCapabilities,
    /// Plain-English stack guidance based on detected capabilities.
    pub guidance: String,
}

/// Sanitize untrusted strings before writing to a terminal by stripping C0/C1
/// control characters (including ESC, CSI, OSC, and `\r` overwrites).
#[must_use]
pub fn sanitize_terminal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            // Strip ANSI CSI (`ESC [ ... final`) or OSC (`ESC ] ... BEL/ST`) sequences completely.
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if ch == '\n' || ch == '\t' {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

struct Style {
    color: bool,
}

impl Style {
    const fn new(color: bool) -> Self {
        Self { color }
    }

    fn bold(&self, text: &str) -> String {
        if self.color {
            format!("\x1b[1m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn dim(&self, text: &str) -> String {
        if self.color {
            format!("\x1b[2m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn green(&self, text: &str) -> String {
        if self.color {
            format!("\x1b[32m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn yellow(&self, text: &str) -> String {
        if self.color {
            format!("\x1b[33m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn red(&self, text: &str) -> String {
        if self.color {
            format!("\x1b[31m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn cyan(&self, text: &str) -> String {
        if self.color {
            format!("\x1b[36m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn verdict_badge(&self, level: VerdictLevel) -> String {
        match level {
            VerdictLevel::StrongAmbiguity => self.green("STRONG AMBIGUITY"),
            VerdictLevel::ModerateExposure => self.cyan("MODERATE EXPOSURE"),
            VerdictLevel::ElevatedExposure => self.yellow("ELEVATED EXPOSURE"),
            VerdictLevel::HighExposure => self.red("HIGH EXPOSURE"),
            VerdictLevel::Incomplete => self.dim("INCOMPLETE"),
            _ => self.dim("UNKNOWN"),
        }
    }

    fn privacy_badge(&self, tier: PrivacyTier) -> String {
        match tier {
            PrivacyTier::SovereignLocal => self.green("sovereign_local"),
            PrivacyTier::SelfHostedTor => self.green("self_hosted_tor"),
            PrivacyTier::Offline => self.cyan("offline"),
            PrivacyTier::PublicThirdParty => self.red("public_third_party"),
            _ => self.dim("unknown"),
        }
    }

    fn confidence_badge(&self, conf: Confidence) -> String {
        match conf {
            Confidence::Deterministic => self.red("deterministic"),
            Confidence::High => self.yellow("high"),
            Confidence::Medium => self.cyan("medium"),
            Confidence::Low => self.dim("low"),
            Confidence::Informational => self.dim("info"),
            _ => self.dim("unknown"),
        }
    }
}

/// Render a [`HealthReport`] as human-readable terminal text.
#[must_use]
pub fn render_health_text(report: &HealthReport, color: bool) -> String {
    let st = Style::new(color);
    let mut out = String::new();
    let _ = writeln!(out, "{}", st.bold("Pathfinder Backend Health"));
    let _ = writeln!(
        out,
        "  Backend:      {}",
        sanitize_terminal(&report.backend)
    );
    let _ = writeln!(
        out,
        "  Network:      {}",
        sanitize_terminal(&report.network)
    );
    let _ = writeln!(
        out,
        "  Privacy Tier: {}",
        st.privacy_badge(report.privacy_tier)
    );
    match (report.tip_height, &report.error) {
        (Some(h), None) => {
            let _ = writeln!(out, "  Tip Height:   {} {}", h, st.green("(reachable)"));
        }
        (Some(h), Some(err)) => {
            let _ = writeln!(
                out,
                "  Tip Height:   {} {} ({})",
                h,
                st.red("CHECK FAILED"),
                sanitize_terminal(err)
            );
        }
        (None, Some(err)) => {
            let _ = writeln!(
                out,
                "  Tip Height:   {} ({})",
                st.red("UNREACHABLE"),
                sanitize_terminal(err)
            );
        }
        (None, None) => {
            let _ = writeln!(out, "  Tip Height:   {}", st.yellow("unknown"));
        }
    }
    if let Some(sec_h) = report.secondary_tip_height {
        let _ = writeln!(
            out,
            "  Secondary Tip: {} {}",
            sec_h,
            st.green("(reachable)")
        );
    } else if let Some(ref sec_err) = report.secondary_error {
        let _ = writeln!(
            out,
            "  Secondary Tip: {} ({})",
            st.red("UNREACHABLE"),
            sanitize_terminal(sec_err)
        );
    }

    let c = report.capabilities;
    let _ = writeln!(out, "\n{}", st.bold("Capabilities"));
    let check = |on: bool| {
        if on { st.green("yes") } else { st.dim("no") }
    };
    let _ = writeln!(out, "  tx_lookup:             {}", check(c.tx_lookup));
    let _ = writeln!(out, "  inline_prevouts:       {}", check(c.inline_prevouts));
    let _ = writeln!(out, "  outspend_lookup:       {}", check(c.outspend_lookup));
    let _ = writeln!(out, "  batch_tx_lookup:       {}", check(c.batch_tx_lookup));
    let _ = writeln!(
        out,
        "  batch_outspend_lookup: {}",
        check(c.batch_outspend_lookup)
    );
    let _ = writeln!(out, "  address_history:       {}", check(c.address_history));
    let _ = writeln!(out, "  mempool_status:        {}", check(c.mempool_status));
    let _ = writeln!(
        out,
        "\n{} {}",
        st.bold("Mode:"),
        sanitize_terminal(&report.guidance)
    );
    out
}

/// Render an [`AuditReport`] (single tx or PSBT pre-flight) as human-readable terminal text.
#[must_use]
pub fn render_audit_text(report: &AuditReport, color: bool) -> String {
    let st = Style::new(color);
    let mut out = String::new();

    let mode_tag = match report.perspective {
        AuditPerspective::PreBroadcastPsbt => "Pre-Broadcast PSBT Audit",
        _ => "Transaction Privacy Audit",
    };

    let _ = writeln!(
        out,
        "{} [{}]",
        st.bold(mode_tag),
        st.verdict_badge(report.summary.level)
    );
    let _ = writeln!(out, "  Txid:    {}", report.txid);
    let _ = writeln!(out, "  Status:  {}", format_tx_status(&report.status));
    let _ = writeln!(
        out,
        "  Shape:   {} in / {} out | {} vB{} | fee: {} ({} sat/vB)",
        report.metadata.input_count,
        report.metadata.output_count,
        report.metadata.vsize,
        if report.metadata.is_estimated_size {
            " est."
        } else {
            ""
        },
        report
            .metadata
            .fee_sats
            .map_or_else(|| "unknown".to_string(), |f| format!("{f} sats")),
        report
            .metadata
            .fee_rate_sat_vb
            .map_or_else(|| "?".to_string(), |r| format!("{r:.2}"))
    );

    let _ = writeln!(out, "\n{}", st.bold("Layer 1: Adversary Verdict"));
    let _ = writeln!(
        out,
        "  {}",
        st.bold(&sanitize_terminal(&report.summary.headline))
    );
    let _ = writeln!(
        out,
        "  {}",
        sanitize_terminal(&report.summary.adversary_narrative)
    );
    for bullet in &report.summary.key_takeaways {
        let _ = writeln!(out, "  - {}", sanitize_terminal(bullet));
    }

    let _ = writeln!(
        out,
        "\n{} ({})",
        st.bold("Layer 2: Heuristic Evidence"),
        report.findings.len()
    );
    if report.findings.is_empty() {
        let _ = writeln!(out, "  No heuristic findings triggered.");
    } else {
        for f in &report.findings {
            let _ = writeln!(
                out,
                "  [{}] {} ({})",
                st.confidence_badge(f.confidence),
                st.bold(&sanitize_terminal(&f.headline)),
                f.id.as_str()
            );
            let _ = writeln!(out, "      {}", sanitize_terminal(&f.explanation));
            for caveat in &f.caveats {
                let _ = writeln!(
                    out,
                    "      {} {}",
                    st.dim("caveat:"),
                    sanitize_terminal(caveat)
                );
            }
            if let Some(ref mit) = f.mitigation {
                let _ = writeln!(
                    out,
                    "      {} {}",
                    st.green("mitigation:"),
                    sanitize_terminal(mit)
                );
            }
        }
    }

    let _ = writeln!(out, "\n{}", st.bold("Change Analysis (Blind Adversary)"));
    let _ = writeln!(
        out,
        "  {}",
        sanitize_terminal(&report.change_analysis.summary)
    );
    for cand in &report.change_analysis.candidates {
        let sigs: Vec<&str> = cand.supporting_signals.iter().map(|h| h.as_str()).collect();
        let _ = writeln!(
            out,
            "  - vout #{} ({} sats) [{}] via {}",
            cand.output_index,
            cand.value_sats,
            st.confidence_badge(cand.confidence),
            sigs.join(", ")
        );
    }

    if !report.psbt_ground_truth_change.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            st.bold("PSBT Local Change Metadata (Wallet-Known, Not Visible On Chain)")
        );
        for hint in &report.psbt_ground_truth_change {
            let verified = if hint.verified_script_match {
                st.green("cryptographically verified")
            } else {
                st.yellow("unverified metadata")
            };
            let _ = writeln!(
                out,
                "  - vout #{} [{}]: {}",
                hint.output_index,
                verified,
                sanitize_terminal(&hint.reason)
            );
        }
    }

    let _ = writeln!(out, "\n{}", st.bold("Wallet Fingerprint"));
    let _ = writeln!(
        out,
        "  nVersion={} | nLockTime={} | RBF={} | BIP-69={} | anti-fee-sniping={}",
        report.wallet_fingerprint.tx_version,
        report.wallet_fingerprint.locktime,
        report.wallet_fingerprint.signals_rbf,
        report.wallet_fingerprint.bip69_sorted,
        report.wallet_fingerprint.anti_fee_sniping
    );
    for tr in &report.wallet_fingerprint.traits {
        let _ = writeln!(out, "  - {}", sanitize_terminal(tr));
    }

    let _ = writeln!(out, "\n{}", st.bold("Layer 3: Exact Boltzmann Entropy"));
    match &report.boltzmann {
        BoltzmannOutcome::Computed(res) => {
            let _ = writeln!(
                out,
                "  Entropy: {:.3} bits | Interpretations (N): {} | Efficiency: {:.3} bits | Deterministic links: {}{}",
                res.entropy_bits,
                res.combinations,
                res.wallet_efficiency,
                res.deterministic_links,
                if res.used_fast_path {
                    " [fast-path]"
                } else {
                    ""
                }
            );
        }
        BoltzmannOutcome::Truncated {
            reason,
            partial_entropy_bits,
            partial_combinations,
            ..
        } => {
            let _ = writeln!(out, "  Truncated: {}", format_truncation_reason(reason));
            if let (Some(h), Some(n)) = (partial_entropy_bits, partial_combinations) {
                let _ = writeln!(out, "  Partial Phase-1: H = {h:.3} bits, N = {n}");
            }
        }
        BoltzmannOutcome::NotApplicable { reason } => {
            let _ = writeln!(
                out,
                "  Not applicable: {}",
                format_not_applicable_reason(*reason)
            );
        }
    }

    out
}

/// Render discovered on-chain [`PrivacyIsland`]s as terminal text.
#[must_use]
pub fn render_islands_text(islands: &[PrivacyIsland], color: bool) -> String {
    let st = Style::new(color);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} ({})",
        st.bold("On-Chain Privacy Islands"),
        islands.len()
    );
    if islands.is_empty() {
        let _ = writeln!(out, "  No UTXOs loaded.");
        return out;
    }
    for island in islands {
        let _ = writeln!(
            out,
            "\n  {} ({} UTXOs, {} sats)",
            st.bold(&format!("Island #{}", island.island_id)),
            island.outpoints.len(),
            island.total_sats
        );
        if !island.tags.is_empty() {
            let tags: Vec<String> = island.tags.iter().map(|t| sanitize_terminal(t)).collect();
            let _ = writeln!(out, "    tags:   {}", tags.join(", "));
        }
        if !island.labels.is_empty() {
            let labels: Vec<String> = island.labels.iter().map(|l| sanitize_terminal(l)).collect();
            let _ = writeln!(out, "    labels: {}", labels.join(" | "));
        }
        for op in &island.outpoints {
            let _ = writeln!(out, "    - {op}");
        }
    }
    out
}

/// Render a simulated [`ConsolidationPlan`] as terminal text.
#[must_use]
pub fn render_consolidation_text(plan: &ConsolidationPlan, color: bool) -> String {
    let st = Style::new(color);
    let mut out = String::new();
    let _ = writeln!(out, "{}", st.bold("UTXO Consolidation Simulation"));
    let _ = writeln!(
        out,
        "  Inputs:         {} ({} sats)",
        plan.input_count, plan.total_input_sats
    );
    let _ = writeln!(
        out,
        "  Size & Fee:     {} vB | {} sats fee | {} sats net output",
        plan.consolidation_vbytes, plan.consolidation_fee_sats, plan.consolidated_output_sats
    );
    let _ = writeln!(
        out,
        "  Est. Savings:   {} sats at future fee rate",
        plan.net_future_savings_sats
    );
    let _ = writeln!(out, "  Islands Merged: {}", plan.islands_merged.len());

    if !plan.tag_crossings.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            st.red(&format!(
                "Tag Crossing Warnings ({})",
                plan.tag_crossings.len()
            ))
        );
        for cross in &plan.tag_crossings {
            let _ = writeln!(
                out,
                "  ! [{} + {}] {}",
                sanitize_terminal(&cross.tag_a),
                sanitize_terminal(&cross.tag_b),
                sanitize_terminal(&cross.warning)
            );
        }
    } else {
        let _ = writeln!(
            out,
            "\n  {}",
            st.green("No conflicting tag crossings detected.")
        );
    }

    if !plan.frozen_or_dust_warnings.is_empty() {
        let _ = writeln!(out, "\n{}", st.yellow("UTXO Safety Warnings"));
        for w in &plan.frozen_or_dust_warnings {
            let _ = writeln!(out, "  ! {}", sanitize_terminal(w));
        }
    }

    let _ = writeln!(
        out,
        "\n{} [{}] {}",
        st.bold("Simulated TX Verdict:"),
        st.verdict_badge(plan.simulated_audit.summary.level),
        sanitize_terminal(&plan.simulated_audit.summary.headline)
    );
    out
}

/// Render a multi-hop [`TraceGraph`] as human-readable terminal text.
#[must_use]
pub fn render_trace_text(graph: &TraceGraph, color: bool) -> String {
    let st = Style::new(color);
    let mut out = String::new();

    let stop_badge = match graph.stats.stop_reason {
        TraceStopReason::Complete => st.green("complete"),
        TraceStopReason::NodeBudgetReached => st.yellow("node_budget_reached"),
        TraceStopReason::EdgeBudgetReached => st.yellow("edge_budget_reached"),
        TraceStopReason::Cancelled => st.yellow("cancelled"),
    };

    let _ = writeln!(
        out,
        "{} [{}]",
        st.bold("Pathfinder Multi-Hop UTXO Trace"),
        stop_badge
    );
    let _ = writeln!(out, "  Seed:         {}", format_trace_seed(graph.seed));
    let _ = writeln!(
        out,
        "  Backend:      {} ({}, {:?})",
        sanitize_terminal(&graph.metadata.backend_name),
        st.privacy_badge(graph.metadata.privacy_tier),
        graph.metadata.network
    );
    let _ = writeln!(
        out,
        "  Graph:        {} nodes, {} edges, max depth {} (batches: {}, outspends: {})",
        graph.stats.nodes_visited,
        graph.stats.edges_recorded,
        graph.stats.max_depth_reached,
        graph.stats.tx_batches_fetched,
        graph.stats.outspend_queries
    );
    let _ = writeln!(
        out,
        "  Stops:        {} CoinJoin barriers | {} high-fanout hubs | {} dust pruned | {} missing",
        graph.stats.coinjoin_barriers_stopped,
        graph.stats.hubs_stopped,
        graph.stats.dust_branches_pruned,
        graph.stats.missing_branches
    );

    let _ = writeln!(out, "\n{}", st.bold("Flow Lineage (Boltzmann-Grounded)"));
    let _ = writeln!(
        out,
        "  Deterministic depth: {} backward hop(s) | {} forward hop(s)",
        graph.flow.deterministic_backward_hops, graph.flow.deterministic_forward_hops
    );
    if !graph.flow.barriers_reached_backward.is_empty() {
        let _ = writeln!(
            out,
            "  Backward entropy barriers: {}",
            graph.flow.barriers_reached_backward.len()
        );
    }
    if !graph.flow.barriers_reached_forward.is_empty() {
        let _ = writeln!(
            out,
            "  Forward entropy barriers:  {}",
            graph.flow.barriers_reached_forward.len()
        );
    }

    if !graph.flow.retroactive_risks.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            st.yellow(&format!(
                "Retroactive Exposure Risks ({})",
                graph.flow.retroactive_risks.len()
            ))
        );
        for risk in graph.flow.retroactive_risks.iter().take(12) {
            let _ = writeln!(
                out,
                "  - [{:?} d={}] {} ({}): {}",
                risk.direction,
                risk.hops,
                short_txid(&risk.txid),
                risk.heuristic.as_str(),
                sanitize_terminal(&risk.summary)
            );
        }
        if graph.flow.retroactive_risks.len() > 12 {
            let _ = writeln!(
                out,
                "  ... and {} more (use --format json for full list)",
                graph.flow.retroactive_risks.len() - 12
            );
        }
    }

    if !graph.flow.reachable_labels.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            st.bold(&format!(
                "Reachable Local Labels ({})",
                graph.flow.reachable_labels.len()
            ))
        );
        for rl in &graph.flow.reachable_labels {
            let link_str = match rl.link_class {
                PathLinkClass::Deterministic => st.red("deterministic"),
                PathLinkClass::Probabilistic => st.yellow("probabilistic"),
                PathLinkClass::AmbiguousBarrier => st.green("behind_barrier"),
            };
            let _ = writeln!(
                out,
                "  - [{:?} d={} | {}] {} -> {}",
                rl.direction,
                rl.hops,
                link_str,
                short_txid(&rl.txid),
                sanitize_terminal(&rl.label)
            );
        }
    }

    let mode_label = match graph.config.cluster_mode {
        ClusterMode::CiohOnly => "cioh_only",
        ClusterMode::CiohAndHighConfidenceChange => "cioh_and_high_confidence_change",
        _ => "custom",
    };
    let _ = writeln!(
        out,
        "\n{} ({}, mode={mode_label})",
        st.bold("Script Clusters"),
        graph.clusters.len()
    );
    for cluster in graph.clusters.iter().take(10) {
        let lbl_suffix = if cluster.local_labels.is_empty() {
            String::new()
        } else {
            let safe: Vec<String> = cluster
                .local_labels
                .iter()
                .map(|l| sanitize_terminal(l))
                .collect();
            format!(" | labels: {}", safe.join(", "))
        };
        let script_word = if cluster.scripts.len() == 1 {
            "script"
        } else {
            "scripts"
        };
        let tx_word = if cluster.txids.len() == 1 {
            "tx"
        } else {
            "txs"
        };
        let rec_word = if cluster.merge_evidence.len() == 1 {
            "evidence record"
        } else {
            "evidence records"
        };
        let _ = writeln!(
            out,
            "  - Cluster #{}: {} {script_word} across {} {tx_word} ({} {rec_word}){lbl_suffix}",
            cluster.cluster_id,
            cluster.scripts.len(),
            cluster.txids.len(),
            cluster.merge_evidence.len()
        );
    }
    if graph.clusters.len() > 10 {
        let _ = writeln!(
            out,
            "  ... and {} more (use --format json for full list)",
            graph.clusters.len() - 10
        );
    }

    if !graph.peel_chains.is_empty() {
        let _ = writeln!(
            out,
            "\n{} ({})",
            st.bold("Detected Peel Chains"),
            graph.peel_chains.len()
        );
        for chain in &graph.peel_chains {
            let _ = writeln!(
                out,
                "  - Peel Chain #{}: {} txs | start {} sats -> end {} sats | peeled {} sats ({} outputs) | fees {} sats",
                chain.group_id,
                chain.txids.len(),
                chain.start_value_sats,
                chain.end_value_sats,
                chain.total_peeled_sats,
                chain.peeled_outputs.len(),
                chain.total_fees_sats
            );
        }
    }

    if !graph.warnings.is_empty() {
        let _ = writeln!(
            out,
            "\n{}",
            st.yellow(&format!("Warnings ({})", graph.warnings.len()))
        );
        for w in &graph.warnings {
            let _ = writeln!(out, "  ! {}", format_trace_warning(w));
        }
    }

    out
}

fn format_trace_seed(seed: TraceSeed) -> String {
    match seed {
        TraceSeed::Tx { txid } => format!("tx {txid}"),
        TraceSeed::OutPoint { outpoint } => format!("outpoint {outpoint}"),
    }
}

fn format_trace_warning(warning: &TraceWarning) -> String {
    match warning {
        TraceWarning::ForwardUnavailable { detail } => {
            format!("Forward tracing unavailable: {}", sanitize_terminal(detail))
        }
        TraceWarning::BranchFetchFailed {
            txid,
            direction,
            detail,
        } => format!(
            "Branch fetch failed ({direction:?} {}): {}",
            short_txid(txid),
            sanitize_terminal(detail)
        ),
        TraceWarning::OutspendFetchFailed { txid, detail } => format!(
            "Outspend lookup failed ({}): {}",
            short_txid(txid),
            sanitize_terminal(detail)
        ),
        TraceWarning::TipHeightUnavailable { detail } => {
            format!("Tip height unavailable: {}", sanitize_terminal(detail))
        }
        TraceWarning::Truncated { reason } => {
            format!("Trace truncated: {}", sanitize_terminal(reason))
        }
        _ => "Unspecified trace warning".to_string(),
    }
}

fn format_truncation_reason(reason: &TruncationReason) -> String {
    match reason {
        TruncationReason::ExceedsMaxTxos {
            inputs,
            outputs,
            limit,
        } => format!("{inputs} inputs + {outputs} outputs exceeds max_txos limit ({limit})"),
        TruncationReason::ExceedsMaxSteps { limit } => {
            format!("exceeded deterministic step budget ({limit} steps)")
        }
        TruncationReason::Overflow => "exact u128 interpretation count overflowed".to_string(),
        _ => "compute budget exceeded".to_string(),
    }
}

fn format_not_applicable_reason(reason: NotApplicableReason) -> &'static str {
    match reason {
        NotApplicableReason::Coinbase => "coinbase transaction (no spendable prevouts)",
        NotApplicableReason::MissingPrevouts => "one or more input prevout values are missing",
        NotApplicableReason::EmptyIo => "no positive-value inputs or outputs",
        NotApplicableReason::InvalidValueBalance => "outputs exceed inputs or value overflow",
        _ => "not applicable",
    }
}

fn format_tx_status(status: &TxStatus) -> String {
    match status {
        TxStatus::UnsignedPsbt => "unsigned PSBT (offline)".to_string(),
        TxStatus::Mempool { .. } => "unconfirmed (mempool)".to_string(),
        TxStatus::Confirmed {
            block_height,
            confirmations,
            ..
        } => match confirmations {
            Some(c) => format!("confirmed at block {block_height} ({c} confs)"),
            None => format!("confirmed at block {block_height}"),
        },
        _ => "unknown".to_string(),
    }
}

fn short_txid(txid: &bitcoin::Txid) -> String {
    txid.to_string().chars().take(12).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_strips_csi_osc_and_control_bytes() {
        let evil = "ok \x1b[31mFAKE\x1b[0m \x1b]52;c;YWJj\x07\rOVERWRITE\nnext";
        let cleaned = sanitize_terminal(evil);
        assert!(!cleaned.contains('\x1b'));
        assert!(!cleaned.contains('\r'));
        assert!(!cleaned.contains('\x07'));
        assert_eq!(cleaned, "ok FAKE OVERWRITE next");
    }
}
