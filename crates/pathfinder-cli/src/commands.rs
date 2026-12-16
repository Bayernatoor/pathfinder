//! Execution handlers for all `pathfinder` CLI subcommands.

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Network, OutPoint, Transaction, TxOut, Txid};
use pathfinder_core::export::{
    audit_findings_to_csv, audit_report_to_dot, audit_report_to_json, consolidation_plan_to_json,
};
use pathfinder_core::{
    AuditOptions, AuditReport, Bip329LabelStore, BlockchainDataSource, BoltzmannConfig,
    ConsolidationRequest, DataSourceCapabilities, PrivacyTier, ResolvedTransaction, TxStatus,
    WalletUtxo, apply_bip329_records, audit_psbt, audit_transaction_with_options,
    build_privacy_islands, parse_bip329_jsonl, parse_psbt, parse_psbt_bytes,
    simulate_consolidation,
};
use pathfinder_graph::{
    DotExportOptions, InMemoryDataSource, MermaidExportOptions, TraceConfig, TraceObserver,
    TraceProgress, TraceStopReason, build_collapsed_graph, collapsed_graph_to_json,
    trace_edges_to_csv, trace_graph_to_dot, trace_graph_to_json, trace_graph_to_mermaid,
    trace_with_observer,
};
use pathfinder_net::{BitcoinRpcClient, merge_capabilities, worst_privacy_tier};

use crate::args::{
    AuditArgs, AuditFormat, HealthArgs, PlanArgs, PsbtArgs, SimpleFormat, TraceArgs, TraceFormat,
    TracePreset, parse_trace_seed,
};
use crate::backend::{BuiltClients, build_clients, build_data_source, read_bounded_file};
use crate::render::{
    HealthReport, render_audit_text, render_consolidation_text, render_health_text,
    render_islands_text, render_trace_text,
};

/// Maximum input payload accepted from local files or stdin (16 MiB, matching `pathfinder-core`).
const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

/// Run `pathfinder health` (probing both primary and secondary backends on composite stacks
/// and verifying Bitcoin Core's active chain matches `--network`).
pub async fn run_health(args: HealthArgs, color: bool) -> Result<ExitCode, String> {
    let use_color = color && args.out.is_none();
    let clients = build_clients(&args.backend)?;
    let network: Network = args.backend.network.into();

    let (
        backend_name,
        privacy_tier,
        caps,
        tip_height,
        primary_err,
        secondary_tip_height,
        secondary_err,
    ) = match clients {
        BuiltClients::Rpc(rpc) => {
            let (tip, err) = probe_rpc(&rpc).await;
            (
                rpc.backend_name().to_string(),
                rpc.privacy_tier(),
                rpc.capabilities(),
                tip,
                err,
                None,
                None,
            )
        }
        BuiltClients::Electrum(elec) => {
            let (tip, err) = probe_generic(&elec).await;
            (
                elec.backend_name().to_string(),
                elec.privacy_tier(),
                elec.capabilities(),
                tip,
                err,
                None,
                None,
            )
        }
        BuiltClients::Esplora(esp) => {
            let (tip, err) = probe_generic(&esp).await;
            (
                esp.backend_name().to_string(),
                esp.privacy_tier(),
                esp.capabilities(),
                tip,
                err,
                None,
                None,
            )
        }
        BuiltClients::RpcElectrum(rpc, elec) => {
            let (p_tip, p_err) = probe_rpc(&rpc).await;
            let (s_tip, s_err) = probe_generic(&elec).await;
            (
                format!("composite({}+{})", rpc.backend_name(), elec.backend_name()),
                worst_privacy_tier(rpc.privacy_tier(), elec.privacy_tier()),
                merge_capabilities(rpc.capabilities(), elec.capabilities()),
                p_tip,
                p_err,
                s_tip,
                s_err,
            )
        }
        BuiltClients::RpcEsplora(rpc, esp) => {
            let (p_tip, p_err) = probe_rpc(&rpc).await;
            let (s_tip, s_err) = probe_generic(&esp).await;
            (
                format!("composite({}+{})", rpc.backend_name(), esp.backend_name()),
                worst_privacy_tier(rpc.privacy_tier(), esp.privacy_tier()),
                merge_capabilities(rpc.capabilities(), esp.capabilities()),
                p_tip,
                p_err,
                s_tip,
                s_err,
            )
        }
    };

    if privacy_tier == PrivacyTier::PublicThirdParty {
        eprintln!(
            "[PRIVACY WARNING] Connected to PublicThirdParty backend ({backend_name}) - queried txids and scripts are visible to this third party."
        );
    }

    let report = HealthReport {
        backend: backend_name,
        network: format!("{network:?}"),
        privacy_tier,
        tip_height,
        error: primary_err.clone(),
        secondary_tip_height,
        secondary_error: secondary_err.clone(),
        capabilities: caps,
        guidance: health_guidance(caps, primary_err.is_some(), secondary_err.is_some()).to_string(),
    };

    let rendered = match args.format {
        SimpleFormat::Text => render_health_text(&report, use_color),
        SimpleFormat::Json => serde_json::to_string_pretty(&report)
            .map_err(|e| format!("failed to serialize health JSON: {e}"))?,
    };
    write_output(&rendered, args.out.as_deref())?;

    if let Some(err) = primary_err {
        return Err(format!("primary backend health check failed: {err}"));
    }
    if let Some(err) = secondary_err {
        return Err(format!("secondary indexer health check failed: {err}"));
    }
    Ok(ExitCode::SUCCESS)
}

async fn probe_rpc(rpc: &BitcoinRpcClient) -> (Option<u32>, Option<String>) {
    let tip_res = rpc.get_tip_height().await;
    let tip = tip_res.as_ref().ok().copied();
    if let Err(e) = tip_res {
        return (None, Some(e.to_string()));
    }
    if let Err(e) = rpc.verify_network().await {
        return (tip, Some(e.to_string()));
    }
    (tip, None)
}

async fn probe_generic(source: &dyn BlockchainDataSource) -> (Option<u32>, Option<String>) {
    match source.get_tip_height().await {
        Ok(h) => (Some(h), None),
        Err(e) => (None, Some(e.to_string())),
    }
}

/// Run `pathfinder audit`.
pub async fn run_audit(args: AuditArgs, color: bool) -> Result<ExitCode, String> {
    let use_color = color && args.out.is_none();
    let expected_network: Network = args.backend.network.into();
    let boltzmann = if args.ssr_bounds {
        BoltzmannConfig::ssr_safe()
    } else {
        BoltzmannConfig::cli_and_wasm()
    };

    let (rtx, tip_height) = if let Some(txid_str) = args.txid.as_deref() {
        let txid = Txid::from_str(txid_str.trim())
            .map_err(|e| format!("invalid txid '{txid_str}': {e}"))?;
        let source = build_data_source(&args.backend, true)?;
        let tip = source.get_tip_height().await.ok();
        let tx = source
            .get_resolved_transaction(&txid)
            .await
            .map_err(|e| format!("failed to fetch transaction {txid}: {e}"))?;
        (tx, tip)
    } else if let Some(raw_hex) = args.hex.as_deref() {
        let prevouts = load_optional_prevouts(args.prevouts.as_deref())?;
        let rtx = parse_offline_tx_hex(raw_hex, prevouts, expected_network)?;
        (rtx, None)
    } else if let Some(ref path) = args.file {
        let bytes = read_input_path_or_stdin(path)?;
        let text = String::from_utf8(bytes)
            .map_err(|_| format!("input '{}' must be UTF-8 hex or JSON", path.display()))?;
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text).trim();
        let rtx = if trimmed.starts_with('{') {
            if args.prevouts.is_some() {
                return Err(
                    "--prevouts cannot be combined with a ResolvedTransaction JSON --file"
                        .to_string(),
                );
            }
            let parsed: ResolvedTransaction = serde_json::from_str(trimmed)
                .map_err(|e| format!("failed to parse ResolvedTransaction JSON: {e}"))?;
            validate_offline_resolved_tx(&parsed, expected_network)?;
            parsed
        } else {
            let prevouts = load_optional_prevouts(args.prevouts.as_deref())?;
            parse_offline_tx_hex(trimmed, prevouts, expected_network)?
        };
        (rtx, None)
    } else {
        return Err(
            "provide a <TXID> for online audit, or --hex / --file for offline audit".to_string(),
        );
    };

    let mut opts = AuditOptions::default();
    opts.tip_height = tip_height;
    let report = audit_transaction_with_options(&rtx, &boltzmann, &opts);
    let rendered = format_audit_report(&report, args.format, use_color)?;
    write_output(&rendered, args.out.as_deref())?;
    Ok(ExitCode::SUCCESS)
}

/// Run `pathfinder psbt` (strictly offline).
pub fn run_psbt(args: PsbtArgs, color: bool) -> Result<ExitCode, String> {
    let use_color = color && args.out.is_none();
    let bytes = read_input_path_or_stdin(&args.input)?;
    let boltzmann = if args.ssr_bounds {
        BoltzmannConfig::ssr_safe()
    } else {
        BoltzmannConfig::cli_and_wasm()
    };

    // Binary BIP-174 PSBTs always start with magic `b"psbt\xff"` (never valid UTF-8).
    // Branching on magic preserves exact Base64/hex parse diagnostics instead of masking them.
    let psbt = if bytes.starts_with(b"psbt\xff") {
        parse_psbt_bytes(&bytes)
    } else {
        let text = std::str::from_utf8(&bytes).map_err(|_| {
            "input is neither binary BIP-174 PSBT (missing magic bytes) nor valid UTF-8 Base64/hex"
                .to_string()
        })?;
        parse_psbt(text)
    }
    .map_err(|e| format!("failed to parse PSBT: {e}"))?;

    let report = audit_psbt(&psbt, args.network.into(), &boltzmann)
        .map_err(|e| format!("PSBT audit failed: {e}"))?;

    let rendered = format_audit_report(&report, args.format, use_color)?;
    write_output(&rendered, args.out.as_deref())?;
    Ok(ExitCode::SUCCESS)
}

/// Run `pathfinder plan` (strictly offline).
pub fn run_plan(args: PlanArgs, color: bool) -> Result<ExitCode, String> {
    let use_color = color && args.out.is_none();
    let utxo_bytes = read_bounded_file(&args.utxos, MAX_INPUT_BYTES)?;
    let mut utxos: Vec<WalletUtxo> = serde_json::from_slice(&utxo_bytes).map_err(|e| {
        format!(
            "failed to parse UTXO inventory JSON '{}': {e}",
            args.utxos.display()
        )
    })?;

    if let Some(ref bip329_path) = args.bip329 {
        let raw = read_bounded_file(bip329_path, MAX_INPUT_BYTES)?;
        let text = String::from_utf8(raw).map_err(|_| {
            format!(
                "BIP-329 file '{}' is not valid UTF-8",
                bip329_path.display()
            )
        })?;
        let records =
            parse_bip329_jsonl(&text).map_err(|e| format!("failed to parse BIP-329 JSONL: {e}"))?;
        apply_bip329_records(&mut utxos, &records);
    }

    if args.select.is_empty() {
        let islands = build_privacy_islands(&utxos);
        let rendered = match args.format {
            SimpleFormat::Text => render_islands_text(&islands, use_color),
            SimpleFormat::Json => serde_json::to_string_pretty(&islands)
                .map_err(|e| format!("failed to serialize Privacy Islands JSON: {e}"))?,
        };
        write_output(&rendered, args.out.as_deref())?;
        return Ok(ExitCode::SUCCESS);
    }

    let mut selected_outpoints = Vec::with_capacity(args.select.len());
    for raw in &args.select {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let op = OutPoint::from_str(trimmed)
            .map_err(|e| format!("invalid outpoint '{trimmed}' in --select: {e}"))?;
        selected_outpoints.push(op);
    }
    if selected_outpoints.is_empty() {
        return Err("--select must specify at least one valid txid:vout outpoint".to_string());
    }

    let req = ConsolidationRequest {
        selected_outpoints,
        target_fee_rate_sat_vb: args.fee_rate,
        future_fee_rate_sat_vb: args.future_fee_rate,
        destination_script_class: args.dest_script.into(),
        network: args.network.into(),
    };

    let plan = simulate_consolidation(&utxos, &req, &BoltzmannConfig::cli_and_wasm())
        .map_err(|e| format!("consolidation simulation failed: {e}"))?;

    let rendered = match args.format {
        SimpleFormat::Text => render_consolidation_text(&plan, use_color),
        SimpleFormat::Json => consolidation_plan_to_json(&plan)
            .map_err(|e| format!("failed to serialize consolidation plan JSON: {e}"))?,
    };
    write_output(&rendered, args.out.as_deref())?;
    Ok(ExitCode::SUCCESS)
}

/// Run `pathfinder trace` (online backend or offline `--bundle`).
pub async fn run_trace(args: TraceArgs, color: bool) -> Result<ExitCode, String> {
    let use_color = color && args.out.is_none();
    let seed = parse_trace_seed(&args.seed)?;
    let expected_network: Network = args.backend.network.into();

    let label_store = match args.labels.as_deref() {
        Some(path) => {
            let bytes = read_bounded_file(path, MAX_INPUT_BYTES)?;
            let text = String::from_utf8(bytes).map_err(|_| {
                format!("BIP-329 label file '{}' is not valid UTF-8", path.display())
            })?;
            let records = parse_bip329_jsonl(&text)
                .map_err(|e| format!("failed to parse BIP-329 labels: {e}"))?;
            Some(Bip329LabelStore::from_records(&records))
        }
        None => None,
    };

    let source: Box<dyn BlockchainDataSource> = if let Some(ref bundle_path) = args.bundle {
        let bytes = read_bounded_file(bundle_path, MAX_INPUT_BYTES)?;
        let txs: Vec<ResolvedTransaction> = serde_json::from_slice(&bytes).map_err(|e| {
            format!(
                "failed to parse offline bundle JSON '{}': {e}",
                bundle_path.display()
            )
        })?;
        for rtx in &txs {
            validate_offline_resolved_tx(rtx, expected_network)?;
        }
        let inferred_tip = txs
            .iter()
            .filter_map(|t| match t.status {
                TxStatus::Confirmed { block_height, .. } => Some(block_height),
                _ => None,
            })
            .max();
        Box::new(InMemoryDataSource::from_transactions(
            expected_network,
            inferred_tip,
            txs,
        ))
    } else {
        build_data_source(&args.backend, true)?
    };

    // Auto-select tighter `public_safe()` budgets on PublicThirdParty backends when no
    // explicit `--preset` was chosen so users do not accidentally leak 300+ txids.
    let effective_preset = match args.preset {
        Some(p) => p,
        None if source.privacy_tier() == PrivacyTier::PublicThirdParty => {
            eprintln!(
                "[pathfinder] Using conservative 'public' trace preset (depth=3, nodes=40) for PublicThirdParty backend; pass --preset sovereign to override."
            );
            TracePreset::Public
        }
        None => TracePreset::Sovereign,
    };

    let mut cfg = match effective_preset {
        TracePreset::Sovereign => TraceConfig::sovereign_default(),
        TracePreset::Public => TraceConfig::public_safe(),
    };
    cfg.direction = args.direction.into();
    if let Some(d) = args.depth {
        cfg.max_depth = d;
    }
    if let Some(n) = args.max_nodes {
        cfg.max_nodes = n;
    }
    if let Some(e) = args.max_edges {
        cfg.max_edges = e;
    }
    if let Some(m) = args.min_value {
        cfg.min_value_sats = m;
    }
    if let Some(h) = args.max_hub_fanout {
        cfg.max_hub_fanout = h;
    }
    if args.no_stop_coinjoin {
        cfg.stop_at_coinjoin = false;
    }
    cfg.follow_policy = args.follow.into();
    cfg.cluster_mode = args.cluster_mode.into();
    if args.require_full_direction {
        cfg.allow_partial_direction = false;
    }
    if args.no_audit_nodes {
        cfg.audit_nodes = false;
    }

    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_listener = Arc::clone(&cancel_flag);
    let signal_task = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel_listener.store(true, Ordering::SeqCst);
            eprintln!(
                "\n[pathfinder] Ctrl-C received; finishing current batch (press Ctrl-C again to abort immediately)..."
            );
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(130);
            }
        }
    });

    let mut observer = CliTraceObserver {
        cancel: cancel_flag,
        quiet: args.quiet,
    };

    let label_ref = label_store
        .as_ref()
        .map(|s| s as &dyn pathfinder_core::LabelProvider);
    let graph_res =
        trace_with_observer(source.as_ref(), label_ref, seed, &cfg, &mut observer).await;
    signal_task.abort();

    let graph = graph_res.map_err(|e| format!("trace failed: {e}"))?;

    let rendered = match args.format {
        TraceFormat::Text => render_trace_text(&graph, use_color),
        TraceFormat::Json => {
            if args.collapsed {
                let collapsed = build_collapsed_graph(&graph);
                collapsed_graph_to_json(&collapsed)
                    .map_err(|e| format!("failed to serialize collapsed graph JSON: {e}"))?
            } else {
                trace_graph_to_json(&graph)
                    .map_err(|e| format!("failed to serialize trace graph JSON: {e}"))?
            }
        }
        TraceFormat::Csv => trace_edges_to_csv(&graph),
        TraceFormat::Dot => trace_graph_to_dot(
            &graph,
            &DotExportOptions {
                collapsed: args.collapsed,
                include_labels: true,
                show_clusters: !args.collapsed,
            },
        ),
        TraceFormat::Mermaid => trace_graph_to_mermaid(
            &graph,
            &MermaidExportOptions {
                collapsed: args.collapsed,
                include_labels: true,
            },
        ),
    };

    write_output(&rendered, args.out.as_deref())?;
    if graph.stats.stop_reason == TraceStopReason::Cancelled {
        Ok(ExitCode::from(130))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

struct CliTraceObserver {
    cancel: Arc<AtomicBool>,
    quiet: bool,
}

impl TraceObserver for CliTraceObserver {
    fn on_progress(&mut self, progress: &TraceProgress) {
        if !self.quiet {
            eprintln!(
                "[trace] depth={} nodes={} edges={} frontier={}",
                progress.current_depth,
                progress.nodes_visited,
                progress.edges_recorded,
                progress.frontier_size
            );
        }
    }

    fn should_cancel(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
}

fn validate_offline_resolved_tx(
    rtx: &ResolvedTransaction,
    expected_network: Network,
) -> Result<(), String> {
    let computed = rtx.tx.compute_txid();
    if rtx.txid != computed {
        return Err(format!(
            "offline transaction JSON txid mismatch (declared {}, computed {computed})",
            rtx.txid
        ));
    }
    if rtx.inputs.len() != rtx.tx.input.len() {
        return Err(format!(
            "offline transaction {} inputs length ({}) does not match tx.input ({})",
            rtx.txid,
            rtx.inputs.len(),
            rtx.tx.input.len()
        ));
    }
    if rtx.network != expected_network {
        return Err(format!(
            "offline transaction {} network is {:?}, which does not match configured --network {:?}",
            rtx.txid, rtx.network, expected_network
        ));
    }
    Ok(())
}

fn format_audit_report(
    report: &AuditReport,
    format: AuditFormat,
    color: bool,
) -> Result<String, String> {
    match format {
        AuditFormat::Text => Ok(render_audit_text(report, color)),
        AuditFormat::Json => audit_report_to_json(report)
            .map_err(|e| format!("failed to serialize AuditReport JSON: {e}")),
        AuditFormat::Csv => Ok(audit_findings_to_csv(report)),
        AuditFormat::Dot => Ok(audit_report_to_dot(report)),
    }
}

fn parse_offline_tx_hex(
    raw_hex: &str,
    prevouts: Option<Vec<Option<TxOut>>>,
    network: Network,
) -> Result<ResolvedTransaction, String> {
    let cleaned: String = raw_hex.chars().filter(|c| !c.is_whitespace()).collect();
    let tx: Transaction =
        deserialize_hex(&cleaned).map_err(|e| format!("invalid raw transaction hex: {e}"))?;
    let prevs = match prevouts {
        Some(p) => {
            if p.len() != tx.input.len() {
                return Err(format!(
                    "--prevouts count ({}) does not match transaction input count ({})",
                    p.len(),
                    tx.input.len()
                ));
            }
            p
        }
        None => vec![None; tx.input.len()],
    };
    Ok(ResolvedTransaction::from_tx_and_prevouts(
        tx,
        prevs,
        TxStatus::Mempool { first_seen: None },
        network,
    ))
}

fn load_optional_prevouts(path: Option<&Path>) -> Result<Option<Vec<Option<TxOut>>>, String> {
    let Some(p) = path else {
        return Ok(None);
    };
    let bytes = read_bounded_file(p, MAX_INPUT_BYTES)?;
    let parsed: Vec<Option<TxOut>> = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse --prevouts JSON '{}': {e}", p.display()))?;
    Ok(Some(parsed))
}

fn read_input_path_or_stdin(path: &Path) -> Result<Vec<u8>, String> {
    if path == Path::new("-") {
        let mut limited = io::stdin().take(MAX_INPUT_BYTES.saturating_add(1));
        let mut buf = Vec::new();
        limited
            .read_to_end(&mut buf)
            .map_err(|e| format!("failed to read stdin: {e}"))?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_INPUT_BYTES {
            return Err(format!(
                "stdin input exceeds maximum allowed size ({MAX_INPUT_BYTES} bytes)"
            ));
        }
        Ok(buf)
    } else {
        read_bounded_file(path, MAX_INPUT_BYTES)
    }
}

fn write_output(content: &str, out_path: Option<&Path>) -> Result<(), String> {
    if let Some(path) = out_path {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(path)
            .map_err(|e| format!("failed to open output file '{}': {e}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write output to '{}': {e}", path.display()))?;
        if !content.ends_with('\n') {
            file.write_all(b"\n")
                .map_err(|e| format!("failed to write newline to '{}': {e}", path.display()))?;
        }
    } else {
        let mut stdout = io::stdout().lock();
        if let Err(e) = stdout.write_all(content.as_bytes()) {
            if e.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(format!("failed to write stdout: {e}"));
        }
        if !content.ends_with('\n')
            && let Err(e) = stdout.write_all(b"\n")
        {
            if e.kind() == io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(format!("failed to write stdout newline: {e}"));
        }
    }
    Ok(())
}

fn health_guidance(
    caps: DataSourceCapabilities,
    primary_failed: bool,
    secondary_failed: bool,
) -> &'static str {
    if primary_failed && secondary_failed {
        "Unreachable: both primary backend and secondary indexer failed health checks."
    } else if primary_failed {
        "Unreachable: primary backend health check failed."
    } else if secondary_failed {
        "Degraded: primary backend is reachable, but secondary indexer failed health check."
    } else if caps.tx_lookup && caps.outspend_lookup {
        "Full stack active: single-tx audit, backward tracing, and forward outspend tracing enabled."
    } else if caps.tx_lookup {
        "Core-only mode: single-tx audit and backward tracing active. Add --electrum (Electrs/Fulcrum) or --esplora to unlock forward tracing."
    } else {
        "Limited backend: transaction lookups are disabled."
    }
}
