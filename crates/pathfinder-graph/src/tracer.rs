//! Deterministic, runtime-agnostic level-synchronous batched BFS UTXO tracer.
//!
//! Uses only [`BlockchainDataSource`] async methods (zero `tokio`, zero `std::time::Instant`)
//! so native targets and `wasm32-unknown-unknown` execute identically and deterministically.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Address, OutPoint, ScriptBuf, Txid};
use pathfinder_core::{
    AuditOptions, AuditReport, BlockchainDataSource, BlockchainError, BoltzmannOutcome, Capability,
    Confidence, HeuristicId, LabelProvider, OutspendStatus, ResolvedTransaction, ScriptClass,
    audit_transaction_with_options,
};

use crate::cluster::build_clusters;
use crate::collapse::detect_peel_chains;
use crate::flow::analyze_flow;
use crate::model::{
    BranchTerminus, EdgeLinkability, FollowPolicy, GraphEdge, GraphNode, NodeRole, TerminalReason,
    TraceConfig, TraceDirection, TraceError, TraceGraph, TraceMetadata, TraceObserver,
    TraceProgress, TraceSeed, TraceStats, TraceStopReason, TraceWarning,
};

/// Key uniquely identifying a directed UTXO edge in the graph.
type EdgeKey = (OutPoint, Txid, u32);

/// Directional expansion intent for one transaction in the current BFS wave.
#[derive(Debug, Clone, Copy, Default)]
struct ExpandRequest {
    backward: bool,
    forward: bool,
    /// When `Some(vout)`, restricts depth-0 seed expansion to that specific outpoint.
    seed_only_vout: Option<u32>,
}

/// Candidate backward edge awaiting parent node presence.
#[derive(Debug, Clone)]
struct PendingBackEdge {
    child_txid: Txid,
    child_vin: u32,
    outpoint: OutPoint,
    value_sats: u64,
    script_pubkey: ScriptBuf,
    script_class: ScriptClass,
}

/// Candidate forward edge awaiting spending node presence and input verification.
#[derive(Debug, Clone)]
struct PendingFwdEdge {
    outpoint: OutPoint,
    spending_txid: Txid,
    spending_vin: u32,
    value_sats: u64,
    script_pubkey: ScriptBuf,
    script_class: ScriptClass,
}

/// Candidate transaction queued for batch fetching in the next wave.
#[derive(Debug, Clone, Default)]
struct FetchCandidate {
    want_backward: bool,
    want_forward: bool,
    max_edge_value_sats: u64,
    /// Referring nodes and branch metadata so budget eviction or fetch failures
    /// attach accurate [`BranchTerminus`] markers.
    referrers: Vec<(Txid, TraceDirection, u32, OutPoint, u64)>,
}

/// Run a bounded multi-hop UTXO trace using the default no-op observer.
pub async fn trace(
    source: &dyn BlockchainDataSource,
    labels: Option<&dyn LabelProvider>,
    seed: TraceSeed,
    config: &TraceConfig,
) -> Result<TraceGraph, TraceError> {
    let mut observer = crate::model::NoopObserver;
    trace_with_observer(source, labels, seed, config, &mut observer).await
}

/// Run a bounded multi-hop UTXO trace with progress reporting and cancellation support.
pub async fn trace_with_observer(
    source: &dyn BlockchainDataSource,
    labels: Option<&dyn LabelProvider>,
    seed: TraceSeed,
    config: &TraceConfig,
    observer: &mut dyn TraceObserver,
) -> Result<TraceGraph, TraceError> {
    config.validate()?;

    let capabilities = source.capabilities();
    if !capabilities.tx_lookup {
        return Err(TraceError::UnsupportedCapability {
            capability: Capability::TxLookup,
            detail: "tracing requires a backend with tx_lookup capability",
        });
    }

    let mut warnings: Vec<TraceWarning> = Vec::new();
    let do_backward = matches!(
        config.direction,
        TraceDirection::Backward | TraceDirection::Bidirectional
    );
    let mut do_forward = matches!(
        config.direction,
        TraceDirection::Forward | TraceDirection::Bidirectional
    );

    if do_forward && !capabilities.outspend_lookup {
        if config.direction == TraceDirection::Forward || !config.allow_partial_direction {
            return Err(TraceError::UnsupportedCapability {
                capability: Capability::OutspendLookup,
                detail: "forward tracing requires Electrs, Fulcrum, or Esplora outspend_lookup",
            });
        }
        do_forward = false;
        warnings.push(TraceWarning::ForwardUnavailable {
            detail: "Backend does not support outspend_lookup; completed backward trace only. Connect Electrs, Fulcrum, or Esplora to unlock forward tracing.".to_string(),
        });
    }

    let tip_height = match source.get_tip_height().await {
        Ok(h) => Some(h),
        Err(err) => {
            warnings.push(TraceWarning::TipHeightUnavailable {
                detail: err.to_string(),
            });
            None
        }
    };

    let seed_txid = seed.txid();
    let seed_tx = source.get_resolved_transaction(&seed_txid).await?;
    if let Err(msg) = verify_resolved_tx_id(seed_txid, &seed_tx) {
        return Err(TraceError::SeedFetchFailed(BlockchainError::Decode(msg)));
    }

    if let TraceSeed::OutPoint { outpoint } = seed {
        let idx = usize::try_from(outpoint.vout).unwrap_or(usize::MAX);
        if idx >= seed_tx.tx.output.len() {
            return Err(TraceError::InvalidSeedOutpoint {
                outpoint,
                output_count: seed_tx.tx.output.len(),
            });
        }
    }

    let mut nodes: BTreeMap<Txid, GraphNode> = BTreeMap::new();
    let mut edges_map: BTreeMap<EdgeKey, GraphEdge> = BTreeMap::new();

    let seed_node = build_graph_node(seed_tx, 0, NodeRole::Seed, tip_height, config, labels);
    nodes.insert(seed_txid, seed_node);

    let mut expanded_backward: BTreeSet<Txid> = BTreeSet::new();
    let mut expanded_forward: BTreeSet<Txid> = BTreeSet::new();
    let mut hubs_stopped: BTreeSet<Txid> = BTreeSet::new();
    let mut coinjoin_barriers_stopped: BTreeSet<Txid> = BTreeSet::new();

    let mut tx_batches_fetched: usize = 0;
    let mut outspend_queries: usize = 0;
    let mut missing_branches: usize = 0;
    let mut dust_branches_pruned: usize = 0;
    let mut stop_reason = TraceStopReason::Complete;

    let mut frontier: BTreeMap<Txid, ExpandRequest> = BTreeMap::new();
    frontier.insert(
        seed_txid,
        ExpandRequest {
            backward: do_backward,
            forward: do_forward,
            seed_only_vout: seed.vout(),
        },
    );

    for depth in 0..=config.max_depth {
        if frontier.is_empty() {
            break;
        }

        observer.on_progress(&TraceProgress {
            current_depth: depth,
            nodes_visited: nodes.len(),
            edges_recorded: edges_map.len(),
            frontier_size: frontier.len(),
        });

        if depth == config.max_depth {
            record_max_depth_termini(
                &mut nodes,
                &frontier,
                &mut hubs_stopped,
                &mut coinjoin_barriers_stopped,
            );
            break;
        }

        if observer.should_cancel() {
            stop_reason = TraceStopReason::Cancelled;
            record_cancelled_termini(&mut nodes, &frontier);
            warnings.push(TraceWarning::Truncated {
                reason: "trace cancelled by observer".to_string(),
            });
            break;
        }

        let mut pending_back_edges: Vec<PendingBackEdge> = Vec::new();
        let mut pending_fwd_edges: Vec<PendingFwdEdge> = Vec::new();
        let mut candidates: BTreeMap<Txid, FetchCandidate> = BTreeMap::new();

        // Phase 1: Inspect backward branches for the current frontier.
        for (&txid, &req) in &frontier {
            if !req.backward || !expanded_backward.insert(txid) {
                continue;
            }
            let Some(node) = nodes.get_mut(&txid) else {
                continue;
            };

            if node.tx.is_coinbase() {
                node.termini.push(BranchTerminus {
                    txid,
                    direction: TraceDirection::Backward,
                    index: 0,
                    outpoint: None,
                    value_sats: node.tx.total_output_sats(),
                    reason: TerminalReason::Coinbase,
                });
                continue;
            }

            // Check CoinJoin barriers BEFORE high-fanout hubs so large collaborative mixes
            // (WabiSabi / JoinMarket) are classified accurately as CoinJoinBarrier.
            if node.is_coinjoin_barrier {
                coinjoin_barriers_stopped.insert(txid);
                node.termini.push(BranchTerminus {
                    txid,
                    direction: TraceDirection::Backward,
                    index: 0,
                    outpoint: None,
                    value_sats: node.tx.total_input_sats(),
                    reason: TerminalReason::CoinJoinBarrier {
                        heuristic: HeuristicId::EqualOutputCoinJoin,
                        entropy_bits: node_entropy_bits(node),
                    },
                });
                continue;
            }

            if node.is_hub {
                hubs_stopped.insert(txid);
                node.termini.push(BranchTerminus {
                    txid,
                    direction: TraceDirection::Backward,
                    index: 0,
                    outpoint: None,
                    value_sats: node.tx.total_input_sats(),
                    reason: TerminalReason::HighFanoutHub {
                        inputs: node.tx.tx.input.len(),
                        outputs: node.tx.tx.output.len(),
                    },
                });
                continue;
            }

            let mut new_termini: Vec<BranchTerminus> = Vec::new();
            for (vin_idx, input) in node.tx.inputs.iter().enumerate() {
                let vin = u32::try_from(vin_idx).unwrap_or(u32::MAX);
                if input.outpoint.is_null() {
                    continue;
                }
                let value_sats = input.value_sats().unwrap_or(0);
                if config.min_value_sats > 0
                    && input
                        .value_sats()
                        .is_some_and(|v| v < config.min_value_sats)
                {
                    dust_branches_pruned += 1;
                    new_termini.push(BranchTerminus {
                        txid,
                        direction: TraceDirection::Backward,
                        index: vin,
                        outpoint: Some(input.outpoint),
                        value_sats: input.value_sats(),
                        reason: TerminalReason::BelowMinValue {
                            value_sats,
                            threshold_sats: config.min_value_sats,
                        },
                    });
                    continue;
                }

                if !passes_backward_follow_policy(
                    node,
                    vin_idx,
                    req.seed_only_vout,
                    config.follow_policy,
                ) {
                    new_termini.push(BranchTerminus {
                        txid,
                        direction: TraceDirection::Backward,
                        index: vin,
                        outpoint: Some(input.outpoint),
                        value_sats: input.value_sats(),
                        reason: TerminalReason::FilteredByFollowPolicy,
                    });
                    continue;
                }

                let script_pubkey = input
                    .prevout
                    .as_ref()
                    .map(|p| p.script_pubkey.clone())
                    .unwrap_or_default();
                let script_class = input
                    .script_class()
                    .unwrap_or_else(|| ScriptClass::classify(script_pubkey.as_script()));

                pending_back_edges.push(PendingBackEdge {
                    child_txid: txid,
                    child_vin: vin,
                    outpoint: input.outpoint,
                    value_sats,
                    script_pubkey,
                    script_class,
                });

                let parent_txid = input.outpoint.txid;
                let entry = candidates.entry(parent_txid).or_default();
                entry.want_backward = true;
                entry.max_edge_value_sats = entry.max_edge_value_sats.max(value_sats);
                entry.referrers.push((
                    txid,
                    TraceDirection::Backward,
                    vin,
                    input.outpoint,
                    value_sats,
                ));
            }
            node.termini.extend(new_termini);
        }

        // Phase 2: Query forward outspends for the current frontier.
        if do_forward {
            let mut phase2_cancelled = false;
            for (&txid, &req) in &frontier {
                if !req.forward || expanded_forward.contains(&txid) {
                    continue;
                }
                if phase2_cancelled || observer.should_cancel() {
                    if !phase2_cancelled {
                        phase2_cancelled = true;
                        stop_reason = TraceStopReason::Cancelled;
                        warnings.push(TraceWarning::Truncated {
                            reason: "trace cancelled during forward outspend lookup".to_string(),
                        });
                    }
                    if let Some(node) = nodes.get_mut(&txid) {
                        node.termini.push(BranchTerminus {
                            txid,
                            direction: TraceDirection::Forward,
                            index: req.seed_only_vout.unwrap_or(0),
                            outpoint: req.seed_only_vout.map(|vout| OutPoint { txid, vout }),
                            value_sats: node.tx.total_output_sats(),
                            reason: TerminalReason::Cancelled,
                        });
                    }
                    continue;
                }

                expanded_forward.insert(txid);

                let (is_hub, is_coinjoin_barrier, outputs_snapshot, eligible_vouts, early_termini) = {
                    let Some(node) = nodes.get(&txid) else {
                        continue;
                    };

                    // When seeded by a single OutPoint at depth 0, forward-trace that exact UTXO
                    // even if the funding transaction is a high-fanout exchange batch or CoinJoin.
                    if let Some(only_vout) = req.seed_only_vout {
                        let vout_idx = usize::try_from(only_vout).unwrap_or(usize::MAX);
                        let mut early = Vec::new();
                        let mut eligible = Vec::new();
                        if let Some(txout) = node.tx.tx.output.get(vout_idx) {
                            let sc = ScriptClass::classify(txout.script_pubkey.as_script());
                            let val = txout.value.to_sat();
                            if !sc.is_payment_like() {
                                early.push(BranchTerminus {
                                    txid,
                                    direction: TraceDirection::Forward,
                                    index: only_vout,
                                    outpoint: Some(OutPoint {
                                        txid,
                                        vout: only_vout,
                                    }),
                                    value_sats: Some(val),
                                    reason: TerminalReason::Unspendable { script_class: sc },
                                });
                            } else if config.min_value_sats > 0 && val < config.min_value_sats {
                                dust_branches_pruned += 1;
                                early.push(BranchTerminus {
                                    txid,
                                    direction: TraceDirection::Forward,
                                    index: only_vout,
                                    outpoint: Some(OutPoint {
                                        txid,
                                        vout: only_vout,
                                    }),
                                    value_sats: Some(val),
                                    reason: TerminalReason::BelowMinValue {
                                        value_sats: val,
                                        threshold_sats: config.min_value_sats,
                                    },
                                });
                            } else {
                                eligible.push(vout_idx);
                            }
                        }
                        let snapshot: Vec<(u64, ScriptBuf, ScriptClass)> = node
                            .tx
                            .tx
                            .output
                            .iter()
                            .map(|o| {
                                (
                                    o.value.to_sat(),
                                    o.script_pubkey.clone(),
                                    ScriptClass::classify(o.script_pubkey.as_script()),
                                )
                            })
                            .collect();
                        (false, false, snapshot, eligible, early)
                    } else if node.is_coinjoin_barrier {
                        // Prioritize CoinJoinBarrier over HighFanoutHub for large CoinJoins.
                        let early = vec![BranchTerminus {
                            txid,
                            direction: TraceDirection::Forward,
                            index: 0,
                            outpoint: None,
                            value_sats: node.tx.total_output_sats(),
                            reason: TerminalReason::CoinJoinBarrier {
                                heuristic: HeuristicId::EqualOutputCoinJoin,
                                entropy_bits: node_entropy_bits(node),
                            },
                        }];
                        (false, true, Vec::new(), Vec::new(), early)
                    } else if node.is_hub {
                        let early = vec![BranchTerminus {
                            txid,
                            direction: TraceDirection::Forward,
                            index: 0,
                            outpoint: None,
                            value_sats: node.tx.total_output_sats(),
                            reason: TerminalReason::HighFanoutHub {
                                inputs: node.tx.tx.input.len(),
                                outputs: node.tx.tx.output.len(),
                            },
                        }];
                        (true, false, Vec::new(), Vec::new(), early)
                    } else {
                        let mut early = Vec::new();
                        let mut eligible = Vec::new();
                        let snapshot: Vec<(u64, ScriptBuf, ScriptClass)> = node
                            .tx
                            .tx
                            .output
                            .iter()
                            .map(|o| {
                                (
                                    o.value.to_sat(),
                                    o.script_pubkey.clone(),
                                    ScriptClass::classify(o.script_pubkey.as_script()),
                                )
                            })
                            .collect();

                        for (vout_idx, &(val, _, sc)) in snapshot.iter().enumerate() {
                            let vout = u32::try_from(vout_idx).unwrap_or(u32::MAX);
                            let outpoint = OutPoint { txid, vout };
                            if !sc.is_payment_like() {
                                early.push(BranchTerminus {
                                    txid,
                                    direction: TraceDirection::Forward,
                                    index: vout,
                                    outpoint: Some(outpoint),
                                    value_sats: Some(val),
                                    reason: TerminalReason::Unspendable { script_class: sc },
                                });
                                continue;
                            }
                            if config.min_value_sats > 0 && val < config.min_value_sats {
                                dust_branches_pruned += 1;
                                early.push(BranchTerminus {
                                    txid,
                                    direction: TraceDirection::Forward,
                                    index: vout,
                                    outpoint: Some(outpoint),
                                    value_sats: Some(val),
                                    reason: TerminalReason::BelowMinValue {
                                        value_sats: val,
                                        threshold_sats: config.min_value_sats,
                                    },
                                });
                                continue;
                            }
                            if !passes_forward_follow_policy(node, vout_idx, config.follow_policy) {
                                early.push(BranchTerminus {
                                    txid,
                                    direction: TraceDirection::Forward,
                                    index: vout,
                                    outpoint: Some(outpoint),
                                    value_sats: Some(val),
                                    reason: TerminalReason::FilteredByFollowPolicy,
                                });
                                continue;
                            }
                            eligible.push(vout_idx);
                        }
                        (false, false, snapshot, eligible, early)
                    }
                };

                if let Some(node) = nodes.get_mut(&txid) {
                    node.termini.extend(early_termini);
                }
                if is_coinjoin_barrier {
                    coinjoin_barriers_stopped.insert(txid);
                    continue;
                }
                if is_hub {
                    hubs_stopped.insert(txid);
                    continue;
                }
                if eligible_vouts.is_empty() {
                    continue;
                }

                // Query outspends using the most efficient backend path available.
                let mut resolved_statuses: Vec<(usize, Result<OutspendStatus, String>)> =
                    Vec::with_capacity(eligible_vouts.len());

                if req.seed_only_vout.is_some() && eligible_vouts.len() == 1 {
                    let vout_idx = eligible_vouts[0];
                    let vout = u32::try_from(vout_idx).unwrap_or(u32::MAX);
                    let op = OutPoint { txid, vout };
                    outspend_queries += 1;
                    let status = match source.get_outspend(&op).await {
                        Ok(st) => Ok(st),
                        Err(e) => {
                            let detail = e.to_string();
                            warnings.push(TraceWarning::OutspendFetchFailed {
                                txid,
                                detail: detail.clone(),
                            });
                            Err(detail)
                        }
                    };
                    resolved_statuses.push((vout_idx, status));
                } else if capabilities.batch_outspend_lookup {
                    let scripts: Vec<ScriptBuf> = outputs_snapshot
                        .iter()
                        .map(|(_, script, _)| script.clone())
                        .collect();
                    outspend_queries += 1;
                    match source.get_tx_outspends(&txid, Some(&scripts)).await {
                        Ok(statuses) if statuses.len() == outputs_snapshot.len() => {
                            for vout_idx in eligible_vouts {
                                if let Some(st) = statuses.get(vout_idx).cloned() {
                                    resolved_statuses.push((vout_idx, Ok(st)));
                                }
                            }
                        }
                        Ok(statuses) => {
                            let detail = format!(
                                "backend returned {} outspend entries for {}-output transaction",
                                statuses.len(),
                                outputs_snapshot.len()
                            );
                            warnings.push(TraceWarning::OutspendFetchFailed {
                                txid,
                                detail: detail.clone(),
                            });
                            for vout_idx in eligible_vouts {
                                resolved_statuses.push((vout_idx, Err(detail.clone())));
                            }
                        }
                        Err(err) => {
                            let detail = err.to_string();
                            warnings.push(TraceWarning::OutspendFetchFailed {
                                txid,
                                detail: detail.clone(),
                            });
                            for vout_idx in eligible_vouts {
                                resolved_statuses.push((vout_idx, Err(detail.clone())));
                            }
                        }
                    }
                } else {
                    let ops: Vec<OutPoint> = eligible_vouts
                        .iter()
                        .map(|&vout_idx| OutPoint {
                            txid,
                            vout: u32::try_from(vout_idx).unwrap_or(u32::MAX),
                        })
                        .collect();
                    outspend_queries += ops.len();
                    let batch = source.get_outspends_batch(&ops).await;
                    let mut by_op: BTreeMap<OutPoint, Result<OutspendStatus, String>> =
                        BTreeMap::new();
                    for (op, res) in batch {
                        by_op.insert(op, res.map_err(|e| e.to_string()));
                    }
                    let mut emitted_tx_warn = false;
                    for vout_idx in eligible_vouts {
                        let op = OutPoint {
                            txid,
                            vout: u32::try_from(vout_idx).unwrap_or(u32::MAX),
                        };
                        let res = by_op.remove(&op).unwrap_or_else(|| {
                            Err("backend omitted outpoint from batch response".to_string())
                        });
                        if let Err(ref detail) = res
                            && !emitted_tx_warn
                        {
                            emitted_tx_warn = true;
                            warnings.push(TraceWarning::OutspendFetchFailed {
                                txid,
                                detail: detail.clone(),
                            });
                        }
                        resolved_statuses.push((vout_idx, res));
                    }
                }

                for (vout_idx, res) in resolved_statuses {
                    let vout = u32::try_from(vout_idx).unwrap_or(u32::MAX);
                    let outpoint = OutPoint { txid, vout };
                    let (value_sats, script_pubkey, script_class) =
                        match outputs_snapshot.get(vout_idx) {
                            Some((v, spk, sc)) => (*v, spk.clone(), *sc),
                            None => continue,
                        };

                    match res {
                        Ok(OutspendStatus::Unspent) => {
                            if let Some(node) = nodes.get_mut(&txid) {
                                node.termini.push(BranchTerminus {
                                    txid,
                                    direction: TraceDirection::Forward,
                                    index: vout,
                                    outpoint: Some(outpoint),
                                    value_sats: Some(value_sats),
                                    reason: TerminalReason::Unspent,
                                });
                            }
                        }
                        Ok(OutspendStatus::Spent {
                            txid: spending_txid,
                            vin: spending_vin,
                            ..
                        }) => {
                            pending_fwd_edges.push(PendingFwdEdge {
                                outpoint,
                                spending_txid,
                                spending_vin,
                                value_sats,
                                script_pubkey,
                                script_class,
                            });
                            let entry = candidates.entry(spending_txid).or_default();
                            entry.want_forward = true;
                            entry.max_edge_value_sats = entry.max_edge_value_sats.max(value_sats);
                            entry.referrers.push((
                                txid,
                                TraceDirection::Forward,
                                vout,
                                outpoint,
                                value_sats,
                            ));
                        }
                        Err(reason) => {
                            missing_branches += 1;
                            if let Some(node) = nodes.get_mut(&txid) {
                                node.termini.push(BranchTerminus {
                                    txid,
                                    direction: TraceDirection::Forward,
                                    index: vout,
                                    outpoint: Some(outpoint),
                                    value_sats: Some(value_sats),
                                    reason: TerminalReason::MissingData { reason },
                                });
                            }
                        }
                    }
                }
            }
        }

        // Phase 3: Separate already-visited candidates (diamond cross-edges & directional re-entry)
        // from new txids to fetch.
        let mut next_frontier: BTreeMap<Txid, ExpandRequest> = BTreeMap::new();
        let mut to_fetch: Vec<(Txid, FetchCandidate)> = Vec::new();
        for (cand_txid, cand) in candidates {
            if let Some(existing) = nodes.get_mut(&cand_txid) {
                existing.role = merge_role(existing.role, cand.want_backward, cand.want_forward);
                // Re-queue existing node if reached in a direction not yet expanded.
                let need_back = cand.want_backward && !expanded_backward.contains(&cand_txid);
                let need_fwd = cand.want_forward && !expanded_forward.contains(&cand_txid);
                if need_back || need_fwd {
                    let entry = next_frontier.entry(cand_txid).or_default();
                    entry.backward |= need_back;
                    entry.forward |= need_fwd;
                }
            } else {
                to_fetch.push((cand_txid, cand));
            }
        }

        let mut newly_fetched: BTreeSet<Txid> = BTreeSet::new();

        if stop_reason == TraceStopReason::Cancelled {
            // Mark any unfetched candidates as Cancelled while still recording cross-edges
            // between already-present nodes in Phase 4 below.
            for (_dropped_txid, cand) in to_fetch {
                for (ref_txid, dir, idx, op, val) in cand.referrers {
                    if let Some(node) = nodes.get_mut(&ref_txid) {
                        node.termini.push(BranchTerminus {
                            txid: ref_txid,
                            direction: dir,
                            index: idx,
                            outpoint: Some(op),
                            value_sats: Some(val),
                            reason: TerminalReason::Cancelled,
                        });
                    }
                }
            }
        } else {
            // Deterministic priority when tight on max_nodes: highest-value branch first, tie-broken by Txid.
            to_fetch.sort_by(|(tx_a, c_a), (tx_b, c_b)| {
                c_b.max_edge_value_sats
                    .cmp(&c_a.max_edge_value_sats)
                    .then_with(|| tx_a.cmp(tx_b))
            });

            let remaining_nodes = config.max_nodes.saturating_sub(nodes.len());
            if to_fetch.len() > remaining_nodes {
                let overflow = to_fetch.split_off(remaining_nodes);
                for (_dropped_txid, cand) in overflow {
                    for (ref_txid, dir, idx, op, val) in cand.referrers {
                        if let Some(node) = nodes.get_mut(&ref_txid) {
                            node.termini.push(BranchTerminus {
                                txid: ref_txid,
                                direction: dir,
                                index: idx,
                                outpoint: Some(op),
                                value_sats: Some(val),
                                reason: TerminalReason::NodeBudgetExceeded,
                            });
                        }
                    }
                }
                if stop_reason == TraceStopReason::Complete {
                    stop_reason = TraceStopReason::NodeBudgetReached;
                    warnings.push(TraceWarning::Truncated {
                        reason: format!("reached max_nodes budget ({})", config.max_nodes),
                    });
                }
            }

            // Fetch new wave transactions in bounded chunks.
            let mut cursor = 0usize;
            while cursor < to_fetch.len() {
                if observer.should_cancel() {
                    stop_reason = TraceStopReason::Cancelled;
                    // Attach Cancelled termini for ALL remaining unfetched candidates across chunks.
                    for (_dropped_txid, cand) in &to_fetch[cursor..] {
                        for (ref_txid, dir, idx, op, val) in &cand.referrers {
                            if let Some(node) = nodes.get_mut(ref_txid) {
                                node.termini.push(BranchTerminus {
                                    txid: *ref_txid,
                                    direction: *dir,
                                    index: *idx,
                                    outpoint: Some(*op),
                                    value_sats: Some(*val),
                                    reason: TerminalReason::Cancelled,
                                });
                            }
                        }
                    }
                    warnings.push(TraceWarning::Truncated {
                        reason: "trace cancelled before batch fetch".to_string(),
                    });
                    break;
                }

                let end = cursor.saturating_add(config.batch_size).min(to_fetch.len());
                let chunk = &to_fetch[cursor..end];
                cursor = end;

                let batch_txids: Vec<Txid> = chunk.iter().map(|(txid, _)| *txid).collect();
                tx_batches_fetched += 1;
                let batch_results = source.get_resolved_transactions_batch(&batch_txids).await;

                let mut results_by_txid: BTreeMap<Txid, Result<ResolvedTransaction, String>> =
                    BTreeMap::new();
                for (txid, res) in batch_results {
                    results_by_txid.insert(txid, res.map_err(|e| e.to_string()));
                }

                for (cand_txid, cand) in chunk {
                    let res = results_by_txid
                        .remove(cand_txid)
                        .unwrap_or_else(|| {
                            Err("backend omitted transaction from batch response".to_string())
                        })
                        .and_then(|rtx| {
                            verify_resolved_tx_id(*cand_txid, &rtx)?;
                            Ok(rtx)
                        });
                    match res {
                        Ok(rtx) => {
                            let role = role_from_flags(cand.want_backward, cand.want_forward);
                            let node =
                                build_graph_node(rtx, depth + 1, role, tip_height, config, labels);
                            nodes.insert(*cand_txid, node);
                            newly_fetched.insert(*cand_txid);
                            let entry = next_frontier.entry(*cand_txid).or_default();
                            entry.backward |= cand.want_backward;
                            entry.forward |= cand.want_forward;
                        }
                        Err(detail) => {
                            missing_branches += 1;
                            let primary_dir = if cand.want_backward {
                                TraceDirection::Backward
                            } else {
                                TraceDirection::Forward
                            };
                            warnings.push(TraceWarning::BranchFetchFailed {
                                txid: *cand_txid,
                                direction: primary_dir,
                                detail: detail.clone(),
                            });
                            for (ref_txid, dir, idx, op, val) in &cand.referrers {
                                if let Some(node) = nodes.get_mut(ref_txid) {
                                    node.termini.push(BranchTerminus {
                                        txid: *ref_txid,
                                        direction: *dir,
                                        index: *idx,
                                        outpoint: Some(*op),
                                        value_sats: Some(*val),
                                        reason: TerminalReason::MissingData {
                                            reason: detail.clone(),
                                        },
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        // Phase 4: Record verified directed edges for this wave (respecting max_edges).
        let mut edge_budget_hit = false;
        let mut touched_by_edge: BTreeSet<Txid> = BTreeSet::new();

        for pe in pending_back_edges {
            let Some(parent_node) = nodes.get(&pe.outpoint.txid) else {
                continue;
            };
            if !nodes.contains_key(&pe.child_txid) {
                continue;
            }
            // Verify outpoint vout exists on the fetched parent and fill prevout metadata
            // if the backend did not supply inline prevouts on the child transaction.
            let vout_idx = usize::try_from(pe.outpoint.vout).unwrap_or(usize::MAX);
            let Some(parent_out) = parent_node.tx.tx.output.get(vout_idx) else {
                missing_branches += 1;
                let detail = format!(
                    "outpoint {} vout exceeds parent transaction output count ({})",
                    pe.outpoint,
                    parent_node.tx.tx.output.len()
                );
                warnings.push(TraceWarning::BranchFetchFailed {
                    txid: pe.outpoint.txid,
                    direction: TraceDirection::Backward,
                    detail: detail.clone(),
                });
                if let Some(child) = nodes.get_mut(&pe.child_txid) {
                    child.termini.push(BranchTerminus {
                        txid: pe.child_txid,
                        direction: TraceDirection::Backward,
                        index: pe.child_vin,
                        outpoint: Some(pe.outpoint),
                        value_sats: None,
                        reason: TerminalReason::MissingData { reason: detail },
                    });
                }
                continue;
            };
            let (value_sats, script_pubkey, script_class) = if pe.script_pubkey.is_empty() {
                (
                    parent_out.value.to_sat(),
                    parent_out.script_pubkey.clone(),
                    ScriptClass::classify(parent_out.script_pubkey.as_script()),
                )
            } else {
                (pe.value_sats, pe.script_pubkey, pe.script_class)
            };

            let key: EdgeKey = (pe.outpoint, pe.child_txid, pe.child_vin);
            if edges_map.contains_key(&key) {
                touched_by_edge.insert(pe.outpoint.txid);
                touched_by_edge.insert(pe.child_txid);
                continue;
            }
            if edges_map.len() >= config.max_edges {
                edge_budget_hit = true;
                if let Some(node) = nodes.get_mut(&pe.child_txid) {
                    node.termini.push(BranchTerminus {
                        txid: pe.child_txid,
                        direction: TraceDirection::Backward,
                        index: pe.child_vin,
                        outpoint: Some(pe.outpoint),
                        value_sats: Some(value_sats),
                        reason: TerminalReason::EdgeBudgetExceeded,
                    });
                }
                continue;
            }
            edges_map.insert(
                key,
                GraphEdge {
                    outpoint: pe.outpoint,
                    spending_txid: pe.child_txid,
                    spending_vin: pe.child_vin,
                    value_sats,
                    script_class,
                    script_pubkey,
                    is_change_candidate: false,
                    change_confidence: None,
                    backward_linkability: EdgeLinkability::Unknown,
                    forward_linkability: EdgeLinkability::Unknown,
                    local_label: None,
                },
            );
            touched_by_edge.insert(pe.outpoint.txid);
            touched_by_edge.insert(pe.child_txid);
        }

        for pe in pending_fwd_edges {
            if !nodes.contains_key(&pe.outpoint.txid) {
                continue;
            }
            let Some(spending_node) = nodes.get(&pe.spending_txid) else {
                continue;
            };
            // Verify the claimed spending transaction actually spends `pe.outpoint` at `spending_vin`
            // (defends against stale mempool/RBF outspend responses or malicious indexers).
            let vin_idx = usize::try_from(pe.spending_vin).unwrap_or(usize::MAX);
            let input_matches = spending_node
                .tx
                .tx
                .input
                .get(vin_idx)
                .is_some_and(|inp| inp.previous_output == pe.outpoint);
            if !input_matches {
                missing_branches += 1;
                let detail = format!(
                    "spending transaction {} input #{} does not reference outpoint {}",
                    pe.spending_txid, pe.spending_vin, pe.outpoint
                );
                warnings.push(TraceWarning::OutspendFetchFailed {
                    txid: pe.outpoint.txid,
                    detail: detail.clone(),
                });
                if let Some(funding) = nodes.get_mut(&pe.outpoint.txid) {
                    funding.termini.push(BranchTerminus {
                        txid: pe.outpoint.txid,
                        direction: TraceDirection::Forward,
                        index: pe.outpoint.vout,
                        outpoint: Some(pe.outpoint),
                        value_sats: Some(pe.value_sats),
                        reason: TerminalReason::MissingData { reason: detail },
                    });
                }
                continue;
            }

            let key: EdgeKey = (pe.outpoint, pe.spending_txid, pe.spending_vin);
            if edges_map.contains_key(&key) {
                touched_by_edge.insert(pe.outpoint.txid);
                touched_by_edge.insert(pe.spending_txid);
                continue;
            }
            if edges_map.len() >= config.max_edges {
                edge_budget_hit = true;
                if let Some(node) = nodes.get_mut(&pe.outpoint.txid) {
                    node.termini.push(BranchTerminus {
                        txid: pe.outpoint.txid,
                        direction: TraceDirection::Forward,
                        index: pe.outpoint.vout,
                        outpoint: Some(pe.outpoint),
                        value_sats: Some(pe.value_sats),
                        reason: TerminalReason::EdgeBudgetExceeded,
                    });
                }
                continue;
            }
            edges_map.insert(
                key,
                GraphEdge {
                    outpoint: pe.outpoint,
                    spending_txid: pe.spending_txid,
                    spending_vin: pe.spending_vin,
                    value_sats: pe.value_sats,
                    script_class: pe.script_class,
                    script_pubkey: pe.script_pubkey,
                    is_change_candidate: false,
                    change_confidence: None,
                    backward_linkability: EdgeLinkability::Unknown,
                    forward_linkability: EdgeLinkability::Unknown,
                    local_label: None,
                },
            );
            touched_by_edge.insert(pe.outpoint.txid);
            touched_by_edge.insert(pe.spending_txid);
        }

        // Remove any newly fetched node that ended up with zero recorded edges
        // (due to edge_budget_hit or rejected stale outspends) so the graph stays connected.
        for fetched_txid in newly_fetched {
            if !touched_by_edge.contains(&fetched_txid) {
                nodes.remove(&fetched_txid);
                next_frontier.remove(&fetched_txid);
            }
        }

        if edge_budget_hit && stop_reason == TraceStopReason::Complete {
            stop_reason = TraceStopReason::EdgeBudgetReached;
            warnings.push(TraceWarning::Truncated {
                reason: format!("reached max_edges budget ({})", config.max_edges),
            });
        }

        if stop_reason != TraceStopReason::Complete {
            break;
        }

        frontier = next_frontier;
    }

    // Post-BFS Pass 1: Backfill missing input prevouts and `parent_output_count` from
    // fetched parent nodes so non-inline backends and dust-spray heuristics resolve cleanly.
    backfill_from_parent_nodes(&mut nodes, tip_height, config);

    // Post-BFS Pass 2: Annotate edges with exact Boltzmann linkability, change
    // assessment metadata, and strictly local BIP-329 labels.
    let network = source.network();
    let mut edges: Vec<GraphEdge> = edges_map.into_values().collect();
    for edge in &mut edges {
        annotate_edge(edge, &nodes, network, labels);
    }

    // Canonical deterministic ordering for node termini.
    for node in nodes.values_mut() {
        node.termini.sort_by(|a, b| {
            a.direction
                .cmp(&b.direction)
                .then_with(|| a.index.cmp(&b.index))
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });
    }

    let clusters = build_clusters(&nodes, &edges, config.cluster_mode, labels);
    let flow = analyze_flow(seed, &nodes, &edges, labels);
    let peel_chains = detect_peel_chains(
        seed_txid,
        &nodes,
        &edges,
        &clusters,
        config.min_peel_chain_len,
        labels,
    );

    let max_depth_reached = nodes.values().map(|n| n.depth).max().unwrap_or(0);

    let stats = TraceStats {
        nodes_visited: nodes.len(),
        edges_recorded: edges.len(),
        max_depth_reached,
        tx_batches_fetched,
        outspend_queries,
        hubs_stopped: hubs_stopped.len(),
        coinjoin_barriers_stopped: coinjoin_barriers_stopped.len(),
        missing_branches,
        dust_branches_pruned,
        stop_reason,
    };

    let metadata = TraceMetadata {
        schema_version: pathfinder_core::SCHEMA_VERSION,
        network,
        backend_name: source.backend_name().to_string(),
        privacy_tier: source.privacy_tier(),
        capabilities,
        tip_height,
    };

    Ok(TraceGraph {
        metadata,
        seed,
        config: config.clone(),
        nodes,
        edges,
        clusters,
        flow,
        peel_chains,
        warnings,
        stats,
    })
}

fn verify_resolved_tx_id(expected: Txid, rtx: &ResolvedTransaction) -> Result<(), String> {
    let computed = rtx.tx.compute_txid();
    if rtx.txid != expected || computed != expected {
        return Err(format!(
            "backend returned mismatched transaction (requested {expected}, declared {}, computed {computed})",
            rtx.txid
        ));
    }
    Ok(())
}

fn build_graph_node(
    tx: ResolvedTransaction,
    depth: usize,
    role: NodeRole,
    tip_height: Option<u32>,
    config: &TraceConfig,
    labels: Option<&dyn LabelProvider>,
) -> GraphNode {
    let txid = tx.txid;
    let is_hub =
        tx.tx.input.len() > config.max_hub_fanout || tx.tx.output.len() > config.max_hub_fanout;

    let audit = if config.audit_nodes {
        let mut opts = AuditOptions::default();
        opts.tip_height = tip_height;
        Some(audit_transaction_with_options(
            &tx,
            &config.boltzmann,
            &opts,
        ))
    } else {
        None
    };

    let is_coinjoin_barrier =
        config.stop_at_coinjoin && detect_coinjoin_barrier(&tx, audit.as_ref());

    let local_label = labels
        .and_then(|lp| lp.label_for_tx(&txid))
        .map(ToOwned::to_owned);

    GraphNode {
        txid,
        depth,
        role,
        tx,
        audit,
        is_hub,
        is_coinjoin_barrier,
        local_label,
        termini: Vec::new(),
    }
}

pub(crate) fn detect_coinjoin_barrier(
    tx: &ResolvedTransaction,
    audit: Option<&AuditReport>,
) -> bool {
    if let Some(report) = audit {
        return report
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::EqualOutputCoinJoin);
    }
    // Lightweight fallback when `audit_nodes == false`: >= 2 inputs and >= 3 equal payment outputs.
    if tx.is_coinbase() || tx.tx.input.len() < 2 {
        return false;
    }
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    for out in &tx.tx.output {
        let sc = ScriptClass::classify(out.script_pubkey.as_script());
        let sat = out.value.to_sat();
        if sc.is_payment_like() && sat > 0 {
            *counts.entry(sat).or_insert(0) += 1;
        }
    }
    counts.values().any(|&c| c >= 3)
}

/// Returns `true` if `node` is an entropy/ambiguity barrier (CoinJoin, Stonewall, or
/// truncated Boltzmann computation) across which multi-hop lineage must not claim certainty.
pub(crate) fn is_entropy_barrier(node: &GraphNode) -> bool {
    if node.is_coinjoin_barrier {
        return true;
    }
    if let Some(audit) = node.audit.as_ref() {
        if is_ambiguous_privacy_tx(audit) {
            return true;
        }
        return matches!(audit.boltzmann, BoltzmannOutcome::Truncated { .. });
    }
    detect_coinjoin_barrier(&node.tx, None)
}

fn node_entropy_bits(node: &GraphNode) -> Option<f64> {
    let audit = node.audit.as_ref()?;
    match &audit.boltzmann {
        BoltzmannOutcome::Computed(res) => Some(res.entropy_bits),
        BoltzmannOutcome::Truncated {
            partial_entropy_bits,
            ..
        } => *partial_entropy_bits,
        BoltzmannOutcome::NotApplicable { .. } => None,
    }
}

fn backfill_from_parent_nodes(
    nodes: &mut BTreeMap<Txid, GraphNode>,
    tip_height: Option<u32>,
    config: &TraceConfig,
) {
    let parent_outputs: BTreeMap<Txid, Vec<bitcoin::TxOut>> = nodes
        .iter()
        .map(|(&txid, node)| (txid, node.tx.tx.output.clone()))
        .collect();

    for node in nodes.values_mut() {
        let mut changed = false;
        for input in &mut node.tx.inputs {
            let Some(outs) = parent_outputs.get(&input.outpoint.txid) else {
                continue;
            };
            if input.parent_output_count.is_none() {
                input.parent_output_count = Some(outs.len());
                changed = true;
            }
            if input.prevout.is_none()
                && let Ok(vout_idx) = usize::try_from(input.outpoint.vout)
                && let Some(prev) = outs.get(vout_idx)
            {
                input.prevout = Some(prev.clone());
                changed = true;
            }
        }
        if changed && config.audit_nodes {
            let mut opts = AuditOptions::default();
            opts.tip_height = tip_height;
            node.audit = Some(audit_transaction_with_options(
                &node.tx,
                &config.boltzmann,
                &opts,
            ));
            node.is_coinjoin_barrier =
                config.stop_at_coinjoin && detect_coinjoin_barrier(&node.tx, node.audit.as_ref());
        }
    }
}

fn annotate_edge(
    edge: &mut GraphEdge,
    nodes: &BTreeMap<Txid, GraphNode>,
    network: bitcoin::Network,
    labels: Option<&dyn LabelProvider>,
) {
    if let Some(funding) = nodes.get(&edge.outpoint.txid) {
        let vout_idx = usize::try_from(edge.outpoint.vout).unwrap_or(usize::MAX);
        if let Some(audit) = funding.audit.as_ref()
            && let Some(top) = audit.change_analysis.candidates.first()
            && top.output_index == vout_idx
        {
            edge.change_confidence = Some(top.confidence);
            if !audit.change_analysis.has_conflicting_signals
                && !audit.change_analysis.cioh_broken_or_uncertain
                && matches!(
                    top.confidence,
                    Confidence::Deterministic | Confidence::High | Confidence::Medium
                )
            {
                edge.is_change_candidate = true;
            }
        }
        edge.backward_linkability = output_linkability_in_tx(funding, vout_idx);
    }

    if let Some(spending) = nodes.get(&edge.spending_txid) {
        let vin_idx = usize::try_from(edge.spending_vin).unwrap_or(usize::MAX);
        edge.forward_linkability = input_linkability_in_tx(spending, vin_idx);
    }

    if let Some(lp) = labels {
        edge.local_label = lp.label_for_outpoint(&edge.outpoint).map(ToOwned::to_owned);
        if edge.local_label.is_none()
            && let Ok(addr) = Address::from_script(edge.script_pubkey.as_script(), network)
        {
            let addr_str = addr.to_string();
            edge.local_label = lp.label_for_address(&addr_str).map(ToOwned::to_owned);
        }
    }
}

/// Exact linkability of `vout_idx` to inputs inside `funding_node`.
pub(crate) fn output_linkability_in_tx(
    funding_node: &GraphNode,
    vout_idx: usize,
) -> EdgeLinkability {
    if is_entropy_barrier(funding_node) {
        return EdgeLinkability::AmbiguousBarrier;
    }
    let Some(audit) = funding_node.audit.as_ref() else {
        return structural_output_linkability(&funding_node.tx);
    };
    match &audit.boltzmann {
        BoltzmannOutcome::Computed(res) => {
            let Some(col_idx) = res.output_indices.iter().position(|&o| o == vout_idx) else {
                return EdgeLinkability::Unknown;
            };
            let mut max_prob = 0.0_f64;
            for (row_idx, row) in res.link_counts.iter().enumerate() {
                let count = row.get(col_idx).copied().unwrap_or(0);
                if res.combinations > 0 && count == res.combinations {
                    return EdgeLinkability::Deterministic;
                }
                if let Some(&prob) = res
                    .linkability_matrix
                    .get(row_idx)
                    .and_then(|r| r.get(col_idx))
                    && prob.is_finite()
                {
                    max_prob = max_prob.max(prob);
                }
            }
            if max_prob > 0.0 {
                EdgeLinkability::Probabilistic {
                    probability: max_prob,
                }
            } else {
                EdgeLinkability::Unknown
            }
        }
        BoltzmannOutcome::Truncated { .. } => EdgeLinkability::AmbiguousBarrier,
        BoltzmannOutcome::NotApplicable { .. } => EdgeLinkability::Unknown,
    }
}

/// Exact linkability of `vin_idx` to outputs inside `spending_node`.
pub(crate) fn input_linkability_in_tx(
    spending_node: &GraphNode,
    vin_idx: usize,
) -> EdgeLinkability {
    if is_entropy_barrier(spending_node) {
        return EdgeLinkability::AmbiguousBarrier;
    }
    let Some(audit) = spending_node.audit.as_ref() else {
        return structural_input_linkability(&spending_node.tx);
    };
    match &audit.boltzmann {
        BoltzmannOutcome::Computed(res) => {
            let Some(row_idx) = res.input_indices.iter().position(|&i| i == vin_idx) else {
                return EdgeLinkability::Unknown;
            };
            let Some(count_row) = res.link_counts.get(row_idx) else {
                return EdgeLinkability::Unknown;
            };
            let mut max_prob = 0.0_f64;
            for (col_idx, &count) in count_row.iter().enumerate() {
                if res.combinations > 0 && count == res.combinations {
                    return EdgeLinkability::Deterministic;
                }
                if let Some(&prob) = res
                    .linkability_matrix
                    .get(row_idx)
                    .and_then(|r| r.get(col_idx))
                    && prob.is_finite()
                {
                    max_prob = max_prob.max(prob);
                }
            }
            if max_prob > 0.0 {
                EdgeLinkability::Probabilistic {
                    probability: max_prob,
                }
            } else {
                EdgeLinkability::Unknown
            }
        }
        BoltzmannOutcome::Truncated { .. } => EdgeLinkability::AmbiguousBarrier,
        BoltzmannOutcome::NotApplicable { .. } => EdgeLinkability::Unknown,
    }
}

/// Exact integer Boltzmann link count between `vin_idx` and `vout_idx` in `node`, if computed.
pub(crate) fn pair_boltzmann_link(
    node: &GraphNode,
    vin_idx: usize,
    vout_idx: usize,
) -> Option<(u128, u128, f64)> {
    let audit = node.audit.as_ref()?;
    let BoltzmannOutcome::Computed(res) = &audit.boltzmann else {
        return None;
    };
    let row_idx = res.input_indices.iter().position(|&i| i == vin_idx)?;
    let col_idx = res.output_indices.iter().position(|&o| o == vout_idx)?;
    let count = res.link_counts.get(row_idx)?.get(col_idx).copied()?;
    let prob = res.linkability_matrix.get(row_idx)?.get(col_idx).copied()?;
    Some((count, res.combinations, prob))
}

fn is_ambiguous_privacy_tx(audit: &AuditReport) -> bool {
    audit.findings.iter().any(|f| {
        matches!(
            f.id,
            HeuristicId::EqualOutputCoinJoin | HeuristicId::StonewallPattern
        )
    })
}

fn structural_output_linkability(tx: &ResolvedTransaction) -> EdgeLinkability {
    if tx.is_coinbase() {
        return EdgeLinkability::Unknown;
    }
    let positive_outputs = tx
        .tx
        .output
        .iter()
        .filter(|o| {
            o.value.to_sat() > 0
                && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
        })
        .count();
    if tx.tx.input.len() == 1 || positive_outputs == 1 {
        EdgeLinkability::Deterministic
    } else {
        EdgeLinkability::Unknown
    }
}

fn structural_input_linkability(tx: &ResolvedTransaction) -> EdgeLinkability {
    if tx.is_coinbase() {
        return EdgeLinkability::Unknown;
    }
    let positive_outputs = tx
        .tx
        .output
        .iter()
        .filter(|o| {
            o.value.to_sat() > 0
                && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
        })
        .count();
    if tx.tx.input.len() == 1 || positive_outputs == 1 {
        EdgeLinkability::Deterministic
    } else {
        EdgeLinkability::Unknown
    }
}

fn passes_backward_follow_policy(
    node: &GraphNode,
    vin_idx: usize,
    seed_only_vout: Option<u32>,
    policy: FollowPolicy,
) -> bool {
    // If seeded by a specific output and Boltzmann proves this input cannot fund it,
    // prune the impossible branch regardless of follow policy.
    if let Some(vout) = seed_only_vout
        && let Ok(vout_idx) = usize::try_from(vout)
        && let Some((count, _, _)) = pair_boltzmann_link(node, vin_idx, vout_idx)
        && count == 0
    {
        return false;
    }

    match policy {
        FollowPolicy::AllBranches => true,
        FollowPolicy::DeterministicOnly => {
            if let Some(vout) = seed_only_vout
                && let Ok(vout_idx) = usize::try_from(vout)
                && let Some((count, total, _)) = pair_boltzmann_link(node, vin_idx, vout_idx)
            {
                return total > 0 && count == total;
            }
            matches!(
                input_linkability_in_tx(node, vin_idx),
                EdgeLinkability::Deterministic
            )
        }
        FollowPolicy::LikelyChangeAndDeterministic => {
            if matches!(
                input_linkability_in_tx(node, vin_idx),
                EdgeLinkability::Deterministic
            ) {
                return true;
            }
            node.audit
                .as_ref()
                .is_some_and(|a| !a.change_analysis.cioh_broken_or_uncertain)
        }
    }
}

fn passes_forward_follow_policy(node: &GraphNode, vout_idx: usize, policy: FollowPolicy) -> bool {
    match policy {
        FollowPolicy::AllBranches => true,
        FollowPolicy::DeterministicOnly => matches!(
            output_linkability_in_tx(node, vout_idx),
            EdgeLinkability::Deterministic
        ),
        FollowPolicy::LikelyChangeAndDeterministic => {
            let payment_outputs = node
                .tx
                .tx
                .output
                .iter()
                .filter(|o| {
                    o.value.to_sat() > 0
                        && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
                })
                .count();
            if payment_outputs <= 1 {
                return true;
            }
            if let Some(audit) = node.audit.as_ref()
                && let Some(top) = audit.change_analysis.candidates.first()
                && !audit.change_analysis.has_conflicting_signals
                && !audit.change_analysis.cioh_broken_or_uncertain
                && matches!(
                    top.confidence,
                    Confidence::Deterministic | Confidence::High | Confidence::Medium
                )
            {
                return top.output_index == vout_idx;
            }
            matches!(
                output_linkability_in_tx(node, vout_idx),
                EdgeLinkability::Deterministic
            )
        }
    }
}

fn record_max_depth_termini(
    nodes: &mut BTreeMap<Txid, GraphNode>,
    frontier: &BTreeMap<Txid, ExpandRequest>,
    hubs_stopped: &mut BTreeSet<Txid>,
    coinjoin_barriers_stopped: &mut BTreeSet<Txid>,
) {
    for (&txid, &req) in frontier {
        let Some(node) = nodes.get_mut(&txid) else {
            continue;
        };
        if req.backward {
            let reason = if node.tx.is_coinbase() {
                TerminalReason::Coinbase
            } else if node.is_coinjoin_barrier {
                coinjoin_barriers_stopped.insert(txid);
                TerminalReason::CoinJoinBarrier {
                    heuristic: HeuristicId::EqualOutputCoinJoin,
                    entropy_bits: node_entropy_bits(node),
                }
            } else if node.is_hub {
                hubs_stopped.insert(txid);
                TerminalReason::HighFanoutHub {
                    inputs: node.tx.tx.input.len(),
                    outputs: node.tx.tx.output.len(),
                }
            } else {
                TerminalReason::MaxDepth
            };
            let value_sats = if node.tx.is_coinbase() {
                node.tx.total_output_sats()
            } else {
                node.tx.total_input_sats()
            };
            node.termini.push(BranchTerminus {
                txid,
                direction: TraceDirection::Backward,
                index: 0,
                outpoint: None,
                value_sats,
                reason,
            });
        }
        if req.forward {
            if let Some(only_vout) = req.seed_only_vout {
                let vout_idx = usize::try_from(only_vout).unwrap_or(usize::MAX);
                let out_val = node.tx.tx.output.get(vout_idx).map(|o| o.value.to_sat());
                node.termini.push(BranchTerminus {
                    txid,
                    direction: TraceDirection::Forward,
                    index: only_vout,
                    outpoint: Some(OutPoint {
                        txid,
                        vout: only_vout,
                    }),
                    value_sats: out_val,
                    reason: TerminalReason::MaxDepth,
                });
            } else {
                let reason = if node.is_coinjoin_barrier {
                    coinjoin_barriers_stopped.insert(txid);
                    TerminalReason::CoinJoinBarrier {
                        heuristic: HeuristicId::EqualOutputCoinJoin,
                        entropy_bits: node_entropy_bits(node),
                    }
                } else if node.is_hub {
                    hubs_stopped.insert(txid);
                    TerminalReason::HighFanoutHub {
                        inputs: node.tx.tx.input.len(),
                        outputs: node.tx.tx.output.len(),
                    }
                } else {
                    TerminalReason::MaxDepth
                };
                node.termini.push(BranchTerminus {
                    txid,
                    direction: TraceDirection::Forward,
                    index: 0,
                    outpoint: None,
                    value_sats: node.tx.total_output_sats(),
                    reason,
                });
            }
        }
    }
}

fn record_cancelled_termini(
    nodes: &mut BTreeMap<Txid, GraphNode>,
    frontier: &BTreeMap<Txid, ExpandRequest>,
) {
    for (&txid, &req) in frontier {
        let Some(node) = nodes.get_mut(&txid) else {
            continue;
        };
        if req.backward {
            node.termini.push(BranchTerminus {
                txid,
                direction: TraceDirection::Backward,
                index: 0,
                outpoint: None,
                value_sats: node.tx.total_input_sats(),
                reason: TerminalReason::Cancelled,
            });
        }
        if req.forward {
            let out_val = req
                .seed_only_vout
                .and_then(|v| usize::try_from(v).ok())
                .and_then(|i| node.tx.tx.output.get(i))
                .map(|o| o.value.to_sat())
                .or_else(|| node.tx.total_output_sats());
            node.termini.push(BranchTerminus {
                txid,
                direction: TraceDirection::Forward,
                index: req.seed_only_vout.unwrap_or(0),
                outpoint: req.seed_only_vout.map(|vout| OutPoint { txid, vout }),
                value_sats: out_val,
                reason: TerminalReason::Cancelled,
            });
        }
    }
}

const fn role_from_flags(want_backward: bool, want_forward: bool) -> NodeRole {
    match (want_backward, want_forward) {
        (true, true) => NodeRole::Both,
        (true, false) => NodeRole::Ancestor,
        (false, true) => NodeRole::Descendant,
        (false, false) => NodeRole::Seed,
    }
}

const fn merge_role(existing: NodeRole, want_backward: bool, want_forward: bool) -> NodeRole {
    match existing {
        NodeRole::Seed => NodeRole::Seed,
        NodeRole::Both => NodeRole::Both,
        NodeRole::Ancestor => {
            if want_forward {
                NodeRole::Both
            } else {
                NodeRole::Ancestor
            }
        }
        NodeRole::Descendant => {
            if want_backward {
                NodeRole::Both
            } else {
                NodeRole::Descendant
            }
        }
    }
}
