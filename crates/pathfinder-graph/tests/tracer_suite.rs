//! Comprehensive offline adversarial and integration test suite for `pathfinder-graph`.
//!
//! Uses a zero-dependency safe `std::task::Wake` executor so tests require no async
//! runtime and remain 100% deterministic across native and `wasm32` environments.

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use async_trait::async_trait;
use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::Builder;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    WPubkeyHash, Witness,
};
use pathfinder_core::{
    Bip329LabelStore, BlockchainDataSource, BlockchainError, Capability, DataSourceCapabilities,
    HeuristicId, OutspendStatus, PrivacyTier, ResolvedTransaction, ScriptClass, TxStatus,
    parse_bip329_jsonl,
};
use pathfinder_graph::{
    ClusterMergeReason, ClusterMode, CollapsedNode, DotExportOptions, FollowPolicy,
    InMemoryDataSource, MermaidExportOptions, NodeRole, PathLinkClass, TerminalReason, TraceConfig,
    TraceDirection, TraceError, TraceObserver, TraceProgress, TraceSeed, TraceStopReason,
    TraceWarning, build_collapsed_graph, collapsed_graph_to_json, trace, trace_edges_to_csv,
    trace_graph_to_dot, trace_graph_to_json, trace_graph_to_mermaid, trace_with_observer,
};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(fut);
    loop {
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            return out;
        }
    }
}

fn p2wpkh(tag: u8) -> ScriptBuf {
    let hash = WPubkeyHash::from_byte_array([tag; 20]);
    ScriptBuf::new_p2wpkh(&hash)
}

fn p2pkh(tag: u8) -> ScriptBuf {
    let hash = PubkeyHash::from_byte_array([tag; 20]);
    ScriptBuf::new_p2pkh(&hash)
}

fn op_return_script(data: &[u8]) -> ScriptBuf {
    let mut b = Builder::new().push_opcode(OP_RETURN);
    if !data.is_empty() {
        let mut arr = [0u8; 4];
        for (dst, src) in arr.iter_mut().zip(data.iter()) {
            *dst = *src;
        }
        b = b.push_slice(arr);
    }
    b.into_script()
}

fn p2a_script() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73])
}

fn dummy_witness(tag: u8) -> Witness {
    let mut w = Witness::new();
    w.push([tag; 71]);
    w.push([0x02; 33]);
    w
}

fn make_coinbase(height: u32, outputs: Vec<(u64, ScriptBuf)>) -> ResolvedTransaction {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x03, 0x10, 0x20, 0x30]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs
            .into_iter()
            .map(|(sat, spk)| TxOut {
                value: Amount::from_sat(sat),
                script_pubkey: spk,
            })
            .collect(),
    };
    ResolvedTransaction::from_tx_and_prevouts(
        tx,
        vec![None],
        TxStatus::Confirmed {
            block_height: height,
            block_time: 1_700_000_000 + u64::from(height) * 600,
            confirmations: Some(100),
            block_hash: None,
        },
        Network::Bitcoin,
    )
}

fn make_spend(
    height: u32,
    inputs: Vec<(OutPoint, u64, ScriptBuf)>,
    outputs: Vec<(u64, ScriptBuf)>,
) -> ResolvedTransaction {
    let tx_inputs: Vec<TxIn> = inputs
        .iter()
        .enumerate()
        .map(|(i, (op, _, _))| TxIn {
            previous_output: *op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: dummy_witness(u8::try_from((i + 1) % 250).unwrap_or(1)),
        })
        .collect();
    let prevouts: Vec<Option<TxOut>> = inputs
        .into_iter()
        .map(|(_, sat, spk)| {
            Some(TxOut {
                value: Amount::from_sat(sat),
                script_pubkey: spk,
            })
        })
        .collect();
    let tx_outputs: Vec<TxOut> = outputs
        .into_iter()
        .map(|(sat, spk)| TxOut {
            value: Amount::from_sat(sat),
            script_pubkey: spk,
        })
        .collect();
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_height(height.saturating_sub(1)).unwrap_or(LockTime::ZERO),
        input: tx_inputs,
        output: tx_outputs,
    };
    ResolvedTransaction::from_tx_and_prevouts(
        tx,
        prevouts,
        TxStatus::Confirmed {
            block_height: height,
            block_time: 1_700_000_000 + u64::from(height) * 600,
            confirmations: Some(50),
            block_hash: None,
        },
        Network::Bitcoin,
    )
}

#[test]
fn bidirectional_trace_coinbase_to_unspent_and_skips_unspendable() {
    let cb = make_coinbase(800_000, vec![(1_000_000, p2wpkh(1))]);
    let tx1 = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: cb.txid,
                vout: 0,
            },
            1_000_000,
            p2wpkh(1),
        )],
        vec![(999_000, p2wpkh(2))],
    );
    let seed_tx = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: tx1.txid,
                vout: 0,
            },
            999_000,
            p2wpkh(2),
        )],
        vec![(998_000, p2wpkh(3))],
    );
    let tx3 = make_spend(
        800_003,
        vec![(
            OutPoint {
                txid: seed_tx.txid,
                vout: 0,
            },
            998_000,
            p2wpkh(3),
        )],
        vec![
            (990_000, p2wpkh(4)),
            (0, op_return_script(b"test")),
            (330, p2a_script()),
        ],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_100),
        [cb.clone(), tx1.clone(), seed_tx.clone(), tx3.clone()],
    );

    let cfg = TraceConfig::sovereign_default();
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: seed_tx.txid }, &cfg)).unwrap();

    assert_eq!(graph.stats.stop_reason, TraceStopReason::Complete);
    assert_eq!(graph.nodes.len(), 4);
    assert_eq!(graph.edges.len(), 3);
    assert_eq!(graph.nodes[&seed_tx.txid].role, NodeRole::Seed);
    assert_eq!(graph.nodes[&tx1.txid].role, NodeRole::Ancestor);
    assert_eq!(graph.nodes[&cb.txid].role, NodeRole::Ancestor);
    assert_eq!(graph.nodes[&tx3.txid].role, NodeRole::Descendant);
    assert_eq!(graph.nodes[&cb.txid].depth, 2);
    assert_eq!(graph.nodes[&tx3.txid].depth, 1);

    // Coinbase terminus recorded backward.
    assert!(
        graph.nodes[&cb.txid]
            .termini
            .iter()
            .any(|t| matches!(t.reason, TerminalReason::Coinbase))
    );

    // tx3 has Unspent on vout 0 and Unspendable on vout 1 (OP_RETURN) and vout 2 (P2A).
    let tx3_termini = &graph.nodes[&tx3.txid].termini;
    assert!(
        tx3_termini
            .iter()
            .any(|t| t.index == 0 && matches!(t.reason, TerminalReason::Unspent))
    );
    assert!(tx3_termini.iter().any(|t| t.index == 1
        && matches!(
            t.reason,
            TerminalReason::Unspendable {
                script_class: ScriptClass::OpReturn
            }
        )));
    assert!(tx3_termini.iter().any(|t| t.index == 2
        && matches!(
            t.reason,
            TerminalReason::Unspendable {
                script_class: ScriptClass::P2a
            }
        )));

    // Deterministic flow depth: 2 hops backward (tx1, cb), 1 hop forward (tx3).
    assert_eq!(graph.flow.deterministic_backward_hops, 2);
    assert_eq!(graph.flow.deterministic_forward_hops, 1);

    // Ordinary single-use spent UTXOs must never trigger false AddressReuse or spurious clusters.
    assert!(
        graph.clusters.is_empty(),
        "single-use linear chain should emit zero clusters, got: {:?}",
        graph.clusters
    );
}

#[test]
fn outpoint_seed_traces_only_target_vout_even_on_hub_and_rejects_oob() {
    // 30-output exchange batch hub.
    let cb = make_coinbase(800_000, vec![(10_000_000, p2wpkh(1))]);
    let mut hub_outs = Vec::new();
    for i in 0..30u8 {
        hub_outs.push((100_000 + u64::from(i), p2wpkh(10 + i)));
    }
    let hub = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: cb.txid,
                vout: 0,
            },
            10_000_000,
            p2wpkh(1),
        )],
        hub_outs,
    );
    let child_of_5 = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: hub.txid,
                vout: 5,
            },
            100_005,
            p2wpkh(15),
        )],
        vec![(99_000, p2wpkh(90))],
    );
    let child_of_6 = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: hub.txid,
                vout: 6,
            },
            100_006,
            p2wpkh(16),
        )],
        vec![(99_000, p2wpkh(91))],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_100),
        [
            cb.clone(),
            hub.clone(),
            child_of_5.clone(),
            child_of_6.clone(),
        ],
    );

    let mut cfg = TraceConfig::sovereign_default();
    cfg.max_hub_fanout = 10;

    // Out-of-bounds vout fails cleanly.
    let err = block_on(trace(
        &ds,
        None,
        TraceSeed::OutPoint {
            outpoint: OutPoint {
                txid: hub.txid,
                vout: 99,
            },
        },
        &cfg,
    ))
    .unwrap_err();
    assert!(matches!(
        err,
        TraceError::InvalidSeedOutpoint {
            output_count: 30,
            ..
        }
    ));

    // Tracing specifically hub:5 follows ONLY child_of_5 forward (never child_of_6)
    // and stops backward at the hub boundary.
    let graph = block_on(trace(
        &ds,
        None,
        TraceSeed::OutPoint {
            outpoint: OutPoint {
                txid: hub.txid,
                vout: 5,
            },
        },
        &cfg,
    ))
    .unwrap();

    assert!(graph.nodes.contains_key(&hub.txid));
    assert!(graph.nodes.contains_key(&child_of_5.txid));
    assert!(!graph.nodes.contains_key(&child_of_6.txid));
    assert!(!graph.nodes.contains_key(&cb.txid));
    assert!(graph.nodes[&hub.txid].is_hub);
    assert_eq!(graph.stats.hubs_stopped, 1);
    // 1 single get_outspend query for hub:5 + 1 batch query on child_of_5.
    assert_eq!(graph.stats.outspend_queries, 2);
}

#[test]
fn core_only_graceful_degradation_vs_strict_forward_error() {
    let cb = make_coinbase(800_000, vec![(500_000, p2wpkh(1))]);
    let tx1 = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: cb.txid,
                vout: 0,
            },
            500_000,
            p2wpkh(1),
        )],
        vec![(499_000, p2wpkh(2))],
    );
    let tx2 = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: tx1.txid,
                vout: 0,
            },
            499_000,
            p2wpkh(2),
        )],
        vec![(498_000, p2wpkh(3))],
    );

    let core_only = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [cb.clone(), tx1.clone(), tx2.clone()],
    )
    .without_outspend_lookup();

    // Forward-only fails immediately with UnsupportedCapability.
    let mut fwd_cfg = TraceConfig::sovereign_default();
    fwd_cfg.direction = TraceDirection::Forward;
    let err = block_on(trace(
        &core_only,
        None,
        TraceSeed::Tx { txid: tx1.txid },
        &fwd_cfg,
    ))
    .unwrap_err();
    assert!(matches!(
        err,
        TraceError::UnsupportedCapability {
            capability: Capability::OutspendLookup,
            ..
        }
    ));

    // Bidirectional with allow_partial_direction = false also fails immediately.
    let mut strict_bi = TraceConfig::sovereign_default();
    strict_bi.direction = TraceDirection::Bidirectional;
    strict_bi.allow_partial_direction = false;
    assert!(matches!(
        block_on(trace(
            &core_only,
            None,
            TraceSeed::Tx { txid: tx1.txid },
            &strict_bi
        )),
        Err(TraceError::UnsupportedCapability {
            capability: Capability::OutspendLookup,
            ..
        })
    ));

    // Bidirectional with allow_partial_direction = true (default) degrades gracefully to Backward.
    let bi_cfg = TraceConfig::sovereign_default();
    let graph = block_on(trace(
        &core_only,
        None,
        TraceSeed::Tx { txid: tx1.txid },
        &bi_cfg,
    ))
    .unwrap();
    assert!(graph.nodes.contains_key(&tx1.txid));
    assert!(graph.nodes.contains_key(&cb.txid));
    assert!(!graph.nodes.contains_key(&tx2.txid));
    assert!(
        graph
            .warnings
            .iter()
            .any(|w| matches!(w, TraceWarning::ForwardUnavailable { .. }))
    );
}

#[test]
fn diamond_dag_records_all_cross_edges_and_expands_root_once() {
    let root = make_coinbase(800_000, vec![(300_000, p2wpkh(1)), (400_000, p2wpkh(2))]);
    let left = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: root.txid,
                vout: 0,
            },
            300_000,
            p2wpkh(1),
        )],
        vec![(299_000, p2wpkh(3))],
    );
    let right = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: root.txid,
                vout: 1,
            },
            400_000,
            p2wpkh(2),
        )],
        vec![(399_000, p2wpkh(4))],
    );
    let merge = make_spend(
        800_002,
        vec![
            (
                OutPoint {
                    txid: left.txid,
                    vout: 0,
                },
                299_000,
                p2wpkh(3),
            ),
            (
                OutPoint {
                    txid: right.txid,
                    vout: 0,
                },
                399_000,
                p2wpkh(4),
            ),
        ],
        vec![(697_000, p2wpkh(5))],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [root.clone(), left.clone(), right.clone(), merge.clone()],
    );

    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: merge.txid }, &cfg)).unwrap();

    assert_eq!(graph.nodes.len(), 4);
    assert_eq!(graph.edges.len(), 4);
    assert_eq!(graph.nodes[&root.txid].depth, 2);
    // Wave 1 fetches {left, right}, Wave 2 fetches {root} once -> 2 batch fetches.
    assert_eq!(graph.stats.tx_batches_fetched, 2);
}

#[test]
fn synthetic_cycle_terminates_cleanly() {
    // Construct a mock source with a synthetic 2-tx cycle (tx_a <-> tx_b).
    struct CyclicSource {
        txs: BTreeMap<Txid, ResolvedTransaction>,
        outspends: BTreeMap<OutPoint, OutspendStatus>,
    }

    #[async_trait]
    impl BlockchainDataSource for CyclicSource {
        fn backend_name(&self) -> &'static str {
            "cyclic-mock"
        }
        fn network(&self) -> Network {
            Network::Bitcoin
        }
        fn privacy_tier(&self) -> PrivacyTier {
            PrivacyTier::Offline
        }
        fn capabilities(&self) -> DataSourceCapabilities {
            DataSourceCapabilities {
                tx_lookup: true,
                inline_prevouts: true,
                outspend_lookup: true,
                address_history: false,
                mempool_status: true,
                batch_tx_lookup: true,
                batch_outspend_lookup: true,
            }
        }
        async fn get_resolved_transaction(
            &self,
            txid: &Txid,
        ) -> Result<ResolvedTransaction, BlockchainError> {
            self.txs
                .get(txid)
                .cloned()
                .ok_or_else(|| BlockchainError::NotFound(txid.to_string()))
        }
        async fn get_tx_outspends(
            &self,
            txid: &Txid,
            _scripts: Option<&[ScriptBuf]>,
        ) -> Result<Vec<OutspendStatus>, BlockchainError> {
            let Some(rtx) = self.txs.get(txid) else {
                return Err(BlockchainError::NotFound(txid.to_string()));
            };
            Ok((0..rtx.tx.output.len())
                .map(|i| {
                    let op = OutPoint {
                        txid: *txid,
                        vout: u32::try_from(i).unwrap_or(0),
                    };
                    self.outspends
                        .get(&op)
                        .cloned()
                        .unwrap_or(OutspendStatus::Unspent)
                })
                .collect())
        }
        async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
            Ok(800_010)
        }
    }

    let seed_a = make_coinbase(800_000, vec![(200_000, p2wpkh(1))]);
    let tx_b = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: seed_a.txid,
                vout: 0,
            },
            200_000,
            p2wpkh(1),
        )],
        vec![(199_000, p2wpkh(2))],
    );
    // Point tx_b's outspend back to seed_a to form a directed cycle!
    let mut txs = BTreeMap::new();
    txs.insert(seed_a.txid, seed_a.clone());
    txs.insert(tx_b.txid, tx_b.clone());
    let mut outspends = BTreeMap::new();
    outspends.insert(
        OutPoint {
            txid: seed_a.txid,
            vout: 0,
        },
        OutspendStatus::Spent {
            txid: tx_b.txid,
            vin: 0,
            block_height: Some(800_001),
        },
    );
    outspends.insert(
        OutPoint {
            txid: tx_b.txid,
            vout: 0,
        },
        OutspendStatus::Spent {
            txid: seed_a.txid,
            vin: 0,
            block_height: Some(800_000),
        },
    );

    let ds = CyclicSource { txs, outspends };
    let cfg = TraceConfig::sovereign_default();
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: seed_a.txid }, &cfg)).unwrap();
    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.stats.stop_reason, TraceStopReason::Complete);
}

#[test]
fn coinjoin_barrier_stops_expansion_and_isolates_clusters() {
    // 5 separate funding coinbases -> 5x5 equal-output CoinJoin -> postmix spend (seed).
    let mut all_txs = Vec::new();
    let mut cj_inputs = Vec::new();
    let mut cj_outputs = Vec::new();
    for i in 0..5u8 {
        let cb = make_coinbase(800_000 + u32::from(i), vec![(101_000, p2wpkh(10 + i))]);
        cj_inputs.push((
            OutPoint {
                txid: cb.txid,
                vout: 0,
            },
            101_000,
            p2wpkh(10 + i),
        ));
        cj_outputs.push((100_000, p2wpkh(30 + i)));
        all_txs.push(cb);
    }
    let coinjoin = make_spend(800_010, cj_inputs, cj_outputs);
    let postmix = make_spend(
        800_011,
        vec![(
            OutPoint {
                txid: coinjoin.txid,
                vout: 0,
            },
            100_000,
            p2wpkh(30),
        )],
        vec![(99_000, p2wpkh(50))],
    );
    all_txs.push(coinjoin.clone());
    all_txs.push(postmix.clone());

    let ds = InMemoryDataSource::from_transactions(Network::Bitcoin, Some(800_050), all_txs);

    // Default stop_at_coinjoin = true halts at the CoinJoin barrier.
    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: postmix.txid }, &cfg)).unwrap();

    assert_eq!(graph.nodes.len(), 2);
    assert!(graph.nodes[&coinjoin.txid].is_coinjoin_barrier);
    assert_eq!(graph.stats.coinjoin_barriers_stopped, 1);
    assert!(
        graph.nodes[&coinjoin.txid]
            .termini
            .iter()
            .any(|t| matches!(t.reason, TerminalReason::CoinJoinBarrier { .. }))
    );
    assert!(
        graph
            .flow
            .barriers_reached_backward
            .contains(&coinjoin.txid)
    );

    // Even with stop_at_coinjoin = false, CIOH-breaker isolation MUST NOT merge
    // the 5 CoinJoin input scripts into a single cluster!
    cfg.stop_at_coinjoin = false;
    let expanded = block_on(trace(&ds, None, TraceSeed::Tx { txid: postmix.txid }, &cfg)).unwrap();
    assert_eq!(expanded.nodes.len(), 7);
    let cj_input_scripts: Vec<ScriptBuf> = (0..5u8).map(|i| p2wpkh(10 + i)).collect();
    for cluster in &expanded.clusters {
        let matched = cj_input_scripts
            .iter()
            .filter(|s| cluster.scripts.contains(s))
            .count();
        assert!(
            matched <= 1,
            "CoinJoin inputs must never merge into the same cluster (matched {matched})"
        );
    }
}

#[test]
fn cluster_cioh_only_vs_cioh_and_high_confidence_change() {
    let cb1 = make_coinbase(800_000, vec![(300_000, p2wpkh(1))]);
    let cb2 = make_coinbase(800_001, vec![(200_000, p2wpkh(2))]);
    // 2 P2WPKH inputs -> 1 P2PKH payment output (round 400_000) + 1 P2WPKH change output (98_765)
    // plus an OP_RETURN output (must never trigger clustering).
    let spend = make_spend(
        800_002,
        vec![
            (
                OutPoint {
                    txid: cb1.txid,
                    vout: 0,
                },
                300_000,
                p2wpkh(1),
            ),
            (
                OutPoint {
                    txid: cb2.txid,
                    vout: 0,
                },
                200_000,
                p2wpkh(2),
            ),
        ],
        vec![
            (400_000, p2pkh(9)),
            (98_765, p2wpkh(3)),
            (0, op_return_script(b"note")),
        ],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [cb1, cb2, spend.clone()],
    );

    // Conservative CiohOnly: clusters {p2wpkh(1), p2wpkh(2)} ONLY (excludes change p2wpkh(3)).
    let mut cfg_cioh = TraceConfig::sovereign_default();
    cfg_cioh.direction = TraceDirection::Backward;
    cfg_cioh.cluster_mode = ClusterMode::CiohOnly;
    let g1 = block_on(trace(
        &ds,
        None,
        TraceSeed::Tx { txid: spend.txid },
        &cfg_cioh,
    ))
    .unwrap();
    let c1 = g1
        .clusters
        .iter()
        .find(|c| c.scripts.contains(&p2wpkh(1)))
        .unwrap();
    assert!(c1.scripts.contains(&p2wpkh(2)));
    assert!(!c1.scripts.contains(&p2wpkh(3)));
    assert!(!c1.scripts.contains(&p2pkh(9)));
    assert!(
        c1.merge_evidence
            .iter()
            .any(|e| e.reason == ClusterMergeReason::CommonInputOwnership)
    );

    // Aggressive CiohAndHighConfidenceChange: folds change p2wpkh(3) into the sender cluster.
    let mut cfg_chg = cfg_cioh;
    cfg_chg.cluster_mode = ClusterMode::CiohAndHighConfidenceChange;
    let g2 = block_on(trace(
        &ds,
        None,
        TraceSeed::Tx { txid: spend.txid },
        &cfg_chg,
    ))
    .unwrap();
    let c2 = g2
        .clusters
        .iter()
        .find(|c| c.scripts.contains(&p2wpkh(1)))
        .unwrap();
    assert!(c2.scripts.contains(&p2wpkh(2)));
    assert!(c2.scripts.contains(&p2wpkh(3)));
    assert!(!c2.scripts.contains(&p2pkh(9)));
    assert!(
        c2.merge_evidence
            .iter()
            .any(|e| e.reason == ClusterMergeReason::HighConfidenceChange)
    );
}

#[test]
fn dust_spray_parent_output_count_backfill_triggers_heuristic_13() {
    // Parent tx sprays 25 dust outputs of 546 sats each.
    let mut spray_outs = Vec::new();
    for i in 0..25u8 {
        spray_outs.push((546, p2wpkh(40 + i)));
    }
    let spray_parent = make_coinbase(800_000, spray_outs);
    let clean_parent = make_coinbase(800_000, vec![(500_000, p2wpkh(1))]);

    // Victim sweeps the 546-sat dust output alongside a real 500_000-sat UTXO.
    // Note: parent_output_count starts as None on victim!
    let victim = make_spend(
        800_002,
        vec![
            (
                OutPoint {
                    txid: spray_parent.txid,
                    vout: 0,
                },
                546,
                p2wpkh(40),
            ),
            (
                OutPoint {
                    txid: clean_parent.txid,
                    vout: 0,
                },
                500_000,
                p2wpkh(1),
            ),
        ],
        vec![(499_500, p2wpkh(2))],
    );
    assert!(victim.inputs[0].parent_output_count.is_none());

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [spray_parent.clone(), clean_parent, victim.clone()],
    );

    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: victim.txid }, &cfg)).unwrap();

    let victim_node = &graph.nodes[&victim.txid];
    assert_eq!(victim_node.tx.inputs[0].parent_output_count, Some(25));
    let audit = victim_node.audit.as_ref().unwrap();
    assert!(
        audit
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::DustSurveillance),
        "expected DustSurveillance after parent_output_count backfill"
    );
}

#[test]
fn budgets_min_value_and_mid_trace_cancellation() {
    // Seed spends 3 parents of different values: 1_000_000 (big), 50_000 (mid), 800 (dust).
    let big = make_coinbase(800_000, vec![(1_000_000, p2wpkh(1))]);
    let mid = make_coinbase(800_000, vec![(50_000, p2wpkh(2))]);
    let dust = make_coinbase(800_000, vec![(800, p2wpkh(3))]);
    let seed_tx = make_spend(
        800_001,
        vec![
            (
                OutPoint {
                    txid: big.txid,
                    vout: 0,
                },
                1_000_000,
                p2wpkh(1),
            ),
            (
                OutPoint {
                    txid: mid.txid,
                    vout: 0,
                },
                50_000,
                p2wpkh(2),
            ),
            (
                OutPoint {
                    txid: dust.txid,
                    vout: 0,
                },
                800,
                p2wpkh(3),
            ),
        ],
        vec![(1_049_800, p2wpkh(4))],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [big.clone(), mid.clone(), dust.clone(), seed_tx.clone()],
    );

    // Budget max_nodes = 2 (seed + 1 parent) and min_value_sats = 1_000:
    // dust (800) pruned by min_value_sats; big (1_000_000) beats mid (50_000) for the 1 node slot!
    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    cfg.max_nodes = 2;
    cfg.min_value_sats = 1_000;
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: seed_tx.txid }, &cfg)).unwrap();

    assert_eq!(graph.stats.stop_reason, TraceStopReason::NodeBudgetReached);
    assert_eq!(graph.stats.dust_branches_pruned, 1);
    assert!(graph.nodes.contains_key(&big.txid));
    assert!(!graph.nodes.contains_key(&mid.txid));
    assert!(!graph.nodes.contains_key(&dust.txid));

    // Edge budget cap: max_edges = 1 stops recording extra edges cleanly and prunes orphan nodes.
    let mut edge_cfg = TraceConfig::sovereign_default();
    edge_cfg.direction = TraceDirection::Backward;
    edge_cfg.max_edges = 1;
    let edge_graph = block_on(trace(
        &ds,
        None,
        TraceSeed::Tx { txid: seed_tx.txid },
        &edge_cfg,
    ))
    .unwrap();
    assert_eq!(
        edge_graph.stats.stop_reason,
        TraceStopReason::EdgeBudgetReached
    );
    assert_eq!(edge_graph.edges.len(), 1);
    assert_eq!(edge_graph.nodes.len(), 2);
    assert_eq!(edge_graph.stats.max_depth_reached, 1);

    // Mid-trace cancellation via TraceObserver.
    struct CancelImmediately {
        progress_events: Vec<TraceProgress>,
    }
    impl TraceObserver for CancelImmediately {
        fn on_progress(&mut self, progress: &TraceProgress) {
            self.progress_events.push(*progress);
        }
        fn should_cancel(&self) -> bool {
            true
        }
    }

    let mut obs = CancelImmediately {
        progress_events: Vec::new(),
    };
    let cancel_cfg = TraceConfig::sovereign_default();
    let cancelled = block_on(trace_with_observer(
        &ds,
        None,
        TraceSeed::Tx { txid: seed_tx.txid },
        &cancel_cfg,
        &mut obs,
    ))
    .unwrap();
    assert_eq!(cancelled.stats.stop_reason, TraceStopReason::Cancelled);
    assert_eq!(cancelled.nodes.len(), 1);
    assert!(!obs.progress_events.is_empty());
}

#[test]
fn partial_branch_fetch_failure_preserves_partial_graph() {
    let present_parent = make_coinbase(800_000, vec![(300_000, p2wpkh(1))]);
    let missing_parent = make_coinbase(800_000, vec![(200_000, p2wpkh(2))]);
    let seed_tx = make_spend(
        800_001,
        vec![
            (
                OutPoint {
                    txid: present_parent.txid,
                    vout: 0,
                },
                300_000,
                p2wpkh(1),
            ),
            (
                OutPoint {
                    txid: missing_parent.txid,
                    vout: 0,
                },
                200_000,
                p2wpkh(2),
            ),
        ],
        vec![(499_000, p2wpkh(3))],
    );

    // Deliberately omit `missing_parent` from the in-memory store.
    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [present_parent.clone(), seed_tx.clone()],
    );

    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: seed_tx.txid }, &cfg)).unwrap();

    assert_eq!(graph.nodes.len(), 2);
    assert!(graph.nodes.contains_key(&present_parent.txid));
    assert_eq!(graph.stats.missing_branches, 1);
    assert!(graph.warnings.iter().any(|w| matches!(
        w,
        TraceWarning::BranchFetchFailed { txid, .. } if *txid == missing_parent.txid
    )));
    assert!(
        graph.nodes[&seed_tx.txid]
            .termini
            .iter()
            .any(|t| matches!(t.reason, TerminalReason::MissingData { .. }))
    );
}

#[test]
fn peel_chain_detection_collapse_and_seed_preservation() {
    // Seed -> P0 -> P1 -> P2 -> P3 (4-tx peel chain with script-type mismatch change).
    let seed = make_coinbase(800_000, vec![(1_000_000, p2wpkh(1))]);
    let p0 = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: seed.txid,
                vout: 0,
            },
            1_000_000,
            p2wpkh(1),
        )],
        vec![(100_000, p2pkh(10)), (899_000, p2wpkh(2))],
    );
    let p1 = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: p0.txid,
                vout: 1,
            },
            899_000,
            p2wpkh(2),
        )],
        vec![(100_000, p2pkh(11)), (798_000, p2wpkh(3))],
    );
    let p2 = make_spend(
        800_003,
        vec![(
            OutPoint {
                txid: p1.txid,
                vout: 1,
            },
            798_000,
            p2wpkh(3),
        )],
        vec![(100_000, p2pkh(12)), (697_000, p2wpkh(4))],
    );
    let p3 = make_spend(
        800_004,
        vec![(
            OutPoint {
                txid: p2.txid,
                vout: 1,
            },
            697_000,
            p2wpkh(4),
        )],
        vec![(100_000, p2pkh(13)), (596_000, p2wpkh(5))],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [seed.clone(), p0.clone(), p1.clone(), p2.clone(), p3.clone()],
    );

    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Forward;
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: seed.txid }, &cfg)).unwrap();

    // Forward trace from a coinbase seed has full deterministic depth (no false AmbiguousBarrier).
    assert_eq!(graph.flow.deterministic_forward_hops, 4);
    assert!(graph.flow.barriers_reached_forward.is_empty());

    assert_eq!(graph.peel_chains.len(), 1);
    let chain = &graph.peel_chains[0];
    assert_eq!(chain.txids, vec![p0.txid, p1.txid, p2.txid, p3.txid]);
    assert_eq!(chain.start_value_sats, 1_000_000);
    assert_eq!(chain.end_value_sats, 596_000);
    assert_eq!(chain.total_peeled_sats, 400_000);
    assert_eq!(chain.total_fees_sats, 4_000);
    assert_eq!(chain.peeled_outputs.len(), 4);

    let collapsed = build_collapsed_graph(&graph);
    assert_eq!(collapsed.nodes.len(), 2);
    assert!(
        collapsed
            .nodes
            .iter()
            .any(|n| matches!(n, CollapsedNode::Tx { txid, .. } if *txid == seed.txid))
    );
    assert!(
        collapsed
            .nodes
            .iter()
            .any(|n| matches!(n, CollapsedNode::PeelChain { .. }))
    );
    // Only 1 external edge (seed -> peel_chain_0); all internal P0->P1->P2->P3 edges collapsed.
    assert_eq!(collapsed.edges.len(), 1);
    let collapsed_json = collapsed_graph_to_json(&collapsed).unwrap();
    assert!(collapsed_json.contains("peel_chain_0"));
}

#[test]
fn follow_policy_likely_change_filters_payment_branch() {
    let seed = make_coinbase(800_000, vec![(500_000, p2wpkh(1))]);
    let split = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: seed.txid,
                vout: 0,
            },
            500_000,
            p2wpkh(1),
        )],
        vec![(200_000, p2pkh(10)), (299_000, p2wpkh(2))],
    );
    let merchant_spend = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: split.txid,
                vout: 0,
            },
            200_000,
            p2pkh(10),
        )],
        vec![(199_000, p2pkh(11))],
    );
    let change_spend = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: split.txid,
                vout: 1,
            },
            299_000,
            p2wpkh(2),
        )],
        vec![(298_000, p2wpkh(3))],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [
            seed,
            split.clone(),
            merchant_spend.clone(),
            change_spend.clone(),
        ],
    );

    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Forward;
    cfg.follow_policy = FollowPolicy::LikelyChangeAndDeterministic;
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: split.txid }, &cfg)).unwrap();

    assert!(graph.nodes.contains_key(&change_spend.txid));
    assert!(!graph.nodes.contains_key(&merchant_spend.txid));
    assert!(
        graph.nodes[&split.txid]
            .termini
            .iter()
            .any(|t| t.index == 0 && matches!(t.reason, TerminalReason::FilteredByFollowPolicy))
    );
}

#[test]
fn local_labels_and_deterministic_exports_json_csv_dot_mermaid() {
    let cb = make_coinbase(800_000, vec![(500_000, p2wpkh(1)), (400_000, p2wpkh(2))]);
    let tx1 = make_spend(
        800_001,
        vec![
            (
                OutPoint {
                    txid: cb.txid,
                    vout: 0,
                },
                500_000,
                p2wpkh(1),
            ),
            (
                OutPoint {
                    txid: cb.txid,
                    vout: 1,
                },
                400_000,
                p2wpkh(2),
            ),
        ],
        vec![(899_000, p2wpkh(3))],
    );
    let tx2 = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: tx1.txid,
                vout: 0,
            },
            899_000,
            p2wpkh(3),
        )],
        vec![(898_000, p2wpkh(4))],
    );

    let bip329 = format!(
        "{{\"type\":\"tx\",\"ref\":\"{}\",\"label\":\"=CMD|' /C calc'!A0 \\\"quoted\\\" <tag> #1\"}}\n\
         {{\"type\":\"output\",\"ref\":\"{}:0\",\"label\":\"=HYPERLINK(\\\"http://evil\\\")\"}}\n",
        cb.txid, tx1.txid
    );
    let records = parse_bip329_jsonl(&bip329).unwrap();
    let label_store = Bip329LabelStore::from_records(&records);

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [cb.clone(), tx1.clone(), tx2.clone()],
    );
    let cfg = TraceConfig::sovereign_default();

    let g1 = block_on(trace(
        &ds,
        Some(&label_store),
        TraceSeed::Tx { txid: tx2.txid },
        &cfg,
    ))
    .unwrap();
    let g2 = block_on(trace(
        &ds,
        Some(&label_store),
        TraceSeed::Tx { txid: tx2.txid },
        &cfg,
    ))
    .unwrap();

    // Local labels propagate into nodes, edges, clusters, and FlowSummary.
    assert!(g1.nodes[&cb.txid].local_label.is_some());
    assert!(
        g1.flow
            .reachable_labels
            .iter()
            .any(|rl| rl.txid == cb.txid && rl.link_class == PathLinkClass::Deterministic)
    );

    // JSON round-trip & byte-for-byte determinism.
    let json1 = trace_graph_to_json(&g1).unwrap();
    let json2 = trace_graph_to_json(&g2).unwrap();
    assert_eq!(json1, json2);
    let roundtrip: pathfinder_graph::TraceGraph = serde_json::from_str(&json1).unwrap();
    assert_eq!(roundtrip.nodes.len(), g1.nodes.len());
    assert_eq!(roundtrip.edges.len(), g1.edges.len());

    // CSV neutralizes formula injection on local labels.
    let csv = trace_edges_to_csv(&g1);
    assert!(csv.contains("'=HYPERLINK"));

    // DOT escapes quotes and emits cluster subgraph.
    let dot_full = trace_graph_to_dot(&g1, &DotExportOptions::default());
    assert!(dot_full.contains("subgraph cluster_0"));
    assert!(dot_full.contains("\\\"quoted\\\""));
    let dot_collapsed = trace_graph_to_dot(
        &g1,
        &DotExportOptions {
            collapsed: true,
            include_labels: true,
            show_clusters: false,
        },
    );
    assert!(dot_collapsed.contains("digraph pathfinder_"));

    // Mermaid escapes HTML/quotes/hashes cleanly.
    let mermaid = trace_graph_to_mermaid(
        &g1,
        &MermaidExportOptions {
            collapsed: false,
            include_labels: true,
        },
    );
    assert!(mermaid.starts_with("flowchart LR\n"));
    assert!(mermaid.contains("&quot;quoted&quot;"));
    assert!(mermaid.contains("&lt;tag&gt;"));
    assert!(mermaid.contains("&#35;1"));
}

#[test]
fn coinjoin_flow_barrier_blocks_retroactive_risk_leak_even_when_expanded() {
    // Participant 0's funding tx has address reuse; Participant 1..4 are clean.
    // All 5 enter a 5x5 CoinJoin; seed spends output #4 (Participant 4).
    let reused_script = p2wpkh(99);
    let premix_seed = make_coinbase(800_000, vec![(200_000, reused_script.clone())]);
    let premix_reuse = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: premix_seed.txid,
                vout: 0,
            },
            200_000,
            reused_script.clone(),
        )],
        vec![(101_000, reused_script.clone()), (98_000, p2wpkh(98))],
    );

    let mut all_txs = vec![premix_seed, premix_reuse.clone()];
    let mut cj_inputs = vec![(
        OutPoint {
            txid: premix_reuse.txid,
            vout: 0,
        },
        101_000,
        reused_script,
    )];
    let mut cj_outputs = vec![(100_000, p2wpkh(30))];
    for i in 1..5u8 {
        let cb = make_coinbase(800_000 + u32::from(i), vec![(101_000, p2wpkh(10 + i))]);
        cj_inputs.push((
            OutPoint {
                txid: cb.txid,
                vout: 0,
            },
            101_000,
            p2wpkh(10 + i),
        ));
        cj_outputs.push((100_000, p2wpkh(30 + i)));
        all_txs.push(cb);
    }
    let coinjoin = make_spend(800_010, cj_inputs, cj_outputs);
    let postmix = make_spend(
        800_011,
        vec![(
            OutPoint {
                txid: coinjoin.txid,
                vout: 4,
            },
            100_000,
            p2wpkh(34),
        )],
        vec![(99_000, p2wpkh(60))],
    );
    all_txs.push(coinjoin.clone());
    all_txs.push(postmix.clone());

    let ds = InMemoryDataSource::from_transactions(Network::Bitcoin, Some(800_050), all_txs);
    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    cfg.stop_at_coinjoin = false;

    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: postmix.txid }, &cfg)).unwrap();

    // Only the CoinJoin itself is listed as a barrier (never ordinary ancestors behind it).
    assert_eq!(graph.flow.barriers_reached_backward, vec![coinjoin.txid]);

    // Pre-mix ancestor behind the CoinJoin MUST be AmbiguousBarrier, not Probabilistic,
    // and its AddressReuse must NOT leak into retroactive_risks!
    let reach = graph
        .flow
        .reachable_nodes
        .iter()
        .find(|r| r.txid == premix_reuse.txid)
        .unwrap();
    assert_eq!(reach.link_class, PathLinkClass::AmbiguousBarrier);
    assert!(
        !graph
            .flow
            .retroactive_risks
            .iter()
            .any(|r| r.txid == premix_reuse.txid),
        "other CoinJoin participant risks must not leak across barrier"
    );
}

#[test]
fn large_coinjoin_prioritizes_coinjoin_barrier_over_high_fanout_hub() {
    let mut all_txs = Vec::new();
    let mut cj_inputs = Vec::new();
    let mut cj_outputs = Vec::new();
    for i in 0..6u8 {
        let cb = make_coinbase(800_000 + u32::from(i), vec![(101_000, p2wpkh(10 + i))]);
        cj_inputs.push((
            OutPoint {
                txid: cb.txid,
                vout: 0,
            },
            101_000,
            p2wpkh(10 + i),
        ));
        cj_outputs.push((100_000, p2wpkh(30 + i)));
        all_txs.push(cb);
    }
    let coinjoin = make_spend(800_010, cj_inputs, cj_outputs);
    let postmix = make_spend(
        800_011,
        vec![(
            OutPoint {
                txid: coinjoin.txid,
                vout: 0,
            },
            100_000,
            p2wpkh(30),
        )],
        vec![(99_000, p2wpkh(50))],
    );
    all_txs.push(coinjoin.clone());
    all_txs.push(postmix.clone());

    let ds = InMemoryDataSource::from_transactions(Network::Bitcoin, Some(800_050), all_txs);
    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    cfg.max_hub_fanout = 4; // 6 inputs/outputs exceeds hub cap AND is an EqualOutputCoinJoin.

    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: postmix.txid }, &cfg)).unwrap();
    assert_eq!(graph.stats.coinjoin_barriers_stopped, 1);
    assert_eq!(graph.stats.hubs_stopped, 0);
    assert!(
        graph.nodes[&coinjoin.txid]
            .termini
            .iter()
            .any(|t| matches!(t.reason, TerminalReason::CoinJoinBarrier { .. }))
    );
}

#[test]
fn audit_nodes_false_still_isolates_coinjoin_and_anyonecanpay_clusters() {
    let cb1 = make_coinbase(800_000, vec![(200_000, p2wpkh(1))]);
    let cb2 = make_coinbase(800_001, vec![(300_000, p2wpkh(2))]);

    // 2-input tx where input 0 carries a DER ECDSA signature with SIGHASH_ALL | ANYONECANPAY (0x81).
    let mut sig = vec![0x30u8; 71];
    sig[70] = 0x81;
    let mut w0 = Witness::new();
    w0.push(sig);
    w0.push([0x02u8; 33]);

    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: cb1.txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: w0,
            },
            TxIn {
                previous_output: OutPoint {
                    txid: cb2.txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: dummy_witness(2),
            },
        ],
        output: vec![
            TxOut {
                value: Amount::from_sat(350_000),
                script_pubkey: p2wpkh(3),
            },
            TxOut {
                value: Amount::from_sat(149_000),
                script_pubkey: p2wpkh(4),
            },
        ],
    };
    let acp_tx = ResolvedTransaction::from_tx_and_prevouts(
        tx,
        vec![
            Some(TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: p2wpkh(1),
            }),
            Some(TxOut {
                value: Amount::from_sat(300_000),
                script_pubkey: p2wpkh(2),
            }),
        ],
        TxStatus::Confirmed {
            block_height: 800_002,
            block_time: 1_700_001_200,
            confirmations: Some(10),
            block_hash: None,
        },
        Network::Bitcoin,
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [cb1, cb2, acp_tx.clone()],
    );
    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    cfg.audit_nodes = false;
    cfg.stop_at_coinjoin = false;

    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: acp_tx.txid }, &cfg)).unwrap();
    assert!(
        graph.clusters.is_empty(),
        "SIGHASH_ANYONECANPAY inputs must not merge even when audit_nodes == false"
    );
}

#[test]
fn malicious_backend_txid_substitution_and_forged_outspend_rejected() {
    struct HostileSource {
        seed: ResolvedTransaction,
        wrong_tx: ResolvedTransaction,
        fake_spender: ResolvedTransaction,
    }

    #[async_trait]
    impl BlockchainDataSource for HostileSource {
        fn backend_name(&self) -> &'static str {
            "hostile-mock"
        }
        fn network(&self) -> Network {
            Network::Bitcoin
        }
        fn privacy_tier(&self) -> PrivacyTier {
            PrivacyTier::PublicThirdParty
        }
        fn capabilities(&self) -> DataSourceCapabilities {
            DataSourceCapabilities {
                tx_lookup: true,
                inline_prevouts: true,
                outspend_lookup: true,
                address_history: false,
                mempool_status: true,
                batch_tx_lookup: true,
                batch_outspend_lookup: true,
            }
        }
        async fn get_resolved_transaction(
            &self,
            txid: &Txid,
        ) -> Result<ResolvedTransaction, BlockchainError> {
            if *txid == self.seed.txid {
                Ok(self.seed.clone())
            } else if *txid == self.fake_spender.txid {
                Ok(self.fake_spender.clone())
            } else {
                // Deliberately substitute an unrelated transaction for the requested parent txid.
                Ok(self.wrong_tx.clone())
            }
        }
        async fn get_tx_outspends(
            &self,
            txid: &Txid,
            _scripts: Option<&[ScriptBuf]>,
        ) -> Result<Vec<OutspendStatus>, BlockchainError> {
            if *txid == self.seed.txid {
                // Claim seed:0 was spent by `fake_spender` even though fake_spender does not spend it.
                Ok(vec![OutspendStatus::Spent {
                    txid: self.fake_spender.txid,
                    vin: 0,
                    block_height: Some(800_005),
                }])
            } else {
                Ok(vec![OutspendStatus::Unspent])
            }
        }
        async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
            Ok(800_050)
        }
    }

    let real_parent = make_coinbase(800_000, vec![(400_000, p2wpkh(1))]);
    let wrong_tx = make_coinbase(800_000, vec![(999_999, p2wpkh(9))]);
    let seed = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: real_parent.txid,
                vout: 0,
            },
            400_000,
            p2wpkh(1),
        )],
        vec![(399_000, p2wpkh(2))],
    );
    let fake_spender = make_coinbase(800_005, vec![(123_456, p2wpkh(8))]);

    let ds = HostileSource {
        seed: seed.clone(),
        wrong_tx,
        fake_spender,
    };

    let cfg = TraceConfig::sovereign_default();
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: seed.txid }, &cfg)).unwrap();

    // Both the substituted parent and the forged forward spend must be rejected cleanly.
    assert_eq!(graph.nodes.len(), 1);
    assert!(graph.edges.is_empty());
    assert_eq!(graph.stats.missing_branches, 2);
    assert!(
        graph
            .warnings
            .iter()
            .any(|w| matches!(w, TraceWarning::BranchFetchFailed { .. }))
    );
    assert!(
        graph
            .warnings
            .iter()
            .any(|w| matches!(w, TraceWarning::OutspendFetchFailed { .. }))
    );
}

#[test]
fn missing_inline_prevouts_backfilled_from_fetched_parents() {
    let parent = make_coinbase(800_000, vec![(750_000, p2wpkh(1))]);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: parent.txid,
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: dummy_witness(1),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(749_000),
            script_pubkey: p2wpkh(2),
        }],
    };
    // Simulate a backend without inline_prevouts (`prevout = None` on the child tx).
    let child_no_prevout = ResolvedTransaction::from_tx_and_prevouts(
        tx,
        vec![None],
        TxStatus::Confirmed {
            block_height: 800_001,
            block_time: 1_700_000_600,
            confirmations: Some(20),
            block_hash: None,
        },
        Network::Bitcoin,
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [parent.clone(), child_no_prevout.clone()],
    );

    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Backward;
    let graph = block_on(trace(
        &ds,
        None,
        TraceSeed::Tx {
            txid: child_no_prevout.txid,
        },
        &cfg,
    ))
    .unwrap();

    // Parent prevout is backfilled onto child and onto the GraphEdge!
    assert_eq!(
        graph.nodes[&child_no_prevout.txid].tx.inputs[0].value_sats(),
        Some(750_000)
    );
    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].value_sats, 750_000);
    assert_eq!(graph.edges[0].script_pubkey, p2wpkh(1));
    assert_eq!(graph.edges[0].script_class, ScriptClass::P2wpkh);
}

#[test]
fn peel_chain_ambiguous_final_tx_avoids_double_counting_and_inmemory_oob_vout() {
    let seed = make_coinbase(800_000, vec![(1_000_000, p2wpkh(1))]);
    let p0 = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: seed.txid,
                vout: 0,
            },
            1_000_000,
            p2wpkh(1),
        )],
        vec![(100_000, p2pkh(10)), (899_000, p2wpkh(2))],
    );
    let p1 = make_spend(
        800_002,
        vec![(
            OutPoint {
                txid: p0.txid,
                vout: 1,
            },
            899_000,
            p2wpkh(2),
        )],
        vec![(100_000, p2pkh(11)), (798_000, p2wpkh(3))],
    );
    // Final tx p2 has two non-round P2WPKH outputs -> no unambiguous change candidate!
    let p2 = make_spend(
        800_003,
        vec![(
            OutPoint {
                txid: p1.txid,
                vout: 1,
            },
            798_000,
            p2wpkh(3),
        )],
        vec![(333_333, p2wpkh(4)), (463_667, p2wpkh(5))],
    );

    let ds = InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(800_050),
        [seed.clone(), p0.clone(), p1.clone(), p2.clone()],
    );

    // Verify InMemoryDataSource rejects out-of-bounds vout with NotFound.
    let oob_res = block_on(ds.get_outspend(&OutPoint {
        txid: seed.txid,
        vout: 99,
    }));
    assert!(matches!(oob_res, Err(BlockchainError::NotFound(_))));

    let mut cfg = TraceConfig::sovereign_default();
    cfg.direction = TraceDirection::Forward;
    cfg.audit_nodes = false; // Force last_continuing_vout == None on p2.
    let graph = block_on(trace(&ds, None, TraceSeed::Tx { txid: seed.txid }, &cfg)).unwrap();

    assert_eq!(graph.peel_chains.len(), 1);
    let chain = &graph.peel_chains[0];
    // Value conservation: peeled (200_000) + end (797_000) + fees (3_000) == start (1_000_000).
    assert_eq!(
        chain.total_peeled_sats + chain.end_value_sats + chain.total_fees_sats,
        chain.start_value_sats
    );
}
