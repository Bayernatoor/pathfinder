//! Deterministic integration and adversarial test suite for `pathfinder-wasm`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, Psbt, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, WPubkeyHash, Witness,
};
use pathfinder_core::{
    AuditReport, ConsolidationPlan, PrivacyIsland, ResolvedTransaction, SCHEMA_VERSION,
    ScriptClass, TxStatus, WalletUtxo,
};
use pathfinder_graph::{CollapsedGraph, TraceGraph};
use pathfinder_wasm::api::{
    self, WasmConsolidationInput, WasmError, WasmVersionInfo, audit_psbt_bytes_json,
    audit_psbt_str_json, audit_resolved_tx_json, audit_tx_hex_json, build_privacy_islands_json,
    collapse_trace_json, export_audit_csv, export_audit_dot, export_trace_csv, export_trace_dot,
    export_trace_mermaid, parse_bip329_json, simulate_consolidation_json, trace_bundle_json,
    version_info_json,
};

fn p2wpkh(seed: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([seed; 20]))
}

fn p2pkh(seed: u8) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([seed; 20]))
}

fn sample_tx_and_prevouts() -> (Transaction, Vec<Option<TxOut>>) {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x11; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: p2pkh(9),
            },
            TxOut {
                value: Amount::from_sat(198_500),
                script_pubkey: p2wpkh(1),
            },
        ],
    };
    let prevouts = vec![Some(TxOut {
        value: Amount::from_sat(300_000),
        script_pubkey: p2wpkh(1),
    })];
    (tx, prevouts)
}

#[test]
fn version_info_reports_offline_schema_and_limits() {
    let raw = version_info_json().unwrap();
    let info: WasmVersionInfo = serde_json::from_str(&raw).unwrap();
    assert_eq!(info.schema_version, SCHEMA_VERSION);
    assert!(info.offline_only);
    assert_eq!(info.max_input_bytes, api::MAX_INPUT_BYTES);
    assert_eq!(info.max_bundle_txs, api::MAX_BUNDLE_TXS);
}

#[test]
fn audit_tx_hex_roundtrip_with_prevouts_bom_and_exports() {
    let (tx, prevouts) = sample_tx_and_prevouts();
    let hex_with_bom = format!("\u{FEFF}{}\n", serialize_hex(&tx));
    let prevouts_json = serde_json::to_string(&prevouts).unwrap();

    let report_json = audit_tx_hex_json(
        &hex_with_bom,
        Some(&prevouts_json),
        Some(r#"{"network":"mainnet"}"#),
    )
    .unwrap();
    let report: AuditReport = serde_json::from_str(&report_json).unwrap();
    assert_eq!(report.txid, tx.compute_txid());
    assert_eq!(report.metadata.fee_sats, Some(1_500));
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.id.as_str() == "address_reuse"),
        "reused input script must trigger address_reuse"
    );

    let csv = export_audit_csv(&report_json).unwrap();
    assert!(csv.starts_with("txid,heuristic_id,"));
    assert!(csv.contains("address_reuse"));

    let dot = export_audit_dot(&report_json).unwrap();
    assert!(dot.starts_with("digraph tx_"));

    // Prevout length mismatch is rejected with Integrity error.
    let bad_prevouts = serde_json::to_string(&vec![prevouts[0].clone(), None]).unwrap();
    let err = audit_tx_hex_json(&serialize_hex(&tx), Some(&bad_prevouts), None).unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));

    // Boltzmann bounds above browser cap are rejected.
    let cap_err = audit_tx_hex_json(
        &serialize_hex(&tx),
        Some(&prevouts_json),
        Some(r#"{"max_boltzmann_txos": 99}"#),
    )
    .unwrap_err();
    assert!(matches!(cap_err, WasmError::InvalidInput(_)));
}

#[test]
fn audit_resolved_tx_rejects_forged_metadata() {
    let (tx, prevouts) = sample_tx_and_prevouts();
    let rtx = ResolvedTransaction::from_tx_and_prevouts(
        tx,
        prevouts,
        TxStatus::Confirmed {
            block_height: 850_000,
            block_time: 1_700_000_000,
            block_hash: None,
            confirmations: Some(10),
        },
        Network::Bitcoin,
    );

    // Valid resolved tx succeeds.
    let ok_json = audit_resolved_tx_json(&serde_json::to_string(&rtx).unwrap(), None).unwrap();
    let report: AuditReport = serde_json::from_str(&ok_json).unwrap();
    assert_eq!(report.txid, rtx.txid);

    // Forged txid fails integrity check.
    let mut forged_txid = rtx.clone();
    forged_txid.txid = Txid::from_byte_array([0xee; 32]);
    let err =
        audit_resolved_tx_json(&serde_json::to_string(&forged_txid).unwrap(), None).unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));

    // Tampered input outpoint fails integrity check.
    let mut forged_input = rtx.clone();
    forged_input.inputs[0].outpoint = OutPoint {
        txid: Txid::from_byte_array([0xdd; 32]),
        vout: 7,
    };
    let err =
        audit_resolved_tx_json(&serde_json::to_string(&forged_input).unwrap(), None).unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));

    // Wrong expected network fails integrity check.
    let err = audit_resolved_tx_json(
        &serde_json::to_string(&rtx).unwrap(),
        Some(r#"{"network":"signet"}"#),
    )
    .unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));
}

#[test]
fn audit_psbt_str_and_bytes_produce_identical_reports() {
    let (tx, prevouts) = sample_tx_and_prevouts();
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = prevouts[0].clone();

    let b64_json = audit_psbt_str_json(&psbt.to_string(), None).unwrap();
    let raw_json = audit_psbt_bytes_json(&psbt.serialize(), None).unwrap();
    assert_eq!(b64_json, raw_json);

    let report: AuditReport = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(report.metadata.input_count, 1);
    assert_eq!(report.metadata.output_count, 2);
}

#[test]
fn bip329_islands_and_consolidation_detect_kyc_and_coinjoin_crossings() {
    let tx_kyc = Txid::from_byte_array([0x21; 32]);
    let tx_cj1 = Txid::from_byte_array([0x22; 32]);
    let tx_cj2 = Txid::from_byte_array([0x23; 32]);

    let utxos = vec![
        WalletUtxo {
            outpoint: OutPoint {
                txid: tx_kyc,
                vout: 0,
            },
            value_sats: 150_000,
            script_class: ScriptClass::P2wpkh,
            address: Some("bc1qkyc000000000000000000000000000000000000".to_string()),
            label: None,
            tags: vec!["kyc".to_string()],
            spendable: true,
        },
        WalletUtxo {
            outpoint: OutPoint {
                txid: tx_cj1,
                vout: 0,
            },
            value_sats: 200_000,
            script_class: ScriptClass::P2wpkh,
            address: Some("bc1qcj1000000000000000000000000000000000000".to_string()),
            label: None,
            tags: vec!["coinjoin".to_string()],
            spendable: true,
        },
        WalletUtxo {
            outpoint: OutPoint {
                txid: tx_cj2,
                vout: 0,
            },
            value_sats: 200_000,
            script_class: ScriptClass::P2wpkh,
            address: Some("bc1qcj2000000000000000000000000000000000000".to_string()),
            label: None,
            tags: vec!["coinjoin".to_string()],
            spendable: true,
        },
    ];

    let bip329 = format!(
        "\u{FEFF}{{\"type\":\"output\",\"ref\":\"{tx_kyc}:0\",\"label\":\"Coinbase withdrawal\"}}\n"
    );
    let parsed = parse_bip329_json(&bip329).unwrap();
    assert!(parsed.contains("Coinbase withdrawal"));

    let islands_json =
        build_privacy_islands_json(&serde_json::to_string(&utxos).unwrap(), Some(&bip329)).unwrap();
    let islands: Vec<PrivacyIsland> = serde_json::from_str(&islands_json).unwrap();
    assert_eq!(islands.len(), 3);

    let req = WasmConsolidationInput {
        utxos,
        selected_outpoints: vec![
            OutPoint {
                txid: tx_kyc,
                vout: 0,
            },
            OutPoint {
                txid: tx_cj1,
                vout: 0,
            },
            OutPoint {
                txid: tx_cj2,
                vout: 0,
            },
        ],
        target_fee_rate_sat_vb: 5.0,
        future_fee_rate_sat_vb: 50.0,
        destination_script_class: ScriptClass::P2wpkh,
        network: Some("mainnet".to_string()),
        ssr_bounds: false,
    };
    let plan_json =
        simulate_consolidation_json(&serde_json::to_string(&req).unwrap(), Some(&bip329)).unwrap();
    let plan: ConsolidationPlan = serde_json::from_str(&plan_json).unwrap();
    assert_eq!(plan.input_count, 3);
    assert!(
        plan.tag_crossings
            .iter()
            .any(|c| c.tag_a == "coinjoin" && c.tag_b == "coinjoin"),
        "combining two CoinJoin outputs must always warn about coinjoin + coinjoin"
    );
}

#[test]
fn trace_bundle_traces_peel_chain_applies_labels_and_exports_all_formats() {
    let spk_root = p2wpkh(10);
    let spk_c1 = p2wpkh(11);
    let spk_c2 = p2wpkh(12);
    let spk_c3 = p2wpkh(13);

    let tx1 = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0xaa; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(20_000),
                script_pubkey: p2pkh(30),
            },
            TxOut {
                value: Amount::from_sat(979_000),
                script_pubkey: spk_c1.clone(),
            },
        ],
    };
    let rtx1 = ResolvedTransaction::from_tx_and_prevouts(
        tx1.clone(),
        vec![Some(TxOut {
            value: Amount::from_sat(1_000_000),
            script_pubkey: spk_root,
        })],
        TxStatus::Confirmed {
            block_height: 850_001,
            block_time: 1_700_000_100,
            block_hash: None,
            confirmations: Some(10),
        },
        Network::Bitcoin,
    );

    let tx2 = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: rtx1.txid,
                vout: 1,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(25_000),
                script_pubkey: p2pkh(31),
            },
            TxOut {
                value: Amount::from_sat(953_000),
                script_pubkey: spk_c2.clone(),
            },
        ],
    };
    let rtx2 = ResolvedTransaction::from_tx_and_prevouts(
        tx2.clone(),
        vec![Some(tx1.output[1].clone())],
        TxStatus::Confirmed {
            block_height: 850_002,
            block_time: 1_700_000_700,
            block_hash: None,
            confirmations: Some(9),
        },
        Network::Bitcoin,
    );

    let tx3 = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: rtx2.txid,
                vout: 1,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(30_000),
                script_pubkey: p2pkh(32),
            },
            TxOut {
                value: Amount::from_sat(922_000),
                script_pubkey: spk_c3,
            },
        ],
    };
    let rtx3 = ResolvedTransaction::from_tx_and_prevouts(
        tx3,
        vec![Some(tx2.output[1].clone())],
        TxStatus::Confirmed {
            block_height: 850_003,
            block_time: 1_700_001_300,
            block_hash: None,
            confirmations: Some(8),
        },
        Network::Bitcoin,
    );

    let bundle_json =
        serde_json::to_string(&vec![rtx1.clone(), rtx2.clone(), rtx3.clone()]).unwrap();
    let labels = format!(
        "{{\"type\":\"tx\",\"ref\":\"{}\",\"label\":\"Exchange Hot\"}}\n",
        rtx1.txid
    );

    let graph_json = trace_bundle_json(
        &bundle_json,
        &format!("{}:1", rtx2.txid),
        Some(r#"{"direction":"bidirectional","max_depth":4,"min_peel_chain_len":2}"#),
        Some(&labels),
    )
    .unwrap();
    let graph: TraceGraph = serde_json::from_str(&graph_json).unwrap();
    assert_eq!(graph.nodes.len(), 3);
    assert_eq!(graph.edges.len(), 2);
    assert!(
        graph
            .flow
            .reachable_labels
            .iter()
            .any(|l| l.label == "Exchange Hot")
    );

    let collapsed_json = collapse_trace_json(&graph_json).unwrap();
    let _collapsed: CollapsedGraph = serde_json::from_str(&collapsed_json).unwrap();

    let csv = export_trace_csv(&graph_json).unwrap();
    assert!(csv.contains(&rtx1.txid.to_string()));

    let dot = export_trace_dot(&graph_json, true).unwrap();
    assert!(dot.starts_with("digraph "));

    let mermaid = export_trace_mermaid(&graph_json, true).unwrap();
    assert!(mermaid.starts_with("flowchart LR"));

    // Depth above WASM limit is rejected.
    let err = trace_bundle_json(
        &bundle_json,
        &rtx2.txid.to_string(),
        Some(r#"{"max_depth":999}"#),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, WasmError::InvalidInput(_)));

    // Empty bundle is rejected.
    let err = trace_bundle_json("[]", &rtx2.txid.to_string(), None, None).unwrap_err();
    assert!(matches!(err, WasmError::InvalidInput(_)));
}

#[test]
fn oversize_input_is_rejected_before_parsing() {
    let huge = "a".repeat(api::MAX_INPUT_BYTES + 1);
    let err = audit_tx_hex_json(&huge, None, None).unwrap_err();
    assert!(matches!(err, WasmError::InputTooLarge { .. }));

    // Whitespace-padded options exceeding MAX_OPTIONS_BYTES are rejected before trimming.
    let huge_opts = " ".repeat(api::MAX_OPTIONS_BYTES + 1);
    let (tx, _) = sample_tx_and_prevouts();
    let err = audit_tx_hex_json(&serialize_hex(&tx), None, Some(&huge_opts)).unwrap_err();
    assert!(matches!(err, WasmError::InputTooLarge { .. }));

    // Oversized seed is rejected before parsing/error formatting.
    let huge_seed = "a".repeat(api::MAX_SEED_BYTES + 1);
    let err = api::parse_trace_seed(&huge_seed).unwrap_err();
    assert!(matches!(err, WasmError::InputTooLarge { .. }));
}

#[test]
fn adversarial_forged_dot_oom_unknown_keys_cross_tx_prevout_and_psbt_tip() {
    let (tx, prevouts) = sample_tx_and_prevouts();
    let rtx = ResolvedTransaction::from_tx_and_prevouts(
        tx.clone(),
        prevouts.clone(),
        TxStatus::Confirmed {
            block_height: 850_000,
            block_time: 1_700_000_000,
            block_hash: None,
            confirmations: Some(10),
        },
        Network::Bitcoin,
    );

    // 1. Forged huge input_count in AuditReport JSON is rejected by export_audit_dot.
    let report_json = audit_resolved_tx_json(&serde_json::to_string(&rtx).unwrap(), None).unwrap();
    let mut val: serde_json::Value = serde_json::from_str(&report_json).unwrap();
    val["metadata"]["input_count"] = serde_json::json!(u32::MAX);
    let err = export_audit_dot(&val.to_string()).unwrap_err();
    assert!(matches!(err, WasmError::InvalidInput(_)));

    // 2. Unknown camelCase keys in options JSON are rejected (deny_unknown_fields).
    let err =
        audit_tx_hex_json(&serialize_hex(&tx), None, Some(r#"{"ssrBounds":true}"#)).unwrap_err();
    assert!(matches!(err, WasmError::Decode(_)));

    // 3. Explicit empty network string is rejected; testnet4 is accepted.
    assert!(matches!(
        api::parse_network(""),
        Err(WasmError::InvalidNetwork(_))
    ));
    assert_eq!(api::parse_network("testnet4").unwrap(), Network::Testnet4);

    // 4. Forged derived input metadata (sequence) and negative-fee prevouts are rejected.
    let mut forged_seq = rtx.clone();
    forged_seq.inputs[0].sequence = Sequence::MAX;
    let err =
        audit_resolved_tx_json(&serde_json::to_string(&forged_seq).unwrap(), None).unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));

    let negative_fee_prevouts = serde_json::to_string(&vec![Some(TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: p2wpkh(1),
    })])
    .unwrap();
    let err =
        audit_tx_hex_json(&serialize_hex(&tx), Some(&negative_fee_prevouts), None).unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));

    // 5. Cross-tx prevout contradiction and duplicate txids in bundle are rejected.
    let parent_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x44; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(300_000),
            script_pubkey: p2wpkh(1),
        }],
    };
    let parent_rtx = ResolvedTransaction::from_tx_and_prevouts(
        parent_tx.clone(),
        vec![Some(TxOut {
            value: Amount::from_sat(305_000),
            script_pubkey: p2wpkh(2),
        })],
        TxStatus::Confirmed {
            block_height: 200_000,
            block_time: 1_700_000_000,
            block_hash: None,
            confirmations: Some(5),
        },
        Network::Signet,
    );
    let child_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: parent_rtx.txid,
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(299_000),
            script_pubkey: p2wpkh(3),
        }],
    };
    // Forged prevout on child contradicts parent's output value (500_000 vs 300_000).
    let forged_child = ResolvedTransaction::from_tx_and_prevouts(
        child_tx.clone(),
        vec![Some(TxOut {
            value: Amount::from_sat(500_000),
            script_pubkey: p2wpkh(1),
        })],
        TxStatus::Confirmed {
            block_height: 200_001,
            block_time: 1_700_000_600,
            block_hash: None,
            confirmations: Some(4),
        },
        Network::Signet,
    );
    let err = trace_bundle_json(
        &serde_json::to_string(&vec![parent_rtx.clone(), forged_child]).unwrap(),
        &parent_rtx.txid.to_string(),
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));

    // Duplicate txid in bundle is rejected.
    let err = trace_bundle_json(
        &serde_json::to_string(&vec![parent_rtx.clone(), parent_rtx.clone()]).unwrap(),
        &parent_rtx.txid.to_string(),
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, WasmError::Integrity(_)));

    // Valid Signet bundle without explicit `network` or `tip_height` infers both cleanly.
    let good_child = ResolvedTransaction::from_tx_and_prevouts(
        child_tx,
        vec![Some(parent_tx.output[0].clone())],
        TxStatus::Confirmed {
            block_height: 200_001,
            block_time: 1_700_000_600,
            block_hash: None,
            confirmations: Some(4),
        },
        Network::Signet,
    );
    let signet_graph_json = trace_bundle_json(
        &serde_json::to_string(&vec![parent_rtx, good_child.clone()]).unwrap(),
        &good_child.txid.to_string(),
        None,
        None,
    )
    .unwrap();
    let signet_graph: TraceGraph = serde_json::from_str(&signet_graph_json).unwrap();
    assert_eq!(signet_graph.metadata.network, Network::Signet);
    assert_eq!(signet_graph.nodes.len(), 2);
    assert!(
        !signet_graph.warnings.iter().any(|w| matches!(
            w,
            pathfinder_graph::TraceWarning::TipHeightUnavailable { .. }
        )),
        "inferred tip height should avoid spurious TipHeightUnavailable warning: {:?}",
        signet_graph.warnings
    );

    // 6. PSBT tip_height forwarding enables Signet anti-fee-sniping detection (< 500_000 height).
    let mut signet_tx = tx;
    signet_tx.lock_time = LockTime::from_height(200_000).unwrap();
    let mut psbt = Psbt::from_unsigned_tx(signet_tx).unwrap();
    psbt.inputs[0].witness_utxo = prevouts[0].clone();
    let psbt_json = audit_psbt_str_json(
        &psbt.to_string(),
        Some(r#"{"network":"signet","tip_height":200001}"#),
    )
    .unwrap();
    let psbt_report: AuditReport = serde_json::from_str(&psbt_json).unwrap();
    assert!(psbt_report.wallet_fingerprint.anti_fee_sniping);
}
