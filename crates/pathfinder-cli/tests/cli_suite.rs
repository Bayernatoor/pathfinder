//! End-to-end binary tests for `pathfinder-cli` covering offline subcommands
//! (`psbt`, `plan`, `audit --hex`, `trace --bundle`) and online loopback mock RPC (`health`, `audit`).

#![forbid(unsafe_code)]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::io::Write;
use std::process::{Command, Stdio};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    WPubkeyHash, Witness,
};
use pathfinder_core::{
    AuditReport, ConsolidationPlan, ResolvedTransaction, ScriptClass, TxStatus, WalletUtxo,
};
use pathfinder_graph::TraceGraph;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_pathfinder")
}

fn p2wpkh(tag: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([tag; 20]))
}

fn p2pkh(tag: u8) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([tag; 20]))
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
fn missing_backend_exits_nonzero_with_sovereign_examples() {
    let output = Command::new(bin())
        .args(["health"])
        .env_remove("PATHFINDER_RPC_URL")
        .env_remove("PATHFINDER_ELECTRUM")
        .env_remove("PATHFINDER_ESPLORA")
        .output()
        .unwrap();

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("no blockchain backend configured"));
    assert!(stderr.contains("--rpc-url"));
    assert!(stderr.contains("--electrum"));
}

#[test]
fn offline_psbt_subcommand_text_json_csv_dot_and_stdin() {
    let dir = TempDir::new().unwrap();
    let prev_txid = Txid::from_byte_array([0x11; 32]);
    let unsigned_tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: prev_txid,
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
                script_pubkey: p2wpkh(2),
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned_tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(300_000),
        script_pubkey: p2wpkh(1),
    });

    let psbt_path = dir.path().join("sample.psbt");
    std::fs::write(&psbt_path, psbt.to_string()).unwrap();

    // JSON format from file.
    let out_json = Command::new(bin())
        .args(["psbt", psbt_path.to_str().unwrap(), "--format", "json"])
        .output()
        .unwrap();
    assert!(
        out_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let report: AuditReport = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(report.metadata.input_count, 1);
    assert_eq!(report.metadata.output_count, 2);

    // Text format from stdin (`-`).
    let mut child = Command::new(bin())
        .args(["--no-color", "psbt", "-", "--format", "text"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(psbt.to_string().as_bytes())
        .unwrap();
    let out_stdin = child.wait_with_output().unwrap();
    assert!(out_stdin.status.success());
    let text = String::from_utf8_lossy(&out_stdin.stdout);
    assert!(text.contains("Pre-Broadcast PSBT Audit"));
    assert!(text.contains("Layer 3: Exact Boltzmann Entropy"));

    // CSV and DOT formats.
    let out_csv = Command::new(bin())
        .args(["psbt", psbt_path.to_str().unwrap(), "--format", "csv"])
        .output()
        .unwrap();
    assert!(out_csv.status.success());
    assert!(String::from_utf8_lossy(&out_csv.stdout).starts_with("txid,heuristic_id,"));

    let out_dot = Command::new(bin())
        .args(["psbt", psbt_path.to_str().unwrap(), "--format", "dot"])
        .output()
        .unwrap();
    assert!(out_dot.status.success());
    assert!(String::from_utf8_lossy(&out_dot.stdout).contains("digraph tx_"));
}

#[test]
fn offline_plan_subcommand_islands_and_consolidation_kyc_crossing() {
    let dir = TempDir::new().unwrap();
    let op1 = OutPoint {
        txid: Txid::from_byte_array([0x21; 32]),
        vout: 0,
    };
    let op2 = OutPoint {
        txid: Txid::from_byte_array([0x22; 32]),
        vout: 0,
    };
    let utxos = vec![
        WalletUtxo {
            outpoint: op1,
            value_sats: 250_000,
            script_class: ScriptClass::P2wpkh,
            address: Some("bc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9e75rs".to_string()),
            label: None,
            tags: Vec::new(),
            spendable: true,
        },
        WalletUtxo {
            outpoint: op2,
            value_sats: 300_000,
            script_class: ScriptClass::P2wpkh,
            address: Some("bc1qpppppppppppppppppppppppppppppppp74q89d".to_string()),
            label: None,
            tags: Vec::new(),
            spendable: true,
        },
    ];
    let utxos_path = dir.path().join("utxos.json");
    std::fs::write(&utxos_path, serde_json::to_string_pretty(&utxos).unwrap()).unwrap();

    let bip329_path = dir.path().join("labels.jsonl");
    let bip329 = format!(
        "{{\"type\":\"output\",\"ref\":\"{op1}\",\"label\":\"Coinbase KYC withdrawal\"}}\n\
         {{\"type\":\"output\",\"ref\":\"{op2}\",\"label\":\"Bisq Non-KYC P2P\"}}\n"
    );
    std::fs::write(&bip329_path, bip329).unwrap();

    // Mode 1: Privacy Islands listing.
    let out_islands = Command::new(bin())
        .args([
            "--no-color",
            "plan",
            "--utxos",
            utxos_path.to_str().unwrap(),
            "--bip329",
            bip329_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_islands.status.success());
    let islands_text = String::from_utf8_lossy(&out_islands.stdout);
    assert!(islands_text.contains("On-Chain Privacy Islands (2)"));

    // Mode 2: Consolidation simulation detecting KYC + Non-KYC crossing.
    let sel = format!("{op1},{op2}");
    let out_sim = Command::new(bin())
        .args([
            "plan",
            "--utxos",
            utxos_path.to_str().unwrap(),
            "--bip329",
            bip329_path.to_str().unwrap(),
            "--select",
            &sel,
            "--fee-rate",
            "5",
            "--future-fee-rate",
            "50",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        out_sim.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_sim.stderr)
    );
    let plan: ConsolidationPlan = serde_json::from_slice(&out_sim.stdout).unwrap();
    assert_eq!(plan.input_count, 2);
    assert!(!plan.tag_crossings.is_empty());
}

#[test]
fn offline_audit_raw_hex_with_prevouts_and_out_file() {
    let dir = TempDir::new().unwrap();
    let cb = make_coinbase(800_000, vec![(500_000, p2wpkh(1))]);
    let spend = make_spend(
        800_001,
        vec![(
            OutPoint {
                txid: cb.txid,
                vout: 0,
            },
            500_000,
            p2wpkh(1),
        )],
        vec![(200_000, p2pkh(9)), (299_000, p2wpkh(2))],
    );

    let raw_hex = serialize_hex(&spend.tx);
    let prevouts_path = dir.path().join("prevouts.json");
    let prevouts: Vec<Option<TxOut>> = spend.inputs.iter().map(|i| i.prevout.clone()).collect();
    std::fs::write(&prevouts_path, serde_json::to_string(&prevouts).unwrap()).unwrap();

    let out_path = dir.path().join("audit.json");
    let output = Command::new(bin())
        .args([
            "audit",
            "--hex",
            &raw_hex,
            "--prevouts",
            prevouts_path.to_str().unwrap(),
            "--format",
            "json",
            "--out",
            out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let saved = std::fs::read_to_string(&out_path).unwrap();
    let report: AuditReport = serde_json::from_str(&saved).unwrap();
    assert_eq!(report.txid, spend.txid);
    assert_eq!(report.metadata.fee_sats, Some(1_000));
}

#[test]
fn offline_trace_bundle_with_local_labels_and_all_export_formats() {
    let dir = TempDir::new().unwrap();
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

    let bundle_path = dir.path().join("bundle.json");
    let bundle = vec![seed.clone(), p0, p1, p2];
    std::fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();

    let labels_path = dir.path().join("labels.jsonl");
    std::fs::write(
        &labels_path,
        format!(
            "{{\"type\":\"tx\",\"ref\":\"{}\",\"label\":\"Mining payout\"}}\n",
            seed.txid
        ),
    )
    .unwrap();

    let seed_arg = seed.txid.to_string();

    // Full JSON output.
    let out_json = Command::new(bin())
        .args([
            "trace",
            &seed_arg,
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--labels",
            labels_path.to_str().unwrap(),
            "--direction",
            "forward",
            "--format",
            "json",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(
        out_json.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out_json.stderr)
    );
    let graph: TraceGraph = serde_json::from_slice(&out_json.stdout).unwrap();
    assert_eq!(graph.nodes.len(), 4);
    assert_eq!(graph.peel_chains.len(), 1);
    assert_eq!(graph.flow.deterministic_forward_hops, 3);

    // Collapsed Mermaid & DOT & CSV & Text.
    let out_mermaid = Command::new(bin())
        .args([
            "trace",
            &seed_arg,
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--direction",
            "forward",
            "--collapsed",
            "--format",
            "mermaid",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(out_mermaid.status.success());
    let mmd = String::from_utf8_lossy(&out_mermaid.stdout);
    assert!(mmd.starts_with("flowchart LR\n"));
    assert!(mmd.contains("peel_0"));

    let out_dot = Command::new(bin())
        .args([
            "trace",
            &seed_arg,
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--direction",
            "forward",
            "--collapsed",
            "--format",
            "dot",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(out_dot.status.success());
    assert!(String::from_utf8_lossy(&out_dot.stdout).contains("shape=folder"));

    let out_csv = Command::new(bin())
        .args([
            "trace",
            &seed_arg,
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--direction",
            "forward",
            "--format",
            "csv",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(out_csv.status.success());
    assert!(String::from_utf8_lossy(&out_csv.stdout).starts_with("source_txid,vout,"));

    let out_text = Command::new(bin())
        .args([
            "--no-color",
            "trace",
            &seed_arg,
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--direction",
            "forward",
            "--format",
            "text",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert!(out_text.status.success());
    let txt = String::from_utf8_lossy(&out_text.stdout);
    assert!(txt.contains("Pathfinder Multi-Hop UTXO Trace"));
    assert!(txt.contains("Detected Peel Chains (1)"));
}

#[tokio::test]
async fn online_health_and_audit_against_loopback_mock_rpc() {
    let cb = make_coinbase(850_000, vec![(3_1250_0000, p2wpkh(7))]);
    let cb_hex = serialize_hex(&cb.tx);
    let cb_txid = cb.txid;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..6 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            if n == 0 {
                continue;
            }
            let req = String::from_utf8_lossy(&buf[..n]);
            let req_body = req.split_once("\r\n\r\n").map_or("", |(_, b)| b.trim());
            let parsed: serde_json::Value =
                serde_json::from_str(req_body).unwrap_or(serde_json::Value::Null);
            let handle_one = |item: &serde_json::Value| -> serde_json::Value {
                let id = item.get("id").cloned().unwrap_or(serde_json::json!(1));
                let method = item.get("method").and_then(|m| m.as_str()).unwrap_or("");
                if method == "getblockcount" {
                    serde_json::json!({ "result": 850_042, "error": null, "id": id })
                } else if method == "getblockchaininfo" {
                    serde_json::json!({ "result": { "chain": "main" }, "error": null, "id": id })
                } else if method == "getrawtransaction" {
                    serde_json::json!({
                        "result": {
                            "txid": cb_txid.to_string(),
                            "hex": cb_hex,
                            "confirmations": 43,
                            "blocktime": 1_710_000_000u64,
                            "vin": [{ "coinbase": "03102030" }],
                            "vout": [{
                                "value": 3.125,
                                "n": 0,
                                "scriptPubKey": { "hex": p2wpkh(7).to_hex_string() }
                            }]
                        },
                        "error": null,
                        "id": id
                    })
                } else {
                    serde_json::json!({
                        "result": null,
                        "error": { "code": -32601, "message": "unknown" },
                        "id": id
                    })
                }
            };
            let body = match &parsed {
                serde_json::Value::Array(arr) => {
                    serde_json::Value::Array(arr.iter().map(handle_one).collect()).to_string()
                }
                obj => handle_one(obj).to_string(),
            };
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let rpc_url = format!("http://{addr}");

    // 1. Health check over loopback RPC.
    let rpc_url_clone = rpc_url.clone();
    let health_out = tokio::task::spawn_blocking(move || {
        Command::new(bin())
            .args(["health", "--rpc-url", &rpc_url_clone, "--format", "json"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        health_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&health_out.stderr)
    );
    let health_json: serde_json::Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(health_json["privacy_tier"], "sovereign_local");
    assert_eq!(health_json["tip_height"], 850_042);
    assert_eq!(health_json["capabilities"]["tx_lookup"], true);
    assert_eq!(health_json["capabilities"]["outspend_lookup"], false);

    // 2. Online transaction audit over loopback RPC.
    let txid_str = cb_txid.to_string();
    let audit_out = tokio::task::spawn_blocking(move || {
        Command::new(bin())
            .args([
                "audit",
                &txid_str,
                "--rpc-url",
                &rpc_url,
                "--format",
                "json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        audit_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&audit_out.stderr)
    );
    let report: AuditReport = serde_json::from_slice(&audit_out.stdout).unwrap();
    assert_eq!(report.txid, cb_txid);

    // 3. Health fails cleanly when --network disagrees with Bitcoin Core's active chain.
    let rpc_url_wrong_net = format!("http://{addr}");
    let wrong_net_out = tokio::task::spawn_blocking(move || {
        Command::new(bin())
            .args([
                "health",
                "--rpc-url",
                &rpc_url_wrong_net,
                "--network",
                "signet",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(!wrong_net_out.status.success());
    assert!(
        String::from_utf8_lossy(&wrong_net_out.stderr)
            .contains("does not match configured network")
    );

    server.abort();
}
