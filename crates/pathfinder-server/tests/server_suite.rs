//! Integration and adversarial security tests for `pathfinder-server`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, Psbt, PubkeyHash, Script, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, WPubkeyHash, Witness,
};
use clap::Parser;
use http_body_util::BodyExt;
use pathfinder_core::{
    AuditReport, BlockchainDataSource, BlockchainError, DataSourceCapabilities, OutspendStatus,
    PrivacyTier, ResolvedTransaction, ScriptClass, ScriptHistoryPage, TxStatus, WalletUtxo,
};
use pathfinder_graph::{InMemoryDataSource, TraceGraph};
use pathfinder_net::{BitcoinRpcClient, BitcoinRpcConfig, RpcAuth};
use pathfinder_server::{
    AppState, SecurityPolicy, ServerArgs, ServerBackend, ServerLimits, build_router,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tower::ServiceExt;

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

async fn body_string(resp: axum::response::Response) -> String {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[tokio::test]
async fn health_and_security_middleware_enforce_host_origin_bearer_and_headers() {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
    let policy = SecurityPolicy::for_bind(
        bind,
        &["pathfinder.local".to_string()],
        &["http://pathfinder.local".to_string()],
        Some("super-secret-token".to_string()),
    );
    let state = AppState::new(
        ServerBackend::offline(Network::Bitcoin),
        policy,
        ServerLimits::default(),
    );
    let app = build_router(state);

    // 1. DNS rebinding Host rejected with 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "evil.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        resp.headers().get(header::X_CONTENT_TYPE_OPTIONS).unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get(header::X_FRAME_OPTIONS).unwrap(), "DENY");

    // 2. Disallowed Origin rejected with 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::ORIGIN, "https://attacker.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3. Allowed Origin preflight with Access-Control-Request-Method succeeds without wildcard `*`.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::OPTIONS)
                .uri("/api/v1/health")
                .header(header::HOST, "pathfinder.local")
                .header(header::ORIGIN, "HTTP://PATHFINDER.LOCAL")
                .header(header::ACCESS_CONTROL_REQUEST_METHOD, "GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    // Canonical allowlisted origin is emitted rather than reflecting raw uppercase input.
    assert_eq!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .unwrap(),
        "http://pathfinder.local"
    );

    // 3b. Cross-site GET probe (no Origin, Sec-Fetch-Site: cross-site) is blocked with 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .header("sec-fetch-site", "cross-site")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3c. Missing Host header (HTTP/1.0 bypass attempt) is blocked with 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 3d. Duplicate Host header is blocked with 403.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::HOST, "evil.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 4. Missing Bearer token returns 401 + WWW-Authenticate.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));

    // 5. Valid Bearer token returns 200 with offline health snapshot and security headers.
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::AUTHORIZATION, "Bearer super-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-cache, no-store, max-age=0"
    );
    let json: Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(json["mode"], "offline");
    assert_eq!(json["reachable"], true);
    assert_eq!(json["privacy_tier"], "offline");
}

#[test]
fn non_loopback_bind_requires_explicit_opt_in() {
    let args = ServerArgs::try_parse_from(["pathfinder-server", "--bind", "0.0.0.0:3030"]).unwrap();
    assert!(args.validate().is_err());

    let allowed = ServerArgs::try_parse_from([
        "pathfinder-server",
        "--bind",
        "0.0.0.0:3030",
        "--allow-non-loopback",
    ])
    .unwrap();
    assert!(allowed.validate().is_ok());
}

#[tokio::test]
async fn offline_audit_psbt_and_plan_endpoints_work_end_to_end() {
    let app = build_router(AppState::offline(Network::Bitcoin));
    let (tx, prevouts) = sample_tx_and_prevouts();

    // 1. Offline raw_hex audit (JSON + CSV + DOT).
    let audit_body = json!({
        "raw_hex": serialize_hex(&tx),
        "prevouts": prevouts,
        "format": "json"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/audit")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(audit_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let report: AuditReport = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(report.txid, tx.compute_txid());
    assert_eq!(report.metadata.fee_sats, Some(1_500));

    // CSV format.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/audit")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"raw_hex": serialize_hex(&tx), "prevouts": prevouts, "format": "csv"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.contains("address_reuse"));

    // Online txid rejected cleanly with 503 in offline mode.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/audit")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"txid": tx.compute_txid().to_string()}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 2. Offline PSBT audit (both JSON Base64 and raw binary .psbt).
    let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
    psbt.inputs[0].witness_utxo = prevouts[0].clone();

    let resp_b64 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/psbt")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"psbt": psbt.to_string()}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_b64.status(), StatusCode::OK);
    let rep_b64 = body_string(resp_b64).await;

    let resp_bin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/psbt")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::from(psbt.serialize()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bin.status(), StatusCode::OK);
    assert_eq!(rep_b64, body_string(resp_bin).await);

    // 3. Offline BIP-329 Privacy Islands & consolidation simulator.
    let tx_a = Txid::from_byte_array([0x31; 32]);
    let tx_b = Txid::from_byte_array([0x32; 32]);
    let plan_req = json!({
        "utxos": [
            WalletUtxo {
                outpoint: OutPoint { txid: tx_a, vout: 0 },
                value_sats: 150_000,
                script_class: ScriptClass::P2wpkh,
                address: Some("bc1qa00000000000000000000000000000000000000".to_string()),
                label: None,
                tags: vec!["kyc".to_string()],
                spendable: true,
            },
            WalletUtxo {
                outpoint: OutPoint { txid: tx_b, vout: 0 },
                value_sats: 200_000,
                script_class: ScriptClass::P2wpkh,
                address: Some("bc1qb00000000000000000000000000000000000000".to_string()),
                label: None,
                tags: vec!["non-kyc".to_string()],
                spendable: true,
            }
        ],
        "selected_outpoints": [format!("{tx_a}:0"), format!("{tx_b}:0")],
        "target_fee_rate_sat_vb": 5.0,
        "future_fee_rate_sat_vb": 50.0,
        "destination_script_class": "p2wpkh"
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/plan")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(plan_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let plan_json: Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(plan_json["islands"].as_array().unwrap().len(), 2);
    assert!(
        !plan_json["plan"]["tag_crossings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn trace_and_sse_stream_endpoints_emit_progress_and_result_and_enforce_public_caps() {
    let spk1 = p2wpkh(10);
    let spk2 = p2wpkh(11);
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
                value: Amount::from_sat(50_000),
                script_pubkey: p2pkh(20),
            },
            TxOut {
                value: Amount::from_sat(949_000),
                script_pubkey: spk1.clone(),
            },
        ],
    };
    let rtx1 = ResolvedTransaction::from_tx_and_prevouts(
        tx1.clone(),
        vec![Some(TxOut {
            value: Amount::from_sat(1_000_000),
            script_pubkey: p2wpkh(9),
        })],
        TxStatus::Confirmed {
            block_height: 850_000,
            block_time: 1_700_000_000,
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
                value: Amount::from_sat(40_000),
                script_pubkey: p2pkh(21),
            },
            TxOut {
                value: Amount::from_sat(908_000),
                script_pubkey: spk2,
            },
        ],
    };
    let rtx2 = ResolvedTransaction::from_tx_and_prevouts(
        tx2,
        vec![Some(tx1.output[1].clone())],
        TxStatus::Confirmed {
            block_height: 850_001,
            block_time: 1_700_000_600,
            block_hash: None,
            confirmations: Some(9),
        },
        Network::Bitcoin,
    );

    let app = build_router(AppState::offline(Network::Bitcoin));
    let req_body = json!({
        "seed": rtx2.txid.to_string(),
        "bundle": [rtx1.clone(), rtx2.clone()],
        "config": {"direction": "bidirectional", "max_depth": 3}
    });

    // 1. Standard JSON trace.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(req_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let graph: TraceGraph = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(graph.nodes.len(), 2);
    assert_eq!(graph.edges.len(), 1);

    // 2. SSE streaming trace returns progress events + final result event.
    let sse_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace/stream")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(req_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(
        sse_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("text/event-stream")
    );
    assert_eq!(sse_resp.headers().get("x-accel-buffering").unwrap(), "no");
    let sse_text = body_string(sse_resp).await;
    assert!(sse_text.contains("event: progress"), "sse: {sse_text}");
    assert!(sse_text.contains("event: result"), "sse: {sse_text}");
    assert!(sse_text.contains(&rtx1.txid.to_string()));

    // 3. PublicThirdParty backend enforces `public_safe()` depth cap (max 3).
    let seed_txid = rtx2.txid;
    let public_source = Arc::new(
        InMemoryDataSource::from_transactions(Network::Bitcoin, Some(850_010), vec![rtx1, rtx2])
            .with_privacy_tier(PrivacyTier::PublicThirdParty),
    );
    let public_app = build_router(AppState::with_data_source(public_source));
    let too_deep = json!({
        "seed": seed_txid.to_string(),
        "config": {"max_depth": 6}
    });
    let resp = public_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(too_deep.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn online_mock_rpc_health_and_audit_work_over_loopback() {
    let (tx, prevouts) = sample_tx_and_prevouts();
    let txid = tx.compute_txid();
    let raw_hex = serialize_hex(&tx);
    let prev_script_hex = prevouts[0].as_ref().unwrap().script_pubkey.to_hex_string();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 16384];
            let mut total = 0usize;
            while total < buf.len() {
                let n = stream.read(&mut buf[total..]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                total += n;
                if let Some(head_end) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers_str = String::from_utf8_lossy(&buf[..head_end]);
                    let cl = headers_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if total >= head_end + 4 + cl {
                        break;
                    }
                }
            }
            let req = String::from_utf8_lossy(&buf[..total]);
            let body = req.split_once("\r\n\r\n").map_or("", |(_, b)| b.trim());
            let rpc: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let handle_one = |item: &Value| -> Value {
                let method = item["method"].as_str().unwrap_or("");
                let id = item["id"].clone();
                match method {
                    "getblockcount" => {
                        json!({"jsonrpc":"2.0","id":id,"result":850000,"error":null})
                    }
                    "getblockchaininfo" => {
                        json!({"jsonrpc":"2.0","id":id,"result":{"chain":"main","blocks":850000},"error":null})
                    }
                    "getrawtransaction" => json!({
                        "jsonrpc":"2.0",
                        "id":id,
                        "result":{
                            "txid": txid.to_string(),
                            "hex": raw_hex,
                            "confirmations": 3,
                            "blockhash": "0000000000000000000000000000000000000000000000000000000000000001",
                            "blocktime": 1700000000,
                            "vin": [{
                                "txid": tx.input[0].previous_output.txid.to_string(),
                                "vout": 0,
                                "prevout": {
                                    "value": 0.00300000,
                                    "scriptPubKey": {"hex": prev_script_hex}
                                }
                            }]
                        },
                        "error": null
                    }),
                    "getblockheader" => {
                        json!({"jsonrpc":"2.0","id":id,"result":{"height":849998,"time":1700000000},"error":null})
                    }
                    _ => {
                        json!({"jsonrpc":"2.0","id":id,"result":null,"error":{"code":-32601,"message":"not found"}})
                    }
                }
            };
            let resp_json = match &rpc {
                Value::Array(arr) => Value::Array(arr.iter().map(handle_one).collect()),
                obj => handle_one(obj),
            };
            let body_bytes = resp_json.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_bytes.len(),
                body_bytes
            );
            let _ = stream.write_all(http.as_bytes()).await;
        }
    });

    let rpc_cfg = BitcoinRpcConfig::new(format!("http://{addr}"), RpcAuth::None, Network::Bitcoin);
    let rpc_client = Arc::new(BitcoinRpcClient::new(rpc_cfg).unwrap());
    let app = build_router(AppState::with_data_source(rpc_client));

    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_json: Value = serde_json::from_str(&body_string(health_resp).await).unwrap();
    assert_eq!(health_json["tip_height"], 850000);
    assert_eq!(health_json["privacy_tier"], "sovereign_local");

    let audit_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/audit")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"txid": txid.to_string()}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let audit_status = audit_resp.status();
    let audit_text = body_string(audit_resp).await;
    assert_eq!(audit_status, StatusCode::OK, "audit body: {audit_text}");
    let report: AuditReport = serde_json::from_str(&audit_text).unwrap();
    assert_eq!(report.txid, txid);
    assert_eq!(report.metadata.fee_sats, Some(1_500));

    server_handle.abort();
}

/// Slow mock backend used to verify SSE client disconnect cancellation and permit release.
struct SlowChainSource {
    txs: InMemoryDataSource,
    fetches: Arc<AtomicUsize>,
    delay: Duration,
}

#[async_trait]
impl BlockchainDataSource for SlowChainSource {
    fn backend_name(&self) -> &'static str {
        "slow-mock"
    }

    fn privacy_tier(&self) -> PrivacyTier {
        PrivacyTier::SovereignLocal
    }

    fn network(&self) -> Network {
        Network::Bitcoin
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        self.txs.capabilities()
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        self.txs.get_tip_height().await
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.txs.get_resolved_transaction(txid).await
    }

    async fn get_resolved_transactions_batch(
        &self,
        txids: &[Txid],
    ) -> Vec<(Txid, Result<ResolvedTransaction, BlockchainError>)> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        self.txs.get_resolved_transactions_batch(txids).await
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        self.txs.get_outspend(outpoint).await
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        self.txs.get_tx_outspends(txid, output_scripts).await
    }

    async fn get_script_history(
        &self,
        script_pubkey: &Script,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<ScriptHistoryPage, BlockchainError> {
        self.txs
            .get_script_history(script_pubkey, limit, cursor)
            .await
    }
}

#[tokio::test]
async fn sse_client_disconnect_cancels_trace_and_releases_semaphore_permit() {
    let mut txs = Vec::new();
    let mut prev_txid = Txid::from_byte_array([0x55; 32]);
    let mut prev_out = TxOut {
        value: Amount::from_sat(1_000_000),
        script_pubkey: p2wpkh(1),
    };
    for i in 0u8..5 {
        let tx = Transaction {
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
            output: vec![TxOut {
                value: Amount::from_sat(990_000 - u64::from(i) * 1_000),
                script_pubkey: p2wpkh(i + 2),
            }],
        };
        let rtx = ResolvedTransaction::from_tx_and_prevouts(
            tx.clone(),
            vec![Some(prev_out.clone())],
            TxStatus::Confirmed {
                block_height: 850_000 + u32::from(i),
                block_time: 1_700_000_000 + u64::from(i) * 600,
                block_hash: None,
                confirmations: Some(10),
            },
            Network::Bitcoin,
        );
        prev_txid = rtx.txid;
        prev_out = tx.output[0].clone();
        txs.push(rtx);
    }

    let seed_txid = txs.last().unwrap().txid;
    let fetches = Arc::new(AtomicUsize::new(0));
    let slow = Arc::new(SlowChainSource {
        txs: InMemoryDataSource::from_transactions(Network::Bitcoin, Some(850_020), txs),
        fetches: Arc::clone(&fetches),
        delay: Duration::from_millis(80),
    });

    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
    let limits = ServerLimits {
        max_concurrent_traces: 1,
        ..ServerLimits::default()
    };
    let state = AppState::new(
        ServerBackend::from_data_source(slow),
        SecurityPolicy::for_bind(bind, &[], &[], None),
        limits,
    );
    let app = build_router(state.clone());

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace/stream")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"seed": seed_txid.to_string(), "config": {"direction": "backward", "max_depth": 4}})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Drop the SSE response body immediately (simulating client disconnect).
    drop(resp);

    // Wait briefly for the spawned trace task to observe cancellation and release its permit.
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(
        state.trace_semaphore.available_permits(),
        1,
        "trace concurrency permit must be released after SSE client disconnect"
    );
    assert!(
        fetches.load(Ordering::SeqCst) < 5,
        "cancelled SSE trace should stop before fetching all 5 hops"
    );
}

#[tokio::test]
async fn adversarial_csrf_media_type_json_envelopes_url_differential_and_wrong_chain_rpc() {
    let app = build_router(AppState::offline(Network::Bitcoin));
    let (tx, prevouts) = sample_tx_and_prevouts();
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = prevouts[0].clone();

    // 1. Simple-request `text/plain` on POST /api/v1/psbt is rejected with 415 JSON ErrorEnvelope.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/psbt")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "text/plain")
                .body(Body::from(psbt.serialize()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let err_json: Value = serde_json::from_str(&body_string(resp).await).unwrap();
    assert_eq!(err_json["error"]["code"], "unsupported_media_type");

    // 2. Binary PSBT respects query params (?network=signet&format=csv).
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/psbt?network=signet&format=csv")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::from(psbt.serialize()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(body_string(resp).await.starts_with("txid,heuristic_id,"));

    // 3. Unmatched route (404) and wrong method (405) return structured JSON ErrorEnvelope.
    let resp_404 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/does-not-exist")
                .header(header::HOST, "127.0.0.1:3030")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_404.status(), StatusCode::NOT_FOUND);
    let j404: Value = serde_json::from_str(&body_string(resp_404).await).unwrap();
    assert_eq!(j404["error"]["code"], "not_found");

    let resp_405 = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/audit")
                .header(header::HOST, "127.0.0.1:3030")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_405.status(), StatusCode::METHOD_NOT_ALLOWED);
    let j405: Value = serde_json::from_str(&body_string(resp_405).await).unwrap();
    assert_eq!(j405["error"]["code"], "method_not_allowed");

    // 4. Wildcard --allowed-origin "*" fails fast in ServerArgs::validate().
    let bad_origin_args =
        ServerArgs::try_parse_from(["pathfinder-server", "--allowed-origin", "*"]).unwrap();
    assert!(bad_origin_args.validate().is_err());

    // 5. Backslash URL parser differential is rejected by ServerBackend::from_args.
    let bad_url_args = ServerArgs::try_parse_from([
        "pathfinder-server",
        "--esplora",
        r"https://mempool.space\@127.0.0.1/api",
        "--socks5",
        "127.0.0.1:9050",
    ])
    .unwrap();
    assert!(ServerBackend::from_args(&bad_url_args.backend).is_err());

    // 6. ServerBackend::from_rpc verifies active chain via `getblockchaininfo` and returns 503 on mismatch.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mock = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = req.split_once("\r\n\r\n").map_or("", |(_, b)| b.trim());
            let rpc: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let method = rpc["method"].as_str().unwrap_or("");
            let id = rpc["id"].clone();
            let resp_json = match method {
                "getblockcount" => json!({"jsonrpc":"2.0","id":id,"result":200000,"error":null}),
                "getblockchaininfo" => {
                    json!({"jsonrpc":"2.0","id":id,"result":{"chain":"signet"},"error":null})
                }
                _ => json!({"jsonrpc":"2.0","id":id,"result":null,"error":null}),
            };
            let s = resp_json.to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                s.len(),
                s
            );
            let _ = stream.write_all(http.as_bytes()).await;
        }
    });

    let rpc = Arc::new(
        BitcoinRpcClient::new(BitcoinRpcConfig::new(
            format!("http://{addr}"),
            RpcAuth::None,
            Network::Bitcoin,
        ))
        .unwrap(),
    );
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
    let wrong_chain_app = build_router(AppState::new(
        ServerBackend::from_rpc(rpc, true),
        SecurityPolicy::for_bind(bind, &[], &[], None),
        ServerLimits::default(),
    ));
    let health_resp = wrong_chain_app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let health_json: Value = serde_json::from_str(&body_string(health_resp).await).unwrap();
    assert_eq!(health_json["reachable"], false);
    assert!(
        health_json["error"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("signet")
    );
    mock.abort();
}

#[tokio::test]
async fn embedded_web_ui_serves_assets_with_strict_csp_and_scoped_auth() {
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
    let policy = SecurityPolicy::for_bind(
        bind,
        &["pathfinder.wehodlbtc.com".to_string()],
        &[],
        Some("top-secret-token".to_string()),
    );
    let app = build_router(AppState::new(
        ServerBackend::offline(Network::Bitcoin),
        policy,
        ServerLimits::default(),
    ));

    let assets = [
        ("/", "text/html"),
        ("/favicon.svg", "image/svg+xml"),
        ("/assets/styles.css", "text/css"),
        ("/assets/api.js", "text/javascript"),
        ("/assets/samples.js", "text/javascript"),
        ("/assets/audit.js", "text/javascript"),
        ("/assets/trace.js", "text/javascript"),
        ("/assets/psbt_plan.js", "text/javascript"),
        ("/assets/app.js", "text/javascript"),
    ];

    for (uri, expected_ct) in assets {
        // Static UI routes remain loadable without Bearer token and on cross-site top-level
        // navigation (e.g. clicking a link from wehodlbtc.com to pathfinder.wehodlbtc.com).
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header(header::HOST, "pathfinder.wehodlbtc.com")
                    .header("sec-fetch-site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "asset {uri}");
        let ct = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(ct.starts_with(expected_ct), "{uri} ct={ct}");
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("script-src 'self';"), "{csp}");
        assert!(csp.contains("style-src 'self';"), "{csp}");
        assert!(csp.contains("object-src 'none';"), "{csp}");
        assert!(!csp.contains("unsafe-inline"), "{csp}");
        assert!(!csp.contains("wasm-unsafe-eval"), "{csp}");
        assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    }

    // Unknown paths under /assets/* are NOT exempted from Bearer auth or API CSP.
    let unknown_asset = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/nonexistent.js")
                .header(header::HOST, "pathfinder.wehodlbtc.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_asset.status(), StatusCode::UNAUTHORIZED);

    // DNS rebinding Host check still blocks static UI routes.
    let bad_host = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/")
                .header(header::HOST, "evil.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    // /api/v1/* still keeps default-src 'none', Sec-Fetch-Site blocking, and Bearer enforcement.
    let api_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "pathfinder.wehodlbtc.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        api_unauth
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .unwrap(),
        "default-src 'none'; frame-ancestors 'none'"
    );

    let api_cross = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "pathfinder.wehodlbtc.com")
                .header("sec-fetch-site", "cross-site")
                .header(header::AUTHORIZATION, "Bearer top-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(api_cross.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn public_mode_disables_psbt_and_plan_and_clamps_sovereign_trace_caps() {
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
    let seed_txid = rtx.txid;
    let sovereign = Arc::new(InMemoryDataSource::from_transactions(
        Network::Bitcoin,
        Some(850_010),
        vec![rtx],
    ));
    let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 3030);
    let limits = ServerLimits {
        public_mode: true,
        allow_unbounded_public: false,
        ..ServerLimits::default()
    };
    let app = build_router(AppState::new(
        ServerBackend::from_data_source(sovereign),
        SecurityPolicy::for_bind(bind, &[], &[], None),
        limits,
    ));

    // 1. Health reports public_mode = true.
    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/health")
                .header(header::HOST, "127.0.0.1:3030")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);
    let health_json: Value = serde_json::from_str(&body_string(health_resp).await).unwrap();
    assert_eq!(health_json["public_mode"], true);
    assert_eq!(health_json["enforce_public_trace_caps"], true);

    // 2. PSBT (JSON + binary) and Planner endpoints return 403 public_mode_offline_only.
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = prevouts[0].clone();

    let psbt_json_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/psbt")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"psbt": psbt.to_string()}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(psbt_json_resp.status(), StatusCode::FORBIDDEN);
    let err: Value = serde_json::from_str(&body_string(psbt_json_resp).await).unwrap();
    assert_eq!(err["error"]["code"], "public_mode_offline_only");

    let psbt_bin_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/psbt")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Body::from(psbt.serialize()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(psbt_bin_resp.status(), StatusCode::FORBIDDEN);

    let plan_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/plan")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"utxos": []}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::FORBIDDEN);
    let err: Value = serde_json::from_str(&body_string(plan_resp).await).unwrap();
    assert_eq!(err["error"]["code"], "public_mode_offline_only");

    // 3. Even on a sovereign backend, public_mode rejects BIP-329 uploads on /trace and enforces public_safe() caps.
    let bip329_trace = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "seed": seed_txid.to_string(),
                        "bip329_jsonl": format!("{{\"type\":\"tx\",\"ref\":\"{seed_txid}\",\"label\":\"Personal\"}}\n"),
                        "config": {"max_depth": 2}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bip329_trace.status(), StatusCode::FORBIDDEN);
    let err: Value = serde_json::from_str(&body_string(bip329_trace).await).unwrap();
    assert_eq!(err["error"]["code"], "public_mode_offline_only");

    let too_deep = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"seed": seed_txid.to_string(), "config": {"max_depth": 5}}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(too_deep.status(), StatusCode::BAD_REQUEST);

    let ok_depth = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"seed": seed_txid.to_string(), "config": {"max_depth": 2}}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_depth.status(), StatusCode::OK);
}

#[tokio::test]
async fn embedded_ui_samples_pass_all_server_endpoints_end_to_end() {
    let app = build_router(AppState::offline(Network::Bitcoin));
    let samples_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/assets/samples.js")
                .header(header::HOST, "127.0.0.1:3030")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(samples_resp.status(), StatusCode::OK);
    let js = body_string(samples_resp).await;

    let extract_export = |name: &str| -> Value {
        let needle = format!("export const {name} = ");
        let start = js
            .find(&needle)
            .unwrap_or_else(|| panic!("missing export {name}"));
        let rest = &js[start + needle.len()..];
        let end = rest
            .find(";\n")
            .unwrap_or_else(|| panic!("unterminated export {name}"));
        serde_json::from_str(&rest[..end]).unwrap_or_else(|e| panic!("invalid JSON in {name}: {e}"))
    };

    // 1. SAMPLE_TRACE produces a full bidirectional graph with peel chain & CoinJoin barrier.
    let sample_trace = extract_export("SAMPLE_TRACE");
    let trace_req = json!({
        "seed": sample_trace["seed"],
        "bundle": sample_trace["bundle"],
        "bip329_jsonl": sample_trace["bip329_jsonl"],
        "config": {"direction": "bidirectional", "max_depth": 4}
    });
    let trace_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/trace")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(trace_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trace_resp.status(), StatusCode::OK);
    let trace_graph: TraceGraph = serde_json::from_str(&body_string(trace_resp).await).unwrap();
    assert!(trace_graph.nodes.len() >= 5);
    assert!(
        !trace_graph.peel_chains.is_empty(),
        "demo trace should contain a peel chain"
    );
    assert!(
        trace_graph.nodes.values().any(|n| n.is_coinjoin_barrier),
        "demo trace should include a CoinJoin barrier"
    );

    // 2. SAMPLE_AUDIT succeeds with computed Boltzmann matrix.
    let sample_audit = extract_export("SAMPLE_AUDIT");
    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/audit")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(sample_audit.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_rep: AuditReport = serde_json::from_str(&body_string(audit_resp).await).unwrap();
    assert!(!audit_rep.findings.is_empty());

    // 3. SAMPLE_PSBT succeeds with verified pre-broadcast ground truth change.
    let sample_psbt = extract_export("SAMPLE_PSBT");
    let psbt_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/psbt")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(sample_psbt.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(psbt_resp.status(), StatusCode::OK);
    let psbt_rep: Value = serde_json::from_str(&body_string(psbt_resp).await).unwrap();
    assert_eq!(psbt_rep["perspective"], "pre_broadcast_psbt");

    // 4. SAMPLE_PLANNER discovers islands and reports KYC/CoinJoin tag crossings.
    let sample_planner = extract_export("SAMPLE_PLANNER");
    let outpoints: Vec<Value> = sample_planner["utxos"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["outpoint"].clone())
        .collect();
    let plan_req = json!({
        "utxos": sample_planner["utxos"],
        "bip329_jsonl": sample_planner["bip329_jsonl"],
        "selected_outpoints": outpoints,
        "target_fee_rate_sat_vb": 5.0,
        "future_fee_rate_sat_vb": 50.0,
        "destination_script_class": "p2wpkh"
    });
    let plan_resp = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/plan")
                .header(header::HOST, "127.0.0.1:3030")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(plan_req.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plan_resp.status(), StatusCode::OK);
    let plan_json: Value = serde_json::from_str(&body_string(plan_resp).await).unwrap();
    assert!(plan_json["islands"].as_array().unwrap().len() >= 3);
    assert!(
        !plan_json["plan"]["tag_crossings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
