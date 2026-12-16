//! 100% offline deterministic integration test suite for `pathfinder-net`.
//!
//! Spins up ephemeral in-process loopback HTTP/JSON-RPC, Electrum TCP/TLS, and
//! RFC 1928/1929 SOCKS5 mock servers on `127.0.0.1:0` so every transport, fallback,
//! security boundary, composite routing rule, and cache/reorg/singleflight invariant
//! is verified with zero external network access.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use bitcoin::absolute::LockTime;
use bitcoin::block::{Header as BlockHeader, Version as BlockVersion};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::{Hash, sha256};
use bitcoin::opcodes::all::OP_RETURN;
use bitcoin::script::Builder;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, WPubkeyHash, Witness,
};
use pathfinder_core::{
    BlockchainDataSource, BlockchainError, Capability, DataSourceCapabilities, OutspendStatus,
    PrivacyTier, ResolvedTransaction, TxStatus,
};
use pathfinder_net::{
    BitcoinRpcClient, BitcoinRpcConfig, CacheConfig, CachingDataSource, Clock, CompositeDataSource,
    ElectrumClient, ElectrumConfig, EsploraClient, EsploraConfig, FallbackPolicy, RpcAuth,
    Socks5Config, TlsVerify, electrum_scripthash, esplora_scripthash,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

// ---------------------------------------------------------------------------
// Deterministic test transaction fixtures
// ---------------------------------------------------------------------------

fn p2wpkh(seed: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([seed; 20]))
}

fn op_return_script() -> ScriptBuf {
    Builder::new()
        .push_opcode(OP_RETURN)
        .push_slice(b"pathfinder")
        .into_script()
}

fn make_parent_tx(seed: u8, values: &[u64]) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([seed.wrapping_add(100); 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: values
            .iter()
            .enumerate()
            .map(|(idx, &v)| TxOut {
                value: Amount::from_sat(v),
                script_pubkey: p2wpkh(seed.wrapping_add(idx as u8)),
            })
            .collect(),
    }
}

fn make_spending_tx(prev_op: OutPoint, out_values: &[u64], out_seed: u8) -> Transaction {
    let mut wit = Witness::new();
    wit.push(vec![0x30; 71]);
    wit.push(vec![0x02; 33]);
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(850_000),
        input: vec![TxIn {
            previous_output: prev_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: wit,
        }],
        output: out_values
            .iter()
            .enumerate()
            .map(|(idx, &v)| TxOut {
                value: Amount::from_sat(v),
                script_pubkey: p2wpkh(out_seed.wrapping_add(idx as u8)),
            })
            .collect(),
    }
}

fn make_block_header(nonce: u32, time: u32) -> BlockHeader {
    BlockHeader {
        version: BlockVersion::TWO,
        prev_blockhash: BlockHash::all_zeros(),
        merkle_root: TxMerkleNode::all_zeros(),
        time,
        bits: CompactTarget::from_consensus(0x1d00ffff),
        nonce,
    }
}

// ---------------------------------------------------------------------------
// Minimal loopback HTTP/1.1 mock server helper
// ---------------------------------------------------------------------------

struct HttpRequest {
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, val: &Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: serde_json::to_vec(val).unwrap(),
        }
    }

    fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: body.into().into_bytes(),
        }
    }
}

async fn spawn_http_mock<F>(handler: F) -> String
where
    F: Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let _ = handle_http_conn(&mut stream, h).await;
            });
        }
    });

    format!("http://{addr}")
}

async fn handle_http_conn<F>(stream: &mut TcpStream, handler: Arc<F>) -> Result<(), std::io::Error>
where
    F: Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().unwrap_or("");
    let path = req_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }

    let body = buf[body_start..body_start + content_len].to_vec();
    let resp = handler(HttpRequest {
        path,
        headers,
        body,
    });

    let status_text = match resp.status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Error",
    };
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        status_text,
        resp.body.len()
    );
    for (k, v) in resp.headers {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Bitcoin Core RPC tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bitcoin_rpc_verbosity2_header_memo_batch_and_unsupported_caps() {
    let parent_a = make_parent_tx(1, &[29_000_000]); // 0.29 BTC (classic f64 drift trap)
    let tx_a = make_spending_tx(
        OutPoint {
            txid: parent_a.compute_txid(),
            vout: 0,
        },
        &[28_999_000],
        10,
    );
    let tx_b = make_spending_tx(
        OutPoint {
            txid: parent_a.compute_txid(),
            vout: 0,
        },
        &[28_998_500],
        11,
    );
    let txid_a = tx_a.compute_txid();
    let txid_b = tx_b.compute_txid();
    let missing_txid = Txid::from_byte_array([0xee; 32]);
    let block_hash = make_block_header(7, 1_720_000_000).block_hash();
    let header_calls = Arc::new(AtomicUsize::new(0));
    let hc = Arc::clone(&header_calls);

    let url = spawn_http_mock(move |req| {
        let val: Value = serde_json::from_slice(&req.body).unwrap();
        let handle_one = |item: &Value| -> Value {
            let id = item["id"].clone();
            let method = item["method"].as_str().unwrap();
            let params = item["params"].as_array().unwrap();
            match method {
                "getblockcount" => json!({"jsonrpc":"2.0","id":id,"result":850_010}),
                "getblockchaininfo" => json!({"jsonrpc":"2.0","id":id,"result":{"chain":"main"}}),
                "getblockheader" => {
                    hc.fetch_add(1, Ordering::SeqCst);
                    json!({"jsonrpc":"2.0","id":id,"result":{"height":850_000,"time":1_720_000_000}})
                }
                "getrawtransaction" => {
                    let q = params[0].as_str().unwrap();
                    let verb = params[1].as_u64().unwrap_or(0);
                    assert_eq!(verb, 2);
                    if q == txid_a.to_string() || q == txid_b.to_string() {
                        let tx = if q == txid_a.to_string() { &tx_a } else { &tx_b };
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "hex": serialize_hex(tx),
                                "confirmations": 11,
                                "blockhash": block_hash.to_string(),
                                "blocktime": 1_720_000_000u64,
                                "vin": [{
                                    "prevout": {
                                        "value": 0.29,
                                        "scriptPubKey": {
                                            "hex": hex_bytes(parent_a.output[0].script_pubkey.as_bytes())
                                        }
                                    }
                                }]
                            }
                        })
                    } else {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-5,"message":"No such mempool or blockchain transaction"}})
                    }
                }
                _ => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"unknown"}}),
            }
        };

        if let Some(arr) = val.as_array() {
            // Deliberately reverse batch reply order to test ID realignment.
            let mut out: Vec<Value> = arr.iter().map(handle_one).collect();
            out.reverse();
            HttpResponse::json(200, &Value::Array(out))
        } else {
            HttpResponse::json(200, &handle_one(&val))
        }
    })
    .await;

    let client = BitcoinRpcClient::new(
        BitcoinRpcConfig::new(url, RpcAuth::None, Network::Bitcoin).with_max_batch_size(2),
    )
    .unwrap();

    assert_eq!(client.backend_name(), "bitcoin-core-rpc");
    assert_eq!(client.privacy_tier(), PrivacyTier::SovereignLocal);
    assert!(client.capabilities().inline_prevouts);
    assert!(!client.capabilities().outspend_lookup);

    client.verify_network().await.unwrap();
    assert_eq!(client.get_tip_height().await.unwrap(), 850_010);

    // Batch 3 txids with max_batch_size=2 (tests chunking, out-of-order IDs, partial -5, and header memo).
    let batch = client
        .get_resolved_transactions_batch(&[txid_a, missing_txid, txid_b])
        .await;
    assert_eq!(batch.len(), 3);
    let rtx_a = batch[0].1.as_ref().unwrap();
    assert_eq!(rtx_a.inputs[0].value_sats(), Some(29_000_000));
    assert_eq!(
        rtx_a.status,
        TxStatus::Confirmed {
            block_height: 850_000,
            block_time: 1_720_000_000,
            confirmations: Some(11),
            block_hash: Some(block_hash),
        }
    );
    assert!(matches!(batch[1].1, Err(BlockchainError::NotFound(_))));
    assert_eq!(
        batch[2].1.as_ref().unwrap().inputs[0].value_sats(),
        Some(29_000_000)
    );
    // Both confirmed txs share `block_hash`, so `getblockheader` should fire only once.
    assert_eq!(header_calls.load(Ordering::SeqCst), 1);

    // Unsupported capabilities must never panic.
    let op = OutPoint {
        txid: txid_a,
        vout: 0,
    };
    assert!(matches!(
        client.get_outspend(&op).await,
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::OutspendLookup,
            ..
        })
    ));
    assert!(matches!(
        client.get_tx_outspends(&txid_a, None).await,
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::BatchOutspendLookup,
            ..
        })
    ));
    assert!(matches!(
        client
            .get_script_history(p2wpkh(1).as_script(), 10, None)
            .await,
        Err(BlockchainError::UnsupportedCapability {
            capability: Capability::AddressHistory,
            ..
        })
    ));
}

#[tokio::test]
async fn bitcoin_rpc_verbosity1_fallback_gettxout_and_cookie_rotation() {
    let parent_found = make_parent_tx(2, &[100_000, 200_000, 300_000]);
    let parent_missing_txid = Txid::from_byte_array([0x77; 32]);
    let child = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            TxIn {
                previous_output: OutPoint {
                    txid: parent_found.compute_txid(),
                    vout: 1,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: OutPoint {
                    txid: parent_missing_txid,
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(240_000),
            script_pubkey: p2wpkh(30),
        }],
    };
    let child_txid = child.compute_txid();
    let parent_found_txid = parent_found.compute_txid();

    let tmp_dir = tempfile::tempdir().unwrap();
    let cookie_path = tmp_dir.path().join(".cookie");
    std::fs::write(&cookie_path, "__cookie__:oldsecret").unwrap();
    let cookie_path_srv = cookie_path.clone();

    let url = spawn_http_mock(move |req| {
        // Expect `Authorization: Basic` matching `__cookie__:newsecret`; on first call rotate cookie on disk and return 401.
        let expected_new = "Basic X19jb29raWVfXzpuZXdzZWNyZXQ=";
        if req.headers.get("authorization").map(String::as_str) != Some(expected_new) {
            std::fs::write(&cookie_path_srv, "__cookie__:newsecret").unwrap();
            return HttpResponse::text(401, "Unauthorized");
        }

        let val: Value = serde_json::from_slice(&req.body).unwrap();
        let handle_one = |item: &Value| -> Value {
            let id = item["id"].clone();
            let method = item["method"].as_str().unwrap();
            let params = item["params"].as_array().unwrap();
            match method {
                "getrawtransaction" => {
                    let q = params[0].as_str().unwrap();
                    if params[1] == json!(2) {
                        // Exact Core v22/v23 RPC_TYPE_ERROR wording for non-bool 2nd arg.
                        return json!({"jsonrpc":"2.0","id":id,"error":{"code":-3,"message":"JSON value of type number is not of expected type bool"}});
                    }
                    if params[1] == json!(true) && q == child_txid.to_string() {
                        return json!({"jsonrpc":"2.0","id":id,"result":{"hex":serialize_hex(&child),"time":1_720_100_000u64}});
                    }
                    if params[1] == json!(false) && q == parent_found_txid.to_string() {
                        return json!({"jsonrpc":"2.0","id":id,"result":serialize_hex(&parent_found)});
                    }
                    json!({"jsonrpc":"2.0","id":id,"error":{"code":-5,"message":"No such transaction"}})
                }
                "gettxout" => {
                    // Must query confirmed chainstate (`include_mempool = false`) so UTXOs spent
                    // by this mempool transaction are not hidden.
                    assert_eq!(params[2], json!(false));
                    let q = params[0].as_str().unwrap();
                    if q == parent_missing_txid.to_string() {
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "value": 0.00050000,
                                "scriptPubKey": { "hex": hex_bytes(p2wpkh(9).as_bytes()) }
                            }
                        })
                    } else {
                        json!({"jsonrpc":"2.0","id":id,"result":null})
                    }
                }
                _ => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"unknown"}}),
            }
        };

        if let Some(arr) = val.as_array() {
            HttpResponse::json(200, &Value::Array(arr.iter().map(handle_one).collect()))
        } else {
            HttpResponse::json(200, &handle_one(&val))
        }
    })
    .await;

    let client = BitcoinRpcClient::new(BitcoinRpcConfig::new(
        url,
        RpcAuth::CookieFile(cookie_path),
        Network::Bitcoin,
    ))
    .unwrap();

    let rtx = client.get_resolved_transaction(&child_txid).await.unwrap();
    assert!(!client.capabilities().inline_prevouts);
    assert_eq!(rtx.inputs[0].value_sats(), Some(200_000));
    assert_eq!(rtx.inputs[0].parent_output_count, Some(3));
    // Input #1 resolved via `gettxout` fallback (0.00050000 BTC == 50_000 sats).
    assert_eq!(rtx.inputs[1].value_sats(), Some(50_000));
    assert_eq!(
        rtx.status,
        TxStatus::Mempool {
            first_seen: Some(1_720_100_000)
        }
    );
}

#[tokio::test]
async fn bitcoin_rpc_rejects_txid_mismatch_and_onion_without_proxy() {
    let real_tx = make_parent_tx(5, &[50_000]);
    let wrong_txid = Txid::from_byte_array([0x12; 32]);
    let url = spawn_http_mock(move |req| {
        let val: Value = serde_json::from_slice(&req.body).unwrap();
        let arr = val.as_array().unwrap();
        let out: Vec<Value> = arr
            .iter()
            .map(|item| {
                json!({
                    "jsonrpc": "2.0",
                    "id": item["id"],
                    "result": { "hex": serialize_hex(&real_tx), "vin": [] }
                })
            })
            .collect();
        HttpResponse::json(200, &Value::Array(out))
    })
    .await;

    let client =
        BitcoinRpcClient::new(BitcoinRpcConfig::new(url, RpcAuth::None, Network::Bitcoin)).unwrap();
    let err = client
        .get_resolved_transaction(&wrong_txid)
        .await
        .unwrap_err();
    assert!(matches!(err, BlockchainError::Decode(_)));

    // `.onion` without SOCKS5 proxy must be refused immediately.
    let onion_err = BitcoinRpcClient::new(BitcoinRpcConfig::new(
        "http://mynode12345.onion:8332",
        RpcAuth::None,
        Network::Bitcoin,
    ))
    .unwrap_err();
    assert!(matches!(onion_err, BlockchainError::Transport(_)));

    // Oversized HTTP response rejected cleanly by `max_response_bytes`.
    let huge_url = spawn_http_mock(|_| HttpResponse::text(200, "x".repeat(4096))).await;
    let tiny_client = BitcoinRpcClient::new(
        BitcoinRpcConfig::new(huge_url, RpcAuth::None, Network::Bitcoin)
            .with_max_response_bytes(1024),
    )
    .unwrap();
    assert!(matches!(
        tiny_client.get_tip_height().await,
        Err(BlockchainError::Decode(_))
    ));
}

// ---------------------------------------------------------------------------
// 2. Electrum (Electrs / Fulcrum) TCP + TLS + SOCKS5 tests
// ---------------------------------------------------------------------------

async fn spawn_electrum_mock<F>(drop_after_first: bool, handler: F) -> u16
where
    F: Fn(&str, &[Value]) -> Value + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = Arc::new(handler);
    let dropped_once = Arc::new(AtomicBool::new(false));

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let h = Arc::clone(&handler);
            let do_drop = drop_after_first && !dropped_once.swap(true, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let mut calls_seen = 0usize;
                loop {
                    line.clear();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap();
                    let reply = if let Some(arr) = req.as_array() {
                        Value::Array(
                            arr.iter()
                                .map(|item| {
                                    let method = item["method"].as_str().unwrap();
                                    let params = item["params"].as_array().unwrap();
                                    let mut r = h(method, params);
                                    r["id"] = item["id"].clone();
                                    r
                                })
                                .collect(),
                        )
                    } else {
                        let method = req["method"].as_str().unwrap();
                        let params = req["params"].as_array().unwrap();
                        let mut r = h(method, params);
                        r["id"] = req["id"].clone();
                        r
                    };
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    if reader.get_mut().write_all(&out).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                    calls_seen += 1;
                    // Drop after server.version + first real call to exercise transparent reconnect.
                    if do_drop && calls_seen >= 2 {
                        break;
                    }
                }
            });
        }
    });

    port
}

#[tokio::test]
async fn electrum_fulcrum_verbose_outspends_history_and_reconnect() {
    let parent = make_parent_tx(20, &[500_000, 300_000]);
    let mut tx = make_spending_tx(
        OutPoint {
            txid: parent.compute_txid(),
            vout: 0,
        },
        &[200_000, 290_000],
        40,
    );
    // Add an OP_RETURN output at vout=2 to verify zero-query unspendable shortcut.
    tx.output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: op_return_script(),
    });
    let txid = tx.compute_txid();
    let parent_txid = parent.compute_txid();

    let spender = make_spending_tx(OutPoint { txid, vout: 1 }, &[280_000], 60);
    let spender_txid = spender.compute_txid();

    let hdr = make_block_header(11, 1_720_050_000);
    let bh = hdr.block_hash();

    let sh_unspent = electrum_scripthash(tx.output[0].script_pubkey.as_script());
    let sh_spent = electrum_scripthash(tx.output[1].script_pubkey.as_script());
    let history_calls_unspent = Arc::new(AtomicUsize::new(0));
    let hcu = Arc::clone(&history_calls_unspent);

    let port = spawn_electrum_mock(true, move |method, params| match method {
        "server.version" => json!({"jsonrpc":"2.0","result":["Fulcrum 1.11","1.4"]}),
        "blockchain.headers.subscribe" => {
            json!({"jsonrpc":"2.0","result":{"height":850_010,"hex":serialize_hex(&hdr)}})
        }
        "blockchain.block.header" => json!({"jsonrpc":"2.0","result":serialize_hex(&hdr)}),
        "blockchain.transaction.get" => {
            let q = params[0].as_str().unwrap();
            let verbose = params.get(1).and_then(Value::as_bool).unwrap_or(false);
            if verbose && q == txid.to_string() {
                json!({
                    "jsonrpc":"2.0",
                    "result": {
                        "hex": serialize_hex(&tx),
                        "confirmations": 11,
                        "blockhash": bh.to_string(),
                        "blocktime": 1_720_050_000u64
                    }
                })
            } else if !verbose && q == parent_txid.to_string() {
                json!({"jsonrpc":"2.0","result":serialize_hex(&parent)})
            } else if !verbose && q == spender_txid.to_string() {
                json!({"jsonrpc":"2.0","result":serialize_hex(&spender)})
            } else if !verbose && q == txid.to_string() {
                json!({"jsonrpc":"2.0","result":serialize_hex(&tx)})
            } else {
                json!({"jsonrpc":"2.0","error":{"code":-5,"message":"not found"}})
            }
        }
        "blockchain.scripthash.listunspent" => {
            let sh = params[0].as_str().unwrap();
            if sh == sh_unspent {
                json!({"jsonrpc":"2.0","result":[{"tx_hash":txid.to_string(),"tx_pos":0,"height":850_000,"value":200_000}]})
            } else {
                json!({"jsonrpc":"2.0","result":[]})
            }
        }
        "blockchain.scripthash.get_history" => {
            let sh = params[0].as_str().unwrap();
            if sh == sh_unspent {
                hcu.fetch_add(1, Ordering::SeqCst);
                json!({"jsonrpc":"2.0","result":[{"tx_hash":txid.to_string(),"height":850_000}]})
            } else if sh == sh_spent {
                json!({"jsonrpc":"2.0","result":[
                    {"tx_hash":txid.to_string(),"height":850_000},
                    {"tx_hash":spender_txid.to_string(),"height":850_005},
                    {"tx_hash":parent_txid.to_string(),"height":0}
                ]})
            } else {
                json!({"jsonrpc":"2.0","result":[]})
            }
        }
        _ => json!({"jsonrpc":"2.0","error":{"code":-32601,"message":"unknown"}}),
    })
    .await;

    let client =
        ElectrumClient::new(ElectrumConfig::tcp("127.0.0.1", port, Network::Bitcoin)).unwrap();
    assert_eq!(client.backend_name(), "electrum");
    assert_eq!(client.privacy_tier(), PrivacyTier::SovereignLocal);

    // 1. Resolve transaction (verbose + parent prevouts + parent_output_count).
    let rtx = client.get_resolved_transaction(&txid).await.unwrap();
    assert_eq!(rtx.inputs[0].value_sats(), Some(500_000));
    assert_eq!(rtx.inputs[0].parent_output_count, Some(2));
    assert_eq!(
        rtx.status,
        TxStatus::Confirmed {
            block_height: 850_000,
            block_time: 1_720_050_000,
            confirmations: Some(11),
            block_hash: Some(bh),
        }
    );

    // 2. Next call hits the dropped first socket and must transparently reconnect.
    let scripts: Vec<ScriptBuf> = rtx
        .tx
        .output
        .iter()
        .map(|o| o.script_pubkey.clone())
        .collect();
    let outspends = client
        .get_tx_outspends(&txid, Some(&scripts))
        .await
        .unwrap();
    assert_eq!(outspends.len(), 3);
    assert_eq!(outspends[0], OutspendStatus::Unspent);
    assert_eq!(
        outspends[1],
        OutspendStatus::Spent {
            txid: spender_txid,
            vin: 0,
            block_height: Some(850_005),
        }
    );
    assert_eq!(outspends[2], OutspendStatus::Unspent);
    // Fast-path guarantee: unspent vout 0 resolved from `listunspent` without calling `get_history`.
    assert_eq!(history_calls_unspent.load(Ordering::SeqCst), 0);

    // 3. Script history pagination (mempool first, then confirmed descending by height).
    let page1 = client
        .get_script_history(scripts[1].as_script(), 2, None)
        .await
        .unwrap();
    assert_eq!(page1.txids, vec![parent_txid, spender_txid]);
    assert!(page1.truncated);
    let page2 = client
        .get_script_history(scripts[1].as_script(), 2, page1.next_cursor.as_deref())
        .await
        .unwrap();
    assert_eq!(page2.txids, vec![txid]);
    assert!(!page2.truncated);
    assert!(page2.next_cursor.is_none());
}

#[tokio::test]
async fn electrum_raw_only_fallback_and_scan_cap_guard() {
    let parent = make_parent_tx(25, &[400_000]);
    let tx = make_spending_tx(
        OutPoint {
            txid: parent.compute_txid(),
            vout: 0,
        },
        &[390_000],
        50,
    );
    let txid = tx.compute_txid();
    let parent_txid = parent.compute_txid();
    let hdr = make_block_header(12, 1_720_060_000);
    let sh = electrum_scripthash(tx.output[0].script_pubkey.as_script());

    let port = spawn_electrum_mock(false, move |method, params| match method {
        "server.version" => json!({"jsonrpc":"2.0","result":["electrs 0.9","1.4"]}),
        "blockchain.headers.subscribe" => {
            json!({"jsonrpc":"2.0","result":{"height":850_020,"hex":serialize_hex(&hdr)}})
        }
        "blockchain.block.header" => json!({"jsonrpc":"2.0","result":serialize_hex(&hdr)}),
        "blockchain.transaction.get" => {
            let q = params[0].as_str().unwrap();
            let verbose = params.get(1).and_then(Value::as_bool).unwrap_or(false);
            if verbose {
                return json!({"jsonrpc":"2.0","error":{"code":-32601,"message":"verbose transactions are currently unsupported"}});
            }
            if q == txid.to_string() {
                json!({"jsonrpc":"2.0","result":serialize_hex(&tx)})
            } else if q == parent_txid.to_string() {
                json!({"jsonrpc":"2.0","result":serialize_hex(&parent)})
            } else {
                json!({"jsonrpc":"2.0","error":{"code":-5,"message":"not found"}})
            }
        }
        "blockchain.scripthash.listunspent" => json!({"jsonrpc":"2.0","result":[]}),
        "blockchain.scripthash.get_history" => {
            if params[0].as_str() == Some(sh.as_str()) {
                // Return txid + 5 other candidates to trigger scan cap = 2 on outspend lookup.
                let mut list = vec![json!({"tx_hash":txid.to_string(),"height":850_000})];
                for i in 1u8..=5 {
                    list.push(json!({"tx_hash":Txid::from_byte_array([i; 32]).to_string(),"height":850_001}));
                }
                json!({"jsonrpc":"2.0","result":list})
            } else {
                json!({"jsonrpc":"2.0","result":[]})
            }
        }
        _ => json!({"jsonrpc":"2.0","error":{"code":-32601,"message":"unknown"}}),
    })
    .await;

    let client = ElectrumClient::new(
        ElectrumConfig::tcp("127.0.0.1", port, Network::Bitcoin)
            .with_max_scripthash_history_scan(2),
    )
    .unwrap();

    // Raw-only fallback resolves height, block_time, block_hash, confirmations, and parent prevout.
    let rtx = client.get_resolved_transaction(&txid).await.unwrap();
    assert_eq!(rtx.inputs[0].value_sats(), Some(400_000));
    assert_eq!(
        rtx.status,
        TxStatus::Confirmed {
            block_height: 850_000,
            block_time: 1_720_060_000,
            confirmations: Some(21),
            block_hash: Some(hdr.block_hash()),
        }
    );

    // Outspend scan cap rejects 5 candidates when cap is 2.
    let err = client
        .get_outspend(&OutPoint { txid, vout: 0 })
        .await
        .unwrap_err();
    assert!(matches!(err, BlockchainError::Transport(ref m) if m.contains("scan cap")));
}

#[cfg(feature = "socks")]
#[tokio::test]
async fn electrum_over_socks5_onion_with_auth_and_remote_dns() {
    let electrum_port = spawn_electrum_mock(false, |method, _params| match method {
        "server.version" => json!({"jsonrpc":"2.0","result":["Fulcrum","1.4"]}),
        "blockchain.headers.subscribe" => json!({"jsonrpc":"2.0","result":{"height":860_123}}),
        _ => json!({"jsonrpc":"2.0","error":{"code":-32601,"message":"unknown"}}),
    })
    .await;

    // Spin up a local RFC 1928/1929 mock SOCKS5 server forwarding to `127.0.0.1:electrum_port`.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let saw_remote_onion = Arc::new(AtomicBool::new(false));
    let sro = Arc::clone(&saw_remote_onion);

    tokio::spawn(async move {
        let (mut client, _) = proxy_listener.accept().await.unwrap();
        // Greeting with auth MUST offer only method 0x02 (prevents Tor stream-isolation downgrade).
        let mut g = [0u8; 3];
        client.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x01, 0x02]);
        // Require RFC 1929 username/password (0x02).
        client.write_all(&[0x05, 0x02]).await.unwrap();

        let mut auth_head = [0u8; 2];
        client.read_exact(&mut auth_head).await.unwrap();
        let mut user = vec![0u8; usize::from(auth_head[1])];
        client.read_exact(&mut user).await.unwrap();
        let mut pass_len = [0u8; 1];
        client.read_exact(&mut pass_len).await.unwrap();
        let mut pass = vec![0u8; usize::from(pass_len[0])];
        client.read_exact(&mut pass).await.unwrap();
        assert_eq!(user, b"stream1");
        assert_eq!(pass, b"isolpass");
        client.write_all(&[0x01, 0x00]).await.unwrap();

        // CONNECT request: verify ATYP = 0x03 (remote DNS for .onion).
        let mut req_head = [0u8; 4];
        client.read_exact(&mut req_head).await.unwrap();
        assert_eq!(req_head, [0x05, 0x01, 0x00, 0x03]);
        let mut dlen = [0u8; 1];
        client.read_exact(&mut dlen).await.unwrap();
        let mut domain = vec![0u8; usize::from(dlen[0])];
        client.read_exact(&mut domain).await.unwrap();
        let mut port_bytes = [0u8; 2];
        client.read_exact(&mut port_bytes).await.unwrap();
        assert_eq!(String::from_utf8_lossy(&domain), "myfulcrum12345.onion");
        assert_eq!(u16::from_be_bytes(port_bytes), 50001);
        sro.store(true, Ordering::SeqCst);

        // Reply success with bound 127.0.0.1:0 and tunnel bytes to mock Electrum server.
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
            .await
            .unwrap();
        let mut upstream = TcpStream::connect(("127.0.0.1", electrum_port))
            .await
            .unwrap();
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    });

    let cfg = ElectrumConfig::tcp("myfulcrum12345.onion", 50001, Network::Bitcoin)
        .with_socks5_proxy(
            Socks5Config::new(proxy_addr.to_string()).with_auth("stream1", "isolpass"),
        );
    let client = ElectrumClient::new(cfg).unwrap();
    assert_eq!(client.privacy_tier(), PrivacyTier::SelfHostedTor);

    let tip = client.get_tip_height().await.unwrap();
    assert_eq!(tip, 860_123);
    assert!(saw_remote_onion.load(Ordering::SeqCst));

    // Reject `host:port` embedded in `host` (prevents `.onion:50001` bypassing DNS-leak guard).
    assert!(
        ElectrumClient::new(ElectrumConfig::tcp(
            "myfulcrum12345.onion:50001",
            50001,
            Network::Bitcoin
        ))
        .is_err()
    );
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn electrum_tls_cert_pinning_and_custom_ca() {
    let cert_key = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = cert_key.cert.der().to_vec();
    let cert_pem = cert_key.cert.pem().into_bytes();
    let key_der = cert_key.key_pair.serialize_der();

    let correct_pin = sha256::Hash::hash(&cert_der).to_byte_array();
    let mut wrong_pin = correct_pin;
    wrong_pin[0] ^= 0xff;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let srv_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![rustls_pki_types::CertificateDer::from(cert_der)],
            rustls_pki_types::PrivateKeyDer::try_from(key_der).unwrap(),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                let mut line = String::new();
                loop {
                    line.clear();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let req: Value = serde_json::from_str(line.trim()).unwrap();
                    let method = req["method"].as_str().unwrap();
                    let reply = match method {
                        "server.version" => {
                            json!({"jsonrpc":"2.0","id":req["id"],"result":["Fulcrum-TLS","1.4"]})
                        }
                        "blockchain.headers.subscribe" => {
                            json!({"jsonrpc":"2.0","id":req["id"],"result":{"height":870_000}})
                        }
                        _ => {
                            json!({"jsonrpc":"2.0","id":req["id"],"error":{"code":-32601,"message":"unknown"}})
                        }
                    };
                    let mut out = serde_json::to_vec(&reply).unwrap();
                    out.push(b'\n');
                    if reader.get_mut().write_all(&out).await.is_err() {
                        break;
                    }
                    let _ = reader.get_mut().flush().await;
                }
            });
        }
    });

    // Matching leaf SHA-256 pin succeeds.
    let pinned_ok = ElectrumClient::new(ElectrumConfig::tls(
        "localhost",
        port,
        Network::Bitcoin,
        TlsVerify::CertSha256Pin(correct_pin),
    ))
    .unwrap();
    assert_eq!(pinned_ok.get_tip_height().await.unwrap(), 870_000);

    // Mismatched pin is rejected during TLS handshake.
    let pinned_bad = ElectrumClient::new(ElectrumConfig::tls(
        "localhost",
        port,
        Network::Bitcoin,
        TlsVerify::CertSha256Pin(wrong_pin),
    ))
    .unwrap();
    assert!(matches!(
        pinned_bad.get_tip_height().await,
        Err(BlockchainError::Transport(_))
    ));

    // Custom CA PEM bundle succeeds against the self-signed cert.
    let custom_ca = ElectrumClient::new(ElectrumConfig::tls(
        "localhost",
        port,
        Network::Bitcoin,
        TlsVerify::CustomCaPem(cert_pem),
    ))
    .unwrap();
    assert_eq!(custom_ca.get_tip_height().await.unwrap(), 870_000);
}

// ---------------------------------------------------------------------------
// 3. Esplora REST client tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn esplora_tx_outspends_scripthash_pagination_and_429_retry_after() {
    let parent = make_parent_tx(30, &[250_000]);
    let tx = make_spending_tx(
        OutPoint {
            txid: parent.compute_txid(),
            vout: 0,
        },
        &[100_000, 148_500],
        70,
    );
    let txid = tx.compute_txid();
    let spender_txid = Txid::from_byte_array([0x99; 32]);
    let bh = make_block_header(19, 1_720_090_000).block_hash();

    let script_q = p2wpkh(70);
    let expected_sh = esplora_scripthash(script_q.as_script());
    let rate_limit_txid = Txid::from_byte_array([0x42; 32]);

    // Build 26 confirmed history txids to exercise `/txs` -> `/txs/chain/{last_seen}` pagination.
    let hist_txids: Vec<Txid> = (1u8..=26)
        .map(|i| Txid::from_byte_array([i.wrapping_add(10); 32]))
        .collect();
    let hist_clone = hist_txids.clone();
    let tx_clone = tx.clone();
    let parent_clone = parent.clone();

    let base_url = spawn_http_mock(move |req| {
        let p = req.path.as_str();
        if p == "/blocks/tip/height" {
            return HttpResponse::text(200, "851234");
        }
        if p == format!("/tx/{rate_limit_txid}") {
            return HttpResponse {
                status: 429,
                headers: vec![("Retry-After".to_string(), "7".to_string())],
                body: b"Too Many Requests".to_vec(),
            };
        }
        if p == format!("/tx/{txid}") {
            return HttpResponse::json(
                200,
                &json!({
                    "txid": txid.to_string(),
                    "version": tx_clone.version.0,
                    "locktime": tx_clone.lock_time.to_consensus_u32(),
                    "vin": [{
                        "txid": parent_clone.compute_txid().to_string(),
                        "vout": 0,
                        "prevout": {
                            "scriptpubkey": hex_bytes(parent_clone.output[0].script_pubkey.as_bytes()),
                            "value": 250_000
                        },
                        "scriptsig": "",
                        "witness": [hex_bytes(&[0x30; 71]), hex_bytes(&[0x02; 33])],
                        "is_coinbase": false,
                        "sequence": tx_clone.input[0].sequence.to_consensus_u32()
                    }],
                    "vout": [
                        {"scriptpubkey": hex_bytes(tx_clone.output[0].script_pubkey.as_bytes()), "value": 100_000},
                        {"scriptpubkey": hex_bytes(tx_clone.output[1].script_pubkey.as_bytes()), "value": 148_500}
                    ],
                    "status": {
                        "confirmed": true,
                        "block_height": 851_000,
                        "block_hash": bh.to_string(),
                        "block_time": 1_720_090_000u64
                    }
                }),
            );
        }
        if p == format!("/tx/{txid}/outspends") {
            return HttpResponse::json(
                200,
                &json!([
                    {"spent": false},
                    {"spent": true, "txid": spender_txid.to_string(), "vin": 2, "status": {"confirmed": true, "block_height": 851_010}}
                ]),
            );
        }
        if p == format!("/tx/{txid}/outspend/1") {
            return HttpResponse::json(
                200,
                &json!({"spent": true, "txid": spender_txid.to_string(), "vin": 2, "status": {"confirmed": true, "block_height": 851_010}}),
            );
        }
        if p == format!("/scripthash/{expected_sh}/txs") {
            let page: Vec<Value> = hist_clone[..25]
                .iter()
                .map(|t| json!({"txid": t.to_string(), "status": {"confirmed": true, "block_height": 850_000}}))
                .collect();
            return HttpResponse::json(200, &Value::Array(page));
        }
        if p == format!("/scripthash/{expected_sh}/txs/chain/{}", hist_clone[24]) {
            let page = vec![json!({"txid": hist_clone[25].to_string(), "status": {"confirmed": true, "block_height": 849_999}})];
            return HttpResponse::json(200, &Value::Array(page));
        }
        HttpResponse::text(404, "not found")
    })
    .await;

    let client = EsploraClient::new(EsploraConfig::new(base_url, Network::Bitcoin)).unwrap();
    assert_eq!(client.backend_name(), "esplora");
    assert_eq!(client.privacy_tier(), PrivacyTier::SovereignLocal);
    assert_eq!(client.get_tip_height().await.unwrap(), 851_234);

    let rtx = client.get_resolved_transaction(&txid).await.unwrap();
    assert_eq!(rtx.inputs[0].value_sats(), Some(250_000));
    assert_eq!(
        rtx.status,
        TxStatus::Confirmed {
            block_height: 851_000,
            block_time: 1_720_090_000,
            confirmations: None,
            block_hash: Some(bh),
        }
    );

    let outspends = client.get_tx_outspends(&txid, None).await.unwrap();
    assert_eq!(
        outspends,
        vec![
            OutspendStatus::Unspent,
            OutspendStatus::Spent {
                txid: spender_txid,
                vin: 2,
                block_height: Some(851_010),
            }
        ]
    );

    // Pagination spans page 1 (25 confirmed) + page 2 (1 confirmed) with limit=26.
    let hist = client
        .get_script_history(script_q.as_script(), 26, None)
        .await
        .unwrap();
    assert_eq!(hist.txids, hist_txids);
    assert!(!hist.truncated);

    // Rate limit 429 + Retry-After header parsing.
    let err = client
        .get_resolved_transaction(&rate_limit_txid)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        BlockchainError::RateLimited {
            retry_after_ms: Some(7_000),
            ..
        }
    ));

    // Conservative `.onion` privacy tier policy for Esplora.
    #[cfg(feature = "socks")]
    {
        let onion_default = EsploraClient::new(
            EsploraConfig::new("http://mempoolhqx4isw62.onion/api", Network::Bitcoin)
                .with_socks5_proxy(Socks5Config::new("127.0.0.1:9050")),
        )
        .unwrap();
        assert_eq!(onion_default.privacy_tier(), PrivacyTier::PublicThirdParty);

        let onion_override = EsploraClient::new(
            EsploraConfig::new("http://myesplora12345.onion/api", Network::Bitcoin)
                .with_socks5_proxy(Socks5Config::new("127.0.0.1:9050"))
                .with_privacy_tier(PrivacyTier::SelfHostedTor),
        )
        .unwrap();
        assert_eq!(onion_override.privacy_tier(), PrivacyTier::SelfHostedTor);
    }
}

#[tokio::test]
async fn esplora_falls_back_to_hex_on_missing_witness_and_rejects_txid_mismatch() {
    let parent = make_parent_tx(33, &[250_000]);
    let tx = make_spending_tx(
        OutPoint {
            txid: parent.compute_txid(),
            vout: 0,
        },
        &[100_000, 148_500],
        73,
    );
    let txid = tx.compute_txid();
    let bad_txid = Txid::from_byte_array([0x55; 32]);
    let hex_calls = Arc::new(AtomicUsize::new(0));
    let hc = Arc::clone(&hex_calls);
    let tx_clone = tx.clone();
    let parent_clone = parent.clone();

    let base_url = spawn_http_mock(move |req| {
        let p = req.path.as_str();
        if p == format!("/tx/{txid}") {
            // Deliberately omit `witness` on a P2WPKH input while keeping matching txid:
            // `compute_txid()` ignores witness, so weight/SegWit guard must trigger `/hex` fallback.
            return HttpResponse::json(
                200,
                &json!({
                    "txid": txid.to_string(),
                    "version": tx_clone.version.0,
                    "locktime": tx_clone.lock_time.to_consensus_u32(),
                    "weight": tx_clone.weight().to_wu(),
                    "vin": [{
                        "txid": parent_clone.compute_txid().to_string(),
                        "vout": 0,
                        "prevout": {
                            "scriptpubkey": hex_bytes(parent_clone.output[0].script_pubkey.as_bytes()),
                            "value": 250_000
                        },
                        "scriptsig": "",
                        "is_coinbase": false,
                        "sequence": tx_clone.input[0].sequence.to_consensus_u32()
                    }],
                    "vout": [
                        {"scriptpubkey": hex_bytes(tx_clone.output[0].script_pubkey.as_bytes()), "value": 100_000},
                        {"scriptpubkey": hex_bytes(tx_clone.output[1].script_pubkey.as_bytes()), "value": 148_500}
                    ],
                    "status": { "confirmed": false }
                }),
            );
        }
        if p == format!("/tx/{txid}/hex") {
            hc.fetch_add(1, Ordering::SeqCst);
            return HttpResponse::text(200, serialize_hex(&tx_clone));
        }
        if p == format!("/tx/{bad_txid}") {
            // Server returns a different transaction's JSON body for `bad_txid`.
            return HttpResponse::json(
                200,
                &json!({
                    "txid": txid.to_string(),
                    "version": 2,
                    "locktime": 0,
                    "vin": [],
                    "vout": [],
                    "status": { "confirmed": false }
                }),
            );
        }
        HttpResponse::text(404, "not found")
    })
    .await;

    let client = EsploraClient::new(EsploraConfig::new(base_url, Network::Bitcoin)).unwrap();
    let rtx = client.get_resolved_transaction(&txid).await.unwrap();
    assert_eq!(hex_calls.load(Ordering::SeqCst), 1);
    assert_eq!(rtx.inputs[0].witness_items, 2);
    assert_eq!(rtx.inputs[0].value_sats(), Some(250_000));

    assert!(matches!(
        client.get_resolved_transaction(&bad_txid).await,
        Err(BlockchainError::Decode(_))
    ));
}

// ---------------------------------------------------------------------------
// 4. Mock in-memory BlockchainDataSource for Composite + Caching tests
// ---------------------------------------------------------------------------

struct MockClock {
    now: AtomicU64,
}

impl MockClock {
    fn new(start_ms: u64) -> Self {
        Self {
            now: AtomicU64::new(start_ms),
        }
    }

    fn advance_ms(&self, delta: u64) {
        self.now.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for MockClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }
}

struct StubBackend {
    name: &'static str,
    network: Network,
    tier: PrivacyTier,
    caps: DataSourceCapabilities,
    txs: tokio::sync::Mutex<HashMap<Txid, Result<ResolvedTransaction, BlockchainError>>>,
    outspends: tokio::sync::Mutex<HashMap<OutPoint, OutspendStatus>>,
    tip: AtomicU32,
    tx_calls: AtomicUsize,
    outspend_calls: AtomicUsize,
    saw_output_scripts_hint: AtomicBool,
    gate: Option<(Arc<Notify>, Arc<Notify>)>,
}

impl StubBackend {
    fn new(
        name: &'static str,
        network: Network,
        tier: PrivacyTier,
        caps: DataSourceCapabilities,
    ) -> Self {
        Self {
            name,
            network,
            tier,
            caps,
            txs: tokio::sync::Mutex::new(HashMap::new()),
            outspends: tokio::sync::Mutex::new(HashMap::new()),
            tip: AtomicU32::new(850_010),
            tx_calls: AtomicUsize::new(0),
            outspend_calls: AtomicUsize::new(0),
            saw_output_scripts_hint: AtomicBool::new(false),
            gate: None,
        }
    }
}

#[async_trait]
impl BlockchainDataSource for StubBackend {
    fn backend_name(&self) -> &'static str {
        self.name
    }

    fn network(&self) -> Network {
        self.network
    }

    fn privacy_tier(&self) -> PrivacyTier {
        self.tier
    }

    fn capabilities(&self) -> DataSourceCapabilities {
        self.caps
    }

    async fn get_resolved_transaction(
        &self,
        txid: &Txid,
    ) -> Result<ResolvedTransaction, BlockchainError> {
        self.tx_calls.fetch_add(1, Ordering::SeqCst);
        if let Some((ref entered, ref release)) = self.gate {
            entered.notify_one();
            release.notified().await;
        }
        let guard = self.txs.lock().await;
        guard
            .get(txid)
            .cloned()
            .unwrap_or_else(|| Err(BlockchainError::NotFound(txid.to_string())))
    }

    async fn get_outspend(&self, outpoint: &OutPoint) -> Result<OutspendStatus, BlockchainError> {
        if !self.caps.outspend_lookup {
            return Err(BlockchainError::UnsupportedCapability {
                capability: Capability::OutspendLookup,
                detail: "stub unsupported",
            });
        }
        self.outspend_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.outspends.lock().await;
        Ok(guard
            .get(outpoint)
            .cloned()
            .unwrap_or(OutspendStatus::Unspent))
    }

    async fn get_tx_outspends(
        &self,
        txid: &Txid,
        output_scripts: Option<&[ScriptBuf]>,
    ) -> Result<Vec<OutspendStatus>, BlockchainError> {
        if !self.caps.batch_outspend_lookup {
            return Err(BlockchainError::UnsupportedCapability {
                capability: Capability::BatchOutspendLookup,
                detail: "stub unsupported",
            });
        }
        if output_scripts.is_some() {
            self.saw_output_scripts_hint.store(true, Ordering::SeqCst);
        }
        self.outspend_calls.fetch_add(1, Ordering::SeqCst);
        let count = output_scripts.map_or(1, <[ScriptBuf]>::len);
        let guard = self.outspends.lock().await;
        let mut out = Vec::with_capacity(count);
        for v in 0..count {
            let op = OutPoint {
                txid: *txid,
                vout: v as u32,
            };
            out.push(guard.get(&op).cloned().unwrap_or(OutspendStatus::Unspent));
        }
        Ok(out)
    }

    async fn get_tip_height(&self) -> Result<u32, BlockchainError> {
        Ok(self.tip.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------
// 5. CompositeDataSource tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn composite_network_guard_privacy_tier_routing_and_anti_leak() {
    let core_caps = DataSourceCapabilities {
        tx_lookup: true,
        inline_prevouts: true,
        outspend_lookup: false,
        address_history: false,
        mempool_status: true,
        batch_tx_lookup: true,
        batch_outspend_lookup: false,
    };
    let electrum_caps = DataSourceCapabilities {
        tx_lookup: true,
        inline_prevouts: false,
        outspend_lookup: true,
        address_history: true,
        mempool_status: true,
        batch_tx_lookup: true,
        batch_outspend_lookup: true,
    };

    // Network mismatch rejected at construction.
    let bad_core = StubBackend::new(
        "core",
        Network::Bitcoin,
        PrivacyTier::SovereignLocal,
        core_caps,
    );
    let bad_elec = StubBackend::new(
        "electrum",
        Network::Signet,
        PrivacyTier::SovereignLocal,
        electrum_caps,
    );
    assert!(CompositeDataSource::new(bad_core, bad_elec).is_err());

    // Local Core + Public Esplora advertises PublicThirdParty AND never leaks primary Transport errors.
    let core = StubBackend::new(
        "core",
        Network::Bitcoin,
        PrivacyTier::SovereignLocal,
        core_caps,
    );
    let public_sec = StubBackend::new(
        "esplora",
        Network::Bitcoin,
        PrivacyTier::PublicThirdParty,
        electrum_caps,
    );
    let tx_fail_id = Txid::from_byte_array([0xab; 32]);
    core.txs.lock().await.insert(
        tx_fail_id,
        Err(BlockchainError::Transport("local core busy".to_string())),
    );
    let comp_mixed = CompositeDataSource::new(core, public_sec)
        .unwrap()
        .with_fallback_policy(FallbackPolicy::OnTransportErrorSameTier);
    assert_eq!(comp_mixed.privacy_tier(), PrivacyTier::PublicThirdParty);
    assert!(comp_mixed.capabilities().inline_prevouts);
    assert!(comp_mixed.capabilities().outspend_lookup);

    // Must NOT fall back to PublicThirdParty secondary on local Transport failure.
    assert!(matches!(
        comp_mixed.get_resolved_transaction(&tx_fail_id).await,
        Err(BlockchainError::Transport(_))
    ));
    assert_eq!(comp_mixed.secondary().tx_calls.load(Ordering::SeqCst), 0);

    // Local Core + Local Electrum: Core feeds output_scripts hint into Electrum `get_tx_outspends`.
    let core2 = StubBackend::new(
        "core",
        Network::Bitcoin,
        PrivacyTier::SovereignLocal,
        core_caps,
    );
    let elec2 = StubBackend::new(
        "electrum",
        Network::Bitcoin,
        PrivacyTier::SovereignLocal,
        electrum_caps,
    );
    let tx = make_parent_tx(44, &[100_000, 200_000]);
    let txid = tx.compute_txid();
    let rtx = ResolvedTransaction::from_tx_and_prevouts(
        tx,
        vec![None],
        TxStatus::Mempool { first_seen: None },
        Network::Bitcoin,
    );
    core2.txs.lock().await.insert(txid, Ok(rtx));

    let comp_sov = CompositeDataSource::new(core2, elec2).unwrap();
    assert_eq!(comp_sov.privacy_tier(), PrivacyTier::SovereignLocal);
    let outspends = comp_sov.get_tx_outspends(&txid, None).await.unwrap();
    assert_eq!(outspends.len(), 2);
    assert!(
        comp_sov
            .secondary()
            .saw_output_scripts_hint
            .load(Ordering::SeqCst)
    );
}

// ---------------------------------------------------------------------------
// 6. CachingDataSource tests (TTL, LRU, reorg, partial batch, singleflight, cancel)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cache_tiers_unspent_policy_reorg_eviction_and_partial_batch() {
    let caps = DataSourceCapabilities {
        tx_lookup: true,
        inline_prevouts: true,
        outspend_lookup: true,
        address_history: true,
        mempool_status: true,
        batch_tx_lookup: true,
        batch_outspend_lookup: true,
    };
    let stub = StubBackend::new("stub", Network::Bitcoin, PrivacyTier::SovereignLocal, caps);

    let tx_deep = make_parent_tx(1, &[100_000]);
    let tx_incomplete_deep = make_parent_tx(4, &[150_000]);
    let tx_mem = make_parent_tx(2, &[200_000]);
    let tx_shallow = make_parent_tx(3, &[300_000]);
    let id_deep = tx_deep.compute_txid();
    let id_incomplete_deep = tx_incomplete_deep.compute_txid();
    let id_mem = tx_mem.compute_txid();
    let id_shallow = tx_shallow.compute_txid();

    let bh_a = make_block_header(1, 1_720_000_000).block_hash();
    let bh_b = make_block_header(2, 1_720_000_060).block_hash();

    {
        let mut txs = stub.txs.lock().await;
        txs.insert(
            id_deep,
            Ok(ResolvedTransaction::from_tx_and_prevouts(
                tx_deep,
                vec![Some(TxOut {
                    value: Amount::from_sat(101_000),
                    script_pubkey: p2wpkh(1),
                })],
                TxStatus::Confirmed {
                    block_height: 850_000,
                    block_time: 1_720_000_000,
                    confirmations: Some(10),
                    block_hash: Some(bh_a),
                },
                Network::Bitcoin,
            )),
        );
        // Deeply confirmed but missing prevout: must stay in volatile tier (never pinned immutably).
        txs.insert(
            id_incomplete_deep,
            Ok(ResolvedTransaction::from_tx_and_prevouts(
                tx_incomplete_deep,
                vec![None],
                TxStatus::Confirmed {
                    block_height: 850_000,
                    block_time: 1_720_000_000,
                    confirmations: Some(10),
                    block_hash: Some(bh_a),
                },
                Network::Bitcoin,
            )),
        );
        txs.insert(
            id_mem,
            Ok(ResolvedTransaction::from_tx_and_prevouts(
                tx_mem,
                vec![None],
                TxStatus::Mempool { first_seen: None },
                Network::Bitcoin,
            )),
        );
        txs.insert(
            id_shallow,
            Ok(ResolvedTransaction::from_tx_and_prevouts(
                tx_shallow.clone(),
                vec![None],
                TxStatus::Confirmed {
                    block_height: 850_009,
                    block_time: 1_720_000_060,
                    confirmations: Some(2),
                    block_hash: Some(bh_a),
                },
                Network::Bitcoin,
            )),
        );
    }

    let op_unspent = OutPoint {
        txid: id_deep,
        vout: 0,
    };
    let op_spent_deep = OutPoint {
        txid: id_mem,
        vout: 0,
    };
    stub.outspends.lock().await.insert(
        op_spent_deep,
        OutspendStatus::Spent {
            txid: id_shallow,
            vin: 0,
            block_height: Some(850_000),
        },
    );

    let clock = Arc::new(MockClock::new(1_000));
    let cache = CachingDataSource::with_clock(
        stub,
        CacheConfig {
            volatile_tx_ttl: Duration::from_secs(30),
            unspent_ttl: Duration::ZERO,
            tip_height_ttl: Duration::from_secs(10),
            ..CacheConfig::default()
        },
        Arc::clone(&clock) as Arc<dyn Clock>,
    );

    // Prime tip height (850_010) so depth of block 850_000 is >= 6.
    assert_eq!(cache.get_tip_height().await.unwrap(), 850_010);

    // Fetch deep confirmed (complete + incomplete) and mempool txs.
    let _ = cache.get_resolved_transaction(&id_deep).await.unwrap();
    let _ = cache
        .get_resolved_transaction(&id_incomplete_deep)
        .await
        .unwrap();
    let _ = cache.get_resolved_transaction(&id_mem).await.unwrap();
    assert_eq!(cache.inner().tx_calls.load(Ordering::SeqCst), 3);

    // Advance past volatile_tx_ttl (31s): complete deep tx stays immutable hit; incomplete deep
    // tx and mempool tx both expire.
    clock.advance_ms(31_000);
    let _ = cache.get_resolved_transaction(&id_deep).await.unwrap();
    assert_eq!(cache.inner().tx_calls.load(Ordering::SeqCst), 3);
    let _ = cache
        .get_resolved_transaction(&id_incomplete_deep)
        .await
        .unwrap();
    assert_eq!(cache.inner().tx_calls.load(Ordering::SeqCst), 4);
    let _ = cache.get_resolved_transaction(&id_mem).await.unwrap();
    assert_eq!(cache.inner().tx_calls.load(Ordering::SeqCst), 5);

    // Unspent is NOT cached by default (`unspent_ttl = 0s`).
    assert_eq!(
        cache.get_outspend(&op_unspent).await.unwrap(),
        OutspendStatus::Unspent
    );
    assert_eq!(
        cache.get_outspend(&op_unspent).await.unwrap(),
        OutspendStatus::Unspent
    );
    assert_eq!(cache.inner().outspend_calls.load(Ordering::SeqCst), 2);

    // Deeply confirmed Spent IS cached in the immutable tier (survives past TTL).
    let _ = cache.get_outspend(&op_spent_deep).await.unwrap();
    clock.advance_ms(60_000);
    let _ = cache.get_outspend(&op_spent_deep).await.unwrap();
    assert_eq!(cache.inner().outspend_calls.load(Ordering::SeqCst), 3);

    // Partial-hit batch: `id_deep` hits cache, only `id_shallow` misses; order preserved.
    let before_calls = cache.inner().tx_calls.load(Ordering::SeqCst);
    let batch = cache
        .get_resolved_transactions_batch(&[id_deep, id_shallow, id_deep])
        .await;
    assert_eq!(batch.len(), 3);
    assert_eq!(batch[0].0, id_deep);
    assert_eq!(batch[1].0, id_shallow);
    assert_eq!(batch[2].0, id_deep);
    assert_eq!(
        cache.inner().tx_calls.load(Ordering::SeqCst),
        before_calls + 1
    );

    // Reorg invalidation via conflicting block_hash at height 850_009 flushes volatile tier.
    let id_reorg_trigger = make_parent_tx(9, &[90_000]).compute_txid();
    {
        let mut txs = cache.inner().txs.lock().await;
        txs.insert(
            id_reorg_trigger,
            Ok(ResolvedTransaction::from_tx_and_prevouts(
                make_parent_tx(9, &[90_000]),
                vec![None],
                TxStatus::Confirmed {
                    block_height: 850_009,
                    block_time: 1_720_000_120,
                    confirmations: Some(1),
                    block_hash: Some(bh_b), // conflicts with bh_a at height 850_009
                },
                Network::Bitcoin,
            )),
        );
        // On the reorged chain, `id_shallow` is now back in the mempool.
        txs.insert(
            id_shallow,
            Ok(ResolvedTransaction::from_tx_and_prevouts(
                tx_shallow,
                vec![None],
                TxStatus::Mempool { first_seen: None },
                Network::Bitcoin,
            )),
        );
    }
    let _ = cache
        .get_resolved_transaction(&id_reorg_trigger)
        .await
        .unwrap();
    assert_eq!(cache.stats().await.reorg_invalidations, 1);

    // Shallow tx was flushed by the reorg; fetching it now must miss and observe its new Mempool status.
    let calls_before_shallow = cache.inner().tx_calls.load(Ordering::SeqCst);
    let refreshed_shallow = cache.get_resolved_transaction(&id_shallow).await.unwrap();
    assert!(matches!(refreshed_shallow.status, TxStatus::Mempool { .. }));
    assert_eq!(
        cache.inner().tx_calls.load(Ordering::SeqCst),
        calls_before_shallow + 1
    );
    // Deep immutable tx survived the volatile reorg flush.
    let calls_before_deep = cache.inner().tx_calls.load(Ordering::SeqCst);
    let _ = cache.get_resolved_transaction(&id_deep).await.unwrap();
    assert_eq!(
        cache.inner().tx_calls.load(Ordering::SeqCst),
        calls_before_deep
    );

    // `get_tx_outspends` populates per-outpoint cache entries so follow-up `get_outspend` hits cache.
    let calls_before_tx_out = cache.inner().outspend_calls.load(Ordering::SeqCst);
    let _ = cache.get_tx_outspends(&id_mem, None).await.unwrap();
    assert_eq!(
        cache.inner().outspend_calls.load(Ordering::SeqCst),
        calls_before_tx_out + 1
    );
    let cached_spent = cache.get_outspend(&op_spent_deep).await.unwrap();
    assert!(matches!(cached_spent, OutspendStatus::Spent { .. }));
    assert_eq!(
        cache.inner().outspend_calls.load(Ordering::SeqCst),
        calls_before_tx_out + 1
    );

    // Tip regression below clamped post-reorg tip (850_008) also triggers invalidation.
    clock.advance_ms(20_000);
    cache.inner().tip.store(850_007, Ordering::SeqCst);
    assert_eq!(cache.get_tip_height().await.unwrap(), 850_007);
    assert_eq!(cache.stats().await.reorg_invalidations, 2);
}

#[tokio::test]
async fn cache_lru_eviction_singleflight_and_leader_cancellation() {
    let caps = DataSourceCapabilities {
        tx_lookup: true,
        ..DataSourceCapabilities::default()
    };

    // 1. Byte-budget LRU eviction test.
    let stub_lru = StubBackend::new("lru", Network::Bitcoin, PrivacyTier::SovereignLocal, caps);
    let mut ids = Vec::new();
    for i in 1u8..=8 {
        let tx = make_parent_tx(i, &[100_000 + u64::from(i)]);
        let txid = tx.compute_txid();
        ids.push(txid);
        stub_lru.txs.lock().await.insert(
            txid,
            Ok(ResolvedTransaction::from_tx_and_prevouts(
                tx,
                vec![None],
                TxStatus::Confirmed {
                    block_height: 800_000,
                    block_time: 1_700_000_000,
                    confirmations: Some(100),
                    block_hash: None,
                },
                Network::Bitcoin,
            )),
        );
    }
    let small_cache = CachingDataSource::with_config(
        stub_lru,
        CacheConfig {
            max_bytes: 2_200, // fits ~4 entries; inserting 8 forces LRU evictions
            ..CacheConfig::default()
        },
    );
    for id in &ids {
        let _ = small_cache.get_resolved_transaction(id).await.unwrap();
    }
    let st = small_cache.stats().await;
    assert!(st.evictions > 0);
    assert!(st.estimated_bytes <= 2_200);

    // 2. Singleflight coalescing: 10 concurrent identical misses trigger 1 inner call.
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let mut stub_sf = StubBackend::new("sf", Network::Bitcoin, PrivacyTier::SovereignLocal, caps);
    stub_sf.gate = Some((Arc::clone(&entered), Arc::clone(&release)));
    let tx_sf = make_parent_tx(55, &[555_000]);
    let txid_sf = tx_sf.compute_txid();
    stub_sf.txs.lock().await.insert(
        txid_sf,
        Ok(ResolvedTransaction::from_tx_and_prevouts(
            tx_sf,
            vec![None],
            TxStatus::Confirmed {
                block_height: 810_000,
                block_time: 1_710_000_000,
                confirmations: Some(20),
                block_hash: None,
            },
            Network::Bitcoin,
        )),
    );
    let sf_cache = Arc::new(CachingDataSource::new(stub_sf));

    let mut handles = Vec::new();
    for _ in 0..10 {
        let c = Arc::clone(&sf_cache);
        handles.push(tokio::spawn(async move {
            c.get_resolved_transaction(&txid_sf).await.unwrap()
        }));
    }
    entered.notified().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    release.notify_waiters();

    for h in handles {
        assert_eq!(h.await.unwrap().txid, txid_sf);
    }
    assert_eq!(sf_cache.inner().tx_calls.load(Ordering::SeqCst), 1);
    assert_eq!(sf_cache.stats().await.coalesced, 9);

    // 3. Leader cancellation safety: aborting leader wakes follower cleanly without deadlock.
    let entered2 = Arc::new(Notify::new());
    let release2 = Arc::new(Notify::new());
    let mut stub_cancel = StubBackend::new(
        "cancel",
        Network::Bitcoin,
        PrivacyTier::SovereignLocal,
        caps,
    );
    stub_cancel.gate = Some((Arc::clone(&entered2), Arc::clone(&release2)));
    let tx_c = make_parent_tx(66, &[666_000]);
    let txid_c = tx_c.compute_txid();
    stub_cancel.txs.lock().await.insert(
        txid_c,
        Ok(ResolvedTransaction::from_tx_and_prevouts(
            tx_c,
            vec![None],
            TxStatus::Mempool { first_seen: None },
            Network::Bitcoin,
        )),
    );
    let cancel_cache = Arc::new(CachingDataSource::new(stub_cancel));

    let c1 = Arc::clone(&cancel_cache);
    let leader = tokio::spawn(async move { c1.get_resolved_transaction(&txid_c).await });
    entered2.notified().await;

    let c2 = Arc::clone(&cancel_cache);
    let follower = tokio::spawn(async move { c2.get_resolved_transaction(&txid_c).await });
    tokio::time::sleep(Duration::from_millis(15)).await;

    // Abort the leader mid-flight; follower must recover, become leader, and finish once released.
    leader.abort();
    entered2.notified().await;
    release2.notify_waiters();

    let res = tokio::time::timeout(Duration::from_secs(2), follower)
        .await
        .expect("follower must not deadlock after leader cancellation")
        .unwrap()
        .unwrap();
    assert_eq!(res.txid, txid_c);
}

fn hex_bytes(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
