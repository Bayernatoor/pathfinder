use bitcoin::{OutPoint, Txid};
use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use crate::blockchain::BlockchainDataSource;
use crate::blockchain::cache::CachingDataSource;
use crate::blockchain::esplora::EsploraClient;
use crate::tracer::error::TracerError;
use crate::tracer::types::{Terminal, TerminalReason, TraceResult, TransactionNode};

pub async fn tracing_engine(txid: Txid, max_depth: usize) -> Result<TraceResult, TracerError> {
    let esplora_client = EsploraClient::new("https://mempool.space/api".to_string());
    let cache = CachingDataSource::new(esplora_client, Duration::from_secs(300));
    let mut trace_map: HashMap<Txid, TransactionNode> = HashMap::new();
    let TraceResult {
        root,
        graph: mut trace_map,
        mut terminals,
        stats,
    };

    // need to make a queue;
    let mut queue: VecDeque<Txid> = VecDeque::new();
    queue.push_back(txid);

    while !queue.is_empty() {
        let result = cache.get_transaction(queue.pop_front().unwrap());
        println!("result is {:?}", result.await);
        // get TXIDs from outpoints of previous transaction
        // add outpoint's spending txid to the queue if spent
        //     for output in result.transaction {
        //         let outpoint = OutPoint { output.txid, output.vout }  ;
        //         let txid =  cache.get_spending_transaction(outpoint);
        //         if let some(txid) = txid {
        //             Some(txid) = queue.push_back(txid);
        //             None = txid terminal point reached
        //     }
        // }
    }

    todo!()
}
