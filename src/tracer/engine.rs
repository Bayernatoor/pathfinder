use bitcoin::Txid;
use std::time::Duration;

use crate::blockchain::cache::CachingDataSource;
use crate::blockchain::esplora::EsploraClient;
use crate::tracer::error::TracerError;
use crate::tracer::types::{Terminal, TerminalReason, TraceResult, TransactionNode};

pub async fn tracing_engine(txid: Txid, max_depth: usize) -> Result<TraceResult, TracerError> {
    let esplora_client = EsploraClient::new("https://mempool.space/api".to_string());
    let cache = CachingDataSource::new(esplora_client, Duration::from_secs(300));

    todo!()
}
