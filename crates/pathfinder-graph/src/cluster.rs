//! Heuristic-gated multi-transaction script clustering (deterministic Union-Find).
//!
//! Enforces strict CIOH-breaker isolation: inputs of any transaction flagged as
//! CoinJoin, Stonewall, Payjoin candidate, or `SIGHASH_ANYONECANPAY` are never
//! merged into a shared cluster, even when per-node audits are disabled.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Address, Network, OutPoint, ScriptBuf, Txid};
use pathfinder_core::{Confidence, LabelProvider, ResolvedTransaction, ScriptClass};
use serde::{Deserialize, Serialize};

use crate::model::{ClusterMode, GraphEdge, GraphNode};

/// Explicit, auditable rule explaining why scripts were linked into a [`Cluster`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ClusterMergeReason {
    /// Two or more inputs were co-spent in a transaction where CIOH was not broken.
    CommonInputOwnership,
    /// Exact `scriptPubKey` reuse observed across two or more distinct UTXOs (`OutPoint`s).
    AddressReuse,
    /// Unambiguous `High` or `Deterministic` change output merged under
    /// [`ClusterMode::CiohAndHighConfidenceChange`].
    HighConfidenceChange,
}

/// Auditable per-transaction evidence justifying a cluster merge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClusterMergeEvidence {
    /// Transaction that produced this cluster link.
    pub txid: Txid,
    /// Specific rule that triggered the link.
    pub reason: ClusterMergeReason,
}

/// Deterministic connected component of spendable `scriptPubKey`s linked on chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cluster {
    /// Permutation-invariant cluster index (`0..k`, sorted by lexicographically smallest script).
    pub cluster_id: usize,
    /// Distinct spendable `scriptPubKey`s in this cluster (sorted deterministically).
    pub scripts: Vec<ScriptBuf>,
    /// Distinct transactions in the graph touching this cluster (sorted deterministically).
    pub txids: Vec<Txid>,
    /// Auditable evidence records explaining every merge inside this cluster.
    pub merge_evidence: Vec<ClusterMergeEvidence>,
    /// Distinct local labels associated with scripts or transactions in this cluster
    /// (resolved strictly locally via [`LabelProvider`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_labels: Vec<String>,
}

/// Build deterministic script clusters across a traced graph.
#[must_use]
pub fn build_clusters(
    nodes: &BTreeMap<Txid, GraphNode>,
    edges: &[GraphEdge],
    mode: ClusterMode,
    labels: Option<&dyn LabelProvider>,
) -> Vec<Cluster> {
    // Index every distinct payment-like scriptPubKey deterministically.
    // Track distinct OutPoints (not Txids) per script so a normal single-use UTXO
    // created by TxA:0 and spent by TxB:0 counts as 1 OutPoint, never false AddressReuse.
    let mut script_to_id: BTreeMap<ScriptBuf, usize> = BTreeMap::new();
    let mut id_to_script: Vec<ScriptBuf> = Vec::new();
    let mut script_outpoints: BTreeMap<usize, BTreeSet<OutPoint>> = BTreeMap::new();
    let mut script_txs: BTreeMap<usize, BTreeSet<Txid>> = BTreeMap::new();
    let mut network_opt: Option<Network> = None;

    let mut intern =
        |script: &ScriptBuf, outpoint: OutPoint, touching_txid: Txid| -> Option<usize> {
            let sc = ScriptClass::classify(script.as_script());
            if !sc.is_payment_like() || script.is_empty() {
                return None;
            }
            let id = if let Some(&existing) = script_to_id.get(script) {
                existing
            } else {
                let next_id = id_to_script.len();
                script_to_id.insert(script.clone(), next_id);
                id_to_script.push(script.clone());
                next_id
            };
            if !outpoint.is_null() {
                script_outpoints.entry(id).or_default().insert(outpoint);
            }
            script_txs.entry(id).or_default().insert(touching_txid);
            Some(id)
        };

    for (&txid, node) in nodes {
        if network_opt.is_none() {
            network_opt = Some(node.tx.network);
        }
        for input in &node.tx.inputs {
            if let Some(prevout) = input.prevout.as_ref() {
                let _ = intern(&prevout.script_pubkey, input.outpoint, txid);
            }
        }
        for (vout_idx, output) in node.tx.tx.output.iter().enumerate() {
            let vout = u32::try_from(vout_idx).unwrap_or(u32::MAX);
            let _ = intern(&output.script_pubkey, OutPoint { txid, vout }, txid);
        }
    }
    for edge in edges {
        let _ = intern(&edge.script_pubkey, edge.outpoint, edge.outpoint.txid);
        let _ = intern(&edge.script_pubkey, edge.outpoint, edge.spending_txid);
    }

    if id_to_script.is_empty() {
        return Vec::new();
    }

    let mut uf = UnionFind::new(id_to_script.len());
    let mut raw_evidence: Vec<(usize, ClusterMergeEvidence)> = Vec::new();

    // True address reuse: a spendable scriptPubKey appears on >= 2 distinct OutPoints
    // (catches cross-tx reuse, duplicate outputs in one tx, and input-to-output reuse).
    for (&sid, outpoints) in &script_outpoints {
        if outpoints.len() >= 2 {
            let mut reuse_txids: BTreeSet<Txid> = BTreeSet::new();
            for op in outpoints {
                reuse_txids.insert(op.txid);
            }
            if let Some(touching) = script_txs.get(&sid) {
                // Include spending txs present in the graph that touch the reused script.
                for &txid in touching {
                    if nodes.contains_key(&txid) {
                        reuse_txids.insert(txid);
                    }
                }
            }
            for txid in reuse_txids {
                raw_evidence.push((
                    sid,
                    ClusterMergeEvidence {
                        txid,
                        reason: ClusterMergeReason::AddressReuse,
                    },
                ));
            }
        }
    }

    for (&txid, node) in nodes {
        if node.tx.is_coinbase() {
            continue;
        }

        // Strict CIOH-breaker gate: never merge inputs of CoinJoin, Stonewall, Payjoin,
        // or SIGHASH_ANYONECANPAY transactions, even when per-node audits are disabled.
        let cioh_broken = is_cioh_broken(node);
        if cioh_broken {
            continue;
        }

        let input_id_set: BTreeSet<usize> = node
            .tx
            .inputs
            .iter()
            .filter_map(|inp| inp.prevout.as_ref())
            .filter_map(|p| script_to_id.get(&p.script_pubkey).copied())
            .collect();

        // Common-Input-Ownership Heuristic across distinct input scripts.
        let distinct_inputs: Vec<usize> = input_id_set.into_iter().collect();
        if let Some(&first) = distinct_inputs.first() {
            if distinct_inputs.len() >= 2 {
                for &other in &distinct_inputs[1..] {
                    uf.union(first, other);
                }
                raw_evidence.push((
                    first,
                    ClusterMergeEvidence {
                        txid,
                        reason: ClusterMergeReason::CommonInputOwnership,
                    },
                ));
            }

            // Optional high-confidence change clustering (only under explicit opt-in mode).
            if mode == ClusterMode::CiohAndHighConfidenceChange
                && let Some(audit) = node.audit.as_ref()
                && !audit.change_analysis.has_conflicting_signals
                && let Some(top) = audit.change_analysis.candidates.first()
                && matches!(top.confidence, Confidence::Deterministic | Confidence::High)
                && let Some(out) = node.tx.tx.output.get(top.output_index)
                && let Some(&out_id) = script_to_id.get(&out.script_pubkey)
                && out_id != first
            {
                uf.union(first, out_id);
                raw_evidence.push((
                    first,
                    ClusterMergeEvidence {
                        txid,
                        reason: ClusterMergeReason::HighConfidenceChange,
                    },
                ));
            }
        }
    }

    // Group scripts, txs, and merge evidence by final Union-Find root.
    let mut members_by_root: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for id in 0..id_to_script.len() {
        let root = uf.find(id);
        members_by_root.entry(root).or_default().push(id);
    }

    let mut evidence_by_root: BTreeMap<usize, BTreeSet<ClusterMergeEvidence>> = BTreeMap::new();
    for (sid, ev) in raw_evidence {
        let root = uf.find(sid);
        evidence_by_root.entry(root).or_default().insert(ev);
    }

    let mut clusters: Vec<Cluster> = Vec::new();
    for (root, member_ids) in members_by_root {
        let ev_set = evidence_by_root.remove(&root).unwrap_or_default();
        // Omit unlinked single-script, single-UTXO noise.
        if member_ids.len() < 2 && ev_set.is_empty() {
            continue;
        }

        let mut scripts: Vec<ScriptBuf> = member_ids
            .iter()
            .filter_map(|&id| id_to_script.get(id).cloned())
            .collect();
        scripts.sort();
        scripts.dedup();

        let mut tx_set: BTreeSet<Txid> = BTreeSet::new();
        for &id in &member_ids {
            if let Some(txs) = script_txs.get(&id) {
                tx_set.extend(txs.iter().copied());
            }
        }

        let mut label_set: BTreeSet<String> = BTreeSet::new();
        if let Some(lp) = labels {
            if let Some(network) = network_opt {
                for script in &scripts {
                    if let Ok(addr) = Address::from_script(script.as_script(), network) {
                        let addr_str = addr.to_string();
                        if let Some(lbl) = lp.label_for_address(&addr_str)
                            && !lbl.trim().is_empty()
                        {
                            label_set.insert(lbl.to_string());
                        }
                    }
                }
            }
            for &txid in &tx_set {
                if let Some(lbl) = lp.label_for_tx(&txid)
                    && !lbl.trim().is_empty()
                {
                    label_set.insert(lbl.to_string());
                }
            }
        }

        clusters.push(Cluster {
            cluster_id: 0,
            scripts,
            txids: tx_set.into_iter().collect(),
            merge_evidence: ev_set.into_iter().collect(),
            local_labels: label_set.into_iter().collect(),
        });
    }

    // Deterministic permutation-invariant ordering by lexicographically smallest script.
    clusters.sort_by(|a, b| a.scripts.first().cmp(&b.scripts.first()));
    for (idx, cluster) in clusters.iter_mut().enumerate() {
        cluster.cluster_id = idx;
    }

    clusters
}

/// Return the [`Cluster::cluster_id`] containing `script`, if any.
#[must_use]
pub fn cluster_id_for_script(clusters: &[Cluster], script: &ScriptBuf) -> Option<usize> {
    clusters
        .iter()
        .find(|c| c.scripts.binary_search(script).is_ok())
        .map(|c| c.cluster_id)
}

fn is_cioh_broken(node: &GraphNode) -> bool {
    if node.is_coinjoin_barrier {
        return true;
    }
    if let Some(audit) = node.audit.as_ref() {
        return audit.change_analysis.cioh_broken_or_uncertain;
    }
    is_cioh_broken_lightweight(&node.tx)
}

/// Lightweight CIOH-breaker fallback used when `TraceConfig::audit_nodes == false`.
///
/// Guards against Equal-Output CoinJoins, Stonewall / 2x2 equal-output patterns,
/// and cryptographic `SIGHASH_ANYONECANPAY` signatures even without running full audits.
fn is_cioh_broken_lightweight(tx: &ResolvedTransaction) -> bool {
    if tx.is_coinbase() || tx.tx.input.len() < 2 {
        return false;
    }

    // Check for SIGHASH_ANYONECANPAY (0x80 bit) on witness signatures.
    for (idx, txin) in tx.tx.input.iter().enumerate() {
        let sc = tx.inputs.get(idx).and_then(|i| i.script_class());
        if sc == Some(ScriptClass::P2tr) {
            // Taproot key-path: 65-byte witness item carries explicit sighash byte at index 64.
            if txin.witness.len() == 1
                && let Some(sig) = txin.witness.nth(0)
                && sig.len() == 65
                && (sig[64] & 0x80) != 0
            {
                return true;
            }
        } else if let Some(sig) = txin.witness.nth(0)
            && (68..=73).contains(&sig.len())
            && sig[0] == 0x30
            && (sig[sig.len() - 1] & 0x80) != 0
        {
            return true;
        }
    }

    // Equal-output CoinJoin (>= 3 equal payment outputs) or Stonewall/2x2 equal-output mix
    // (2 equal payment outputs with <= 4 total payment outputs).
    let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
    let mut total_payment_outputs = 0usize;
    for out in &tx.tx.output {
        let sc = ScriptClass::classify(out.script_pubkey.as_script());
        let sat = out.value.to_sat();
        if sc.is_payment_like() && sat > 0 {
            total_payment_outputs += 1;
            *counts.entry(sat).or_insert(0) += 1;
        }
    }
    let max_equal = counts.values().copied().max().unwrap_or(0);
    if max_equal >= 3 {
        return true;
    }
    max_equal == 2 && (2..=4).contains(&total_payment_outputs)
}

struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while let Some(&p) = self.parent.get(x) {
            if p == x {
                return x;
            }
            if let Some(&gp) = self.parent.get(p)
                && let Some(slot) = self.parent.get_mut(x)
            {
                *slot = gp;
            }
            x = p;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra == rb {
            return;
        }
        let (lo, hi) = if ra < rb { (ra, rb) } else { (rb, ra) };
        if let Some(slot) = self.parent.get_mut(hi) {
            *slot = lo;
        }
    }
}
