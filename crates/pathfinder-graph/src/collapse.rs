//! Post-trace peel-chain collapse and UI-ready [`CollapsedGraph`] projection.
//!
//! Keeps the underlying [`TraceGraph`] lossless while summarizing long linear
//! change-peeling chains into single collapsible super-nodes.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::{Address, OutPoint, Txid};
use pathfinder_core::{LabelProvider, ScriptClass};
use serde::{Deserialize, Serialize};

use crate::cluster::{Cluster, cluster_id_for_script};
use crate::model::{EdgeLinkability, GraphEdge, GraphNode, NodeRole, TraceGraph};

/// Side payment output peeled off during a linear peel chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeeledOutput {
    /// Transaction that created the peeled payment output.
    pub txid: Txid,
    /// Output index (`vout`).
    pub vout: u32,
    /// Output value in satoshis.
    pub value_sats: u64,
    /// Classified output script type.
    pub script_class: ScriptClass,
    /// Optional strictly local label for this peeled output or address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_label: Option<String>,
}

/// Maximal linear peel chain of `>= min_peel_chain_len` consecutive transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeelChainGroup {
    /// Deterministic group identifier (`0..k`, sorted by upstream starting `txid`).
    pub group_id: usize,
    /// Ordered transactions from upstream entry to downstream exit.
    pub txids: Vec<Txid>,
    /// Continuing change outpoints linking `txids[i] -> txids[i + 1]`.
    pub continuing_edges: Vec<OutPoint>,
    /// Side payment outputs peeled off along the chain.
    pub peeled_outputs: Vec<PeeledOutput>,
    /// Total satoshis entering `txids[0]` (resolved input sum, or output sum if unresolved).
    pub start_value_sats: u64,
    /// Remaining value leaving the chain at `txids.last()` (never double-counted in `total_peeled_sats`).
    pub end_value_sats: u64,
    /// Sum of satoshis across all [`Self::peeled_outputs`].
    pub total_peeled_sats: u64,
    /// Sum of implied miner fees across every transaction in the chain (saturating).
    pub total_fees_sats: u64,
}

/// Vertex in a UI-ready [`CollapsedGraph`] view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CollapsedNode {
    /// Regular uncollapsed transaction vertex.
    Tx {
        /// Stable node identifier (full `txid` string).
        id: String,
        /// Transaction ID.
        txid: Txid,
        /// Minimum hop distance from the trace seed.
        depth: usize,
        /// Positional role relative to the seed.
        role: NodeRole,
        /// Whether this transaction hit `max_hub_fanout`.
        is_hub: bool,
        /// Whether this transaction acted as a CoinJoin expansion barrier.
        is_coinjoin_barrier: bool,
        /// Optional strictly local label.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_label: Option<String>,
    },
    /// Collapsed super-node representing an entire [`PeelChainGroup`].
    PeelChain {
        /// Stable super-node identifier (`"peel_chain_<group_id>"`).
        id: String,
        /// Underlying peel-chain summary.
        group: PeelChainGroup,
    },
}

impl CollapsedNode {
    /// Return the stable node identifier string used by [`CollapsedEdge`].
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Tx { id, .. } | Self::PeelChain { id, .. } => id.as_str(),
        }
    }
}

/// Directed edge in a [`CollapsedGraph`] view (internal peel-chain edges are omitted).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollapsedEdge {
    /// Source node ID (`txid` or `"peel_chain_<id>"`).
    pub from_id: String,
    /// Target node ID (`txid` or `"peel_chain_<id>"`).
    pub to_id: String,
    /// Underlying UTXO outpoint.
    pub outpoint: OutPoint,
    /// Value in satoshis.
    pub value_sats: u64,
    /// Linkability classification of the edge.
    pub linkability: EdgeLinkability,
    /// Whether the funding transaction identified this outpoint as a change candidate.
    pub is_change_candidate: bool,
}

/// UI-ready collapsed projection of a [`TraceGraph`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CollapsedGraph {
    /// Uncollapsed transaction vertices plus peel-chain super-nodes.
    pub nodes: Vec<CollapsedNode>,
    /// Directed edges connecting collapsed/uncollapsed vertices (no self-loops inside a chain).
    pub edges: Vec<CollapsedEdge>,
    /// Detected peel-chain groups mirrored for quick inspection.
    pub peel_chains: Vec<PeelChainGroup>,
}

/// Detect maximal linear peel chains across a traced graph.
#[must_use]
pub fn detect_peel_chains(
    seed_txid: Txid,
    nodes: &BTreeMap<Txid, GraphNode>,
    edges: &[GraphEdge],
    clusters: &[Cluster],
    min_len: usize,
    labels: Option<&dyn LabelProvider>,
) -> Vec<PeelChainGroup> {
    if min_len < 2 || nodes.len() < min_len {
        return Vec::new();
    }

    let eligible: BTreeSet<Txid> = nodes
        .iter()
        .filter(|&(&txid, node)| is_peel_chain_candidate(txid, seed_txid, node, clusters))
        .map(|(&txid, _)| txid)
        .collect();

    if eligible.len() < min_len {
        return Vec::new();
    }

    let mut outgoing_all: BTreeMap<Txid, Vec<&GraphEdge>> = BTreeMap::new();
    let mut incoming_all: BTreeMap<Txid, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in edges {
        outgoing_all
            .entry(edge.outpoint.txid)
            .or_default()
            .push(edge);
        incoming_all
            .entry(edge.spending_txid)
            .or_default()
            .push(edge);
    }

    // Build deterministic 1-to-1 successor map among eligible peel-chain candidates.
    let mut next_edge: BTreeMap<Txid, &GraphEdge> = BTreeMap::new();
    let mut prev_count: BTreeMap<Txid, usize> = BTreeMap::new();

    for &txid in &eligible {
        let Some(outs) = outgoing_all.get(&txid) else {
            continue;
        };
        let eligible_outs: Vec<&GraphEdge> = outs
            .iter()
            .copied()
            .filter(|e| eligible.contains(&e.spending_txid) && e.spending_txid != txid)
            .collect();

        // Select the unique continuing change edge:
        // 1) If an unambiguous change-candidate edge points into another eligible node, pick it
        //    (provided there is only one such candidate edge).
        // 2) Otherwise, if exactly one traced outgoing edge exists from `txid` total and it
        //    points into an eligible node, pick it.
        let change_outs: Vec<&GraphEdge> = eligible_outs
            .iter()
            .copied()
            .filter(|e| e.is_change_candidate)
            .collect();

        let chosen = if change_outs.len() == 1 {
            Some(change_outs[0])
        } else if outs.len() == 1 && eligible_outs.len() == 1 {
            Some(eligible_outs[0])
        } else {
            None
        };

        if let Some(edge) = chosen {
            // Require the target to have strictly 1 incoming traced edge overall (no external
            // mid-chain merges/injections) so value conservation stays exact across the chain.
            let target_total_in = incoming_all.get(&edge.spending_txid).map_or(0, Vec::len);
            if target_total_in == 1 {
                next_edge.insert(txid, edge);
                *prev_count.entry(edge.spending_txid).or_insert(0) += 1;
            }
        }
    }

    // Walk maximal chains starting from heads with prev_count == 0.
    let mut visited: BTreeSet<Txid> = BTreeSet::new();
    let mut groups: Vec<PeelChainGroup> = Vec::new();

    for &start in &eligible {
        if prev_count.get(&start).copied().unwrap_or(0) != 0 || visited.contains(&start) {
            continue;
        }
        let mut chain_txids: Vec<Txid> = vec![start];
        let mut chain_edges: Vec<OutPoint> = Vec::new();
        visited.insert(start);

        let mut cur = start;
        while let Some(&edge) = next_edge.get(&cur) {
            let nxt = edge.spending_txid;
            if !visited.insert(nxt) {
                break;
            }
            chain_edges.push(edge.outpoint);
            chain_txids.push(nxt);
            cur = nxt;
        }

        if chain_txids.len() >= min_len {
            groups.push(build_peel_chain_group(
                chain_txids,
                chain_edges,
                nodes,
                &outgoing_all,
                labels,
            ));
        }
    }

    groups.sort_by(|a, b| a.txids.first().cmp(&b.txids.first()));
    for (idx, g) in groups.iter_mut().enumerate() {
        g.group_id = idx;
    }

    groups
}

/// Project a lossless [`TraceGraph`] into a UI-ready [`CollapsedGraph`] using its detected peel chains.
#[must_use]
pub fn build_collapsed_graph(graph: &TraceGraph) -> CollapsedGraph {
    let mut tx_to_group: BTreeMap<Txid, usize> = BTreeMap::new();
    for group in &graph.peel_chains {
        for &txid in &group.txids {
            tx_to_group.insert(txid, group.group_id);
        }
    }

    let mut collapsed_nodes: Vec<CollapsedNode> = Vec::new();
    for (&txid, node) in &graph.nodes {
        if tx_to_group.contains_key(&txid) {
            continue;
        }
        collapsed_nodes.push(CollapsedNode::Tx {
            id: txid.to_string(),
            txid,
            depth: node.depth,
            role: node.role,
            is_hub: node.is_hub,
            is_coinjoin_barrier: node.is_coinjoin_barrier,
            local_label: node.local_label.clone(),
        });
    }

    for group in &graph.peel_chains {
        collapsed_nodes.push(CollapsedNode::PeelChain {
            id: format!("peel_chain_{}", group.group_id),
            group: group.clone(),
        });
    }

    let mut collapsed_edges: Vec<CollapsedEdge> = Vec::new();
    for edge in &graph.edges {
        let from_id = tx_to_group.get(&edge.outpoint.txid).map_or_else(
            || edge.outpoint.txid.to_string(),
            |g| format!("peel_chain_{g}"),
        );
        let to_id = tx_to_group.get(&edge.spending_txid).map_or_else(
            || edge.spending_txid.to_string(),
            |g| format!("peel_chain_{g}"),
        );

        // Omit internal edges connecting members of the same collapsed peel chain.
        if from_id == to_id {
            continue;
        }

        collapsed_edges.push(CollapsedEdge {
            from_id,
            to_id,
            outpoint: edge.outpoint,
            value_sats: edge.value_sats,
            linkability: edge.backward_linkability,
            is_change_candidate: edge.is_change_candidate,
        });
    }

    CollapsedGraph {
        nodes: collapsed_nodes,
        edges: collapsed_edges,
        peel_chains: graph.peel_chains.clone(),
    }
}

fn is_peel_chain_candidate(
    txid: Txid,
    seed_txid: Txid,
    node: &GraphNode,
    clusters: &[Cluster],
) -> bool {
    // Always preserve the seed transaction as an explicit visible node.
    if txid == seed_txid || node.tx.is_coinbase() || node.is_hub || node.is_coinjoin_barrier {
        return false;
    }
    if node
        .audit
        .as_ref()
        .is_some_and(|a| a.change_analysis.cioh_broken_or_uncertain)
    {
        return false;
    }

    // Must have 1 input, or 2 inputs belonging to the same non-broken cluster.
    let input_ok = match node.tx.tx.input.len() {
        1 => true,
        2 => {
            let s0 = node.tx.inputs.first().and_then(|i| i.prevout.as_ref());
            let s1 = node.tx.inputs.get(1).and_then(|i| i.prevout.as_ref());
            match (s0, s1) {
                (Some(p0), Some(p1)) => {
                    p0.script_pubkey == p1.script_pubkey
                        || cluster_id_for_script(clusters, &p0.script_pubkey)
                            .zip(cluster_id_for_script(clusters, &p1.script_pubkey))
                            .is_some_and(|(c0, c1)| c0 == c1)
                }
                _ => false,
            }
        }
        _ => false,
    };
    if !input_ok {
        return false;
    }

    // Exactly 2 positive payment-like outputs (one peeled payment + one continuing change).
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

    payment_outputs == 2
}

fn build_peel_chain_group(
    txids: Vec<Txid>,
    continuing_edges: Vec<OutPoint>,
    nodes: &BTreeMap<Txid, GraphNode>,
    outgoing_all: &BTreeMap<Txid, Vec<&GraphEdge>>,
    labels: Option<&dyn LabelProvider>,
) -> PeelChainGroup {
    let continuing_set: BTreeSet<OutPoint> = continuing_edges.iter().copied().collect();
    let mut peeled_outputs: Vec<PeeledOutput> = Vec::new();
    let mut total_peeled_sats: u64 = 0;
    let mut total_fees_sats: u64 = 0;

    let start_value_sats = txids
        .first()
        .and_then(|txid| nodes.get(txid))
        .and_then(|n| n.tx.total_input_sats().or_else(|| n.tx.total_output_sats()))
        .unwrap_or(0);

    let last_txid = txids.last().copied();
    let mut end_value_sats: u64 = 0;

    for &txid in &txids {
        let Some(node) = nodes.get(&txid) else {
            continue;
        };
        if let Some(fee) = node.tx.fee_sats() {
            total_fees_sats = total_fees_sats.saturating_add(fee);
        }

        let is_last = last_txid == Some(txid);

        // On the final transaction in the chain, prefer a unique traced exit edge to a
        // downstream uncollapsed node, falling back to an unambiguous change candidate.
        let last_continuing_vout = if is_last {
            let traced_exit_vouts: BTreeSet<usize> = outgoing_all
                .get(&txid)
                .into_iter()
                .flatten()
                .filter_map(|e| usize::try_from(e.outpoint.vout).ok())
                .collect();
            if traced_exit_vouts.len() == 1 {
                traced_exit_vouts.into_iter().next()
            } else {
                node.audit
                    .as_ref()
                    .filter(|a| {
                        !a.change_analysis.has_conflicting_signals
                            && !a.change_analysis.cioh_broken_or_uncertain
                    })
                    .and_then(|a| a.change_analysis.candidates.first())
                    .map(|c| c.output_index)
            }
        } else {
            None
        };

        // When the final transaction has neither a unique traced exit edge nor an unambiguous
        // change output, keep all of its remaining value in `end_value_sats` rather than
        // double-counting both outputs in `peeled_outputs` and `end_value_sats`.
        if is_last && last_continuing_vout.is_none() {
            end_value_sats = node.tx.total_output_sats().unwrap_or(0);
            continue;
        }

        for (vout_idx, out) in node.tx.tx.output.iter().enumerate() {
            let sc = ScriptClass::classify(out.script_pubkey.as_script());
            let val = out.value.to_sat();
            if !sc.is_payment_like() || val == 0 {
                continue;
            }
            let vout = u32::try_from(vout_idx).unwrap_or(u32::MAX);
            let op = OutPoint { txid, vout };

            if continuing_set.contains(&op) {
                continue;
            }

            if is_last && last_continuing_vout == Some(vout_idx) {
                end_value_sats = val;
                continue;
            }

            let local_label = labels.and_then(|lp| {
                lp.label_for_outpoint(&op)
                    .map(ToOwned::to_owned)
                    .or_else(|| {
                        Address::from_script(out.script_pubkey.as_script(), node.tx.network)
                            .ok()
                            .and_then(|a| {
                                lp.label_for_address(&a.to_string()).map(ToOwned::to_owned)
                            })
                    })
            });

            total_peeled_sats = total_peeled_sats.saturating_add(val);
            peeled_outputs.push(PeeledOutput {
                txid,
                vout,
                value_sats: val,
                script_class: sc,
                local_label,
            });
        }
    }

    PeelChainGroup {
        group_id: 0,
        txids,
        continuing_edges,
        peeled_outputs,
        start_value_sats,
        end_value_sats,
        total_peeled_sats,
        total_fees_sats,
    }
}
