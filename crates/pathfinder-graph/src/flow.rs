//! Boltzmann-grounded multi-hop lineage & privacy exposure summary.
//!
//! Avoids arbitrary FIFO/LIFO taint percentages; instead classifies every reachable
//! path strictly as [`PathLinkClass::Deterministic`], [`PathLinkClass::Probabilistic`],
//! or [`PathLinkClass::AmbiguousBarrier`] based on exact integer Boltzmann link counts.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use bitcoin::Txid;
use pathfinder_core::{HeuristicId, LabelProvider};
use serde::{Deserialize, Serialize};

use crate::model::{EdgeLinkability, GraphEdge, GraphNode, TraceDirection, TraceSeed};
use crate::tracer::{
    input_linkability_in_tx, is_entropy_barrier, output_linkability_in_tx, pair_boltzmann_link,
};

/// Honest, falsifiable linkability tier along a multi-hop path from the trace seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathLinkClass {
    /// Crossed a CoinJoin, Stonewall, or truncated high-ambiguity barrier where
    /// value lineage cannot be asserted.
    AmbiguousBarrier,
    /// At least one hop had non-deterministic (`0 < L < 1`) Boltzmann linkability.
    Probabilistic,
    /// Every hop along the path had exact deterministic Boltzmann linkability
    /// (`link_count == combinations`), or trivial single-input/single-output structure.
    Deterministic,
}

/// Strongest lineage reach from the trace seed to a visited transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LineageReach {
    /// Reached transaction ID.
    pub txid: Txid,
    /// Direction from the seed (`Backward` or `Forward`).
    pub direction: TraceDirection,
    /// Hop distance along this lineage direction.
    pub hops: usize,
    /// Strongest linkability classification achieved along any path from the seed.
    pub link_class: PathLinkClass,
    /// Bottleneck (minimum) Boltzmann hop probability along the strongest path
    /// (`Some(1.0)` for `Deterministic`, `None` for `AmbiguousBarrier`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_hop_probability: Option<f64>,
    /// Optional strictly local label on this transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_label: Option<String>,
}

/// Retroactive privacy hazard detected along reachable lineage from the seed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetroactiveRisk {
    /// Transaction exhibiting the hazard.
    pub txid: Txid,
    /// Direction relative to the seed (`Backward` or `Forward`).
    pub direction: TraceDirection,
    /// Hop distance from the seed.
    pub hops: usize,
    /// Triggering heuristic identifier (`AddressReuse`, `DustSurveillance`, or `CommonInputOwnership`).
    pub heuristic: HeuristicId,
    /// Plain-English headline from the underlying audit finding.
    pub summary: String,
}

/// Local BIP-329 label reachable from the seed along traced lineage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachableLabel {
    /// Local user-supplied label text.
    pub label: String,
    /// Transaction carrying the label (or whose spent output carries the label).
    pub txid: Txid,
    /// Direction from the seed.
    pub direction: TraceDirection,
    /// Hop distance from the seed.
    pub hops: usize,
    /// Linkability strength connecting the seed to this label.
    pub link_class: PathLinkClass,
}

/// Multi-hop lineage and exposure summary derived from the traced graph.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FlowSummary {
    /// Deepest backward hop reachable via purely [`PathLinkClass::Deterministic`] links.
    pub deterministic_backward_hops: usize,
    /// Deepest forward hop reachable via purely [`PathLinkClass::Deterministic`] links.
    pub deterministic_forward_hops: usize,
    /// Entropy barriers (CoinJoin / Stonewall / truncated) reached along backward lineage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub barriers_reached_backward: Vec<Txid>,
    /// Entropy barriers reached along forward lineage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub barriers_reached_forward: Vec<Txid>,
    /// Strongest lineage reach for every non-seed node reached backward or forward.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reachable_nodes: Vec<LineageReach>,
    /// Privacy hazards (address reuse, dust surveillance, non-broken consolidations)
    /// detected along deterministic or probabilistic lineage.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retroactive_risks: Vec<RetroactiveRisk>,
    /// Strictly local labels reachable from the seed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reachable_labels: Vec<ReachableLabel>,
}

/// Strictly totally ordered path strength for Dijkstra priority queue relaxation.
///
/// Uses `f64::total_cmp` on sanitized finite probabilities (`[0.0, 1.0]`) so ordering
/// is transitive, deterministic, and NaN-free.
#[derive(Debug, Clone, Copy)]
struct PathStrength {
    class: PathLinkClass,
    min_prob: Option<f64>,
    hops: usize,
}

impl PartialEq for PathStrength {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for PathStrength {}

impl PartialOrd for PathStrength {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PathStrength {
    fn cmp(&self, other: &Self) -> Ordering {
        self.class
            .cmp(&other.class)
            .then_with(|| match (self.min_prob, other.min_prob) {
                (Some(a), Some(b)) => a.total_cmp(&b),
                (Some(_), None) => Ordering::Greater,
                (None, Some(_)) => Ordering::Less,
                (None, None) => Ordering::Equal,
            })
            // Prefer fewer hops when link class and bottleneck probability match.
            .then_with(|| other.hops.cmp(&self.hops))
    }
}

impl PathStrength {
    fn combine(self, hop: EdgeLinkability) -> Self {
        let next_hops = self.hops.saturating_add(1);
        match (self.class, hop) {
            (PathLinkClass::AmbiguousBarrier, _) | (_, EdgeLinkability::AmbiguousBarrier) => Self {
                class: PathLinkClass::AmbiguousBarrier,
                min_prob: None,
                hops: next_hops,
            },
            (PathLinkClass::Deterministic, EdgeLinkability::Deterministic) => Self {
                class: PathLinkClass::Deterministic,
                min_prob: Some(1.0),
                hops: next_hops,
            },
            (_, EdgeLinkability::Probabilistic { probability }) => {
                if !probability.is_finite() || probability <= 0.0 {
                    return Self {
                        class: PathLinkClass::AmbiguousBarrier,
                        min_prob: None,
                        hops: next_hops,
                    };
                }
                let p = probability.clamp(0.0, 1.0);
                let min_p = self.min_prob.map_or(p, |cur| cur.min(p));
                Self {
                    class: PathLinkClass::Probabilistic,
                    min_prob: Some(min_p),
                    hops: next_hops,
                }
            }
            (PathLinkClass::Probabilistic, EdgeLinkability::Deterministic) => Self {
                class: PathLinkClass::Probabilistic,
                min_prob: self.min_prob,
                hops: next_hops,
            },
            // Unknown linkability (e.g., missing prevouts or un-audited multi-in/multi-out)
            // cannot claim determinism.
            (_, EdgeLinkability::Unknown) => Self {
                class: PathLinkClass::AmbiguousBarrier,
                min_prob: None,
                hops: next_hops,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeapItem {
    strength: PathStrength,
    txid: Txid,
    port: Option<u32>,
    seed_only_vout: Option<u32>,
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        self.strength
            .cmp(&other.strength)
            // Deterministic tie-breaker across identical strengths.
            .then_with(|| other.txid.cmp(&self.txid))
            .then_with(|| other.port.cmp(&self.port))
    }
}

/// Compute Boltzmann-grounded backward and forward lineage exposure from `seed`.
#[must_use]
pub fn analyze_flow(
    seed: TraceSeed,
    nodes: &BTreeMap<Txid, GraphNode>,
    edges: &[GraphEdge],
    labels: Option<&dyn LabelProvider>,
) -> FlowSummary {
    let seed_txid = seed.txid();
    let Some(seed_node) = nodes.get(&seed_txid) else {
        return FlowSummary::default();
    };

    let mut incoming_by_tx: BTreeMap<Txid, Vec<&GraphEdge>> = BTreeMap::new();
    let mut outgoing_by_tx: BTreeMap<Txid, Vec<&GraphEdge>> = BTreeMap::new();
    for edge in edges {
        incoming_by_tx
            .entry(edge.spending_txid)
            .or_default()
            .push(edge);
        outgoing_by_tx
            .entry(edge.outpoint.txid)
            .or_default()
            .push(edge);
    }

    let max_pops = (nodes.len().saturating_mul(64))
        .max(edges.len().saturating_mul(8))
        .max(64);
    let back_best = propagate_backward(seed, nodes, &incoming_by_tx, max_pops);
    let fwd_best = propagate_forward(seed, nodes, &outgoing_by_tx, max_pops);

    let mut deterministic_backward_hops: usize = 0;
    let mut deterministic_forward_hops: usize = 0;
    let mut barriers_back: BTreeSet<Txid> = BTreeSet::new();
    let mut barriers_fwd: BTreeSet<Txid> = BTreeSet::new();
    let mut reachable_nodes: Vec<LineageReach> = Vec::new();
    let mut retroactive_risks: Vec<RetroactiveRisk> = Vec::new();
    let mut reachable_labels: Vec<ReachableLabel> = Vec::new();
    let mut seen_labels: BTreeSet<(String, Txid, TraceDirection)> = BTreeSet::new();

    // If the seed itself is an entropy barrier and has traced backward/forward edges,
    // record it in the corresponding barrier list.
    if is_entropy_barrier(seed_node) {
        if incoming_by_tx.contains_key(&seed_txid) {
            barriers_back.insert(seed_txid);
        }
        if outgoing_by_tx.contains_key(&seed_txid) {
            barriers_fwd.insert(seed_txid);
        }
    }

    for (dir, best_map) in [
        (TraceDirection::Backward, &back_best),
        (TraceDirection::Forward, &fwd_best),
    ] {
        for (&txid, &strength) in best_map {
            if txid == seed_txid {
                continue;
            }
            if strength.class == PathLinkClass::Deterministic {
                match dir {
                    TraceDirection::Backward => {
                        deterministic_backward_hops = deterministic_backward_hops.max(strength.hops)
                    }
                    TraceDirection::Forward => {
                        deterministic_forward_hops = deterministic_forward_hops.max(strength.hops)
                    }
                    TraceDirection::Bidirectional => {}
                }
            }

            let Some(node) = nodes.get(&txid) else {
                continue;
            };

            // Only record actual entropy barrier transactions (CoinJoin / Stonewall /
            // truncated Boltzmann), never ordinary downstream transactions behind a barrier.
            if is_entropy_barrier(node) {
                match dir {
                    TraceDirection::Backward => {
                        barriers_back.insert(txid);
                    }
                    TraceDirection::Forward => {
                        barriers_fwd.insert(txid);
                    }
                    TraceDirection::Bidirectional => {}
                }
            }

            let local_label = node.local_label.clone().or_else(|| {
                labels
                    .and_then(|lp| lp.label_for_tx(&txid))
                    .map(ToOwned::to_owned)
            });

            if let Some(ref lbl) = local_label
                && seen_labels.insert((lbl.clone(), txid, dir))
            {
                reachable_labels.push(ReachableLabel {
                    label: lbl.clone(),
                    txid,
                    direction: dir,
                    hops: strength.hops,
                    link_class: strength.class,
                });
            }

            if matches!(
                strength.class,
                PathLinkClass::Deterministic | PathLinkClass::Probabilistic
            ) && let Some(audit) = node.audit.as_ref()
            {
                let cioh_broken = audit.change_analysis.cioh_broken_or_uncertain;
                for finding in &audit.findings {
                    let is_risk = matches!(
                        finding.id,
                        HeuristicId::AddressReuse | HeuristicId::DustSurveillance
                    ) || (finding.id == HeuristicId::CommonInputOwnership
                        && !cioh_broken);
                    if is_risk {
                        retroactive_risks.push(RetroactiveRisk {
                            txid,
                            direction: dir,
                            hops: strength.hops,
                            heuristic: finding.id,
                            summary: finding.headline.clone(),
                        });
                    }
                }
            }

            reachable_nodes.push(LineageReach {
                txid,
                direction: dir,
                hops: strength.hops,
                link_class: strength.class,
                min_hop_probability: strength.min_prob,
                local_label,
            });
        }
    }

    // Include edge-level local labels reachable from the seed.
    for edge in edges {
        let Some(ref lbl) = edge.local_label else {
            continue;
        };
        if let Some(&st) = back_best.get(&edge.outpoint.txid)
            && edge.outpoint.txid != seed_txid
            && seen_labels.insert((lbl.clone(), edge.outpoint.txid, TraceDirection::Backward))
        {
            reachable_labels.push(ReachableLabel {
                label: lbl.clone(),
                txid: edge.outpoint.txid,
                direction: TraceDirection::Backward,
                hops: st.hops,
                link_class: st.class,
            });
        }
        if let Some(&st) = fwd_best.get(&edge.spending_txid)
            && edge.spending_txid != seed_txid
            && seen_labels.insert((lbl.clone(), edge.spending_txid, TraceDirection::Forward))
        {
            reachable_labels.push(ReachableLabel {
                label: lbl.clone(),
                txid: edge.spending_txid,
                direction: TraceDirection::Forward,
                hops: st.hops,
                link_class: st.class,
            });
        }
    }

    reachable_nodes.sort_by(|a, b| {
        a.direction
            .cmp(&b.direction)
            .then_with(|| a.hops.cmp(&b.hops))
            .then_with(|| a.txid.cmp(&b.txid))
    });

    retroactive_risks.sort_by(|a, b| {
        a.direction
            .cmp(&b.direction)
            .then_with(|| a.hops.cmp(&b.hops))
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.heuristic.cmp(&b.heuristic))
    });

    reachable_labels.sort_by(|a, b| {
        a.direction
            .cmp(&b.direction)
            .then_with(|| a.hops.cmp(&b.hops))
            .then_with(|| a.txid.cmp(&b.txid))
            .then_with(|| a.label.cmp(&b.label))
    });

    FlowSummary {
        deterministic_backward_hops,
        deterministic_forward_hops,
        barriers_reached_backward: barriers_back.into_iter().collect(),
        barriers_reached_forward: barriers_fwd.into_iter().collect(),
        reachable_nodes,
        retroactive_risks,
        reachable_labels,
    }
}

fn propagate_backward(
    seed: TraceSeed,
    nodes: &BTreeMap<Txid, GraphNode>,
    incoming_by_tx: &BTreeMap<Txid, Vec<&GraphEdge>>,
    max_pops: usize,
) -> BTreeMap<Txid, PathStrength> {
    let seed_txid = seed.txid();
    let start_strength = PathStrength {
        class: PathLinkClass::Deterministic,
        min_prob: Some(1.0),
        hops: 0,
    };

    let mut best_tx: BTreeMap<Txid, PathStrength> = BTreeMap::new();
    best_tx.insert(seed_txid, start_strength);

    let mut state_best: BTreeMap<(Txid, Option<u32>), PathStrength> = BTreeMap::new();
    state_best.insert((seed_txid, seed.vout()), start_strength);

    let mut heap: BinaryHeap<HeapItem> = BinaryHeap::new();
    heap.push(HeapItem {
        strength: start_strength,
        txid: seed_txid,
        port: seed.vout(),
        seed_only_vout: None,
    });

    let mut pops = 0usize;
    while let Some(item) = heap.pop() {
        pops += 1;
        if pops > max_pops {
            break;
        }
        let state_key = (item.txid, item.port);
        if state_best
            .get(&state_key)
            .is_some_and(|&best| item.strength < best)
        {
            continue;
        }

        let Some(cur_node) = nodes.get(&item.txid) else {
            continue;
        };
        let Some(incoming) = incoming_by_tx.get(&item.txid) else {
            continue;
        };

        let cur_is_barrier = is_entropy_barrier(cur_node);

        for edge in incoming {
            let vin_idx = usize::try_from(edge.spending_vin).unwrap_or(usize::MAX);
            // Enforce entropy barriers (CoinJoin / Stonewall / truncated Boltzmann) BEFORE
            // consulting individual pair linkability so unrelated participants never leak
            // across collaborative mixes as Probabilistic lineage.
            let hop_link = if cur_is_barrier {
                EdgeLinkability::AmbiguousBarrier
            } else {
                match item.port {
                    Some(vout) => {
                        let vout_idx = usize::try_from(vout).unwrap_or(usize::MAX);
                        if let Some((count, total, prob)) =
                            pair_boltzmann_link(cur_node, vin_idx, vout_idx)
                        {
                            if count == 0 {
                                // Mathematically impossible for this input to fund `vout`.
                                continue;
                            }
                            if total > 0 && count == total {
                                EdgeLinkability::Deterministic
                            } else {
                                EdgeLinkability::Probabilistic { probability: prob }
                            }
                        } else {
                            input_linkability_in_tx(cur_node, vin_idx)
                        }
                    }
                    None => input_linkability_in_tx(cur_node, vin_idx),
                }
            };

            let next_txid = edge.outpoint.txid;
            let next_vout = Some(edge.outpoint.vout);
            let next_strength = item.strength.combine(hop_link);

            let next_key = (next_txid, next_vout);
            if state_best
                .get(&next_key)
                .is_none_or(|&existing| next_strength > existing)
            {
                state_best.insert(next_key, next_strength);
                heap.push(HeapItem {
                    strength: next_strength,
                    txid: next_txid,
                    port: next_vout,
                    seed_only_vout: None,
                });
            }

            if best_tx
                .get(&next_txid)
                .is_none_or(|&existing| next_strength > existing)
            {
                best_tx.insert(next_txid, next_strength);
            }
        }
    }

    best_tx
}

fn propagate_forward(
    seed: TraceSeed,
    nodes: &BTreeMap<Txid, GraphNode>,
    outgoing_by_tx: &BTreeMap<Txid, Vec<&GraphEdge>>,
    max_pops: usize,
) -> BTreeMap<Txid, PathStrength> {
    let seed_txid = seed.txid();
    let start_strength = PathStrength {
        class: PathLinkClass::Deterministic,
        min_prob: Some(1.0),
        hops: 0,
    };

    let mut best_tx: BTreeMap<Txid, PathStrength> = BTreeMap::new();
    best_tx.insert(seed_txid, start_strength);

    let mut state_best: BTreeMap<(Txid, Option<u32>), PathStrength> = BTreeMap::new();
    state_best.insert((seed_txid, None), start_strength);

    let mut heap: BinaryHeap<HeapItem> = BinaryHeap::new();
    heap.push(HeapItem {
        strength: start_strength,
        txid: seed_txid,
        port: None,
        seed_only_vout: seed.vout(),
    });

    let mut pops = 0usize;
    while let Some(item) = heap.pop() {
        pops += 1;
        if pops > max_pops {
            break;
        }
        let state_key = (item.txid, item.port);
        if state_best
            .get(&state_key)
            .is_some_and(|&best| item.strength < best)
        {
            continue;
        }

        let Some(cur_node) = nodes.get(&item.txid) else {
            continue;
        };
        let Some(outgoing) = outgoing_by_tx.get(&item.txid) else {
            continue;
        };

        let cur_is_barrier = is_entropy_barrier(cur_node);

        for edge in outgoing {
            if let Some(only_vout) = item.seed_only_vout
                && edge.outpoint.vout != only_vout
            {
                continue;
            }
            let vout_idx = usize::try_from(edge.outpoint.vout).unwrap_or(usize::MAX);
            let hop_link = match item.port {
                Some(vin) => {
                    if cur_is_barrier {
                        EdgeLinkability::AmbiguousBarrier
                    } else {
                        let vin_idx = usize::try_from(vin).unwrap_or(usize::MAX);
                        if let Some((count, total, prob)) =
                            pair_boltzmann_link(cur_node, vin_idx, vout_idx)
                        {
                            if count == 0 {
                                continue;
                            }
                            if total > 0 && count == total {
                                EdgeLinkability::Deterministic
                            } else {
                                EdgeLinkability::Probabilistic { probability: prob }
                            }
                        } else {
                            output_linkability_in_tx(cur_node, vout_idx)
                        }
                    }
                }
                None => {
                    // Leaving a seed OutPoint directly, or leaving a coinbase seed (which
                    // has no competing spend inputs), is a direct deterministic spend.
                    if item.seed_only_vout.is_some() || cur_node.tx.is_coinbase() {
                        EdgeLinkability::Deterministic
                    } else if cur_is_barrier {
                        EdgeLinkability::AmbiguousBarrier
                    } else {
                        output_linkability_in_tx(cur_node, vout_idx)
                    }
                }
            };

            let next_txid = edge.spending_txid;
            let next_vin = Some(edge.spending_vin);
            let next_strength = item.strength.combine(hop_link);

            let next_key = (next_txid, next_vin);
            if state_best
                .get(&next_key)
                .is_none_or(|&existing| next_strength > existing)
            {
                state_best.insert(next_key, next_strength);
                heap.push(HeapItem {
                    strength: next_strength,
                    txid: next_txid,
                    port: next_vin,
                    seed_only_vout: None,
                });
            }

            if best_tx
                .get(&next_txid)
                .is_none_or(|&existing| next_strength > existing)
            {
                best_tx.insert(next_txid, next_strength);
            }
        }
    }

    best_tx
}
