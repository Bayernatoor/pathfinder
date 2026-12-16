//! Deterministic JSON, formula-safe CSV, Graphviz DOT, and Mermaid exporters
//! for [`TraceGraph`] and [`CollapsedGraph`].

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use bitcoin::Txid;

use crate::collapse::{CollapsedGraph, CollapsedNode, build_collapsed_graph};
use crate::model::{EdgeLinkability, NodeRole, TraceGraph};

/// Configuration for Graphviz DOT export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DotExportOptions {
    /// Collapse detected linear peel chains into single super-nodes.
    pub collapsed: bool,
    /// Include strictly local user labels in rendered node/edge captions.
    pub include_labels: bool,
    /// Group clustered transactions inside Graphviz `subgraph cluster_*` blocks
    /// (applied in uncollapsed mode).
    pub show_clusters: bool,
}

impl Default for DotExportOptions {
    fn default() -> Self {
        Self {
            collapsed: false,
            include_labels: true,
            show_clusters: true,
        }
    }
}

/// Configuration for Mermaid `flowchart LR` export.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MermaidExportOptions {
    /// Collapse detected linear peel chains into single super-nodes (default `true`).
    pub collapsed: bool,
    /// Include strictly local user labels in rendered node captions.
    pub include_labels: bool,
}

impl Default for MermaidExportOptions {
    fn default() -> Self {
        Self {
            collapsed: true,
            include_labels: true,
        }
    }
}

/// Export a full lossless [`TraceGraph`] as pretty-printed JSON.
pub fn trace_graph_to_json(graph: &TraceGraph) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(graph)
}

/// Export a [`CollapsedGraph`] projection as pretty-printed JSON.
pub fn collapsed_graph_to_json(graph: &CollapsedGraph) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(graph)
}

/// Export all directed UTXO edges of a [`TraceGraph`] as RFC-4180 CSV with
/// spreadsheet formula injection neutralization.
#[must_use]
pub fn trace_edges_to_csv(graph: &TraceGraph) -> String {
    let mut tx_to_peel_group: BTreeMap<Txid, usize> = BTreeMap::new();
    for group in &graph.peel_chains {
        for &txid in &group.txids {
            tx_to_peel_group.insert(txid, group.group_id);
        }
    }

    let mut out = String::from(
        "source_txid,vout,target_txid,spending_vin,value_sats,script_class,backward_linkability,forward_linkability,is_change_candidate,change_confidence,peel_chain_group_id,local_label\n",
    );

    for edge in &graph.edges {
        let src = edge.outpoint.txid.to_string();
        let vout = edge.outpoint.vout.to_string();
        let dst = edge.spending_txid.to_string();
        let vin = edge.spending_vin.to_string();
        let val = edge.value_sats.to_string();
        let back_link = format_linkability(edge.backward_linkability);
        let fwd_link = format_linkability(edge.forward_linkability);
        let change_flag = if edge.is_change_candidate {
            "true"
        } else {
            "false"
        };
        let change_conf = edge.change_confidence.map_or("", |c| c.as_str());
        let peel_id = tx_to_peel_group
            .get(&edge.outpoint.txid)
            .filter(|&&g| tx_to_peel_group.get(&edge.spending_txid) == Some(&g))
            .map(usize::to_string)
            .unwrap_or_default();
        let lbl = edge.local_label.as_deref().unwrap_or("");

        let cols = [
            csv_cell(&src),
            csv_cell(&vout),
            csv_cell(&dst),
            csv_cell(&vin),
            csv_cell(&val),
            csv_cell(edge.script_class.as_str()),
            csv_cell(&back_link),
            csv_cell(&fwd_link),
            csv_cell(change_flag),
            csv_cell(change_conf),
            csv_cell(&peel_id),
            csv_cell(lbl),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }

    out
}

/// Export a [`TraceGraph`] as deterministic Graphviz DOT.
#[must_use]
pub fn trace_graph_to_dot(graph: &TraceGraph, options: &DotExportOptions) -> String {
    let mut dot = String::new();
    let seed_id = full_tx_node_id(&graph.seed.txid());
    let _ = writeln!(dot, "digraph pathfinder_{seed_id} {{");
    let _ = writeln!(dot, "  rankdir=LR;");
    let _ = writeln!(dot, "  node [shape=box, fontname=\"monospace\"];");
    let _ = writeln!(dot, "  edge [fontname=\"monospace\", fontsize=10];");

    let header = dot_escape(&format!(
        "Pathfinder trace ({} | {} nodes, {} edges)",
        graph.metadata.backend_name, graph.stats.nodes_visited, graph.stats.edges_recorded
    ));
    let _ = writeln!(dot, "  label=\"{header}\";");

    if options.collapsed {
        let collapsed = build_collapsed_graph(graph);
        for node in &collapsed.nodes {
            match node {
                CollapsedNode::Tx {
                    txid,
                    depth,
                    role,
                    is_hub,
                    is_coinjoin_barrier,
                    local_label,
                    ..
                } => {
                    let dot_id = full_tx_node_id(txid);
                    let (shape, penwidth) = dot_node_style(*role, *is_hub, *is_coinjoin_barrier);
                    let mut caption = format!("{} (d={depth})", short_txid(txid));
                    if *is_coinjoin_barrier {
                        caption.push_str("\n[CoinJoin barrier]");
                    } else if *is_hub {
                        caption.push_str("\n[High-fanout hub]");
                    }
                    if options.include_labels
                        && let Some(lbl) = local_label
                    {
                        let _ = write!(caption, "\n{lbl}");
                    }
                    let _ = writeln!(
                        dot,
                        "  {dot_id} [label=\"{}\", shape={shape}, penwidth={penwidth}];",
                        dot_escape(&caption)
                    );
                }
                CollapsedNode::PeelChain { group, .. } => {
                    let dot_id = format!("peel_{}", group.group_id);
                    let caption = format!(
                        "Peel chain #{} ({} txs)\npeeled: {} sats | fees: {} sats",
                        group.group_id,
                        group.txids.len(),
                        group.total_peeled_sats,
                        group.total_fees_sats
                    );
                    let _ = writeln!(
                        dot,
                        "  {dot_id} [label=\"{}\", shape=folder];",
                        dot_escape(&caption)
                    );
                }
            }
        }

        let mut tx_to_dot_id: BTreeMap<String, String> = BTreeMap::new();
        for node in &collapsed.nodes {
            match node {
                CollapsedNode::Tx { id, txid, .. } => {
                    tx_to_dot_id.insert(id.clone(), full_tx_node_id(txid));
                }
                CollapsedNode::PeelChain { id, group } => {
                    tx_to_dot_id.insert(id.clone(), format!("peel_{}", group.group_id));
                }
            }
        }

        for edge in &collapsed.edges {
            let Some(from_dot) = tx_to_dot_id.get(&edge.from_id) else {
                continue;
            };
            let Some(to_dot) = tx_to_dot_id.get(&edge.to_id) else {
                continue;
            };
            let style = dot_edge_style(edge.linkability);
            let mut label = format!("{} sats", edge.value_sats);
            if edge.is_change_candidate {
                label.push_str(" (change)");
            }
            let _ = writeln!(
                dot,
                "  {from_dot} -> {to_dot} [label=\"{}\", style={style}];",
                dot_escape(&label)
            );
        }
    } else {
        let mut emitted_in_cluster: BTreeSet<Txid> = BTreeSet::new();

        if options.show_clusters {
            for cluster in &graph.clusters {
                let mut members: Vec<Txid> = cluster
                    .txids
                    .iter()
                    .copied()
                    .filter(|txid| {
                        graph.nodes.contains_key(txid) && !emitted_in_cluster.contains(txid)
                    })
                    .collect();
                if members.len() < 2 {
                    continue;
                }
                members.sort();
                let mut cl_label = format!(
                    "Cluster #{} ({} scripts)",
                    cluster.cluster_id,
                    cluster.scripts.len()
                );
                if options.include_labels && !cluster.local_labels.is_empty() {
                    let _ = write!(cl_label, " | {}", cluster.local_labels.join(", "));
                }
                let _ = writeln!(dot, "  subgraph cluster_{} {{", cluster.cluster_id);
                let _ = writeln!(dot, "    label=\"{}\";", dot_escape(&cl_label));
                let _ = writeln!(dot, "    style=dashed;");
                for txid in members {
                    if let Some(node) = graph.nodes.get(&txid) {
                        emitted_in_cluster.insert(txid);
                        write_dot_tx_node(&mut dot, "    ", node, options.include_labels);
                    }
                }
                let _ = writeln!(dot, "  }}");
            }
        }

        for (&txid, node) in &graph.nodes {
            if !emitted_in_cluster.contains(&txid) {
                write_dot_tx_node(&mut dot, "  ", node, options.include_labels);
            }
        }

        for edge in &graph.edges {
            let from_dot = full_tx_node_id(&edge.outpoint.txid);
            let to_dot = full_tx_node_id(&edge.spending_txid);
            let style = dot_edge_style(edge.backward_linkability);
            let mut label = format!(":{} | {} sats", edge.outpoint.vout, edge.value_sats);
            if edge.is_change_candidate {
                label.push_str(" (change)");
            }
            if options.include_labels
                && let Some(ref lbl) = edge.local_label
            {
                let _ = write!(label, "\n{lbl}");
            }
            let _ = writeln!(
                dot,
                "  {from_dot} -> {to_dot} [label=\"{}\", style={style}];",
                dot_escape(&label)
            );
        }
    }

    let _ = writeln!(dot, "}}");
    dot
}

/// Export a [`TraceGraph`] as a deterministic Mermaid `flowchart LR` snippet.
#[must_use]
pub fn trace_graph_to_mermaid(graph: &TraceGraph, options: &MermaidExportOptions) -> String {
    let mut out = String::from("flowchart LR\n");

    if options.collapsed {
        let collapsed = build_collapsed_graph(graph);
        let mut id_map: BTreeMap<String, String> = BTreeMap::new();

        for node in &collapsed.nodes {
            match node {
                CollapsedNode::Tx {
                    id,
                    txid,
                    role,
                    is_hub,
                    is_coinjoin_barrier,
                    local_label,
                    ..
                } => {
                    let mid = full_tx_node_id(txid);
                    id_map.insert(id.clone(), mid.clone());
                    let mut caption = short_txid(txid);
                    if *role == NodeRole::Seed {
                        caption.push_str(" (seed)");
                    }
                    if *is_coinjoin_barrier {
                        caption.push_str(" [CoinJoin]");
                    } else if *is_hub {
                        caption.push_str(" [Hub]");
                    }
                    if options.include_labels
                        && let Some(lbl) = local_label
                    {
                        let _ = write!(caption, " - {lbl}");
                    }
                    let _ = writeln!(out, "  {mid}[\"{}\"]", mermaid_escape(&caption));
                }
                CollapsedNode::PeelChain { id, group } => {
                    let mid = format!("peel_{}", group.group_id);
                    id_map.insert(id.clone(), mid.clone());
                    let caption = format!(
                        "Peel chain #{} ({} txs, {} sats peeled)",
                        group.group_id,
                        group.txids.len(),
                        group.total_peeled_sats
                    );
                    let _ = writeln!(out, "  {mid}[[\"{}\"]]", mermaid_escape(&caption));
                }
            }
        }

        for edge in &collapsed.edges {
            let Some(from_id) = id_map.get(&edge.from_id) else {
                continue;
            };
            let Some(to_id) = id_map.get(&edge.to_id) else {
                continue;
            };
            let arrow = mermaid_arrow(edge.linkability);
            let mut lbl = format!("{} sats", edge.value_sats);
            if edge.is_change_candidate {
                lbl.push_str(" change");
            }
            let _ = writeln!(
                out,
                "  {from_id} {arrow}|\"{}\"| {to_id}",
                mermaid_escape(&lbl)
            );
        }
    } else {
        for (&txid, node) in &graph.nodes {
            let mid = full_tx_node_id(&txid);
            let mut caption = short_txid(&txid);
            if node.role == NodeRole::Seed {
                caption.push_str(" (seed)");
            }
            if node.is_coinjoin_barrier {
                caption.push_str(" [CoinJoin]");
            } else if node.is_hub {
                caption.push_str(" [Hub]");
            }
            if options.include_labels
                && let Some(ref lbl) = node.local_label
            {
                let _ = write!(caption, " - {lbl}");
            }
            let _ = writeln!(out, "  {mid}[\"{}\"]", mermaid_escape(&caption));
        }

        for edge in &graph.edges {
            let from_id = full_tx_node_id(&edge.outpoint.txid);
            let to_id = full_tx_node_id(&edge.spending_txid);
            let arrow = mermaid_arrow(edge.backward_linkability);
            let mut lbl = format!(":{} {} sats", edge.outpoint.vout, edge.value_sats);
            if edge.is_change_candidate {
                lbl.push_str(" change");
            }
            let _ = writeln!(
                out,
                "  {from_id} {arrow}|\"{}\"| {to_id}",
                mermaid_escape(&lbl)
            );
        }
    }

    out
}

fn write_dot_tx_node(
    dot: &mut String,
    indent: &str,
    node: &crate::model::GraphNode,
    include_labels: bool,
) {
    let dot_id = full_tx_node_id(&node.txid);
    let (shape, penwidth) = dot_node_style(node.role, node.is_hub, node.is_coinjoin_barrier);
    let mut caption = format!(
        "{} (d={}, {}in/{}out)",
        short_txid(&node.txid),
        node.depth,
        node.tx.tx.input.len(),
        node.tx.tx.output.len()
    );
    if node.is_coinjoin_barrier {
        caption.push_str("\n[CoinJoin barrier]");
    } else if node.is_hub {
        caption.push_str("\n[High-fanout hub]");
    }
    if include_labels && let Some(ref lbl) = node.local_label {
        let _ = write!(caption, "\n{lbl}");
    }
    let _ = writeln!(
        dot,
        "{indent}{dot_id} [label=\"{}\", shape={shape}, penwidth={penwidth}];",
        dot_escape(&caption)
    );
}

const fn dot_node_style(
    role: NodeRole,
    is_hub: bool,
    is_coinjoin_barrier: bool,
) -> (&'static str, &'static str) {
    let shape = if is_coinjoin_barrier {
        "hexagon"
    } else if is_hub {
        "octagon"
    } else {
        "box"
    };
    let penwidth = match role {
        NodeRole::Seed => "2.5",
        _ => "1.0",
    };
    (shape, penwidth)
}

const fn dot_edge_style(link: EdgeLinkability) -> &'static str {
    match link {
        EdgeLinkability::Deterministic => "solid",
        EdgeLinkability::Probabilistic { .. } => "dashed",
        EdgeLinkability::AmbiguousBarrier | EdgeLinkability::Unknown => "dotted",
    }
}

const fn mermaid_arrow(link: EdgeLinkability) -> &'static str {
    match link {
        EdgeLinkability::Deterministic => "-->",
        EdgeLinkability::Probabilistic { .. }
        | EdgeLinkability::AmbiguousBarrier
        | EdgeLinkability::Unknown => "-.->",
    }
}

fn format_linkability(link: EdgeLinkability) -> String {
    match link {
        EdgeLinkability::Deterministic => "deterministic".to_string(),
        EdgeLinkability::Probabilistic { probability } => {
            if !probability.is_finite() {
                "probabilistic".to_string()
            } else if probability * 100.0 < 0.5 && probability > 0.0 {
                "probabilistic(<1%)".to_string()
            } else if probability * 100.0 >= 99.5 {
                "probabilistic(>99%)".to_string()
            } else {
                format!("probabilistic({:.0}%)", probability * 100.0)
            }
        }
        EdgeLinkability::AmbiguousBarrier => "ambiguous_barrier".to_string(),
        EdgeLinkability::Unknown => "unknown".to_string(),
    }
}

/// Collision-free DOT/Mermaid identifier using the full 64-char txid.
fn full_tx_node_id(txid: &Txid) -> String {
    format!("tx_{txid}")
}

fn short_txid(txid: &Txid) -> String {
    let full = txid.to_string();
    full.chars().take(12).collect()
}

fn dot_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            c if c.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

/// Escape Mermaid label text including `%` to block `%%` comment/directive injection.
fn mermaid_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '"' => out.push_str("&quot;"),
            '#' => out.push_str("&#35;"),
            '%' => out.push_str("&#37;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\n' | '\r' => out.push(' '),
            c if c.is_control() => {}
            other => out.push(other),
        }
    }
    out
}

/// Escape an RFC-4180 CSV cell and neutralize spreadsheet formula injection prefixes.
fn csv_cell(raw: &str) -> String {
    let first_is_ctrl_or_bom = raw
        .chars()
        .next()
        .is_some_and(|c| c == '\u{FEFF}' || c.is_control());
    let stripped = raw.trim_start_matches(|c: char| {
        c == '\u{FEFF}' || c.is_whitespace() || c.is_control() || c == '"'
    });
    let starts_formula = stripped
        .as_bytes()
        .first()
        .is_some_and(|b| matches!(b, b'=' | b'+' | b'-' | b'@' | b'|'));
    let safe = if first_is_ctrl_or_bom || starts_formula {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains([',', ';', '"', '\t', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_cell_neutralizes_formula_injection() {
        assert_eq!(csv_cell("=HYPERLINK()"), "'=HYPERLINK()");
        assert_eq!(csv_cell("\t+1+1"), "\"'\t+1+1\"");
        assert_eq!(csv_cell("\u{FEFF}@SUM(A1)"), "'\u{FEFF}@SUM(A1)");
        assert_eq!(csv_cell("a;b"), "\"a;b\"");
    }

    #[test]
    fn mermaid_escape_sanitizes_html_quotes_and_directives() {
        assert_eq!(
            mermaid_escape("a\"b#c%%{init:{}}%%<script>\nd"),
            "a&quot;b&#35;c&#37;&#37;{init:{}}&#37;&#37;&lt;script&gt; d"
        );
    }
}
