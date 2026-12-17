//! Deterministic JSON, formula-safe CSV, and Graphviz DOT exporters for
//! [`AuditReport`] and [`ConsolidationPlan`].

use std::collections::BTreeSet;
use std::fmt::Write;

use crate::boltzmann::BoltzmannOutcome;
use crate::model::AuditReport;
use crate::planner::ConsolidationPlan;

/// Maximum input or output nodes emitted into a single Graphviz DOT diagram so
/// untrusted deserialized `AuditReport` JSON cannot trigger OOM loops.
const MAX_DOT_IO_NODES: usize = 10_000;

/// Export an [`AuditReport`] as pretty-printed JSON.
pub fn audit_report_to_json(report: &AuditReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// Export an [`AuditReport`]'s findings as RFC-4180 CSV with spreadsheet
/// formula neutralization and explicit false-positive caveats.
#[must_use]
pub fn audit_findings_to_csv(report: &AuditReport) -> String {
    let mut out = String::from(
        "txid,heuristic_id,category,confidence,affected_inputs,affected_outputs,headline,explanation,caveats,mitigation\n",
    );
    let txid = report.txid.to_string();
    for f in &report.findings {
        let ins: String = f
            .affected_inputs
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join("|");
        let outs: String = f
            .affected_outputs
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join("|");
        let caveats = f.caveats.join("; ");
        let mit = f.mitigation.as_deref().unwrap_or("");
        let cols = [
            csv_cell(&txid),
            csv_cell(f.id.as_str()),
            csv_cell(f.category.as_str()),
            csv_cell(f.confidence.as_str()),
            csv_cell(&ins),
            csv_cell(&outs),
            csv_cell(&f.headline),
            csv_cell(&f.explanation),
            csv_cell(&caveats),
            csv_cell(mit),
        ];
        out.push_str(&cols.join(","));
        out.push('\n');
    }
    out
}

/// Export a transaction's input-to-output Boltzmann linkability graph as Graphviz DOT.
///
/// Uses exact integer `link_counts == combinations` to distinguish deterministic
/// (`style=solid`) from probabilistic (`style=dashed`) edges, formats sub-1% positive
/// probabilities as `<1%` instead of `0%`, and annotates truncated / not-applicable outcomes.
#[must_use]
pub fn audit_report_to_dot(report: &AuditReport) -> String {
    let mut dot = String::new();
    let short_tx = &report.txid.to_string()[..12];
    let _ = writeln!(dot, "digraph tx_{short_tx} {{");
    let _ = writeln!(dot, "  rankdir=LR;");
    let _ = writeln!(dot, "  node [shape=box, fontname=\"monospace\"];");

    match &report.boltzmann {
        BoltzmannOutcome::Computed(res) => {
            let label = dot_escape(&format!(
                "tx {short_tx}... | H = {:.2} bits | N = {}",
                res.entropy_bits, res.combinations
            ));
            let _ = writeln!(dot, "  label=\"{label}\";");
        }
        BoltzmannOutcome::Truncated {
            partial_combinations: Some(n),
            partial_entropy_bits: Some(h),
            ..
        } => {
            let label = dot_escape(&format!(
                "tx {short_tx}... | Boltzmann linkability truncated (H = {h:.2} bits, N = {n})"
            ));
            let _ = writeln!(dot, "  label=\"{label}\";");
        }
        BoltzmannOutcome::Truncated { reason, .. } => {
            let label = dot_escape(&format!(
                "tx {short_tx}... | Boltzmann truncated ({reason:?})"
            ));
            let _ = writeln!(dot, "  label=\"{label}\";");
        }
        BoltzmannOutcome::NotApplicable { reason } => {
            let label = dot_escape(&format!(
                "tx {short_tx}... | Boltzmann not applicable ({reason:?})"
            ));
            let _ = writeln!(dot, "  label=\"{label}\";");
        }
    }

    let included_outputs: Option<BTreeSet<usize>> = match &report.boltzmann {
        BoltzmannOutcome::Computed(res) => Some(res.output_indices.iter().copied().collect()),
        _ => None,
    };

    let emitted_inputs = report.metadata.input_count.min(MAX_DOT_IO_NODES);
    for i in 0..emitted_inputs {
        let _ = writeln!(dot, "  in_{i} [label=\"Input #{i}\"];");
    }
    if report.metadata.input_count > MAX_DOT_IO_NODES {
        let _ = writeln!(
            dot,
            "  in_truncated [label=\"... ({} inputs truncated)\"];",
            report.metadata.input_count - MAX_DOT_IO_NODES
        );
    }

    let emitted_outputs = report.metadata.output_count.min(MAX_DOT_IO_NODES);
    for o in 0..emitted_outputs {
        let is_excluded = included_outputs
            .as_ref()
            .is_some_and(|set| !set.contains(&o));
        let lbl = if is_excluded {
            format!("Output #{o} (0 sat / OP_RETURN)")
        } else {
            format!("Output #{o}")
        };
        let _ = writeln!(dot, "  out_{o} [label=\"{}\"];", dot_escape(&lbl));
    }
    if report.metadata.output_count > MAX_DOT_IO_NODES {
        let _ = writeln!(
            dot,
            "  out_truncated [label=\"... ({} outputs truncated)\"];",
            report.metadata.output_count - MAX_DOT_IO_NODES
        );
    }

    if let BoltzmannOutcome::Computed(ref res) = report.boltzmann {
        for (row_idx, row) in res.linkability_matrix.iter().enumerate() {
            let vin = res.input_indices.get(row_idx).copied().unwrap_or(row_idx);
            for (col_idx, &prob) in row.iter().enumerate() {
                let exact_count = res
                    .link_counts
                    .get(row_idx)
                    .and_then(|r| r.get(col_idx))
                    .copied()
                    .unwrap_or(0);
                if exact_count == 0 || !prob.is_finite() || prob <= 0.0 {
                    continue;
                }
                let vout = res.output_indices.get(col_idx).copied().unwrap_or(col_idx);
                // Exact integer determinism check (never f64 epsilon).
                let is_deterministic = res.combinations > 0 && exact_count == res.combinations;
                let style = if is_deterministic { "solid" } else { "dashed" };
                let pct_label = if is_deterministic {
                    "100%".to_string()
                } else if prob * 100.0 < 0.5 {
                    "<1%".to_string()
                } else if prob * 100.0 >= 99.5 {
                    ">99%".to_string()
                } else {
                    format!("{:.0}%", prob * 100.0)
                };
                let _ = writeln!(
                    dot,
                    "  in_{vin} -> out_{vout} [label=\"{}\", style={style}];",
                    dot_escape(&pct_label)
                );
            }
        }
    }

    let _ = writeln!(dot, "}}");
    dot
}

/// Export a [`ConsolidationPlan`] as pretty-printed JSON.
pub fn consolidation_plan_to_json(plan: &ConsolidationPlan) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(plan)
}

/// Escape a string for safe inclusion inside a Graphviz DOT double-quoted attribute.
fn dot_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            other => out.push(other),
        }
    }
    out
}

/// Escape an RFC-4180 CSV cell and neutralize spreadsheet formula injection prefixes
/// (including leading C0 control chars, UTF-8 BOM, quotes, tabs, and `;` locale delimiters).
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
    fn csv_cell_neutralizes_formula_injection_and_escapes_quotes() {
        assert_eq!(csv_cell("=CMD()"), "'=CMD()");
        assert_eq!(csv_cell(" +1+1"), "' +1+1");
        assert_eq!(csv_cell("\t=1+1"), "\"'\t=1+1\"");
        assert_eq!(csv_cell("\u{FEFF}=1+1"), "'\u{FEFF}=1+1");
        assert_eq!(csv_cell("\"=1+1\""), "\"'\"\"=1+1\"\"\"");
        assert_eq!(csv_cell("a;b"), "\"a;b\"");
        assert_eq!(csv_cell("plain, \"quoted\""), "\"plain, \"\"quoted\"\"\"");
    }

    #[test]
    fn dot_escape_handles_quotes_backslashes_and_newlines() {
        assert_eq!(dot_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }
}
