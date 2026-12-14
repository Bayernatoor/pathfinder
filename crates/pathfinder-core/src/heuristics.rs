//! Transparent Evidence Engine (14 heuristics + 5-rule Conflict Resolution Matrix).
//!
//! Emits falsifiable findings with explicit false-positive caveats instead of
//! opaque numeric privacy scores.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIGADD};
use bitcoin::script::Instruction;
use bitcoin::{Script, Sequence};

use crate::boltzmann::{BoltzmannOutcome, find_equal_output_sets};
use crate::model::{
    AuditOptions, AuditVerdict, ChangeAssessment, ChangeCandidate, Confidence, FindingCategory,
    HeuristicFinding, HeuristicId, ResolvedTransaction, ScriptClass, TxPrivacyMetrics, TxStatus,
    VerdictLevel, WalletFingerprint,
};

/// Upper threshold (in satoshis) for dust-attack / surveillance-spray detection.
pub const DUST_SURVEILLANCE_MAX_SATS: u64 = 1_000;

/// Parent output fan-out threshold used to flag inputs sourced from surveillance sprays.
pub const DUST_SPRAY_PARENT_MIN_OUTPUTS: usize = 20;

/// Standard Lightning commitment anchor output value (330 sats in P2WSH or P2TR).
pub const LIGHTNING_ANCHOR_SATS: u64 = 330;

/// Maximum lookback window (in blocks) for anti-fee-sniping `nLockTime` detection.
/// Bitcoin Core randomly sets `nLockTime` up to 100 blocks behind tip; allowing 150
/// accommodates mempool propagation delay without misclassifying old timelocks.
const ANTI_FEE_SNIPING_MAX_DELTA: u32 = 150;

/// Run all heuristics with default [`AuditOptions`], apply the 5-rule Conflict Resolution
/// Matrix, extract wallet fingerprint traits, and synthesize the Layer-1 verdict.
#[must_use]
pub fn evaluate_heuristics(
    rtx: &ResolvedTransaction,
    boltzmann: &BoltzmannOutcome,
) -> (
    AuditVerdict,
    Vec<HeuristicFinding>,
    ChangeAssessment,
    WalletFingerprint,
    TxPrivacyMetrics,
) {
    evaluate_heuristics_with_options(rtx, boltzmann, &AuditOptions::default())
}

/// Run all heuristics with explicit [`AuditOptions`] (optional chain tip height, PSBT
/// signed-vsize estimates, PSBT witness hints, and extra pre-flight findings).
#[must_use]
pub fn evaluate_heuristics_with_options(
    rtx: &ResolvedTransaction,
    boltzmann: &BoltzmannOutcome,
    options: &AuditOptions,
) -> (
    AuditVerdict,
    Vec<HeuristicFinding>,
    ChangeAssessment,
    WalletFingerprint,
    TxPrivacyMetrics,
) {
    let metrics = compute_metrics(rtx, options);

    if rtx.is_coinbase() {
        let fp = extract_wallet_fingerprint(rtx, false);
        let verdict = AuditVerdict {
            level: VerdictLevel::Incomplete,
            headline: "Coinbase block reward transaction".to_string(),
            adversary_narrative: "Coinbase transactions mint newly issued bitcoin and collect block fees; ordinary spend-side privacy heuristics do not apply.".to_string(),
            key_takeaways: vec![
                "No spendable previous inputs exist on a coinbase transaction.".to_string(),
            ],
        };
        let change = ChangeAssessment {
            candidates: Vec::new(),
            has_conflicting_signals: false,
            bip69_suppressed_ordering: false,
            cioh_broken_or_uncertain: false,
            summary: "Not applicable to coinbase transactions.".to_string(),
        };
        return (verdict, Vec::new(), change, fp, metrics);
    }

    let mut findings: Vec<HeuristicFinding> = Vec::new();
    let is_psbt = matches!(rtx.status, TxStatus::UnsignedPsbt);

    // Pre-compute structural signals used across heuristics & conflict rules.
    let bip69_sorted = is_bip69_sorted(rtx);
    let mut fp = extract_wallet_fingerprint(rtx, bip69_sorted);

    // #14 Protocol & L2 Footprints FIRST so Rule 4 (Anchor Exclusion) feeds into
    // CIOH, CoinJoin, Stonewall, PayJoin, Script-Type, Round-Amount, Optimal-Change, and Dust checks.
    let proto = detect_protocol_footprints(rtx, &mut findings);

    // #9 Witness, DER Low-R, Sighash, Multisig, and Tapscript Fingerprint runs early so
    // `SIGHASH_ANYONECANPAY` can feed Rule 2 (CIOH-Breaker Gate).
    let has_anyonecanpay = detect_witness_fingerprint(rtx, options, &mut fp, &mut findings);

    // #10 Equal-Output CoinJoin Detector (excludes dust, anchors, duplicate scripts, and single-owner batches)
    let coinjoin_finding =
        detect_equal_output_coinjoin(rtx, &proto.anchor_inputs, &proto.anchor_outputs, boltzmann);
    let has_coinjoin = coinjoin_finding.is_some();
    if let Some(f) = coinjoin_finding {
        findings.push(f);
    }

    // #11 Stonewall / Fake-CoinJoin Detector (requires non-deterministic equal outputs in Boltzmann)
    let stonewall_finding = if !has_coinjoin {
        detect_stonewall(rtx, &proto.anchor_inputs, &proto.anchor_outputs, boltzmann)
    } else {
        None
    };
    let has_stonewall = stonewall_finding.is_some();
    if let Some(f) = stonewall_finding {
        findings.push(f);
    }

    // #2 Direct Address / scriptPubKey Reuse (computed before Payjoin so self-reuse suppresses false Payjoin)
    let reuse_change_outputs = detect_address_reuse(rtx, is_psbt, &mut findings);
    let has_any_reuse = findings.iter().any(|f| f.id == HeuristicId::AddressReuse);

    // #5 Optimal Change (UIH1) vs. True Unnecessary Input (UIH2)
    // UIH2 emits NO change-output candidate so it never poisons ChangeAssessment or Rule 5.
    let (optimal_change_outputs, has_true_uih2) =
        find_optimal_change_and_uih2(rtx, &proto.anchor_inputs, &proto.anchor_outputs);

    // #12 Payjoin (BIP-78 / BIP-77) Candidate Detector (works for both same-script and mixed-script
    // PayJoins; excludes anchor & dust inputs; never switches off CIOH or certifies StrongAmbiguity alone).
    let payjoin_finding = if !has_coinjoin && !has_stonewall && !has_any_reuse {
        detect_payjoin_candidate(
            rtx,
            &proto.anchor_inputs,
            &proto.anchor_outputs,
            has_true_uih2,
            boltzmann,
        )
    } else {
        None
    };
    let has_payjoin = payjoin_finding.is_some();
    if let Some(f) = payjoin_finding {
        findings.push(f);
    }

    // Rule 2 (CIOH-Breaker Gate): ONLY high-conviction collaborative structures (CoinJoin,
    // verified Stonewall, or cryptographic SIGHASH_ANYONECANPAY) break CIOH and cap change certainty.
    // PayjoinCandidate is probabilistic and never overrides CIOH into StrongAmbiguity on its own.
    let cioh_broken = has_coinjoin || has_stonewall || has_anyonecanpay;

    // #1 Common-Input-Ownership Heuristic (CIOH)
    if let Some(f) = detect_cioh(
        rtx,
        &proto.anchor_inputs,
        cioh_broken,
        has_coinjoin,
        has_stonewall,
        has_anyonecanpay,
        has_payjoin,
        is_psbt,
    ) {
        findings.push(f);
    }

    // #3 Script-Type Mismatch
    let script_mismatch_outputs = detect_script_type_mismatch(
        rtx,
        &proto.anchor_inputs,
        &proto.anchor_outputs,
        cioh_broken,
        is_psbt,
        &mut findings,
    );

    // #4 Round Payment Amount vs. Non-Round Change
    let round_amount_change_outputs = detect_round_payment_amount(
        rtx,
        &proto.anchor_outputs,
        cioh_broken,
        is_psbt,
        &mut findings,
    );

    // Emit #5 Optimal Change (UIH1) or Unnecessary Input (UIH2) finding if triggered.
    if has_true_uih2 {
        findings.push(HeuristicFinding {
            id: HeuristicId::UnnecessaryInput,
            category: FindingCategory::WalletFingerprint,
            confidence: if cioh_broken {
                Confidence::Low
            } else {
                Confidence::Medium
            },
            affected_inputs: non_anchor_input_indices(rtx, &proto.anchor_inputs),
            affected_outputs: Vec::new(),
            headline: "Unnecessary input (UIH2): smallest input was not needed for either output"
                .to_string(),
            explanation: "Dropping the smallest non-anchor input still covers either payment output individually plus fees. Because UIH2 gives no directional evidence about which output is change, no change output is nominated from this signal alone.".to_string(),
            caveats: vec![
                "Could reflect intentional UTXO consolidation during low fees rather than a payment.".to_string(),
                "Could be a Payjoin (BIP-78 / BIP-77) where the receiver contributed an extra input specifically to defeat optimal-change heuristics.".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "Check whether adjusting coin selection avoids unnecessary input linkage.".to_string()
            }),
        });
    } else if !optimal_change_outputs.is_empty() {
        let conf = if cioh_broken {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        findings.push(HeuristicFinding {
            id: HeuristicId::UnnecessaryInput,
            category: FindingCategory::ChangeLeak,
            confidence: conf,
            affected_inputs: non_anchor_input_indices(rtx, &proto.anchor_inputs),
            affected_outputs: optimal_change_outputs.clone(),
            headline: format!(
                "Optimal-change coin selection points to output #{} as likely change",
                optimal_change_outputs[0]
            ),
            explanation: format!(
                "Output #{} is strictly smaller than the smallest non-anchor input while the other payment output required all inputs combined, matching standard single-wallet optimal change (UIH1).",
                optimal_change_outputs[0]
            ),
            caveats: vec![
                "Could reflect intentional consolidation or custom coin selection rather than standard change.".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "Check whether exact-match coin selection avoids creating a change output.".to_string()
            }),
        });
    }

    // #6 BIP-69 Lexicographical Ordering (Rule 3: suppresses positional change heuristics)
    detect_output_ordering(rtx, bip69_sorted, &mut findings);

    // #7 Locktime & Anti-Fee-Sniping Fingerprint
    detect_locktime_fingerprint(
        rtx,
        options.tip_height,
        proto.is_bolt3_commitment,
        &mut fp,
        &mut findings,
    );

    // #8 RBF & Sequence Signaling Fingerprint
    detect_rbf_sequence_fingerprint(rtx, proto.is_bolt3_commitment, &mut fp, &mut findings);

    // #13 Dust Attack / Surveillance Spray (Rule 4: Anchor Exclusion on BOTH inputs & outputs!)
    detect_dust_surveillance(
        rtx,
        &proto.anchor_inputs,
        &proto.anchor_outputs,
        proto.has_runes_op_return,
        is_psbt,
        &mut findings,
    );

    // Append any pre-flight PSBT findings supplied via AuditOptions BEFORE synthesizing the verdict
    // so PSBT safety hazards and derivation warnings are reflected cleanly in Layer 1!
    findings.extend(options.extra_findings.iter().cloned());

    // Conflict-Aware Change Assessment (Rules 1, 2, 3, 5) — strictly Blind-Adversary on-chain view.
    let change_assessment = build_change_assessment(
        rtx,
        &reuse_change_outputs,
        &script_mismatch_outputs,
        &round_amount_change_outputs,
        &optimal_change_outputs,
        bip69_sorted,
        cioh_broken,
    );

    // Rule 1 & Rule 5 finding synchronization: ensure `report.findings` reflects
    // post-conflict-resolution confidence when heuristics contradict each other or
    // contradict deterministic address reuse.
    if change_assessment.has_conflicting_signals || !reuse_change_outputs.is_empty() {
        for finding in &mut findings {
            if finding.category == FindingCategory::ChangeLeak
                && finding.id != HeuristicId::AddressReuse
            {
                let conflicts_with_reuse = !reuse_change_outputs.is_empty()
                    && finding
                        .affected_outputs
                        .iter()
                        .any(|v| !reuse_change_outputs.contains(v));
                if change_assessment.has_conflicting_signals || conflicts_with_reuse {
                    finding.confidence = Confidence::Low;
                }
            }
        }
    }

    // Layer-1 Plain-English Verdict
    let summary = synthesize_verdict(rtx, &findings, &change_assessment, boltzmann, cioh_broken);

    (summary, findings, change_assessment, fp, metrics)
}

fn non_anchor_input_indices(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
) -> Vec<usize> {
    (0..rtx.inputs.len())
        .filter(|idx| !anchor_inputs.contains(idx))
        .collect()
}

fn compute_metrics(rtx: &ResolvedTransaction, options: &AuditOptions) -> TxPrivacyMetrics {
    let (weight_wu, vsize, is_estimated_size) = match (
        options.estimated_signed_weight_wu,
        options.estimated_signed_vsize,
    ) {
        (Some(wu), Some(vb)) => (wu, vb, true),
        (None, Some(vb)) => (vb.saturating_mul(4), vb, true),
        (Some(wu), None) => (wu, wu.div_ceil(4), true),
        (None, None) => (rtx.tx.weight().to_wu(), rtx.tx.vsize() as u64, false),
    };

    let total_input_sats = rtx.total_input_sats();
    let total_output_sats = rtx.total_output_sats().unwrap_or(0);
    let fee_sats = rtx.fee_sats();
    let fee_rate_sat_vb = fee_sats.and_then(|fee| {
        if vsize > 0 {
            Some(fee as f64 / vsize as f64)
        } else {
            None
        }
    });

    let mut output_script_histogram = BTreeMap::new();
    for txout in &rtx.tx.output {
        let cls = ScriptClass::classify(txout.script_pubkey.as_script());
        *output_script_histogram
            .entry(cls.label().to_string())
            .or_insert(0) += 1;
    }

    TxPrivacyMetrics {
        input_count: rtx.tx.input.len(),
        output_count: rtx.tx.output.len(),
        vsize,
        weight_wu,
        is_estimated_size,
        total_input_sats,
        total_output_sats,
        fee_sats,
        fee_rate_sat_vb,
        output_script_histogram,
    }
}

fn extract_wallet_fingerprint(rtx: &ResolvedTransaction, bip69_sorted: bool) -> WalletFingerprint {
    let input_script_types: Vec<ScriptClass> = rtx
        .inputs
        .iter()
        .filter_map(crate::model::ResolvedInput::script_class)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let output_script_types: Vec<ScriptClass> = rtx
        .tx
        .output
        .iter()
        .map(|o| ScriptClass::classify(o.script_pubkey.as_script()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let signals_rbf = rtx.tx.input.iter().any(|i| i.sequence.is_rbf());

    WalletFingerprint {
        tx_version: rtx.tx.version.0,
        locktime: rtx.tx.lock_time.to_consensus_u32(),
        anti_fee_sniping: false,
        signals_rbf,
        bip69_sorted,
        low_r_grinding: None,
        input_script_types,
        output_script_types,
        traits: Vec::new(),
    }
}

/// Strict BIP-69 check: requires >= 2 inputs or >= 2 outputs to be meaningful.
/// Per BIP-69, inputs sort lexicographically by previous txid hash in big-endian
/// display byte order (reversed consensus hash bytes) then `vout` ascending;
/// outputs sort by `(value_sats ascending, scriptPubKey bytes ascending)`.
fn is_bip69_sorted(rtx: &ResolvedTransaction) -> bool {
    if rtx.tx.input.len() < 2 && rtx.tx.output.len() < 2 {
        return false;
    }
    let inputs_ok = rtx.tx.input.windows(2).all(|w| {
        use bitcoin::hashes::Hash;
        let a_bytes = w[0].previous_output.txid.as_byte_array();
        let b_bytes = w[1].previous_output.txid.as_byte_array();
        match a_bytes.iter().rev().cmp(b_bytes.iter().rev()) {
            std::cmp::Ordering::Less => true,
            std::cmp::Ordering::Greater => false,
            std::cmp::Ordering::Equal => w[0].previous_output.vout <= w[1].previous_output.vout,
        }
    });
    let outputs_ok = rtx.tx.output.windows(2).all(|w| {
        (w[0].value.to_sat(), w[0].script_pubkey.as_bytes())
            <= (w[1].value.to_sat(), w[1].script_pubkey.as_bytes())
    });
    inputs_ok && outputs_ok
}

fn detect_equal_output_coinjoin(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
    anchor_outputs: &BTreeSet<usize>,
    boltzmann: &BoltzmannOutcome,
) -> Option<HeuristicFinding> {
    let eligible_inputs: Vec<(usize, Option<&[u8]>)> = rtx
        .inputs
        .iter()
        .enumerate()
        .filter(|(idx, _)| !anchor_inputs.contains(idx))
        .map(|(idx, inp)| {
            (
                idx,
                inp.prevout.as_ref().map(|p| p.script_pubkey.as_bytes()),
            )
        })
        .collect();

    if eligible_inputs.len() < 3 || rtx.tx.output.len() < 3 {
        return None;
    }

    // Filter strictly to non-anchor, non-dust (> 1,000 sats) payment outputs so
    // high-fanout dust sprays (e.g., 50x 546-sat outputs) are never classified as CoinJoin.
    let eligible_outputs: Vec<(usize, u64, &[u8])> = rtx
        .tx
        .output
        .iter()
        .enumerate()
        .filter(|(idx, o)| {
            !anchor_outputs.contains(idx)
                && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
                && o.value.to_sat() > DUST_SURVEILLANCE_MAX_SATS
        })
        .map(|(idx, o)| (idx, o.value.to_sat(), o.script_pubkey.as_bytes()))
        .collect();
    let eligible_vals: Vec<u64> = eligible_outputs.iter().map(|&(_, v, _)| v).collect();
    let equal_sets = find_equal_output_sets(&eligible_vals);

    // Distinct input scripts (when prevouts are known) to reject single-address self-splits.
    let distinct_in_scripts: BTreeSet<&[u8]> =
        eligible_inputs.iter().filter_map(|&(_, spk)| spk).collect();
    if rtx.has_all_prevouts() && distinct_in_scripts.len() < 3 {
        return None;
    }

    // Inspect ALL equal-output denominations (not just `.first()` before script deduplication)
    // and pick the valid CoinJoin denomination with the largest distinct anonymity set.
    let mut best: Option<(u64, usize, Vec<usize>)> = None;
    for (denom_sats, _) in equal_sets {
        let affected_outputs: Vec<usize> = eligible_outputs
            .iter()
            .filter_map(|&(idx, v, _)| (v == denom_sats).then_some(idx))
            .collect();
        let distinct_out_scripts: BTreeSet<&[u8]> = eligible_outputs
            .iter()
            .filter_map(|&(_, v, spk)| (v == denom_sats).then_some(spk))
            .collect();
        let anon_set = distinct_out_scripts.len();
        if anon_set < 3 {
            continue;
        }
        // A k-output equal CoinJoin requires at least `anon_set` participating inputs
        // (rejects 2-in/5-out Whirlpool Tx0 and 2-in/10-out exchange batch payouts).
        if eligible_inputs.len() < anon_set {
            continue;
        }

        // Cross-check Boltzmann when exact results were computed:
        // Require positive entropy AND at least 3 equal-denomination outputs that are NOT
        // deterministically linked to any input (rejects 0-bit-entropy 5x5 whale splits).
        if let BoltzmannOutcome::Computed(res) = boltzmann {
            if res.entropy_bits <= 0.0 || res.combinations <= 1 {
                continue;
            }
            let ambiguous_eq_outputs = affected_outputs
                .iter()
                .filter(|&&vout| output_has_no_deterministic_input_link(res, vout))
                .count();
            if ambiguous_eq_outputs < 3 {
                continue;
            }
        }

        let replace = match &best {
            None => true,
            Some((best_denom, best_anon, _)) => {
                anon_set > *best_anon || (anon_set == *best_anon && denom_sats > *best_denom)
            }
        };
        if replace {
            best = Some((denom_sats, anon_set, affected_outputs));
        }
    }

    let (denom_sats, anon_set, affected_outputs) = best?;

    let style = if eligible_inputs.len() == 5 && eligible_outputs.len() == 5 && anon_set == 5 {
        "Whirlpool 5x5-style equal-output CoinJoin"
    } else if eligible_inputs.len() == 8 && eligible_outputs.len() == 8 && anon_set == 8 {
        "Whirlpool 8x8-style equal-output CoinJoin"
    } else if anon_set >= 10 {
        "Large collaborative CoinJoin (WabiSabi / JoinMarket style)"
    } else {
        "Equal-output CoinJoin structure"
    };

    Some(HeuristicFinding {
        id: HeuristicId::EqualOutputCoinJoin,
        category: FindingCategory::PrivacyPreserving,
        confidence: Confidence::High,
        affected_inputs: eligible_inputs.iter().map(|&(i, _)| i).collect(),
        affected_outputs,
        headline: format!("{style} ({anon_set} equal outputs of {denom_sats} sats)"),
        explanation: format!(
            "{anon_set} outputs to distinct addresses share the exact denomination of {denom_sats} satoshis alongside {} participating inputs. Collaborative CoinJoins intentionally break the Common-Input-Ownership heuristic.",
            eligible_inputs.len()
        ),
        caveats: vec![
            "Batch payouts from an exchange or payroll processor with many inputs can occasionally mimic equal-output structure.".to_string(),
            "Post-mix spending behavior (re-combining outputs or toxic change) can undermine CoinJoin privacy.".to_string(),
        ],
        mitigation: None,
    })
}

/// Returns `true` if `vout` appears in `res.output_indices` and has NO input `i`
/// with `link_counts[i][col] == combinations`.
fn output_has_no_deterministic_input_link(
    res: &crate::boltzmann::BoltzmannResult,
    vout: usize,
) -> bool {
    if res.combinations <= 1 {
        return false;
    }
    let Some(col) = res.output_indices.iter().position(|&v| v == vout) else {
        return false;
    };
    !res.link_counts
        .iter()
        .any(|row| row.get(col).copied().unwrap_or(0) == res.combinations)
}

fn detect_stonewall(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
    anchor_outputs: &BTreeSet<usize>,
    boltzmann: &BoltzmannOutcome,
) -> Option<HeuristicFinding> {
    let eligible_inputs = non_anchor_input_indices(rtx, anchor_inputs);
    let eligible_outputs: Vec<(usize, u64, &[u8])> = rtx
        .tx
        .output
        .iter()
        .enumerate()
        .filter(|(idx, o)| {
            !anchor_outputs.contains(idx)
                && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
                && o.value.to_sat() > DUST_SURVEILLANCE_MAX_SATS
        })
        .map(|(idx, o)| (idx, o.value.to_sat(), o.script_pubkey.as_bytes()))
        .collect();
    if eligible_inputs.len() < 2 || eligible_outputs.len() < 3 || eligible_outputs.len() > 4 {
        return None;
    }
    let vals: Vec<u64> = eligible_outputs.iter().map(|&(_, v, _)| v).collect();
    let equal_sets = find_equal_output_sets(&vals);
    if equal_sets.len() != 1 || equal_sets[0].1 != 2 {
        return None;
    }
    let denom = equal_sets[0].0;
    let distinct_scripts: BTreeSet<&[u8]> = eligible_outputs
        .iter()
        .filter_map(|&(_, v, spk)| (v == denom).then_some(spk))
        .collect();
    if distinct_scripts.len() != 2 {
        return None;
    }
    let affected_outputs: Vec<usize> = eligible_outputs
        .iter()
        .filter_map(|&(i, v, _)| (v == denom).then_some(i))
        .collect();

    // Verify in Boltzmann that BOTH equal outputs are genuinely ambiguous (no input
    // links deterministically to either equal output with probability 1.0); positive
    // transaction entropy alone is insufficient when the equal pair stays pinned to one input.
    let BoltzmannOutcome::Computed(res) = boltzmann else {
        return None;
    };
    if res.entropy_bits <= 0.0
        || !affected_outputs
            .iter()
            .all(|&vout| output_has_no_deterministic_input_link(res, vout))
    {
        return None;
    }

    Some(HeuristicFinding {
        id: HeuristicId::StonewallPattern,
        category: FindingCategory::PrivacyPreserving,
        confidence: Confidence::Medium,
        affected_inputs: eligible_inputs,
        affected_outputs,
        headline: format!("Stonewall / pseudo-CoinJoin pattern (2 equal outputs of {denom} sats)"),
        explanation: "Two equal-value outputs to distinct addresses with non-deterministic Boltzmann links paired with 1 to 2 change outputs match the Samourai / Sparrow Stonewall pattern, creating plausible deniability between a single-party spend and a 2-party mini-CoinJoin.".to_string(),
        caveats: vec![
            "A single-party Stonewall transaction still comes from one wallet even though it looks like a 2-party CoinJoin on chain.".to_string(),
        ],
        mitigation: None,
    })
}

/// Separate Optimal Change (UIH1: `min_input` was required for one payment output
/// and strictly exceeds the other) from True Unnecessary Input (UIH2: removing
/// `min_input` still covers EITHER payment output individually plus fee + non-payment outputs).
///
/// Returns `(uih1_change_vouts, has_true_uih2)`. Under UIH2, `uih1_change_vouts` is
/// always empty because UIH2 provides zero directional evidence about which output is change.
fn find_optimal_change_and_uih2(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
    anchor_outputs: &BTreeSet<usize>,
) -> (Vec<usize>, bool) {
    if !rtx.has_all_prevouts() {
        return (Vec::new(), false);
    }
    let eligible_inputs: Vec<u64> = rtx
        .inputs
        .iter()
        .enumerate()
        .filter(|(idx, _)| !anchor_inputs.contains(idx))
        .filter_map(|(_, i)| i.value_sats())
        .filter(|&v| v > 0)
        .collect();
    if eligible_inputs.len() < 2 {
        return (Vec::new(), false);
    }

    let mut payment_outputs: Vec<(usize, u64)> = Vec::new();
    let mut non_payment_out_sats: u64 = 0;
    for (idx, o) in rtx.tx.output.iter().enumerate() {
        let val = o.value.to_sat();
        if !anchor_outputs.contains(&idx)
            && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
        {
            payment_outputs.push((idx, val));
        } else {
            non_payment_out_sats = non_payment_out_sats.saturating_add(val);
        }
    }
    if payment_outputs.len() != 2 {
        return (Vec::new(), false);
    }
    let Some(total_in) = rtx.total_input_sats() else {
        return (Vec::new(), false);
    };
    let Some(fee) = rtx.fee_sats() else {
        return (Vec::new(), false);
    };
    let Some(&min_input) = eligible_inputs.iter().min() else {
        return (Vec::new(), false);
    };
    let reduced_in = total_in.saturating_sub(min_input);
    let overhead = fee.saturating_add(non_payment_out_sats);
    let (i0, v0) = payment_outputs[0];
    let (i1, v1) = payment_outputs[1];

    let covers_0 = reduced_in >= v0.saturating_add(overhead);
    let covers_1 = reduced_in >= v1.saturating_add(overhead);

    if covers_0 && covers_1 {
        // True Unnecessary Input (UIH2): smallest input wasn't needed for EITHER output!
        // Emit NO change candidate so ChangeAssessment & Rule 5 are never poisoned.
        (Vec::new(), true)
    } else if covers_0 && !covers_1 {
        // `min_input` WAS required to pay `v1`; `i0` is the Optimal Change candidate (UIH1).
        (vec![i0], false)
    } else if covers_1 && !covers_0 {
        // `min_input` WAS required to pay `v0`; `i1` is the Optimal Change candidate (UIH1).
        (vec![i1], false)
    } else {
        (Vec::new(), false)
    }
}

fn detect_payjoin_candidate(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
    anchor_outputs: &BTreeSet<usize>,
    has_true_uih2: bool,
    boltzmann: &BoltzmannOutcome,
) -> Option<HeuristicFinding> {
    if !rtx.has_all_prevouts() {
        return None;
    }

    // Exclude anchor inputs and reject transactions sweeping dust inputs (dust sweeps are
    // surveillance risks, not PayJoins).
    let non_anchor_inputs: Vec<(usize, u64, Option<ScriptClass>)> = rtx
        .inputs
        .iter()
        .enumerate()
        .filter(|(idx, _)| !anchor_inputs.contains(idx))
        .filter_map(|(idx, i)| Some((idx, i.value_sats()?, i.script_class())))
        .collect();
    if non_anchor_inputs.len() < 2 {
        return None;
    }
    if non_anchor_inputs
        .iter()
        .any(|&(_, val, _)| val <= DUST_SURVEILLANCE_MAX_SATS)
    {
        return None;
    }

    let payment_outputs: Vec<usize> = rtx
        .tx
        .output
        .iter()
        .enumerate()
        .filter(|(idx, o)| {
            !anchor_outputs.contains(idx)
                && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
                && o.value.to_sat() > DUST_SURVEILLANCE_MAX_SATS
        })
        .map(|(idx, _)| idx)
        .collect();
    if payment_outputs.len() != 2 {
        return None;
    }

    let input_classes: BTreeSet<ScriptClass> = non_anchor_inputs
        .iter()
        .filter_map(|&(_, _, cls)| cls)
        .collect();
    let mixed_input_scripts = input_classes.len() >= 2;
    let positive_entropy = matches!(
        boltzmann,
        BoltzmannOutcome::Computed(res) if res.entropy_bits > 0.0
    );

    // Require positive Boltzmann entropy on a 2-payment-output spend (captures both
    // same-script BIP-78/77 PayJoins and mixed-script PayJoins, including fee-split cases
    // where UIH2 is borderline while a 2-party partition still balances).
    if !positive_entropy {
        return None;
    }

    let confidence = if mixed_input_scripts && has_true_uih2 {
        Confidence::Medium
    } else {
        Confidence::Low
    };
    let explanation = if mixed_input_scripts {
        "Unnecessary input (UIH2) with positive Boltzmann entropy and mixed input script types is consistent with a Payjoin (BIP-78 / BIP-77) where the receiver contributed an input. Because single-wallet migrations can look identical on chain, this signal is advisory and does not prove multi-party ownership.".to_string()
    } else {
        "Unnecessary input (UIH2) with positive Boltzmann entropy on a 2-output spend is consistent with a same-script Payjoin (BIP-78 / BIP-77) where sender and receiver both contributed inputs. Single-wallet consolidation can produce the exact same footprint.".to_string()
    };

    Some(HeuristicFinding {
        id: HeuristicId::PayjoinCandidate,
        category: FindingCategory::PrivacyPreserving,
        confidence,
        affected_inputs: non_anchor_inputs.iter().map(|&(i, _, _)| i).collect(),
        affected_outputs: payment_outputs,
        headline: "Possible Payjoin (BIP-78 / BIP-77) candidate".to_string(),
        explanation,
        caveats: vec![
            "Real PayJoins are designed to look indistinguishable from ordinary single-wallet spends; UIH2 + positive entropy is a weak candidate signal, not proof.".to_string(),
            "Could be a single wallet intentionally consolidating UTXOs during low fees or migrating script types.".to_string(),
        ],
        mitigation: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn detect_cioh(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
    cioh_broken: bool,
    has_coinjoin: bool,
    has_stonewall: bool,
    has_anyonecanpay: bool,
    has_payjoin: bool,
    is_psbt: bool,
) -> Option<HeuristicFinding> {
    let eligible_inputs = non_anchor_input_indices(rtx, anchor_inputs);
    if eligible_inputs.len() < 2 {
        return None;
    }

    if rtx.has_all_prevouts() {
        let distinct_scripts: BTreeSet<&[u8]> = eligible_inputs
            .iter()
            .filter_map(|&idx| {
                rtx.inputs
                    .get(idx)
                    .and_then(|i| i.prevout.as_ref())
                    .map(|p| p.script_pubkey.as_bytes())
            })
            .collect();
        if distinct_scripts.len() < 2 {
            // All non-anchor inputs come from the exact same scriptPubKey -> covered by AddressReuse.
            return None;
        }
    }

    let (confidence, headline, explanation) = if has_coinjoin {
        (
            Confidence::Low,
            format!(
                "Common-Input-Ownership likely broken by CoinJoin ({} inputs)",
                eligible_inputs.len()
            ),
            "Multiple inputs are spent together, but equal-output CoinJoin structure indicates multiple independent participants. Clustering these inputs under one owner is unreliable.".to_string(),
        )
    } else if has_anyonecanpay {
        (
            Confidence::Low,
            format!(
                "Common-Input-Ownership weakened by SIGHASH_ANYONECANPAY ({} inputs)",
                eligible_inputs.len()
            ),
            "At least one input uses SIGHASH_ANYONECANPAY, which cryptographically permits independent parties to combine inputs in one transaction (such as crowdfunding, CoinJoin, or open-market PSBTs).".to_string(),
        )
    } else if has_stonewall {
        (
            Confidence::Low,
            format!(
                "Common-Input-Ownership ambiguous ({} inputs, Stonewall pattern)",
                eligible_inputs.len()
            ),
            "Multiple inputs are spent together, though verified Stonewall structure creates ambiguity between a single wallet and a 2-party collaborative spend.".to_string(),
        )
    } else if !rtx.has_all_prevouts() {
        (
            Confidence::Medium,
            format!(
                "Common-Input-Ownership likely links {} inputs (prevouts unresolved)",
                eligible_inputs.len()
            ),
            format!(
                "Spending {} UTXOs together typically allows chain analysts to cluster them under one wallet, though input prevouts were unavailable to verify whether any share an identical reused address.",
                eligible_inputs.len()
            ),
        )
    } else if has_payjoin {
        (
            Confidence::Medium,
            format!(
                "Common-Input-Ownership links {} inputs (possible Payjoin caveat)",
                eligible_inputs.len()
            ),
            format!(
                "Spending {} distinct UTXOs together normally clusters them under one wallet, though UIH2 and positive Boltzmann entropy leave open the possibility of a BIP-78/77 Payjoin.",
                eligible_inputs.len()
            ),
        )
    } else {
        (
            Confidence::High,
            format!(
                "Common-Input-Ownership links {} distinct inputs",
                eligible_inputs.len()
            ),
            format!(
                "Spending {} distinct UTXOs in one transaction allows chain analysts to cluster those inputs as controlled by the same wallet.",
                eligible_inputs.len()
            ),
        )
    };

    Some(HeuristicFinding {
        id: HeuristicId::CommonInputOwnership,
        category: FindingCategory::ClusterLink,
        confidence,
        affected_inputs: eligible_inputs,
        affected_outputs: Vec::new(),
        headline,
        explanation,
        caveats: vec![
            "CIOH is a heuristic, not a consensus rule; Payjoin (BIP-78/77), CoinJoin, and multi-party PSBTs break it.".to_string(),
        ],
        mitigation: if is_psbt && !cioh_broken {
            Some(
                "Avoid combining UTXOs from separate privacy origins (such as KYC exchange withdrawals and peer-to-peer coins) in the same transaction.".to_string(),
            )
        } else {
            None
        },
    })
}

fn detect_address_reuse(
    rtx: &ResolvedTransaction,
    is_psbt: bool,
    findings: &mut Vec<HeuristicFinding>,
) -> Vec<usize> {
    let mut input_scripts: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    for (idx, inp) in rtx.inputs.iter().enumerate() {
        if let Some(ref p) = inp.prevout {
            let cls = ScriptClass::classify(p.script_pubkey.as_script());
            if cls.is_payment_like() {
                input_scripts
                    .entry(p.script_pubkey.as_bytes())
                    .or_default()
                    .push(idx);
            }
        }
    }

    let mut reuse_change_outputs = Vec::new();
    let mut affected_in = BTreeSet::new();

    // Case A: Output pays back to an input scriptPubKey (self-change address reuse).
    for (vout, txout) in rtx.tx.output.iter().enumerate() {
        let cls = ScriptClass::classify(txout.script_pubkey.as_script());
        if !cls.is_payment_like() {
            continue;
        }
        if let Some(in_indices) = input_scripts.get(txout.script_pubkey.as_bytes()) {
            reuse_change_outputs.push(vout);
            for &ii in in_indices {
                affected_in.insert(ii);
            }
        }
    }

    if !reuse_change_outputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::AddressReuse,
            category: FindingCategory::ChangeLeak,
            confidence: Confidence::Deterministic,
            affected_inputs: affected_in.into_iter().collect(),
            affected_outputs: reuse_change_outputs.clone(),
            headline: "Direct address reuse exposes change output".to_string(),
            explanation: "One or more outputs send bitcoin straight back to an input address already spent in this transaction, deterministically identifying wallet change and linking both sides.".to_string(),
            caveats: vec![
                "Reusing an address also exposes the public key on chain once spent, weakening both privacy and quantum-resistance hygiene.".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "Send change to a fresh, unused change address from your wallet instead of reusing an input address.".to_string()
            }),
        });
    }

    // Case B: Multiple inputs share the exact same scriptPubKey.
    let reused_inputs: Vec<usize> = input_scripts
        .values()
        .filter(|v| v.len() >= 2)
        .flat_map(|v| v.iter().copied())
        .collect();
    if !reused_inputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::AddressReuse,
            category: FindingCategory::ClusterLink,
            confidence: Confidence::Deterministic,
            affected_inputs: reused_inputs,
            affected_outputs: Vec::new(),
            headline: "Multiple inputs spend from the same reused address".to_string(),
            explanation: "Two or more inputs share an identical locking script, proving those UTXOs were received at the same reused address.".to_string(),
            caveats: vec![
                "Address reuse across separate deposits permanently merges their histories on chain.".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "Generate a new receive address for every incoming payment going forward.".to_string()
            }),
        });
    }

    // Case C: Duplicate scriptPubKey across outputs.
    let mut out_scripts: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    for (vout, txout) in rtx.tx.output.iter().enumerate() {
        let cls = ScriptClass::classify(txout.script_pubkey.as_script());
        if cls.is_payment_like() {
            out_scripts
                .entry(txout.script_pubkey.as_bytes())
                .or_default()
                .push(vout);
        }
    }
    let dup_outputs: Vec<usize> = out_scripts
        .values()
        .filter(|v| v.len() >= 2)
        .flat_map(|v| v.iter().copied())
        .collect();
    if !dup_outputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::AddressReuse,
            category: FindingCategory::ClusterLink,
            confidence: Confidence::Deterministic,
            affected_inputs: Vec::new(),
            affected_outputs: dup_outputs,
            headline: "Duplicate destination address across multiple outputs".to_string(),
            explanation: "Two or more outputs lock funds to the exact same scriptPubKey within this transaction.".to_string(),
            caveats: vec![
                "Occasional wallet protocols split UTXOs to the same script intentionally, though distinct addresses are better for privacy.".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "Use distinct fresh addresses for separate outputs.".to_string()
            }),
        });
    }

    reuse_change_outputs
}

fn detect_script_type_mismatch(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
    anchor_outputs: &BTreeSet<usize>,
    cioh_broken: bool,
    is_psbt: bool,
    findings: &mut Vec<HeuristicFinding>,
) -> Vec<usize> {
    if !rtx.has_all_prevouts() || rtx.tx.output.len() < 2 {
        return Vec::new();
    }
    let in_classes: BTreeSet<ScriptClass> = rtx
        .inputs
        .iter()
        .enumerate()
        .filter(|(idx, _)| !anchor_inputs.contains(idx))
        .filter_map(|(_, i)| i.script_class())
        .collect();
    if in_classes.len() != 1 {
        return Vec::new();
    }
    let Some(&in_class) = in_classes.iter().next() else {
        return Vec::new();
    };

    let payment_outputs: Vec<(usize, ScriptClass)> = rtx
        .tx
        .output
        .iter()
        .enumerate()
        .filter(|(i, _)| !anchor_outputs.contains(i))
        .map(|(i, o)| (i, ScriptClass::classify(o.script_pubkey.as_script())))
        .filter(|&(_, c)| c.is_payment_like())
        .collect();
    if payment_outputs.len() < 2 {
        return Vec::new();
    }

    let matching: Vec<usize> = payment_outputs
        .iter()
        .filter_map(|&(i, c)| (c == in_class).then_some(i))
        .collect();
    let differing: Vec<usize> = payment_outputs
        .iter()
        .filter_map(|&(i, c)| (c != in_class).then_some(i))
        .collect();

    if matching.len() == 1 && !differing.is_empty() {
        let change_vout = matching[0];
        let conf = if cioh_broken {
            Confidence::Low
        } else {
            Confidence::High
        };
        findings.push(HeuristicFinding {
            id: HeuristicId::ScriptTypeMismatch,
            category: FindingCategory::ChangeLeak,
            confidence: conf,
            affected_inputs: non_anchor_input_indices(rtx, anchor_inputs),
            affected_outputs: vec![change_vout],
            headline: format!(
                "Script-type match points to output #{change_vout} ({}) as likely change",
                in_class.label()
            ),
            explanation: format!(
                "All non-anchor inputs use {} while only output #{change_vout} matches {}. Wallets almost always return change to their own script type.",
                in_class.label(),
                in_class.label()
            ),
            caveats: vec![
                "Can false-positive during wallet upgrades or migrations (for example, sweeping P2WPKH coins into a new P2TR wallet).".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "To avoid script-type change leaks, pay from a wallet using the same address type as the recipient, use exact-match coin selection (changeless spend), or use a Payjoin / Stonewall spend.".to_string()
            }),
        });
        return vec![change_vout];
    }

    Vec::new()
}

fn trailing_zero_tier(sats: u64) -> u32 {
    if sats == 0 {
        return 0;
    }
    let mut n = sats;
    let mut zeros = 0u32;
    while n.is_multiple_of(10) {
        n /= 10;
        zeros += 1;
    }
    zeros
}

fn detect_round_payment_amount(
    rtx: &ResolvedTransaction,
    anchor_outputs: &BTreeSet<usize>,
    cioh_broken: bool,
    is_psbt: bool,
    findings: &mut Vec<HeuristicFinding>,
) -> Vec<usize> {
    let payment_outputs: Vec<(usize, u64)> = rtx
        .tx
        .output
        .iter()
        .enumerate()
        .filter(|(i, o)| {
            !anchor_outputs.contains(i)
                && ScriptClass::classify(o.script_pubkey.as_script()).is_payment_like()
        })
        .map(|(i, o)| (i, o.value.to_sat()))
        .collect();
    if payment_outputs.len() != 2 {
        return Vec::new();
    }
    let (i0, v0) = payment_outputs[0];
    let (i1, v1) = payment_outputs[1];
    if v0 == v1 {
        return Vec::new();
    }
    let z0 = trailing_zero_tier(v0);
    let z1 = trailing_zero_tier(v1);

    // Require one output to be cleanly round (>= 10,000 sats multiple, i.e., >= 4 trailing zeros),
    // at least 3 orders of magnitude rounder than the other output, AND the candidate change output
    // to actually have irregular trailing digits (`z_change <= 2`, so 10,000 sats is never called "irregular").
    let (payment_idx, change_idx, pay_val) = if z0 >= 4 && z0 >= z1 + 3 && z1 <= 2 {
        (i0, i1, v0)
    } else if z1 >= 4 && z1 >= z0 + 3 && z0 <= 2 {
        (i1, i0, v1)
    } else {
        return Vec::new();
    };

    let conf = if cioh_broken {
        Confidence::Low
    } else {
        Confidence::Medium
    };

    findings.push(HeuristicFinding {
        id: HeuristicId::RoundPaymentAmount,
        category: FindingCategory::ChangeLeak,
        confidence: conf,
        affected_inputs: Vec::new(),
        affected_outputs: vec![change_idx],
        headline: format!(
            "Round payment on output #{payment_idx} ({pay_val} sats) suggests output #{change_idx} is change"
        ),
        explanation: format!(
            "Output #{payment_idx} is an exact round bitcoin/satoshi amount while output #{change_idx} carries irregular trailing digits, a common hallmark of unrounded change after deducting fees."
        ),
        caveats: vec![
            "Fiat-denominated payments converted at spot BTC/USD rates are rarely round in satoshis, so this heuristic only applies to BTC-denominated transfers.".to_string(),
            "Never treat round amounts as deterministic proof on their own.".to_string(),
        ],
        mitigation: is_psbt.then(|| {
            "Avoid exact round BTC amounts when privacy matters, or use exact-match coin selection (changeless spend) to eliminate the change output.".to_string()
        }),
    });

    vec![change_idx]
}

fn detect_output_ordering(
    rtx: &ResolvedTransaction,
    bip69_sorted: bool,
    findings: &mut Vec<HeuristicFinding>,
) {
    if bip69_sorted {
        // A 1-in/2-out tx has a 50% chance of appearing BIP-69 sorted by pure luck.
        let conf = if rtx.tx.input.len() >= 3 || rtx.tx.output.len() >= 3 {
            Confidence::Medium
        } else {
            Confidence::Low
        };
        findings.push(HeuristicFinding {
            id: HeuristicId::OutputOrdering,
            category: FindingCategory::WalletFingerprint,
            confidence: conf,
            affected_inputs: Vec::new(),
            affected_outputs: Vec::new(),
            headline: "Inputs and outputs follow BIP-69 lexicographical sorting".to_string(),
            explanation: "Strict BIP-69 sorting removes positional change leaks (Rule 3), though it narrows the wallet fingerprint to software that enables BIP-69 (such as Sparrow, Electrum, or Wasabi-derived tools).".to_string(),
            caveats: vec![
                "Small 1-in/2-out transactions have a 50% chance of appearing BIP-69 sorted purely by random shuffle.".to_string(),
            ],
            mitigation: None,
        });
    }
}

fn detect_locktime_fingerprint(
    rtx: &ResolvedTransaction,
    tip_height: Option<u32>,
    is_bolt3_commitment: bool,
    fp: &mut WalletFingerprint,
    findings: &mut Vec<HeuristicFinding>,
) {
    if is_bolt3_commitment {
        // BOLT #3 encodes the obfuscated commitment number in `nLockTime` (`0x20xxxxxx`),
        // not a block-height anti-fee-sniping locktime.
        return;
    }

    let lt = rtx.tx.lock_time.to_consensus_u32();
    let locktime_enabled = rtx.tx.input.iter().any(|i| i.sequence != Sequence::MAX);
    if lt == 0 {
        fp.traits
            .push("nLockTime = 0 (no anti-fee-sniping)".to_string());
        findings.push(HeuristicFinding {
            id: HeuristicId::LocktimeFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::Informational,
            affected_inputs: Vec::new(),
            affected_outputs: Vec::new(),
            headline: "nLockTime is 0 (no anti-fee-sniping)".to_string(),
            explanation: "Bitcoin Core, Sparrow, and Electrum typically set nLockTime near the current block height for anti-fee-sniping. A zero locktime often points to exchange withdrawals, hardware-light mobile wallets, or older libraries.".to_string(),
            caveats: vec![
                "Some privacy wallets randomize or disable locktime explicitly.".to_string(),
            ],
            mitigation: None,
        });
        return;
    }

    // Height-based locktime (< 500_000_000)
    if lt < 500_000_000 {
        let anti_snipe_detail = match rtx.status {
            TxStatus::Confirmed { block_height, .. } => {
                // Consensus requires `nLockTime < block_height` when locktime is enabled
                // (a tx with `nLockTime == h` is only final at height `h + 1`).
                if locktime_enabled && lt < block_height {
                    let delta = block_height - lt;
                    if delta <= ANTI_FEE_SNIPING_MAX_DELTA {
                        fp.anti_fee_sniping = true;
                        format!(
                            "nLockTime {lt} is {delta} block(s) behind confirmation height {block_height} (anti-fee-sniping)"
                        )
                    } else {
                        format!("Height-based nLockTime {lt} (confirmed at {block_height})")
                    }
                } else if !locktime_enabled {
                    format!("Height-based nLockTime {lt} (disabled by final nSequence 0xFFFFFFFF)")
                } else {
                    format!("Height-based nLockTime {lt} (confirmed at {block_height})")
                }
            }
            TxStatus::UnsignedPsbt | TxStatus::Mempool { .. } => {
                if !locktime_enabled {
                    format!("Height-based nLockTime {lt} (disabled by final nSequence 0xFFFFFFFF)")
                } else if let Some(tip) = tip_height {
                    if lt <= tip && tip - lt <= ANTI_FEE_SNIPING_MAX_DELTA {
                        fp.anti_fee_sniping = true;
                        format!(
                            "nLockTime {lt} is {} block(s) behind tip {tip} (anti-fee-sniping)",
                            tip - lt
                        )
                    } else if lt > tip {
                        format!("Future height-based nLockTime {lt} (tip is {tip})")
                    } else {
                        format!("Historical height-based nLockTime {lt} (tip is {tip})")
                    }
                } else if lt >= 500_000 {
                    fp.anti_fee_sniping = true;
                    format!(
                        "Height-based nLockTime {lt} (consistent with anti-fee-sniping; tip height not supplied)"
                    )
                } else {
                    format!("Low height-based nLockTime {lt} (not near modern chain tip)")
                }
            }
        };

        fp.traits.push(anti_snipe_detail.clone());
        findings.push(HeuristicFinding {
            id: HeuristicId::LocktimeFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::Informational,
            affected_inputs: Vec::new(),
            affected_outputs: Vec::new(),
            headline: anti_snipe_detail,
            explanation: "Setting nLockTime near the current block height (sometimes with a small random past offset) is the standard anti-fee-sniping behavior of Bitcoin Core, Sparrow, Electrum, and BDK-based wallets.".to_string(),
            caveats: vec![
                "Shared across many modern wallets, so this narrows wallet class rather than identifying one unique client.".to_string(),
            ],
            mitigation: None,
        });
    } else {
        fp.traits.push(format!("Timestamp-based nLockTime ({lt})"));
        findings.push(HeuristicFinding {
            id: HeuristicId::LocktimeFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::Low,
            affected_inputs: Vec::new(),
            affected_outputs: Vec::new(),
            headline: format!("Unusual timestamp-based nLockTime ({lt})"),
            explanation: "Most modern wallets use block-height locktimes (< 500,000,000); UNIX-timestamp locktimes stand out as a rarer wallet or contract fingerprint.".to_string(),
            caveats: vec![
                "Time-locked inheritance or escrow scripts legitimately use timestamp locktimes.".to_string(),
            ],
            mitigation: None,
        });
    }
}

fn detect_rbf_sequence_fingerprint(
    rtx: &ResolvedTransaction,
    is_bolt3_commitment: bool,
    fp: &mut WalletFingerprint,
    findings: &mut Vec<HeuristicFinding>,
) {
    if is_bolt3_commitment {
        return;
    }

    let mut seqs: BTreeSet<u32> = BTreeSet::new();
    let mut csv_inputs: Vec<usize> = Vec::new();
    for (idx, inp) in rtx.tx.input.iter().enumerate() {
        let raw = inp.sequence.0;
        seqs.insert(raw);
        // BIP-68 CSV is only meaningful when nVersion >= 2, disable bit (1 << 31) is clear,
        // AND the masked relative locktime value (low 16 bits) is non-zero (`nSequence == 0`
        // is a 0-block no-op commonly set by older wallets to enable nLockTime + RBF).
        if rtx.tx.version.0 >= 2 && inp.sequence.is_relative_lock_time() && (raw & 0x0000_FFFF) > 0
        {
            csv_inputs.push(idx);
        }
    }

    if !csv_inputs.is_empty() {
        let detail = format!(
            "Active BIP-68 relative timelock (CSV) on {} input(s)",
            csv_inputs.len()
        );
        fp.traits.push(detail.clone());
        findings.push(HeuristicFinding {
            id: HeuristicId::RbfSequenceFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::Medium,
            affected_inputs: csv_inputs,
            affected_outputs: Vec::new(),
            headline: detail,
            explanation: "A non-zero BIP-68 relative timelock in nSequence indicates a CSV-encumbered spend (such as a Lightning channel sweep, vault delay, or inheritance recovery path).".to_string(),
            caveats: vec![
                "Standard payment wallets normally use 0xFFFFFFFD, 0xFFFFFFFE, or 0xFFFFFFFF.".to_string(),
            ],
            mitigation: None,
        });
    }

    let uniform_or_mixed = if seqs.len() > 1 {
        Some((
            Confidence::Medium,
            (0..rtx.tx.input.len()).collect(),
            "Mixed nSequence values across inputs".to_string(),
        ))
    } else if seqs.contains(&0xFFFF_FFFD) {
        Some((
            Confidence::Informational,
            Vec::new(),
            "Uniform nSequence 0xFFFFFFFD (BIP-125 RBF, Core/Sparrow/BDK default)".to_string(),
        ))
    } else if seqs.contains(&0xFFFF_FFFE) {
        Some((
            Confidence::Informational,
            Vec::new(),
            "Uniform nSequence 0xFFFFFFFE (non-RBF with nLockTime enabled)".to_string(),
        ))
    } else if seqs.contains(&Sequence::MAX.0) {
        Some((
            Confidence::Informational,
            Vec::new(),
            "Uniform nSequence 0xFFFFFFFF (final, no RBF or nLockTime)".to_string(),
        ))
    } else if seqs.contains(&0) {
        Some((
            Confidence::Informational,
            Vec::new(),
            "Uniform nSequence 0x00000000 (RBF + nLockTime enabled, legacy/custom stack)"
                .to_string(),
        ))
    } else {
        None
    };

    if let Some((conf, affected_inputs, detail)) = uniform_or_mixed {
        fp.traits.push(detail.clone());
        findings.push(HeuristicFinding {
            id: HeuristicId::RbfSequenceFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: conf,
            affected_inputs,
            affected_outputs: Vec::new(),
            headline: detail,
            explanation: "Input nSequence conventions distinguish BIP-125 RBF wallets (0xFFFFFFFD), locktime-only wallets (0xFFFFFFFE), legacy/exchange stacks (0xFFFFFFFF), and multi-party transactions with mixed sequences.".to_string(),
            caveats: vec![
                "Mixed nSequence values can also arise from spending a BIP-68 timelocked UTXO alongside an ordinary UTXO in the same wallet.".to_string(),
            ],
            mitigation: None,
        });
    }
}

/// Parse DER ECDSA signature bytes (`[0x30, total_len, 0x02, r_len, ... , sighash]`)
/// and return `(r_len, sighash_byte)` if structurally valid.
fn parse_der_ecdsa_sig(sig: &[u8]) -> Option<(u8, u8)> {
    // Shortest valid DER sig + 1-byte sighash is ~9 bytes; realistic Bitcoin sigs are 64..=74 bytes.
    if sig.len() < 9 || sig.len() > 75 || sig[0] != 0x30 {
        return None;
    }
    let body_len = usize::from(sig[1]);
    // Must match `0x30 + len + body + 1-byte sighash`.
    if body_len + 3 != sig.len() {
        return None;
    }
    if sig[2] != 0x02 {
        return None;
    }
    let r_len = sig[3];
    let s_tag_idx = 4usize.checked_add(usize::from(r_len))?;
    if s_tag_idx + 2 >= sig.len() || sig[s_tag_idx] != 0x02 {
        return None;
    }
    let s_len = sig[s_tag_idx + 1];
    let expected_end = s_tag_idx + 2 + usize::from(s_len);
    if expected_end + 1 != sig.len() {
        return None;
    }
    Some((r_len, sig[expected_end]))
}

/// Inspect witness / scriptSig / PSBT witness hints for Heuristic #9.
/// Returns `true` if any input uses `SIGHASH_ANYONECANPAY` (a cryptographic CIOH-breaker).
fn detect_witness_fingerprint(
    rtx: &ResolvedTransaction,
    options: &AuditOptions,
    fp: &mut WalletFingerprint,
    findings: &mut Vec<HeuristicFinding>,
) -> bool {
    let mut ecdsa_r_lens: Vec<u8> = Vec::new();
    let mut taproot_keypath = 0usize;
    let mut taproot_scriptpath = 0usize;
    let mut multisig_inputs: BTreeSet<usize> = BTreeSet::new();
    let mut anyonecanpay_inputs: BTreeSet<usize> = BTreeSet::new();
    let mut unusual_sighash_inputs: BTreeSet<usize> = BTreeSet::new();

    for (idx, txin) in rtx.tx.input.iter().enumerate() {
        let cls = rtx
            .inputs
            .get(idx)
            .and_then(crate::model::ResolvedInput::script_class);

        // Extract DER signatures & legacy multisig from scriptSig (P2PKH, P2PK, P2SH, BareMultisig).
        if !txin.script_sig.is_empty() {
            let mut pushes: Vec<&[u8]> = Vec::new();
            for ins in txin.script_sig.instructions().flatten() {
                if let Instruction::PushBytes(bytes) = ins {
                    pushes.push(bytes.as_bytes());
                }
            }
            let is_p2sh = matches!(cls, Some(ScriptClass::P2sh));
            // For P2SH without witness, the last push in scriptSig is the redeemScript.
            let sig_pushes = if is_p2sh && txin.witness.is_empty() && !pushes.is_empty() {
                if let Some(redeem) = pushes.last()
                    && script_contains_multisig_op(Script::from_bytes(redeem))
                {
                    multisig_inputs.insert(idx);
                }
                &pushes[..pushes.len().saturating_sub(1)]
            } else {
                &pushes[..]
            };
            for &push in sig_pushes {
                if let Some((r_len, sighash)) = parse_der_ecdsa_sig(push) {
                    ecdsa_r_lens.push(r_len);
                    record_sighash(
                        idx,
                        sighash,
                        false,
                        &mut anyonecanpay_inputs,
                        &mut unusual_sighash_inputs,
                    );
                }
            }
        }

        if txin.witness.is_empty() {
            continue;
        }
        match cls {
            Some(ScriptClass::P2tr) => {
                // BIP-341: strip optional trailing annex (item >= 1 byte starting with 0x50)
                // when >= 2 witness items exist before classifying key-path vs script-path.
                let effective_len = if txin.witness.len() >= 2
                    && txin
                        .witness
                        .last()
                        .and_then(|item| item.first())
                        .is_some_and(|&b| b == 0x50)
                {
                    txin.witness.len() - 1
                } else {
                    txin.witness.len()
                };
                if effective_len == 1
                    && (txin.witness[0].len() == 64 || txin.witness[0].len() == 65)
                {
                    taproot_keypath += 1;
                    if txin.witness[0].len() == 65 {
                        record_sighash(
                            idx,
                            txin.witness[0][64],
                            true,
                            &mut anyonecanpay_inputs,
                            &mut unusual_sighash_inputs,
                        );
                    }
                } else if effective_len >= 2 {
                    taproot_scriptpath += 1;
                    // Tapscript leaf is the second-to-last non-annex item (before control block).
                    let tapscript = Script::from_bytes(&txin.witness[effective_len - 2]);
                    if script_contains_multisig_op(tapscript) {
                        multisig_inputs.insert(idx);
                    }
                    // Inspect 65-byte Schnorr signatures on the Tapscript witness stack for non-default sighash.
                    for item in txin.witness.iter().take(effective_len - 2) {
                        if item.len() == 65 {
                            record_sighash(
                                idx,
                                item[64],
                                true,
                                &mut anyonecanpay_inputs,
                                &mut unusual_sighash_inputs,
                            );
                        }
                    }
                }
            }
            Some(ScriptClass::P2wpkh) => {
                if txin.witness.len() == 2
                    && let Some((r_len, sighash)) = parse_der_ecdsa_sig(&txin.witness[0])
                {
                    ecdsa_r_lens.push(r_len);
                    record_sighash(
                        idx,
                        sighash,
                        false,
                        &mut anyonecanpay_inputs,
                        &mut unusual_sighash_inputs,
                    );
                }
            }
            Some(ScriptClass::P2wsh | ScriptClass::P2sh) => {
                // Covers both native P2WSH and wrapped P2SH-P2WPKH / P2SH-P2WSH.
                if txin.witness.len() == 2 && txin.witness[1].len() == 33 {
                    // Wrapped P2SH-P2WPKH: [sig, compressed_pubkey]
                    if let Some((r_len, sighash)) = parse_der_ecdsa_sig(&txin.witness[0]) {
                        ecdsa_r_lens.push(r_len);
                        record_sighash(
                            idx,
                            sighash,
                            false,
                            &mut anyonecanpay_inputs,
                            &mut unusual_sighash_inputs,
                        );
                    }
                } else {
                    if let Some(last) = txin.witness.last()
                        && script_contains_multisig_op(Script::from_bytes(last))
                    {
                        multisig_inputs.insert(idx);
                    }
                    for item in txin
                        .witness
                        .iter()
                        .take(txin.witness.len().saturating_sub(1))
                    {
                        if let Some((r_len, sighash)) = parse_der_ecdsa_sig(item) {
                            ecdsa_r_lens.push(r_len);
                            record_sighash(
                                idx,
                                sighash,
                                false,
                                &mut anyonecanpay_inputs,
                                &mut unusual_sighash_inputs,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }

    // Merge pre-parsed PSBT witness hints (so unsigned/partially-signed PSBTs get full #9 coverage).
    if let Some(ref hints) = options.psbt_witness_hints {
        ecdsa_r_lens.extend_from_slice(&hints.ecdsa_r_lens);
        for &i in &hints.multisig_inputs {
            multisig_inputs.insert(i);
        }
        taproot_scriptpath += hints.taproot_scriptpath_inputs.len();
        taproot_keypath += hints.taproot_keypath_inputs.len();
        for &i in &hints.anyonecanpay_inputs {
            anyonecanpay_inputs.insert(i);
        }
    }

    // DER Low-R grinding analysis using exact R-component byte length (`r_len <= 32` vs `r_len == 33`).
    if !ecdsa_r_lens.is_empty() {
        let has_high_r = ecdsa_r_lens.iter().any(|&r| r >= 33);
        if has_high_r {
            fp.low_r_grinding = Some(false);
            fp.traits
                .push("Non-Low-R ECDSA signature (33-byte R-value)".to_string());
            findings.push(HeuristicFinding {
                id: HeuristicId::WitnessFingerprint,
                category: FindingCategory::WalletFingerprint,
                confidence: Confidence::Low,
                affected_inputs: Vec::new(),
                affected_outputs: Vec::new(),
                headline: "ECDSA signature carries 33-byte high-R value (no Low-R grinding)".to_string(),
                explanation: "Bitcoin Core, Sparrow, and modern hardware signers grind ECDSA nonces so the DER R-value fits in <= 32 bytes. Observing a 33-byte high-R value rules out Low-R grinding signers.".to_string(),
                caveats: vec![
                    "Checked directly on the DER R-value length rather than total signature length, avoiding false positives when S is short (31 bytes).".to_string(),
                ],
                mitigation: None,
            });
        } else if ecdsa_r_lens.len() >= 4 {
            // 4+ independent signatures all having r_len <= 32 occurs <= 6.25% by chance.
            fp.low_r_grinding = Some(true);
            fp.traits.push(format!(
                "Consistent Low-R ECDSA grinding ({} signatures, all R <= 32 B)",
                ecdsa_r_lens.len()
            ));
        } else {
            fp.low_r_grinding = None;
        }
    }

    if !anyonecanpay_inputs.is_empty() {
        let affected: Vec<usize> = anyonecanpay_inputs.iter().copied().collect();
        fp.traits.push(format!(
            "SIGHASH_ANYONECANPAY on {} input(s)",
            affected.len()
        ));
        findings.push(HeuristicFinding {
            id: HeuristicId::WitnessFingerprint,
            category: FindingCategory::PrivacyPreserving,
            confidence: Confidence::High,
            affected_inputs: affected,
            affected_outputs: Vec::new(),
            headline: "SIGHASH_ANYONECANPAY signature flag detected".to_string(),
            explanation: "One or more inputs are signed with SIGHASH_ANYONECANPAY, which only commits to that single input and allows unrelated parties to add inputs to the transaction. This weakens single-owner CIOH clustering.".to_string(),
            caveats: vec![
                "Common in collaborative protocols, crowdfunding, open-market listings, and CoinJoin-adjacent constructions.".to_string(),
            ],
            mitigation: None,
        });
    }

    if !unusual_sighash_inputs.is_empty() {
        let affected: Vec<usize> = unusual_sighash_inputs.into_iter().collect();
        fp.traits.push(format!(
            "Non-standard SIGHASH_NONE / SIGHASH_SINGLE on {} input(s)",
            affected.len()
        ));
        findings.push(HeuristicFinding {
            id: HeuristicId::WitnessFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::Medium,
            affected_inputs: affected,
            affected_outputs: Vec::new(),
            headline: "Non-standard SIGHASH_NONE or SIGHASH_SINGLE flag observed".to_string(),
            explanation: "Ordinary wallet payments almost always use SIGHASH_ALL (or SIGHASH_DEFAULT on Taproot). SIGHASH_NONE and SIGHASH_SINGLE strongly fingerprint specialized protocols or custom signing tools.".to_string(),
            caveats: vec![
                "Lightning, CoinSwap, and atomic-swap protocols legitimately use SIGHASH_SINGLE.".to_string(),
            ],
            mitigation: None,
        });
    }

    if !multisig_inputs.is_empty() {
        let affected: Vec<usize> = multisig_inputs.into_iter().collect();
        fp.traits.push(format!(
            "Multisig script spend ({} input(s))",
            affected.len()
        ));
        findings.push(HeuristicFinding {
            id: HeuristicId::WitnessFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::High,
            affected_inputs: affected,
            affected_outputs: Vec::new(),
            headline: "M-of-N multisig spending script revealed".to_string(),
            explanation: "Spending a P2WSH, P2SH, or Tapscript multisig UTXO reveals the quorum threshold and participating public keys on chain.".to_string(),
            caveats: vec![
                "Moving to Taproot MuSig2 key-path spends hides multisig structure behind a standard single-signature look.".to_string(),
            ],
            mitigation: None,
        });
    }

    if taproot_scriptpath > 0 {
        fp.traits.push(format!(
            "Taproot script-path spend ({taproot_scriptpath} input(s))"
        ));
        findings.push(HeuristicFinding {
            id: HeuristicId::WitnessFingerprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::Medium,
            affected_inputs: Vec::new(),
            affected_outputs: Vec::new(),
            headline: format!("Taproot script-path witness revealed ({taproot_scriptpath} input(s))"),
            explanation: "Script-path Taproot spends disclose the executed Tapscript leaf and Merkle control block (used by recovery timelocks, Miniscript vaults, or Ordinals reveals).".to_string(),
            caveats: vec![
                "Cooperative key-path spends keep Taproot scripts completely private.".to_string(),
            ],
            mitigation: None,
        });
    } else if taproot_keypath > 0 {
        fp.traits.push(format!(
            "Taproot key-path spend ({taproot_keypath} input(s))"
        ));
    }

    !anyonecanpay_inputs.is_empty()
}

fn record_sighash(
    input_idx: usize,
    sighash: u8,
    is_taproot: bool,
    anyonecanpay: &mut BTreeSet<usize>,
    unusual: &mut BTreeSet<usize>,
) {
    if is_taproot && sighash == 0x00 {
        return;
    }
    if (sighash & 0x80) != 0 {
        anyonecanpay.insert(input_idx);
    }
    let base = sighash & 0x1f;
    if base == 0x02 || base == 0x03 {
        unusual.insert(input_idx);
    }
}

fn script_contains_multisig_op(script: &Script) -> bool {
    script.instructions().any(|ins| {
        matches!(
            ins,
            Ok(Instruction::Op(
                OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY | OP_CHECKSIGADD
            ))
        )
    })
}

struct ProtocolContext {
    anchor_inputs: BTreeSet<usize>,
    anchor_outputs: BTreeSet<usize>,
    is_bolt3_commitment: bool,
    has_runes_op_return: bool,
}

/// Detect protocol & L2 footprints (#14) and return anchor sets & protocol context
/// so Rule 4 (Anchor Exclusion) applies consistently across all heuristics.
fn detect_protocol_footprints(
    rtx: &ResolvedTransaction,
    findings: &mut Vec<HeuristicFinding>,
) -> ProtocolContext {
    let mut anchor_outputs = BTreeSet::new();
    let mut anchor_inputs = BTreeSet::new();
    let mut op_return_outputs = Vec::new();
    let mut has_runes_op_return = false;
    let mut p2a_outputs = Vec::new();
    let mut ln_anchor_candidates = Vec::new();

    // BOLT #3 Lightning commitment signature: v2, 1 input, locktime high byte 0x20, sequence high byte 0x80.
    let is_bolt3_commitment = rtx.tx.version.0 == 2
        && rtx.tx.input.len() == 1
        && (rtx.tx.lock_time.to_consensus_u32() >> 24) == 0x20
        && (rtx.tx.input[0].sequence.0 >> 24) == 0x80;

    for (vout, txout) in rtx.tx.output.iter().enumerate() {
        let cls = ScriptClass::classify(txout.script_pubkey.as_script());
        let val = txout.value.to_sat();
        match cls {
            ScriptClass::OpReturn => {
                op_return_outputs.push(vout);
                let bytes = txout.script_pubkey.as_bytes();
                // Runes protocol Runestone prefix: OP_RETURN (0x6a) OP_13 (0x5d)
                if bytes.len() >= 2 && bytes[0] == 0x6a && bytes[1] == 0x5d {
                    has_runes_op_return = true;
                }
            }
            ScriptClass::P2a => {
                p2a_outputs.push(vout);
                anchor_outputs.insert(vout);
            }
            ScriptClass::P2wsh | ScriptClass::P2tr if val == LIGHTNING_ANCHOR_SATS => {
                ln_anchor_candidates.push(vout);
            }
            _ => {}
        }
    }

    // Lightning commitments have at most 2 anchor outputs (local + remote). Requiring
    // `ln_anchor_candidates.len() <= 2` (and BOLT #3 context OR <= 2 inputs without Runes)
    // excludes 330-sat dust sprays while recognizing both P2WSH and Taproot channel anchors.
    let mut ln_anchor_outputs = Vec::new();
    if !ln_anchor_candidates.is_empty()
        && ln_anchor_candidates.len() <= 2
        && !has_runes_op_return
        && (is_bolt3_commitment || rtx.tx.input.len() <= 2)
    {
        for vout in ln_anchor_candidates {
            ln_anchor_outputs.push(vout);
            anchor_outputs.insert(vout);
        }
    }

    // Identify anchor inputs (for Rule 4 exclusion on CPFP fee-bumping spends).
    let mut ln_anchor_in_candidates = Vec::new();
    for (idx, inp) in rtx.inputs.iter().enumerate() {
        match (inp.script_class(), inp.value_sats()) {
            (Some(ScriptClass::P2a), _) => {
                anchor_inputs.insert(idx);
            }
            (Some(ScriptClass::P2wsh | ScriptClass::P2tr), Some(LIGHTNING_ANCHOR_SATS)) => {
                ln_anchor_in_candidates.push(idx);
            }
            _ => {}
        }
    }
    if ln_anchor_in_candidates.len() <= 2 {
        for idx in ln_anchor_in_candidates {
            anchor_inputs.insert(idx);
        }
    }

    if is_bolt3_commitment {
        findings.push(HeuristicFinding {
            id: HeuristicId::ProtocolFootprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::High,
            affected_inputs: vec![0],
            affected_outputs: Vec::new(),
            headline: "BOLT #3 Lightning commitment transaction structure detected".to_string(),
            explanation: "Version 2 single-input transaction with nLockTime high byte 0x20 and nSequence high byte 0x80 matches the BOLT #3 obfuscated commitment number encoding used by Lightning force-closes.".to_string(),
            caveats: vec![
                "The encoded nLockTime and nSequence carry an obfuscated commitment index rather than anti-fee-sniping or BIP-68 CSV.".to_string(),
            ],
            mitigation: None,
        });
    }

    if !op_return_outputs.is_empty() {
        let headline = if has_runes_op_return {
            "Runes protocol OP_RETURN (OP_13) data output present".to_string()
        } else {
            "OP_RETURN data output present".to_string()
        };
        findings.push(HeuristicFinding {
            id: HeuristicId::ProtocolFootprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::Deterministic,
            affected_inputs: Vec::new(),
            affected_outputs: op_return_outputs,
            headline,
            explanation: if has_runes_op_return {
                "This transaction carries an OP_RETURN OP_13 Runestone output used by the Runes token protocol. Small 330-sat or 546-sat outputs in the same transaction are typically token postage rather than surveillance dusting.".to_string()
            } else {
                "This transaction carries a provably unspendable OP_RETURN output (used by Runes, Omni, Counterparty, OpenTimestamps, or embedded text).".to_string()
            },
            caveats: vec![
                "Zero-value OP_RETURN outputs are excluded from Boltzmann value-partition linkability.".to_string(),
            ],
            mitigation: None,
        });
    }

    if !p2a_outputs.is_empty() || !ln_anchor_outputs.is_empty() {
        let mut combined = p2a_outputs;
        combined.extend(ln_anchor_outputs);
        combined.sort_unstable();
        findings.push(HeuristicFinding {
            id: HeuristicId::ProtocolFootprint,
            category: FindingCategory::WalletFingerprint,
            confidence: Confidence::High,
            affected_inputs: Vec::new(),
            affected_outputs: combined,
            headline: "Lightning / ephemeral fee-bumping anchor output detected".to_string(),
            explanation: "Contains a BIP-433 Pay-to-Anchor (P2A) or 330-sat Lightning anchor output (P2WSH/P2TR) used for CPFP fee bumping. Excluded from dust-attack warnings.".to_string(),
            caveats: vec![
                "Anchor outputs strongly indicate Lightning commitment transactions, TRUC (v3) packages, or L2 channel protocols.".to_string(),
            ],
            mitigation: None,
        });
    }

    ProtocolContext {
        anchor_inputs,
        anchor_outputs,
        is_bolt3_commitment,
        has_runes_op_return,
    }
}

/// Detect dust outputs and dust-spray surveillance inputs (#13) while respecting
/// Rule 4 (Anchor Exclusion) and Runes postage context.
fn detect_dust_surveillance(
    rtx: &ResolvedTransaction,
    anchor_inputs: &BTreeSet<usize>,
    anchor_outputs: &BTreeSet<usize>,
    has_runes_op_return: bool,
    is_psbt: bool,
    findings: &mut Vec<HeuristicFinding>,
) {
    let dust_outputs: Vec<usize> = rtx
        .tx
        .output
        .iter()
        .enumerate()
        .filter_map(|(vout, txout)| {
            if anchor_outputs.contains(&vout) {
                return None;
            }
            let cls = ScriptClass::classify(txout.script_pubkey.as_script());
            if !cls.is_payment_like() {
                return None;
            }
            let val = txout.value.to_sat();
            (val > 0 && val <= DUST_SURVEILLANCE_MAX_SATS).then_some(vout)
        })
        .collect();

    let dust_spray_inputs: Vec<usize> = rtx
        .inputs
        .iter()
        .enumerate()
        .filter_map(|(idx, inp)| {
            if anchor_inputs.contains(&idx) {
                return None;
            }
            let val = inp.value_sats()?;
            let is_tiny = val > 0 && val <= DUST_SURVEILLANCE_MAX_SATS;
            let high_fanout_parent = inp
                .parent_output_count
                .is_some_and(|c| c >= DUST_SPRAY_PARENT_MIN_OUTPUTS);
            (is_tiny && (high_fanout_parent || rtx.inputs.len() >= 2)).then_some(idx)
        })
        .collect();

    if !dust_spray_inputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::DustSurveillance,
            category: FindingCategory::SurveillanceRisk,
            confidence: if has_runes_op_return {
                Confidence::Low
            } else {
                Confidence::High
            },
            affected_inputs: dust_spray_inputs,
            affected_outputs: Vec::new(),
            headline: "Spending tiny dust UTXO alongside other coins (surveillance risk)".to_string(),
            explanation: "One or more non-anchor inputs are <= 1,000 satoshis and are being co-spent with other UTXOs. Surveillance dusting attacks send tiny UTXOs to target addresses hoping the wallet automatically sweeps them together, linking otherwise separate coins.".to_string(),
            caveats: vec![
                "Could also be intentional cleanup of leftover small change or an Ordinals / Runes postage UTXO.".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "Freeze and exclude unsolicited dust UTXOs in your wallet (for example, right-click -> Freeze UTXO in Sparrow) instead of spending them with real savings.".to_string()
            }),
        });
    }

    if !dust_outputs.is_empty() {
        let is_spray = dust_outputs.len() >= 5 && !has_runes_op_return;
        let confidence = if has_runes_op_return {
            Confidence::Low
        } else if is_spray {
            Confidence::High
        } else {
            Confidence::Medium
        };
        findings.push(HeuristicFinding {
            id: HeuristicId::DustSurveillance,
            category: FindingCategory::SurveillanceRisk,
            confidence,
            affected_inputs: Vec::new(),
            affected_outputs: dust_outputs,
            headline: if is_spray {
                "High-fanout dust spray output pattern".to_string()
            } else if has_runes_op_return {
                "Dust-sized output(s) alongside Runes OP_RETURN (likely token postage)".to_string()
            } else {
                "Tiny dust-sized output (<= 1,000 sats)".to_string()
            },
            explanation: "Outputs at or below 1,000 satoshis (such as 330, 546, or 547 sats) are uneconomical to spend at moderate fees and are frequently associated with dusting attacks, toxic change, or token postage.".to_string(),
            caveats: vec![
                "Ordinals / Runes transfers routinely use 546-sat or 330-sat postage outputs.".to_string(),
                "P2A and 330-sat Lightning anchor outputs are already excluded from this check.".to_string(),
            ],
            mitigation: is_psbt.then(|| {
                "Avoid creating tiny toxic change outputs: increase the payment slightly or drop the dust into the miner fee.".to_string()
            }),
        });
    }
}

/// Apply the 5-rule Conflict Resolution Matrix to synthesize [`ChangeAssessment`].
fn build_change_assessment(
    rtx: &ResolvedTransaction,
    reuse_outputs: &[usize],
    script_outputs: &[usize],
    round_outputs: &[usize],
    optimal_change_outputs: &[usize],
    bip69_sorted: bool,
    cioh_broken: bool,
) -> ChangeAssessment {
    let mut signals_by_vout: BTreeMap<usize, Vec<HeuristicId>> = BTreeMap::new();
    for &v in reuse_outputs {
        signals_by_vout
            .entry(v)
            .or_default()
            .push(HeuristicId::AddressReuse);
    }
    for &v in script_outputs {
        signals_by_vout
            .entry(v)
            .or_default()
            .push(HeuristicId::ScriptTypeMismatch);
    }
    for &v in round_outputs {
        signals_by_vout
            .entry(v)
            .or_default()
            .push(HeuristicId::RoundPaymentAmount);
    }
    for &v in optimal_change_outputs {
        signals_by_vout
            .entry(v)
            .or_default()
            .push(HeuristicId::UnnecessaryInput);
    }

    if signals_by_vout.is_empty() {
        let summary = if rtx.tx.output.len() == 1 {
            "Single-output sweep or consolidation (no change output created).".to_string()
        } else if cioh_broken {
            "Collaborative or ambiguous transaction structure; no reliable single-owner change output identified.".to_string()
        } else {
            "No strong heuristic identifies a specific change output.".to_string()
        };
        return ChangeAssessment {
            candidates: Vec::new(),
            has_conflicting_signals: false,
            bip69_suppressed_ordering: bip69_sorted,
            cioh_broken_or_uncertain: cioh_broken,
            summary,
        };
    }

    // Rule 5 (Contradiction Surfacing): check if distinct non-reuse heuristics disagree on vout.
    let has_conflicting_signals = signals_by_vout.len() >= 2 && reuse_outputs.is_empty();

    let mut candidates: Vec<ChangeCandidate> = signals_by_vout
        .into_iter()
        .map(|(vout, sigs)| {
            let value_sats = rtx
                .tx
                .output
                .get(vout)
                .map(|o| o.value.to_sat())
                .unwrap_or(0);
            // Rule 1: Address reuse is deterministic and overrides heuristic guesses;
            // non-reuse candidates pointing to a different output are downgraded to Low.
            let confidence = if sigs.contains(&HeuristicId::AddressReuse) {
                Confidence::Deterministic
            } else if !reuse_outputs.is_empty() {
                Confidence::Low
            } else if cioh_broken {
                // Rule 2: CoinJoin / Stonewall / SIGHASH_ANYONECANPAY caps single-owner change certainty at Low.
                Confidence::Low
            } else if has_conflicting_signals {
                // Rule 5: Contradictory heuristics cap certainty at Low and surface conflict.
                Confidence::Low
            } else if sigs.len() >= 2 || sigs.contains(&HeuristicId::ScriptTypeMismatch) {
                Confidence::High
            } else {
                Confidence::Medium
            };
            ChangeCandidate {
                output_index: vout,
                value_sats,
                confidence,
                supporting_signals: sigs,
            }
        })
        .collect();

    candidates.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then_with(|| b.supporting_signals.len().cmp(&a.supporting_signals.len()))
            .then_with(|| a.output_index.cmp(&b.output_index))
    });

    let summary = if !reuse_outputs.is_empty() {
        format!(
            "Output #{} deterministically identified as change via direct address reuse.",
            reuse_outputs[0]
        )
    } else if has_conflicting_signals {
        "Conflicting Change Signals: different heuristics point to different outputs, reducing certainty.".to_string()
    } else if cioh_broken {
        "Change heuristics capped at Low certainty because CoinJoin, Stonewall, or SIGHASH_ANYONECANPAY weakens single-owner assumptions.".to_string()
    } else if let Some(top) = candidates.first() {
        format!(
            "Output #{} is the leading change candidate ({:?} confidence, {} supporting signal(s)).",
            top.output_index,
            top.confidence,
            top.supporting_signals.len()
        )
    } else {
        "No change output identified.".to_string()
    };

    ChangeAssessment {
        candidates,
        has_conflicting_signals,
        bip69_suppressed_ordering: bip69_sorted,
        cioh_broken_or_uncertain: cioh_broken,
        summary,
    }
}

fn synthesize_verdict(
    rtx: &ResolvedTransaction,
    findings: &[HeuristicFinding],
    change: &ChangeAssessment,
    boltzmann: &BoltzmannOutcome,
    cioh_broken: bool,
) -> AuditVerdict {
    if !rtx.has_all_prevouts() {
        return AuditVerdict {
            level: VerdictLevel::Incomplete,
            headline: "Incomplete audit (missing input prevouts)".to_string(),
            adversary_narrative: "Input amounts and locking scripts were not available, so fee, Boltzmann entropy, script-type mismatch, and address reuse checks could not fully run.".to_string(),
            key_takeaways: vec![
                "Resolve input prevouts via Bitcoin Core verbosity-2, Esplora, or PSBT witness_utxo for a complete audit.".to_string(),
            ],
        };
    }

    let has_reuse = findings.iter().any(|f| f.id == HeuristicId::AddressReuse);
    let has_high_dust = findings
        .iter()
        .any(|f| f.id == HeuristicId::DustSurveillance && f.confidence >= Confidence::High);
    let has_critical_psbt_safety = findings
        .iter()
        .any(|f| f.id == HeuristicId::PsbtSafety && f.confidence >= Confidence::High);
    // Only a symmetric 2x2 equal-value mix (N >= 3, zero deterministic links) qualifies for
    // Boltzmann-only StrongAmbiguity; asymmetric multi-output spends like 2-in/6-out Tx0 do not.
    let has_boltzmann_2x2_equal_mix = matches!(
        boltzmann,
        BoltzmannOutcome::Computed(res)
            if res.input_indices.len() == 2
                && res.output_indices.len() == 2
                && res.combinations >= 3
                && res.deterministic_links == 0
    );
    let has_strong_privacy = cioh_broken || has_boltzmann_2x2_equal_mix;
    let high_change_leak = change
        .candidates
        .first()
        .is_some_and(|c| c.confidence >= Confidence::High);
    let strong_cioh = findings
        .iter()
        .any(|f| f.id == HeuristicId::CommonInputOwnership && f.confidence >= Confidence::High);

    let entropy_note = match boltzmann {
        BoltzmannOutcome::Computed(res) if res.entropy_bits > 0.0 => Some(format!(
            "Boltzmann entropy: {:.2} bits ({} valid interpretations, {} deterministic link(s)).",
            res.entropy_bits, res.combinations, res.deterministic_links
        )),
        BoltzmannOutcome::Computed(res) => Some(format!(
            "Boltzmann entropy: 0.00 bits ({} deterministic link(s)).",
            res.deterministic_links
        )),
        BoltzmannOutcome::Truncated {
            partial_combinations: Some(n),
            partial_entropy_bits: Some(h),
            ..
        } => Some(format!(
            "Boltzmann entropy: {h:.2} bits ({n} interpretations; linkability matrix truncated under safety cap)."
        )),
        BoltzmannOutcome::Truncated {
            largest_equal_output_set: Some((denom, cnt)),
            ..
        } => Some(format!(
            "Exact Boltzmann truncated under safety cap ({cnt} equal outputs of {denom} sats observed)."
        )),
        BoltzmannOutcome::Truncated { .. } => {
            Some("Exact Boltzmann truncated under deterministic TXO/step safety cap.".to_string())
        }
        BoltzmannOutcome::NotApplicable { .. } => None,
    };

    let (level, headline, narrative) = if has_reuse || has_high_dust || has_critical_psbt_safety {
        let narrative = if has_critical_psbt_safety && !has_reuse && !has_high_dust {
            "Critical pre-broadcast PSBT signing safety warning detected (review missing prevout verification, risky sighash flags, or extreme fee before signing).".to_string()
        } else {
            "Deterministic leaks (direct address reuse or high-risk dust spending) allow an outside observer to link wallet activity with high certainty.".to_string()
        };
        (
            VerdictLevel::HighExposure,
            if has_critical_psbt_safety && !has_reuse && !has_high_dust {
                "Critical PSBT safety warning detected".to_string()
            } else {
                "High privacy exposure detected".to_string()
            },
            narrative,
        )
    } else if has_strong_privacy && !high_change_leak {
        (
            VerdictLevel::StrongAmbiguity,
            "Strong structural ambiguity".to_string(),
            "Collaborative or ambiguity-inducing patterns (CoinJoin, verified Stonewall, symmetric equal-output mix, or SIGHASH_ANYONECANPAY) weaken naive clustering and single-owner change heuristics.".to_string(),
        )
    } else if high_change_leak || strong_cioh {
        (
            VerdictLevel::ElevatedExposure,
            "Elevated clustering or change exposure".to_string(),
            "An outside analyst can likely cluster co-spent inputs under one wallet or distinguish wallet change from the payment output.".to_string(),
        )
    } else {
        (
            VerdictLevel::ModerateExposure,
            "Standard transaction posture".to_string(),
            "No deterministic address reuse or high-confidence surveillance leak was observed, though standard wallet fingerprints remain visible on chain.".to_string(),
        )
    };

    // Rank takeaways by severity & confidence so critical findings always surface first.
    let mut ranked: Vec<&HeuristicFinding> = findings
        .iter()
        .filter(|f| f.confidence >= Confidence::Medium)
        .collect();
    ranked.sort_by(|a, b| {
        takeaway_priority(b)
            .cmp(&takeaway_priority(a))
            .then_with(|| b.confidence.cmp(&a.confidence))
    });

    let mut key_takeaways: Vec<String> = ranked
        .into_iter()
        .take(3)
        .map(|f| f.headline.clone())
        .collect();
    if let Some(en) = entropy_note {
        key_takeaways.push(en);
    }

    AuditVerdict {
        level,
        headline,
        adversary_narrative: narrative,
        key_takeaways,
    }
}

fn takeaway_priority(f: &HeuristicFinding) -> u8 {
    match f.id {
        HeuristicId::PsbtSafety => 6,
        HeuristicId::AddressReuse => 5,
        HeuristicId::DustSurveillance => 4,
        HeuristicId::EqualOutputCoinJoin | HeuristicId::StonewallPattern => 4,
        HeuristicId::CommonInputOwnership | HeuristicId::ScriptTypeMismatch => 3,
        HeuristicId::RoundPaymentAmount
        | HeuristicId::UnnecessaryInput
        | HeuristicId::PayjoinCandidate => 2,
        _ => 1,
    }
}

/// Helper for building test locking scripts cleanly inside unit tests.
#[cfg(test)]
pub(crate) fn test_p2wpkh_script(seed: u8) -> bitcoin::ScriptBuf {
    use bitcoin::hashes::Hash;
    use bitcoin::{ScriptBuf, WPubkeyHash};
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([seed; 20]))
}

#[cfg(test)]
pub(crate) fn test_p2tr_script(seed: u8) -> bitcoin::ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(&[seed; 32]);
    bitcoin::ScriptBuf::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version;
    use bitcoin::{
        Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
    };

    use super::*;
    use crate::boltzmann::{BoltzmannConfig, analyze_transaction};

    fn make_tx(
        in_specs: &[(u8, u32, u64, ScriptBuf, Sequence)],
        out_specs: &[(u64, ScriptBuf)],
        lock_time: u32,
    ) -> ResolvedTransaction {
        let tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(lock_time),
            input: in_specs
                .iter()
                .map(|&(seed, vout, _, _, seq)| TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([seed; 32]),
                        vout,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: seq,
                    witness: Witness::new(),
                })
                .collect(),
            output: out_specs
                .iter()
                .map(|(val, script)| TxOut {
                    value: Amount::from_sat(*val),
                    script_pubkey: script.clone(),
                })
                .collect(),
        };
        let prevouts = in_specs
            .iter()
            .map(|(_, _, val, script, _)| {
                Some(TxOut {
                    value: Amount::from_sat(*val),
                    script_pubkey: script.clone(),
                })
            })
            .collect();
        ResolvedTransaction::from_tx_and_prevouts(
            tx,
            prevouts,
            TxStatus::Confirmed {
                block_height: 850_000,
                block_time: 1_720_000_000,
                confirmations: Some(6),
                block_hash: None,
            },
            Network::Bitcoin,
        )
    }

    #[test]
    fn rule_1_address_reuse_overrides_heuristics_as_deterministic() {
        let s_in = test_p2wpkh_script(1);
        let s_pay = test_p2tr_script(2);
        let rtx = make_tx(
            &[(
                1,
                0,
                200_000,
                s_in.clone(),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
            )],
            &[(100_000, s_pay), (99_000, s_in)],
            849_999,
        );
        let b = analyze_transaction(&rtx, &BoltzmannConfig::default());
        let (verdict, findings, change, fp, _) = evaluate_heuristics(&rtx, &b);
        assert_eq!(verdict.level, VerdictLevel::HighExposure);
        assert!(fp.anti_fee_sniping);
        assert!(findings.iter().any(|f| f.id == HeuristicId::AddressReuse));
        assert_eq!(change.candidates[0].output_index, 1);
        assert_eq!(change.candidates[0].confidence, Confidence::Deterministic);
    }

    #[test]
    fn rule_2_coinjoin_downgrades_cioh_and_caps_change_certainty() {
        let rtx = make_tx(
            &[
                (
                    1,
                    0,
                    500_000,
                    test_p2wpkh_script(1),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
                (
                    2,
                    0,
                    500_000,
                    test_p2wpkh_script(2),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
                (
                    3,
                    0,
                    500_000,
                    test_p2wpkh_script(3),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
                (
                    4,
                    0,
                    500_000,
                    test_p2wpkh_script(4),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
                (
                    5,
                    0,
                    500_000,
                    test_p2wpkh_script(5),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
            ],
            &[
                (500_000, test_p2wpkh_script(11)),
                (500_000, test_p2wpkh_script(12)),
                (500_000, test_p2wpkh_script(13)),
                (500_000, test_p2wpkh_script(14)),
                (500_000, test_p2wpkh_script(15)),
            ],
            849_999,
        );
        let b = analyze_transaction(&rtx, &BoltzmannConfig::default());
        let (verdict, findings, change, _, _) = evaluate_heuristics(&rtx, &b);
        assert_eq!(verdict.level, VerdictLevel::StrongAmbiguity);
        assert!(change.cioh_broken_or_uncertain);
        let cioh = findings
            .iter()
            .find(|f| f.id == HeuristicId::CommonInputOwnership)
            .expect("CIOH emitted as downgraded");
        assert_eq!(cioh.confidence, Confidence::Low);
    }

    #[test]
    fn rule_4_p2a_and_lightning_anchors_excluded_from_dust_warnings() {
        let p2a = ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]);
        let p2wsh = ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([0x44; 32]));
        let rtx = make_tx(
            &[(
                1,
                0,
                100_000,
                test_p2wpkh_script(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
            )],
            &[(98_000, test_p2wpkh_script(2)), (240, p2a), (330, p2wsh)],
            849_999,
        );
        let b = analyze_transaction(&rtx, &BoltzmannConfig::default());
        let (_, findings, _, _, _) = evaluate_heuristics(&rtx, &b);
        assert!(
            !findings
                .iter()
                .any(|f| f.id == HeuristicId::DustSurveillance),
            "P2A and 330-sat P2WSH anchor must not trigger dust surveillance"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id == HeuristicId::ProtocolFootprint)
        );
    }

    #[test]
    fn rule_5_conflicting_change_signals_surfaced_explicitly() {
        let rtx = make_tx(
            &[(
                1,
                0,
                200_000,
                test_p2tr_script(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
            )],
            &[
                (100_000, test_p2tr_script(2)),
                (98_743, test_p2wpkh_script(3)),
            ],
            849_999,
        );
        let b = analyze_transaction(&rtx, &BoltzmannConfig::default());
        let (_, findings, change, _, _) = evaluate_heuristics(&rtx, &b);
        assert!(change.has_conflicting_signals);
        assert!(change.summary.contains("Conflicting Change Signals"));
        assert!(
            change
                .candidates
                .iter()
                .all(|c| c.confidence == Confidence::Low)
        );
        for f in findings.iter().filter(|f| {
            matches!(
                f.id,
                HeuristicId::ScriptTypeMismatch | HeuristicId::RoundPaymentAmount
            )
        }) {
            assert_eq!(f.confidence, Confidence::Low);
        }
    }

    #[test]
    fn optimal_change_identifies_smaller_change_and_does_not_false_positive_payjoin() {
        let rtx = make_tx(
            &[
                (
                    1,
                    0,
                    100_000,
                    test_p2wpkh_script(1),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
                (
                    2,
                    0,
                    50_000,
                    test_p2tr_script(2),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
            ],
            &[
                (120_000, test_p2wpkh_script(3)),
                (29_000, test_p2tr_script(4)),
            ],
            849_999,
        );
        let b = analyze_transaction(&rtx, &BoltzmannConfig::default());
        let (_, findings, change, _, _) = evaluate_heuristics(&rtx, &b);
        assert!(
            !findings
                .iter()
                .any(|f| f.id == HeuristicId::PayjoinCandidate),
            "ordinary multi-input spend must not false-positive Payjoin"
        );
        let opt = findings
            .iter()
            .find(|f| f.id == HeuristicId::UnnecessaryInput)
            .expect("optimal change finding emitted");
        assert_eq!(opt.affected_outputs, vec![1]);
        assert!(change.candidates.iter().any(|c| c.output_index == 1));
    }

    #[test]
    fn dust_spray_is_flagged_as_surveillance_not_coinjoin() {
        let mut outs = Vec::new();
        for i in 0..20u8 {
            outs.push((546, test_p2wpkh_script(50 + i)));
        }
        outs.push((90_000, test_p2wpkh_script(10)));
        let rtx = make_tx(
            &[
                (
                    1,
                    0,
                    60_000,
                    test_p2wpkh_script(1),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
                (
                    2,
                    0,
                    50_000,
                    test_p2wpkh_script(2),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
            ],
            &outs,
            849_999,
        );
        let b = analyze_transaction(&rtx, &BoltzmannConfig::default());
        let (verdict, findings, _, _, _) = evaluate_heuristics(&rtx, &b);
        assert!(
            !findings
                .iter()
                .any(|f| f.id == HeuristicId::EqualOutputCoinJoin),
            "546-sat dust spray must never be misclassified as a CoinJoin"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.id == HeuristicId::DustSurveillance)
        );
        assert_eq!(verdict.level, VerdictLevel::HighExposure);
    }

    #[test]
    fn rule_4_spending_p2a_and_lightning_anchor_inputs_excluded_from_dust_surveillance() {
        let p2a = ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73]);
        let p2wsh = ScriptBuf::new_p2wsh(&bitcoin::WScriptHash::from_byte_array([0x44; 32]));
        let rtx = make_tx(
            &[
                (1, 0, 240, p2a, Sequence::ENABLE_RBF_NO_LOCKTIME),
                (2, 0, 330, p2wsh, Sequence::ENABLE_RBF_NO_LOCKTIME),
                (
                    3,
                    0,
                    100_000,
                    test_p2wpkh_script(3),
                    Sequence::ENABLE_RBF_NO_LOCKTIME,
                ),
            ],
            &[(95_000, test_p2wpkh_script(4))],
            849_999,
        );
        let b = analyze_transaction(&rtx, &BoltzmannConfig::default());
        let (_, findings, _, _, _) = evaluate_heuristics(&rtx, &b);
        assert!(
            !findings
                .iter()
                .any(|f| f.id == HeuristicId::DustSurveillance),
            "CPFP spend of P2A and 330-sat P2WSH anchor inputs must not trigger dust surveillance"
        );
    }
}
