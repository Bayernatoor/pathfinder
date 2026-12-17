//! Offline BIP-174 (PSBT v0) parser and pre-broadcast privacy & safety auditor.
//!
//! Runs 100% locally with zero network calls (compiles identically on native
//! and `wasm32-unknown-unknown`). Validates BIP-174 prevout consistency, checks
//! pre-broadcast signing safety hazards (legacy `non_witness_utxo`, CVE-2020-14199
//! SegWit v0 warning, negative/absurd fees, risky sighash flags, coin_type mismatch),
//! estimates signed virtual size, extracts PSBT witness/script hints for Heuristic #9,
//! cryptographically verifies internal change outputs, and runs the full three-layer
//! privacy audit in one unified pass.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::Network;
use bitcoin::bip32::{ChildNumber, DerivationPath, Fingerprint};
use bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSIGADD};
use bitcoin::psbt::{Output as PsbtOutput, Psbt};
use bitcoin::script::Instruction;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{OutPoint, Script, ScriptBuf, TxOut};
use thiserror::Error;

use crate::boltzmann::BoltzmannConfig;
use crate::model::{
    AuditOptions, AuditPerspective, AuditReport, Confidence, FindingCategory, HeuristicFinding,
    HeuristicId, PsbtChangeHint, PsbtWitnessHints, ResolvedTransaction, ScriptClass, TxStatus,
};

/// Maximum accepted raw PSBT byte payload (16 MiB) to protect native and WASM callers from DoS.
pub const MAX_PSBT_BYTES: usize = 16 * 1024 * 1024;

/// Errors produced when decoding or validating an offline BIP-174 PSBT.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum PsbtAuditError {
    /// Input string or byte slice was empty.
    #[error("PSBT input is empty")]
    EmptyInput,
    /// Input exceeded the 16 MiB safety cap.
    #[error("PSBT exceeds maximum allowed size of {limit} bytes (got {actual} bytes)")]
    TooLarge {
        /// Actual byte length.
        actual: usize,
        /// Configured cap.
        limit: usize,
    },
    /// Input could not be decoded as Base64 or hexadecimal PSBT bytes.
    #[error("failed to decode PSBT (expected Base64 or hex): {0}")]
    InvalidEncoding(String),
    /// Decoded bytes failed BIP-174 parsing or structural validation.
    #[error("invalid PSBT structure: {0}")]
    InvalidPsbt(String),
}

/// Parse raw BIP-174 (v0) PSBT bytes directly (e.g., from `.psbt` files or SD cards).
pub fn parse_psbt_bytes(bytes: &[u8]) -> Result<Psbt, PsbtAuditError> {
    if bytes.is_empty() {
        return Err(PsbtAuditError::EmptyInput);
    }
    if bytes.len() > MAX_PSBT_BYTES {
        return Err(PsbtAuditError::TooLarge {
            actual: bytes.len(),
            limit: MAX_PSBT_BYTES,
        });
    }
    Psbt::deserialize(bytes).map_err(|e| PsbtAuditError::InvalidPsbt(e.to_string()))
}

/// Parse a BIP-174 (v0) PSBT from either standard Base64 (`cHNidP8...`, stripping
/// internal whitespace/line breaks) or raw hexadecimal (`70736274ff...`).
pub fn parse_psbt(input: &str) -> Result<Psbt, PsbtAuditError> {
    let compact: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err(PsbtAuditError::EmptyInput);
    }
    // Conservative encoded-length cap before decoding (~2x for hex).
    if compact.len() > MAX_PSBT_BYTES * 2 {
        return Err(PsbtAuditError::TooLarge {
            actual: compact.len(),
            limit: MAX_PSBT_BYTES * 2,
        });
    }

    // Try Base64 first (standard BIP-174 clipboard/file format starts with `cHNidP`).
    match compact.parse::<Psbt>() {
        Ok(psbt) => return Ok(psbt),
        Err(base64_err) => {
            // Fallback: hex-encoded PSBT bytes (starts with `70736274ff` = "psbt\xff").
            if compact.len().is_multiple_of(2) && compact.bytes().all(|b| b.is_ascii_hexdigit()) {
                let bytes = decode_hex(&compact)
                    .map_err(|e| PsbtAuditError::InvalidEncoding(e.to_string()))?;
                return parse_psbt_bytes(&bytes);
            }
            if compact.starts_with("cHNidP") {
                return Err(PsbtAuditError::InvalidPsbt(base64_err.to_string()));
            }
        }
    }

    Err(PsbtAuditError::InvalidEncoding(
        "input is neither valid Base64 nor even-length hexadecimal".to_string(),
    ))
}

struct VerifiedPrevouts {
    prevouts: Vec<Option<TxOut>>,
    segwit_v0_missing_non_wu: Vec<usize>,
}

/// Validate BIP-174 structural invariants, duplicate outpoints, `non_witness_utxo` / `witness_utxo`
/// consistency, legacy `non_witness_utxo` requirements, and extract resolved prevouts.
fn resolve_verified_psbt_prevouts(psbt: &Psbt) -> Result<VerifiedPrevouts, PsbtAuditError> {
    let unsigned_tx = &psbt.unsigned_tx;
    if psbt.inputs.len() != unsigned_tx.input.len() {
        return Err(PsbtAuditError::InvalidPsbt(format!(
            "PSBT input map count ({}) does not match unsigned_tx.input count ({})",
            psbt.inputs.len(),
            unsigned_tx.input.len()
        )));
    }
    if psbt.outputs.len() != unsigned_tx.output.len() {
        return Err(PsbtAuditError::InvalidPsbt(format!(
            "PSBT output map count ({}) does not match unsigned_tx.output count ({})",
            psbt.outputs.len(),
            unsigned_tx.output.len()
        )));
    }

    // Reject duplicate input outpoints (consensus-invalid double-spend within one tx).
    let mut seen_outpoints: BTreeSet<OutPoint> = BTreeSet::new();
    for (idx, txin) in unsigned_tx.input.iter().enumerate() {
        if !seen_outpoints.insert(txin.previous_output) {
            return Err(PsbtAuditError::InvalidPsbt(format!(
                "duplicate input outpoint {} at input #{idx}",
                txin.previous_output
            )));
        }
    }

    let mut prevouts = Vec::with_capacity(psbt.inputs.len());
    let mut segwit_v0_missing_non_wu = Vec::new();

    for (idx, pin) in psbt.inputs.iter().enumerate() {
        let txin = &unsigned_tx.input[idx];
        let non_wu_out = if let Some(ref non_wu) = pin.non_witness_utxo {
            let actual_txid = non_wu.compute_txid();
            if actual_txid != txin.previous_output.txid {
                return Err(PsbtAuditError::InvalidPsbt(format!(
                    "input #{idx} non_witness_utxo txid {actual_txid} does not match outpoint {}",
                    txin.previous_output.txid
                )));
            }
            let vout = txin.previous_output.vout as usize;
            let Some(txout) = non_wu.output.get(vout) else {
                return Err(PsbtAuditError::InvalidPsbt(format!(
                    "input #{idx} vout {vout} out of bounds for non_witness_utxo"
                )));
            };
            Some(txout.clone())
        } else {
            None
        };

        if let (Some(wu), Some(nwu)) = (&pin.witness_utxo, &non_wu_out)
            && wu != nwu
        {
            return Err(PsbtAuditError::InvalidPsbt(format!(
                "input #{idx} witness_utxo does not match non_witness_utxo output"
            )));
        }

        // BIP-174 strict check: legacy (non-SegWit) inputs MUST supply `non_witness_utxo`.
        // Accepting `witness_utxo` alone on P2PKH / P2PK / bare multisig / non-SegWit P2SH
        // violates BIP-174 and allows forged input values.
        if non_wu_out.is_none()
            && let Some(ref wu) = pin.witness_utxo
        {
            let cls = ScriptClass::classify(wu.script_pubkey.as_script());
            match cls {
                ScriptClass::P2pkh | ScriptClass::P2pk | ScriptClass::BareMultisig => {
                    return Err(PsbtAuditError::InvalidPsbt(format!(
                        "input #{idx} ({}) provides witness_utxo without required BIP-174 non_witness_utxo",
                        cls.label()
                    )));
                }
                ScriptClass::P2sh => {
                    let is_wrapped_segwit = pin
                        .redeem_script
                        .as_ref()
                        .is_some_and(|rs| rs.is_p2wpkh() || rs.is_p2wsh());
                    if !is_wrapped_segwit {
                        return Err(PsbtAuditError::InvalidPsbt(format!(
                            "input #{idx} (P2SH) provides witness_utxo without non_witness_utxo or wrapped-SegWit redeem_script"
                        )));
                    }
                    segwit_v0_missing_non_wu.push(idx);
                }
                ScriptClass::P2wpkh | ScriptClass::P2wsh => {
                    segwit_v0_missing_non_wu.push(idx);
                }
                _ => {}
            }
        }

        prevouts.push(non_wu_out.or_else(|| pin.witness_utxo.clone()));
    }

    Ok(VerifiedPrevouts {
        prevouts,
        segwit_v0_missing_non_wu,
    })
}

/// Audit a Base64- or hex-encoded BIP-174 PSBT strictly offline before broadcast.
pub fn audit_psbt_str(
    input: &str,
    network: Network,
    boltzmann_config: &BoltzmannConfig,
) -> Result<AuditReport, PsbtAuditError> {
    let psbt = parse_psbt(input)?;
    audit_psbt(&psbt, network, boltzmann_config)
}

/// Audit a parsed [`bitcoin::psbt::Psbt`] strictly offline before broadcast.
///
/// Validates BIP-174 prevout consistency, duplicate outpoints, negative fees,
/// signing safety hazards, signed virtual size, witness hints, and cryptographic
/// change-output derivation in one unified pass.
pub fn audit_psbt(
    psbt: &Psbt,
    network: Network,
    boltzmann_config: &BoltzmannConfig,
) -> Result<AuditReport, PsbtAuditError> {
    audit_psbt_with_tip(psbt, network, boltzmann_config, None)
}

/// Audit a parsed [`bitcoin::psbt::Psbt`] strictly offline with an optional chain `tip_height`
/// for accurate relative `nLockTime` anti-fee-sniping checks across mainnet, signet, and regtest.
pub fn audit_psbt_with_tip(
    psbt: &Psbt,
    network: Network,
    boltzmann_config: &BoltzmannConfig,
    tip_height: Option<u32>,
) -> Result<AuditReport, PsbtAuditError> {
    let verified = resolve_verified_psbt_prevouts(psbt)?;
    let rtx = ResolvedTransaction::from_tx_and_prevouts(
        psbt.unsigned_tx.clone(),
        verified.prevouts,
        TxStatus::UnsignedPsbt,
        network,
    );

    // Reject negative-fee PSBTs (`sum(outputs) > sum(inputs)`) before auditing.
    if rtx.has_all_prevouts() {
        let total_in = rtx.total_input_sats().ok_or_else(|| {
            PsbtAuditError::InvalidPsbt("input satoshi sum overflowed u64".to_string())
        })?;
        let total_out = rtx.total_output_sats().ok_or_else(|| {
            PsbtAuditError::InvalidPsbt("output satoshi sum overflowed u64".to_string())
        })?;
        if total_out > total_in {
            return Err(PsbtAuditError::InvalidPsbt(format!(
                "outputs ({total_out} sats) exceed inputs ({total_in} sats): negative fee"
            )));
        }
    }

    // Estimate signed weight & virtual size so fee rate is accurate (not 3.36x inflated
    // from empty unsigned witnesses).
    let (est_weight_wu, est_vsize) = estimate_signed_weight_and_vsize(psbt, &rtx);

    // Extract PSBT witness/script hints (feeds Heuristic #9 & Rule 2 SIGHASH_ANYONECANPAY).
    let (witness_hints, mut extra_findings) = extract_psbt_witness_and_safety(
        psbt,
        &rtx,
        network,
        est_vsize,
        &verified.segwit_v0_missing_non_wu,
    );

    // Cryptographically verified BIP-32 derivation & change analysis (kept distinct from
    // blind-adversary `change_analysis` while surfacing verified/spoofed metadata clearly).
    let (psbt_change_outputs, deriv_findings) = analyze_psbt_derivation_paths(psbt, network);
    extra_findings.extend(deriv_findings);

    let options = AuditOptions {
        tip_height,
        estimated_signed_weight_wu: Some(est_weight_wu),
        estimated_signed_vsize: Some(est_vsize),
        psbt_witness_hints: Some(witness_hints),
        psbt_change_outputs,
        extra_findings,
        perspective: AuditPerspective::PreBroadcastPsbt,
        ..AuditOptions::default()
    };

    Ok(crate::audit_transaction_with_options(
        &rtx,
        boltzmann_config,
        &options,
    ))
}

/// Estimate finalized transaction weight (WU) and virtual size (vB) for an unsigned or
/// partially-signed PSBT so fee rate checks reflect the actual broadcast transaction.
fn estimate_signed_weight_and_vsize(psbt: &Psbt, rtx: &ResolvedTransaction) -> (u64, u64) {
    let mut base_bytes: u64 = 4 + 4; // nVersion + nLockTime
    base_bytes = base_bytes.saturating_add(compact_size_bytes(psbt.unsigned_tx.input.len()));
    base_bytes = base_bytes.saturating_add(compact_size_bytes(psbt.unsigned_tx.output.len()));

    let mut witness_bytes: u64 = 0;
    let mut has_segwit_input = false;

    for (idx, pin) in psbt.inputs.iter().enumerate() {
        // Outpoint (36 B) + nSequence (4 B) = 40 B fixed per input.
        base_bytes = base_bytes.saturating_add(40);

        if let Some(ref final_sig) = pin.final_script_sig {
            let len = final_sig.len() as u64;
            base_bytes = base_bytes
                .saturating_add(compact_size_bytes(final_sig.len()))
                .saturating_add(len);
            if let Some(ref final_wit) = pin.final_script_witness
                && !final_wit.is_empty()
            {
                has_segwit_input = true;
                witness_bytes = witness_bytes.saturating_add(witness_stack_bytes(final_wit));
            }
            continue;
        }
        if let Some(ref final_wit) = pin.final_script_witness
            && !final_wit.is_empty()
        {
            has_segwit_input = true;
            base_bytes = base_bytes.saturating_add(1); // empty scriptSig len byte
            witness_bytes = witness_bytes.saturating_add(witness_stack_bytes(final_wit));
            continue;
        }

        let cls = rtx
            .inputs
            .get(idx)
            .and_then(crate::model::ResolvedInput::script_class);
        match cls {
            Some(ScriptClass::P2tr) => {
                has_segwit_input = true;
                base_bytes = base_bytes.saturating_add(1); // empty scriptSig
                if !pin.tap_scripts.is_empty() {
                    // Conservative Tapscript estimate: control block + script + 1 sig.
                    let script_est = pin
                        .tap_scripts
                        .values()
                        .next()
                        .map_or(64u64, |(s, _)| s.len() as u64);
                    witness_bytes = witness_bytes.saturating_add(1 + 65 + 34 + script_est + 4);
                } else {
                    // Key-path Schnorr: 1 item (64 B sig + 1 B push len + 1 B item count = 66 B).
                    witness_bytes = witness_bytes.saturating_add(66);
                }
            }
            Some(ScriptClass::P2wpkh) => {
                has_segwit_input = true;
                base_bytes = base_bytes.saturating_add(1); // empty scriptSig
                // 2 items: 72 B sig + 33 B pubkey + 3 B lengths/count = 108 B.
                witness_bytes = witness_bytes.saturating_add(108);
            }
            Some(ScriptClass::P2wsh) => {
                has_segwit_input = true;
                base_bytes = base_bytes.saturating_add(1);
                let wit_est = pin
                    .witness_script
                    .as_ref()
                    .map_or(252u64, |ws| estimate_multisig_witness_bytes(ws));
                witness_bytes = witness_bytes.saturating_add(wit_est);
            }
            Some(ScriptClass::P2sh) => {
                if let Some(ref rs) = pin.redeem_script {
                    if rs.is_p2wpkh() {
                        has_segwit_input = true;
                        base_bytes = base_bytes.saturating_add(1 + 23); // 23-byte scriptSig
                        witness_bytes = witness_bytes.saturating_add(108);
                    } else if rs.is_p2wsh() {
                        has_segwit_input = true;
                        base_bytes = base_bytes.saturating_add(1 + 35); // 35-byte scriptSig
                        let wit_est = pin
                            .witness_script
                            .as_ref()
                            .map_or(252u64, |ws| estimate_multisig_witness_bytes(ws));
                        witness_bytes = witness_bytes.saturating_add(wit_est);
                    } else {
                        // Legacy P2SH (e.g., 2-of-3 multisig)
                        base_bytes = base_bytes.saturating_add(1 + 150 + rs.len() as u64);
                    }
                } else {
                    has_segwit_input = true;
                    base_bytes = base_bytes.saturating_add(1 + 23);
                    witness_bytes = witness_bytes.saturating_add(108);
                }
            }
            Some(ScriptClass::P2pkh) => {
                // scriptSig: 1 B varint + 72 B sig + 1 B push + 33 B pubkey + 1 B push = 108 B
                base_bytes = base_bytes.saturating_add(108);
            }
            Some(ScriptClass::P2pk) => {
                base_bytes = base_bytes.saturating_add(74);
            }
            Some(ScriptClass::P2a) => {
                has_segwit_input = true;
                base_bytes = base_bytes.saturating_add(1);
                witness_bytes = witness_bytes.saturating_add(1); // empty witness stack (0x00)
            }
            _ => {
                has_segwit_input = true;
                base_bytes = base_bytes.saturating_add(1);
                witness_bytes = witness_bytes.saturating_add(108);
            }
        }
    }

    for txout in &psbt.unsigned_tx.output {
        let spk_len = txout.script_pubkey.len();
        base_bytes = base_bytes
            .saturating_add(8)
            .saturating_add(compact_size_bytes(spk_len))
            .saturating_add(spk_len as u64);
    }

    let mut total_wu = base_bytes.saturating_mul(4);
    if has_segwit_input {
        // BIP-141 marker + flag = 2 witness bytes (2 WU), plus witness stacks (1 WU/byte).
        total_wu = total_wu.saturating_add(2).saturating_add(witness_bytes);
    }
    let vsize = total_wu.div_ceil(4);
    (total_wu, vsize)
}

fn compact_size_bytes(n: usize) -> u64 {
    let n = n as u64;
    if n < 253 {
        1
    } else if n <= 0xFFFF {
        3
    } else if n <= 0xFFFF_FFFF {
        5
    } else {
        9
    }
}

fn witness_stack_bytes(wit: &bitcoin::Witness) -> u64 {
    let mut total = compact_size_bytes(wit.len());
    for item in wit {
        total = total
            .saturating_add(compact_size_bytes(item.len()))
            .saturating_add(item.len() as u64);
    }
    total
}

fn estimate_multisig_witness_bytes(ws: &Script) -> u64 {
    // Parse leading OP_M if standard M-of-N multisig, else assume 2 signatures.
    let m: u64 = ws
        .as_bytes()
        .first()
        .and_then(|&b| (0x51..=0x60).contains(&b).then_some(u64::from(b - 0x50)))
        .unwrap_or(2);
    // stack count + OP_0 dummy + m * (1 + 72) + script push + ws.len()
    1 + 1 + m * 73 + compact_size_bytes(ws.len()) + ws.len() as u64
}

fn extract_psbt_witness_and_safety(
    psbt: &Psbt,
    rtx: &ResolvedTransaction,
    _network: Network,
    est_vsize: u64,
    segwit_v0_missing_non_wu: &[usize],
) -> (PsbtWitnessHints, Vec<HeuristicFinding>) {
    let mut hints = PsbtWitnessHints::default();
    let mut findings = Vec::new();
    let mut sighash_none_inputs = Vec::new();
    let mut sighash_single_inputs = Vec::new();

    for (idx, pin) in psbt.inputs.iter().enumerate() {
        let cls = rtx
            .inputs
            .get(idx)
            .and_then(crate::model::ResolvedInput::script_class);

        // Check declared PSBT sighash_type field.
        if let Some(sh) = pin.sighash_type {
            let raw = sh.to_u32();
            if (raw & 0x80) != 0 {
                hints.anyonecanpay_inputs.push(idx);
            }
            let base = raw & 0x1f;
            if base == 0x02 {
                sighash_none_inputs.push(idx);
            } else if base == 0x03 {
                sighash_single_inputs.push(idx);
            }
        }

        // Inspect partial ECDSA signatures for DER R-value length & sighash flags.
        for sig in pin.partial_sigs.values() {
            let bytes = sig.to_vec();
            if let Some((r_len, sh_byte)) = parse_der_r_and_sighash(&bytes) {
                hints.ecdsa_r_lens.push(r_len);
                if (sh_byte & 0x80) != 0 && !hints.anyonecanpay_inputs.contains(&idx) {
                    hints.anyonecanpay_inputs.push(idx);
                }
                let base = sh_byte & 0x1f;
                if base == 0x02 && !sighash_none_inputs.contains(&idx) {
                    sighash_none_inputs.push(idx);
                } else if base == 0x03 && !sighash_single_inputs.contains(&idx) {
                    sighash_single_inputs.push(idx);
                }
            }
        }

        // Inspect finalized witness if present (unsigned_tx witnesses are empty in BIP-174).
        if let Some(ref fw) = pin.final_script_witness {
            for item in fw {
                if let Some((r_len, sh_byte)) = parse_der_r_and_sighash(item) {
                    hints.ecdsa_r_lens.push(r_len);
                    if (sh_byte & 0x80) != 0 && !hints.anyonecanpay_inputs.contains(&idx) {
                        hints.anyonecanpay_inputs.push(idx);
                    }
                }
            }
        }

        // Inspect PSBT witness_script / redeem_script / tap_scripts for multisig & Taproot path.
        if pin
            .witness_script
            .as_ref()
            .is_some_and(|s| script_has_multisig(s.as_script()))
            || pin
                .redeem_script
                .as_ref()
                .is_some_and(|s| script_has_multisig(s.as_script()))
            || pin
                .tap_scripts
                .values()
                .any(|(s, _)| script_has_multisig(s.as_script()))
        {
            hints.multisig_inputs.push(idx);
        }

        if matches!(cls, Some(ScriptClass::P2tr)) {
            if !pin.tap_scripts.is_empty() || !pin.tap_script_sigs.is_empty() {
                hints.taproot_scriptpath_inputs.push(idx);
            } else if pin.tap_internal_key.is_some()
                || pin.tap_key_sig.is_some()
                || !pin.tap_key_origins.is_empty()
            {
                hints.taproot_keypath_inputs.push(idx);
            }
            if let Some(ksig) = pin.tap_key_sig {
                let raw = ksig.sighash_type as u8;
                if (raw & 0x80) != 0 && !hints.anyonecanpay_inputs.contains(&idx) {
                    hints.anyonecanpay_inputs.push(idx);
                }
                let base = raw & 0x1f;
                if base == 0x02 && !sighash_none_inputs.contains(&idx) {
                    sighash_none_inputs.push(idx);
                } else if base == 0x03 && !sighash_single_inputs.contains(&idx) {
                    sighash_single_inputs.push(idx);
                }
            }
        }
    }

    // CVE-2020-14199 class warning: SegWit v0 inputs with only `witness_utxo` (no `non_witness_utxo`).
    if !segwit_v0_missing_non_wu.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::PsbtSafety,
            category: FindingCategory::SurveillanceRisk,
            confidence: Confidence::Medium,
            affected_inputs: segwit_v0_missing_non_wu.to_vec(),
            affected_outputs: Vec::new(),
            headline: format!(
                "SegWit v0 input(s) {:?} omit non_witness_utxo (CVE-2020-14199 hardware-signer check)",
                segwit_v0_missing_non_wu
            ),
            explanation: "SegWit v0 (P2WPKH / P2WSH / P2SH-SegWit) signatures do not commit to other inputs' amounts, so hardware signers cannot independently verify input values without the full previous transaction (non_witness_utxo). A compromised host could spoof witness_utxo to inflate fees.".to_string(),
            caveats: vec![
                "Taproot (P2TR / BIP-341) commits to all input amounts in the sighash and does not require non_witness_utxo.".to_string(),
            ],
            mitigation: Some(
                "Export the PSBT with full non_witness_utxo previous transactions before signing on a hardware wallet.".to_string(),
            ),
        });
    }

    // Risky SIGHASH_NONE / SIGHASH_SINGLE warnings.
    if !sighash_none_inputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::PsbtSafety,
            category: FindingCategory::SurveillanceRisk,
            confidence: Confidence::High,
            affected_inputs: sighash_none_inputs,
            affected_outputs: Vec::new(),
            headline: "PSBT requests SIGHASH_NONE (outputs unprotected!)".to_string(),
            explanation: "SIGHASH_NONE does not commit to any transaction outputs. Once signed, anyone holding the signature can rewrite all destinations and steal the entire input value.".to_string(),
            caveats: vec![
                "Only specialized blank-check protocols should ever request SIGHASH_NONE.".to_string(),
            ],
            mitigation: Some(
                "Do NOT sign this PSBT unless you explicitly intend to leave all outputs uncommitted.".to_string(),
            ),
        });
    }

    if !sighash_single_inputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::PsbtSafety,
            category: FindingCategory::SurveillanceRisk,
            confidence: Confidence::Medium,
            affected_inputs: sighash_single_inputs,
            affected_outputs: Vec::new(),
            headline: "PSBT requests SIGHASH_SINGLE (only commits to matching output index)".to_string(),
            explanation: "SIGHASH_SINGLE commits only to the output at the same index as the input. If the output count is smaller than the input index, legacy/SegWit v0 sighs over the constant 0x01..00 hash bug.".to_string(),
            caveats: vec![
                "Legitimately used by Lightning, CoinSwap, and atomic-swap PSBTs.".to_string(),
            ],
            mitigation: Some(
                "Verify the matching output index and miner fee carefully before signing.".to_string(),
            ),
        });
    }

    // Zero or absurd fee safety checks using estimated signed virtual size.
    if let (Some(total_in), Some(fee)) = (rtx.total_input_sats(), rtx.fee_sats()) {
        let est_rate = if est_vsize > 0 {
            fee as f64 / est_vsize as f64
        } else {
            0.0
        };
        if fee == 0 {
            findings.push(HeuristicFinding {
                id: HeuristicId::PsbtSafety,
                category: FindingCategory::SurveillanceRisk,
                confidence: Confidence::Medium,
                affected_inputs: Vec::new(),
                affected_outputs: Vec::new(),
                headline: "PSBT pays 0 satoshi miner fee".to_string(),
                explanation: "A zero-fee transaction will be rejected by standard mempool relay policies unless bundled in a TRUC / CPFP package.".to_string(),
                caveats: vec![
                    "Intentional only for TRUC (v3) zero-fee parent transactions paired with an ephemeral anchor child.".to_string(),
                ],
                mitigation: Some(
                    "Set an appropriate miner fee rate before broadcasting.".to_string(),
                ),
            });
        } else if (total_in > 0 && fee.saturating_mul(10) > total_in && fee >= 10_000)
            || est_rate > 1_000.0
        {
            findings.push(HeuristicFinding {
                id: HeuristicId::PsbtSafety,
                category: FindingCategory::SurveillanceRisk,
                confidence: Confidence::High,
                affected_inputs: Vec::new(),
                affected_outputs: Vec::new(),
                headline: format!(
                    "Unusually high miner fee detected ({fee} sats, ~{est_rate:.1} sat/vB estimated)"
                ),
                explanation: format!(
                    "This PSBT allocates {fee} satoshis ({:.1}% of {total_in} input sats, ~{est_rate:.1} sat/vB over ~{est_vsize} signed vB) to miner fees. Double-check that a change output was not accidentally omitted.",
                    (fee as f64 / total_in.max(1) as f64) * 100.0
                ),
                caveats: vec![
                    "Small UTXOs consolidated during severe fee spikes can legitimately exceed 10% fee share.".to_string(),
                ],
                mitigation: Some(
                    "Verify all output amounts and fee rate in your wallet before signing.".to_string(),
                ),
            });
        }
    }

    (hints, findings)
}

fn parse_der_r_and_sighash(sig: &[u8]) -> Option<(u8, u8)> {
    if sig.len() < 9 || sig.len() > 75 || sig[0] != 0x30 {
        return None;
    }
    if usize::from(sig[1]) + 3 != sig.len() || sig[2] != 0x02 {
        return None;
    }
    let r_len = sig[3];
    let s_idx = 4usize.checked_add(usize::from(r_len))?;
    if s_idx + 2 >= sig.len() || sig[s_idx] != 0x02 {
        return None;
    }
    let s_len = sig[s_idx + 1];
    let end = s_idx + 2 + usize::from(s_len);
    if end + 1 != sig.len() {
        return None;
    }
    Some((r_len, sig[end]))
}

fn script_has_multisig(script: &Script) -> bool {
    script.instructions().any(|ins| {
        matches!(
            ins,
            Ok(Instruction::Op(
                OP_CHECKMULTISIG | OP_CHECKMULTISIGVERIFY | OP_CHECKSIGADD
            ))
        )
    })
}

/// Cryptographically verify BIP-32 change output derivation, check `coin_type` vs. `network`,
/// and detect shared master fingerprints across >= 2 inputs.
fn analyze_psbt_derivation_paths(
    psbt: &Psbt,
    network: Network,
) -> (Vec<PsbtChangeHint>, Vec<HeuristicFinding>) {
    let mut fp_to_inputs: BTreeMap<Fingerprint, Vec<usize>> = BTreeMap::new();
    let mut input_fps: BTreeSet<Fingerprint> = BTreeSet::new();
    let mut coin_type_mismatch_inputs: BTreeSet<usize> = BTreeSet::new();
    let mut coin_type_mismatch_outputs: BTreeSet<usize> = BTreeSet::new();

    for (idx, pin) in psbt.inputs.iter().enumerate() {
        let mut seen_fp = BTreeSet::new();
        for (fp, path) in pin.bip32_derivation.values() {
            seen_fp.insert(*fp);
            if has_coin_type_mismatch(path, network) {
                coin_type_mismatch_inputs.insert(idx);
            }
        }
        for (_, (fp, path)) in pin.tap_key_origins.values() {
            seen_fp.insert(*fp);
            if has_coin_type_mismatch(path, network) {
                coin_type_mismatch_inputs.insert(idx);
            }
        }
        for fp in seen_fp {
            input_fps.insert(fp);
            fp_to_inputs.entry(fp).or_default().push(idx);
        }
    }

    let secp = Secp256k1::verification_only();
    let mut change_hints: Vec<PsbtChangeHint> = Vec::new();
    let mut verified_change_outputs: Vec<usize> = Vec::new();
    let mut unverified_change_outputs: Vec<usize> = Vec::new();

    for (vout, pout) in psbt.outputs.iter().enumerate() {
        for (_, path) in pout.bip32_derivation.values() {
            if has_coin_type_mismatch(path, network) {
                coin_type_mismatch_outputs.insert(vout);
            }
        }
        for (_, (_, path)) in pout.tap_key_origins.values() {
            if has_coin_type_mismatch(path, network) {
                coin_type_mismatch_outputs.insert(vout);
            }
        }

        let claims_change = output_claims_internal_change(pout);
        if !claims_change {
            continue;
        }
        let spk = &psbt.unsigned_tx.output[vout].script_pubkey;
        let matches_wallet_fp = input_fps.is_empty() || output_shares_wallet_fp(pout, &input_fps);
        let verified_script = verify_psbt_output_change_script(pout, spk, &secp);

        if verified_script && matches_wallet_fp {
            verified_change_outputs.push(vout);
            change_hints.push(PsbtChangeHint {
                output_index: vout,
                verified_script_match: true,
                reason: "BIP-32 internal change derivation path cryptographically matches output scriptPubKey.".to_string(),
            });
        } else {
            unverified_change_outputs.push(vout);
            change_hints.push(PsbtChangeHint {
                output_index: vout,
                verified_script_match: false,
                reason: if !verified_script {
                    "PSBT claims internal change derivation path (../1/*), but the supplied public key/script does NOT match output scriptPubKey.".to_string()
                } else {
                    "PSBT claims internal change derivation path (../1/*), but its master fingerprint does not match any input fingerprint.".to_string()
                },
            });
        }
    }

    let mut findings = Vec::new();

    // Emit high-severity safety warning if derivation metadata claims change without matching scriptPubKey!
    if !unverified_change_outputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::PsbtSafety,
            category: FindingCategory::SurveillanceRisk,
            confidence: Confidence::High,
            affected_inputs: Vec::new(),
            affected_outputs: unverified_change_outputs,
            headline: "PSBT change derivation metadata does not verify against output scriptPubKey"
                .to_string(),
            explanation: "One or more outputs advertise an internal change derivation path (../1/*) in PSBT metadata, but either the public key/script does not derive the output scriptPubKey or the master fingerprint does not match the signing wallet. A malicious host can spoof PSBT change metadata to trick a signer into treating an attacker address as change.".to_string(),
            caveats: vec![
                "Complex custom scripts or partially populated multisig PSBTs can also fail verification if witness_script / tap_tree metadata is incomplete.".to_string(),
            ],
            mitigation: Some(
                "Verify every output address directly on your hardware signer screen before approving.".to_string(),
            ),
        });
    }

    // Emit coin_type vs. network mismatch warning.
    if !coin_type_mismatch_inputs.is_empty() || !coin_type_mismatch_outputs.is_empty() {
        findings.push(HeuristicFinding {
            id: HeuristicId::PsbtSafety,
            category: FindingCategory::SurveillanceRisk,
            confidence: Confidence::High,
            affected_inputs: coin_type_mismatch_inputs.into_iter().collect(),
            affected_outputs: coin_type_mismatch_outputs.into_iter().collect(),
            headline: format!(
                "BIP-32 derivation coin_type does not match selected network ({network:?})"
            ),
            explanation: "Standard BIP-44/49/84/86 paths use coin_type 0' for Bitcoin mainnet and 1' for testnet/signet/regtest. A mismatch can indicate signing a mainnet transaction with testnet keys or vice versa.".to_string(),
            caveats: vec![
                "Some legacy wallets intentionally reuse coin_type 0' across test networks.".to_string(),
            ],
            mitigation: Some(
                "Confirm you selected the intended network and wallet descriptor before signing.".to_string(),
            ),
        });
    }

    // Shared master fingerprint across >= 2 inputs AND/OR cryptographically verified change outputs.
    // Never fire a co-spend warning on a single-input spend!
    let shared_fps: Vec<(Fingerprint, Vec<usize>)> = fp_to_inputs
        .into_iter()
        .filter(|(_, inputs)| inputs.len() >= 2)
        .collect();

    if !shared_fps.is_empty() || !verified_change_outputs.is_empty() {
        let mut details = Vec::new();
        let mut affected_inputs = BTreeSet::new();
        for (fp, inputs) in &shared_fps {
            for &i in inputs {
                affected_inputs.insert(i);
            }
            details.push(format!(
                "Master fingerprint {fp} signs {} input(s) ({:?})",
                inputs.len(),
                inputs
            ));
        }
        if !verified_change_outputs.is_empty() {
            details.push(format!(
                "Cryptographically verified internal change output(s) {:?} (../1/*)",
                verified_change_outputs
            ));
        }

        let headline = if !shared_fps.is_empty() && !verified_change_outputs.is_empty() {
            "PSBT BIP-32 metadata confirms same-wallet co-spent inputs and verified change"
                .to_string()
        } else if !shared_fps.is_empty() {
            "PSBT BIP-32 metadata confirms multiple inputs belong to the same wallet".to_string()
        } else {
            "PSBT BIP-32 metadata cryptographically verifies internal change output".to_string()
        };

        findings.push(HeuristicFinding {
            id: HeuristicId::PsbtDerivationLink,
            category: FindingCategory::ClusterLink,
            confidence: Confidence::Deterministic,
            affected_inputs: affected_inputs.into_iter().collect(),
            affected_outputs: verified_change_outputs,
            headline,
            explanation: format!(
                "Offline PSBT inspection (not broadcast on chain): {}.",
                details.join("; ")
            ),
            caveats: vec![
                "BIP-32 derivation paths stay inside the PSBT and are stripped before broadcast; blind on-chain change analysis stays separate in `change_analysis`.".to_string(),
            ],
            mitigation: if !shared_fps.is_empty() {
                Some(
                    "Review whether co-spending these UTXOs merges coins from different privacy contexts before signing and broadcasting.".to_string(),
                )
            } else {
                None
            },
        });
    }

    (change_hints, findings)
}

fn output_claims_internal_change(pout: &PsbtOutput) -> bool {
    pout.bip32_derivation
        .values()
        .any(|(_, path)| is_internal_change_path(path))
        || pout
            .tap_key_origins
            .values()
            .any(|(_, (_, path))| is_internal_change_path(path))
}

fn output_shares_wallet_fp(pout: &PsbtOutput, input_fps: &BTreeSet<Fingerprint>) -> bool {
    pout.bip32_derivation
        .values()
        .any(|(fp, path)| is_internal_change_path(path) && input_fps.contains(fp))
        || pout
            .tap_key_origins
            .values()
            .any(|(_, (fp, path))| is_internal_change_path(path) && input_fps.contains(fp))
}

/// Cryptographically verify that `pout`'s internal-change key(s) / script actually produce `spk`.
fn verify_psbt_output_change_script(
    pout: &PsbtOutput,
    spk: &ScriptBuf,
    secp: &Secp256k1<bitcoin::secp256k1::VerifyOnly>,
) -> bool {
    let cls = ScriptClass::classify(spk.as_script());
    match cls {
        ScriptClass::P2wpkh => pout.bip32_derivation.iter().any(|(pk, (_, path))| {
            if !is_internal_change_path(path) {
                return false;
            }
            let bpk = bitcoin::PublicKey::new(*pk);
            bpk.wpubkey_hash()
                .is_ok_and(|wpkh| ScriptBuf::new_p2wpkh(&wpkh) == *spk)
        }),
        ScriptClass::P2pkh => pout.bip32_derivation.iter().any(|(pk, (_, path))| {
            if !is_internal_change_path(path) {
                return false;
            }
            let bpk = bitcoin::PublicKey::new(*pk);
            ScriptBuf::new_p2pkh(&bpk.pubkey_hash()) == *spk
        }),
        ScriptClass::P2sh => {
            let Some(ref rs) = pout.redeem_script else {
                return false;
            };
            if ScriptBuf::new_p2sh(&rs.script_hash()) != *spk {
                return false;
            }
            if rs.is_p2wpkh() {
                pout.bip32_derivation.iter().any(|(pk, (_, path))| {
                    if !is_internal_change_path(path) {
                        return false;
                    }
                    let bpk = bitcoin::PublicKey::new(*pk);
                    bpk.wpubkey_hash()
                        .is_ok_and(|wpkh| ScriptBuf::new_p2wpkh(&wpkh) == *rs)
                })
            } else if rs.is_p2wsh() {
                let Some(ref ws) = pout.witness_script else {
                    return false;
                };
                ScriptBuf::new_p2wsh(&ws.wscript_hash()) == *rs
                    && verify_multisig_script_keys(ws, pout)
            } else {
                verify_multisig_script_keys(rs, pout)
            }
        }
        ScriptClass::P2wsh => {
            let Some(ref ws) = pout.witness_script else {
                return false;
            };
            ScriptBuf::new_p2wsh(&ws.wscript_hash()) == *spk
                && verify_multisig_script_keys(ws, pout)
        }
        ScriptClass::P2tr => {
            let Some(internal_key) = pout.tap_internal_key else {
                return false;
            };
            let has_internal_origin = pout
                .tap_key_origins
                .get(&internal_key)
                .is_some_and(|(_, (_, path))| is_internal_change_path(path));
            if !has_internal_origin {
                return false;
            }
            // Verify standard BIP-86 key-path output (empty tap tree -> merkle_root = None).
            if pout.tap_tree.is_none() {
                return ScriptBuf::new_p2tr(secp, internal_key, None) == *spk;
            }
            // If a tap_tree is present, verify exact Taproot commitment with its Merkle root.
            if let Some(ref tree) = pout.tap_tree {
                let mut builder = bitcoin::taproot::TaprootBuilder::new();
                for leaf in tree.script_leaves() {
                    let Ok(depth) = u8::try_from(leaf.merkle_branch().len()) else {
                        return false;
                    };
                    let Ok(next) =
                        builder.add_leaf_with_ver(depth, leaf.script().to_owned(), leaf.version())
                    else {
                        return false;
                    };
                    builder = next;
                }
                if let Ok(spend_info) = builder.finalize(secp, internal_key) {
                    return ScriptBuf::new_p2tr_tweaked(spend_info.output_key()) == *spk;
                }
            }
            false
        }
        _ => false,
    }
}

/// For multisig scripts, verify every key in `bip32_derivation` appears in `script` AND
/// ALL of them carry internal change paths (`../1/*`) — preventing a single attacker key
/// with a fake `../1/*` path from spoofing a quorum output as change.
fn verify_multisig_script_keys(script: &Script, pout: &PsbtOutput) -> bool {
    if pout.bip32_derivation.is_empty() {
        return false;
    }
    let script_bytes = script.as_bytes();
    let all_change = pout
        .bip32_derivation
        .values()
        .all(|(_, path)| is_internal_change_path(path));
    if !all_change {
        return false;
    }
    pout.bip32_derivation
        .keys()
        .all(|pk| script_bytes.windows(33).any(|w| w == pk.serialize()))
}

fn is_internal_change_path(path: &DerivationPath) -> bool {
    let slice = path.as_ref();
    if slice.len() < 2 {
        return false;
    }
    // Standard BIP-44/49/84/86 `m/purpose'/coin'/account'/change/index` has change=1 at len-2.
    matches!(slice[slice.len() - 2], ChildNumber::Normal { index: 1 })
}

fn has_coin_type_mismatch(path: &DerivationPath, network: Network) -> bool {
    let slice = path.as_ref();
    if slice.len() < 3 {
        return false;
    }
    // Only validate standard BIP-44/48/49/84/86 purpose indices at depth 0.
    let standard_purpose = matches!(
        slice[0],
        ChildNumber::Hardened {
            index: 44 | 48 | 49 | 84 | 86
        }
    );
    if !standard_purpose {
        return false;
    }
    matches!(
        (network, slice[1]),
        (Network::Bitcoin, ChildNumber::Hardened { index: 1 })
            | (
                Network::Testnet | Network::Testnet4 | Network::Signet | Network::Regtest,
                ChildNumber::Hardened { index: 0 },
            )
    )
}

fn decode_hex(s: &str) -> Result<Vec<u8>, &'static str> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]).ok_or("invalid hex nibble")?;
        let lo = hex_nibble(pair[1]).ok_or("invalid hex nibble")?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version;
    use bitcoin::{
        Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
    };

    use super::*;

    fn sample_psbt() -> Psbt {
        let s_in = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x11; 20]));
        let s_out_pay = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x22; 20]));
        let s_out_chg = ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x11; 20])); // deliberate address reuse!
        let unsigned = Transaction {
            version: Version::TWO,
            lock_time: LockTime::from_consensus(850_000),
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
                    value: Amount::from_sat(100_000),
                    script_pubkey: s_out_pay,
                },
                TxOut {
                    value: Amount::from_sat(98_500),
                    script_pubkey: s_out_chg,
                },
            ],
        };
        let mut psbt = Psbt::from_unsigned_tx(unsigned).expect("valid unsigned tx");
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: s_in,
        });
        psbt
    }

    #[test]
    fn parses_base64_hex_and_raw_bytes_and_estimates_signed_vsize() {
        let psbt = sample_psbt();
        let raw = psbt.serialize();
        let b64 = psbt.to_string();
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();

        let rep_b64 = audit_psbt_str(&b64, Network::Bitcoin, &BoltzmannConfig::default())
            .expect("base64 psbt");
        let rep_hex =
            audit_psbt_str(&hex, Network::Bitcoin, &BoltzmannConfig::default()).expect("hex psbt");
        let parsed_raw = parse_psbt_bytes(&raw).expect("raw bytes");
        assert_eq!(parsed_raw.unsigned_tx.compute_txid(), rep_b64.txid);

        assert_eq!(rep_b64.txid, rep_hex.txid);
        assert_eq!(rep_b64.metadata.fee_sats, Some(1_500));
        assert!(rep_b64.metadata.is_estimated_size);
        // Signed 1-in/2-out P2WPKH is ~141 vB (NOT ~113 vB empty-witness unsigned size).
        assert!(
            (138..=145).contains(&rep_b64.metadata.vsize),
            "expected ~141 signed vB, got {}",
            rep_b64.metadata.vsize
        );
        assert_eq!(rep_b64.perspective, AuditPerspective::PreBroadcastPsbt);
        let reuse = rep_b64
            .findings
            .iter()
            .find(|f| f.id == HeuristicId::AddressReuse)
            .expect("detects address reuse pre-broadcast");
        assert!(reuse.mitigation.is_some());
    }

    #[test]
    fn rejects_empty_and_corrupt_psbt_inputs_cleanly() {
        assert!(matches!(parse_psbt("   "), Err(PsbtAuditError::EmptyInput)));
        assert!(matches!(
            parse_psbt_bytes(&[]),
            Err(PsbtAuditError::EmptyInput)
        ));
        assert!(parse_psbt("not-a-valid-psbt!!!").is_err());
        assert!(parse_psbt("deadbeef").is_err());
    }

    #[test]
    fn parses_whitespace_wrapped_base64_psbt() {
        let psbt = sample_psbt();
        let b64 = psbt.to_string();
        let wrapped = format!("  {}\n{}\r\n  ", &b64[..16], &b64[16..]);
        let rep = audit_psbt_str(&wrapped, Network::Bitcoin, &BoltzmannConfig::default())
            .expect("wrapped base64 psbt must parse");
        assert_eq!(rep.metadata.fee_sats, Some(1_500));
    }

    #[test]
    fn rejects_non_witness_utxo_txid_mismatch() {
        let mut psbt = sample_psbt();
        psbt.inputs[0].witness_utxo = None;
        let wrong_prev = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: Vec::new(),
            output: vec![TxOut {
                value: Amount::from_sat(200_000),
                script_pubkey: ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([0x11; 20])),
            }],
        };
        psbt.inputs[0].non_witness_utxo = Some(wrong_prev);

        let err = audit_psbt(&psbt, Network::Bitcoin, &BoltzmannConfig::default())
            .expect_err("must reject mismatched non_witness_utxo txid");
        assert!(matches!(err, PsbtAuditError::InvalidPsbt(_)));
    }
}
