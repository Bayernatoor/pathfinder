//! Comprehensive adversarial regression suite and brute-force Boltzmann verifier
//! for `pathfinder-core` Milestone 1.1.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::bip32::{DerivationPath, Fingerprint};
use bitcoin::hashes::Hash;
use bitcoin::opcodes::all::{OP_CHECKMULTISIG, OP_PUSHNUM_2, OP_PUSHNUM_3};
use bitcoin::psbt::{Psbt, PsbtSighashType};
use bitcoin::script::Builder;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Network, OutPoint, PubkeyHash, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    WPubkeyHash, WScriptHash, Witness,
};
use pathfinder_core::boltzmann::{BoltzmannConfig, BoltzmannOutcome, analyze_values};
use pathfinder_core::export::{audit_findings_to_csv, audit_report_to_dot, audit_report_to_json};
use pathfinder_core::{
    AuditReport, ConsolidationRequest, HeuristicId, PlannerError, PsbtAuditError,
    ResolvedTransaction, SCHEMA_VERSION, ScriptClass, TxStatus, VerdictLevel, WalletUtxo,
    audit_psbt, audit_transaction, build_privacy_islands, simulate_consolidation,
};

fn p2wpkh(seed: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array([seed; 20]))
}

fn p2tr(seed: u8) -> ScriptBuf {
    let mut bytes = vec![0x51, 0x20];
    bytes.extend_from_slice(&[seed; 32]);
    ScriptBuf::from_bytes(bytes)
}

fn p2pkh(seed: u8) -> ScriptBuf {
    ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array([seed; 20]))
}

fn p2wsh(seed: u8) -> ScriptBuf {
    ScriptBuf::new_p2wsh(&WScriptHash::from_byte_array([seed; 32]))
}

fn p2a() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x51, 0x02, 0x4e, 0x73])
}

fn make_confirmed_tx(
    inputs: &[(u8, u32, u64, ScriptBuf, Sequence, Witness)],
    outputs: &[(u64, ScriptBuf)],
    lock_time: u32,
) -> ResolvedTransaction {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(lock_time),
        input: inputs
            .iter()
            .map(|(seed, vout, _, _, seq, wit)| TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([*seed; 32]),
                    vout: *vout,
                },
                script_sig: ScriptBuf::new(),
                sequence: *seq,
                witness: wit.clone(),
            })
            .collect(),
        output: outputs
            .iter()
            .map(|(val, spk)| TxOut {
                value: Amount::from_sat(*val),
                script_pubkey: spk.clone(),
            })
            .collect(),
    };
    let prevouts = inputs
        .iter()
        .map(|(_, _, val, spk, _, _)| {
            Some(TxOut {
                value: Amount::from_sat(*val),
                script_pubkey: spk.clone(),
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

fn build_der_sig(r_len: u8, s_len: u8, sighash: u8) -> Vec<u8> {
    let body_len = 2 + r_len + 2 + s_len;
    let mut sig = Vec::with_capacity(usize::from(body_len) + 3);
    sig.push(0x30);
    sig.push(body_len);
    sig.push(0x02);
    sig.push(r_len);
    if r_len == 33 {
        sig.push(0x00);
        sig.push(0x80);
        sig.extend(std::iter::repeat_n(0x11, usize::from(r_len) - 2));
    } else {
        sig.extend(std::iter::repeat_n(0x22, usize::from(r_len)));
    }
    sig.push(0x02);
    sig.push(s_len);
    sig.extend(std::iter::repeat_n(0x33, usize::from(s_len)));
    sig.push(sighash);
    sig
}

// ============================================================================
// 1. Deterministic Brute-Force Boltzmann Verifier (600 random small txs)
// ============================================================================

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }
}

/// Completely independent naive brute-force enumerator over all valid partitions
/// `(A_1, B_1), ..., (A_k, B_k)` with `sum(A_r) >= sum(B_r)` and canonical ordering
/// by `min(A_1) < ... < min(A_k)`.
fn brute_force_boltzmann(inputs: &[u64], outputs: &[u64]) -> (u128, Vec<Vec<u128>>) {
    let m = inputs.len();
    let n = outputs.len();
    let full_in = (1u32 << m) - 1;
    let full_out = (1u32 << n) - 1;
    let mut total = 0u128;
    let mut counts = vec![vec![0u128; n]; m];
    let mut current: Vec<(u32, u32)> = Vec::new();

    #[allow(clippy::too_many_arguments)]
    fn dfs(
        rem_in: u32,
        rem_out: u32,
        inputs: &[u64],
        outputs: &[u64],
        current: &mut Vec<(u32, u32)>,
        total: &mut u128,
        counts: &mut [Vec<u128>],
    ) {
        if rem_in == 0 && rem_out == 0 {
            *total += 1;
            for &(a, b) in current.iter() {
                for (i, row) in counts.iter_mut().enumerate().take(inputs.len()) {
                    if (a & (1 << i)) != 0 {
                        for (j, cell) in row.iter_mut().enumerate().take(outputs.len()) {
                            if (b & (1 << j)) != 0 {
                                *cell += 1;
                            }
                        }
                    }
                }
            }
            return;
        }
        if rem_in == 0 || rem_out == 0 {
            return;
        }
        let anchor = rem_in & rem_in.wrapping_neg();
        let rest_in = rem_in ^ anchor;
        let mut sub_in = rest_in;
        loop {
            let a = anchor | sub_in;
            let sum_a: u64 = (0..inputs.len())
                .filter(|&i| (a & (1 << i)) != 0)
                .map(|i| inputs[i])
                .sum();
            let mut b = rem_out;
            while b > 0 {
                let sum_b: u64 = (0..outputs.len())
                    .filter(|&j| (b & (1 << j)) != 0)
                    .map(|j| outputs[j])
                    .sum();
                if sum_a >= sum_b {
                    current.push((a, b));
                    dfs(
                        rem_in ^ a,
                        rem_out ^ b,
                        inputs,
                        outputs,
                        current,
                        total,
                        counts,
                    );
                    current.pop();
                }
                b = (b - 1) & rem_out;
            }
            if sub_in == 0 {
                break;
            }
            sub_in = (sub_in - 1) & rest_in;
        }
    }

    dfs(
        full_in,
        full_out,
        inputs,
        outputs,
        &mut current,
        &mut total,
        &mut counts,
    );
    (total, counts)
}

#[test]
fn brute_force_boltzmann_matches_solver_on_600_random_txs() {
    let mut rng = SplitMix64(0x5041_5448_4649_4E44);
    let cfg = BoltzmannConfig::cli_and_wasm();

    for case in 0..600usize {
        let m = rng.range(1, 5) as usize;
        let n = rng.range(1, 5) as usize;

        // Mix different value regimes: equal-heavy, small integers, medium sats, huge fees.
        let (inputs, outputs): (Vec<u64>, Vec<u64>) = match case % 4 {
            0 => {
                // Equal-heavy denominations (Whirlpool / Stonewall stress)
                let base = rng.range(10, 50) * 10;
                let ins: Vec<u64> = (0..m).map(|_| base + rng.range(0, 3) * 10).collect();
                let sum_in: u64 = ins.iter().sum();
                let mut outs = Vec::with_capacity(n);
                let mut rem = sum_in.saturating_sub(rng.range(0, 20));
                for k in 0..n {
                    if k + 1 == n {
                        outs.push(rem.max(1));
                    } else {
                        let v = (rem / ((n - k) as u64)).max(1);
                        let chosen = if rng.range(0, 1) == 0 && base < rem {
                            base
                        } else {
                            rng.range(1, v)
                        };
                        outs.push(chosen);
                        rem = rem.saturating_sub(chosen);
                    }
                }
                if outs.iter().sum::<u64>() > sum_in {
                    continue;
                }
                (ins, outs)
            }
            1 => {
                // Small integers with high collision rate (maximum DP branching stress)
                let ins: Vec<u64> = (0..m).map(|_| rng.range(1, 8)).collect();
                let sum_in: u64 = ins.iter().sum();
                if sum_in < n as u64 {
                    continue;
                }
                let fee = rng.range(0, sum_in - n as u64);
                let mut rem = sum_in - fee;
                let mut outs = Vec::with_capacity(n);
                for k in 0..n {
                    let left = (n - k - 1) as u64;
                    if left == 0 {
                        outs.push(rem);
                    } else {
                        let max_v = rem - left;
                        let v = rng.range(1, max_v);
                        outs.push(v);
                        rem -= v;
                    }
                }
                (ins, outs)
            }
            2 => {
                // Asymmetric `m > n` (exercises transpose path!)
                let ins: Vec<u64> = (0..5).map(|_| rng.range(5, 30)).collect();
                let n2 = rng.range(2, 3) as usize;
                let sum_in: u64 = ins.iter().sum();
                let fee = rng.range(0, 15);
                let mut rem = sum_in - fee;
                let mut outs = Vec::with_capacity(n2);
                for k in 0..n2 {
                    let left = (n2 - k - 1) as u64;
                    if left == 0 {
                        outs.push(rem);
                    } else {
                        let v = rng.range(1, rem - left);
                        outs.push(v);
                        rem -= v;
                    }
                }
                (ins, outs)
            }
            _ => {
                // Random general transactions
                let ins: Vec<u64> = (0..m).map(|_| rng.range(10, 500)).collect();
                let sum_in: u64 = ins.iter().sum();
                let fee = rng.range(0, sum_in / 3);
                let mut rem = sum_in - fee;
                if rem < n as u64 {
                    continue;
                }
                let mut outs = Vec::with_capacity(n);
                for k in 0..n {
                    let left = (n - k - 1) as u64;
                    if left == 0 {
                        outs.push(rem);
                    } else {
                        let v = rng.range(1, rem - left);
                        outs.push(v);
                        rem -= v;
                    }
                }
                (ins, outs)
            }
        };

        let (bf_n, bf_counts) = brute_force_boltzmann(&inputs, &outputs);
        let outcome = analyze_values(&inputs, &outputs, &cfg);
        let BoltzmannOutcome::Computed(res) = outcome else {
            panic!("case {case} ({inputs:?} -> {outputs:?}) failed to compute: {outcome:?}");
        };

        assert_eq!(
            res.combinations, bf_n,
            "case {case} combinations mismatch for {inputs:?} -> {outputs:?}"
        );
        assert_eq!(
            res.link_counts, bf_counts,
            "case {case} link_counts mismatch for {inputs:?} -> {outputs:?}"
        );
        assert!(
            res.wallet_efficiency <= 1e-12,
            "case {case} positive wallet_efficiency={} for {inputs:?} -> {outputs:?}",
            res.wallet_efficiency
        );
        for (i, row) in res.linkability_matrix.iter().enumerate() {
            for (j, &p) in row.iter().enumerate() {
                if res.link_counts[i][j] < res.combinations {
                    assert!(
                        p < 1.0,
                        "non-deterministic cell rounded to 1.0 on case {case}"
                    );
                }
            }
        }
    }
}

// ============================================================================
// 2. P0 False-Privacy Regression Tests (CoinJoin, PayJoin, UIH2, Stonewall)
// ============================================================================

#[test]
fn p0_1_whirlpool_tx0_exchange_batch_and_zero_entropy_5x5_are_not_coinjoins() {
    // A. Whirlpool Tx0: 2 inputs -> 5 equal premix outputs + toxic change (single owner!)
    let tx0 = make_confirmed_tx(
        &[
            (
                1,
                0,
                2_000_000,
                p2wpkh(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                1_000_000,
                p2wpkh(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[
            (500_000, p2wpkh(10)),
            (500_000, p2wpkh(11)),
            (500_000, p2wpkh(12)),
            (500_000, p2wpkh(13)),
            (500_000, p2wpkh(14)),
            (490_000, p2wpkh(15)),
        ],
        849_999,
    );
    let rep_tx0 = audit_transaction(&tx0, &BoltzmannConfig::default());
    assert!(
        !rep_tx0
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::EqualOutputCoinJoin),
        "2-in/5-equal-out Tx0 must NEVER be flagged as CoinJoin"
    );
    assert_ne!(rep_tx0.summary.level, VerdictLevel::StrongAmbiguity);

    // B. 5x5 0-bit-entropy whale split: 1 whale input + 4 tiny inputs -> 5 equal 200k outputs
    let whale_split = make_confirmed_tx(
        &[
            (
                1,
                0,
                1_000_000,
                p2wpkh(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                2_000,
                p2wpkh(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                3,
                0,
                2_000,
                p2wpkh(3),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                4,
                0,
                2_000,
                p2wpkh(4),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                5,
                0,
                2_000,
                p2wpkh(5),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[
            (200_000, p2wpkh(21)),
            (200_000, p2wpkh(22)),
            (200_000, p2wpkh(23)),
            (200_000, p2wpkh(24)),
            (200_000, p2wpkh(25)),
        ],
        849_999,
    );
    let rep_whale = audit_transaction(&whale_split, &BoltzmannConfig::default());
    assert!(
        !rep_whale
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::EqualOutputCoinJoin),
        "0-bit-entropy 5x5 whale split must NEVER be flagged as CoinJoin"
    );
    assert_ne!(rep_whale.summary.level, VerdictLevel::StrongAmbiguity);
}

#[test]
fn p0_2_p2a_cpfp_and_dust_sweep_are_not_payjoins_and_same_script_payjoin_stays_advisory() {
    // A. 2-output P2A CPFP fee bump: 240-sat P2A + 100k P2WPKH -> [60k, 39k]
    let cpfp = make_confirmed_tx(
        &[
            (
                1,
                0,
                240,
                p2a(),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                100_000,
                p2wpkh(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[(60_000, p2wpkh(10)), (39_000, p2wpkh(11))],
        849_999,
    );
    let rep_cpfp = audit_transaction(&cpfp, &BoltzmannConfig::default());
    assert!(
        !rep_cpfp
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::PayjoinCandidate)
    );
    assert!(
        !rep_cpfp
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::CommonInputOwnership)
    );
    assert_ne!(rep_cpfp.summary.level, VerdictLevel::StrongAmbiguity);

    // B. Mixed-script dust sweep: 546-sat P2PKH + 100k P2WPKH -> [50k, 49.5k]
    let dust_sweep = make_confirmed_tx(
        &[
            (
                1,
                0,
                546,
                p2pkh(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                100_000,
                p2wpkh(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[(50_000, p2wpkh(10)), (49_500, p2wpkh(11))],
        849_999,
    );
    let rep_dust = audit_transaction(&dust_sweep, &BoltzmannConfig::default());
    assert!(
        !rep_dust
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::PayjoinCandidate)
    );
    assert!(
        rep_dust
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::DustSurveillance)
    );
    assert_eq!(rep_dust.summary.level, VerdictLevel::HighExposure);

    // C. Real same-script BIP-78 PayJoin: [100k P2WPKH, 80k P2WPKH] -> [99.5k, 79.5k]
    // Emits PayjoinCandidate (Low) WITHOUT certifying StrongAmbiguity!
    let same_script_pj = make_confirmed_tx(
        &[
            (
                1,
                0,
                100_000,
                p2wpkh(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                80_000,
                p2wpkh(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[(99_500, p2wpkh(10)), (79_500, p2wpkh(11))],
        849_999,
    );
    let rep_pj = audit_transaction(&same_script_pj, &BoltzmannConfig::default());
    let pj = rep_pj
        .findings
        .iter()
        .find(|f| f.id == HeuristicId::PayjoinCandidate)
        .expect("same-script BIP-78 PayJoin candidate should be observed");
    assert_eq!(pj.confidence, pathfinder_core::Confidence::Low);
    assert_ne!(rep_pj.summary.level, VerdictLevel::StrongAmbiguity);

    // D. True UIH2 ([100k P2TR, 80k P2TR] -> [90k, 89k]): dropping min_input (80k) leaves 100k,
    // which covers BOTH 90k+1k and 89k+1k -> MUST NOT nominate any change candidate or Rule 5 conflict!
    let uih2_tx = make_confirmed_tx(
        &[
            (
                1,
                0,
                100_000,
                p2tr(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                80_000,
                p2tr(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[(90_000, p2tr(10)), (89_000, p2tr(11))],
        849_999,
    );
    let rep_uih2 = audit_transaction(&uih2_tx, &BoltzmannConfig::default());
    assert!(rep_uih2.change_analysis.candidates.is_empty());
    assert!(!rep_uih2.change_analysis.has_conflicting_signals);
}

#[test]
fn p0_4_stonewall_rejects_deterministic_equal_outputs_and_accepts_true_stonewall() {
    // Adversarial counterexample: [200k, 400k] -> [100k, 100k, 150k, 249k]
    // Has positive entropy (N = 2), YET L[0][0] == L[0][1] == 1.0 (deterministic)!
    let fake_sw = make_confirmed_tx(
        &[
            (
                1,
                0,
                200_000,
                p2wpkh(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                400_000,
                p2wpkh(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[
            (100_000, p2wpkh(10)),
            (100_000, p2wpkh(11)),
            (150_000, p2wpkh(12)),
            (249_000, p2wpkh(13)),
        ],
        849_999,
    );
    let rep_fake = audit_transaction(&fake_sw, &BoltzmannConfig::default());
    assert!(
        !rep_fake
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::StonewallPattern),
        "equal outputs with L=1.0 deterministic link must NEVER fire Stonewall"
    );
    assert_ne!(rep_fake.summary.level, VerdictLevel::StrongAmbiguity);

    // Genuine Stonewall: [300k, 700k] -> [200k, 200k, 99k, 500k] (N=3, L[i][equal] = 2/3 < 1)
    let real_sw = make_confirmed_tx(
        &[
            (
                1,
                0,
                300_000,
                p2wpkh(1),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
            (
                2,
                0,
                700_000,
                p2wpkh(2),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            ),
        ],
        &[
            (200_000, p2wpkh(10)),
            (200_000, p2wpkh(11)),
            (99_000, p2wpkh(12)),
            (500_000, p2wpkh(13)),
        ],
        849_999,
    );
    let rep_real = audit_transaction(&real_sw, &BoltzmannConfig::default());
    assert!(
        rep_real
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::StonewallPattern)
    );
    assert_eq!(rep_real.summary.level, VerdictLevel::StrongAmbiguity);
}

#[test]
fn p0_5_full_audit_report_json_round_trips_large_u128_coinjoin() {
    // 18x18 equal CoinJoin has combinations > 2^53 (exceeds JS Number.MAX_SAFE_INTEGER)
    let ins: Vec<_> = (1..=18u8)
        .map(|i| {
            (
                i,
                0,
                1_000_000,
                p2wpkh(i),
                Sequence::ENABLE_RBF_NO_LOCKTIME,
                Witness::new(),
            )
        })
        .collect();
    let outs: Vec<_> = (101..=118u8).map(|i| (1_000_000, p2wpkh(i))).collect();
    let rtx = make_confirmed_tx(&ins, &outs, 849_999);
    let report = audit_transaction(&rtx, &BoltzmannConfig::default());
    assert_eq!(report.schema_version, SCHEMA_VERSION);

    let json = audit_report_to_json(&report).expect("serialize AuditReport");
    let parsed: AuditReport = serde_json::from_str(&json).expect("deserialize AuditReport");
    assert_eq!(parsed, report);
}

// ============================================================================
// 3. P1 Heuristic Accuracy Tests (DER r_len, nSequence=0, BOLT #3, OP_FALSE OP_RETURN, ANYONECANPAY)
// ============================================================================

#[test]
fn p1_der_high_r_with_short_s_detected_and_anyonecanpay_breaks_cioh() {
    // DER sig with r_len = 33 (HIGH-R) and s_len = 31 -> total length 71 bytes!
    // Must STILL detect `low_r_grinding == Some(false)` AND extract SIGHASH_ANYONECANPAY (0x81).
    let sig = build_der_sig(33, 31, 0x81);
    assert_eq!(sig.len(), 71);
    let mut wit = Witness::new();
    wit.push(&sig);
    wit.push([0x02u8; 33]);

    let rtx = make_confirmed_tx(
        &[
            (1, 0, 100_000, p2wpkh(1), Sequence::ZERO, wit),
            (2, 0, 100_000, p2wpkh(2), Sequence::ZERO, Witness::new()),
        ],
        &[(199_000, p2wpkh(3))],
        849_999,
    );
    let rep = audit_transaction(&rtx, &BoltzmannConfig::default());
    assert_eq!(rep.wallet_fingerprint.low_r_grinding, Some(false));
    assert!(rep.change_analysis.cioh_broken_or_uncertain);
    // `nSequence == 0` must NOT be falsely flagged as active BIP-68 CSV!
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.headline.contains("Active BIP-68 relative timelock"))
    );
}

#[test]
fn p1_bolt3_commitment_op_false_op_return_and_round_amount_z_change() {
    // BOLT #3 commitment tx: locktime 0x20001234, sequence 0x80005678, 330-sat P2WSH anchor
    let bolt3 = make_confirmed_tx(
        &[(
            1,
            0,
            200_000,
            p2wsh(1),
            Sequence(0x8000_5678),
            Witness::new(),
        )],
        &[(100_000, p2wsh(2)), (98_000, p2wpkh(3)), (330, p2wsh(4))],
        0x2000_1234,
    );
    let rep_bolt3 = audit_transaction(&bolt3, &BoltzmannConfig::default());
    assert!(
        rep_bolt3
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::ProtocolFootprint && f.headline.contains("BOLT #3"))
    );
    assert!(!rep_bolt3.wallet_fingerprint.anti_fee_sniping);
    assert!(
        !rep_bolt3
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::DustSurveillance)
    );

    // OP_FALSE OP_RETURN classified as OpReturn, not Unknown.
    let op_false_return = ScriptBuf::from_bytes(vec![0x00, 0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef]);
    assert_eq!(
        ScriptClass::classify(op_false_return.as_script()),
        ScriptClass::OpReturn
    );

    // RoundPaymentAmount must NOT call 10,000 sats "irregular change" next to 10,000,000 sats!
    let round_both = make_confirmed_tx(
        &[(
            1,
            0,
            10_011_000,
            p2wpkh(1),
            Sequence::ENABLE_RBF_NO_LOCKTIME,
            Witness::new(),
        )],
        &[(10_000_000, p2wpkh(2)), (10_000, p2wpkh(3))],
        849_999,
    );
    let rep_round = audit_transaction(&round_both, &BoltzmannConfig::default());
    assert!(
        !rep_round
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::RoundPaymentAmount)
    );
}

// ============================================================================
// 4. P0-8 & P0-9 Adversarial PSBT Safety & Verification Tests
// ============================================================================

#[test]
fn p0_8_psbt_rejects_legacy_without_non_witness_utxo_negative_fee_and_duplicate_outpoints() {
    // 1. Legacy P2PKH with witness_utxo only -> REJECTED per BIP-174
    let unsigned_legacy = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(850_000),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x11; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(90_000),
            script_pubkey: p2wpkh(2),
        }],
    };
    let mut psbt_legacy = Psbt::from_unsigned_tx(unsigned_legacy).expect("valid");
    psbt_legacy.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2pkh(1),
    });
    assert!(matches!(
        audit_psbt(&psbt_legacy, Network::Bitcoin, &BoltzmannConfig::default()),
        Err(PsbtAuditError::InvalidPsbt(_))
    ));

    // 2. Negative fee (`outputs > inputs`) -> REJECTED
    let unsigned_neg = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(850_000),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x22; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(200_000),
            script_pubkey: p2wpkh(2),
        }],
    };
    let mut psbt_neg = Psbt::from_unsigned_tx(unsigned_neg).expect("valid");
    psbt_neg.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2wpkh(1),
    });
    assert!(matches!(
        audit_psbt(&psbt_neg, Network::Bitcoin, &BoltzmannConfig::default()),
        Err(PsbtAuditError::InvalidPsbt(_))
    ));

    // 3. Duplicate input outpoint -> REJECTED
    let dup_op = OutPoint {
        txid: Txid::from_byte_array([0x33; 32]),
        vout: 0,
    };
    let unsigned_dup = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(850_000),
        input: vec![
            TxIn {
                previous_output: dup_op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
            TxIn {
                previous_output: dup_op,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            },
        ],
        output: vec![TxOut {
            value: Amount::from_sat(150_000),
            script_pubkey: p2wpkh(2),
        }],
    };
    let mut psbt_dup = Psbt::from_unsigned_tx(unsigned_dup).expect("valid");
    psbt_dup.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2wpkh(1),
    });
    psbt_dup.inputs[1].witness_utxo = Some(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: p2wpkh(1),
    });
    assert!(matches!(
        audit_psbt(&psbt_dup, Network::Bitcoin, &BoltzmannConfig::default()),
        Err(PsbtAuditError::InvalidPsbt(_))
    ));
}

#[test]
fn p0_8_psbt_detects_spoofed_change_cve_sighash_none_and_multisig_witness_script() {
    let secp = Secp256k1::new();
    let sk_real = SecretKey::from_slice(&[0x11; 32]).expect("sk");
    let pk_real = PublicKey::from_secret_key(&secp, &sk_real);
    let bpk_real = bitcoin::PublicKey::new(pk_real);
    let real_change_spk = ScriptBuf::new_p2wpkh(&bpk_real.wpubkey_hash().expect("compressed"));

    let sk_other = SecretKey::from_slice(&[0x22; 32]).expect("sk");
    let pk_other = PublicKey::from_secret_key(&secp, &sk_other);
    let attacker_spk = p2wpkh(0x99);

    let ws_2of3 = Builder::new()
        .push_opcode(OP_PUSHNUM_2)
        .push_key(&bpk_real)
        .push_key(&bitcoin::PublicKey::new(pk_other))
        .push_key(&bpk_real)
        .push_opcode(OP_PUSHNUM_3)
        .push_opcode(OP_CHECKMULTISIG)
        .into_script();
    let p2wsh_in = ScriptBuf::new_p2wsh(&ws_2of3.wscript_hash());

    let unsigned = Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(850_000),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([0x44; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![
            TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: attacker_spk,
            },
            TxOut {
                value: Amount::from_sat(98_000),
                script_pubkey: real_change_spk,
            },
        ],
    };
    let mut psbt = Psbt::from_unsigned_tx(unsigned).expect("valid");
    let fp = Fingerprint::from([0xaa, 0xbb, 0xcc, 0xdd]);
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(200_000),
        script_pubkey: p2wsh_in,
    });
    psbt.inputs[0].witness_script = Some(ws_2of3);
    psbt.inputs[0].sighash_type = Some(PsbtSighashType::from_u32(0x02)); // SIGHASH_NONE!
    psbt.inputs[0].bip32_derivation.insert(
        pk_real,
        (fp, DerivationPath::from_str("m/84'/0'/0'/0/0").unwrap()),
    );

    // Output 0: SPOOFED change derivation (pk_other does NOT derive attacker_spk!)
    psbt.outputs[0].bip32_derivation.insert(
        pk_other,
        (fp, DerivationPath::from_str("m/84'/0'/0'/1/0").unwrap()),
    );
    // Output 1: VERIFIED real change derivation (pk_real derives real_change_spk!)
    psbt.outputs[1].bip32_derivation.insert(
        pk_real,
        (fp, DerivationPath::from_str("m/84'/0'/0'/1/1").unwrap()),
    );

    let rep = audit_psbt(&psbt, Network::Bitcoin, &BoltzmannConfig::default()).expect("audit");
    // 1. CVE-2020-14199 SegWit v0 warning emitted
    assert!(
        rep.findings
            .iter()
            .any(|f| f.id == HeuristicId::PsbtSafety && f.headline.contains("CVE-2020-14199"))
    );
    // 2. SIGHASH_NONE warning emitted + VerdictLevel::HighExposure
    assert!(
        rep.findings
            .iter()
            .any(|f| f.id == HeuristicId::PsbtSafety && f.headline.contains("SIGHASH_NONE"))
    );
    assert_eq!(rep.summary.level, VerdictLevel::HighExposure);
    // 3. Spoofed output #0 flagged unverified, real output #1 cryptographically verified!
    assert_eq!(rep.psbt_ground_truth_change.len(), 2);
    assert!(!rep.psbt_ground_truth_change[0].verified_script_match);
    assert!(rep.psbt_ground_truth_change[1].verified_script_match);
    assert!(
        rep.findings
            .iter()
            .any(|f| f.id == HeuristicId::PsbtSafety && f.affected_outputs == vec![0])
    );
    // 4. Heuristic #9 detects multisig even on an unsigned PSBT via witness_script!
    assert!(
        rep.findings
            .iter()
            .any(|f| f.id == HeuristicId::WitnessFingerprint && f.headline.contains("multisig"))
    );
}

// ============================================================================
// 5. P0-6 & P0-7 Adversarial Planner & Exporter Tests
// ============================================================================

#[test]
fn p0_6_whirlpool_postmix_utxos_stay_separate_islands_and_trigger_coinjoin_crossing() {
    // 5 Whirlpool postmix outputs with the SAME label ("Postmix") and even same CoinJoin txid
    // MUST stay 5 separate privacy islands and trigger `coinjoin + coinjoin` crossing!
    let cj_txid = Txid::from_byte_array([0x77; 32]);
    let inventory: Vec<WalletUtxo> = (0..5u32)
        .map(|vout| WalletUtxo {
            outpoint: OutPoint {
                txid: cj_txid,
                vout,
            },
            value_sats: 500_000,
            script_class: ScriptClass::P2wpkh,
            address: Some(format!("bc1qpostmix{vout}")),
            label: Some("Postmix".to_string()),
            tags: Vec::new(),
            spendable: true,
        })
        .collect();

    let islands = build_privacy_islands(&inventory);
    assert_eq!(
        islands.len(),
        5,
        "5 postmix CoinJoin outputs sharing label/txid must NOT merge into 1 island"
    );

    // Permutation invariance: reversed inventory produces identical islands!
    let mut reversed = inventory.clone();
    reversed.reverse();
    assert_eq!(build_privacy_islands(&reversed), islands);

    let plan = simulate_consolidation(
        &inventory,
        &ConsolidationRequest {
            selected_outpoints: vec![inventory[0].outpoint, inventory[1].outpoint],
            target_fee_rate_sat_vb: 2.0,
            future_fee_rate_sat_vb: 20.0,
            destination_script_class: ScriptClass::P2tr,
            network: Network::Bitcoin,
        },
        &BoltzmannConfig::default(),
    )
    .expect("plan");

    assert!(
        plan.tag_crossings
            .iter()
            .any(|c| c.tag_a == "coinjoin" && c.tag_b == "coinjoin"),
        "consolidating 2 CoinJoin outputs MUST emit coinjoin+coinjoin crossing"
    );
}

#[test]
fn p0_7_tag_aliases_dust_savings_cap_op_return_rejection_and_exports() {
    let op1 = OutPoint {
        txid: Txid::from_byte_array([0x81; 32]),
        vout: 0,
    };
    let op2 = OutPoint {
        txid: Txid::from_byte_array([0x82; 32]),
        vout: 0,
    };
    let op3 = OutPoint {
        txid: Txid::from_byte_array([0x83; 32]),
        vout: 0,
    };

    let inventory = vec![
        WalletUtxo {
            outpoint: op1,
            value_sats: 5_000,
            script_class: ScriptClass::P2wpkh,
            address: Some("bc1qreuse".into()),
            label: None,
            tags: vec!["exchange".into()], // alias -> kyc
            spendable: true,
        },
        WalletUtxo {
            outpoint: op2,
            value_sats: 5_000,
            script_class: ScriptClass::P2wpkh,
            address: Some("BC1QREUSE".into()), // real address reuse!
            label: None,
            tags: vec!["p2p".into()], // alias -> non-kyc
            spendable: true,
        },
        WalletUtxo {
            outpoint: op3,
            value_sats: 50_000,
            script_class: ScriptClass::P2tr,
            address: Some("bc1punknown".into()),
            label: None, // unlabeled / unknown provenance
            tags: Vec::new(),
            spendable: true,
        },
    ];

    // Reject OpReturn destination cleanly
    let err = simulate_consolidation(
        &inventory,
        &ConsolidationRequest {
            selected_outpoints: vec![op1, op2],
            target_fee_rate_sat_vb: 1.0,
            future_fee_rate_sat_vb: 100.0,
            destination_script_class: ScriptClass::OpReturn,
            network: Network::Bitcoin,
        },
        &BoltzmannConfig::default(),
    )
    .expect_err("OpReturn destination must be rejected");
    assert!(matches!(
        err,
        PlannerError::UnsupportedScriptClass(ScriptClass::OpReturn)
    ));

    // Extreme future fee rate (1,000 sat/vB) on 5,000-sat UTXOs MUST cap avoided future cost
    // at min(value_sats, spend_cost) instead of claiming +60,000 sats on 5,000-sat coins!
    let plan = simulate_consolidation(
        &inventory,
        &ConsolidationRequest {
            selected_outpoints: vec![op1, op2, op3],
            target_fee_rate_sat_vb: 2.0,
            future_fee_rate_sat_vb: 1_000.0,
            destination_script_class: ScriptClass::P2tr,
            network: Network::Bitcoin,
        },
        &BoltzmannConfig::default(),
    )
    .expect("plan");

    // Max avoided future cost is 5,000 + 5,000 + 50,000 = 60,000 minus single output spend (~57,500) - today's fee < 10,000!
    assert!(
        plan.net_future_savings_sats <= 10_000,
        "dust savings must be capped at UTXO value, got {}",
        plan.net_future_savings_sats
    );
    assert!(
        plan.tag_crossings
            .iter()
            .any(|c| c.tag_a == "kyc" && c.tag_b == "non-kyc"),
        "documented aliases `exchange` and `p2p` must trigger kyc+non-kyc crossing"
    );
    assert!(
        plan.tag_crossings.iter().any(|c| c.tag_a == "unlabeled"),
        "mixing unlabeled UTXO with tagged UTXOs must warn"
    );
    assert!(
        plan.simulated_audit
            .findings
            .iter()
            .any(|f| f.id == HeuristicId::AddressReuse),
        "real address reuse across selected UTXOs must surface in simulated_audit"
    );

    // CSV & DOT export checks
    let csv = audit_findings_to_csv(&plan.simulated_audit);
    assert!(csv.starts_with(
        "txid,heuristic_id,category,confidence,affected_inputs,affected_outputs,headline,explanation,caveats,mitigation\n"
    ));
    let dot = audit_report_to_dot(&plan.simulated_audit);
    assert!(dot.contains("style=solid"));
    assert!(dot.contains("label=\"100%\""));
}
