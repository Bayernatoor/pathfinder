//! Exact integer Boltzmann transaction entropy & linkability matrix engine.
//!
//! All arithmetic inside the partition solver operates strictly on exact `u64`
//! satoshis and `u128` interpretation counts (zero floating-point rounding inside
//! the solver). Floating-point math is used only at the final reporting boundary
//! for `entropy_bits = log2(N)` and `linkability_matrix[i][j] = C[i][j] / N`.
//!
//! ## Deterministic DoS Protection
//! Exact subset partitioning is exponential in the number of inputs and outputs.
//! Every invocation accepts a [`BoltzmannConfig`] with hard, deterministic
//! `max_txos` and `max_steps` caps (zero `std::time::Instant` usage so native
//! and `wasm32-unknown-unknown` produce identical results).

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::model::ResolvedTransaction;

/// Maximum `n` attempted by the O(n^2) exact symmetric equal-output CoinJoin fast-path.
/// Exact `u128` succeeds up to `n = 22` (covering Whirlpool 5x5, 8x8, 10x10, etc.) and
/// cleanly falls back without panic if `n` would overflow `u128`.
const MAX_FAST_PATH_N: usize = 25;

/// Configuration bounds for the Boltzmann solver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BoltzmannConfig {
    /// Maximum combined count of non-zero inputs + non-zero outputs allowed for general exact DP.
    /// Transactions exceeding this cap try analytical CoinJoin fast-paths before truncating.
    pub max_txos: usize,
    /// Hard deterministic step counter cap for precomputation and exact DP transitions.
    pub max_steps: u64,
    /// Optional CoinJoin intra-transaction fee tolerance `(fees_maker_sats, fees_taker_sats)`.
    /// Defaults to `(0, 0)` (exact sub-transaction fee accounting where every sub-tx pays `>= 0`).
    /// When non-zero, each maker sub-tx may receive up to `fees_maker_sats` per input and total
    /// intra-tx maker fees across all sub-txs are globally conserved under `fees_taker_sats`.
    pub intra_fees_sats: (u64, u64),
}

impl Default for BoltzmannConfig {
    fn default() -> Self {
        Self::cli_and_wasm()
    }
}

impl BoltzmannConfig {
    /// Default bounds for local CLI, Sovereign Node, and browser WASM.
    #[must_use]
    pub const fn cli_and_wasm() -> Self {
        Self {
            max_txos: 14,
            max_steps: 2_000_000,
            intra_fees_sats: (0, 0),
        }
    }

    /// Tighter bounds for public SSR / hosted API endpoints.
    #[must_use]
    pub const fn ssr_safe() -> Self {
        Self {
            max_txos: 12,
            max_steps: 500_000,
            intra_fees_sats: (0, 0),
        }
    }
}

/// Reason why Boltzmann analysis was not applicable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum NotApplicableReason {
    /// Coinbase transactions have no spendable prevouts.
    Coinbase,
    /// One or more input prevout values are missing.
    MissingPrevouts,
    /// Transaction has zero positive-value inputs or zero positive-value outputs.
    EmptyIo,
    /// Output sum exceeds input sum (invalid consensus transaction or overflow).
    InvalidValueBalance,
}

/// Reason why exact partitioning stopped early under deterministic limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TruncationReason {
    /// Combined positive input + output count exceeded `config.max_txos`.
    ExceedsMaxTxos {
        /// Number of positive-value inputs.
        inputs: usize,
        /// Number of positive-value outputs.
        outputs: usize,
        /// Configured limit.
        limit: usize,
    },
    /// Precomputation or exact DP exceeded `config.max_steps` transitions.
    ExceedsMaxSteps {
        /// Configured transition cap.
        limit: u64,
    },
    /// Exact `u128` interpretation count overflowed.
    Overflow,
}

mod serde_u128_str {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(val: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&val.to_string())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u128, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = u128;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a non-negative integer or decimal string representing a u128")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<u128, E> {
                Ok(u128::from(v))
            }

            fn visit_u128<E: de::Error>(self, v: u128) -> Result<u128, E> {
                Ok(v)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<u128, E> {
                v.parse::<u128>().map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

mod serde_opt_u128_str {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(val: &Option<u128>, serializer: S) -> Result<S::Ok, S::Error> {
        match val {
            Some(v) => serializer.serialize_some(&v.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u128>, D::Error> {
        struct Visitor;

        impl<'de> de::Visitor<'de> for Visitor {
            type Value = Option<u128>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("null, a non-negative integer, or a decimal u128 string")
            }

            fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D2: Deserializer<'de>>(
                self,
                deserializer: D2,
            ) -> Result<Self::Value, D2::Error> {
                super::serde_u128_str::deserialize(deserializer).map(Some)
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Some(u128::from(v)))
            }

            fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
                Ok(Some(v))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse::<u128>().map(Some).map_err(de::Error::custom)
            }
        }

        deserializer.deserialize_option(Visitor)
    }
}

mod serde_u128_matrix_str {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

    struct CellDe(u128);

    impl<'de> Deserialize<'de> for CellDe {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            super::serde_u128_str::deserialize(deserializer).map(Self)
        }
    }

    pub fn serialize<S: Serializer>(
        matrix: &[Vec<u128>],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let str_rows: Vec<Vec<String>> = matrix
            .iter()
            .map(|row| row.iter().map(u128::to_string).collect())
            .collect();
        str_rows.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u128>>, D::Error> {
        let rows: Vec<Vec<CellDe>> =
            Deserialize::deserialize(deserializer).map_err(de::Error::custom)?;
        Ok(rows
            .into_iter()
            .map(|row| row.into_iter().map(|c| c.0).collect())
            .collect())
    }
}

/// Exact or analytical Boltzmann computation result.
///
/// Large exact `u128` counts (`combinations` and `link_counts`) serialize as decimal
/// JSON strings so JavaScript/WASM consumers never lose precision above `2^53 - 1`
/// and `serde_json` round-trips internally-tagged [`BoltzmannOutcome`] cleanly.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BoltzmannResult {
    /// Total number of valid transaction interpretations (`N`).
    #[serde(with = "serde_u128_str")]
    pub combinations: u128,
    /// Shannon transaction entropy `log2(N)` in bits.
    pub entropy_bits: f64,
    /// Reference maximum entropy for a transaction of this `(m, n)` shape (bits).
    pub max_entropy_bits: f64,
    /// Wallet efficiency `entropy_bits - max_entropy_bits` (`<= 0.0`; `0.0` for ideal equal mixes).
    pub wallet_efficiency: f64,
    /// Number of deterministic input-output links (`link_counts[i][j] == combinations`).
    pub deterministic_links: usize,
    /// Linkability probability matrix `L[in_row][out_col]` in `[0.0, 1.0]` over positive-value I/O.
    pub linkability_matrix: Vec<Vec<f64>>,
    /// Exact integer co-occurrence counts `C[in_row][out_col]` (`L[i][j] = C[i][j] / combinations`).
    #[serde(with = "serde_u128_matrix_str")]
    pub link_counts: Vec<Vec<u128>>,
    /// Mapping from matrix input row index to original transaction `vin` index.
    #[serde(default)]
    pub input_indices: Vec<usize>,
    /// Mapping from matrix output column index to original transaction `vout` index.
    pub output_indices: Vec<usize>,
    /// True if computed via O(1) / analytical CoinJoin fast-path rather than general DP.
    pub used_fast_path: bool,
}

/// Full outcome of the Boltzmann engine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BoltzmannOutcome {
    /// Exact (or analytical symmetric CoinJoin) linkability matrix and entropy computed.
    Computed(BoltzmannResult),
    /// Computation skipped because transaction lacks required structure or prevouts.
    NotApplicable {
        /// Reason analysis could not run.
        reason: NotApplicableReason,
    },
    /// Computation safely halted under configured DoS bounds or `u128` overflow.
    Truncated {
        /// Why the exact solver halted.
        reason: TruncationReason,
        /// Detected equal-output value sets `(value_sats, count)` with `count >= 2`.
        equal_output_sets: Vec<(u64, usize)>,
        /// Largest detected equal-output set `(value_sats, count)`, if any (factual observation only;
        /// not a proven entropy lower bound without full input/output partitioning).
        largest_equal_output_set: Option<(u64, usize)>,
        /// Exact `N` if Phase 1 completed before Phase 2 (linkability matrix) hit its cap.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_opt_u128_str"
        )]
        partial_combinations: Option<u128>,
        /// Exact `log2(N)` if Phase 1 completed before Phase 2 hit its cap.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partial_entropy_bits: Option<f64>,
    },
}

/// Analyze a [`ResolvedTransaction`] with the exact integer Boltzmann engine.
#[must_use]
pub fn analyze_transaction(
    rtx: &ResolvedTransaction,
    config: &BoltzmannConfig,
) -> BoltzmannOutcome {
    if rtx.is_coinbase() {
        return BoltzmannOutcome::NotApplicable {
            reason: NotApplicableReason::Coinbase,
        };
    }
    if !rtx.has_all_prevouts() {
        return BoltzmannOutcome::NotApplicable {
            reason: NotApplicableReason::MissingPrevouts,
        };
    }

    // Filter out 0-sat inputs (e.g., 0-sat BIP-433 P2A ephemeral anchors) while preserving
    // original `vin` indices. Removing 0-sat items preserves exact satoshi conservation
    // `sum(inputs) - sum(outputs) == total_fee` and prevents spurious `2^r` subset inflation.
    let mut inputs = Vec::with_capacity(rtx.inputs.len());
    let mut input_indices = Vec::with_capacity(rtx.inputs.len());
    for (vin, inp) in rtx.inputs.iter().enumerate() {
        let Some(v) = inp.value_sats() else {
            return BoltzmannOutcome::NotApplicable {
                reason: NotApplicableReason::MissingPrevouts,
            };
        };
        if v > 0 {
            inputs.push(v);
            input_indices.push(vin);
        }
    }

    // Zero-value outputs (e.g., OP_RETURN, 0-sat P2A) do not transfer satoshis and
    // are excluded from value-partition linkability, preserving original `vout` indices.
    let mut outputs = Vec::with_capacity(rtx.tx.output.len());
    let mut output_indices = Vec::with_capacity(rtx.tx.output.len());
    for (vout, txout) in rtx.tx.output.iter().enumerate() {
        let val = txout.value.to_sat();
        if val > 0 {
            outputs.push(val);
            output_indices.push(vout);
        }
    }

    analyze_values_with_indices(&inputs, input_indices, &outputs, output_indices, config)
}

/// Core pure-value Boltzmann entrypoint operating directly on satoshi slices.
///
/// Zero-value inputs and outputs (such as `OP_RETURN` or 0-sat `P2A`) are excluded before
/// value-partition analysis, with `input_indices` / `output_indices` preserving original positions.
#[must_use]
pub fn analyze_values(
    inputs: &[u64],
    outputs: &[u64],
    config: &BoltzmannConfig,
) -> BoltzmannOutcome {
    let mut non_zero_inputs = Vec::with_capacity(inputs.len());
    let mut input_indices = Vec::with_capacity(inputs.len());
    for (idx, &val) in inputs.iter().enumerate() {
        if val > 0 {
            non_zero_inputs.push(val);
            input_indices.push(idx);
        }
    }

    let mut non_zero_outputs = Vec::with_capacity(outputs.len());
    let mut output_indices = Vec::with_capacity(outputs.len());
    for (idx, &val) in outputs.iter().enumerate() {
        if val > 0 {
            non_zero_outputs.push(val);
            output_indices.push(idx);
        }
    }

    analyze_values_with_indices(
        &non_zero_inputs,
        input_indices,
        &non_zero_outputs,
        output_indices,
        config,
    )
}

fn analyze_values_with_indices(
    inputs: &[u64],
    input_indices: Vec<usize>,
    outputs: &[u64],
    output_indices: Vec<usize>,
    config: &BoltzmannConfig,
) -> BoltzmannOutcome {
    let m = inputs.len();
    let n = outputs.len();
    if m == 0 || n == 0 {
        return BoltzmannOutcome::NotApplicable {
            reason: NotApplicableReason::EmptyIo,
        };
    }

    let Some(total_in) = inputs.iter().try_fold(0u64, |acc, &v| acc.checked_add(v)) else {
        return BoltzmannOutcome::NotApplicable {
            reason: NotApplicableReason::InvalidValueBalance,
        };
    };
    let Some(total_out) = outputs.iter().try_fold(0u64, |acc, &v| acc.checked_add(v)) else {
        return BoltzmannOutcome::NotApplicable {
            reason: NotApplicableReason::InvalidValueBalance,
        };
    };
    let Some(total_fee) = total_in.checked_sub(total_out) else {
        return BoltzmannOutcome::NotApplicable {
            reason: NotApplicableReason::InvalidValueBalance,
        };
    };

    // O(1) Fast-path 1: single input or single output -> every input links deterministically
    // to every output (N = 1, H = 0.0 bits).
    if m == 1 || n == 1 {
        let link_counts = vec![vec![1u128; n]; m];
        let linkability_matrix = vec![vec![1.0f64; n]; m];
        return BoltzmannOutcome::Computed(BoltzmannResult {
            combinations: 1,
            entropy_bits: 0.0,
            max_entropy_bits: 0.0,
            wallet_efficiency: 0.0,
            deterministic_links: m * n,
            linkability_matrix,
            link_counts,
            input_indices,
            output_indices,
            used_fast_path: true,
        });
    }

    // O(n^2) Fast-path 2: exact equal-output `n x n` CoinJoin (including real Whirlpool
    // premix+remix mixes where inputs are heterogeneous `>= first_out` and `total_fee < first_out`).
    // Proof: Every k-subset A of inputs satisfies `k * d <= sum(A) <= k * d + total_fee < (k + 1) * d`,
    // so A matches B iff `|B| = k`, and every equal-cardinality pairing pays `sum(A) - sum(B) >= 0`.
    if m == n && config.intra_fees_sats == (0, 0) && m <= MAX_FAST_PATH_N {
        let first_out = outputs[0];
        if first_out > 0
            && outputs.iter().all(|&v| v == first_out)
            && inputs.iter().all(|&v| v >= first_out)
            && total_fee < first_out
            && let Some((total_ways, pair_ways)) = exact_symmetric_equal_coinjoin(m)
        {
            let prob = safe_link_prob(pair_ways, total_ways);
            let entropy = (total_ways as f64).log2();
            return BoltzmannOutcome::Computed(BoltzmannResult {
                combinations: total_ways,
                entropy_bits: entropy,
                max_entropy_bits: entropy,
                wallet_efficiency: 0.0,
                deterministic_links: 0,
                linkability_matrix: vec![vec![prob; n]; m],
                link_counts: vec![vec![pair_ways; n]; m],
                input_indices,
                output_indices,
                used_fast_path: true,
            });
        }
    }

    // Enforce hard TXO cap before allocating bitmask DP tables.
    let total_txos = m + n;
    if total_txos > config.max_txos || m > 20 || n > 20 {
        let equal_sets = find_equal_output_sets(outputs);
        let largest = equal_sets.first().copied();
        return BoltzmannOutcome::Truncated {
            reason: TruncationReason::ExceedsMaxTxos {
                inputs: m,
                outputs: n,
                limit: config.max_txos,
            },
            equal_output_sets: equal_sets,
            largest_equal_output_set: largest,
            partial_combinations: None,
            partial_entropy_bits: None,
        };
    }

    match solve_exact_dp(inputs, outputs, total_fee, config) {
        Ok((combinations, link_counts)) => {
            let mut linkability_matrix = vec![vec![0.0f64; n]; m];
            let mut deterministic_links = 0usize;
            for i in 0..m {
                for j in 0..n {
                    let count = link_counts[i][j];
                    if count == combinations && combinations > 0 {
                        deterministic_links += 1;
                    }
                    linkability_matrix[i][j] = safe_link_prob(count, combinations);
                }
            }
            let entropy_bits = if combinations <= 1 {
                0.0
            } else {
                (combinations as f64).log2()
            };
            let min_out = outputs.iter().copied().min().unwrap_or(0);
            let max_entropy_bits =
                max_entropy_bits_for_shape(m, n, total_fee, min_out, config.intra_fees_sats)
                    .max(entropy_bits);
            let wallet_efficiency = entropy_bits - max_entropy_bits;
            BoltzmannOutcome::Computed(BoltzmannResult {
                combinations,
                entropy_bits,
                max_entropy_bits,
                wallet_efficiency,
                deterministic_links,
                linkability_matrix,
                link_counts,
                input_indices,
                output_indices,
                used_fast_path: false,
            })
        }
        Err(dp_err) => {
            let equal_sets = find_equal_output_sets(outputs);
            let largest = equal_sets.first().copied();
            let partial_entropy_bits = dp_err
                .partial_combinations
                .map(|c| if c <= 1 { 0.0 } else { (c as f64).log2() });
            BoltzmannOutcome::Truncated {
                reason: dp_err.reason,
                equal_output_sets: equal_sets,
                largest_equal_output_set: largest,
                partial_combinations: dp_err.partial_combinations,
                partial_entropy_bits,
            }
        }
    }
}

/// Convert exact integer `(count, total)` to an `f64` probability in `[0.0, 1.0]`,
/// ensuring a strictly non-deterministic link (`count < total`) never rounds up to `1.0`.
#[inline]
fn safe_link_prob(count: u128, total: u128) -> f64 {
    if total == 0 || count == 0 {
        0.0
    } else if count >= total {
        1.0
    } else {
        (count as f64 / total as f64).min(1.0 - f64::EPSILON)
    }
}

/// Reference maximum entropy (in bits) for a transaction of shape `(m, n)`.
///
/// - For square `n x n` transactions with `total_fee < min_out` and zero intra-fees,
///   uses OEIS A088309 `a(n)` so an ideal equal-output CoinJoin has `wallet_efficiency == 0.0`.
/// - For rectangular `(m, n)` shapes, large-fee transactions (`total_fee >= min_out`), or
///   non-zero intra-fees, uses the exact unconstrained paired-partition ceiling
///   `M(m, n) = sum_{k=1..min(m, n)} k! * S(m, k) * S(n, k)` (with log-space fallback on overflow).
fn max_entropy_bits_for_shape(
    m: usize,
    n: usize,
    total_fee: u64,
    min_out: u64,
    intra_fees_sats: (u64, u64),
) -> f64 {
    if m <= 1 || n <= 1 {
        return 0.0;
    }
    if m == n
        && intra_fees_sats == (0, 0)
        && total_fee < min_out
        && let Some((a_n, _)) = exact_symmetric_equal_coinjoin(m)
    {
        return if a_n <= 1 { 0.0 } else { (a_n as f64).log2() };
    }
    max_paired_partitions_log2(m, n)
}

/// Compute `log2(sum_{k=1..min(m, n)} k! * S(m, k) * S(n, k))` where `S(n, k)` are
/// Stirling numbers of the second kind. Uses exact `u128` when it fits and falls back
/// to log-sum-exp `f64` without panicking or losing monotonicity.
fn max_paired_partitions_log2(m: usize, n: usize) -> f64 {
    let max_dim = m.max(n);
    let k_max = m.min(n);
    if k_max <= 1 {
        return 0.0;
    }

    // Try exact u128 first.
    if let Some(exact) = max_paired_partitions_u128(m, n) {
        return if exact <= 1 {
            0.0
        } else {
            (exact as f64).log2()
        };
    }

    // Log-space Stirling recurrence: log(S(i, j)) = log_add(log(j) + log(S(i-1, j)), log(S(i-1, j-1))).
    let mut log_s = vec![vec![f64::NEG_INFINITY; k_max + 1]; max_dim + 1];
    log_s[0][0] = 0.0;
    for i in 1..=max_dim {
        let lim = i.min(k_max);
        for j in 1..=lim {
            let a = log_s[i - 1][j] + (j as f64).ln();
            let b = log_s[i - 1][j - 1];
            log_s[i][j] = log_add_exp(a, b);
        }
    }

    let mut log_fact = 0.0f64;
    let mut log_total = f64::NEG_INFINITY;
    for (k, (&sm, &sn)) in log_s[m]
        .iter()
        .zip(&log_s[n])
        .enumerate()
        .take(k_max + 1)
        .skip(1)
    {
        log_fact += (k as f64).ln();
        let term = log_fact + sm + sn;
        log_total = log_add_exp(log_total, term);
    }
    log_total / std::f64::consts::LN_2
}

fn max_paired_partitions_u128(m: usize, n: usize) -> Option<u128> {
    let max_dim = m.max(n);
    let k_max = m.min(n);
    let mut s = vec![vec![0u128; k_max + 1]; max_dim + 1];
    s[0][0] = 1;
    for i in 1..=max_dim {
        let lim = i.min(k_max);
        for j in 1..=lim {
            let term = s[i - 1][j].checked_mul(j as u128)?;
            s[i][j] = term.checked_add(s[i - 1][j - 1])?;
        }
    }
    let mut fact = 1u128;
    let mut total = 0u128;
    for (k, (&sm, &sn)) in s[m].iter().zip(&s[n]).enumerate().take(k_max + 1).skip(1) {
        fact = fact.checked_mul(k as u128)?;
        let term = fact.checked_mul(sm)?.checked_mul(sn)?;
        total = total.checked_add(term)?;
    }
    Some(total)
}

#[inline]
fn log_add_exp(a: f64, b: f64) -> f64 {
    if a == f64::NEG_INFINITY {
        b
    } else if b == f64::NEG_INFINITY {
        a
    } else if a >= b {
        a + (b - a).exp().ln_1p()
    } else {
        b + (a - b).exp().ln_1p()
    }
}

/// Exact paired set-partition count `a(n)` (OEIS A088309) and single-pair link count `c(n)`
/// for a symmetric equal-value `n x n` CoinJoin.
///
/// Reference values:
/// - `n = 1`: `a = 1`, `c = 1` (`L = 1.0`)
/// - `n = 2`: `a = 3`, `c = 2` (`L = 0.6667`)
/// - `n = 3`: `a = 16`, `c = 8` (`L = 0.5000`)
/// - `n = 4`: `a = 131`, `c = 53` (`L = 0.4046`)
/// - `n = 5`: `a = 1496`, `c = 512` (`L = 0.3422`, `H = 10.546894` bits — Whirlpool 5x5)
#[must_use]
pub fn exact_symmetric_equal_coinjoin(n: usize) -> Option<(u128, u128)> {
    if n == 0 {
        return Some((1, 0));
    }
    let mut binom = vec![vec![0u128; n + 1]; n + 1];
    for i in 0..=n {
        binom[i][0] = 1;
        binom[i][i] = 1;
        for j in 1..i {
            binom[i][j] = binom[i - 1][j - 1].checked_add(binom[i - 1][j])?;
        }
    }

    let mut a = vec![0u128; n + 1];
    a[0] = 1;
    for k in 1..=n {
        let mut sum = 0u128;
        for s in 1..=k {
            let term = binom[k - 1][s - 1]
                .checked_mul(binom[k][s])?
                .checked_mul(a[k - s])?;
            sum = sum.checked_add(term)?;
        }
        a[k] = sum;
    }

    let mut c = 0u128;
    for s in 1..=n {
        let b = binom[n - 1][s - 1];
        let term = b.checked_mul(b)?.checked_mul(a[n - s])?;
        c = c.checked_add(term)?;
    }

    Some((a[n], c))
}

/// Find output value multiplicities `(value_sats, count)` with `count >= 2`, sorted by count desc.
#[must_use]
pub fn find_equal_output_sets(outputs: &[u64]) -> Vec<(u64, usize)> {
    let mut freq: BTreeMap<u64, usize> = BTreeMap::new();
    for &v in outputs {
        if v > 0 {
            *freq.entry(v).or_insert(0) += 1;
        }
    }
    let mut sets: Vec<(u64, usize)> = freq.into_iter().filter(|&(_, c)| c >= 2).collect();
    sets.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    sets
}

#[derive(Debug)]
struct DpError {
    reason: TruncationReason,
    partial_combinations: Option<u128>,
}

/// Memoized exact partition DP with deterministic `max_steps` guard, precomputation
/// metering, `popcount == 1` shortcut, smaller-dimension branching, cached Phase-1 DAG
/// edges, checked `u128` arithmetic, and global intra-fee conservation.
fn solve_exact_dp(
    inputs: &[u64],
    outputs: &[u64],
    total_fee: u64,
    config: &BoltzmannConfig,
) -> Result<(u128, Vec<Vec<u128>>), DpError> {
    let m = inputs.len();
    let n = outputs.len();
    let (fees_maker, fees_taker) = config.intra_fees_sats;

    // Meter subset precomputation BEFORE allocating 2^m + 2^n tables.
    let precomp_cost = (1u64 << m).saturating_add(1u64 << n);
    if precomp_cost > config.max_steps {
        return Err(DpError {
            reason: TruncationReason::ExceedsMaxSteps {
                limit: config.max_steps,
            },
            partial_combinations: None,
        });
    }

    if fees_maker == 0 && fees_taker == 0 {
        solve_exact_dp_zero_intra(inputs, outputs, total_fee, config, precomp_cost)
    } else {
        solve_exact_dp_with_intra_fees(inputs, outputs, total_fee, config, precomp_cost)
    }
}

/// Zero-intra-fee exact solver (`sum(A_r) >= sum(B_r)` for every sub-transaction).
/// Branches on `min(m, n)` (transposing anchor side when `m > n` while preserving exact
/// directional fee conservation `0 <= sum(A_r) - sum(B_r) <= rem_fee`).
fn solve_exact_dp_zero_intra(
    inputs: &[u64],
    outputs: &[u64],
    total_fee: u64,
    config: &BoltzmannConfig,
    initial_steps: u64,
) -> Result<(u128, Vec<Vec<u128>>), DpError> {
    let m = inputs.len();
    let n = outputs.len();
    let full_in: u32 = (1u32 << m) - 1;
    let full_out: u32 = (1u32 << n) - 1;

    let in_sums = subset_sums(inputs);
    let out_sums = subset_sums(outputs);
    let anchor_on_outputs = m > n;

    let mut steps = initial_steps;

    // Precompute candidate partner masks sorted by sum for the anchor side.
    let valid_partners: Vec<Vec<u32>> = if !anchor_on_outputs {
        let mut out_by_sum: Vec<(u64, u32)> = (1u32..=full_out)
            .map(|mask| (out_sums[mask as usize], mask))
            .collect();
        out_by_sum.sort_unstable();

        let mut table = vec![Vec::new(); 1usize << m];
        for a_mask in 1u32..=full_in {
            steps += 1;
            if steps > config.max_steps {
                return Err(DpError {
                    reason: TruncationReason::ExceedsMaxSteps {
                        limit: config.max_steps,
                    },
                    partial_combinations: None,
                });
            }
            let sum_a = in_sums[a_mask as usize];
            let lo = sum_a.saturating_sub(total_fee);
            let hi = sum_a;
            let start = out_by_sum.partition_point(|&(s, _)| s < lo);
            let end = out_by_sum.partition_point(|&(s, _)| s <= hi);
            let span = end.saturating_sub(start) as u64;
            if steps.saturating_add(span) > config.max_steps {
                return Err(DpError {
                    reason: TruncationReason::ExceedsMaxSteps {
                        limit: config.max_steps,
                    },
                    partial_combinations: None,
                });
            }
            let list = &mut table[a_mask as usize];
            list.reserve(span as usize);
            for &(_, b_mask) in &out_by_sum[start..end] {
                steps += 1;
                list.push(b_mask);
            }
        }
        table
    } else {
        // Anchor on outputs: for each output subset `b_mask`, find input subsets `a_mask`
        // with `sum_b <= sum_a <= sum_b + total_fee`.
        let mut in_by_sum: Vec<(u64, u32)> = (1u32..=full_in)
            .map(|mask| (in_sums[mask as usize], mask))
            .collect();
        in_by_sum.sort_unstable();

        let mut table = vec![Vec::new(); 1usize << n];
        for b_mask in 1u32..=full_out {
            steps += 1;
            if steps > config.max_steps {
                return Err(DpError {
                    reason: TruncationReason::ExceedsMaxSteps {
                        limit: config.max_steps,
                    },
                    partial_combinations: None,
                });
            }
            let sum_b = out_sums[b_mask as usize];
            let lo = sum_b;
            let hi = sum_b.saturating_add(total_fee);
            let start = in_by_sum.partition_point(|&(s, _)| s < lo);
            let end = in_by_sum.partition_point(|&(s, _)| s <= hi);
            let span = end.saturating_sub(start) as u64;
            if steps.saturating_add(span) > config.max_steps {
                return Err(DpError {
                    reason: TruncationReason::ExceedsMaxSteps {
                        limit: config.max_steps,
                    },
                    partial_combinations: None,
                });
            }
            let list = &mut table[b_mask as usize];
            list.reserve(span as usize);
            for &(_, a_mask) in &in_by_sum[start..end] {
                steps += 1;
                list.push(a_mask);
            }
        }
        table
    };

    struct ZeroIntraCtx<'a> {
        in_sums: &'a [u64],
        out_sums: &'a [u64],
        valid_partners: &'a [Vec<u32>],
        anchor_on_outputs: bool,
        max_steps: u64,
        steps: u64,
        memo: HashMap<(u32, u32), u128>,
        /// Surviving Phase-1 DAG edges `(a_mask, b_mask)` with `sub_ways > 0`.
        edges: HashMap<(u32, u32), Vec<(u32, u32)>>,
    }

    impl ZeroIntraCtx<'_> {
        fn count_ways(&mut self, rem_in: u32, rem_out: u32) -> Result<u128, TruncationReason> {
            if rem_in == 0 && rem_out == 0 {
                return Ok(1);
            }
            if rem_in == 0 || rem_out == 0 {
                return Ok(0);
            }
            if let Some(&cached) = self.memo.get(&(rem_in, rem_out)) {
                return Ok(cached);
            }

            let rem_in_sum = self.in_sums[rem_in as usize];
            let rem_out_sum = self.out_sums[rem_out as usize];
            if rem_in_sum < rem_out_sum {
                self.memo.insert((rem_in, rem_out), 0);
                return Ok(0);
            }

            // O(1) popcount == 1 base case: if only 1 input or 1 output remains, the only
            // possible partition is the single block `(rem_in, rem_out)`.
            if rem_in.count_ones() == 1 || rem_out.count_ones() == 1 {
                self.steps += 1;
                if self.steps > self.max_steps {
                    return Err(TruncationReason::ExceedsMaxSteps {
                        limit: self.max_steps,
                    });
                }
                self.memo.insert((rem_in, rem_out), 1);
                self.edges
                    .insert((rem_in, rem_out), vec![(rem_in, rem_out)]);
                return Ok(1);
            }

            let rem_fee = rem_in_sum - rem_out_sum;
            let mut total: u128 = 0;
            let mut state_edges: Vec<(u32, u32)> = Vec::new();

            if !self.anchor_on_outputs {
                let anchor = rem_in & rem_in.wrapping_neg();
                let rest_in = rem_in ^ anchor;
                let mut sub = rest_in;
                loop {
                    self.steps += 1;
                    if self.steps > self.max_steps {
                        return Err(TruncationReason::ExceedsMaxSteps {
                            limit: self.max_steps,
                        });
                    }
                    let a_mask = anchor | sub;
                    let sum_a = self.in_sums[a_mask as usize];
                    let next_in = rem_in ^ a_mask;

                    let candidates_len = self.valid_partners[a_mask as usize].len();
                    for idx in 0..candidates_len {
                        self.steps += 1;
                        if self.steps > self.max_steps {
                            return Err(TruncationReason::ExceedsMaxSteps {
                                limit: self.max_steps,
                            });
                        }
                        let b_mask = self.valid_partners[a_mask as usize][idx];
                        if (b_mask & rem_out) != b_mask {
                            continue;
                        }
                        let next_out = rem_out ^ b_mask;
                        if (next_in == 0) != (next_out == 0) {
                            continue;
                        }
                        let sum_b = self.out_sums[b_mask as usize];
                        if sum_a < sum_b || sum_a - sum_b > rem_fee {
                            continue;
                        }
                        let sub_ways = self.count_ways(next_in, next_out)?;
                        if sub_ways > 0 {
                            total = total
                                .checked_add(sub_ways)
                                .ok_or(TruncationReason::Overflow)?;
                            state_edges.push((a_mask, b_mask));
                        }
                    }

                    if sub == 0 {
                        break;
                    }
                    sub = (sub - 1) & rest_in;
                }
            } else {
                let anchor = rem_out & rem_out.wrapping_neg();
                let rest_out = rem_out ^ anchor;
                let mut sub = rest_out;
                loop {
                    self.steps += 1;
                    if self.steps > self.max_steps {
                        return Err(TruncationReason::ExceedsMaxSteps {
                            limit: self.max_steps,
                        });
                    }
                    let b_mask = anchor | sub;
                    let sum_b = self.out_sums[b_mask as usize];
                    let next_out = rem_out ^ b_mask;

                    let candidates_len = self.valid_partners[b_mask as usize].len();
                    for idx in 0..candidates_len {
                        self.steps += 1;
                        if self.steps > self.max_steps {
                            return Err(TruncationReason::ExceedsMaxSteps {
                                limit: self.max_steps,
                            });
                        }
                        let a_mask = self.valid_partners[b_mask as usize][idx];
                        if (a_mask & rem_in) != a_mask {
                            continue;
                        }
                        let next_in = rem_in ^ a_mask;
                        if (next_in == 0) != (next_out == 0) {
                            continue;
                        }
                        let sum_a = self.in_sums[a_mask as usize];
                        if sum_a < sum_b || sum_a - sum_b > rem_fee {
                            continue;
                        }
                        let sub_ways = self.count_ways(next_in, next_out)?;
                        if sub_ways > 0 {
                            total = total
                                .checked_add(sub_ways)
                                .ok_or(TruncationReason::Overflow)?;
                            state_edges.push((a_mask, b_mask));
                        }
                    }

                    if sub == 0 {
                        break;
                    }
                    sub = (sub - 1) & rest_out;
                }
            }

            self.memo.insert((rem_in, rem_out), total);
            if !state_edges.is_empty() {
                self.edges.insert((rem_in, rem_out), state_edges);
            }
            Ok(total)
        }
    }

    let mut ctx = ZeroIntraCtx {
        in_sums: &in_sums,
        out_sums: &out_sums,
        valid_partners: &valid_partners,
        anchor_on_outputs,
        max_steps: config.max_steps,
        steps,
        memo: HashMap::new(),
        edges: HashMap::new(),
    };

    let total_ways = ctx
        .count_ways(full_in, full_out)
        .map_err(|reason| DpError {
            reason,
            partial_combinations: None,
        })?;
    if total_ways == 0 {
        return Ok((0, vec![vec![0u128; n]; m]));
    }

    // Phase 2: traverse ONLY cached surviving DAG edges in strict descending popcount order.
    let mut states: Vec<(u32, u32)> = ctx.edges.keys().copied().collect();
    states.sort_unstable_by(|a, b| {
        b.0.count_ones()
            .cmp(&a.0.count_ones())
            .then_with(|| b.1.count_ones().cmp(&a.1.count_ones()))
            .then_with(|| b.0.cmp(&a.0))
            .then_with(|| b.1.cmp(&a.1))
    });

    let mut prefix: HashMap<(u32, u32), u128> = HashMap::with_capacity(states.len());
    prefix.insert((full_in, full_out), 1);

    let mut link_counts = vec![vec![0u128; n]; m];
    let mut phase2_steps = ctx.steps;

    for (rem_in, rem_out) in states {
        let Some(&pref) = prefix.get(&(rem_in, rem_out)) else {
            continue;
        };
        if pref == 0 {
            continue;
        }
        let Some(edge_list) = ctx.edges.get(&(rem_in, rem_out)) else {
            continue;
        };

        for &(a_mask, b_mask) in edge_list {
            phase2_steps += 1;
            if phase2_steps > config.max_steps {
                return Err(DpError {
                    reason: TruncationReason::ExceedsMaxSteps {
                        limit: config.max_steps,
                    },
                    partial_combinations: Some(total_ways),
                });
            }
            let next_in = rem_in ^ a_mask;
            let next_out = rem_out ^ b_mask;
            let suffix = if next_in == 0 && next_out == 0 {
                1
            } else {
                ctx.memo.get(&(next_in, next_out)).copied().unwrap_or(0)
            };
            if suffix == 0 {
                continue;
            }

            let weight = pref.checked_mul(suffix).ok_or(DpError {
                reason: TruncationReason::Overflow,
                partial_combinations: Some(total_ways),
            })?;
            if next_in != 0 {
                let entry = prefix.entry((next_in, next_out)).or_insert(0);
                *entry = entry.checked_add(pref).ok_or(DpError {
                    reason: TruncationReason::Overflow,
                    partial_combinations: Some(total_ways),
                })?;
            }

            let mut ai = a_mask;
            while ai != 0 {
                let i = ai.trailing_zeros() as usize;
                ai &= ai - 1;
                let mut bj = b_mask;
                while bj != 0 {
                    let j = bj.trailing_zeros() as usize;
                    bj &= bj - 1;
                    link_counts[i][j] = link_counts[i][j].checked_add(weight).ok_or(DpError {
                        reason: TruncationReason::Overflow,
                        partial_combinations: Some(total_ways),
                    })?;
                }
            }
        }
    }

    Ok((total_ways, link_counts))
}

/// Intra-fee-aware exact solver with global single-taker deficit conservation and
/// merged-maker closure:
/// - A net-receiving maker block `(A_r, B_r)` (`sum_b > sum_a`) may receive at most
///   `fees_maker * |A_r|` and consumes `d = sum_b - sum_a` from the remaining global
///   taker intra-fee budget `rem_deficit` (initially `fees_taker`).
/// - A net-paying block (`sum_a >= sum_b`) may have surplus at most `total_fee + fees_taker`.
fn solve_exact_dp_with_intra_fees(
    inputs: &[u64],
    outputs: &[u64],
    total_fee: u64,
    config: &BoltzmannConfig,
    initial_steps: u64,
) -> Result<(u128, Vec<Vec<u128>>), DpError> {
    let m = inputs.len();
    let n = outputs.len();
    let full_in: u32 = (1u32 << m) - 1;
    let full_out: u32 = (1u32 << n) - 1;

    let in_sums = subset_sums(inputs);
    let out_sums = subset_sums(outputs);
    let (fees_maker, fees_taker) = config.intra_fees_sats;
    let max_surplus = total_fee.saturating_add(fees_taker);

    let mut steps = initial_steps;
    let mut out_by_sum: Vec<(u64, u32)> = (1u32..=full_out)
        .map(|mask| (out_sums[mask as usize], mask))
        .collect();
    out_by_sum.sort_unstable();

    let mut valid_out_for_in: Vec<Vec<u32>> = vec![Vec::new(); 1usize << m];
    for a_mask in 1u32..=full_in {
        steps += 1;
        if steps > config.max_steps {
            return Err(DpError {
                reason: TruncationReason::ExceedsMaxSteps {
                    limit: config.max_steps,
                },
                partial_combinations: None,
            });
        }
        let sum_a = in_sums[a_mask as usize];
        let max_block_deficit = fees_maker
            .saturating_mul(u64::from(a_mask.count_ones()))
            .min(fees_taker);
        let lo = sum_a.saturating_sub(max_surplus);
        let hi = sum_a.saturating_add(max_block_deficit);
        let start = out_by_sum.partition_point(|&(s, _)| s < lo);
        let end = out_by_sum.partition_point(|&(s, _)| s <= hi);
        let span = end.saturating_sub(start) as u64;
        if steps.saturating_add(span) > config.max_steps {
            return Err(DpError {
                reason: TruncationReason::ExceedsMaxSteps {
                    limit: config.max_steps,
                },
                partial_combinations: None,
            });
        }
        let list = &mut valid_out_for_in[a_mask as usize];
        list.reserve(span as usize);
        for &(_, b_mask) in &out_by_sum[start..end] {
            steps += 1;
            list.push(b_mask);
        }
    }

    type StateKey = (u32, u32, u64);

    struct IntraCtx<'a> {
        in_sums: &'a [u64],
        out_sums: &'a [u64],
        valid_out_for_in: &'a [Vec<u32>],
        fees_maker: u64,
        max_surplus: u64,
        max_steps: u64,
        steps: u64,
        memo: HashMap<StateKey, u128>,
        edges: HashMap<StateKey, Vec<(u32, u32, u64)>>,
    }

    impl IntraCtx<'_> {
        fn count_ways(
            &mut self,
            rem_in: u32,
            rem_out: u32,
            rem_deficit: u64,
        ) -> Result<u128, TruncationReason> {
            if rem_in == 0 && rem_out == 0 {
                return Ok(1);
            }
            if rem_in == 0 || rem_out == 0 {
                return Ok(0);
            }
            let key = (rem_in, rem_out, rem_deficit);
            if let Some(&cached) = self.memo.get(&key) {
                return Ok(cached);
            }

            let rem_in_sum = self.in_sums[rem_in as usize];
            let rem_out_sum = self.out_sums[rem_out as usize];
            // Remaining blocks cannot collectively receive more than `rem_deficit` net sats.
            if rem_in_sum.saturating_add(rem_deficit) < rem_out_sum {
                self.memo.insert(key, 0);
                return Ok(0);
            }

            // O(1) popcount == 1 base case.
            if rem_in.count_ones() == 1 || rem_out.count_ones() == 1 {
                self.steps += 1;
                if self.steps > self.max_steps {
                    return Err(TruncationReason::ExceedsMaxSteps {
                        limit: self.max_steps,
                    });
                }
                let valid = if rem_out_sum > rem_in_sum {
                    let d = rem_out_sum - rem_in_sum;
                    let cap = self
                        .fees_maker
                        .saturating_mul(u64::from(rem_in.count_ones()))
                        .min(rem_deficit);
                    d <= cap
                } else {
                    rem_in_sum - rem_out_sum <= self.max_surplus
                };
                if valid {
                    let next_def =
                        rem_deficit.saturating_sub(rem_out_sum.saturating_sub(rem_in_sum));
                    self.memo.insert(key, 1);
                    self.edges.insert(key, vec![(rem_in, rem_out, next_def)]);
                    return Ok(1);
                }
                self.memo.insert(key, 0);
                return Ok(0);
            }

            let anchor = rem_in & rem_in.wrapping_neg();
            let rest_in = rem_in ^ anchor;
            let mut total: u128 = 0;
            let mut state_edges: Vec<(u32, u32, u64)> = Vec::new();

            let mut sub = rest_in;
            loop {
                self.steps += 1;
                if self.steps > self.max_steps {
                    return Err(TruncationReason::ExceedsMaxSteps {
                        limit: self.max_steps,
                    });
                }
                let a_mask = anchor | sub;
                let sum_a = self.in_sums[a_mask as usize];
                let next_in = rem_in ^ a_mask;
                let max_block_deficit = self
                    .fees_maker
                    .saturating_mul(u64::from(a_mask.count_ones()))
                    .min(rem_deficit);

                let candidates_len = self.valid_out_for_in[a_mask as usize].len();
                for idx in 0..candidates_len {
                    self.steps += 1;
                    if self.steps > self.max_steps {
                        return Err(TruncationReason::ExceedsMaxSteps {
                            limit: self.max_steps,
                        });
                    }
                    let b_mask = self.valid_out_for_in[a_mask as usize][idx];
                    if (b_mask & rem_out) != b_mask {
                        continue;
                    }
                    let next_out = rem_out ^ b_mask;
                    if (next_in == 0) != (next_out == 0) {
                        continue;
                    }
                    let sum_b = self.out_sums[b_mask as usize];
                    let next_deficit = if sum_b > sum_a {
                        let d = sum_b - sum_a;
                        if d > max_block_deficit {
                            continue;
                        }
                        rem_deficit - d
                    } else {
                        let s = sum_a - sum_b;
                        if s > self.max_surplus {
                            continue;
                        }
                        rem_deficit
                    };

                    let sub_ways = self.count_ways(next_in, next_out, next_deficit)?;
                    if sub_ways > 0 {
                        total = total
                            .checked_add(sub_ways)
                            .ok_or(TruncationReason::Overflow)?;
                        state_edges.push((a_mask, b_mask, next_deficit));
                    }
                }

                if sub == 0 {
                    break;
                }
                sub = (sub - 1) & rest_in;
            }

            self.memo.insert(key, total);
            if !state_edges.is_empty() {
                self.edges.insert(key, state_edges);
            }
            Ok(total)
        }
    }

    let mut ctx = IntraCtx {
        in_sums: &in_sums,
        out_sums: &out_sums,
        valid_out_for_in: &valid_out_for_in,
        fees_maker,
        max_surplus,
        max_steps: config.max_steps,
        steps,
        memo: HashMap::new(),
        edges: HashMap::new(),
    };

    let root = (full_in, full_out, fees_taker);
    let total_ways = ctx
        .count_ways(full_in, full_out, fees_taker)
        .map_err(|reason| DpError {
            reason,
            partial_combinations: None,
        })?;
    if total_ways == 0 {
        return Ok((0, vec![vec![0u128; n]; m]));
    }

    let mut states: Vec<StateKey> = ctx.edges.keys().copied().collect();
    states.sort_unstable_by(|a, b| {
        b.0.count_ones()
            .cmp(&a.0.count_ones())
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.0.cmp(&a.0))
            .then_with(|| b.1.cmp(&a.1))
    });

    let mut prefix: HashMap<StateKey, u128> = HashMap::with_capacity(states.len());
    prefix.insert(root, 1);

    let mut link_counts = vec![vec![0u128; n]; m];
    let mut phase2_steps = ctx.steps;

    for key @ (rem_in, rem_out, _) in states {
        let Some(&pref) = prefix.get(&key) else {
            continue;
        };
        if pref == 0 {
            continue;
        }
        let Some(edge_list) = ctx.edges.get(&key) else {
            continue;
        };

        for &(a_mask, b_mask, next_deficit) in edge_list {
            phase2_steps += 1;
            if phase2_steps > config.max_steps {
                return Err(DpError {
                    reason: TruncationReason::ExceedsMaxSteps {
                        limit: config.max_steps,
                    },
                    partial_combinations: Some(total_ways),
                });
            }
            let next_in = rem_in ^ a_mask;
            let next_out = rem_out ^ b_mask;
            let suffix = if next_in == 0 && next_out == 0 {
                1
            } else {
                ctx.memo
                    .get(&(next_in, next_out, next_deficit))
                    .copied()
                    .unwrap_or(0)
            };
            if suffix == 0 {
                continue;
            }

            let weight = pref.checked_mul(suffix).ok_or(DpError {
                reason: TruncationReason::Overflow,
                partial_combinations: Some(total_ways),
            })?;
            if next_in != 0 {
                let entry = prefix.entry((next_in, next_out, next_deficit)).or_insert(0);
                *entry = entry.checked_add(pref).ok_or(DpError {
                    reason: TruncationReason::Overflow,
                    partial_combinations: Some(total_ways),
                })?;
            }

            let mut ai = a_mask;
            while ai != 0 {
                let i = ai.trailing_zeros() as usize;
                ai &= ai - 1;
                let mut bj = b_mask;
                while bj != 0 {
                    let j = bj.trailing_zeros() as usize;
                    bj &= bj - 1;
                    link_counts[i][j] = link_counts[i][j].checked_add(weight).ok_or(DpError {
                        reason: TruncationReason::Overflow,
                        partial_combinations: Some(total_ways),
                    })?;
                }
            }
        }
    }

    Ok((total_ways, link_counts))
}

fn subset_sums(vals: &[u64]) -> Vec<u64> {
    let total_masks = 1usize << vals.len();
    let mut sums = vec![0u64; total_masks];
    for mask in 1..total_masks {
        let lsb = mask & mask.wrapping_neg();
        let bit = lsb.trailing_zeros() as usize;
        sums[mask] = sums[mask ^ lsb].saturating_add(vals[bit]);
    }
    sums
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn laurentmt_reference_vector_whirlpool_5x5() {
        // Classic 5x5 Whirlpool CoinJoin (equal 500,000 sat outputs, 0 fee / zero-imbalance).
        let inputs = [500_000; 5];
        let outputs = [500_000; 5];
        let cfg = BoltzmannConfig::cli_and_wasm();
        let BoltzmannOutcome::Computed(fast) = analyze_values(&inputs, &outputs, &cfg) else {
            panic!("expected computed result");
        };
        assert!(fast.used_fast_path);
        assert_eq!(fast.combinations, 1496);
        assert!((fast.entropy_bits - 10.546_894_46).abs() < 1e-5);
        assert_eq!(fast.wallet_efficiency, 0.0);
        assert_eq!(fast.deterministic_links, 0);
        for row in &fast.linkability_matrix {
            for &cell in row {
                assert!((cell - (512.0 / 1496.0)).abs() < 1e-9);
            }
        }

        // Cross-check the exact DP solver directly against the analytical fast-path!
        let (dp_ways, dp_counts) = solve_exact_dp(&inputs, &outputs, 0, &cfg).expect("exact DP");
        assert_eq!(dp_ways, 1496);
        for row in &dp_counts {
            for &c in row {
                assert_eq!(c, 512);
            }
        }
    }

    #[test]
    fn real_whirlpool_heterogeneous_inputs_uses_fast_path_and_matches_dp() {
        // Real Whirlpool 5x5: 2 new premixers paying miner fee (502,500) + 3 remixers (500,000).
        let inputs = [502_500, 502_500, 500_000, 500_000, 500_000];
        let outputs = [500_000; 5];
        let cfg = BoltzmannConfig::cli_and_wasm();
        let BoltzmannOutcome::Computed(fast) = analyze_values(&inputs, &outputs, &cfg) else {
            panic!("expected computed result");
        };
        assert!(
            fast.used_fast_path,
            "heterogeneous Whirlpool 5x5 should hit fast path"
        );
        assert_eq!(fast.combinations, 1496);
        assert_eq!(fast.wallet_efficiency, 0.0);

        let (dp_ways, dp_counts) =
            solve_exact_dp(&inputs, &outputs, 5_000, &cfg).expect("exact DP");
        assert_eq!(dp_ways, 1496);
        assert_eq!(dp_counts, fast.link_counts);

        // Real Whirlpool 8x8 exceeds max_txos=14 (8+8=16) yet must still compute exact fast-path!
        let inputs_8 = [
            1_003_000, 1_003_000, 1_003_000, 1_000_000, 1_000_000, 1_000_000, 1_000_000, 1_000_000,
        ];
        let outputs_8 = [1_000_000; 8];
        let BoltzmannOutcome::Computed(fast8) = analyze_values(&inputs_8, &outputs_8, &cfg) else {
            panic!("Whirlpool 8x8 must compute via fast path instead of truncating");
        };
        assert!(fast8.used_fast_path);
        let (expected_8, _) = exact_symmetric_equal_coinjoin(8).expect("n=8 fits u128");
        assert_eq!(fast8.combinations, expected_8);
    }

    #[test]
    fn laurentmt_reference_vector_3x3_and_4x4_equal_coinjoin() {
        let cfg = BoltzmannConfig::cli_and_wasm();

        // 3x3 equal -> N = 16, H = 4.0 bits, every cell = 8/16 = 0.5
        let (w3, c3) = solve_exact_dp(&[100_000; 3], &[100_000; 3], 0, &cfg).expect("3x3");
        assert_eq!(w3, 16);
        assert_eq!(c3, vec![vec![8; 3]; 3]);

        // 4x4 equal -> N = 131, H = 7.033423 bits, every cell = 53/131
        let (w4, c4) = solve_exact_dp(&[100_000; 4], &[100_000; 4], 0, &cfg).expect("4x4");
        assert_eq!(w4, 131);
        assert_eq!(c4, vec![vec![53; 4]; 4]);
    }

    #[test]
    fn laurentmt_reference_vector_stonewall_2in_4out() {
        let inputs = [300_000, 700_000];
        let outputs = [200_000, 200_000, 99_000, 500_000];
        let cfg = BoltzmannConfig::cli_and_wasm();
        let BoltzmannOutcome::Computed(res) = analyze_values(&inputs, &outputs, &cfg) else {
            panic!("expected computed");
        };
        assert_eq!(res.combinations, 3);
        assert!((res.entropy_bits - 3.0f64.log2()).abs() < 1e-9);
        assert_eq!(res.link_counts[0], vec![2, 2, 3, 1]);
        assert_eq!(res.link_counts[1], vec![2, 2, 1, 3]);
        assert_eq!(res.deterministic_links, 2);
        assert!(res.wallet_efficiency <= 0.0);
    }

    #[test]
    fn classic_2in_2out_unequal_split_has_zero_entropy_when_no_split_balances() {
        let BoltzmannOutcome::Computed(res) = analyze_values(
            &[60_000, 50_000],
            &[90_000, 19_000],
            &BoltzmannConfig::default(),
        ) else {
            panic!("expected computed");
        };
        assert_eq!(res.combinations, 1);
        assert_eq!(res.entropy_bits, 0.0);
        assert_eq!(res.deterministic_links, 4);
    }

    #[test]
    fn payjoin_2in_2out_creates_ambiguity_with_unnecessary_input() {
        let BoltzmannOutcome::Computed(res) = analyze_values(
            &[100_000, 80_000],
            &[99_500, 79_500],
            &BoltzmannConfig::default(),
        ) else {
            panic!("expected computed");
        };
        assert_eq!(res.combinations, 2);
        assert!((res.entropy_bits - 1.0).abs() < 1e-9);
    }

    #[test]
    fn zero_sat_inputs_filtered_and_wallet_efficiency_never_positive() {
        // 0-sat P2A input alongside a 1-in/2-out spend must NOT inflate N from 1 to 3!
        let BoltzmannOutcome::Computed(res) = analyze_values(
            &[0, 100_000],
            &[60_000, 39_000],
            &BoltzmannConfig::default(),
        ) else {
            panic!("expected computed");
        };
        assert_eq!(res.combinations, 1);
        assert_eq!(res.input_indices, vec![1]);
        assert_eq!(res.output_indices, vec![0, 1]);

        // Rectangular 2x4 equal-split has N=7 > a(2)=3; wallet_efficiency must still be <= 0.0!
        let BoltzmannOutcome::Computed(rect) = analyze_values(
            &[500_000, 500_000],
            &[250_000, 250_000, 250_000, 250_000],
            &BoltzmannConfig::default(),
        ) else {
            panic!("expected computed");
        };
        assert_eq!(rect.combinations, 7);
        assert!(
            rect.wallet_efficiency <= 0.0,
            "wallet_efficiency must never be positive, got {}",
            rect.wallet_efficiency
        );
    }

    #[test]
    fn intra_fees_enforce_global_taker_budget_and_allow_merged_makers() {
        // 2 makers (100 -> 101 each, +1 maker fee) + 1 taker (105 -> 102, pays 2 maker + 1 miner).
        // With fees_maker = 1, fees_taker = 2:
        // Valid partitions:
        // 1. All merged ({0,1,2} -> {0,1,2})
        // 2. ({0}->{0}, {1}->{1}, {2}->{2})
        // 3. ({0}->{1}, {1}->{0}, {2}->{2})
        // 4. ({0,1}->{0,1}, {2}->{2})  [merged makers receive 2 <= 2 * fees_maker]
        // 5. ({0}->{0}, {1,2}->{1,2})  [maker 0 receives 1, {1,2} surplus 2 <= 3]
        // 6. ({0}->{1}, {1,2}->{0,2})
        // 7. ({1}->{0}, {0,2}->{1,2})
        // 8. ({1}->{1}, {0,2}->{0,2})
        let cfg = BoltzmannConfig {
            max_txos: 14,
            max_steps: 2_000_000,
            intra_fees_sats: (1, 2),
        };
        let BoltzmannOutcome::Computed(res) =
            analyze_values(&[100, 100, 105], &[101, 101, 102], &cfg)
        else {
            panic!("expected computed");
        };
        assert_eq!(res.combinations, 8);

        // Now cap fees_taker = 1: two makers CANNOT both receive +1 sat simultaneously!
        let tight_taker = BoltzmannConfig {
            max_txos: 14,
            max_steps: 2_000_000,
            intra_fees_sats: (1, 1),
        };
        let BoltzmannOutcome::Computed(res_tight) =
            analyze_values(&[100, 100, 105], &[101, 101, 102], &tight_taker)
        else {
            panic!("expected computed");
        };
        // Neither 3-part split nor merged-2-maker split is allowed; only merged (1) + 1-maker splits (4) = 5!
        assert_eq!(res_tight.combinations, 5);
    }

    #[test]
    fn json_round_trip_supports_large_u128_combinations() {
        // 18x18 symmetric CoinJoin has combinations > 2^53 (exceeds JS Number.MAX_SAFE_INTEGER).
        let inputs = [1_000_000u64; 18];
        let outputs = [1_000_000u64; 18];
        let out = analyze_values(&inputs, &outputs, &BoltzmannConfig::default());
        let json = serde_json::to_string(&out).expect("serialize");
        let parsed: BoltzmannOutcome = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(parsed, out);
    }

    #[test]
    fn dos_guards_truncate_cleanly_without_hanging() {
        let inputs = [
            100_000, 100_001, 100_002, 100_003, 100_004, 100_005, 100_006, 100_007, 100_008,
            100_009,
        ];
        let outputs = [
            100_000, 100_000, 100_000, 100_000, 99_999, 99_998, 99_997, 99_996, 99_995, 99_994,
        ];
        let out = analyze_values(&inputs, &outputs, &BoltzmannConfig::ssr_safe());
        match out {
            BoltzmannOutcome::Truncated {
                reason: TruncationReason::ExceedsMaxTxos { limit, .. },
                equal_output_sets,
                largest_equal_output_set,
                ..
            } => {
                assert_eq!(limit, 12);
                assert_eq!(equal_output_sets, vec![(100_000, 4)]);
                assert_eq!(largest_equal_output_set, Some((100_000, 4)));
            }
            other => panic!("expected Truncated, got {other:?}"),
        }

        // Zero-value outputs must be ignored in public analyze_values too.
        let zero_out = analyze_values(
            &[100_000, 50_000],
            &[149_000, 0],
            &BoltzmannConfig::default(),
        );
        match zero_out {
            BoltzmannOutcome::Computed(res) => {
                assert_eq!(res.combinations, 1);
                assert_eq!(res.output_indices, vec![0]);
            }
            other => panic!("expected single non-zero output, got {other:?}"),
        }

        // Tight max_steps triggers deterministic step truncation before precomp allocation.
        let tight = BoltzmannConfig {
            max_txos: 14,
            max_steps: 5,
            intra_fees_sats: (0, 0),
        };
        let step_out = analyze_values(&[100, 101, 102, 103], &[100, 101, 102, 100], &tight);
        assert!(matches!(
            step_out,
            BoltzmannOutcome::Truncated {
                reason: TruncationReason::ExceedsMaxSteps { limit: 5 },
                ..
            }
        ));
    }

    #[test]
    fn overflow_and_invalid_balance_handled_gracefully() {
        let out = analyze_values(&[u64::MAX, 10], &[100], &BoltzmannConfig::default());
        assert!(matches!(
            out,
            BoltzmannOutcome::NotApplicable {
                reason: NotApplicableReason::InvalidValueBalance
            }
        ));

        let out2 = analyze_values(&[100], &[200], &BoltzmannConfig::default());
        assert!(matches!(
            out2,
            BoltzmannOutcome::NotApplicable {
                reason: NotApplicableReason::InvalidValueBalance
            }
        ));
    }
}
