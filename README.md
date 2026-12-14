# Pathfinder v2

A sovereign-first, pure-Rust Bitcoin transaction privacy auditor, exact integer Boltzmann entropy engine, offline BIP-174 PSBT pre-flight safety checker, and BIP-329 UTXO consolidation planner.

## Architecture

- **`crates/pathfinder-core`** (Milestone 1 + 1.1 Hardening — implemented & verified):
  - Pure, deterministic, zero-network Rust (`#![forbid(unsafe_code)]`, zero wall-clock dependencies), compiling identically on native targets and `wasm32-unknown-unknown` (with `secp-lowmemory` enabled on WASM).
  - **Exact integer Boltzmann engine** (`boltzmann.rs`) with memoized DP, `u128` exact interpretation counts (serialized as decimal strings for lossless JSON / JS round-tripping), exact cell-by-cell linkability matrix, generalized equal-output CoinJoin fast-path (covering heterogeneous-input Whirlpool 5x5 / 8x8+ mixes), true `(m, n)` `wallet_efficiency <= 0.0`, global intra-fee conservation, and deterministic `max_txos` / `max_steps` / overflow guards.
  - **Transparent 14-heuristic Evidence Engine + 5-rule Conflict Resolution Matrix** (`heuristics.rs`) surfacing falsifiable findings, explicit false-positive caveats, blind-adversary change candidates, DER Low-R / sighash / BOLT #3 / Runes footprints, and plain-English Layer-1 verdicts without opaque numeric scores.
  - **Offline BIP-174 (PSBT v0) pre-broadcast auditor** (`psbt.rs`) supporting Base64, hex, and raw `.psbt` bytes (16 MiB cap), BIP-174 legacy `non_witness_utxo` enforcement, CVE-2020-14199 SegWit v0 warnings, risky sighash / coin-type / absurd-fee alerts, signed virtual-size estimation, PSBT witness/script inspection, and cryptographic verification of internal change derivation paths.
  - **Lossless BIP-329 JSONL UTXO Consolidation Planner** (`planner.rs`) preserving BOM and full/custom BIP-329 fields, permutation-invariant on-chain Privacy Islands (never merging CoinJoin outputs or free-text labels), critical `coinjoin + coinjoin` and KYC/Non-KYC/unlabeled crossing checks, exact BIP-141 WU fee math, and value-capped future fee savings.
  - **Capability- and privacy-tier-aware `BlockchainDataSource` & `LabelProvider` traits** (`source.rs`) with structured `BlockchainError` and zero `todo!()` panics.
  - **Deterministic JSON (`schema_version = 1`), hardened formula-safe CSV (with caveats), and exact-integer Graphviz DOT exporters** (`export.rs`).

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p pathfinder-core --target wasm32-unknown-unknown -- -D warnings
cargo build -p pathfinder-core --target wasm32-unknown-unknown
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
```

## License

MIT — see [LICENSE](LICENSE).
