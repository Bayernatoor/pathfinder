# Pathfinder

A sovereign-first, pure-Rust Bitcoin transaction privacy auditor, exact integer Boltzmann entropy engine, offline BIP-174 PSBT pre-flight safety checker, and BIP-329 UTXO consolidation planner.

Built library-first so it can run directly on personal Bitcoin nodes, embed into third-party wallets and tools, or compile to WebAssembly for zero-network client-side inspection.

## Workspace Crates

- **`crates/pathfinder-core`** (implemented):
  - Pure, deterministic, zero-network Rust (`#![forbid(unsafe_code)]`, zero wall-clock dependencies) compiling identically on native targets and `wasm32-unknown-unknown` (with `secp-lowmemory` on WASM).
  - **Exact integer Boltzmann engine** (`boltzmann.rs`): memoized `u64`/`u128` partition DP, decimal-string `u128` JSON serialization for lossless JS/WASM round-tripping, cell-by-cell linkability matrix, analytical equal-output CoinJoin fast-path (covering heterogeneous-input Whirlpool 5×5 / 8×8+ mixes), true `(m, n)` `wallet_efficiency <= 0.0`, global intra-fee conservation, and deterministic `max_txos` / `max_steps` / overflow guards.
  - **Transparent 14-heuristic Evidence Engine + 5-rule Conflict Resolution Matrix** (`heuristics.rs`): falsifiable findings, explicit false-positive caveats, blind-adversary change candidates, DER Low-R / sighash / BOLT #3 / Runes footprints, and plain-English verdicts without opaque numeric scores.
  - **Offline BIP-174 (PSBT v0) pre-broadcast auditor** (`psbt.rs`): Base64, hex, and raw `.psbt` decoding (16 MiB cap), BIP-174 legacy `non_witness_utxo` enforcement, CVE-2020-14199 SegWit v0 warnings, risky sighash / coin-type / absurd-fee alerts, signed virtual-size estimation, PSBT witness/script inspection, and cryptographic verification of internal change derivation paths.
  - **Lossless BIP-329 JSONL UTXO Consolidation Planner** (`planner.rs`): UTF-8 BOM and full/extension field preservation, permutation-invariant on-chain Privacy Islands (never merging CoinJoin outputs or free-text labels), `coinjoin + coinjoin` and KYC/Non-KYC/unlabeled crossing warnings, exact BIP-141 WU fee math, and value-capped future spend savings.
  - **Capability- and privacy-tier-aware `BlockchainDataSource` & `LabelProvider` traits** (`source.rs`): structured `BlockchainError`, per-item batch results, bounded script history pagination, and zero `todo!()` panics.
  - **Deterministic JSON (`schema_version = 1`), formula-safe CSV (with caveats), and exact-integer Graphviz DOT exporters** (`export.rs`).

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
