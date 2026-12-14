# AGENTS.md — pathfinder

Sovereign-first, pure-Rust Bitcoin transaction privacy auditor, exact integer Boltzmann entropy
engine, offline BIP-174 PSBT pre-flight safety checker, and BIP-329 UTXO consolidation planner.
Rust workspace, edition 2024. `Bayernatoor/pathfinder`, active development branch `v2-groundwork`.

House rules: `~/programming/AGENTS.md`. User-facing summary: `README.md`.

## Current State

- **Milestone 1 + 1.1 Hardening (`crates/pathfinder-core`) — implemented & verified:**
  - Pure, deterministic, zero-network Rust (`#![forbid(unsafe_code)]`, zero `std::time::Instant`,
    zero `unwrap_used` / `expect_used` / `panic` in library code).
  - Compiles cleanly on native targets and `wasm32-unknown-unknown` (with `secp-lowmemory` on WASM).
  - Cross-checked by a 600-case deterministic brute-force Boltzmann verifier and adversarial
    regression suite in `crates/pathfinder-core/tests/adversarial_suite.rs`.
- **Next milestones (planned):**
  - Milestone 2: `crates/pathfinder-net` (Bitcoin Core RPC, Electrs/Fulcrum, Esplora, Composite,
    and `CachingDataSource` decorator) + `crates/pathfinder-graph` (multi-hop BFS/ancestry graph).
  - Milestone 3: `crates/pathfinder-cli` (human-first & `--json`/`--csv`/`--dot` CLI).
  - Milestone 4: `crates/pathfinder-wasm` + sovereign web UI.

## Verification Gates

Toolchain is pinned in `rust-toolchain.toml` (`1.97.1`, `rustfmt`, `clippy`, `wasm32-unknown-unknown`).
CI (`.github/workflows/ci.yml`) runs every command below — run all of them before staging or pushing:

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p pathfinder-core --target wasm32-unknown-unknown -- -D warnings
    cargo build -p pathfinder-core --target wasm32-unknown-unknown
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
    cargo test --workspace

## Workspace Layout

    crates/pathfinder-core/src/
      lib.rs          Public crate exports, `audit_transaction`, `audit_transaction_with_options`
      model.rs        Core types, `SCHEMA_VERSION`, `AuditReport`, `AuditOptions`, `ScriptClass`
      boltzmann.rs    Exact integer (`u64`/`u128`) Boltzmann solver, Whirlpool fast-path, DoS caps
      heuristics.rs   14 transparent heuristics + 5-rule Conflict Resolution Matrix
      psbt.rs         Offline BIP-174 (v0) PSBT parser, safety checks, cryptographic change check
      planner.rs      Lossless BIP-329 JSONL parser, on-chain Privacy Islands, consolidation sim
      source.rs       Capability- & privacy-tier-aware `BlockchainDataSource` & `LabelProvider`
      export.rs       JSON, formula-safe CSV (with caveats), and exact-integer Graphviz DOT
    crates/pathfinder-core/tests/
      adversarial_suite.rs   Adversarial regression tests + 600-case brute-force Boltzmann verifier

## Design Invariants Worth Preserving

- **No opaque `0-100` privacy scores.** Every finding carries explicit `Confidence`, `caveats`,
  and falsifiable structural evidence.
- **Blind-adversary vs. local PSBT ground truth stay separate.** `AuditReport.change_analysis`
  always reflects what an outside on-chain observer sees; verified local PSBT change outputs live
  in `AuditReport.psbt_ground_truth_change`.
- **On-chain Privacy Islands never merge by free-text labels or CoinJoin txids.** Combining
  multiple CoinJoin outputs must always emit a `coinjoin + coinjoin` crossing warning.
- **Backends remain swappable through `BlockchainDataSource`.** Caching stays a decorator
  (`CachingDataSource<C>`), never baked inside RPC or Esplora clients. Unsupported backend
  operations return `BlockchainError::UnsupportedCapability` — never `todo!()`.
- **Sovereign-first defaults.** Prefer the user's own Bitcoin Core / Electrs / Fulcrum node
  (`PrivacyTier::SovereignLocal` / `SelfHostedTor`); public third-party indexers must surface
  explicit `PrivacyTier::PublicThirdParty` warnings.
