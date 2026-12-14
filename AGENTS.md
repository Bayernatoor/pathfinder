# AGENTS.md — pathfinder

Sovereign-first, pure-Rust Bitcoin transaction privacy auditor, exact integer Boltzmann entropy
engine, offline BIP-174 PSBT pre-flight safety checker, and BIP-329 UTXO consolidation planner.
Rust workspace, edition 2024. `Bayernatoor/pathfinder`, active development branch `v2-groundwork`.

This repository is intended to be a public, senior-level library and standalone node application
that external users and wallet authors can integrate directly.

House rules: `~/programming/AGENTS.md`. User-facing summary: `README.md`.

## Engineering & Craft Standards

1. **Comments explain *why*, never *how* or temporary history.** Let clear Rust code carry the
   *how*. Comments document consensus rules, threat models, mathematical proofs, and subtle
   invariants that protect future maintainers. Never leave internal review IDs, milestone labels,
   or "previously did X" history in code comments, test names, or public docs unless a historical
   CVE/BIP reference prevents a real regression (e.g., CVE-2020-14199, BIP-174, BOLT #3).
2. **Helpful, high-signal commit messages.** Use conventional subjects with concise, structured
   bodies explaining *what* changed and *why*—focused on architectural decisions, invariants, and
   user-visible behavior rather than noisy file-by-file diffs.
3. **Public-grade documentation and agent runbooks.** Every public item in library crates must
   carry accurate rustdoc (`RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`). Keep
   `README.md`, `AGENTS.md`, and future operational runbooks synchronized with shipped reality.
4. **Senior-level Rust & Bitcoin discipline.** `#![forbid(unsafe_code)]`, zero panics (`unwrap`,
   `expect`, `panic`, `todo!`) in library code, exact integer satoshi/combinatorial arithmetic,
   deterministic native + `wasm32-unknown-unknown` parity, and adversarial property/regression
   tests for every security or privacy boundary.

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

Planned crates: `pathfinder-net` (Bitcoin Core RPC, Electrs/Fulcrum, Esplora, Composite, and
`CachingDataSource` decorator), `pathfinder-graph` (multi-hop UTXO ancestry/outspend graph),
`pathfinder-cli` (human-first + `--json`/`--csv`/`--dot`), and `pathfinder-wasm` + node web UI.

## Verification Gates

Toolchain is pinned in `rust-toolchain.toml` (`1.97.1`, `rustfmt`, `clippy`, `wasm32-unknown-unknown`).
CI (`.github/workflows/ci.yml`) runs every command below — run all of them before staging or pushing:

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy -p pathfinder-core --target wasm32-unknown-unknown -- -D warnings
    cargo build -p pathfinder-core --target wasm32-unknown-unknown
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
    cargo test --workspace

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
