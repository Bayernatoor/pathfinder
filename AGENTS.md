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
    crates/pathfinder-graph/src/
      lib.rs          Public exports and `trace` / `trace_with_observer` entry points
      model.rs        `TraceSeed`, `TraceConfig`, `TraceGraph`, `TerminalReason`, `TraceObserver`
      tracer.rs       Runtime-agnostic batched BFS tracer, CoinJoin/hub barriers, prevout/dust backfill
      flow.rs         Boltzmann-grounded multi-hop lineage & retroactive exposure summary (Dijkstra)
      cluster.rs      CIOH-gated Union-Find script clustering with auditable per-tx evidence
      collapse.rs     Maximal linear peel-chain detector and lossless-derived `CollapsedGraph`
      export.rs       Deterministic JSON, formula-safe CSV, collision-free DOT, and Mermaid exporters
      memory_source.rs Pure zero-I/O `InMemoryDataSource` for offline WASM bundles and tests
    crates/pathfinder-graph/tests/
      tracer_suite.rs Deterministic offline integration and adversarial graph test suite
    crates/pathfinder-net/src/
      lib.rs          Public exports for native Tokio data sources and decorators
      transport.rs    PrivacyTier host classifier, .onion anti-DNS-leak guard, exact BTC->sat parser
      ratelimit.rs    Async token-bucket rate limiter and RFC 7231 Retry-After parser
      tls.rs          rustls client config (WebPKI, custom CA PEM, leaf SHA-256 pinning)
      socks5.rs       Pure-Rust RFC 1928/1929 SOCKS5 CONNECT dialer (ATYP=0x03 remote DNS)
      bitcoin_rpc.rs  Bitcoin Core JSON-RPC 2.0 client (verbosity-2 + fallback, .cookie reload, batch)
      electrum.rs     Electrum 1.4 client (Electrs/Fulcrum over TCP/TLS/SOCKS5, listunspent fast-path)
      esplora.rs      Esplora / mempool.space REST client (txid verification, pagination, 429 handling)
      composite.rs    Capability-routing CompositeDataSource<P, S> with anti-leak fallback policy
      cache.rs        Reorg-safe, byte-bounded two-tier LRU + cancellation-safe singleflight decorator
    crates/pathfinder-net/tests/
      mock_backends.rs       100% offline loopback mock HTTP/JSON-RPC/Electrum/TLS/SOCKS5 suite
    crates/pathfinder-cli/src/
      main.rs         Binary entry point (`pathfinder`), TTY/NO_COLOR handling, sanitized error exit
      args.rs         Clap subcommands (`health`, `audit`, `trace`, `psbt`, `plan`), redacted `Debug`
      backend.rs      Sovereign-first backend factory, auto-Composite, CachingDataSource, env-only RPC pass
      commands.rs     Subcommand runners, composite health + verify_network, 0600 `--out`, Ctrl-C / EPIPE
      render.rs       Human-first ANSI renderers with C0/C1/CSI/OSC terminal escape sanitization
    crates/pathfinder-cli/tests/
      cli_suite.rs    End-to-end binary tests (offline PSBT/plan/audit/trace + loopback mock RPC)
    crates/pathfinder-wasm/src/
      lib.rs          Public crate exports (`cdylib` + `rlib`, `#![forbid(unsafe_code)]`, zero network)
      api.rs          Pure-Rust offline WASM API, consensus/bundle integrity checks, strict browser caps
      bindings.rs     Thin `wasm-bindgen` JS/TS adapters returning `Result<String, JsError>`
    crates/pathfinder-wasm/tests/
      wasm_suite.rs   Deterministic offline & adversarial tests (DOT OOM, forged bundle, PSBT tip, BOM)
    crates/pathfinder-server/src/
      lib.rs          Library exports (`build_router`, `AppState`, `ServerBackend`, `SecurityPolicy`)
      main.rs         Binary entry point (`pathfinder-server`), bind safety guard, graceful shutdown
      config.rs       Clap CLI/env config, `--public-mode`, non-loopback opt-in, strict validation
      backend.rs      Sovereign-first backend factory, `SharedDataSource`, coalesced concurrent health probe
      error.rs        Sanitized `ErrorEnvelope` JSON responses delegating to `pathfinder_net::redact_embedded_urls`
      security.rs     Anti-DNS-rebinding `Host`, route-scoped UI/API CSP, `Origin`/`Sec-Fetch-Site`, Bearer auth
      state.rs        Shared `AppState` with bounded trace and audit concurrency semaphores
      routes.rs       `/api/v1/{health,audit,psbt,plan,trace,trace/stream}` (SSE cancel, `--public-mode` guards)
      ui.rs           Embedded zero-CDN Web UI static routes (`/` & `/assets/*`) via `include_str!`
    crates/pathfinder-server/ui/
      index.html      Full-screen (`100dvh`) 4-workspace Observatory shell (Trace, Audit, PSBT, Planner)
      styles.css      Restrained obsidian/slate monochrome design system + 4 semantic accents (dark/light)
      api.js          Fetch/SSE streaming client (`AbortController`), in-memory Bearer token, XSS-safe DOM/SVG
      app.js          Workspace tabs, Smart Omnibox auto-router, live node capabilities & auth popover
      trace.js        Layered pan/zoom SVG UTXO DAG, live SSE HUD, opt-in sovereign Watch mode, peel collapse
      audit.js        3-layer privacy report, interactive I/O Flow SVG, Boltzmann heatmap, PSBT truth diff
      psbt_plan.js    Offline binary `.psbt` drag-and-drop checker & BIP-329 Privacy Islands simulator
      samples.js      Consensus-verified offline demo fixtures (peel chain + CoinJoin, audit, PSBT, planner)
    crates/pathfinder-server/tests/
      server_suite.rs Integration & adversarial tests (UI CSP/auth, `--public-mode`, demos, CSRF/Host/SSE)

Planned next: Start9 / Umbrel / Docker packaging and `wehodlbtc.com` integration.

## Verification Gates

Toolchain is pinned in `rust-toolchain.toml` (`1.97.1`, `rustfmt`, `clippy`, `wasm32-unknown-unknown`).
CI (`.github/workflows/ci.yml`) runs every command below before staging or pushing:

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo check -p pathfinder-net --no-default-features
    cargo check -p pathfinder-net --no-default-features --features tls
    cargo check -p pathfinder-net --no-default-features --features socks
    cargo clippy -p pathfinder-core --target wasm32-unknown-unknown -- -D warnings
    cargo clippy -p pathfinder-graph --target wasm32-unknown-unknown -- -D warnings
    cargo clippy -p pathfinder-wasm --target wasm32-unknown-unknown -- -D warnings
    cargo build -p pathfinder-core --target wasm32-unknown-unknown
    cargo build -p pathfinder-graph --target wasm32-unknown-unknown
    cargo build -p pathfinder-wasm --target wasm32-unknown-unknown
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
