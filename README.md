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

- **`crates/pathfinder-graph`** (implemented):
  - Pure, runtime-agnostic bounded UTXO graph tracer (`#![forbid(unsafe_code)]`, zero `tokio`, zero wall-clock dependencies) compiling identically on native targets and `wasm32-unknown-unknown`.
  - **Batched BFS UTXO tracer** (`tracer.rs`): `TraceSeed::Tx` and `TraceSeed::OutPoint` seeds, `Backward`/`Forward`/`Bidirectional` traversal with Core-only graceful degradation, `public_safe()` and `sovereign_default()` presets, CoinJoin barrier + high-fanout hub stops, txid/outspend integrity verification, missing-prevout and dust-spray `parent_output_count` backfill, and runtime-agnostic `TraceObserver` progress/cancellation.
  - **Boltzmann-grounded flow lineage** (`flow.rs`): Dijkstra-based `Deterministic` / `Probabilistic` / `AmbiguousBarrier` path classification across hops, entropy barrier isolation, retroactive risk reporting, and strictly local BIP-329 label reachability (zero arbitrary FIFO/LIFO taint percentages).
  - **CIOH-gated script clustering** (`cluster.rs`): deterministic Union-Find tracking distinct `OutPoint`s (never false-flagging normal spent UTXOs as address reuse), strict CIOH-breaker isolation across CoinJoin/Stonewall/Payjoin/`SIGHASH_ANYONECANPAY`, conservative `CiohOnly` default with opt-in `CiohAndHighConfidenceChange`, and auditable per-tx evidence.
  - **Peel-chain collapse & exporters** (`collapse.rs`, `export.rs`, `memory_source.rs`): maximal linear peel-chain summarization into lossless-derived `CollapsedGraph`, deterministic JSON / formula-safe CSV / collision-free DOT / directive-safe Mermaid exporters, and zero-I/O `InMemoryDataSource` for offline WASM bundles.

- **`crates/pathfinder-net`** (implemented):
  - Native Tokio implementations of `BlockchainDataSource` with `#![forbid(unsafe_code)]`, zero panics in library code, default-on `tls` (`rustls` + `ring`, zero OpenSSL) and `socks` (Tor SOCKS5) features, and hard `.onion` anti-DNS-leak guards.
  - **`BitcoinRpcClient`** (`bitcoin_rpc.rs`): Core JSON-RPC 2.0 with `verbosity = 2` inline prevouts, exact integer BTC-to-satoshi decimal parsing, automatic `verbosity = 1` + batched parent raw-tx + `gettxout` fallback, `.cookie` auto-reload on HTTP `401`, bounded block-header memoization, and native JSON-RPC batching.
  - **`ElectrumClient`** (`electrum.rs`): Electrum 1.4 client for Electrs, Fulcrum, and ElectrumX over TCP, `rustls` TLS (WebPKI, custom CA PEM, or leaf SHA-256 certificate pinning), and RFC 1928/1929 SOCKS5 (remote DNS + auth); supports verbose + raw-only fallback, `listunspent` fast-path outspend lookup, scan-cap DoS protection, and transparent reconnect.
  - **`EsploraClient`** (`esplora.rs`): Blockstream Esplora / mempool.space REST client with single-call `/tx/{txid}` reconstruction + `compute_txid()` integrity check, `/outspends`, un-reversed scripthash pagination, token-bucket pacing, and `429 Retry-After` parsing.
  - **`CompositeDataSource<P, S>`** (`composite.rs`): pairs a primary sovereign node (e.g., Core RPC) with a secondary indexer (e.g., Electrs/Fulcrum), enforcing matching networks, worst-case `PrivacyTier`, merged capabilities, Core-to-Electrum `output_scripts` assist, and anti-leak fallback rules.
  - **`CachingDataSource<C>`** (`cache.rs`): generic reorg-safe, byte-bounded (default 48 MiB) two-tier LRU decorator (immutable `>= 6`-conf tier vs TTL-governed volatile tier, `unspent_ttl = 0s` default), partial-hit batch splitting, and cancellation-safe singleflight coalescing.

- **`crates/pathfinder-cli`** (implemented, binary `pathfinder`):
  - Sovereign-first terminal interface combining `pathfinder-core`, `pathfinder-graph`, and `pathfinder-net` with `#![forbid(unsafe_code)]`, ANSI escape sanitization, `0600` `--out` report files, env-only RPC password hygiene, and automatic `CompositeDataSource` + `CachingDataSource` wiring.
  - **`pathfinder health`**: probes primary and secondary backends on composite stacks, runs `BitcoinRpcClient::verify_network()`, and prints detected capabilities and stack guidance (`text` / `json`).
  - **`pathfinder audit`**: online `<TXID>` or offline `--hex` / `--file` (+ `--prevouts`) three-layer transaction privacy audit (`text` / `json` / `csv` / `dot`).
  - **`pathfinder trace`**: online or offline `--bundle` multi-hop UTXO tracing (`<txid>` or `<txid>:<vout>`) with auto-selected `public_safe()` budgets on `PublicThirdParty` backends, local `--labels` BIP-329 annotation, Ctrl-C partial output (`exit 130`), and `text` / `json` / `csv` / `dot` / `mermaid` (`--collapsed`) exports.
  - **`pathfinder psbt`**: 100% offline BIP-174 PSBT pre-broadcast safety & privacy audit (file or `-` stdin).
  - **`pathfinder plan`**: 100% offline BIP-329 on-chain Privacy Islands viewer and what-if UTXO consolidation simulator.

- **`crates/pathfinder-wasm`** (implemented, `cdylib` + `rlib`):
  - Zero-network, zero-wall-clock `wasm-bindgen` bridge over `pathfinder-core` and `pathfinder-graph` (`#![forbid(unsafe_code)]`, `secp-lowmemory` on `wasm32-unknown-unknown`).
  - Exposes offline raw-tx/resolved-tx auditing, BIP-174 PSBT (Base64/hex/raw bytes with `tip_height` support), BIP-329 Privacy Islands & consolidation simulation, offline bundle UTXO tracing (`Waker::noop()` in-memory execution), peel-chain collapse, and CSV/DOT/Mermaid exports.
  - Enforces strict browser safety ceilings (16 MiB payloads, consensus block-weight/IO caps, Boltzmann step clamping, cross-transaction bundle prevout verification, and `deny_unknown_fields` on JSON options).

- **`crates/pathfinder-server`** (implemented, library + binary `pathfinder-server` + embedded Web UI):
  - Sovereign-first local/node Axum HTTP, Server-Sent Events (SSE), and embedded zero-CDN Web UI server uniting `pathfinder-core`, `pathfinder-graph`, and `pathfinder-net`, running against a personal Bitcoin node (local LAN, Start9, Umbrel, Tor `.onion`), in `--public-mode`, or in pure offline mode.
  - **Embedded Observatory Web UI** (`/` & `/assets/*`, compiled into the binary via `include_str!`, zero Node/npm/CDNs, strict `style-src 'self'; script-src 'self'` CSP, zero `innerHTML`): full-screen (`100dvh`) pan/zoom layered SVG UTXO Trace Graph with live SSE progress HUD + Cancel, opt-in sovereign **Watch** frontier polling (15s/30s/60s, pauses when tab is hidden, highlights new spends & confirmations in place), peel-chain collapse & cluster overlays, 3-layer Audit view with cross-highlighted I/O Flow SVG and Boltzmann heatmap, drag-and-drop binary `.psbt` Pre-Flight checker, BIP-329 Privacy Islands & Consolidation Planner, and consensus-verified 1-click demo fixtures.
  - **Endpoints**: `GET /api/v1/health` (coalesced concurrent primary/secondary probing + Core `verify_network()`), `POST /api/v1/audit`, `POST /api/v1/psbt` (JSON or raw binary `application/octet-stream`), `POST /api/v1/plan`, `POST /api/v1/trace`, and `POST /api/v1/trace/stream` (live SSE wave progress with immediate client-disconnect cancellation).
  - **Hardened & `--public-mode` ready**: binds `127.0.0.1:3030` (non-loopback requires `--allow-non-loopback`), anti-DNS-rebinding `Host`/authority validation, route-scoped CSP & CSRF defense (`Origin` + `Sec-Fetch-Site`), optional SHA-256 constant-time Bearer auth, `spawn_blocking` CPU isolation, bounded concurrency semaphores, and `--public-mode` (for public subdomains like `pathfinder.wehodlbtc.com`: enforces `public_safe()` trace & SSR Boltzmann caps, disables server-side PSBT/BIP-329/planner uploads with `403`, and hides Watch polling).

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo check -p pathfinder-net --no-default-features
cargo clippy -p pathfinder-core --target wasm32-unknown-unknown -- -D warnings
cargo clippy -p pathfinder-graph --target wasm32-unknown-unknown -- -D warnings
cargo clippy -p pathfinder-wasm --target wasm32-unknown-unknown -- -D warnings
cargo build -p pathfinder-core --target wasm32-unknown-unknown
cargo build -p pathfinder-graph --target wasm32-unknown-unknown
cargo build -p pathfinder-wasm --target wasm32-unknown-unknown
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
```

## License

MIT — see [LICENSE](LICENSE).
