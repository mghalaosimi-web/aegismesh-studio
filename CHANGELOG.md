# Changelog — AegisMesh

All notable changes to **AegisMesh** are documented in this file. Versioning follows Semantic Versioning (`MAJOR.MINOR.PATCH`).

## [2.5.0] — 2026-12-31 (GA Release — 30/30 Master Plan Complete)
### Added
- **Wave 5B (`T28–T30`):**
  - Updated unified 5-tab zero-dependency Control Center (`aegismesh_control_center_v2.html`) to `v2.5.0 GA` with 30/30 task completion status and verified parity indicators.
  - Authored `docs/RUNBOOK_OPERATIONS.md` (operational SOPs + zero-downtime `v0.2.0` → `v2.5.0` SQLite WAL migration guide).
  - Generated reproducible `v2.5.0 GA` supply-chain release artifacts: CycloneDX 1.5 SBOM (`sbom.cdx.json`), `SHA256SUMS`, and Ed25519-signed `RELEASE_MANIFEST.json`.
  - Updated `README.md` with complete `v2.5.0 GA` benchmarks, architecture, telemetry, and verification commands.

## [2.4.0] — 2026-12-31 (Wave 5A — `T25–T27`)
### Added
- Zero-drift Python ↔ Go Reference Kernel wire-constant parity test (`tests/test_wire_constants_parity.py`) verifying 11 domain/magic constants and 5 structural ceilings against `docs/GO_KERNEL_BLUEPRINT.md`.
- Wired `DefaultTelemetryProvider` into `AegisNode` exposing `/healthz`, `/readyz`, `/metrics`, `/metrics/prometheus`, and `/metrics/otlp` with live security/WAL counters (`tests/test_metrics.py`).
- Upgraded `docs/THREAT_MODEL.md` to 100% automated STRIDE-to-`pytest` traceability (16 threat scenarios verified by `test_t27_stride_threat_model_100_percent_pytest_traceability`).
- Authored Phase 2 `v3.0.0` Sovereign Mesh roadmap (`docs/ROADMAP_V3.md`).

## [2.3.0] — 2026-12-31 (Wave 4 — `T19–T24`)
### Added & Hardened
- Streaming 64 KiB chunk decompression (`decompress_bounded_zlib`) with strict 20x anti-zip-bomb ratio cap and pre-decompression Ed25519 verification in `aegismesh/core/bundle.py`.
- Priority-aware `AdaptiveSyncController` (`SyncPriority`: `EQUIVOCATION_ALERT` > `REVOCATION_DELTA`/`KEY_ROTATION` > `STH_CHECKPOINT` > `BULK_CREDENTIAL`), `LORA` link profile, and idempotent `requeue_dlq_batch` in `aegismesh/core/adaptive_sync.py`.
- Comprehensive resilience suite (`tests/test_queue_resilience.py`) and 5-node asymmetric blackout + multi-hop `AEGR` Merkle convergence simulation (`tests/test_five_node_mesh.py`).

## [2.2.0] — 2026-12-31 (Wave 3 — `T13–T18`)
### Added
- Monotonic `QuorumEpochStateMachine` (`epoch + 1`, threshold floor, anti-Sybil) and Ed25519-signed SSRF-safe `SignedWebhookDispatcher` in `aegismesh/core/governance.py`.
- Persistent SQLite WAL `equivocation_alerts` quarantine table and `quorum_epochs` anti-rollback table in `aegismesh/core/queue.py`.
- Governance & webhook security suite (`tests/test_governance_webhooks.py`) and 100,000+ revocation compaction + `5-of-7` witness quorum benchmark gate (`tests/benchmarks/bench_revocation_100k.py`).

## [2.1.0] — 2026-12-31 (Wave 2 — `T07–T12`)
### Added & Hardened
- Strict RFC 8949 §4.2 deterministic CBOR & RFC 9052 `COSE_Sign1` mandatory `kid` + external `AAD` binding in `aegismesh/core/cbor_bridge.py`.
- 5,000-case deterministic property-based fuzzer (`tests/test_codec_property_fuzz.py`) and link-layer wire benchmarks (`tests/benchmarks/bench_wire_profiles.py` verifying `75.71%` CBOR/COSE wire savings).
- Cross-runtime Golden Vectors v2 (`tests/golden_vectors.json` + `tests/verify_golden_parity.mjs`, 11/11 checks passing).

## [2.0.0] — 2026-12-31 (Wave 1 — `T01–T06`)
### Added
- Pluggable HSM/PKCS#11 & PQ-Hybrid Signer layer (`aegismesh/core/signer_hsm.py`).
- W3C Bitstring Status List v1.0 & eIDAS 2.0 ARF bridge (`aegismesh/core/w3c_status_list.py`).
- LoRa/SMS MTU framer with Castagnoli CRC-32C + SHA-256 (`aegismesh/core/lora_sms_framer.py`).
- Zero-dependency HTTP Telemetry Server (`aegismesh/core/telemetry_server.py`) with `TokenBucketLimiter`.
- CycloneDX 1.5 SBOM, `SHA256SUMS`, and Ed25519 `RELEASE_MANIFEST.json` generator (`aegismesh/core/sbom_manifest.py`).
- Enterprise CLI v2 (`doctor`, `metrics`, `sbom`, `--version`), enterprise chaos suite (`tests/test_v2_enterprise.py`), and Unified 5-Tab Control Center (`aegismesh_control_center_v2.html`).

## [0.2.0] / [0.1.0] — Foundation
- Initial RFC 8032 Ed25519 SD-JWT, SQLite WAL Store-and-Forward Node, RFC 6962 Append-Only Merkle Audit Log, `.aegispack` (`AEGP`/`AEGR`), and zero-dependency offline JS Verifier UI.
