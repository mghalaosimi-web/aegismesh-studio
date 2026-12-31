# AegisMesh 30-Task Master Evolution Plan (`v2.0.0` → `v2.5.0`)

- **Repository Version Baseline:** `v2.0.0` Enterprise Foundation (upgraded from `v0.2.0` + Cycle 1–5 modules)
- **Runtime Constraint:** Python `>=3.11` stdlib + `cryptography>=38.0.0` only (zero additional runtime dependencies); zero-dependency offline JS Control Center (`verifier-ui/`).
- **Structure:** Strictly **5 Waves × 6 Tasks = 30 Sequential Tasks (`T01`–`T30`)**.
  - **Wave 1 (`T01`–`T06`, Executed Now → `v2.0.0`):** Baseline zero-failure fix, HSM/PKCS#11 + PQ-Hybrid signer abstraction, W3C Bitstring Status List v1.0 / eIDAS 2.0 ARF bridge, LoRa/SMS MTU framer, CycloneDX 1.5 SBOM + SHA256SUMS + Ed25519 Release Manifest, CLI v2 + HTTP Telemetry Server, Enterprise Chaos Tests, and Unified 5-Tab Canvas Control Center v2.0.0.
  - **Waves 2–5 (`T07`–`T30`):** Executed across 5 staggered 1-hour continuous-evolution scheduled runs covering Cryptographic/CBOR/Fuzz Hardening, Witness Quorum Governance & 100k Revocation Scale, Multi-Hop Relay & Adaptive Mesh WAL Chaos, Control Center & Go Parity Audit, and Final `v2.5.0` GA Release Closure.

---

## Wave Overview & Release Gates

| Wave | Execution Window | Version Target | Focus | Tasks | Acceptance Gate |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Wave 1** | **Immediate (`v2.0.0`)** | `v0.2.0` → `v2.0.0` | Zero-failure baseline, HSM/PQ-Hybrid, W3C Status List, LoRa/SMS, SBOM, CLI v2, Telemetry, Control Center v2 | `T01`–`T06` | `100%` pytest + Node.js golden parity + `check_web_app.py` 0 errors |
| **Wave 2** | **Scheduled Run 1 (+12m)** | `v2.0.0` → `v2.1.0` | Strict RFC 8949 CBOR/COSE_Sign1 hardening, 5,000-case property fuzzer, SD-JWT rotation continuity, Golden Vectors v2 | `T07`–`T12` | Fuzz + Python↔JS parity 100% green |
| **Wave 3** | **Scheduled Run 2 (+24m)** | `v2.1.0` → `v2.2.0` | Automated `k-of-n` witness epoch rotation, persistent `EquivocationAlert` quarantine, signed webhooks, 100k revocation compaction | `T13`–`T18` | Rotation/fraud proofs + 100k compaction `>=90%` |
| **Wave 4** | **Scheduled Run 3 (+36m)** | `v2.2.0` → `v2.3.0` | `.aegispack` pre-decompression zip-bomb defense, `AEGR` multi-hop loop/TTL, adaptive 2G/LoRa/Sat token-bucket, WAL/clock stress, 5-node mesh | `T19`–`T24` | 5-node identical Merkle root + WAL crash zero-loss |
| **Wave 5A** | **Scheduled Run 4 (+48m)** | `v2.3.0` → `v2.4.0` | Go Reference Kernel wire-constant parity, Prometheus/OTLP telemetry hardening, STRIDE threat-to-test 100% traceability | `T25`–`T27` | Zero wire-constant drift + 100% STRIDE coverage |
| **Wave 5B** | **Scheduled Run 5 (+60m)** | `v2.4.0` → `v2.5.0` | Control Center v2.5 polish, Operational Runbooks & v0.2→v2.5 migration guide, Final `v2.5.0` GA SBOM/Manifest & Release Audit | `T28`–`T30` | Final GA checklist + reproducible release manifest |

---

## Wave 1 — Immediate Enterprise Foundation (`v2.0.0`)

- **`T01` — Restore `MerkleTree` Compatibility & Zero-Failure Baseline:** Add `@property size` and `@staticmethod verify_inclusion` in `aegismesh/core/merkle.py`, align `tests/verify_golden_parity.mjs` (`b64urlToBytes`), and verify `32/32` baseline tests + Node.js golden parity pass `100%`.
- **`T02` — Pluggable HSM/PKCS#11 & PQ-Hybrid Signer Layer (`aegismesh/core/signer_hsm.py`):** Implement `SignerProvider`, `SoftwareEd25519Signer`, `MockPKCS11HSMBridge` (isolated slots, constant-time PIN lockout, session TTL, monotonic audit counter, expiry alerts), and `PQHybridSignerEnvelope` (`draft-ietf-jose-pq-composite-sigs-07` framing with strict algorithm pinning).
- **`T03` — W3C Bitstring Status List v1.0 & eIDAS 2.0 ARF Bridge (`aegismesh/core/w3c_status_list.py`):** Bidirectional conversion between AegisMesh revocation checkpoints and W3C `BitstringStatusListCredential` JSON-LD (MSB-first 1/2-bit packing, deterministic GZIP + multibase `'u'` base64url, 4 MiB zip-bomb cap, `mdoc-revocation-only` eIDAS guard).
- **`T04` — LoRa/SMS MTU Framer & Zero-Dependency Telemetry Server (`aegismesh/core/lora_sms_framer.py`, `aegismesh/core/telemetry_server.py`):** 160B SMS / 222B LoRaWAN chunking with CRC-32 + SHA-256 reassembly integrity, plus `/healthz`, `/readyz`, `/metrics/prometheus`, `/metrics/otlp`, `/v2/status-list` HTTP server.
- **`T05` — CycloneDX 1.5 SBOM, `SHA256SUMS` & Signed `RELEASE_MANIFEST.json` (`aegismesh/core/sbom_manifest.py`):** Deterministic repo scanner, binary Merkle root, CycloneDX 1.5 JSON, detached Ed25519 signature, and fail-closed offline verifier.
- **`T06` — Enterprise CLI v2, Chaos Test Suite & Control Center v2.0.0 (`aegismesh/cli.py`, `tests/test_v2_enterprise.py`, `aegismesh_control_center_v2.html`):** Add `doctor`, `pack`, `relay`, `metrics`, `sbom` CLI commands, full enterprise chaos/red-team test suite, unified 5-tab Canvas UI, and `v2.0.0` version bump.

---

## Wave 2 — Cryptographic & Wire Hardening (`T07`–`T12` → `v2.1.0`)
- **`T07`:** Strict RFC 8949 Section 4.2 deterministic CBOR audit (canonical ints, sorted unique map keys, reject indefinite-length/NaN/Inf).
- **`T08`:** RFC 9052 `COSE_Sign1` (`alg=-8`) external AAD domain binding & mandatory `kid` enforcement.
- **`T09`:** 5,000-case deterministic seeded property-based fuzzer (`tests/test_codec_property_fuzz.py`) for `AEGIS-BIN-V1` & `AEGISQ1`.
- **`T10`:** SD-JWT duplicate-disclosure blocking, dangling disclosure rejection, and `KeyRotationCert` historical verification continuity.
- **`T11`:** Link-layer wire profile benchmarks (`lora_sf12`, `sms_gsm7`, `qr_v10_l`) verifying `>=25%` CBOR/COSE wire savings.
- **`T12`:** Cross-runtime Golden Vectors v2 (`Python` ↔ `JS`) covering CBOR, `COSE_Sign1`, and W3C Status List.

## Wave 3 — Witness Quorum Governance & Revocation Scale (`T13`–`T18` → `v2.2.0`)
- **`T13`:** Strict monotonic `k-of-n` witness epoch rotation state machine blocking Sybil votes and epoch skipping.
- **`T14`:** Persistent SQLite `equivocation_alerts` quarantine table triggered by conflicting `SignedTreeHead` fraud proofs.
- **`T15`:** Signed Ed25519 split-view alert webhook dispatcher with exponential backoff and SSRF allowlist.
- **`T16`:** Chained sparse revocation delta patches + deterministic `AEGIS-REV-CHECKPOINT-V2` compaction.
- **`T17`:** Atomic SQLite WAL transactions unifying `revocation_state`, `trust_snapshots`, and `quorum_epochs` anti-rollback.
- **`T18`:** 100,000-entry revocation compaction + `5-of-7` witness quorum benchmark gate (`<0.5ms` p95 lookup).

## Wave 4 — Multi-Hop Relay & Adaptive Mesh Resilience (`T19`–`T24` → `v2.3.0`)
- **`T19`:** Pre-decompression Ed25519 verification & streaming 20x anti-zip-bomb guard in `aegismesh/core/bundle.py`.
- **`T20`:** Multi-hop `AEGR` custody chain TTL/loop enforcement and route-header immutability tests.
- **`T21`:** Priority token-bucket sync scheduler (control-plane alerts & revocations ahead of bulk payloads) across 2G/LoRa/Sat/Air-Gap.
- **`T22`:** Circuit-breaker state machine (`CLOSED`→`OPEN`→`HALF_OPEN`→`QUARANTINED`) + safe idempotent DLQ operator replay.
- **`T23`:** Extended SQLite WAL torn-tail, lock contention, read-only fault injection, and `±300s`/`±301s` clock-skew stress suite.
- **`T24`:** 5-node asymmetric blackout + sneakernet relay simulation converging to identical 64-hex Merkle roots.

## Wave 5 — Observability, Parity & `v2.5.0` GA Closure (`T25`–`T30` → `v2.5.0`)
- **`T25`:** Go Reference Kernel wire-constant parity test (`tests/test_wire_constants_parity.py`) guaranteeing zero drift vs `docs/GO_KERNEL_BLUEPRINT.md`.
- **`T26`:** Production Prometheus & OTLP telemetry registry wiring into `AegisNode` HTTP handlers + stress verification.
- **`T27`:** 100% STRIDE threat-to-pytest traceability matrix in `docs/THREAT_MODEL.md`.
- **`T28`:** Control Center v2.5 UI polish (offline `AEGP`/`AEGR` live verification + full bilingual EN/AR telemetry).
- **`T29`:** Operational Runbooks (`docs/RUNBOOK_OPERATIONS.md`), `v0.2.0`→`v2.5.0` SQLite migration guide, and `README.md` benchmark sync.
- **`T30`:** Final `v2.5.0` GA Release Gate: `CHANGELOG.md`, CycloneDX 1.5 SBOM, `SHA256SUMS`, Ed25519 `RELEASE_MANIFEST.json`, and clean single-dependency audit.
