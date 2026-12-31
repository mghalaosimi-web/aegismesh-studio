# AegisMesh Master Engineering Roadmap (`v0.2.0` -> `v1.0.0`)

**Baseline:** `v0.1.0` (15/15 tests passing — Ed25519, SD-JWT, Offline Revocation Bitstring, RFC 6962 Merkle Tree, SQLite WAL Store-and-Forward, CLI, Offline Verifier UI).  
**Runtime Constraint:** Python 3.11 stdlib + `cryptography` only (zero additional external dependencies).

---

## 1. v0.2.0 Implemented Architecture Upgrades

| Module | Upgrade Delivered in `v0.2.0` | Security / Resilience Guarantee |
| :--- | :--- | :--- |
| `aegismesh/core/codec.py` | Deterministic compact binary codec (`AEGIS-BIN-V1`) + air-gapped QR framing (`AEGISQ1\|<id>\|<idx>/<total>\|<b64url>`) | Anti-recursion-bomb (`max_depth=32`), anti-oversized-length, anti-zip-bomb (`4 MiB`), strict canonical ordering |
| `aegismesh/core/trust.py` | Dual-signed `KeyRotationCert` (old key auth + new key PoP) + monotonic `TrustRegistrySnapshot` & `TrustRegistryStore` | Defeats hostile key rotation, key-substitution, and registry rollback attacks |
| `aegismesh/core/witness.py` | Threshold Witness Co-Signing (`t-of-n`) for `SignedTreeHead` (STH) + `EquivocationError` + RFC 6962 consistency verification | Defeats split-view / log equivocation and duplicate-witness Sybil attacks |
| `aegismesh/core/bundle.py` | Signed `.aegispack` sneakernet binary bundle (`AEGP` header) carrying envelopes, revocation deltas, rotations, and STH checkpoints | Signature verified BEFORE decompression; anti-zip-bomb expansion cap (`20x`); idempotent replay blocking |
| `aegismesh/core/queue.py` | SQLite WAL v0.2.0 schema: Adaptive Exponential Backoff with jitter, Dead-Letter Queue (`DEAD_LETTER`), Per-Peer Circuit Breaker (`CLOSED`/`OPEN`/`HALF_OPEN`/quarantine), `revocation_state` anti-rollback table, `bundle_imports` replay table | Zero message loss under national blackouts; prevents revocation rollback across restarts |
| `verifier-ui/index.html` | Sovereign Control Center UI (4 interactive tabs: 3-Node Mesh Simulator, Real Ed25519 Offline Verifier with 1-click vectors, Air-Gapped QR/Binary Codec Lab, Merkle Audit & Benchmarks) | 100% offline zero-dependency pure-JS RFC 8032 Ed25519 + SHA-256/SHA-512 |

---

## 2. Continuous Development Backlog (5 Scheduled Iteration Tracks)

1. **Track 1 — Cryptographic & Binary Codec Hardening:** Property-based fuzzing for `AEGIS-BIN-V1`, `CBOR/COSE` interoperability vector export, and QR Reed-Solomon capacity tuning.
2. **Track 2 — Witness Quorum & Anti-Rollback Governance:** Automated `k-of-n` witness rotation ceremonies, split-view gossip alert webhooks, and revocation checkpoint compaction.
3. **Track 3 — Resilient National Mesh & Air-Gapped Sync:** Multi-hop relay routing in `.aegispack`, adaptive circuit-breaker telemetry, and bandwidth-throttled sync profiles (2G/LoRa/satellite).
4. **Track 4 — Red-Team Adversarial Security & Crash Consistency:** SQLite WAL power-cut fault injection, clock-skew boundary stress tests, and Python-vs-JS golden vector parity suite.
5. **Track 5 — Control Center UI Polish & `v1.0.0` Release Gate:** Interactive `.aegispack` drag-and-drop inspector in `verifier-ui/index.html`, Go wire-compatible kernel blueprint, and reproducible PyPI/Docker release audit.
