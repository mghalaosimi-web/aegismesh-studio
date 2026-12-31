# AegisMesh v0.1.0 — Execution Plan & Release Tracker

## 1. Mission & Scope
**AegisMesh** is a lightweight, open-source, zero-trust sovereign data exchange kernel and offline-resilient cryptographic credential verification system designed as a low-footprint alternative to X-Road and eIDAS 2.0 for intermittent-connectivity environments.

## 2. Runtime & Stack Decision
- **Selected Runtime:** Python 3.11 (Go unavailable in build environment).
- **Cryptographic Primitives:** Real `Ed25519` (`cryptography` library, RFC 8032), `SHA-256` (`hashlib`), `CSPRNG` (`secrets`), deterministic `zlib` compression.
- **Persistence:** SQLite 3 in `WAL` mode (`PRAGMA synchronous=FULL`) for crash-safe store-and-forward messaging, replay-nonce persistence, and append-only audit logs.

## 3. Milestones & Dependency Graph

| Milestone | Owner Track | Deliverables | Dependencies | Status |
| :--- | :--- | :--- | :--- | :--- |
| M1: Threat Model & Security Gates | Analysis & Security | `docs/THREAT_MODEL.md`, attack test criteria | None | Completed |
| M2: Protocol & System Spec | Design & Spec | `docs/SPEC.md`, `docs/ARCHITECTURE.md` | M1 | Completed |
| M3: Cryptographic Kernel | Execution | `aegismesh/core/crypto.py`, `aegismesh/core/envelope.py` | M2 | Completed |
| M4: Append-Only Merkle Log | Execution | `aegismesh/core/merkle.py` | M2 | Completed |
| M5: Zero-Trust Node & WAL Queue | Execution | `aegismesh/core/queue.py`, `aegismesh/core/node.py` | M3, M4 | Completed |
| M6: CLI & Offline Verifier UI | Execution | `aegismesh/cli.py`, `verifier-ui/index.html` | M3, M4, M5 | Completed |
| M7: Packaging & CI/CD | Execution | `Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `pyproject.toml`, `README.md` | M6 | Completed |
| M8: Audit, Simulation & Benchmarks | Audit & Delivery | `tests/*`, `tests/benchmarks/run_benchmarks.py`, `aegismesh-v0.1.0.zip` | M1–M7 | Completed |

## 4. Release v0.1.0 Acceptance Gates
- [x] Zero mock cryptography or stubbed verification paths.
- [x] 100% pass rate across unit, integration, CLI, and adversarial security tests.
- [x] Live 3-node offline-partition and recovery simulation matching Merkle roots across University, Ministry, and Verifier nodes.
- [x] Real measured benchmarks documented in `README.md`.
- [x] Reproducible release archive `aegismesh-v0.1.0.zip`.

## 5. Post-v0.1.0 Roadmap (v0.2.0)
- Go reference kernel implementation with wire-level compatibility against `AEGIS-RFC-0001`.
- CBOR/COSE binary encoding option alongside JSON/SD-JWT for ultra-low-bandwidth links (SMS/LoRa/QR).
- Mutual TLS (mTLS) transport wrapper and hardware security module (PKCS#11 / YubiHSM) key backend.
- Gossip-based multi-hop Merkle root checkpointing and threshold witness co-signing.
