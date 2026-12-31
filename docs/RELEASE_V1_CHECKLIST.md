# AegisMesh `v1.0.0` Release Readiness Checklist & Next-Phase Roadmap

## 1. Pre-Release Verification & Security Gates
- [x] **Core v0.1.0 & v0.2.0 Test Suite:** `20/20` unit, integration, and red-team tests passing (`1.95s`).
- [x] **Cycle 1–4 Hardening Suites Authored:**
  - `tests/test_codec_fuzz_cbor.py` (500 property-based trees, 1,000 corrupted binary fuzz inputs, QR/SMS/LoRa MTUs, RFC 8949 CBOR & RFC 9052 `COSE_Sign1`).
  - `tests/test_governance_revocation_v2.py` (`k-of-n` dual-quorum witness rotation, `EquivocationAlert` fraud proofs, compacted revocation hash-chain anti-rollback).
  - `tests/test_relay_adaptive_sync.py` (Multi-hop `AEGR` `.aegispack` custody chain, adaptive `2G`/`SATELLITE`/`AIR_GAPPED` sync profiles, Prometheus telemetry).
  - `tests/test_fault_injection_wal_clock.py` + `tests/golden_vectors.json` + `tests/verify_golden_parity.mjs` (SQLite WAL power-loss & torn-tail recovery, `±300s` clock skew boundaries, Python ↔ JS 100% parity).
- [ ] **Local / CI Execution Gate:** Run full combined test suite (`PYTHONPATH=. pytest -v tests/` and `node tests/verify_golden_parity.mjs`) with 0 failures before tagging `v1.0.0`.
- [ ] **Static Analysis:** Run `ruff check aegismesh tests` and `mypy --strict aegismesh`.

## 2. PyPI Distribution (`aegismesh==1.0.0`)
- [ ] Bump `version = "1.0.0"` in `pyproject.toml` and verify `requires-python = ">=3.11"` with minimal runtime dependency (`cryptography>=38.0`).
- [ ] Build sdist + wheel (`python -m build`) and validate metadata (`twine check dist/*`).
- [ ] Configure GitHub Actions **PyPI Trusted Publishing (OIDC)** — zero long-lived API tokens stored in repository secrets.

## 3. Docker Multi-Arch & Hardened Container Release
- [ ] Build and push multi-arch images (`linux/amd64`, `linux/arm64`) using `docker buildx`.
- [ ] Enforce non-root execution (`USER 10001:10001`), read-only root filesystem (writable `/data` volume for SQLite WAL only), and `/healthz` probe.
- [ ] Run 3-node `docker-compose.yml` integration smoke test (University, Ministry, Verifier blackout → WAL sync → Merkle root convergence).

## 4. Supply Chain Security (SBOM & Attestations)
- [ ] Generate **CycloneDX** (`sbom.cdx.json`) and **SPDX** (`sbom.spdx.json`) bills of materials for both Python wheel and Docker image.
- [ ] Sign release artifacts and container digests via **Sigstore Cosign** (keyless OIDC) and publish SHA-256 `CHECKSUMS.txt`.
- [ ] Publish `SECURITY.md` with responsible disclosure policy and cryptographic threat model (`docs/THREAT_MODEL.md`).

## 5. Next-Phase Roadmap (`v1.1.0` → `v2.0.0`)
1. **`v1.1.0` — Go Reference Kernel (`CGO_ENABLED=0`):** Implement `aegismesh-go` per `docs/GO_KERNEL_BLUEPRINT.md` with 100% `golden_vectors.json` parity for low-memory edge routers.
2. **`v1.2.0` — Hardware Key Custody:** PKCS#11 / YubiHSM / TPM 2.0 signer plugin interface so institutional root keys never leave hardware modules.
3. **`v1.3.0` — LoRaWAN & SMS Gateway Daemon:** Field transport adapter chunking `COSE_Sign1` + `AEGISQ1` frames over serial LoRa/Meshtastic and GSM modems.
4. **`v2.0.0` — Post-Quantum Hybrid Signatures:** Dual-signature mode combining `Ed25519` + `ML-DSA-65` (FIPS 204) for long-lived sovereign identity credentials (20+ year validity).
