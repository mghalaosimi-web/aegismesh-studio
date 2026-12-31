# AegisMesh Threat Model (STRIDE) & 100% Pytest Traceability Matrix

**Document ID:** `AEGIS-SEC-0001`  
**Target Version:** `v2.4.0`  
**Scope:** Sovereign data exchange envelopes, Selective Disclosure (`SD-JWT`), RFC 8949/9052 Deterministic `CBOR`/`COSE_Sign1`, W3C Bitstring Status List v1.0, HSM/PQ-Hybrid Signers, Multi-Hop `.aegispack` (`AEGP`/`AEGR`) Relays, Witness Quorum Governance, and SQLite WAL Store-and-Forward Nodes.

## 1. Security Assumptions & Trust Boundaries

1. **Zero-Trust Network Boundary:** All network links (2G, LoRa, Satellite, USB sneakernet) between institutional nodes are treated as hostile, interceptable, reorderable, and subject to prolonged asymmetric blackouts.
2. **Cryptographic Root of Trust:** Each institution possesses an Ed25519 keypair (software or HSM/PKCS#11 backed, with optional PQ-Hybrid composite envelope). Public keys are pinned out-of-band or rotated via dual-signed `KeyRotationCert`.
3. **Offline Verification Boundary:** Verifiers operate with zero internet access using pinned issuer keys, W3C Bitstring Status Lists, and `k-of-n` witness-cosigned `SignedTreeHead` checkpoints.
4. **Local Storage Integrity:** Any post-hoc modification or rollback of SQLite WAL audit logs, revocation sequences, or quorum epochs is cryptographically detected and blocked.

## 2. STRIDE Threat-to-Pytest Traceability Matrix (100% Verified Coverage)

| Category | Threat Scenario | Concrete Mitigation in AegisMesh | Pytest Verification Gate |
| :--- | :--- | :--- | :--- |
| **S — Spoofing** | Credential or Envelope Forgery | Mandatory Ed25519 (RFC 8032) signature over canonical header+payload and envelope fields; untrusted senders rejected against pinned trust store. | `tests/test_security_attacks.py::test_mitm_recipient_swap_payload_swap_and_untrusted_sender_rejected` |
| **S — Spoofing** | HSM PIN Brute-Force / Unauthorized Slot Access | Constant-time PIN verification, lockout threshold, and bounded session TTL in `MockPKCS11HSMBridge`. | `tests/test_v2_enterprise.py::test_hsm_pin_lockout_session_expiry_and_key_expiry` |
| **S — Spoofing** | PQ-Hybrid Algorithm Downgrade | Strict algorithm pinning in `PQHybridSignerEnvelope` rejecting classical-only downgrade or tampered hybrid signatures. | `tests/test_v2_enterprise.py::test_pq_hybrid_composite_sign_verify_and_downgrade_defense` |
| **T — Tampering** | 1-Byte Credential / Disclosure Mutation | Ed25519 binds salted `_sd` SHA-256 digests; any 1-byte mutation fails signature or digest verification. | `tests/test_crypto.py::test_single_byte_tamper_rejected` |
| **T — Tampering** | SQLite Audit Log Modification or Fork | RFC 6962 Append-Only Merkle Tree (`0x00`/`0x01` domain separation) + consistency proofs detect modification or log forks. | `tests/test_security_attacks.py::test_merkle_log_tampering_detected_immediately`, `tests/test_merkle.py::test_consistency_proof_detects_fork_or_history_rewrite` |
| **T — Tampering** | Revocation List Forgery or Rollback | Signed monotonic `seq` + atomic SQLite WAL anti-rollback rejecting stale revocation sequences across restarts. | `tests/test_v2_redteam.py::test_rt02_revocation_rollback_blocked_across_sqlite_restart` |
| **T — Tampering** | Witness Split-View / Equivocation Attack | `k-of-n` witness quorum verification + `EquivocationAlert` fraud proof + persistent SQLite `equivocation_alerts` quarantine. | `tests/test_v2_redteam.py::test_rt01_split_view_rejected_by_witness_quorum_and_consistency`, `tests/test_governance_webhooks.py::test_persistent_equivocation_quarantine_and_quorum_epoch_anti_rollback` |
| **T — Tampering** | Non-Canonical CBOR / COSE_Sign1 AAD Bypass | RFC 8949 §4.2 deterministic CBOR parser (rejects duplicate keys, NaN/Inf, indefinite length) + mandatory `kid` and `external_aad` in `COSE_Sign1`. | `tests/test_codec_property_fuzz.py::test_rfc8949_deterministic_cbor_strict_rejections`, `tests/test_codec_property_fuzz.py::test_cose_sign1_aad_kid_and_unknown_crit_rejections` |
| **T — Tampering** | Supply-Chain Release Artifact Tampering | CycloneDX 1.5 SBOM + `SHA256SUMS` + Ed25519-signed `RELEASE_MANIFEST.json` fail-closed verifier. | `tests/test_v2_enterprise.py::test_sbom_manifest_roundtrip_and_tamper_detection` |
| **R — Repudiation** | Sender Denies Issuance or Transmission | Non-repudiable Ed25519 signatures logged in append-only Merkle trees with inclusion proofs + signed multi-hop `AEGR` custody chain. | `tests/test_merkle.py::test_inclusion_proofs_exhaustive_sizes_1_to_25`, `tests/test_queue_resilience.py::test_t20_aegr_multihop_custody_loop_ttl_and_route_immutability` |
| **I — Information Disclosure** | Citizen PII Over-Disclosure | Salted Selective Disclosure (`SD-JWT`) strips undisclosed claims before presentation; 128-bit salts block dictionary attacks. | `tests/test_crypto.py::test_selective_disclosure_hides_omitted_claims` |
| **D — Denial of Service** | Envelope / Bundle Replay & Clock Skew | 128-bit CSPRNG nonces persisted in SQLite `seen_nonces` + `bundle_imports` anti-replay + strict timestamp/TTL bounds. | `tests/test_security_attacks.py::test_replay_attack_blocked_and_persisted_across_restart`, `tests/test_fault_injection_wal_clock.py::test_boundary_clock_skew_300s_envelopes_and_sd_jwt_boundaries` |
| **D — Denial of Service** | Decompression Bomb (Zip Bomb) | Pre-decompression Ed25519 verification + streaming 64 KiB `decompress_bounded_zlib` enforcing 20x ratio & byte ceilings. | `tests/test_queue_resilience.py::test_t19_pre_decompression_signature_and_streaming_20x_zip_bomb_defense`, `tests/test_v2_enterprise.py::test_w3c_bitstring_status_list_roundtrip_zipbomb_and_eidas` |
| **D — Denial of Service** | Malformed Binary / QR / Telemetry Flood | 5,000-case deterministic fuzz-tested codecs + `TokenBucketLimiter` (HTTP 429) + per-peer circuit breaker & priority scheduling. | `tests/test_codec_property_fuzz.py::test_5000_case_deterministic_property_fuzz_bin_and_qr`, `tests/test_v2_enterprise.py::test_telemetry_server_endpoints_read_only_and_rate_limit` |
| **E — Elevation of Privilege** | Hostile Key Rotation / Witness Epoch Downgrade | Dual-threshold outgoing+incoming witness epoch signatures + monotonic `epoch + 1` and `min_threshold_floor` enforcement. | `tests/test_v2_redteam.py::test_rt03_hostile_key_rotation_and_registry_rollback_rejected`, `tests/test_governance_webhooks.py::test_quorum_epoch_state_machine_monotonic_and_floor_guard` |
| **E — Elevation of Privilege** | SSRF via Alert Webhooks | Strict HTTPS-only allowlist rejecting `file://`, private RFC 1918 IPs, and cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`). | `tests/test_governance_webhooks.py::test_signed_webhook_dispatcher_retry_verify_and_ssrf_defense` |

## 3. Mandatory Release Gates
Every release candidate MUST pass:
1. `pytest -q tests/` with `100%` pass rate (`0` failures), including `test_t25_python_and_go_blueprint_wire_constants_zero_drift` and `test_t27_stride_threat_model_100_percent_pytest_traceability`.
2. `node tests/verify_golden_parity.mjs` (`GOLDEN_PARITY_V2_100_PERCENT_PASSED`).
3. `tests/benchmarks/run_benchmarks.py` SLA gates (`lookup_p95_ms < 0.5 ms`).
