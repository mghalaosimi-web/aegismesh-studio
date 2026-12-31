# AegisMesh Operational Runbook & Migration Guide (`v0.2.0` → `v2.5.0 GA`)

**Document ID:** `AEGIS-OPS-0001`  
**Version:** `v2.5.0 GA`  
**Runtime:** Python `>=3.11` stdlib + `cryptography>=38.0.0` (Zero additional runtime dependencies)

## 1. Pre-Flight Environment & Health Verification
Before placing an `AegisNode` into service, run the built-in diagnostic doctor and verify endpoints:
```bash
aegismesh --version
aegismesh doctor --db ./data/node.db --key ./keys/node.json
```
Verify live HTTP probes once the node is running:
- **Liveness:** `GET /healthz` → HTTP `200`, `{"status": "ok", ...}`
- **Readiness:** `GET /readyz` → HTTP `200`, `{"status": "ready", "checks": {"wal": "wal", "merkle_integrity": true, ...}}`
- **Prometheus Scrape:** `GET /metrics/prometheus` (`text/plain; version=0.0.4`)
- **OTLP/JSON Export:** `GET /metrics/otlp` (`application/json`)

## 2. Standard Operating Procedures (SOPs)

### SOP-1: SQLite WAL Backup & Crash Recovery
1. Never copy raw `.db` files without checkpointing WAL first. Run a safe online backup using SQLite's backup API or `PRAGMA wal_checkpoint(TRUNCATE);` during a brief drain window.
2. After an abrupt power loss, restart `AegisNode`. SQLite WAL automatically recovers committed transactions and discards torn tails; confirm integrity immediately via `aegismesh audit --db ./data/node.db` (`integrity_ok: true`).

### SOP-2: Witness Quorum Epoch Rotation (`k-of-n`)
1. Generate the next epoch proposal (`epoch + 1`) signed by both `k_old` outgoing witnesses and `k_new` incoming witnesses using `WitnessQuorumEpoch.propose_rotation(...)`.
2. Apply via `QuorumEpochStateMachine.apply_rotation(...)` and persist with `queue.save_quorum_epoch(...)`.
3. **Guardrails:** The state machine rejects epoch skips (`epoch != current + 1`), rollbacks, Sybil duplicate votes, and threshold downgrades below `min_threshold_floor`.

### SOP-3: Equivocation Quarantine & Incident Response
1. When two conflicting `SignedTreeHead` checkpoints at the same `tree_size` are detected, construct an `EquivocationAlert` fraud proof and persist it via `queue.record_equivocation_alert(...)`.
2. The offending `log_id` is permanently quarantined in SQLite `equivocation_alerts` across restarts (`queue.is_log_quarantined(log_id) == True`).
3. Dispatch signed Ed25519 alerts to SIEM/incident receivers via `SignedWebhookDispatcher` (HTTPS-only allowlist; private IPs and cloud metadata endpoints are blocked by default).

### SOP-4: Dead-Letter Queue (DLQ) Operator Replay
1. Monitor `aegismesh_node_outbox_dead_letter` or `aegismesh_dlq_ratio` in Prometheus.
2. After resolving downstream peer connectivity, invoke `AdaptiveSyncController.requeue_dlq_batch(max_items=50, extra_attempts=3)` — the operation is idempotent and resets retry budgets cleanly without duplicating delivered envelopes.

### SOP-5: Air-Gapped `.aegispack` Sneakernet Relay
1. Export signed bundles with `aegismesh pack` (Ed25519 signature verified **before** streaming 20x-bounded zlib decompression).
2. For multi-hop national relays, wrap in `AEGR` via `pack_relay_bundle` and forward via `relay_forward_bundle` (loop detection, `max_hops` TTL, and route-header immutability enforced automatically).

## 3. Migration Guide: `v0.2.0` → `v2.5.0 GA`

`v2.5.0 GA` is **100% schema-additive and wire-backward-compatible** with `v0.2.0` SQLite WAL databases and Ed25519 keys.

### Step-by-Step Upgrade
1. **Verify Baseline Integrity:** Run `aegismesh audit` on the `v0.2.0` node and record `tree_size` and `merkle_root`.
2. **Cold Backup:** Stop the node service and copy `node.db`, `node.db-wal`, `node.db-shm`, and `./keys/` to an encrypted offline backup volume.
3. **Install `v2.5.0 GA`:**
   ```bash
   pip install --upgrade --no-deps .
   ```
4. **Automatic Additive Schema Migration:** On first startup, `StoreAndForwardQueue._init_schema()` executes `CREATE TABLE IF NOT EXISTS` for the new `v2.x` tables (`equivocation_alerts`, `quorum_epochs`, `bundle_imports`, `peer_circuit_state`, `revocation_state`) without altering existing `outbox`, `inbox`, `seen_nonces`, `audit_log`, or `checkpoints` rows.
5. **Post-Upgrade Verification:**
   - Run `aegismesh audit` and confirm `tree_size` and `merkle_root` match Step 1 bit-for-bit.
   - Verify `GET /readyz` returns HTTP `200` and `GET /metrics/prometheus` exposes `aegismesh_node_merkle_tree_size`.
   - Verify release integrity with `aegismesh sbom` or `verify_release_manifest(...)`.
