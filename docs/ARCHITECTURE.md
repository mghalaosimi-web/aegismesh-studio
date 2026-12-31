# AegisMesh System Architecture

## 1. Architectural Overview

AegisMesh separates **cryptographic verification** (stateless, 100% offline) from **institutional data exchange** (asynchronous, store-and-forward over unreliable networks).

```text
+--------------------+      Signed Envelope (HTTP / Offline Sync)      +--------------------+
|  University Node   | ==============================================> |   Ministry Node    |
|  - Ed25519 Keys    |                                                 |  - Ed25519 Keys    |
|  - SQLite WAL Out  | <============================================== |  - SQLite WAL In   |
|  - Merkle Log      |      Signed Envelope + Merkle Root Sync         |  - Merkle Log      |
+--------------------+                                                 +--------------------+
          |                                                                       |
          | SD-JWT Credential + Signed Revocation Bitstring (Offline)             |
          v                                                                       v
+-------------------------------------------------------------------------------------------+
|                              Verifier Node & Offline Web UI                               |
|   - Zero Internet Required | Ed25519 Verification | Selective Disclosure | Bitstring      |
+-------------------------------------------------------------------------------------------+
```

## 2. Core Modules

1. **`aegismesh/core/crypto.py`**
   - Ed25519 key lifecycle (`generate_keypair`, `key_id_from_public`, `sign_bytes`, `verify_bytes`).
   - Deterministic canonical JSON & bounded zlib compression (`AGZ1` framing with decompression bomb cap).
   - `SD-JWT` issuance, holder-side selective disclosure filtering, and strict offline verification.
   - `RevocationList` bitstring builder, signer, and offline verifier.
2. **`aegismesh/core/envelope.py`**
   - `SignedEnvelope` construction, domain-separated Ed25519 signing, and stateless cryptographic validation.
3. **`aegismesh/core/merkle.py`**
   - Append-only RFC 6962 Merkle Tree supporting `append`, `root_hex`, `inclusion_proof`, `verify_inclusion_proof`, `consistency_proof`, and `verify_consistency_proof`.
4. **`aegismesh/core/queue.py`**
   - SQLite WAL persistence layer (`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`) managing:
     - `outbox` (store-and-forward delivery queue with idempotent `msg_id` and retry counters).
     - `inbox` (deduplicated received envelopes).
     - `seen_nonces` (persistent anti-replay database).
     - `audit_log` (immutable append-only log backing the node's Merkle Tree).
5. **`aegismesh/core/node.py`**
   - Zero-trust `AegisNode` runtime coordinating identity, trust store, replay defense, store-and-forward sync, Merkle audit verification, and a built-in multithreaded HTTP transport server.
6. **`aegismesh/cli.py`**
   - Operator CLI (`keygen`, `issue`, `verify`, `send`, `sync`, `audit`, `serve`).
7. **`verifier-ui/index.html`**
   - Zero-dependency local HTML/JS offline verifier implementing native SHA-256 and RFC 8032 Ed25519 verification in pure JavaScript (works directly from `file://` with no internet or external CDN).

## 3. Store-and-Forward State Machine

1. **Enqueue (Offline-Safe):** Node constructs `SignedEnvelope`, appends canonical audit record to local Merkle log + SQLite `audit_log`, and persists envelope in `outbox` with `status = 'PENDING'`.
2. **Partition / Disconnect:** Delivery attempts fail gracefully; `attempts` increments while `status` remains `'PENDING'`. Zero messages are dropped.
3. **Reconnect & Sync:** `sync_outbox()` transmits all `PENDING` envelopes. Receiving node verifies signature, freshness, and nonce uniqueness, commits to `inbox` + `seen_nonces` + `audit_log` atomically, and returns HTTP `200 OK` (or idempotent ACK on duplicate `msg_id`).
4. **Convergence Audit:** Nodes exchange canonical audit log entries or Merkle roots and validate append-only growth via `verify_consistency_proof()`.
