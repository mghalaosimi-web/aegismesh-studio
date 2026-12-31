"""SQLite WAL durable Store-and-Forward Queue, DLQ, Circuit Breaker, Replay & Anti-Rollback Guards (v0.2.0)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from aegismesh.core.bundle import BundleReplayError
from aegismesh.core.crypto import AegisCryptoError, RevocationList, canonical_json
from aegismesh.core.merkle import hash_leaf


class RevocationRollbackError(AegisCryptoError):
    """Raised when an older revocation list sequence number is replayed."""


class RevocationEquivocationError(AegisCryptoError):
    """Raised when two different revocation lists share the same sequence number."""


class StoreAndForwardQueue:
    """Crash-safe SQLite WAL persistence for offline-resilient AegisMesh nodes (v0.2.0)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=FULL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS outbox (
                    msg_id TEXT PRIMARY KEY,
                    recipient TEXT NOT NULL,
                    peer_url TEXT,
                    envelope_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    next_retry_at REAL NOT NULL DEFAULT 0,
                    last_error TEXT,
                    dead_letter_reason TEXT,
                    created_at REAL NOT NULL,
                    delivered_at REAL
                );

                CREATE TABLE IF NOT EXISTS inbox (
                    msg_id TEXT PRIMARY KEY,
                    sender TEXT NOT NULL,
                    nonce TEXT NOT NULL UNIQUE,
                    timestamp INTEGER NOT NULL,
                    envelope_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    received_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS seen_nonces (
                    nonce TEXT PRIMARY KEY,
                    seen_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    leaf_hash TEXT NOT NULL,
                    entry_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS merkle_checkpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tree_size INTEGER NOT NULL,
                    merkle_root TEXT NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS peer_circuit_state (
                    peer_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL DEFAULT 'CLOSED',
                    failure_count INTEGER NOT NULL DEFAULT 0,
                    open_until REAL NOT NULL DEFAULT 0,
                    equivocated INTEGER NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS revocation_state (
                    issuer_id TEXT PRIMARY KEY,
                    highest_seq INTEGER NOT NULL,
                    list_sha256 TEXT NOT NULL,
                    signed_doc_json TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS equivocation_alerts (
                    alert_id TEXT PRIMARY KEY,
                    log_id TEXT NOT NULL,
                    origin_pubkey_b64 TEXT NOT NULL,
                    alert_json TEXT NOT NULL,
                    recorded_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS quorum_epochs (
                    epoch INTEGER PRIMARY KEY,
                    threshold INTEGER NOT NULL,
                    epoch_hash TEXT NOT NULL,
                    epoch_json TEXT NOT NULL,
                    recorded_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS bundle_imports (
                    bundle_id TEXT PRIMARY KEY,
                    issuer_node_id TEXT NOT NULL,
                    file_sha256 TEXT NOT NULL,
                    imported_at REAL NOT NULL
                );
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def journal_mode(self) -> str:
        with self._lock:
            row = self._conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]).lower() if row else ""

    # --- Outbox (Store-and-Forward + Adaptive Backoff + DLQ) ---

    def enqueue_outbox(
        self,
        msg_id: str,
        recipient: str,
        envelope: dict[str, Any],
        peer_url: str | None = None,
        max_attempts: int = 5,
    ) -> bool:
        """Atomically persist an outbound envelope; returns False if already queued."""
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO outbox
                    (msg_id, recipient, peer_url, envelope_json, status, attempts,
                     max_attempts, next_retry_at, created_at)
                VALUES (?, ?, ?, ?, 'PENDING', 0, ?, ?, ?)
                """,
                (
                    msg_id,
                    recipient,
                    peer_url,
                    json.dumps(envelope, sort_keys=True),
                    int(max_attempts),
                    now,
                    now,
                ),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_pending_outbox(self, respect_backoff: bool = False) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            if respect_backoff:
                rows = self._conn.execute(
                    """
                    SELECT msg_id, recipient, peer_url, envelope_json, attempts, max_attempts, next_retry_at, created_at
                    FROM outbox
                    WHERE status = 'PENDING' AND next_retry_at <= ?
                    ORDER BY created_at ASC
                    """,
                    (now,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT msg_id, recipient, peer_url, envelope_json, attempts, max_attempts, next_retry_at, created_at
                    FROM outbox
                    WHERE status = 'PENDING'
                    ORDER BY created_at ASC
                    """
                ).fetchall()
            return [
                {
                    "msg_id": r["msg_id"],
                    "recipient": r["recipient"],
                    "peer_url": r["peer_url"],
                    "envelope": json.loads(r["envelope_json"]),
                    "attempts": r["attempts"],
                    "max_attempts": r["max_attempts"],
                    "next_retry_at": r["next_retry_at"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ]

    def mark_delivered(self, msg_id: str) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE outbox
                SET status = 'DELIVERED', attempts = attempts + 1,
                    delivered_at = ?, last_error = NULL
                WHERE msg_id = ?
                """,
                (time.time(), msg_id),
            )
            self._conn.commit()

    def record_delivery_failure(
        self,
        msg_id: str,
        error: str,
        base_backoff_sec: float = 1.0,
    ) -> str:
        """Increment attempt count, compute exponential backoff, and route to DEAD_LETTER if exhausted."""
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT attempts, max_attempts FROM outbox WHERE msg_id = ?",
                (msg_id,),
            ).fetchone()
            if not row:
                return "MISSING"
            new_attempts = int(row["attempts"]) + 1
            max_attempts = int(row["max_attempts"])
            if new_attempts >= max_attempts:
                self._conn.execute(
                    """
                    UPDATE outbox
                    SET status = 'DEAD_LETTER', attempts = ?, last_error = ?,
                        dead_letter_reason = 'MAX_ATTEMPTS'
                    WHERE msg_id = ?
                    """,
                    (new_attempts, error[:500], msg_id),
                )
                self._conn.commit()
                return "DEAD_LETTER"
            delay = min(300.0, base_backoff_sec * (2 ** min(new_attempts, 10)))
            self._conn.execute(
                """
                UPDATE outbox
                SET attempts = ?, next_retry_at = ?, last_error = ?
                WHERE msg_id = ?
                """,
                (new_attempts, now + delay, error[:500], msg_id),
            )
            self._conn.commit()
            return "PENDING"

    def list_dead_letters(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT msg_id, recipient, attempts, last_error, dead_letter_reason FROM outbox WHERE status = 'DEAD_LETTER'"
            ).fetchall()
            return [dict(r) for r in rows]

    def requeue_dead_letter(self, msg_id: str, extra_attempts: int = 3) -> bool:
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE outbox
                SET status = 'PENDING', max_attempts = max_attempts + ?,
                    next_retry_at = ?, dead_letter_reason = NULL
                WHERE msg_id = ? AND status = 'DEAD_LETTER'
                """,
                (int(extra_attempts), time.time(), msg_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def count_outbox(self, status: str | None = None) -> int:
        with self._lock:
            if status:
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM outbox WHERE status = ?", (status,)
                ).fetchone()
            else:
                row = self._conn.execute("SELECT COUNT(*) FROM outbox").fetchone()
            return int(row[0])

    # --- Per-Peer Circuit Breaker ---

    def allow_peer_request(self, peer_id: str, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT state, open_until, equivocated FROM peer_circuit_state WHERE peer_id = ?",
                (peer_id,),
            ).fetchone()
            if not row:
                return True
            if int(row["equivocated"]) == 1:
                return False
            if row["state"] == "OPEN":
                if ts >= float(row["open_until"]):
                    self._conn.execute(
                        "UPDATE peer_circuit_state SET state = 'HALF_OPEN', updated_at = ? WHERE peer_id = ?",
                        (ts, peer_id),
                    )
                    self._conn.commit()
                    return True
                return False
            return True

    def record_peer_failure(
        self,
        peer_id: str,
        failure_threshold: int = 3,
        open_seconds: float = 30.0,
        now: float | None = None,
    ) -> str:
        ts = time.time() if now is None else now
        with self._lock:
            row = self._conn.execute(
                "SELECT state, failure_count FROM peer_circuit_state WHERE peer_id = ?",
                (peer_id,),
            ).fetchone()
            count = (int(row["failure_count"]) + 1) if row else 1
            new_state = "OPEN" if count >= failure_threshold else "CLOSED"
            open_until = (ts + open_seconds) if new_state == "OPEN" else 0.0
            self._conn.execute(
                """
                INSERT INTO peer_circuit_state (peer_id, state, failure_count, open_until, equivocated, updated_at)
                VALUES (?, ?, ?, ?, 0, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                    state = excluded.state,
                    failure_count = excluded.failure_count,
                    open_until = excluded.open_until,
                    updated_at = excluded.updated_at
                """,
                (peer_id, new_state, count, open_until, ts),
            )
            self._conn.commit()
            return new_state

    def record_peer_success(self, peer_id: str, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO peer_circuit_state (peer_id, state, failure_count, open_until, equivocated, updated_at)
                VALUES (?, 'CLOSED', 0, 0, 0, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                    state = CASE WHEN equivocated = 1 THEN 'OPEN' ELSE 'CLOSED' END,
                    failure_count = 0,
                    open_until = 0,
                    updated_at = excluded.updated_at
                """,
                (peer_id, ts),
            )
            self._conn.commit()

    def quarantine_peer(self, peer_id: str, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO peer_circuit_state (peer_id, state, failure_count, open_until, equivocated, updated_at)
                VALUES (?, 'OPEN', 999, 0, 1, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                    state = 'OPEN', equivocated = 1, updated_at = excluded.updated_at
                """,
                (peer_id, ts),
            )
            self._conn.commit()

    # --- Anti-Rollback Revocation Persistence ---

    def apply_revocation_list(
        self,
        signed_doc: dict[str, Any],
        issuer_public_key_raw: bytes,
    ) -> RevocationList:
        """Verify signed RevocationList and enforce strict monotonic seq persistence in SQLite."""
        rl = RevocationList.verify_and_load(signed_doc, issuer_public_key_raw)
        canonical_doc = canonical_json(signed_doc)
        doc_sha = hashlib.sha256(canonical_doc).hexdigest()

        with self._lock:
            row = self._conn.execute(
                "SELECT highest_seq, list_sha256 FROM revocation_state WHERE issuer_id = ?",
                (rl.issuer_id,),
            ).fetchone()
            if row is not None:
                cur_seq = int(row["highest_seq"])
                cur_sha = str(row["list_sha256"])
                if rl.seq < cur_seq:
                    raise RevocationRollbackError(
                        f"Revocation rollback rejected: incoming seq={rl.seq} < pinned highest_seq={cur_seq}"
                    )
                if rl.seq == cur_seq:
                    if doc_sha != cur_sha:
                        raise RevocationEquivocationError(
                            f"Revocation equivocation: conflicting digest at seq={rl.seq}"
                        )
                    return rl

            self._conn.execute(
                """
                INSERT INTO revocation_state (issuer_id, highest_seq, list_sha256, signed_doc_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(issuer_id) DO UPDATE SET
                    highest_seq = excluded.highest_seq,
                    list_sha256 = excluded.list_sha256,
                    signed_doc_json = excluded.signed_doc_json,
                    updated_at = excluded.updated_at
                """,
                (rl.issuer_id, rl.seq, doc_sha, canonical_doc.decode("utf-8"), time.time()),
            )
            self._conn.commit()
            return rl

    def get_revocation_seq(self, issuer_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT highest_seq FROM revocation_state WHERE issuer_id = ?",
                (issuer_id,),
            ).fetchone()
            return int(row["highest_seq"]) if row else 0

    # --- Air-Gapped Bundle Replay Protection ---

    def record_bundle_import(self, bundle_id: str, issuer_node_id: str, file_sha256: str) -> None:
        """Atomically record imported .aegispack bundle; raises BundleReplayError on duplicate."""
        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO bundle_imports (bundle_id, issuer_node_id, file_sha256, imported_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (bundle_id, issuer_node_id, file_sha256, time.time()),
                )
                self._conn.commit()
            except sqlite3.IntegrityError as exc:
                raise BundleReplayError(f"Air-gapped bundle {bundle_id!r} already imported") from exc

    # --- Replay Protection & Inbox ---

    def is_nonce_seen(self, nonce: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM seen_nonces WHERE nonce = ?", (nonce,)
            ).fetchone()
            return row is not None

    def record_inbound(
        self,
        envelope: dict[str, Any],
        payload: dict[str, Any],
    ) -> bool:
        """Atomically record nonce + inbound message. Raises sqlite3.IntegrityError on replay."""
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO seen_nonces (nonce, seen_at) VALUES (?, ?)",
                (envelope["nonce"], now),
            )
            self._conn.execute(
                """
                INSERT INTO inbox
                    (msg_id, sender, nonce, timestamp, envelope_json, payload_json, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope["msg_id"],
                    envelope["sender"],
                    envelope["nonce"],
                    int(envelope["timestamp"]),
                    json.dumps(envelope, sort_keys=True),
                    json.dumps(payload, sort_keys=True),
                    now,
                ),
            )
            self._conn.commit()
            return True

    def list_inbox(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT msg_id, sender, nonce, timestamp, payload_json, received_at
                FROM inbox ORDER BY received_at ASC
                """
            ).fetchall()
            return [
                {
                    "msg_id": r["msg_id"],
                    "sender": r["sender"],
                    "nonce": r["nonce"],
                    "timestamp": r["timestamp"],
                    "payload": json.loads(r["payload_json"]),
                    "received_at": r["received_at"],
                }
                for r in rows
            ]

    # --- Append-Only Merkle Audit Log ---

    def append_audit_entry(self, event_id: str, entry_bytes: bytes) -> tuple[int, str, bool]:
        """Append canonical audit entry; returns (seq_index_0based, leaf_hash_hex, inserted)."""
        leaf_hex = hash_leaf(entry_bytes).hex()
        entry_text = entry_bytes.decode("utf-8")
        with self._lock:
            existing = self._conn.execute(
                "SELECT seq, leaf_hash FROM audit_log WHERE event_id = ?", (event_id,)
            ).fetchone()
            if existing:
                return int(existing["seq"]) - 1, str(existing["leaf_hash"]), False
            cur = self._conn.execute(
                """
                INSERT INTO audit_log (event_id, leaf_hash, entry_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (event_id, leaf_hex, entry_text, time.time()),
            )
            self._conn.commit()
            return int(cur.lastrowid) - 1, leaf_hex, True

    def get_all_audit_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT seq, event_id, leaf_hash, entry_json FROM audit_log ORDER BY seq ASC"
            ).fetchall()
            return [
                {
                    "seq": int(r["seq"]),
                    "event_id": str(r["event_id"]),
                    "leaf_hash": str(r["leaf_hash"]),
                    "entry_json": str(r["entry_json"]),
                }
                for r in rows
            ]

    def save_checkpoint(self, tree_size: int, merkle_root: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT INTO merkle_checkpoints (tree_size, merkle_root, created_at) VALUES (?, ?, ?)",
                (tree_size, merkle_root, time.time()),
            )
            self._conn.commit()

    def get_latest_checkpoint(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT tree_size, merkle_root, created_at FROM merkle_checkpoints ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            return {
                "tree_size": int(row["tree_size"]),
                "merkle_root": str(row["merkle_root"]),
                "created_at": float(row["created_at"]),
            }


    # --- Wave 3 (T14, T17): Persistent Equivocation Quarantine & Atomic Quorum Epochs ---

    def record_equivocation_alert(
        self,
        alert_id: str,
        log_id: str,
        origin_pubkey_b64: str,
        alert_doc: dict[str, Any],
    ) -> bool:
        """Atomically persist an EquivocationAlert and quarantine the offending log_id."""
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT OR IGNORE INTO equivocation_alerts
                    (alert_id, log_id, origin_pubkey_b64, alert_json, recorded_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (alert_id, log_id, origin_pubkey_b64, json.dumps(alert_doc, sort_keys=True), now),
            )
            self._conn.execute(
                """
                INSERT INTO peer_circuit_state
                    (peer_id, state, failure_count, open_until, equivocated, updated_at)
                VALUES (?, 'QUARANTINED', 1, 0, 1, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                    state = 'QUARANTINED',
                    equivocated = 1,
                    updated_at = excluded.updated_at
                """,
                (log_id, now),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def is_log_quarantined(self, log_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT state, equivocated FROM peer_circuit_state WHERE peer_id = ?",
                (log_id,),
            ).fetchone()
            return bool(row and (row["state"] == "QUARANTINED" or row["equivocated"] == 1))

    def list_equivocation_alerts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT alert_id, log_id, origin_pubkey_b64, alert_json, recorded_at FROM equivocation_alerts ORDER BY recorded_at ASC"
            ).fetchall()
            return [dict(r) for r in rows]

    def save_quorum_epoch(
        self,
        epoch: int,
        threshold: int,
        epoch_hash: str,
        epoch_doc: dict[str, Any],
    ) -> None:
        """Atomically persist monotonic witness quorum epoch; blocks rollback or epoch skipping."""
        now = time.time()
        with self._lock:
            row = self._conn.execute("SELECT MAX(epoch) AS max_e FROM quorum_epochs").fetchone()
            highest = int(row["max_e"]) if (row and row["max_e"] is not None) else 0
            if epoch <= highest:
                raise RevocationRollbackError(
                    f"Quorum epoch rollback rejected: {epoch} <= highest {highest}"
                )
            if highest > 0 and epoch != highest + 1:
                raise RevocationRollbackError(
                    f"Quorum epoch skip rejected: expected {highest + 1}, got {epoch}"
                )
            self._conn.execute(
                """
                INSERT INTO quorum_epochs (epoch, threshold, epoch_hash, epoch_json, recorded_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (epoch, threshold, epoch_hash, json.dumps(epoch_doc, sort_keys=True), now),
            )
            self._conn.commit()

    def get_highest_quorum_epoch(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT MAX(epoch) AS max_e FROM quorum_epochs").fetchone()
            return int(row["max_e"]) if (row and row["max_e"] is not None) else 0
