"""Zero-Trust AegisMesh Exchange Node with Store-and-Forward Sync, Merkle Audit & Live Telemetry."""

from __future__ import annotations

import json
import sqlite3
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from aegismesh.core.crypto import (
    AegisCryptoError,
    InvalidSignatureError,
    KeyPair,
    b64url_decode,
    canonical_json,
    key_id_from_public,
)
from aegismesh.core.envelope import create_signed_envelope, verify_signed_envelope
from aegismesh.core.merkle import MerkleTree, hash_leaf
from aegismesh.core.queue import StoreAndForwardQueue
from aegismesh.core.telemetry_server import DefaultTelemetryProvider


class ReplayAttackError(AegisCryptoError):
    """Raised when a duplicate nonce or replayed message is detected."""


class UntrustedPeerError(AegisCryptoError):
    """Raised when a sender is not present in the node's pinned trust store."""


class LogTamperingError(AegisCryptoError):
    """Raised when SQLite audit log contents diverge from Merkle hashes or checkpoints."""


def http_transport(peer_url: str, envelope: dict[str, Any], timeout: float = 5.0) -> dict[str, Any]:
    """Send a SignedEnvelope over HTTP POST to a peer node's /v1/receive endpoint."""
    url = peer_url.rstrip("/") + "/v1/receive"
    data = json.dumps(envelope).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class AegisNode:
    """Sovereign zero-trust exchange node with offline WAL queue, Merkle audit log, and Prometheus/OTLP telemetry."""

    def __init__(
        self,
        name: str,
        keypair: KeyPair,
        db_path: str | Path,
        max_skew_seconds: int = 300,
    ) -> None:
        self.name = name
        self.keypair = keypair
        self.node_id = keypair.key_id
        self.max_skew_seconds = max_skew_seconds
        self.queue = StoreAndForwardQueue(db_path)
        self.trust_store: dict[str, bytes] = {self.node_id: self.keypair.public_key_raw}
        self.peer_urls: dict[str, str] = {}
        self.merkle = MerkleTree()
        self.telemetry = DefaultTelemetryProvider(service_version="2.5.0")
        self._rebuild_merkle_from_db()

    def close(self) -> None:
        self.queue.close()

    def register_peer(
        self,
        peer_public_key_raw: bytes,
        peer_url: str | None = None,
    ) -> str:
        """Pin a trusted peer's Ed25519 public key and optional endpoint URL."""
        peer_id = key_id_from_public(peer_public_key_raw)
        self.trust_store[peer_id] = peer_public_key_raw
        if peer_url:
            self.peer_urls[peer_id] = peer_url
        return peer_id

    def register_peer_b64(self, public_key_b64: str, peer_url: str | None = None) -> str:
        return self.register_peer(b64url_decode(public_key_b64), peer_url=peer_url)

    def _rebuild_merkle_from_db(self) -> None:
        self.merkle = MerkleTree()
        for row in self.queue.get_all_audit_entries():
            self.merkle.append(row["entry_json"].encode("utf-8"))

    def _append_audit_record(self, event_id: str, record: dict[str, Any]) -> tuple[int, str]:
        entry_bytes = canonical_json(record)
        idx, _, inserted = self.queue.append_audit_entry(event_id, entry_bytes)
        if inserted:
            self.merkle.append(entry_bytes)
            self.queue.save_checkpoint(len(self.merkle), self.merkle.root_hex())
            self.telemetry.inc("aegismesh_wal_records_total")
        return idx, self.merkle.root_hex()

    @staticmethod
    def _canonical_exchange_record(envelope: dict[str, Any]) -> dict[str, Any]:
        """Deterministic exchange record identical on sender, receiver, and synced auditors."""
        return {
            "msg_id": envelope["msg_id"],
            "sender": envelope["sender"],
            "recipient": envelope["recipient"],
            "timestamp": envelope["timestamp"],
            "nonce": envelope["nonce"],
            "payload_sha256": envelope["payload_sha256"],
            "sig": envelope["sig"],
        }

    def send_message(
        self,
        recipient_id: str,
        payload: dict[str, Any],
        peer_url: str | None = None,
        compress: bool = True,
        transport: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Sign, audit-log, enqueue in SQLite WAL, and optionally attempt immediate delivery."""
        envelope = create_signed_envelope(
            sender_keypair=self.keypair,
            recipient_id=recipient_id,
            payload=payload,
            compress=compress,
        )
        target_url = peer_url or self.peer_urls.get(recipient_id)
        record = self._canonical_exchange_record(envelope)
        leaf_index, merkle_root = self._append_audit_record(envelope["msg_id"], record)
        self.queue.enqueue_outbox(
            msg_id=envelope["msg_id"],
            recipient=recipient_id,
            envelope=envelope,
            peer_url=target_url,
        )
        self.telemetry.inc("aegismesh_outbox_enqueued_total")

        delivered = False
        error_msg: str | None = None
        if transport is not None and target_url:
            try:
                transport(target_url, envelope)
                self.queue.mark_delivered(envelope["msg_id"])
                self.telemetry.inc("aegismesh_outbox_delivered_total")
                delivered = True
            except Exception as exc:
                error_msg = str(exc)
                self.queue.record_delivery_failure(envelope["msg_id"], error_msg)
                self.telemetry.inc("aegismesh_outbox_failed_total")

        return {
            "msg_id": envelope["msg_id"],
            "delivered": delivered,
            "queued": not delivered,
            "error": error_msg,
            "leaf_index": leaf_index,
            "merkle_root": merkle_root,
            "envelope": envelope,
        }

    def receive_envelope(
        self,
        envelope: dict[str, Any],
        now: int | None = None,
    ) -> dict[str, Any]:
        """Zero-trust receive: verify pinned sender, signature, skew, and anti-replay nonce."""
        sender_id = envelope.get("sender")
        if not sender_id or sender_id not in self.trust_store:
            self.telemetry.inc("aegismesh_untrusted_blocked_total")
            raise UntrustedPeerError(f"Sender {sender_id!r} is not in pinned trust store")

        nonce = envelope.get("nonce")
        if not nonce or self.queue.is_nonce_seen(nonce):
            self.telemetry.inc("aegismesh_replay_blocked_total")
            raise ReplayAttackError(f"Replay attack detected: nonce {nonce!r} already seen")

        sender_pub = self.trust_store[sender_id]
        payload = verify_signed_envelope(
            envelope=envelope,
            sender_public_key_raw=sender_pub,
            expected_recipient_id=self.node_id,
            max_skew_seconds=self.max_skew_seconds,
            now=now,
        )

        try:
            self.queue.record_inbound(envelope, payload)
        except sqlite3.IntegrityError as exc:
            self.telemetry.inc("aegismesh_replay_blocked_total")
            raise ReplayAttackError(f"Replay or duplicate message rejected: {exc}") from exc

        record = self._canonical_exchange_record(envelope)
        leaf_index, merkle_root = self._append_audit_record(envelope["msg_id"], record)
        self.telemetry.inc("aegismesh_inbound_accepted_total")
        return {
            "accepted": True,
            "msg_id": envelope["msg_id"],
            "sender": sender_id,
            "payload": payload,
            "leaf_index": leaf_index,
            "merkle_root": merkle_root,
        }

    def sync_outbox(
        self,
        transport: Callable[[str, dict[str, Any]], dict[str, Any]] = http_transport,
    ) -> dict[str, Any]:
        """Flush all PENDING WAL outbox messages when connectivity returns."""
        pending = self.queue.get_pending_outbox()
        delivered_ids: list[str] = []
        failed_ids: list[dict[str, str]] = []

        for item in pending:
            target_url = item["peer_url"] or self.peer_urls.get(item["recipient"])
            if not target_url:
                err = f"No peer URL configured for {item['recipient']}"
                self.queue.record_delivery_failure(item["msg_id"], err)
                self.telemetry.inc("aegismesh_outbox_failed_total")
                failed_ids.append({"msg_id": item["msg_id"], "error": err})
                continue
            try:
                transport(target_url, item["envelope"])
                self.queue.mark_delivered(item["msg_id"])
                self.telemetry.inc("aegismesh_outbox_delivered_total")
                delivered_ids.append(item["msg_id"])
            except Exception as exc:
                self.queue.record_delivery_failure(item["msg_id"], str(exc))
                self.telemetry.inc("aegismesh_outbox_failed_total")
                failed_ids.append({"msg_id": item["msg_id"], "error": str(exc)})

        return {
            "attempted": len(pending),
            "delivered": len(delivered_ids),
            "failed": len(failed_ids),
            "delivered_ids": delivered_ids,
            "failed_details": failed_ids,
            "remaining_pending": self.queue.count_outbox("PENDING"),
        }

    def sync_audit_entries(self, entries: list[dict[str, Any]]) -> dict[str, Any]:
        """Deterministically merge verified exchange audit records to converge Merkle roots."""
        merged: dict[str, dict[str, Any]] = {}
        for row in self.queue.get_all_audit_entries():
            rec = json.loads(row["entry_json"])
            merged[rec["msg_id"]] = rec
        added = 0
        for rec in entries:
            msg_id = rec["msg_id"]
            if msg_id not in merged:
                merged[msg_id] = rec
                added += 1

        ordered = sorted(merged.values(), key=lambda r: (int(r["timestamp"]), str(r["msg_id"])))
        tree = MerkleTree([canonical_json(r) for r in ordered])
        return {
            "merged_count": len(ordered),
            "added": added,
            "converged_merkle_root": tree.root_hex(),
        }

    def audit_state(self, raise_on_tamper: bool = False) -> dict[str, Any]:
        """Recompute Merkle tree from SQLite audit_log and detect any tampering."""
        rows = self.queue.get_all_audit_entries()
        rebuilt = MerkleTree()
        tampered_seqs: list[int] = []

        for row in rows:
            entry_bytes = row["entry_json"].encode("utf-8")
            computed_leaf = hash_leaf(entry_bytes).hex()
            if computed_leaf != row["leaf_hash"]:
                tampered_seqs.append(row["seq"])
            rebuilt.append(entry_bytes)

        recomputed_root = rebuilt.root_hex()
        checkpoint = self.queue.get_latest_checkpoint()
        checkpoint_ok = True
        if checkpoint is not None:
            if checkpoint["tree_size"] == len(rebuilt):
                checkpoint_ok = checkpoint["merkle_root"] == recomputed_root
            elif checkpoint["tree_size"] > len(rebuilt):
                checkpoint_ok = False
            else:
                checkpoint_ok = rebuilt.root_hex(checkpoint["tree_size"]) == checkpoint["merkle_root"]

        in_memory_ok = recomputed_root == self.merkle.root_hex()
        integrity_ok = (len(tampered_seqs) == 0) and checkpoint_ok and in_memory_ok

        if raise_on_tamper and not integrity_ok:
            raise LogTamperingError(
                f"Audit log tampering detected on node {self.name}: "
                f"tampered_seqs={tampered_seqs}, checkpoint_ok={checkpoint_ok}"
            )

        return {
            "node": self.name,
            "node_id": self.node_id,
            "journal_mode": self.queue.journal_mode(),
            "tree_size": len(rebuilt),
            "merkle_root": recomputed_root,
            "integrity_ok": integrity_ok,
            "tampered_seqs": tampered_seqs,
            "checkpoint_ok": checkpoint_ok,
            "pending_outbox": self.queue.count_outbox("PENDING"),
            "delivered_outbox": self.queue.count_outbox("DELIVERED"),
            "inbox_count": len(self.queue.list_inbox()),
        }

    def export_audit_records(self) -> list[dict[str, Any]]:
        return [json.loads(r["entry_json"]) for r in self.queue.get_all_audit_entries()]

    def export_prometheus_metrics(self) -> str:
        """Export live Prometheus exposition metrics combining node counters and WAL gauges."""
        base = self.telemetry.prometheus_text().rstrip("\n")
        extra = [
            "# HELP aegismesh_node_merkle_tree_size Current append-only Merkle tree leaf count",
            "# TYPE aegismesh_node_merkle_tree_size gauge",
            f'aegismesh_node_merkle_tree_size{{node="{self.name}"}} {len(self.merkle)}',
            "# HELP aegismesh_node_outbox_pending Pending messages in SQLite WAL outbox",
            "# TYPE aegismesh_node_outbox_pending gauge",
            f'aegismesh_node_outbox_pending{{node="{self.name}"}} {self.queue.count_outbox("PENDING")}',
            "# HELP aegismesh_node_outbox_dead_letter Dead-letter messages in SQLite WAL outbox",
            "# TYPE aegismesh_node_outbox_dead_letter gauge",
            f'aegismesh_node_outbox_dead_letter{{node="{self.name}"}} {self.queue.count_outbox("DEAD_LETTER")}',
            "# HELP aegismesh_node_trusted_peers Total pinned Ed25519 peers in trust store",
            "# TYPE aegismesh_node_trusted_peers gauge",
            f'aegismesh_node_trusted_peers{{node="{self.name}"}} {len(self.trust_store)}',
        ]
        return base + "\n" + "\n".join(extra) + "\n"

    def export_otlp_metrics(self) -> dict[str, Any]:
        """Export OTLP/JSON telemetry payload enriched with node identity attributes."""
        doc = self.telemetry.otlp_json()
        attrs = doc["resourceMetrics"][0]["resource"]["attributes"]
        attrs.append({"key": "aegismesh.node.name", "value": {"stringValue": self.name}})
        attrs.append({"key": "aegismesh.node.id", "value": {"stringValue": self.node_id}})
        return doc

    def create_http_server(self, host: str = "0.0.0.0", port: int = 8080) -> ThreadingHTTPServer:
        """Create HTTP server exposing /health, /healthz, /readyz, /metrics/prometheus, /metrics/otlp, /v1/receive, /v1/audit."""
        node = self

        class AegisHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Keep stdout clean for CLI/tests

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def _send_text(self, code: int, content_type: str, text: str) -> None:
                body = text.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                node.telemetry.inc("aegismesh_http_requests_total")
                if self.path in ("/health", "/healthz"):
                    self._send_json(200, {"status": "ok", "node": node.name, "node_id": node.node_id})
                elif self.path == "/readyz":
                    state = node.audit_state()
                    ready = bool(state["integrity_ok"])
                    self._send_json(
                        200 if ready else 503,
                        {
                            "status": "ready" if ready else "not_ready",
                            "checks": {
                                "wal": state["journal_mode"],
                                "merkle_integrity": state["integrity_ok"],
                                "tree_size": state["tree_size"],
                            },
                        },
                    )
                elif self.path in ("/metrics", "/metrics/prometheus"):
                    self._send_text(
                        200,
                        "text/plain; version=0.0.4; charset=utf-8",
                        node.export_prometheus_metrics(),
                    )
                elif self.path == "/metrics/otlp":
                    self._send_json(200, node.export_otlp_metrics())
                elif self.path == "/v1/audit":
                    self._send_json(200, node.audit_state())
                elif self.path == "/v1/audit/records":
                    self._send_json(200, {"records": node.export_audit_records()})
                else:
                    self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                node.telemetry.inc("aegismesh_http_requests_total")
                if self.path != "/v1/receive":
                    self._send_json(404, {"error": "not found"})
                    return
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                try:
                    envelope = json.loads(raw.decode("utf-8"))
                    res = node.receive_envelope(envelope)
                    self._send_json(200, res)
                except ReplayAttackError as exc:
                    self._send_json(409, {"error": str(exc), "code": "REPLAY_DETECTED"})
                except (UntrustedPeerError, InvalidSignatureError) as exc:
                    self._send_json(403, {"error": str(exc), "code": "UNAUTHORIZED"})
                except Exception as exc:
                    self._send_json(400, {"error": str(exc), "code": "BAD_REQUEST"})

        return ThreadingHTTPServer((host, port), AegisHandler)
