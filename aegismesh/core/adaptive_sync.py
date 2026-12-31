"""Adaptive Link-Speed Sync Profiles (LoRa / 2G / Satellite / Air-Gapped), Priority Scheduler & Circuit Breaker / DLQ Telemetry."""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from aegismesh.core.queue import StoreAndForwardQueue


class SyncPriority(IntEnum):
    """Control-plane priority classes (lower integer = dispatched first)."""

    EQUIVOCATION_ALERT = 0
    REVOCATION_DELTA = 1
    KEY_ROTATION = 1
    STH_CHECKPOINT = 2
    BULK_CREDENTIAL = 3


_TYPE_TO_PRIORITY: dict[str, SyncPriority] = {
    "EQUIVOCATION_ALERT": SyncPriority.EQUIVOCATION_ALERT,
    "FRAUD_PROOF": SyncPriority.EQUIVOCATION_ALERT,
    "REVOCATION_DELTA": SyncPriority.REVOCATION_DELTA,
    "REVOCATION_LIST": SyncPriority.REVOCATION_DELTA,
    "KEY_ROTATION": SyncPriority.KEY_ROTATION,
    "STH_CHECKPOINT": SyncPriority.STH_CHECKPOINT,
    "BULK_CREDENTIAL": SyncPriority.BULK_CREDENTIAL,
    "CREDENTIAL": SyncPriority.BULK_CREDENTIAL,
}


def classify_envelope_priority(item: dict[str, Any]) -> int:
    """Classify an outbox item into a deterministic SyncPriority tier."""
    env = item.get("envelope") or {}
    if isinstance(env, dict):
        explicit = env.get("priority")
        if isinstance(explicit, int) and 0 <= explicit <= 3:
            return explicit
        msg_type = str(
            env.get("msg_type") or env.get("type") or env.get("event_type") or ""
        ).upper()
        if msg_type in _TYPE_TO_PRIORITY:
            return int(_TYPE_TO_PRIORITY[msg_type])
    return int(SyncPriority.BULK_CREDENTIAL)


@dataclass(frozen=True)
class SyncLinkProfile:
    """Transport & retry tuning profile calibrated for constrained or disconnected links."""

    name: str
    transport_mode: str
    max_batch_messages: int
    max_payload_bytes: int
    base_backoff_sec: float
    max_attempts: int
    cb_failure_threshold: int
    cb_open_seconds: float
    compression_level: int


SYNC_PROFILES: dict[str, SyncLinkProfile] = {
    "LORA": SyncLinkProfile(
        name="LORA",
        transport_mode="LORA_FRAMED",
        max_batch_messages=3,
        max_payload_bytes=2048,  # Ultra-constrained sub-GHz burst
        base_backoff_sec=10.0,
        max_attempts=10,
        cb_failure_threshold=5,
        cb_open_seconds=90.0,
        compression_level=9,
    ),
    "2G": SyncLinkProfile(
        name="2G",
        transport_mode="HTTP_CHUNKED",
        max_batch_messages=5,
        max_payload_bytes=24 * 1024,  # 24 KiB per sync burst
        base_backoff_sec=4.0,
        max_attempts=8,
        cb_failure_threshold=4,
        cb_open_seconds=45.0,
        compression_level=9,
    ),
    "SATELLITE": SyncLinkProfile(
        name="SATELLITE",
        transport_mode="HTTP_PIPELINED",
        max_batch_messages=25,
        max_payload_bytes=256 * 1024,  # 256 KiB per high-BDP burst
        base_backoff_sec=8.0,
        max_attempts=6,
        cb_failure_threshold=3,
        cb_open_seconds=60.0,
        compression_level=9,
    ),
    "AIR_GAPPED": SyncLinkProfile(
        name="AIR_GAPPED",
        transport_mode="AEGISPACK_RELAY",
        max_batch_messages=500,
        max_payload_bytes=16 * 1024 * 1024,  # 16 MiB sneakernet bundle
        base_backoff_sec=0.0,
        max_attempts=1,
        cb_failure_threshold=1,
        cb_open_seconds=0.0,
        compression_level=9,
    ),
    "LAN_FIBER": SyncLinkProfile(
        name="LAN_FIBER",
        transport_mode="HTTP_DIRECT",
        max_batch_messages=100,
        max_payload_bytes=4 * 1024 * 1024,
        base_backoff_sec=1.0,
        max_attempts=5,
        cb_failure_threshold=3,
        cb_open_seconds=15.0,
        compression_level=6,
    ),
}


def select_sync_profile(
    *,
    rtt_ms: float | None = None,
    bandwidth_kbps: float | None = None,
    offline: bool = False,
) -> SyncLinkProfile:
    """Select the optimal SyncLinkProfile from measured link conditions."""
    if offline or bandwidth_kbps == 0:
        return SYNC_PROFILES["AIR_GAPPED"]
    if bandwidth_kbps is not None and bandwidth_kbps <= 10.0:
        return SYNC_PROFILES["LORA"]
    if bandwidth_kbps is not None and bandwidth_kbps <= 128.0:
        return SYNC_PROFILES["2G"]
    if rtt_ms is not None and rtt_ms >= 450.0:
        return SYNC_PROFILES["SATELLITE"]
    return SYNC_PROFILES["LAN_FIBER"]


class AdaptiveSyncController:
    """Priority-aware, byte-bounded sync scheduler with per-peer circuit breaker & safe DLQ replay."""

    def __init__(self, queue: StoreAndForwardQueue, profile: SyncLinkProfile) -> None:
        self.queue = queue
        self.profile = profile

    def set_profile(self, profile: SyncLinkProfile) -> None:
        self.profile = profile

    def next_dispatch_batch(
        self,
        *,
        respect_backoff: bool = True,
        now: float | None = None,
        prioritize_control_plane: bool = True,
    ) -> list[dict[str, Any]]:
        """Return a priority-ordered batch bounded by profile count, byte budget, and open circuits."""
        pending = self.queue.get_pending_outbox(respect_backoff=respect_backoff)
        if prioritize_control_plane:
            # Python's Timsort is stable: preserves FIFO order within identical priority tiers
            pending = sorted(pending, key=classify_envelope_priority)

        batch: list[dict[str, Any]] = []
        used_bytes = 0
        for item in pending:
            if len(batch) >= self.profile.max_batch_messages:
                break
            if not self.queue.allow_peer_request(item["recipient"], now=now):
                continue
            item_bytes = len(json.dumps(item["envelope"], sort_keys=True).encode("utf-8"))
            if batch and (used_bytes + item_bytes) > self.profile.max_payload_bytes:
                continue
            batch.append(item)
            used_bytes += item_bytes
        return batch

    def requeue_dlq_batch(self, *, max_items: int = 50, extra_attempts: int = 3) -> list[str]:
        """Safely and idempotently requeue Dead-Letter messages for operator replay."""
        requeued: list[str] = []
        for row in self.queue.list_dead_letters()[:max_items]:
            msg_id = str(row["msg_id"])
            if self.queue.requeue_dead_letter(msg_id, extra_attempts=extra_attempts):
                requeued.append(msg_id)
        return requeued

    def record_send_result(
        self,
        *,
        msg_id: str,
        recipient: str,
        success: bool,
        error: str = "",
        now: float | None = None,
    ) -> dict[str, str]:
        """Update outbox DLQ state and per-peer circuit breaker using active profile thresholds."""
        if success:
            self.queue.mark_delivered(msg_id)
            self.queue.record_peer_success(recipient, now=now)
            return {"msg_status": "DELIVERED", "circuit_state": "CLOSED"}

        msg_status = self.queue.record_delivery_failure(
            msg_id,
            error=error or "transport_error",
            base_backoff_sec=self.profile.base_backoff_sec,
        )
        circuit_state = self.queue.record_peer_failure(
            recipient,
            failure_threshold=self.profile.cb_failure_threshold,
            open_seconds=self.profile.cb_open_seconds,
            now=now,
        )
        return {"msg_status": msg_status, "circuit_state": circuit_state}


class SyncTelemetryCollector:
    """Extracts structured and Prometheus-format metrics for Circuit Breakers, DLQ, and Sync Profiles."""

    def __init__(self, queue: StoreAndForwardQueue, active_profile: SyncLinkProfile) -> None:
        self.queue = queue
        self.active_profile = active_profile

    def snapshot(self) -> dict[str, Any]:
        pending = self.queue.count_outbox("PENDING")
        delivered = self.queue.count_outbox("DELIVERED")
        dead_letter = self.queue.count_outbox("DEAD_LETTER")
        total = pending + delivered + dead_letter
        dlq_ratio = round(dead_letter / total, 4) if total > 0 else 0.0

        dlq_rows = self.queue.list_dead_letters()
        dlq_by_recipient: dict[str, int] = {}
        for row in dlq_rows:
            rcpt = str(row["recipient"])
            dlq_by_recipient[rcpt] = dlq_by_recipient.get(rcpt, 0) + 1

        circuit_counts = {"CLOSED": 0, "OPEN": 0, "HALF_OPEN": 0, "QUARANTINED": 0}
        with self.queue._lock:
            rows = self.queue._conn.execute(
                "SELECT state, equivocated FROM peer_circuit_state"
            ).fetchall()
            bundle_count_row = self.queue._conn.execute(
                "SELECT COUNT(*) FROM bundle_imports"
            ).fetchone()
        for r in rows:
            if int(r["equivocated"]) == 1:
                circuit_counts["QUARANTINED"] += 1
            else:
                st = str(r["state"])
                circuit_counts[st] = circuit_counts.get(st, 0) + 1

        return {
            "active_profile": self.active_profile.name,
            "transport_mode": self.active_profile.transport_mode,
            "max_batch_messages": self.active_profile.max_batch_messages,
            "max_payload_bytes": self.active_profile.max_payload_bytes,
            "outbox": {
                "pending": pending,
                "delivered": delivered,
                "dead_letter": dead_letter,
                "total": total,
                "dlq_ratio": dlq_ratio,
                "dlq_by_recipient": dlq_by_recipient,
            },
            "circuits": circuit_counts,
            "relay_bundles_imported": int(bundle_count_row[0]) if bundle_count_row else 0,
        }

    def export_prometheus(self) -> str:
        """Render Prometheus text exposition format metrics for Grafana/Prometheus scraping."""
        snap = self.snapshot()
        ob = snap["outbox"]
        cb = snap["circuits"]
        lines = [
            "# HELP aegismesh_outbox_messages Outbox messages by delivery status.",
            "# TYPE aegismesh_outbox_messages gauge",
            f'aegismesh_outbox_messages{{status="PENDING"}} {ob["pending"]}',
            f'aegismesh_outbox_messages{{status="DELIVERED"}} {ob["delivered"]}',
            f'aegismesh_outbox_messages{{status="DEAD_LETTER"}} {ob["dead_letter"]}',
            "# HELP aegismesh_dlq_ratio Fraction of outbox messages routed to Dead-Letter Queue.",
            "# TYPE aegismesh_dlq_ratio gauge",
            f'aegismesh_dlq_ratio {ob["dlq_ratio"]}',
            "# HELP aegismesh_peer_circuit_state Count of peers by circuit breaker state.",
            "# TYPE aegismesh_peer_circuit_state gauge",
            f'aegismesh_peer_circuit_state{{state="CLOSED"}} {cb["CLOSED"]}',
            f'aegismesh_peer_circuit_state{{state="OPEN"}} {cb["OPEN"]}',
            f'aegismesh_peer_circuit_state{{state="HALF_OPEN"}} {cb["HALF_OPEN"]}',
            f'aegismesh_peer_circuit_state{{state="QUARANTINED"}} {cb["QUARANTINED"]}',
            "# HELP aegismesh_sync_profile_max_batch_messages Active sync profile batch ceiling.",
            "# TYPE aegismesh_sync_profile_max_batch_messages gauge",
            f'aegismesh_sync_profile_max_batch_messages{{profile="{snap["active_profile"]}"}} {snap["max_batch_messages"]}',
            "# HELP aegismesh_relay_bundles_imported Total air-gapped .aegispack bundles imported.",
            "# TYPE aegismesh_relay_bundles_imported counter",
            f'aegismesh_relay_bundles_imported {snap["relay_bundles_imported"]}',
        ]
        return "\n".join(lines) + "\n"
