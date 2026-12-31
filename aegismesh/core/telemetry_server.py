"""Zero-Dependency HTTP Observability & Read-Only Control Server (v2.0.0)."""

from __future__ import annotations

import json
import math
import secrets
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol
from urllib.parse import parse_qs, urlsplit


class TelemetrySnapshotProvider(Protocol):
    def is_live(self) -> bool: ...
    def is_ready(self) -> tuple[bool, dict[str, Any]]: ...
    def prometheus_text(self) -> str: ...
    def otlp_json(self) -> dict[str, Any]: ...
    def status_list_v2(self) -> dict[str, Any]: ...


@dataclass(frozen=True, slots=True)
class RateLimitConfig:
    requests_per_second: float = 20.0
    burst_capacity: int = 40
    global_rps: float = 200.0
    global_burst: int = 400
    max_tracked_clients: int = 4096


@dataclass(frozen=True, slots=True)
class ServerConfig:
    host: str = "127.0.0.1"
    port: int = 0
    request_timeout_sec: float = 5.0
    max_response_bytes: int = 1_048_576
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    service_version: str = "2.0.0"


class TokenBucketLimiter:
    """Thread-safe per-client + global token bucket with bounded LRU eviction."""

    def __init__(self, config: RateLimitConfig) -> None:
        self._cfg = config
        self._lock = threading.Lock()
        self._global_tokens = float(config.global_burst)
        self._global_last = time.monotonic()
        self._clients: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def allow(self, client_ip: str, now: float | None = None) -> tuple[bool, float]:
        ts = time.monotonic() if now is None else now
        with self._lock:
            # Global refill
            elapsed_g = max(0.0, ts - self._global_last)
            self._global_tokens = min(
                float(self._cfg.global_burst),
                self._global_tokens + elapsed_g * self._cfg.global_rps,
            )
            self._global_last = ts
            if self._global_tokens < 1.0:
                retry = (1.0 - self._global_tokens) / max(self._cfg.global_rps, 1e-6)
                return False, retry

            # Client refill
            tokens, last_ts = self._clients.get(client_ip, (float(self._cfg.burst_capacity), ts))
            elapsed_c = max(0.0, ts - last_ts)
            tokens = min(float(self._cfg.burst_capacity), tokens + elapsed_c * self._cfg.requests_per_second)
            if tokens < 1.0:
                self._clients[client_ip] = (tokens, ts)
                self._clients.move_to_end(client_ip)
                retry = (1.0 - tokens) / max(self._cfg.requests_per_second, 1e-6)
                return False, retry

            self._global_tokens -= 1.0
            self._clients[client_ip] = (tokens - 1.0, ts)
            self._clients.move_to_end(client_ip)
            while len(self._clients) > self._cfg.max_tracked_clients:
                self._clients.popitem(last=False)
            return True, 0.0


class DefaultTelemetryProvider:
    """In-memory telemetry provider emitting Prometheus & OTLP/JSON snapshots."""

    def __init__(self, *, service_version: str = "2.0.0") -> None:
        self._version = service_version
        self._started = time.monotonic()
        self._ready = True
        self._checks: dict[str, Any] = {"crypto": "ok", "wal": "ok", "clock": "ok"}
        self._counters: dict[str, int] = {
            "aegismesh_wal_records_total": 0,
            "aegismesh_relay_hops_total": 0,
            "aegismesh_frag_reassembled_total": 0,
            "aegismesh_frag_crc_errors_total": 0,
            "aegismesh_http_requests_total": 0,
            "aegismesh_http_rate_limited_total": 0,
        }
        self._status_entries: list[dict[str, Any]] = []
        self._status_seq = 1
        self._lock = threading.Lock()

    def inc(self, metric: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[metric] = self._counters.get(metric, 0) + amount

    def set_readiness(self, ready: bool, checks: dict[str, Any]) -> None:
        with self._lock:
            self._ready = ready
            self._checks = dict(checks)

    def set_status_entries(self, entries: list[dict[str, Any]], seq: int = 1) -> None:
        with self._lock:
            self._status_entries = list(entries)
            self._status_seq = seq

    def is_live(self) -> bool:
        return True

    def is_ready(self) -> tuple[bool, dict[str, Any]]:
        with self._lock:
            return self._ready, dict(self._checks)

    def prometheus_text(self) -> str:
        with self._lock:
            lines: list[str] = []
            for name, val in sorted(self._counters.items()):
                lines.append(f"# HELP {name} AegisMesh counter {name}")
                lines.append(f"# TYPE {name} counter")
                lines.append(f"{name} {val}")
            uptime = round(time.monotonic() - self._started, 3)
            lines.append("# HELP aegismesh_uptime_seconds Process uptime in seconds")
            lines.append("# TYPE aegismesh_uptime_seconds gauge")
            lines.append(f"aegismesh_uptime_seconds {uptime}")
            return "\n".join(lines) + "\n"

    def otlp_json(self) -> dict[str, Any]:
        now_ns = str(time.time_ns())
        with self._lock:
            metrics = [
                {
                    "name": name,
                    "sum": {
                        "aggregationTemporality": 2,
                        "isMonotonic": True,
                        "dataPoints": [{"timeUnixNano": now_ns, "asInt": str(val)}],
                    },
                }
                for name, val in sorted(self._counters.items())
            ]
        return {
            "resourceMetrics": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": "aegismesh"}},
                            {"key": "service.version", "value": {"stringValue": self._version}},
                        ]
                    },
                    "scopeMetrics": [
                        {
                            "scope": {"name": "aegismesh.telemetry", "version": self._version},
                            "metrics": metrics,
                        }
                    ],
                }
            ]
        }

    def status_list_v2(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schema": "aegismesh.status-list.v2",
                "seq": self._status_seq,
                "total": len(self._status_entries),
                "entries": list(self._status_entries),
            }


class TelemetryRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "AegisMesh-Telemetry/2.0"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return  # Keep stdout/stderr clean during server runs and tests

    def _send_bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_error_json(
        self,
        status: int,
        code: str,
        message: str,
        *,
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        envelope = {
            "error": {
                "code": code,
                "status": status,
                "message": message,
                "path": urlsplit(self.path).path,
                "request_id": secrets.token_hex(8),
            }
        }
        body = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        self._send_bytes(
            status,
            "application/json; charset=utf-8",
            body,
            extra_headers=extra_headers,
            head_only=head_only,
        )

    def _handle_read(self, *, head_only: bool = False) -> None:
        srv: TelemetryHTTPServer = self.server  # type: ignore[assignment]
        client_ip = self.client_address[0]
        allowed, retry_after = srv.limiter.allow(client_ip)
        if not allowed:
            if isinstance(srv.provider, DefaultTelemetryProvider):
                srv.provider.inc("aegismesh_http_rate_limited_total")
            wait_sec = max(1, math.ceil(retry_after))
            self._send_error_json(
                429,
                "RATE_LIMITED",
                f"Rate limit exceeded; retry after {wait_sec}s",
                extra_headers={"Retry-After": str(wait_sec)},
                head_only=head_only,
            )
            return

        if isinstance(srv.provider, DefaultTelemetryProvider):
            srv.provider.inc("aegismesh_http_requests_total")

        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            if path == "/healthz":
                ok = srv.provider.is_live()
                payload = {
                    "status": "ok" if ok else "unhealthy",
                    "version": srv.config.service_version,
                    "uptime_sec": round(time.monotonic() - srv.started_at, 3),
                }
                self._send_bytes(
                    200 if ok else 503,
                    "application/json; charset=utf-8",
                    json.dumps(payload, separators=(",", ":")).encode("utf-8"),
                    head_only=head_only,
                )
            elif path == "/readyz":
                ready, checks = srv.provider.is_ready()
                payload = {"status": "ready" if ready else "not_ready", "checks": checks}
                self._send_bytes(
                    200 if ready else 503,
                    "application/json; charset=utf-8",
                    json.dumps(payload, separators=(",", ":")).encode("utf-8"),
                    head_only=head_only,
                )
            elif path == "/metrics/prometheus":
                text = srv.provider.prometheus_text().encode("utf-8")
                self._send_bytes(
                    200,
                    "text/plain; version=0.0.4; charset=utf-8",
                    text,
                    head_only=head_only,
                )
            elif path == "/metrics/otlp":
                body = json.dumps(srv.provider.otlp_json(), separators=(",", ":")).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, head_only=head_only)
            elif path == "/v2/status-list":
                qs = parse_qs(parsed.query)
                try:
                    offset = int(qs.get("offset", ["0"])[0])
                    limit = int(qs.get("limit", ["100"])[0])
                except ValueError:
                    self._send_error_json(400, "BAD_REQUEST", "offset and limit must be integers", head_only=head_only)
                    return
                if offset < 0 or limit < 1 or limit > 500:
                    self._send_error_json(
                        400, "BAD_REQUEST", "offset must be >=0 and limit in [1, 500]", head_only=head_only
                    )
                    return
                doc = srv.provider.status_list_v2()
                entries = doc.get("entries", [])
                paged = dict(doc)
                paged["offset"] = offset
                paged["limit"] = limit
                paged["entries"] = entries[offset : offset + limit]
                body = json.dumps(paged, separators=(",", ":")).encode("utf-8")
                self._send_bytes(200, "application/json; charset=utf-8", body, head_only=head_only)
            else:
                self._send_error_json(404, "NOT_FOUND", "Endpoint not found", head_only=head_only)
        except Exception:
            self._send_error_json(500, "INTERNAL_ERROR", "Internal telemetry error", head_only=head_only)

    def do_GET(self) -> None:
        self._handle_read(head_only=False)

    def do_HEAD(self) -> None:
        self._handle_read(head_only=True)

    def _reject_write(self) -> None:
        self._send_error_json(
            405,
            "METHOD_NOT_ALLOWED",
            "Read-only telemetry server allows GET and HEAD only",
            extra_headers={"Allow": "GET, HEAD"},
        )

    do_POST = _reject_write
    do_PUT = _reject_write
    do_DELETE = _reject_write
    do_PATCH = _reject_write
    do_OPTIONS = _reject_write


class TelemetryHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        config: ServerConfig,
        provider: TelemetrySnapshotProvider,
        limiter: TokenBucketLimiter | None = None,
    ) -> None:
        self.config = config
        self.provider = provider
        self.limiter = limiter or TokenBucketLimiter(config.rate_limit)
        self.started_at = time.monotonic()
        self._thread: threading.Thread | None = None
        super().__init__((config.host, config.port), TelemetryRequestHandler)

    def start_background(self) -> None:
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()

    def stop(self, timeout_sec: float = 5.0) -> None:
        self.shutdown()
        self.server_close()
        if self._thread is not None:
            self._thread.join(timeout=timeout_sec)
