"""Wave 5A (T26): Production Prometheus & OTLP Telemetry Verification on AegisNode HTTP Server."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

from aegismesh.core.crypto import generate_keypair
from aegismesh.core.envelope import create_signed_envelope
from aegismesh.core.node import AegisNode


def _http_get(url: str) -> tuple[int, str, str]:
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status, resp.headers.get("Content-Type", ""), resp.read().decode("utf-8")


def test_t26_aegis_node_prometheus_otlp_healthz_and_live_counter_updates(tmp_path: Path) -> None:
    alice_kp = generate_keypair()
    bob_kp = generate_keypair()

    bob = AegisNode("bob-hub", bob_kp, tmp_path / "bob.db")
    bob.register_peer(alice_kp.public_key_raw)

    srv = bob.create_http_server("127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        base = f"http://127.0.0.1:{port}"

        # 1. /healthz and /readyz return 200 OK
        st, _ct, body = _http_get(f"{base}/healthz")
        assert st == 200 and json.loads(body)["node"] == "bob-hub"

        st, _ct, body = _http_get(f"{base}/readyz")
        ready_doc = json.loads(body)
        assert st == 200 and ready_doc["status"] == "ready"
        assert ready_doc["checks"]["merkle_integrity"] is True

        # 2. Send a signed envelope to Bob and replay it once to trigger counters
        env = create_signed_envelope(alice_kp, bob.node_id, {"doc": "degree-verified"})
        req = urllib.request.Request(
            f"{base}/v1/receive",
            data=json.dumps(env).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200

        # Replay the exact same envelope -> 409 REPLAY_DETECTED
        try:
            urllib.request.urlopen(req, timeout=5)
            raise AssertionError("Expected HTTP 409 on replay")
        except urllib.error.HTTPError as err:
            assert err.code == 409

        # 3. Verify Prometheus text exposition reflects live counters & gauges
        st, ct, prom = _http_get(f"{base}/metrics/prometheus")
        assert st == 200 and "text/plain" in ct
        assert "aegismesh_inbound_accepted_total 1" in prom
        assert "aegismesh_replay_blocked_total 1" in prom
        assert "aegismesh_wal_records_total 1" in prom
        assert 'aegismesh_node_merkle_tree_size{node="bob-hub"} 1' in prom

        # 4. Verify OTLP/JSON export contains node attributes and live counters
        st, ct, otlp_raw = _http_get(f"{base}/metrics/otlp")
        assert st == 200 and "application/json" in ct
        otlp = json.loads(otlp_raw)
        rm = otlp["resourceMetrics"][0]
        attr_map = {a["key"]: a["value"]["stringValue"] for a in rm["resource"]["attributes"]}
        assert attr_map["service.name"] == "aegismesh"
        assert attr_map["aegismesh.node.name"] == "bob-hub"
        assert attr_map["aegismesh.node.id"] == bob.node_id

        metric_map = {
            m["name"]: int(m["sum"]["dataPoints"][0]["asInt"])
            for m in rm["scopeMetrics"][0]["metrics"]
        }
        assert metric_map["aegismesh_inbound_accepted_total"] == 1
        assert metric_map["aegismesh_replay_blocked_total"] == 1
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)
        bob.close()
