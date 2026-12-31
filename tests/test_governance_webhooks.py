"""Tests for Wave 3 (T13-T17): Quorum Epoch State Machine, Persistent Quarantine & Signed Webhooks."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from aegismesh.core.crypto import b64url_encode, generate_keypair
from aegismesh.core.governance import (
    EquivocationAlert,
    QuorumEpochStateMachine,
    QuorumRotationError,
    SignedWebhookDispatcher,
    WebhookSecurityError,
    WitnessQuorumEpoch,
    verify_webhook_signature,
)
from aegismesh.core.queue import RevocationRollbackError, StoreAndForwardQueue
from aegismesh.core.witness import SignedTreeHead


def test_quorum_epoch_state_machine_monotonic_and_floor_guard() -> None:
    w = [generate_keypair() for _ in range(5)]
    genesis = WitnessQuorumEpoch.create_genesis(witness_keypairs=w[:3], threshold=2, issued_ts=1_700_000_000)
    sm = QuorumEpochStateMachine(genesis, min_threshold_floor=2)

    # Valid rotation epoch 1 -> 2 (3-of-5)
    new_set = {kp.key_id: kp.public_key_raw for kp in w}
    e2 = WitnessQuorumEpoch.propose_rotation(
        previous=genesis,
        new_witnesses=new_set,
        new_threshold=3,
        outgoing_signers=w[:2],
        incoming_signers=w[:3],
        issued_ts=1_700_000_100,
    )
    sm.apply_rotation(e2)
    assert sm.current.epoch == 2

    # Replay of epoch 2 (rollback) MUST fail
    with pytest.raises(QuorumRotationError):
        sm.apply_rotation(e2)

    # Threshold downgrade below floor (1 < 2) MUST fail
    bad_floor = WitnessQuorumEpoch.propose_rotation(
        previous=e2,
        new_witnesses=new_set,
        new_threshold=1,
        outgoing_signers=w[:3],
        incoming_signers=w[:1],
        issued_ts=1_700_000_200,
    )
    with pytest.raises(QuorumRotationError):
        sm.apply_rotation(bad_floor)


def test_persistent_equivocation_quarantine_and_quorum_epoch_anti_rollback(tmp_path: Path) -> None:
    db = tmp_path / "gov.db"
    origin = generate_keypair()
    reporter = generate_keypair()

    sth_a = SignedTreeHead.create(
        log_id=origin.key_id,
        tree_size=10,
        merkle_root="a" * 64,
        origin_keypair=origin,
        timestamp=1_700_000_000,
    )
    sth_b = SignedTreeHead.create(
        log_id=origin.key_id,
        tree_size=10,
        merkle_root="b" * 64,
        origin_keypair=origin,
        timestamp=1_700_000_001,
    )
    alert = EquivocationAlert.create(
        origin_pubkey=origin.public_key_raw,
        sth_a=sth_a,
        sth_b=sth_b,
        reporter_keypair=reporter,
    )

    q = StoreAndForwardQueue(db)
    assert q.is_log_quarantined(origin.key_id) is False
    inserted = q.record_equivocation_alert(
        alert.alert_id,
        alert.log_id,
        b64url_encode(origin.public_key_raw),
        alert.to_dict(),
    )
    assert inserted is True
    assert q.is_log_quarantined(origin.key_id) is True

    q.save_quorum_epoch(1, 2, "1" * 64, {"epoch": 1})
    q.save_quorum_epoch(2, 3, "2" * 64, {"epoch": 2})
    with pytest.raises(RevocationRollbackError):
        q.save_quorum_epoch(1, 2, "1" * 64, {"epoch": 1})
    with pytest.raises(RevocationRollbackError):
        q.save_quorum_epoch(4, 3, "4" * 64, {"epoch": 4})  # epoch skip blocked
    q.close()

    # Reopen SQLite WAL and verify quarantine & epoch survive restart
    q2 = StoreAndForwardQueue(db)
    try:
        assert q2.is_log_quarantined(origin.key_id) is True
        assert len(q2.list_equivocation_alerts()) == 1
        assert q2.get_highest_quorum_epoch() == 2
    finally:
        q2.close()


def test_signed_webhook_dispatcher_retry_verify_and_ssrf_defense() -> None:
    kp = generate_keypair()
    received: list[tuple[bytes, dict[str, str]]] = []
    attempts = {"n": 0}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_POST(self):
            attempts["n"] += 1
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            if attempts["n"] == 1:
                self.send_response(503)
                self.end_headers()
                return
            received.append((body, dict(self.headers)))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    dispatcher = SignedWebhookDispatcher(kp, allow_loopback=True, max_retries=3, backoff_base_sec=0.01)
    try:
        # 1. Succeeds on retry after initial 503 and signature verifies cleanly
        res = dispatcher.dispatch(
            f"http://127.0.0.1:{port}/alerts",
            "EQUIVOCATION_ALERT",
            {"log_id": "log-1", "tree_size": 10},
        )
        assert res["delivered"] is True and res["attempts"] == 2
        assert len(received) == 1
        body, hdrs = received[0]
        assert verify_webhook_signature(
            body,
            hdrs["X-Aegis-Timestamp"],
            hdrs["X-Aegis-Signature"],
            kp.public_key_raw,
        ) is True
        assert json.loads(body)["event_type"] == "EQUIVOCATION_ALERT"

        # 2. SSRF defenses reject file://, cloud metadata IP, and non-HTTPS remote URLs
        for bad_url in (
            "file:///etc/passwd",
            "http://169.254.169.254/latest/meta-data/",
            "http://example.com/hook",
            "https://10.0.0.5/internal",
            "https://metadata.google.internal/computeMetadata/v1/",
        ):
            with pytest.raises(WebhookSecurityError):
                dispatcher.dispatch(bad_url, "TEST", {})
    finally:
        srv.shutdown()
        srv.server_close()
        t.join(timeout=2)
