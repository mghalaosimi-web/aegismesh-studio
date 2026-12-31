"""Integration & Security Tests for Multi-Hop .aegispack Relays & Adaptive 2G/Satellite/Air-Gapped Sync."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegismesh.core.adaptive_sync import (
    SYNC_PROFILES,
    AdaptiveSyncController,
    SyncTelemetryCollector,
    select_sync_profile,
)
from aegismesh.core.crypto import generate_keypair
from aegismesh.core.queue import StoreAndForwardQueue
from aegismesh.core.relay_bundle import (
    RELAY_MAGIC,
    RelayHopLimitError,
    RelayIntegrityError,
    RelayLoopError,
    RelayPolicyError,
    pack_relay_bundle,
    relay_forward_bundle,
    verify_relay_bundle,
)


def test_multihop_national_relay_custody_chain_and_attack_rejections() -> None:
    university = generate_keypair()
    gov_hub = generate_keypair()
    regional_relay = generate_keypair()
    ministry = generate_keypair()
    rogue = generate_keypair()

    trusted = {
        kp.key_id: kp.public_key_raw
        for kp in (university, gov_hub, regional_relay, ministry, rogue)
    }

    # Origin packs a multi-hop bundle restricted to authorized national relays
    raw0 = pack_relay_bundle(
        issuer_keypair=university,
        destination_node_id=ministry.key_id,
        envelopes=[{"msg_id": "m-1", "degree": "BSc Computer Science"}],
        max_hops=2,
        allowed_relays=[gov_hub.key_id, regional_relay.key_id],
        now_ms=1_700_000_000_000,
    )

    # Hop 1: Governorate Hub forwards to Regional Relay
    raw1 = relay_forward_bundle(
        raw0,
        relay_keypair=gov_hub,
        trusted_nodes=trusted,
        next_hop_hint=regional_relay.key_id,
        now_ms=1_700_000_060_000,
    )

    # Attack 1: Routing loop (gov_hub tries to forward again)
    with pytest.raises(RelayLoopError):
        relay_forward_bundle(
            raw1,
            relay_keypair=gov_hub,
            trusted_nodes=trusted,
            next_hop_hint=ministry.key_id,
            now_ms=1_700_000_090_000,
        )

    # Attack 2: Unauthorized rogue relay not in allowed_relays
    with pytest.raises(RelayPolicyError):
        relay_forward_bundle(
            raw1,
            relay_keypair=rogue,
            trusted_nodes=trusted,
            next_hop_hint=ministry.key_id,
            now_ms=1_700_000_090_000,
        )

    # Hop 2: Regional Relay forwards to National Ministry
    raw2 = relay_forward_bundle(
        raw1,
        relay_keypair=regional_relay,
        trusted_nodes=trusted,
        next_hop_hint=ministry.key_id,
        now_ms=1_700_000_120_000,
    )

    # Attack 3: Hop limit exhausted (max_hops=2)
    with pytest.raises(RelayHopLimitError):
        relay_forward_bundle(
            raw2,
            relay_keypair=ministry,
            trusted_nodes=trusted,
            next_hop_hint="anywhere",
            now_ms=1_700_000_180_000,
        )

    # Destination verifies full 2-hop custody chain + inner .aegispack Ed25519 signature
    route, hops, manifest, payload = verify_relay_bundle(
        raw2,
        trusted,
        expected_destination=ministry.key_id,
        now_ms=1_700_000_200_000,
    )
    assert route.origin_node_id == university.key_id
    assert [h.relay_node_id for h in hops] == [gov_hub.key_id, regional_relay.key_id]
    assert manifest.counts["envelopes"] == 1
    assert payload["envelopes"][0]["msg_id"] == "m-1"

    # Attack 4: Tampered hop timestamp breaks Ed25519 hop signature
    container = json.loads(raw2[len(RELAY_MAGIC) :].decode("utf-8"))
    container["hops"][0]["received_at_ms"] += 1
    tampered = RELAY_MAGIC + json.dumps(container).encode("utf-8")
    with pytest.raises(RelayIntegrityError):
        verify_relay_bundle(tampered, trusted, now_ms=1_700_000_200_000)


def test_adaptive_sync_profiles_circuit_breaker_dlq_and_prometheus_telemetry(tmp_path: Path) -> None:
    # Profile selection verification
    assert select_sync_profile(offline=True).name == "AIR_GAPPED"
    assert select_sync_profile(bandwidth_kbps=64.0, rtt_ms=300.0).name == "2G"
    assert select_sync_profile(bandwidth_kbps=2048.0, rtt_ms=650.0).name == "SATELLITE"
    assert select_sync_profile(bandwidth_kbps=50000.0, rtt_ms=15.0).name == "LAN_FIBER"

    q = StoreAndForwardQueue(tmp_path / "adaptive_node.db")
    try:
        # Enqueue 8 messages for peer-A under 2G profile (max_batch_messages=5)
        for i in range(8):
            q.enqueue_outbox(
                msg_id=f"msg-{i}",
                recipient="peer-A",
                envelope={"id": f"msg-{i}", "body": "x" * 100},
                max_attempts=2,
            )

        ctrl = AdaptiveSyncController(q, SYNC_PROFILES["2G"])
        batch = ctrl.next_dispatch_batch(respect_backoff=False, now=1000.0)
        assert len(batch) == 5  # Respects 2G max_batch_messages=5

        # Deliver msg-0 successfully
        res_ok = ctrl.record_send_result(msg_id="msg-0", recipient="peer-A", success=True, now=1001.0)
        assert res_ok == {"msg_status": "DELIVERED", "circuit_state": "CLOSED"}

        # Fail msg-1 twice (max_attempts=2 -> DEAD_LETTER) and push peer-A failures to 2G threshold (4 -> OPEN)
        ctrl.record_send_result(msg_id="msg-1", recipient="peer-A", success=False, error="timeout", now=1002.0)
        res_dlq = ctrl.record_send_result(msg_id="msg-1", recipient="peer-A", success=False, error="timeout", now=1003.0)
        assert res_dlq["msg_status"] == "DEAD_LETTER"

        ctrl.record_send_result(msg_id="msg-2", recipient="peer-A", success=False, error="timeout", now=1004.0)
        res_open = ctrl.record_send_result(msg_id="msg-3", recipient="peer-A", success=False, error="timeout", now=1005.0)
        assert res_open["circuit_state"] == "OPEN"

        # With peer-A circuit OPEN at t=1010, next_dispatch_batch MUST skip peer-A
        assert ctrl.next_dispatch_batch(respect_backoff=False, now=1010.0) == []

        # Telemetry snapshot & Prometheus export
        telemetry = SyncTelemetryCollector(q, ctrl.profile)
        snap = telemetry.snapshot()
        assert snap["active_profile"] == "2G"
        assert snap["outbox"]["delivered"] == 1
        assert snap["outbox"]["dead_letter"] == 1
        assert snap["circuits"]["OPEN"] == 1

        prom = telemetry.export_prometheus()
        assert 'aegismesh_outbox_messages{status="DEAD_LETTER"} 1' in prom
        assert 'aegismesh_peer_circuit_state{state="OPEN"} 1' in prom
        assert 'aegismesh_sync_profile_max_batch_messages{profile="2G"} 5' in prom
    finally:
        q.close()
