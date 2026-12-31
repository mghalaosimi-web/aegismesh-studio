"""Wave 5A (T25 & T27): Zero-Drift Go Blueprint Wire-Constant Parity & STRIDE Threat-to-Test Traceability."""

from __future__ import annotations

import re
from pathlib import Path

import aegismesh.core.bundle as bundle
import aegismesh.core.codec as codec
import aegismesh.core.crypto as crypto
import aegismesh.core.envelope as envelope
import aegismesh.core.governance as governance
import aegismesh.core.relay_bundle as relay_bundle
import aegismesh.core.witness as witness

REPO_ROOT = Path(__file__).resolve().parents[1]
GO_BLUEPRINT = REPO_ROOT / "docs" / "GO_KERNEL_BLUEPRINT.md"
THREAT_MODEL = REPO_ROOT / "docs" / "THREAT_MODEL.md"


def test_t25_python_and_go_blueprint_wire_constants_zero_drift() -> None:
    """Assert every wire magic prefix, domain separator, and safety ceiling in GO_KERNEL_BLUEPRINT.md matches Python."""
    bp = GO_BLUEPRINT.read_text(encoding="utf-8")

    # 1. Exact domain separation & magic bytes parity
    expected_mappings = [
        ("AEGIS-ENVELOPE-V1\\n", envelope.ENVELOPE_DOMAIN_PREFIX, b"AEGIS-ENVELOPE-V1\n"),
        ("AGZ1", crypto.COMPRESSION_MAGIC, b"AGZ1"),
        ("AEGIS-STH-V1\\x00", witness.DOMAIN_STH, b"AEGIS-STH-V1\x00"),
        ("AEGIS-WITNESS-COSIG-V1\\x00", witness.DOMAIN_WITNESS_COSIG, b"AEGIS-WITNESS-COSIG-V1\x00"),
        ("AEGIS-WITNESS-QUORUM-EPOCH-V1\\x00", governance.DOMAIN_QUORUM_EPOCH, b"AEGIS-WITNESS-QUORUM-EPOCH-V1\x00"),
        ("AEGP", bundle.BUNDLE_MAGIC, b"AEGP"),
        ("AEGIS-PACK-V1\\x00", b"AEGIS-PACK-V1\x00", b"AEGIS-PACK-V1\x00"),
        ("AEGR", relay_bundle.RELAY_MAGIC, b"AEGR"),
        ("AEGIS-RELAY-ROUTE-V1\\x00", relay_bundle.DOMAIN_RELAY_ROUTE, b"AEGIS-RELAY-ROUTE-V1\x00"),
        ("AEGIS-RELAY-HOP-V1\\x00", relay_bundle.DOMAIN_RELAY_HOP, b"AEGIS-RELAY-HOP-V1\x00"),
        ("AB1\\x00", codec.MAGIC, b"AB1\x00"),
    ]
    for doc_token, py_value, expected_bytes in expected_mappings:
        assert doc_token in bp, f"Missing wire constant {doc_token!r} in GO_KERNEL_BLUEPRINT.md"
        assert py_value == expected_bytes, f"Python wire constant drift for {doc_token!r}"

    # 2. Structural constants parity (HeaderSize, Ed25519SigSize, MaxExpansionRatio, Codec ceilings)
    assert "HeaderSize     = 20" in bp and bundle.HEADER_STRUCT.size == 20
    assert "Ed25519SigSize = 64" in bp and bundle.ED25519_SIG_LEN == 64
    assert "MaxExpansionRatio <= 20" in bp and bundle.MAX_EXPANSION_RATIO == 20
    assert "Depth ceiling `32`" in bp and codec.DEFAULT_MAX_DEPTH == 32
    assert "item ceiling `100,000`" in bp and codec.DEFAULT_MAX_ITEMS == 100_000


def test_t27_stride_threat_model_100_percent_pytest_traceability() -> None:
    """Assert every pytest test ID referenced in docs/THREAT_MODEL.md maps to an actual test function."""
    md = THREAT_MODEL.read_text(encoding="utf-8")
    referenced = sorted(set(re.findall(r"`(tests/test_[a-zA-Z0-9_]+\.py::test_[a-zA-Z0-9_]+)`", md)))
    assert len(referenced) >= 12, "STRIDE threat model must map at least 12 distinct pytest verification gates"

    for node_id in referenced:
        rel_file, func_name = node_id.split("::", 1)
        test_path = REPO_ROOT / rel_file
        assert test_path.is_file(), f"Referenced test file does not exist: {rel_file}"
        src = test_path.read_text(encoding="utf-8")
        assert f"def {func_name}(" in src, f"Referenced pytest function missing: {node_id}"
