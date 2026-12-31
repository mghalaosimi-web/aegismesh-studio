"""End-to-end subprocess tests for the AegisMesh CLI (keygen, issue, verify, send, sync, audit)."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from pathlib import Path

from aegismesh.core.crypto import KeyPair
from aegismesh.core.node import AegisNode


def _run_cli(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "aegismesh.cli", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_end_to_end_all_six_commands(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    u_key = tmp_path / "univ.json"
    m_key = tmp_path / "min.json"
    cred_file = tmp_path / "degree.sdjwt"
    u_db = tmp_path / "univ.db"
    m_db = tmp_path / "min.db"
    peers_file = tmp_path / "peers.json"

    # 1. keygen
    p1 = _run_cli(["keygen", "--out", str(u_key)], repo_root)
    assert p1.returncode == 0, p1.stderr
    u_info = json.loads(p1.stdout)
    assert u_info["key_id"].startswith("aegis:ed25519:")

    p2 = _run_cli(["keygen", "--out", str(m_key)], repo_root)
    assert p2.returncode == 0, p2.stderr
    m_info = json.loads(p2.stdout)

    # 2. issue (with selective disclosure)
    claims = json.dumps({"degree": "BSc CS", "national_id": "SECRET-999", "year": 2026})
    p3 = _run_cli(
        [
            "issue",
            "--key", str(u_key),
            "--subject", "citizen:ye:42",
            "--claims", claims,
            "--disclose", "degree,year",
            "--out", str(cred_file),
        ],
        repo_root,
    )
    assert p3.returncode == 0, p3.stderr
    assert "SECRET-999" not in cred_file.read_text(encoding="utf-8")

    # 3. verify (offline)
    p4 = _run_cli(
        ["verify", "--issuer-pub", str(u_key.with_suffix(".pub.json")), "--token", str(cred_file)],
        repo_root,
    )
    assert p4.returncode == 0, p4.stderr
    v_res = json.loads(p4.stdout)
    assert v_res["valid"] is True
    assert v_res["disclosed_claims"] == {"degree": "BSc CS", "year": 2026}
    assert v_res["hidden_claims"] == 1

    # 4. send (offline queue)
    p5 = _run_cli(
        [
            "send",
            "--name", "university",
            "--key", str(u_key),
            "--db", str(u_db),
            "--to", m_info["key_id"],
            "--payload", json.dumps({"type": "attestation", "ref": "CLI-1"}),
            "--offline",
        ],
        repo_root,
    )
    assert p5.returncode == 0, p5.stderr
    s_res = json.loads(p5.stdout)
    assert s_res["queued"] is True

    # 5. sync (start live ministry server and sync university WAL outbox via CLI)
    m_kp = KeyPair.from_dict(json.loads(m_key.read_text(encoding="utf-8")))
    m_node = AegisNode("ministry", m_kp, m_db)
    m_node.register_peer_b64(u_info["public_key_b64"])
    srv = m_node.create_http_server("127.0.0.1", 0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        peers_file.write_text(
            json.dumps([{"public_key_b64": m_info["public_key_b64"], "url": f"http://127.0.0.1:{port}"}]),
            encoding="utf-8",
        )
        p6 = _run_cli(
            [
                "sync",
                "--name", "university",
                "--key", str(u_key),
                "--db", str(u_db),
                "--peers", str(peers_file),
            ],
            repo_root,
        )
        assert p6.returncode == 0, p6.stderr
        sy_res = json.loads(p6.stdout)
        assert sy_res["delivered"] == 1
        assert sy_res["remaining_pending"] == 0
    finally:
        srv.shutdown()
        srv.server_close()
        m_node.close()

    # 6. audit
    p7 = _run_cli(["audit", "--name", "university", "--key", str(u_key), "--db", str(u_db)], repo_root)
    assert p7.returncode == 0, p7.stderr
    au_res = json.loads(p7.stdout)
    assert au_res["integrity_ok"] is True
    assert au_res["tree_size"] == 1
