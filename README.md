<div align="center">
  <img src="docs/assets/aegismesh-logo.jpg" alt="AegisMesh Sovereign Shield Logo" width="160" />

  <h1>AegisMesh <code>v3.0.0 Studio GA</code></h1>

  <p>
    <strong>Sovereign Zero-Trust Data Exchange Kernel &amp; Offline-Resilient Cryptographic Credential Platform</strong>
  </p>

  <p>
    <code>Apache-2.0</code> &bull;
    <code>Python &gt;=3.11 + cryptography Only</code> &bull;
    <code>Zero-CDN Offline Studio (AR/EN)</code> &bull;
    <code>53/53 Pytest Passing</code> &bull;
    <code>11/11 Golden Parity v2</code> &bull;
    <code>63/63 Wired UI Controls</code>
  </p>

  <img src="docs/assets/aegismesh-mesh-hero.jpg" alt="AegisMesh 5-Node Sovereign Mesh Network" width="100%" />
</div>

## Overview

**AegisMesh** is a lightweight, open-source (`Apache-2.0`) alternative to heavy national interoperability stacks (X-Road, eIDAS 2.0) engineered for environments with unreliable, intermittent, constrained (`LoRa` / `SMS` / `2G` / `Satellite`), or completely air-gapped connectivity.

- **Ultra-Lean Core:** Python `>=3.11` standard library + `cryptography>=38.0.0` only — zero bloat, zero external runtime dependencies.
- **Offline Interactive Studio (`v3.0.0`):** Single-file, 100% offline, Zero-CDN bilingual (`AR`/`EN` RTL↔LTR) visual command center (`verifier-ui/aegismesh_studio_v3.html`) with 3 WCAG 2.1 AA/AAA themes (`Obsidian`, `Ivory`, `Tactical`), real in-browser WebCrypto/SVG cryptographic simulations, and **63/63** live wired controls (`0` dead buttons).
- **Cross-Runtime Wire Parity:** 100% verified parity across Python, Zero-Dep JavaScript (`11/11` Golden Vectors v2), and the Zero-CGO Go Reference Kernel blueprint (`docs/GO_KERNEL_BLUEPRINT.md`).

---

## Architecture & Visual Diagrams

### 1. Sovereign 5-Node Mesh & Zero-Trust Kernel Architecture

```mermaid
graph TB
  subgraph "Issuance & Hardware Root"
    HSM["HSM / PKCS#11 Bridge (PIN Lockout)"]
    ISS["Ed25519 / PQ-Hybrid Issuer"]
    HSM --> ISS
  end

  subgraph "Cryptographic Wire Layer"
    SDJWT["SD-JWT+KB (RFC 9901 Selective Disclosure)"]
    COSE["CBOR COSE_Sign1 (RFC 8949 / 9052, -75.7% Size)"]
    REV["W3C Bitstring Status List (131K Entries -> 1,967 B)"]
    ISS --> SDJWT
    ISS --> COSE
    ISS --> REV
  end

  subgraph "5-Node Resilient Mesh (LoRa / SMS / Air-Gapped .aegispack)"
    NA["Node A (Edge)"] <-->|"AEGR Multi-Hop / CRC-32C"| NB["Node B (Relay)"]
    NB <-->|"Adaptive Sync"| NC["Node C (Regional Hub)"]
    NC <-->|"Adaptive Sync"| ND["Node D (Relay)"]
    ND <-->|"AEGR Multi-Hop / CRC-32C"| NE["Node E (Edge)"]
  end

  subgraph "Governance, Audit & Offline Studio"
    MERKLE["RFC 6962 Append-Only Merkle Log"]
    QUORUM["5-of-7 Witness Quorum & Equivocation Quarantine"]
    STUDIO["AegisMesh Studio v3.0.0 (Zero-CDN AR/EN UI)"]
    NC --> MERKLE
    MERKLE --> QUORUM
    QUORUM --> STUDIO
  end

  COSE --> NA
  REV --> NC
```

### 2. Offline `.aegispack` Verification & 20x Anti-Zip-Bomb Pipeline

```mermaid
sequenceDiagram
  autonumber
  participant Op as "Air-Gapped Operator / USB"
  participant Node as "AegisNode / Studio Inspector"
  participant Sig as "Ed25519 Pre-Decompression Gate"
  participant Bomb as "Streaming 20x Zip-Bomb Guard"
  participant Rev as "W3C Bitstring & Merkle Verifier"

  Op->>Node: "Drop .aegispack (AEGP / AEGR)"
  Node->>Sig: "Verify Ed25519 Signature & AAD Before Inflate"
  alt "Invalid Signature"
    Sig-->>Op: "REJECT (InvalidSignatureError)"
  else "Valid Signature"
    Sig->>Bomb: "Stream Decompress (Max Ratio <= 20.0x)"
    alt "Ratio > 20.0x"
      Bomb-->>Op: "ABORT (BundleBombError)"
    else "Safe Ratio"
      Bomb->>Rev: "Check 131K Bitstring & RFC 6962 Proof"
      Rev-->>Op: "VERIFIED OFFLINE (100% Air-Gapped)"
    end
  end
```

### 3. Witness Quorum Epoch Rotation & Equivocation Quarantine

```mermaid
stateDiagram-v2
  [*] --> EpochActive: "Epoch N (5-of-7 Quorum Active)"
  EpochActive --> QuorumVote: "Collect Distinct Witness Votes"
  QuorumVote --> SybilBlocked: "Duplicate Witness Vote"
  SybilBlocked --> QuorumVote: "Reject (SybilDuplicateVoteError)"
  QuorumVote --> EpochActive: "Votes >= 5/7 -> Rotate to Epoch N+1"
  EpochActive --> Quarantined: "Conflicting STH Detected"
  Quarantined --> WebhookSent: "Persist SQLite equivocation_alerts + Ed25519 SSRF-Safe Webhook"
  WebhookSent --> EpochActive: "Post-Audit Manual Clearance"
```

---

## Core Capabilities

- **RFC 8032 Ed25519 + HSM/PKCS#11 & PQ-Hybrid Signer Layer:** Deterministic `aegis:ed25519:<sha256>` identities, pluggable `SignerProvider`, constant-time PIN-locked HSM bridge, and `PQHybridSignerEnvelope`.
- **Selective Disclosure (`SD-JWT`) & Strict RFC 8949/9052 `CBOR`/`COSE_Sign1`:** Salted claim disclosure hiding PII, canonical deterministic CBOR (rejecting duplicate keys and `NaN`/`Inf`), mandatory `kid` + external `AAD` binding (`75.71%` wire reduction vs SD-JWT).
- **W3C Bitstring Status List & 100k+ Offline Revocation:** `131,072` credential statuses compressed to `1,967 B` (`87.99%` reduction) with `0.00032 ms` p95 lookup latency and SQLite WAL atomic anti-rollback protection.
- **RFC 6962 Append-Only Merkle Log & Witness Quorum Governance:** `k-of-n` witness epoch rotation (`QuorumEpochStateMachine`), Sybil duplicate-vote defense, persistent `equivocation_alerts` quarantine, and Ed25519-signed SSRF-safe alert webhooks.
- **Air-Gapped `.aegispack` (`AEGP`) & Multi-Hop Relay (`AEGR`):** Pre-decompression Ed25519 verification, streaming `20x` anti-zip-bomb guard, loop/TTL enforcement, and `LoRa` SF12 / `SMS` GSM-7 / `QR` v10-L CRC-32C MTU framing.
- **Adaptive Sync & Production Observability:** Priority control-plane scheduling (`LORA` / `2G` / `SATELLITE` / `AIR_GAPPED` / `LAN_FIBER`), per-peer circuit breakers, idempotent DLQ replay, and native `/healthz`, `/readyz`, `/metrics/prometheus`, `/metrics/otlp` endpoints on `AegisNode`.
- **Verifiable Supply Chain:** Built-in CycloneDX 1.5 SBOM (`release/bom.cdx.json`), `release/SHA256SUMS`, and Ed25519-signed `release/RELEASE_MANIFEST.json`.

---

## AegisMesh Studio `v3.0.0` (6 Live Offline Workspaces)

Open `verifier-ui/aegismesh_studio_v3.html` directly in any modern browser — **no server, no internet, no CDN required**:

| Workspace | Real Interactive Capabilities |
| :--- | :--- |
| **1. Brand & Overview** | Sovereign shield brand identity, 3 WCAG AA/AAA themes (`Obsidian`, `Ivory`, `Tactical`), AR/EN RTL↔LTR toggle (`24/24` parity), KPI telemetry cards, and `20/20` studio completion tracker. |
| **2. SD-JWT & CBOR Studio** | Live claim selective disclosure toggles, decoy digest slider, Key Binding toggle, synchronized **CBOR `COSE_Sign1` (Tag 18 / Tag 24) Hex vs Diagnostic** inspector with `Header`/`Payload`/`Claims`/`Signature` highlighting. |
| **3. Interactive Merkle Tree** | Real RFC 6962 SHA-256 tree canvas (`0x00`/`0x01` domain separation), one-click leaf tamper injection showing root invalidation cascade, and Step-by-Step Inclusion Proof trace. |
| **4. W3C 16×16 Bitstring** | Interactive 256-slot revocation grid with live herd-privacy threshold guard and real browser `CompressionStream('gzip')` ratio meter over `16,384 B`. |
| **5. 5-Node Mesh & LoRa** | Interactive link cut / total blackout simulator, `requestAnimationFrame` animated multi-hop `.aegispack` (`AEGR`) convergence (`A→B→C`, `E→D→C`), LoRa/SMS CRC-32C frame corruptor, and real **Drag & Drop `.aegispack` Inspector** with `20x` Zip-Bomb gauge. |
| **6. Settings, HSM & Quorum** | Auto-saved node settings with validated JSON import/export, Ed25519 key rotator, HSM PIN 3-strike lockout, individual **7-Witness 5-of-7 interactive voting**, Sybil test, Ed25519-signed Webhook preview, and **Live SVG Sparklines** (Throughput & Latency). |

---

## Quickstart

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt pytest
pip install --no-deps -e .

# Run diagnostics and check version
aegismesh --version
aegismesh doctor --db ./data/node.db --key ./keys/node.json

# Generate institutional Ed25519 keypairs
aegismesh keygen --out ./keys/university.json
aegismesh keygen --out ./keys/ministry.json

# Issue an SD-JWT credential with selective disclosure
aegismesh issue \
  --key ./keys/university.json \
  --subject "citizen:ye:20260001" \
  --claims '{"full_name":"Amira Saleh","national_id":"YE-88442211","degree":"BSc Information Security","gpa":3.92}' \
  --disclose "degree" \
  --out ./degree.sdjwt

# Verify 100% offline
aegismesh verify --issuer-pub ./keys/university.pub.json --token ./degree.sdjwt
```

---

## Verified Benchmarks (`Python 3.11.2`, `cryptography 38.0.4`)

Reproduce locally via `PYTHONPATH=. python3 tests/benchmarks/run_benchmarks.py` and `PYTHONPATH=. python3 tests/benchmarks/bench_wire_profiles.py`:

| Benchmark / Metric | Measured Result | Throughput / Savings |
| :--- | :--- | :--- |
| **SD-JWT Issuance** (8 claims, Ed25519 + SHA-256) | `0.1674 ms` mean (`0.1845 ms` p95) | `5,974.1 ops/sec` |
| **Selective Disclosure Presentation** (3 of 8 claims) | `0.0182 ms` mean (`0.0211 ms` p95) | `55,008.0 ops/sec` |
| **Offline Verification + Revocation Check** | `0.2984 ms` mean (`0.3172 ms` p95) | `3,351.5 ops/sec` |
| **131,072-Entry W3C Revocation Bitstring (1% revoked)** | `16,384 B` → `1,967 B` (`7.0169 ms` compress) | `87.99%` reduction, `0.00032 ms` p95 lookup |
| **5-of-7 Witness Quorum STH Verification** | `0.7425 ms` mean (`0.7580 ms` p95) | 100% verified Ed25519 quorum |
| **CBOR `COSE_Sign1` vs SD-JWT Wire Footprint** | `947 B` → `230 B` (`lora_sf12`: 8 frames, `sms_gsm7`: 3 frames) | `75.71%` wire savings |
| **Compressed Exchange Payload** (10-credential batch) | `12,852 B` → `1,181 B` (`AGZ1`) | `90.81%` reduction |

---

## Verification & Release Gates

```bash
PYTHONPATH=. pytest -q tests/
node tests/verify_golden_parity.mjs
PYTHONPATH=. python3 tests/benchmarks/run_benchmarks.py
```

- **Automated Test Suite:** `53/53` tests passing (`0` failures), including 5,000-case deterministic codec fuzzing, 5-node asymmetric blackout Merkle convergence, WAL torn-tail crash recovery, Go wire-constant parity, and 100% STRIDE-to-pytest traceability.
- **Cross-Runtime Parity:** `GOLDEN_PARITY_V2_100_PERCENT_PASSED` (`11/11` checks).
- **UI & Accessibility Audit:** `63/63` wired controls (`0` dead), `0` CDN links, `0` blocking dialogs, `24/24` AR/EN i18n parity, WCAG 2.1 AA/AAA verified across all 3 themes.

---

## Repository Structure

```text
aegismesh/
├── aegismesh/              # Sovereign Zero-Trust Kernel (crypto, cbor_bridge, merkle, governance, bundle, relay, adaptive_sync, telemetry, sbom_manifest, cli)
├── verifier-ui/            # Offline Zero-CDN Studio v3.0.0 (aegismesh_studio_v3.html)
├── tests/                  # 53 pytest tests, 5,000-case property fuzzing, 5-node mesh, Golden Parity v2 (.mjs) & benchmarks
├── docs/                   # Normative specs, Threat Model, Go Kernel Blueprint, Runbook, Roadmaps & Brand Assets (docs/assets/)
├── release/                # CycloneDX 1.5 SBOM (bom.cdx.json), SHA256SUMS, Ed25519-signed RELEASE_MANIFEST.json & .sig
├── Dockerfile              # Hardened container build
├── docker-compose.yml      # Multi-node local simulation stack
└── LICENSE                 # Apache-2.0
```

## Documentation

- [`docs/MASTER_PLAN_30_TASKS.md`](docs/MASTER_PLAN_30_TASKS.md) — 30-Task Core Evolution Plan (`30/30` complete)
- [`docs/UI_MASTER_PLAN_20_TASKS.md`](docs/UI_MASTER_PLAN_20_TASKS.md) — 20-Task Studio `v3.0.0` Visual & Brand Plan (`20/20` complete)
- [`docs/SPEC.md`](docs/SPEC.md) — Normative protocol specification (`AEGIS-RFC-0001`)
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — STRIDE Threat Model & 100% Pytest Traceability Matrix
- [`docs/GO_KERNEL_BLUEPRINT.md`](docs/GO_KERNEL_BLUEPRINT.md) — Zero-CGO Go Reference Kernel Specification
- [`docs/RUNBOOK_OPERATIONS.md`](docs/RUNBOOK_OPERATIONS.md) — Operational Runbook & `v0.2.0` → `v2.5.0` Migration Guide
- [`docs/ROADMAP_V3.md`](docs/ROADMAP_V3.md) — Phase 2 (`v3.0.0`) Sovereign Mesh Roadmap
- [`CHANGELOG.md`](CHANGELOG.md) — Full Release History (`v0.1.0` → `v3.0.0 Studio GA`)

## License

Licensed under the **Apache License 2.0** — see [`LICENSE`](LICENSE) for details.

---

## Project Ownership & Developer Links | الملكية وروابط المطور

**Project:** AegisMesh  
**Engineering Identity:** M.GH.AL  
**Developer:** Mohammed Ghaleb Alaosimi  
**Role:** Full-Stack Developer · Software Engineer · IT Student  
**Part of the M.GH.AL Technology Ecosystem** — Developed and maintained by **Mohammed Ghaleb Alaosimi**.

### Project & Portfolio Links | روابط المشروع والموقع الرسمي

- **Repository:** [AegisMesh on GitHub](https://github.com/mghalaosimi-web/aegismesh-studio)
- **Live Website (Cloudflare Pages):** [mghalaosimi.pages.dev](https://mghalaosimi.pages.dev)
- **M.GH.AL Official Portfolio (Vercel):** [mghalaosimi-web.vercel.app](https://mghalaosimi-web.vercel.app)

### Developer & Professional Profiles | الملف المهني للمطور

- **GitHub:** [mghalaosimi-web](https://github.com/mghalaosimi-web)
- **LinkedIn:** [Mohammed Alaosimi](https://www.linkedin.com/in/mohammed-alaosimi-038155443/)
- **ORCID:** [0009-0000-6007-3170](https://orcid.org/0009-0000-6007-3170)
- **Credly:** [Mohammed Ghaleb Al-Aosimi](https://www.credly.com/users/mohammed-ghaleb-al-aosimi)

### Contact & Social Links | روابط التواصل

- **Instagram:** [@q_v94](https://www.instagram.com/q_v94/)
- **TikTok:** [@m.gh.al.2006](https://www.tiktok.com/@m.gh.al.2006)
