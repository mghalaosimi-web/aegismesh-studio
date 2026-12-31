# AegisMesh Phase 2 Roadmap (`v3.0.0` Sovereign Mesh Evolution)

**Baseline:** `v2.4.0` / `v2.5.0 GA` (Python 3.11 stdlib + `cryptography`, Zero-Dependency JS Control Center, Go Blueprint)  
**Objective:** Extend AegisMesh from single-organization offline exchange into a multi-national, post-quantum, hardware-attested federated credential mesh.

## 1. Go Reference Kernel (`aegismesh-go` v3.0)
- Compile full `CGO_ENABLED=0` static binaries (`linux/amd64`, `linux/arm64`, `windows/amd64`) implementing every wire constant verified in `tests/test_wire_constants_parity.py`.
- Enforce cross-language CI gate running `tests/golden_vectors.json` across Python, Node.js, and Go on every commit.
- Target `< 0.05 ms` offline Ed25519 SD-JWT verification and `< 12 MB` idle RSS on ARM edge routers.

## 2. Native Post-Quantum Composite Signatures (ML-DSA-65 + Ed25519)
- Upgrade `PQHybridSignerEnvelope` from deterministic framing to native FIPS 204 (`ML-DSA-65`) + RFC 8032 (`Ed25519`) composite verification once upstream OpenSSL/Python bindings reach GA.
- Introduce dual-era trust anchors allowing seamless migration without invalidating historical Merkle audit checkpoints.

## 3. Hardware Attestation & Production PKCS#11 / TPM 2.0
- Ship optional native PKCS#11 (`SoftHSM2`, YubiHSM2, Thales Luna) and Linux TPM 2.0 providers implementing `SignerProvider`.
- Add hardware-backed key-wrap attestation proofs into `KeyRotationCert` and `WitnessQuorumEpoch`.

## 4. Federated Multi-Region Witness Gossip & Delay-Tolerant Networking (DTN)
- Implement Bundle Protocol v7 (RFC 9171) convergence adapter alongside LoRa/SMS and `.aegispack` sneakernet relays.
- Add automated cross-region witness gossip reconciliation with bandwidth-capped Bloom/IBLT delta sync.

## 5. OpenID4VCI / OpenID4VP & ISO 18013-5 mdoc Interoperability
- Native bidirectional bridge between AegisMesh `COSE_Sign1` / W3C Bitstring Status Lists and ISO 18013-5 mobile driving license (`mdoc`) / eIDAS 2.0 EUDI Wallet verifiers.
- Zero-knowledge predicate proofs (age-over-18, residency-in-region) without exposing raw citizen identifiers.
