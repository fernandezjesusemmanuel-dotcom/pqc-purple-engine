# pqc-purple-engine

**Local-First Post-Quantum Cryptography (PQC) & Infrastructure Purple Team Engine.**

`pqc-purple-engine` audits TLS and SSH infrastructure for classical weaknesses and quantum exposure (*Harvest Now, Decrypt Later*), generates a CycloneDX-inspired **CBOM** (Cryptographic Bill of Materials), and records every run in a tamper-evident SHA-256 hash-chained audit log.

Zero cloud dependencies. Zero external APIs. Designed to run locally on standard hardware.

---

## Architecture (Module 1 — Deterministic Scanner)

* **Isolated Lab (`internal: true`):** Runs an intentionally classical target (`debian:trixie-slim` with Nginx + OpenSSH using RSA-2048 and classical KEX) inside an air-gapped Docker bridge network.
* **TLS Auditor (`tls_audit.py`):** Probes protocol versions (TLS 1.0–1.3), enumerates accepted TLS 1.2 cipher suites, inspects X.509 certificates, and tests TLS 1.3 hybrid post-quantum key exchange (`X25519MLKEM768`) via OpenSSL 3.5+.
* **SSH Auditor (`ssh_audit.py`):** Parses raw `SSH_MSG_KEXINIT` packets (RFC 4253) directly over TCP sockets to inspect offered KEX, ciphers, MACs, and host keys, detecting hybrid PQC support (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`).
* **Pure Rule Engine (`pqc_classifier.py`):** Deterministic classification (`CRITICAL`, `WARNING`, `QUANTUM_RISK`, `UNKNOWN`, `ERROR`, `SAFE`) with zero AI hallucinations.
* **Glass-Box Auditability (`audit.log`):** Every report is hashed and chained to the previous entry (`prev_hash` + `entry_hash`) for verifiable compliance trails.

---

## Quick Start

Requires Docker and Docker Compose.

```bash
# 1. Build the isolated lab, wait for target healthcheck, and run the scan
docker compose up --build --exit-code-from scanner

# 2. Read the human-readable report (JSON CBOM is saved in reports/cbom_report.json)
cat reports/report.md

# 3. Verify the integrity of the SHA-256 audit log chain
docker compose run --rm scanner python main.py --verify-log

# 4. Tear down the lab containers and network
docker compose down