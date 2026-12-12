"""Rule-based classification. Pure functions: same input -> same output, no AI involved.
Severity order: CRITICAL > ERROR > WARNING > QUANTUM_RISK > UNKNOWN > SAFE."""

SEVERITY_ORDER = ["CRITICAL", "ERROR", "WARNING", "QUANTUM_RISK", "UNKNOWN", "SAFE"]
HYBRID_SSH_KEX = {"mlkem768x25519-sha256", "sntrup761x25519-sha512",
                  "sntrup761x25519-sha512@openssh.com"}


def _f(fid, severity, message, evidence=None):
    return {"id": fid, "severity": severity, "message": message, "evidence": evidence}


def worst(findings):
    sevs = {f["severity"] for f in findings}
    return next((s for s in SEVERITY_ORDER if s in sevs), "SAFE")


def _cipher_findings(ciphers):
    out = []
    for n in ciphers:
        up = n.upper()
        aead = any(t in up for t in ("GCM", "CHACHA20", "CCM"))
        if any(t in up for t in ("RC4", "3DES", "DES-CBC", "NULL", "EXP", "MD5")):
            out.append(_f("TLS-CIPHER-BROKEN", "CRITICAL", f"Broken cipher suite accepted: {n}", n))
        elif not aead:
            out.append(_f("TLS-CIPHER-CBC", "WARNING", f"Non-AEAD (CBC/MAC-then-encrypt) suite accepted: {n}", n))
        if not up.startswith(("ECDHE-", "DHE-", "EDH-")):
            out.append(_f("TLS-NO-PFS", "WARNING", f"Suite without forward secrecy accepted: {n}", n))
    return out


def classify_tls(r):
    out = []
    for proto in ("TLSv1.0", "TLSv1.1"):
        if r["protocols"].get(proto):
            out.append(_f("TLS-LEGACY-PROTO", "CRITICAL", f"Deprecated protocol enabled: {proto}", proto))
    if not r["protocols"].get("TLSv1.3"):
        out.append(_f("TLS-NO-13", "WARNING", "TLS 1.3 not supported (required for hybrid PQC key exchange)"))
    out += _cipher_findings(r.get("tls12_ciphers", []))

    c = r["certificate"]
    algo, size = c["key_algorithm"], c["key_size"]
    if algo == "DSA" or (algo == "RSA" and size and size < 2048):
        out.append(_f("CERT-WEAK-KEY", "CRITICAL", f"Weak certificate key: {algo}-{size}", f"{algo}-{size}"))
    if c["signature_hash"] in ("md5", "sha1"):
        out.append(_f("CERT-WEAK-SIG", "CRITICAL", f"Weak certificate signature hash: {c['signature_hash']}"))
    if algo != "unknown":
        out.append(_f("CERT-QUANTUM", "QUANTUM_RISK",
                      f"Certificate key {algo}-{size} is breakable by Shor's algorithm (authentication)", f"{algo}-{size}"))

    kex = r["pqc_hybrid_kex"]
    if kex == "hybrid_negotiated":
        out.append(_f("KEX-PQC", "SAFE", "Hybrid post-quantum key exchange negotiated", kex))
    elif kex.startswith("classical:"):
        out.append(_f("KEX-CLASSICAL", "QUANTUM_RISK",
                      "Key exchange is classical only: exposed to harvest-now-decrypt-later", kex))
    elif kex.startswith("not_applicable"):
        pass  # no TLS 1.3 -> hybrid KEX cannot exist; TLS-NO-13 already covers it
    else:
        out.append(_f("KEX-UNTESTED", "UNKNOWN", "Hybrid KEX could not be tested (OpenSSL too old?)", kex))
    return out


def _is_legacy_mac(m):
    base = m.replace("-etm@openssh.com", "")
    return base.startswith(("hmac-md5", "hmac-sha1", "umac-64"))


def classify_ssh(r):
    o = r["offered"]
    out = []
    for k in o["kex"]:
        if "sha1" in k or k.startswith("diffie-hellman-group1-"):
            out.append(_f("SSH-WEAK-KEX", "CRITICAL", f"Weak key exchange offered: {k}", k))
    for e in sorted(set(o["enc_c2s"]) | set(o["enc_s2c"])):
        if e in ("3des-cbc", "blowfish-cbc", "cast128-cbc") or e.startswith("arcfour"):
            out.append(_f("SSH-WEAK-ENC", "CRITICAL", f"Broken cipher offered: {e}", e))
        elif e.endswith("-cbc"):
            out.append(_f("SSH-CBC", "WARNING", f"CBC cipher offered: {e}", e))
    weak_macs = sorted(m for m in set(o["mac_c2s"]) | set(o["mac_s2c"]) if _is_legacy_mac(m))
    if weak_macs:
        out.append(_f("SSH-LEGACY-MAC", "WARNING",
                      "Legacy/short-tag MACs offered (deprecated, not practically broken as HMAC): "
                      + ", ".join(weak_macs), weak_macs))
    if "ssh-dss" in o["host_key"]:
        out.append(_f("SSH-DSS", "CRITICAL", "DSA host key algorithm offered", "ssh-dss"))
    bits = r.get("rsa_host_key_bits")
    if bits and bits < 2048:
        out.append(_f("SSH-WEAK-RSA", "CRITICAL", f"RSA host key too small: {bits} bits", bits))
    if HYBRID_SSH_KEX & set(o["kex"]):
        out.append(_f("SSH-KEX-PQC", "SAFE", "Hybrid post-quantum KEX offered",
                      sorted(HYBRID_SSH_KEX & set(o["kex"]))))
    else:
        out.append(_f("SSH-KEX-CLASSICAL", "QUANTUM_RISK",
                      "No hybrid PQC key exchange offered (harvest-now-decrypt-later)"))
    out.append(_f("SSH-HOSTKEY-QUANTUM", "QUANTUM_RISK",
                  "Host key algorithms are classical (RSA/ECDSA/Ed25519)", o["host_key"]))
    return out
