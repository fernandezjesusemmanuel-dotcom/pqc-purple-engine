"""How indistinguishable is the decoy from the real service? Uses Module 1's own scanner on both."""
SSH_SKIP = {"lang_c2s", "lang_s2c"}


def _ev(cbom, kind):
    for c in cbom["components"]:
        if c["bom-ref"].split(":")[0] == kind and "error" not in c["evidence"]:
            return c["evidence"]
    return None


def compare(real_cbom, tls_decoy=None, ssh_decoy=None):
    checks = []

    def add(name, real, decoy, note=None):
        checks.append({"check": name, "real": real, "decoy": decoy, "match": real == decoy, "note": note})

    rt, rs = _ev(real_cbom, "tls"), _ev(real_cbom, "ssh")
    if tls_decoy and rt:
        add("tls.protocols", rt["protocols"], tls_decoy["protocols"])
        add("tls.tls12_ciphers", sorted(rt["tls12_ciphers"]), sorted(tls_decoy["tls12_ciphers"]))
        for k in ("key_algorithm", "key_size", "signature_hash"):
            add(f"tls.cert.{k}", rt["certificate"][k], tls_decoy["certificate"][k])
        add("tls.hybrid_kex", rt["pqc_hybrid_kex"], tls_decoy["pqc_hybrid_kex"],
            "Python's ssl cannot replicate server-side ML-KEM hybrid groups" if rt["pqc_hybrid_kex"] != tls_decoy["pqc_hybrid_kex"] else None)
    if ssh_decoy and rs:
        add("ssh.banner", rs.get("banner"), ssh_decoy["banner"])
        for k in ("kex", "enc_c2s", "mac_c2s"):
            real_l, dec_l = rs["offered"][k], ssh_decoy["offered"][k]
            cannot = [a for a in real_l if a not in dec_l]
            extra = [a for a in dec_l if a not in real_l]
            add(f"ssh.{k}", real_l, dec_l,
                (f"decoy cannot offer: {cannot}" if cannot else "") + (f" decoy offers extra: {extra}" if extra else "") or None)
    score = round(sum(c["match"] for c in checks) / len(checks), 2) if checks else None
    return {"score": score, "checks": checks, "mismatches": [c for c in checks if not c["match"]]}
