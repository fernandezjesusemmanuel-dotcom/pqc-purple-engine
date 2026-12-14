"""Derive a decoy profile from the REAL services' CBOM evidence (Module 1), so the decoy presents the
same TLS parameters, SSH banner and algorithm order as the system it protects. Deterministic per seed."""
import random

HOSTS = ["web", "app", "db", "files", "backup", "intranet", "git", "ci"]
USERS = ["admin", "deploy", "backup", "ubuntu", "dev", "svc"]
DEFAULT_BANNER = "SSH-2.0-OpenSSH_10.0p2 Debian-7"


def _first(cbom, kind):
    for c in cbom["components"]:
        if c["bom-ref"].split(":")[0] == kind and "error" not in c["evidence"]:
            return c["evidence"]
    return None


def build_profile(cbom, seed, index=0, tarpit=1.0):
    rnd = random.Random(f"{seed}-{index}")
    tls, ssh = _first(cbom, "tls"), _first(cbom, "ssh")
    p = {
        "decoy_id": f"d{index}-{seed}",
        "seed": f"{seed}-{index}",
        "hostname": f"{rnd.choice(HOSTS)}-{rnd.randint(1, 99):02d}",
        "fake_users": rnd.sample(USERS, 3),
        "limits": {"max_sessions": 8, "session_seconds": 300, "max_commands": 200},
        "ssh": {"enabled": False}, "tls": {"enabled": False},
    }
    if ssh:
        o = ssh["offered"]
        banner = ssh.get("banner") or DEFAULT_BANNER
        p["ssh"] = {"enabled": True, "banner": banner,
                    "rsa_bits": min(ssh.get("rsa_host_key_bits") or 3072, 4096),
                    "offered": {"kex": o["kex"], "enc": o["enc_c2s"], "mac": o["mac_c2s"]},
                    "accept_after_attempts": rnd.randint(2, 4), "tarpit_seconds": tarpit, "command_delay": 0.4}
    if tls:
        p["tls"] = {"enabled": True, "protocols": tls["protocols"], "tls12_ciphers": tls["tls12_ciphers"],
                    "cert": {k: tls["certificate"][k] for k in ("key_algorithm", "key_size", "signature_hash")},
                    "tarpit_seconds": tarpit}
    return p
