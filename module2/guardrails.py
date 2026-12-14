"""The safety boundary. Whatever the LLM says, only edits that pass THIS file are ever applied.
Allowlists are explicit (not 'anything not known-bad'), and every rule keeps a classical fallback
so a hardening step cannot lock out older-but-legitimate clients or the admin."""
import re

SAFE_CHARS = re.compile(r"^[A-Za-z0-9@.:,\- ]+$")  # no ';', quotes, newlines, '#', '$'

NGINX_CIPHERS = {
    "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305",
}
SSH_KEX_CLASSICAL = {
    "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
}
SSH_KEX = SSH_KEX_CLASSICAL | {"mlkem768x25519-sha256", "sntrup761x25519-sha512"}
SSH_CIPHERS = {
    "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-gcm@openssh.com",
    "aes256-ctr", "aes192-ctr", "aes128-ctr",
}
SSH_MACS = {
    "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "umac-128-etm@openssh.com",
    "hmac-sha2-256", "hmac-sha2-512", "umac-128@openssh.com",
}
SSH_HOSTKEYS = {"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}

RULES = {
    "nginx": {
        "ssl_protocols": dict(sep=" ", allowed={"TLSv1.2", "TLSv1.3"}, require_any=set()),
        "ssl_ciphers": dict(sep=":", allowed=NGINX_CIPHERS, require_any=set()),
        "ssl_ecdh_curve": dict(sep=":", allowed={"X25519MLKEM768", "X25519", "prime256v1", "secp384r1"},
                               require_any={"X25519", "prime256v1", "secp384r1"}),
    },
    "sshd": {
        "KexAlgorithms": dict(sep=",", allowed=SSH_KEX, require_any=SSH_KEX_CLASSICAL),
        "Ciphers": dict(sep=",", allowed=SSH_CIPHERS, require_any=set()),
        "MACs": dict(sep=",", allowed=SSH_MACS, require_any=set()),
        "HostKeyAlgorithms": dict(sep=",", allowed=SSH_HOSTKEYS, require_any={"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"}),
        "PasswordAuthentication": dict(sep=" ", allowed={"no"}, require_any=set()),
    },
}


def canonical(service, directive):
    """Case-insensitive lookup (sshd keywords are case-insensitive). None if not allowlisted."""
    for name in RULES[service]:
        if name.lower() == str(directive).strip().lower():
            return name
    return None


def validate_edit(service, directive, value):
    """Returns (ok, reason, canonical_directive)."""
    name = canonical(service, directive)
    if name is None:
        return False, f"directive '{directive}' is not in the {service} allowlist", None
    value = str(value).strip()
    if not value or not SAFE_CHARS.match(value):
        return False, "value is empty or contains characters outside the safe set", name
    rule = RULES[service][name]
    tokens = [t for t in value.split(rule["sep"]) if t]
    if not tokens:
        return False, "value has no tokens", name
    bad = [t for t in tokens if t not in rule["allowed"]]
    if bad:
        return False, f"values not in allowlist: {bad}", name
    if rule["require_any"] and not (set(tokens) & rule["require_any"]):
        return False, f"must keep at least one classical fallback from {sorted(rule['require_any'])}", name
    return True, "ok", name


def describe(service):
    """Constraint text shown to the model, generated from the same rules that enforce them."""
    out = {}
    for name, r in RULES[service].items():
        text = f"tokens separated by '{r['sep']}', each one of: {sorted(r['allowed'])}"
        if r["require_any"]:
            text += f"; must include at least one of: {sorted(r['require_any'])}"
        out[name] = text
    return out
