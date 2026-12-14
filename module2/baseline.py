"""Deterministic remediation catalog: finding id -> what can be fixed in config, and the safe default.
The LLM never decides WHICH problems exist or WHAT is allowed; it only tailors values within bounds."""

BASELINE = {
    "nginx": {
        "ssl_protocols": "TLSv1.2 TLSv1.3",
        "ssl_ciphers": ":".join(["ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
                                  "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384",
                                  "ECDHE-ECDSA-CHACHA20-POLY1305", "ECDHE-RSA-CHACHA20-POLY1305"]),
        "ssl_ecdh_curve": "X25519MLKEM768:X25519:prime256v1",
    },
    "sshd": {
        "KexAlgorithms": "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
        "Ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com",
        "MACs": "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com",
        "HostKeyAlgorithms": "ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
        "PasswordAuthentication": "no",
    },
}

def _edit(service, *directives):
    return dict(action="edit", service=service, directives=list(directives))

def _manual(note):
    return dict(action="manual", note=note)

def _none(note):
    return dict(action="none", note=note)

CATALOG = {
    "TLS-LEGACY-PROTO": _edit("nginx", "ssl_protocols"),
    "TLS-NO-13": _edit("nginx", "ssl_protocols"),
    "TLS-CIPHER-BROKEN": _edit("nginx", "ssl_ciphers"),
    "TLS-CIPHER-CBC": _edit("nginx", "ssl_ciphers"),
    "TLS-NO-PFS": _edit("nginx", "ssl_ciphers"),
    "KEX-CLASSICAL": _edit("nginx", "ssl_ecdh_curve"),
    "CERT-WEAK-KEY": _manual("Reissue the certificate (RSA >= 3072 or ECDSA P-256) and redeploy it."),
    "CERT-WEAK-SIG": _manual("Reissue the certificate with a SHA-256 or stronger signature."),
    "CERT-QUANTUM": _none("No production-ready post-quantum certificate path yet; track as roadmap item."),
    "SSH-WEAK-KEX": _edit("sshd", "KexAlgorithms"),
    "SSH-KEX-CLASSICAL": _edit("sshd", "KexAlgorithms"),
    "SSH-WEAK-ENC": _edit("sshd", "Ciphers"),
    "SSH-CBC": _edit("sshd", "Ciphers"),
    "SSH-LEGACY-MAC": _edit("sshd", "MACs"),
    "SSH-DSS": _edit("sshd", "HostKeyAlgorithms"),
    "SSH-WEAK-RSA": _manual("Generate a new RSA host key >= 3072 bits (or switch to Ed25519) and distribute the new fingerprint."),
    "SSH-HOSTKEY-QUANTUM": _none("No post-quantum host key algorithm is deployable in OpenSSH yet; track as roadmap item."),
    "SSH-PASSWORD-AUTH": _edit("sshd", "PasswordAuthentication"),
}

def is_actionable(finding_id):
    return CATALOG.get(finding_id, {}).get("action") == "edit"
