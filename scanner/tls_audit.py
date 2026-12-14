"""Deterministic TLS evidence collection (stdlib + cryptography). No AI, no external APIs."""
import re
import shutil
import socket
import ssl
import subprocess
import warnings

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

warnings.filterwarnings("ignore", category=DeprecationWarning)

PROTOCOLS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
CAUGHT = (ssl.SSLError, OSError, ValueError)


def _context(version):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we audit, we do not trust
    ctx.minimum_version = version
    ctx.maximum_version = version
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")  # let us *see* legacy support
    except ssl.SSLError:
        pass
    return ctx


def _handshake(host, port, ctx, timeout):
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as s:
            return s.version(), s.cipher(), s.getpeercert(binary_form=True)


def probe_protocols(host, port, timeout=5):
    result = {}
    for name, version in PROTOCOLS.items():
        try:
            _handshake(host, port, _context(version), timeout)
            result[name] = True
        except CAUGHT:
            result[name] = False
    return result


def probe_tls12_ciphers(host, port, timeout=5):
    """Offer each TLS 1.2 suite individually; keep the ones the server accepts."""
    accepted = []
    for c in _context(ssl.TLSVersion.TLSv1_2).get_ciphers():
        if c["protocol"] == "TLSv1.3":
            continue
        ctx = _context(ssl.TLSVersion.TLSv1_2)
        try:
            ctx.set_ciphers(c["name"] + ":@SECLEVEL=0")
            _handshake(host, port, ctx, timeout)
            accepted.append(c["name"])
        except CAUGHT:
            continue
    return accepted


def parse_cert(der):
    cert = x509.load_der_x509_certificate(der)
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        algo, size = "RSA", pk.key_size
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        algo, size = f"ECDSA-{pk.curve.name}", pk.key_size
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        algo, size = "Ed25519", 256
    elif isinstance(pk, ed448.Ed448PublicKey):
        algo, size = "Ed448", 448
    elif isinstance(pk, dsa.DSAPublicKey):
        algo, size = "DSA", pk.key_size
    else:
        algo, size = "unknown", None
    sig = cert.signature_hash_algorithm
    return {
        "subject": cert.subject.rfc4514_string(),
        "key_algorithm": algo,
        "key_size": size,
        "signature_hash": sig.name if sig else None,
        "not_after": (cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after).isoformat(),
    }


def probe_hybrid_kex(host, port, timeout=10):
    """Ask for X25519MLKEM768 with X25519 as fallback, so a refusal is visible.
    Returns 'hybrid_negotiated', 'classical:<group>' or 'untested' (never guesses)."""
    if not shutil.which("openssl"):
        return "untested"
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-tls1_3",
           "-groups", "X25519MLKEM768:X25519"]
    try:
        out = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return "untested"
    text = (out.stdout + out.stderr).decode(errors="replace")
    # Verified against OpenSSL 3.6: a hybrid handshake prints "Negotiated TLS1.3 group: <g>",
    # a classical one prints "Peer Temp Key: <g>, <bits> bits" instead. Accept both.
    m = (re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
         or re.search(r"Peer Temp Key:\s*([^,\s]+)", text))
    if not m:
        return "untested"  # old OpenSSL, unknown group, or handshake failed
    group = m.group(1)
    return "hybrid_negotiated" if "MLKEM" in group.upper() else f"classical:{group}"


def scan_tls(host, port, timeout=5):
    version, cipher, der = _handshake(host, port, _default_ctx(), timeout)
    protocols = probe_protocols(host, port, timeout)
    if protocols.get("TLSv1.3"):
        kex = probe_hybrid_kex(host, port)
    else:
        kex = "not_applicable:no_tls13"  # already reported as TLS-NO-13
    return {
        "host": host,
        "port": port,
        "negotiated_default": {"protocol": version, "cipher": cipher[0]},
        "protocols": protocols,
        "tls12_ciphers": probe_tls12_ciphers(host, port, timeout) if protocols.get("TLSv1.2") else [],
        "certificate": parse_cert(der),
        "pqc_hybrid_kex": kex,
    }


def _default_ctx():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
