"""HTTPS decoy mirroring the real server's TLS profile. Logs requests + JA3, flags probes of juicy paths."""
import datetime
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from .fakeshell import FakeFS
from .fingerprints import ja3, peek_client_hello

VERSIONS = [("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
            ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3)]
HASHES = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
PROBE_PATHS = {"/.env", "/.git/config", "/backup/", "/backup.zip", "/admin/", "/wp-login.php", "/phpmyadmin/",
               "/server-status", "/actuator/env", "/config.json"}
LOGIN = (b"<!doctype html><title>Admin Console</title><h1>Admin Console</h1>"
         b"<form method=post action=/login><input name=username><input name=password type=password>"
         b"<button>Sign in</button></form>")


def make_context(tls, hostname):
    """Self-signed cert + SSLContext matching the profile (protocol range, TLS1.2 suites, key type/size)."""
    key = rsa.generate_private_key(65537, tls["cert"].get("key_size") or 2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    now = datetime.datetime.now(datetime.timezone.utc)
    h = HASHES.get(tls["cert"].get("signature_hash"), hashes.SHA256)()
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365)).sign(key, h))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    enabled = [v for n, v in VERSIONS if tls["protocols"].get(n)] or [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3]
    ctx.minimum_version, ctx.maximum_version = enabled[0], enabled[-1]
    legacy = any(tls["protocols"].get(n) for n in ("TLSv1.0", "TLSv1.1"))
    if tls.get("tls12_ciphers"):
        ctx.set_ciphers(":".join(tls["tls12_ciphers"]) + (":@SECLEVEL=0" if legacy else ""))
    d = Path(tempfile.mkdtemp(prefix="decoy-tls-"))
    (d / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    (d / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    ctx.load_cert_chain(d / "c.pem", d / "k.pem")
    return ctx


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):  # handshake aborts etc. are routine noise
        pass


class _Handler(BaseHTTPRequestHandler):
    server_version, sys_version = "nginx", ""
    timeout = 10

    def _release(self):
        if getattr(self, "_held", False):
            self._held = False
            self.server.decoy.sem.release()

    def setup(self):
        # NB: socketserver calls setup() OUTSIDE its try/finally, so finish() is NOT called if setup() raises.
        self._held = False
        d = self.server.decoy
        if not d.sem.acquire(blocking=False):
            d.log.emit("https", "connection_dropped", self.client_address, reason="max_sessions")
            raise ConnectionAbortedError
        self._held = True
        try:
            raw = self.request
            raw.settimeout(10)
            fp = None
            try:
                fp = ja3(peek_client_hello(raw))
            except OSError:
                pass
            self.ja3 = fp[0] if fp else None
            self.ja3_string = fp[1] if fp else None
            d.log.emit("https", "connect", self.client_address, ja3=self.ja3, ja3_string=self.ja3_string)
            try:
                self.request = d.ctx.wrap_socket(raw, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                d.log.emit("https", "tls_handshake_failed", self.client_address, severity="low",
                           reason=str(exc)[:120], ja3=self.ja3)
                raise ConnectionAbortedError
            super().setup()
        except BaseException:
            self._release()
            raise

    def finish(self):
        try:
            super().finish()
        except Exception:
            pass
        self._release()

    def log_message(self, *a):
        pass

    def _body(self):
        try:
            n = min(int(self.headers.get("Content-Length") or 0), 4096)
        except ValueError:
            n = 0
        return self.rfile.read(n).decode(errors="replace") if n else ""

    def _send(self, code, body=b"", ctype="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle(self):
        d = self.server.decoy
        u = urlsplit(self.path)
        path, body = u.path, self._body() if self.command == "POST" else ""
        probe = path in PROBE_PATHS
        d.log.emit("https", "http_request", self.client_address, severity="medium" if probe else "low",
                   method=self.command, path=path, query=u.query, host=self.headers.get("Host"),
                   user_agent=self.headers.get("User-Agent"), ja3=self.ja3)
        if path == "/login" and self.command == "POST":
            form = {k: v[0] for k, v in parse_qs(body).items()}
            time.sleep(d.tarpit)
            d.log.emit("https", "login_attempt", self.client_address, severity="medium",
                       username=form.get("username"), password=form.get("password"))
            return self._send(401, b"Invalid credentials")
        if path == "/robots.txt":
            return self._send(200, b"User-agent: *\nDisallow: /backup/\nDisallow: /admin/\n", "text/plain")
        if path == "/.env":
            d.log.emit("https", "canary_access", self.client_address, severity="high", path="/.env",
                       token=d.fs.token("/var/www/.env"))
            return self._send(200, d.fs.files["/var/www/.env"].encode(), "text/plain")
        if path == "/":
            return self._send(200, LOGIN)
        return self._send(404, b"<html><center><h1>404 Not Found</h1></center><hr><center>nginx</center></html>")

    do_GET = do_POST = do_HEAD = _handle

    def do_PUT(self):
        self.server.decoy.log.emit("https", "http_request", self.client_address, method=self.command, path=self.path)
        self._send(405, b"")

    do_DELETE = do_OPTIONS = do_PATCH = do_PUT


class HTTPSDecoy:
    def __init__(self, profile, log, port, bind="0.0.0.0"):
        self.log = log
        self.tarpit = profile["tls"].get("tarpit_seconds", 0)
        self.fs = FakeFS(profile["seed"], profile["hostname"], profile["fake_users"])
        self.ctx = make_context(profile["tls"], profile["hostname"])
        self.sem = threading.BoundedSemaphore(profile["limits"]["max_sessions"])
        self.srv = _Server((bind, port), _Handler)
        self.srv.decoy = self
        self.port = self.srv.server_address[1]

    def serve_forever(self):
        self.srv.serve_forever()

    def shutdown(self):
        self.srv.shutdown()
        self.srv.server_close()
