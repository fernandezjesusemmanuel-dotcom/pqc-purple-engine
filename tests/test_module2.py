"""Offline tests: mock Ollama server, no Docker, no GPU. Run: python -m unittest discover -s tests -v"""
import json, shutil, subprocess, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scanner"), str(ROOT / "module2"), str(ROOT)]
from main import build_cbom                      # noqa: E402  (Module 1)
from pqc_classifier import classify_ssh, classify_tls  # noqa: E402
import guardrails, closure                       # noqa: E402

CERT = {"subject": "CN=t", "key_algorithm": "RSA", "key_size": 2048, "signature_hash": "sha256", "not_after": "x"}


def cbom(tls_ciphers, kex, ssh_kex, ssh_enc, ssh_mac):
    tls = {"host": "target", "port": 443, "protocols": {"TLSv1.0": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
           "tls12_ciphers": tls_ciphers, "certificate": CERT, "pqc_hybrid_kex": kex}
    ssh = {"host": "target", "port": 22, "rsa_host_key_bits": 3072, "offered": {
        "kex": ssh_kex, "host_key": ["rsa-sha2-512", "ssh-ed25519"], "enc_c2s": ssh_enc, "enc_s2c": ssh_enc,
        "mac_c2s": ssh_mac, "mac_s2c": ssh_mac}}
    return build_cbom("target", [
        {"kind": "tls", "evidence": tls, "findings": classify_tls(tls)},
        {"kind": "ssh", "evidence": ssh, "findings": classify_ssh(ssh)}])


BEFORE = cbom(["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-SHA384", "AES128-SHA"], "classical:X25519",
              ["curve25519-sha256", "diffie-hellman-group14-sha256"], ["aes128-cbc", "aes128-gcm@openssh.com"],
              ["hmac-sha1", "hmac-sha2-256"])
AFTER = cbom(["ECDHE-RSA-AES128-GCM-SHA256"], "hybrid_negotiated",
             ["mlkem768x25519-sha256", "curve25519-sha256"], ["aes128-gcm@openssh.com"], ["hmac-sha2-256-etm@openssh.com"])

LLM_REPLIES = {  # what a (partly misbehaving) model might answer, per service
    "nginx": [
        {"directive": "ssl_ciphers", "value": "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384", "rationale": "AEAD+PFS only"},
        {"directive": "ssl_ecdh_curve", "value": "X25519MLKEM768", "rationale": "hybrid only"},          # no fallback -> reject
        {"directive": "load_module", "value": "/tmp/evil.so", "rationale": "x"},                          # not allowlisted
        {"directive": "ssl_protocols", "value": "TLSv1.2 TLSv1.3", "rationale": "not needed here"}],      # not needed
    "sshd": [
        {"directive": "KexAlgorithms", "value": "curve25519-sha256; rm -rf /", "rationale": "injection"},  # unsafe chars
        {"directive": "ciphers", "value": "aes256-gcm@openssh.com,aes128-gcm@openssh.com", "rationale": "AEAD"}],
}


class Mock(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        user = json.loads(body["messages"][1]["content"])
        out = json.dumps({"message": {"content": json.dumps({"edits": LLM_REPLIES[user["service"]]})}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass


class T(unittest.TestCase):
    def run_propose(self, tmp, *extra):
        (tmp / "reports").mkdir(exist_ok=True)
        (tmp / "reports" / "cbom_report.json").write_text(json.dumps(BEFORE))
        r = subprocess.run([sys.executable, str(ROOT / "module2" / "propose.py"), "--cbom", str(tmp / "reports/cbom_report.json"),
                            "--target-dir", str(ROOT / "target"), "--out", str(tmp / "reports"), *extra],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout

    def test_guardrails(self):
        g = guardrails.validate_edit
        self.assertTrue(g("nginx", "ssl_protocols", "TLSv1.2 TLSv1.3")[0])
        self.assertFalse(g("nginx", "ssl_protocols", "TLSv1 TLSv1.1")[0])
        self.assertFalse(g("nginx", "ssl_ecdh_curve", "X25519MLKEM768")[0])         # needs classical fallback
        self.assertTrue(g("sshd", "kexalgorithms", "mlkem768x25519-sha256,curve25519-sha256")[0])
        self.assertFalse(g("sshd", "MACs", "hmac-sha1")[0])
        self.assertFalse(g("nginx", "ssl_ciphers", "ECDHE-RSA-AES128-GCM-SHA256;")[0])
        self.assertFalse(g("nginx", "include", "/etc/passwd")[0])

    def test_llm_path_rejects_bad_edits_and_falls_back(self):
        srv = HTTPServer(("127.0.0.1", 0), Mock); threading.Thread(target=srv.serve_forever, daemon=True).start()
        tmp = Path(tempfile.mkdtemp())
        try:
            self.run_propose(tmp, "--ollama-host", f"http://127.0.0.1:{srv.server_port}", "--model", "mock")
            nginx = json.loads((tmp / "reports/proposals/nginx.proposal.json").read_text())
            sshd = json.loads((tmp / "reports/proposals/sshd.proposal.json").read_text())
            src = {e["directive"]: e["source"] for e in nginx["edits"]}
            self.assertEqual(src, {"ssl_ciphers": "llm", "ssl_ecdh_curve": "baseline"})
            self.assertEqual(len(nginx["rejected"]), 3)
            ssrc = {e["directive"]: e["source"] for e in sshd["edits"]}
            self.assertEqual(ssrc["Ciphers"], "llm"); self.assertEqual(ssrc["KexAlgorithms"], "baseline")
            patched = (tmp / "reports/mirror/target/nginx.conf").read_text()
            self.assertIn("ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", patched)
            self.assertNotIn("AES128-SHA;", patched)
            self.assertNotIn("evil", patched)
            sp = (tmp / "reports/mirror/target/sshd_lab.conf").read_text()
            self.assertIn("Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com", sp)
            self.assertNotIn("rm -rf", sp)
            self.assertTrue((tmp / "reports/mirror/docker-compose.override.yml").exists())
            # original target untouched
            self.assertIn("ssl_ecdh_curve X25519:prime256v1;", (ROOT / "target/nginx.conf").read_text())
        finally:
            srv.shutdown(); shutil.rmtree(tmp)

    def test_llm_down_and_no_llm_use_baseline(self):
        for extra in (["--ollama-host", "http://127.0.0.1:9", "--model", "x"], ["--no-llm"]):
            tmp = Path(tempfile.mkdtemp())
            try:
                self.run_propose(tmp, *extra)
                nginx = json.loads((tmp / "reports/proposals/nginx.proposal.json").read_text())
                self.assertTrue(all(e["source"] == "baseline" for e in nginx["edits"]))
            finally:
                shutil.rmtree(tmp)

    def test_audit_chain_valid(self):
        tmp = Path(tempfile.mkdtemp())
        try:
            self.run_propose(tmp, "--no-llm")
            r = subprocess.run([sys.executable, str(ROOT / "scanner/main.py"), "--verify-log", "--out", str(tmp / "reports")],
                               capture_output=True, text=True)
            self.assertIn("audit log OK", r.stdout)
        finally:
            shutil.rmtree(tmp)

    def test_closure(self):
        p = closure.compare(BEFORE, AFTER)
        self.assertEqual(p["verdict"], "ALL_ACTIONABLE_CLOSED", p)
        self.assertIn("CERT-QUANTUM", p["remaining_non_actionable"])     # honest: not fixable by config
        bad = cbom(["ECDHE-RSA-AES128-GCM-SHA256"], "hybrid_negotiated", ["curve25519-sha256"], ["aes128-gcm@openssh.com"],
                   ["hmac-sha1"])
        self.assertEqual(closure.compare(BEFORE, bad)["verdict"], "PARTIAL")


if __name__ == "__main__":
    unittest.main()
