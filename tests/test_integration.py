import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "module2"))

import guardrails  # noqa: E402
import pqc_engine  # noqa: E402
import propose  # noqa: E402


class TestFeedbackLoopAndCLI(unittest.TestCase):
    def test_password_auth_guardrail(self):
        ok, _, name = guardrails.validate_edit("sshd", "PasswordAuthentication", "no")
        self.assertTrue(ok)
        self.assertEqual(name, "PasswordAuthentication")
        bad, _, _ = guardrails.validate_edit("sshd", "PasswordAuthentication", "yes")
        self.assertFalse(bad)

    def test_deception_iocs_trigger_ssh_password_auth(self):
        with tempfile.TemporaryDirectory() as td:
            iocs = Path(td) / "iocs.json"
            iocs.write_text(json.dumps([
                {"ip": "172.18.0.1", "protocols": ["ssh"], "auth_attempts": 4, "risk": 55}
            ]))
            extra = propose.load_deception_findings(iocs)
            self.assertIn("ssh", extra)
            self.assertEqual(extra["ssh"][0]["id"], "SSH-PASSWORD-AUTH")

    def test_propose_applies_password_auth_no(self):
        args = SimpleNamespace(no_llm=True, model=None, ollama_host="http://127.0.0.1:11434")
        findings = [{"id": "SSH-PASSWORD-AUTH", "severity": "HIGH"}]
        res, _, patched = propose.propose_service(args, "ssh", findings, ROOT / "target")
        directives = {e["directive"]: e["value"] for e in res["edits"]}
        self.assertEqual(directives.get("PasswordAuthentication"), "no")
        self.assertIn("PasswordAuthentication no", patched)

    def test_cli_parser(self):
        parser = pqc_engine.build_parser()
        args = parser.parse_args(["full", "--ollama-host", "http://192.168.100.188:11434", "--no-llm"])
        self.assertEqual(args.command, "full")
        self.assertTrue(args.no_llm)


if __name__ == "__main__":
    unittest.main()
