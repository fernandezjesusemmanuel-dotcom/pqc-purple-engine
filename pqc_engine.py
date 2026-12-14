#!/usr/bin/env python3
"""PQC Purple Engine — unified CLI orchestrator for Modules 1, 2, and 3."""
import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PY = sys.executable


def run(cmd):
    print(f"\n>>> {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=ROOT)
    if res.returncode != 0:
        sys.exit(res.returncode)


def cmd_scan(_args):
    run(["docker", "compose", "up", "--build", "--abort-on-container-exit", "--exit-code-from", "scanner"])
    run(["docker", "compose", "down"])


def cmd_remediate(args):
    prop = [PY, "module2/propose.py", "--ollama-host", args.ollama_host, "--model", args.model, "--out", args.out]
    if args.no_llm:
        prop.append("--no-llm")
    iocs = Path(args.deception_iocs) if args.deception_iocs else Path(args.out) / "deception" / "iocs.json"
    if iocs.exists():
        prop.extend(["--deception-iocs", str(iocs)])
    run(prop)
    if not args.skip_mirror:
        override = Path(args.out) / "mirror" / "docker-compose.override.yml"
        run(["docker", "compose", "-f", "docker-compose.yml", "-f", str(override),
             "-p", "pqc-mirror", "up", "--build", "--abort-on-container-exit", "--exit-code-from", "scanner"])
        run(["docker", "compose", "-p", "pqc-mirror", "down"])
        run([PY, "module2/closure.py"])


def cmd_deception(args):
    run([PY, "module3/deception.py", *args.extra])


def cmd_full(args):
    cmd_scan(args)
    cmd_remediate(args)


def build_parser():
    ap = argparse.ArgumentParser(prog="pqc_engine.py", description="PQC Purple Engine orchestrator")
    sub = ap.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Module 1: run CBOM scan against target")
    p_scan.set_defaults(func=cmd_scan)

    def add_remediate_opts(p):
        p.add_argument("--ollama-host", default=os.environ.get("OLLAMA_HOST_URL", "http://127.0.0.1:11434"))
        p.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:14b"))
        p.add_argument("--out", default="reports")
        p.add_argument("--no-llm", action="store_true")
        p.add_argument("--deception-iocs", default=None)
        p.add_argument("--skip-mirror", action="store_true")

    p_rem = sub.add_parser("remediate", help="Module 2: propose patches, verify in mirror and check closure")
    add_remediate_opts(p_rem)
    p_rem.set_defaults(func=cmd_remediate)

    p_dec = sub.add_parser("deception", help="Module 3: forward commands to module3/deception.py")
    p_dec.add_argument("extra", nargs=argparse.REMAINDER, help="arguments for deception.py (up, down, fidelity, analyze, watch)")
    p_dec.set_defaults(func=cmd_deception)

    p_full = sub.add_parser("full", help="Run Module 1 scan -> Module 2 remediation (with Module 3 IOCs if present) -> mirror closure")
    add_remediate_opts(p_full)
    p_full.set_defaults(func=cmd_full)

    return ap


def main():
    args = build_parser().parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
