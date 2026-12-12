"""pqc-purple-engine / Module 1: deterministic crypto inventory (CBOM-style) + audit log."""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from pqc_classifier import classify_ssh, classify_tls, worst
from ssh_audit import scan_ssh
from tls_audit import scan_tls

ZERO = "0" * 64


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_cbom(host, services):
    comps = []
    for svc in services:
        comps.append({
            "type": "cryptographic-asset",
            "bom-ref": f"{svc['kind']}:{host}:{svc['evidence']['port']}",
            "name": f"{svc['kind']}@{host}:{svc['evidence']['port']}",
            "evidence": svc["evidence"],
            "x-assessment": {"overall": worst(svc["findings"]), "findings": svc["findings"]},
        })
    return {
        "bomFormat": "CycloneDX-inspired",  # not yet validated against the CycloneDX 1.6 CBOM schema
        "specVersion": "0.1-draft",
        "metadata": {"timestamp": now(), "tool": "pqc-purple-engine/module1", "target": host},
        "components": comps,
    }


def render_md(cbom):
    lines = [f"# CBOM report: {cbom['metadata']['target']}", f"_Generated {cbom['metadata']['timestamp']}_", ""]
    for c in cbom["components"]:
        a = c["x-assessment"]
        lines += [f"## {c['name']}: **{a['overall']}**", ""]
        for f in a["findings"]:
            lines.append(f"- `{f['severity']}` {f['message']}")
        lines.append("")
    return "\n".join(lines)


def _entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def append_audit(out, report):
    log = out / "audit.log"
    prev = ZERO
    if log.exists() and log.read_text().strip():
        prev = json.loads(log.read_text().splitlines()[-1])["entry_hash"]
    entry = {"ts": now(), "event": "scan_completed",
             "report_sha256": hashlib.sha256(report.read_bytes()).hexdigest(), "prev_hash": prev}
    entry["entry_hash"] = _entry_hash(entry)
    with log.open("a") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")


def verify_audit(out):
    log = out / "audit.log"
    if not log.exists():
        print("no audit log yet (run a scan first)")
        return 0
    prev = ZERO
    for i, line in enumerate(log.read_text().splitlines(), 1):
        try:
            e = json.loads(line)
            ok = e["prev_hash"] == prev and e["entry_hash"] == _entry_hash(e)
        except (ValueError, KeyError):
            ok = False
        if not ok:
            print(f"AUDIT LOG BROKEN at entry {i}")
            return 1
        prev = e["entry_hash"]
    print("audit log OK")
    return 0


def safe_scan(kind, scan_fn, classify_fn, host, port):
    """One failing service must not sink the report of the others."""
    try:
        ev = scan_fn(host, port)
        return {"kind": kind, "evidence": ev, "findings": classify_fn(ev)}
    except Exception as exc:  # deliberate: any failure becomes evidence, not a crash
        err = f"{type(exc).__name__}: {exc}"
        ev = {"host": host, "port": port, "error": err}
        finding = {"id": "SCAN-ERROR", "severity": "ERROR",
                   "message": f"Scan failed, service state unknown: {err}", "evidence": err}
        return {"kind": kind, "evidence": ev, "findings": [finding]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host")
    ap.add_argument("--tls", type=int, nargs="*", default=[])
    ap.add_argument("--ssh", type=int, nargs="*", default=[])
    ap.add_argument("--out", default="reports")
    ap.add_argument("--verify-log", action="store_true")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    if a.verify_log:
        sys.exit(verify_audit(out))
    if not a.host:
        ap.error("--host is required")

    services = []
    for p in a.tls:
        services.append(safe_scan("tls", scan_tls, classify_tls, a.host, p))
    for p in a.ssh:
        services.append(safe_scan("ssh", scan_ssh, classify_ssh, a.host, p))

    cbom = build_cbom(a.host, services)
    report = out / "cbom_report.json"
    report.write_text(json.dumps(cbom, indent=2))
    (out / "report.md").write_text(render_md(cbom))
    append_audit(out, report)
    for c in cbom["components"]:
        print(f"{c['name']:<28} {c['x-assessment']['overall']}")
    if any(c["x-assessment"]["overall"] == "ERROR" for c in cbom["components"]):
        sys.exit(2)  # report was still written; non-zero so CI/scripts notice


if __name__ == "__main__":
    main()
