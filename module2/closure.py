#!/usr/bin/env python3
"""Proof of closure: compare the CBOM before vs the CBOM of the patched mirror. Fully deterministic."""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from common.audit import append_event, sha256_file  # noqa: E402

import baseline  # noqa: E402

BAD = {"CRITICAL", "WARNING", "ERROR"}


def keyset(cbom):
    s = {}
    for c in cbom["components"]:
        for f in c.get("x-assessment", {}).get("findings", []):
            s[(c["bom-ref"], f["id"], json.dumps(f.get("evidence"), sort_keys=True))] = f
    return s


def compare(before, after):
    b, a = keyset(before), keyset(after)
    closed = [b[k] for k in b if k not in a]
    remaining = [a[k] for k in a if k in b]
    introduced = [a[k] for k in a if k not in b]
    open_actionable = [f for f in remaining if baseline.is_actionable(f["id"])]
    regressions = [f for f in introduced if f["severity"] in BAD]
    if regressions:
        verdict = "REGRESSION"
    elif open_actionable:
        verdict = "PARTIAL"
    else:
        verdict = "ALL_ACTIONABLE_CLOSED"
    return {"verdict": verdict,
            "closed": [f["id"] for f in closed], "still_open_actionable": [f["id"] for f in open_actionable],
            "remaining_non_actionable": [f["id"] for f in remaining if not baseline.is_actionable(f["id"])],
            "regressions": [f["id"] + ": " + f["message"] for f in regressions],
            "introduced_other": [f["id"] for f in introduced if f not in regressions]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", default="reports/cbom_report.json")
    ap.add_argument("--after", default="reports/mirror/scan/cbom_report.json")
    ap.add_argument("--out", default="reports")
    a = ap.parse_args()
    if not Path(a.after).exists():
        print("Mirror produced no report: the patched config did not build or start. DO NOT apply this patch.")
        append_event(a.out, "closure_verified", verdict="MIRROR_FAILED", before_sha256=sha256_file(a.before))
        sys.exit(1)
    proof = compare(json.loads(Path(a.before).read_text()), json.loads(Path(a.after).read_text()))
    proof["before_sha256"], proof["after_sha256"] = sha256_file(a.before), sha256_file(a.after)
    pf = Path(a.out) / "proposals" / "closure_proof.json"
    pf.parent.mkdir(parents=True, exist_ok=True)
    pf.write_text(json.dumps(proof, indent=2))
    append_event(a.out, "closure_verified", verdict=proof["verdict"], proof_sha256=sha256_file(pf),
                 before_sha256=proof["before_sha256"], after_sha256=proof["after_sha256"])
    print(json.dumps({k: proof[k] for k in ("verdict", "closed", "still_open_actionable", "regressions")}, indent=2))
    sys.exit(0 if proof["verdict"] == "ALL_ACTIONABLE_CLOSED" else 1)


if __name__ == "__main__":
    main()
