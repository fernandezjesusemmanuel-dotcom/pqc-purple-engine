#!/usr/bin/env python3
"""Module 3 orchestrator: plan / up / down / status / watch / analyze / fidelity.
Decoys are isolated, hardened, never execute attacker input, and never touch your real services."""
import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "scanner")]
from common.audit import append_event, sha256_file  # noqa: E402

import analyze as an  # noqa: E402
import docker_ops as dk  # noqa: E402
import fidelity  # noqa: E402
from decoy_profile import build_profile  # noqa: E402

ESCALATE = {"auth_attempt", "login_attempt", "command", "canary_access", "download_attempt"}


def paths(out):
    out = Path(out).resolve()
    return out, out / "profiles", out / "logs"


def write_profile(args, index):
    out, pdir, ldir = paths(args.out)
    cbom = json.loads(Path(args.cbom).read_text())
    prof = build_profile(cbom, args.seed, index, tarpit=args.tarpit)
    pdir.mkdir(parents=True, exist_ok=True)
    (ldir / prof["decoy_id"]).mkdir(parents=True, exist_ok=True)
    if os.getuid() == 0:              # decoy runs as uid 10001 in that case: let it write its log
        (ldir / prof["decoy_id"]).chmod(0o777)
    pf = pdir / f"{prof['decoy_id']}.json"
    pf.write_text(json.dumps(prof, indent=2))
    return prof, pf, ldir / prof["decoy_id"]


def spawn(args, index):
    prof, pf, ld = write_profile(args, index)
    dk.run(dk.run_args(prof, pf, ld, args.network), args.dry_run)
    append_event(paths(args.out)[0], "decoy_started", decoy_id=prof["decoy_id"], hostname=prof["hostname"],
                 profile_sha256=sha256_file(pf))
    print(f"decoy {prof['decoy_id']} ({prof['hostname']}) started")
    return prof["decoy_id"]


def plan_escalations(new_events, seen_ips, spawned, max_decoys):
    """Pure: which newly-hostile source IPs deserve a fresh sibling decoy? One per first-contact IP, capped."""
    picks = []
    for e in new_events:
        ip = e.get("src_ip")
        if ip and e["event"] in ESCALATE and ip not in seen_ips:
            seen_ips.add(ip)
            if spawned + len(picks) < max_decoys:
                picks.append(ip)
    return picks


def read_new(ldir, offsets):
    new = []
    for f in sorted(Path(ldir).glob("*/events.jsonl")):
        with open(f) as fh:
            fh.seek(offsets.get(f, 0))
            for line in fh:
                try:
                    new.append(json.loads(line))
                except ValueError:
                    pass
            offsets[f] = fh.tell()
    return new


def do_analyze(args):
    out, _, ldir = paths(args.out)
    iocs = an.analyze(an.load_events(ldir))
    recs = an.recommendations(iocs)
    (out / "iocs.json").write_text(json.dumps(iocs, indent=2))
    (out / "report.md").write_text(an.render_md(iocs, recs))
    (out / "blocklist.proposal.nft").write_text(an.blocklist(iocs))
    append_event(out, "deception_report", iocs_sha256=sha256_file(out / "iocs.json"), sources=len(iocs),
                 max_risk=max((r["risk_score"] for r in iocs.values()), default=0))
    print(f"{len(iocs)} source(s); report: {out / 'report.md'}")


def do_watch(args):
    out, _, ldir = paths(args.out)
    offsets, seen, born, nxt = {}, set(), {}, args.count
    last_report = 0
    print(f"watching {ldir} (Ctrl-C to stop)")
    try:
        while True:
            ev = read_new(ldir, offsets)
            for ip in plan_escalations(ev, seen, len(born), args.max_extra):
                print(f"first hostile contact from {ip}: spawning sibling decoy")
                born[spawn(args, nxt)] = time.time()
                nxt += 1
            for did, t0 in list(born.items()):
                if time.time() - t0 > args.ttl_minutes * 60:
                    dk.remove([f"pqc-decoy-{did}"], args.dry_run)
                    del born[did]
            if ev and time.time() - last_report > 30:
                do_analyze(args)
                last_report = time.time()
            time.sleep(args.interval)
    except KeyboardInterrupt:
        do_analyze(args)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["plan", "up", "down", "status", "watch", "analyze", "fidelity"])
    ap.add_argument("--cbom", default="reports/cbom_report.json")
    ap.add_argument("--out", default="reports/deception")
    ap.add_argument("--count", type=int, default=2)
    ap.add_argument("--seed", default="1")
    ap.add_argument("--tarpit", type=float, default=1.0, help="seconds of delay per auth/login attempt")
    ap.add_argument("--network", default="pqc-purple-engine_lab")
    ap.add_argument("--max-extra", type=int, default=4, help="max sibling decoys spawned by watch")
    ap.add_argument("--ttl-minutes", type=int, default=120)
    ap.add_argument("--interval", type=float, default=2.0)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--host"), ap.add_argument("--tls-port", type=int, default=443), ap.add_argument("--ssh-port", type=int, default=22)
    a = ap.parse_args()

    if a.cmd == "plan":
        for i in range(a.count):
            prof, pf, _ = write_profile(a, i)
            print(f"{prof['decoy_id']}: {prof['hostname']} -> {pf}")
    elif a.cmd == "up":
        if not a.no_build:
            dk.run(dk.build_cmd(), a.dry_run)
        for i in range(a.count):
            spawn(a, i)
    elif a.cmd == "down":
        dk.remove(dk.list_decoys() if not a.dry_run else ["<all pqc.decoy=1>"], a.dry_run)
    elif a.cmd == "status":
        print("\n".join(dk.list_decoys()) or "no decoys")
    elif a.cmd == "watch":
        do_watch(a)
    elif a.cmd == "analyze":
        do_analyze(a)
    elif a.cmd == "fidelity":
        from ssh_audit import scan_ssh
        from tls_audit import scan_tls
        real = json.loads(Path(a.cbom).read_text())
        res = fidelity.compare(real, scan_tls(a.host, a.tls_port), scan_ssh(a.host, a.ssh_port))
        print(json.dumps(res, indent=2))
        append_event(paths(a.out)[0], "fidelity_checked", host=a.host, score=res["score"])


if __name__ == "__main__":
    main()
