"""Events -> per-source IOCs, behaviour classification, risk score, PROPOSED block rules. Deterministic."""
import ipaddress
import json
import statistics
from pathlib import Path

SEV = {"info": 0, "low": 1, "medium": 2, "high": 3}


def load_events(logs_root):
    ev = []
    for f in Path(logs_root).glob("*/events.jsonl"):
        for line in f.read_text().splitlines():
            try:
                ev.append(json.loads(line))
            except ValueError:
                continue
    return sorted(ev, key=lambda e: e["t"])


def classify(cmd_times, auth_attempts, connections, has_activity):
    deltas = [b - a for a, b in zip(cmd_times, cmd_times[1:])]
    f = {"commands": len(cmd_times), "auth_attempts": auth_attempts, "connections": connections}
    if deltas:
        f["median_cmd_delta_s"] = round(statistics.median(deltas), 3)
    if len(deltas) >= 2 and statistics.median(deltas) < 0.3:
        return "likely_automated", "commands arrive faster than a human or an agent waiting for output", f
    if len(deltas) >= 5 and statistics.mean(deltas) > 0 and statistics.pstdev(deltas) / statistics.mean(deltas) < 0.15:
        return "likely_automated", "command timing is almost perfectly regular", f
    if cmd_times:
        return "interactive_or_slow_client", "commands with irregular timing (human, or an agent that waits for output)", f
    if auth_attempts >= 5:
        return "credential_guessing", "repeated authentication attempts without a session", f
    return "scanner_or_prober", "connections/requests without authentication or commands", f


def analyze(events):
    by = {}
    for e in events:
        ip = e.get("src_ip")
        if not ip:
            continue
        r = by.setdefault(ip, {"first_seen": e["t"], "decoys": set(), "protos": set(), "events": 0, "max_sev": "info",
                               "hassh": set(), "ja3": set(), "client_banners": set(), "user_agents": set(),
                               "credentials": [], "commands": [], "canary_hits": [], "downloads": [],
                               "probes": set(), "suspicious": 0, "logins_ok": 0, "connections": 0,
                               "auth_attempts": 0, "_cmd_t": []})
        d, ev = e.get("data", {}), e["event"]
        r["last_seen"] = e["t"]; r["events"] += 1
        r["decoys"].add(e["decoy_id"]); r["protos"].add(e["proto"])
        if SEV.get(e["severity"], 0) > SEV[r["max_sev"]]:
            r["max_sev"] = e["severity"]
        if ev == "connect":
            r["connections"] += 1
            if d.get("ja3"): r["ja3"].add(d["ja3"])
        elif ev == "client_fingerprint":
            if d.get("hassh"): r["hassh"].add(d["hassh"])
            if d.get("client_banner"): r["client_banners"].add(d["client_banner"])
        elif ev in ("auth_attempt", "login_attempt"):
            r["auth_attempts"] += 1
            r["logins_ok"] += 1 if d.get("success") else 0
            if len(r["credentials"]) < 50:
                r["credentials"].append([d.get("username"), d.get("password")])
        elif ev == "command":
            r["_cmd_t"].append(e["t"])
            if len(r["commands"]) < 200: r["commands"].append(d.get("raw"))
        elif ev == "canary_access":
            r["canary_hits"].append({"path": d.get("path"), "token": d.get("token")})
        elif ev == "download_attempt":
            r["downloads"].extend(d.get("urls") or [])
        elif ev == "suspicious_command":
            r["suspicious"] += 1
        elif ev == "http_request":
            if d.get("user_agent"): r["user_agents"].add(d["user_agent"])
            if e["severity"] == "medium": r["probes"].add(d.get("path"))
    out = {}
    for ip, r in by.items():
        cls, why, feats = classify(r.pop("_cmd_t"), r["auth_attempts"], r["connections"], bool(r["commands"]))
        score = min(100, 40 * bool(r["canary_hits"]) + 25 * bool(r["downloads"]) + 15 * min(r["suspicious"], 2)
                    + 15 * bool(r["logins_ok"]) + 10 * (r["auth_attempts"] >= 10) + 5 * min(len(r["probes"]), 3))
        for k in ("decoys", "protos", "hassh", "ja3", "client_banners", "user_agents", "probes"):
            r[k] = sorted(x for x in r[k] if x)
        r.update(classification=cls, classification_reason=why, features=feats, risk_score=score,
                 internal_source=ipaddress.ip_address(ip).is_private)
        out[ip] = r
    return out


def blocklist(iocs, threshold=40):
    lines = ["# pqc-purple-engine PROPOSAL. Review before applying; nothing here was applied automatically."]
    external = sorted(ip for ip, r in iocs.items() if r["risk_score"] >= threshold and not r["internal_source"])
    internal = sorted(ip for ip, r in iocs.items() if r["risk_score"] >= threshold and r["internal_source"])
    if external:
        lines.append("nft add rule inet filter input ip saddr { %s } drop" % ", ".join(external))
    for ip in internal:
        lines.append(f"# {ip} is an INTERNAL address: likely a compromised host or lateral movement. "
                     "Investigate/isolate that machine instead of just blocking it.")
    return "\n".join(lines) + "\n"


def recommendations(iocs):
    recs = []
    if any(r["auth_attempts"] for r in iocs.values()):
        recs.append("Password guessing was observed against the decoys: if the real sshd allows "
                    "PasswordAuthentication, consider disabling it (manual; not yet in the Module 2 catalog).")
    if any(r["probes"] for r in iocs.values()):
        recs.append("Web probes for sensitive paths were observed: verify /.env, /.git and backups are not "
                    "reachable on the real web server.")
    if any(r["canary_hits"] for r in iocs.values()):
        recs.append("Canary files were read: search real logs and hosts for the listed tokens/paths.")
    return recs


def render_md(iocs, recs):
    lines = ["# Deception report", ""]
    for ip, r in sorted(iocs.items(), key=lambda kv: -kv[1]["risk_score"]):
        lines += [f"## {ip}: risk {r['risk_score']} ({r['classification']})",
                  f"- {r['classification_reason']}",
                  f"- decoys: {', '.join(r['decoys'])}; protocols: {', '.join(r['protos'])}; "
                  f"internal source: {r['internal_source']}",
                  f"- auth attempts: {r['auth_attempts']}, commands: {len(r['commands'])}, canary hits: {len(r['canary_hits'])}",
                  f"- HASSH: {r['hassh'] or '-'}; JA3: {r['ja3'] or '-'}; client banners: {r['client_banners'] or '-'}", ""]
    if recs:
        lines += ["## Suggested follow-ups (manual)"] + [f"- {x}" for x in recs]
    return "\n".join(lines) + "\n"
