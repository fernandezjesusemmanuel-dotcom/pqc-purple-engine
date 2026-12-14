"""Hash-chained append-only audit log. Same scheme as Module 1's audit.log (compatible chain)."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ZERO = "0" * 64


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def sha256_text(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _entry_hash(entry):
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def append_event(out_dir, event, **fields):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    log = out / "audit.log"
    prev = ZERO
    if log.exists() and log.read_text().strip():
        prev = json.loads(log.read_text().splitlines()[-1])["entry_hash"]
    entry = {"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
             "event": event, **fields, "prev_hash": prev}
    entry["entry_hash"] = _entry_hash(entry)
    with log.open("a") as fh:
        fh.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry
