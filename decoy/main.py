"""Decoy container entrypoint. Reads a read-only profile, starts SSH + HTTPS decoys, logs to JSONL."""
import json
import os
import signal
import threading

from .events import EventLog
from .https_decoy import HTTPSDecoy
from .ssh_decoy import SSHDecoy


def main():
    profile = json.load(open(os.environ.get("DECOY_PROFILE", "/etc/decoy/profile.json")))
    log = EventLog(os.environ.get("DECOY_LOG", "/var/log/decoy/events.jsonl"), profile["decoy_id"])
    stop, servers = threading.Event(), []
    if profile.get("ssh", {}).get("enabled"):
        servers.append(SSHDecoy(profile, log, int(os.environ.get("DECOY_SSH_PORT", 22))))
    if profile.get("tls", {}).get("enabled"):
        servers.append(HTTPSDecoy(profile, log, int(os.environ.get("DECOY_HTTPS_PORT", 443))))
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    log.emit("decoy", "started", hostname=profile["hostname"], ports=[s.port for s in servers])
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    stop.wait()
    for s in servers:
        s.shutdown()
    log.emit("decoy", "stopped", dropped_events=log.dropped)


if __name__ == "__main__":
    main()
