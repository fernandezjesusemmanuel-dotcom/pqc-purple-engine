"""Append-only JSONL event log for a decoy. Bounded: a flooded decoy must not fill the host disk."""
import json
import threading
import time


class EventLog:
    def __init__(self, path, decoy_id, max_bytes=5_000_000, max_field=512):
        self.path, self.decoy_id = path, decoy_id
        self.max_bytes, self.max_field = max_bytes, max_field
        self._lock = threading.Lock()
        self._size = 0
        self._capped = False
        self.dropped = 0

    def _clip(self, v):
        if isinstance(v, str):
            return v if len(v) <= self.max_field else v[: self.max_field] + "...[clipped]"
        if isinstance(v, (list, tuple)):
            return [self._clip(x) for x in v[:50]]
        if isinstance(v, dict):
            return {str(k)[:64]: self._clip(x) for k, x in list(v.items())[:50]}
        return v

    def emit(self, proto, event, src=None, severity="info", **data):
        entry = {"t": round(time.time(), 3), "decoy_id": self.decoy_id, "proto": proto, "event": event,
                 "severity": severity, "src_ip": src[0] if src else None,
                 "src_port": src[1] if src else None, "data": self._clip(data)}
        line = json.dumps(entry, sort_keys=True) + "\n"
        with self._lock:
            if self._capped:
                self.dropped += 1
                return
            if self._size + len(line) > self.max_bytes:
                self._capped = True
                line = json.dumps({"t": round(time.time(), 3), "decoy_id": self.decoy_id, "proto": "decoy",
                                   "event": "LOG_CAP_REACHED", "severity": "high", "src_ip": None,
                                   "src_port": None, "data": {"max_bytes": self.max_bytes}}) + "\n"
            with open(self.path, "a") as fh:
                fh.write(line)
            self._size += len(line)
