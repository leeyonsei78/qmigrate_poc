"""Tamper-evident hash-chained JSONL audit log (offline, local file only)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import threading
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _canonical(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


class AuditLog:
    """Append-only audit log where each entry commits to the previous entry's hash.

    entry = {seq, ts, event, ...fields, prev_hash, hash}
    hash  = SHA-256(canonical_json(entry without 'hash'))
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        if not self.path.exists():
            self.path.write_text("", encoding="utf-8")

    def entries(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.path.exists():
            return out
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def head(self) -> str:
        entries = self.entries()
        return entries[-1]["hash"] if entries else GENESIS_HASH

    def append(self, event: str, **fields: Any) -> dict[str, Any]:
        with self._lock:
            entries = self.entries()
            seq = entries[-1]["seq"] + 1 if entries else 1
            prev_hash = entries[-1]["hash"] if entries else GENESIS_HASH
            entry: dict[str, Any] = {"seq": seq, "ts": _utc_now(), "event": event}
            entry.update(fields)
            entry["prev_hash"] = prev_hash
            digest = hashlib.sha256(_canonical(entry)).hexdigest()
            entry["hash"] = digest
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            return entry

    def verify_chain(self) -> tuple[bool, str]:
        """Recompute the hash chain. Returns (ok, message)."""
        prev = GENESIS_HASH
        expected_seq = 1
        for i, entry in enumerate(self.entries(), start=1):
            if entry.get("seq") != expected_seq:
                return False, f"entry {i}: seq mismatch ({entry.get('seq')} != {expected_seq})"
            if entry.get("prev_hash") != prev:
                return False, f"entry {i}: prev_hash mismatch"
            claimed = entry.get("hash")
            body = {k: v for k, v in entry.items() if k != "hash"}
            actual = hashlib.sha256(_canonical(body)).hexdigest()
            if claimed != actual:
                return False, f"entry {i}: hash mismatch"
            prev = claimed
            expected_seq += 1
        return True, f"ok ({expected_seq - 1} entries, head={prev[:16]}...)"
