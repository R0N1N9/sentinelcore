"""Append-only, HMAC-SHA256 hash-chained watch log (same idea as NightLens WATCH).

Each entry carries the previous entry's MAC, so deleting or editing a line breaks the chain from
that point on. The key lives in ~/.sentinelcore/log.key (mode 600). Roadmap: seal it in the TPM
(Windows) or Secure Enclave (macOS) so malware on the box can't re-sign a rewritten history.
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
from datetime import datetime, timezone

from . import store

_LOCK = threading.Lock()
FILE = "watchlog.jsonl"


def dtg(dt=None):
    """Zulu date-time group, e.g. 271430ZNOV26."""
    dt = dt or datetime.now(timezone.utc)
    return dt.strftime("%d%H%MZ%b%y").upper()


def _key():
    p = store.path("log.key")
    try:
        with open(p, "rb") as f:
            return f.read()
    except FileNotFoundError:
        k = secrets.token_bytes(32)
        with open(p, "wb") as f:
            f.write(k)
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return k


def _mac(key, entry):
    body = {k: v for k, v in entry.items() if k != "mac"}
    return hmac.new(key, json.dumps(body, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def entries(limit=None):
    try:
        with open(store.path(FILE), encoding="utf-8") as f:
            rows = [json.loads(l) for l in f if l.strip()]
    except FileNotFoundError:
        rows = []
    return rows[-limit:] if limit else rows


def append(kind, text, severity="info", ref=None):
    with _LOCK:
        key = _key()
        prev = entries(1)
        e = {"seq": (prev[0]["seq"] + 1) if prev else 1, "ts": datetime.now(timezone.utc).isoformat(),
             "dtg": dtg(), "kind": kind, "severity": severity, "text": str(text)[:2000], "ref": ref,
             "prev": prev[0]["mac"] if prev else "0" * 64}
        e["mac"] = _mac(key, e)
        with open(store.path(FILE), "a", encoding="utf-8") as f:
            f.write(json.dumps(e) + "\n")
        return e


def verify():
    key, prev, n = _key(), "0" * 64, 0
    for e in entries():
        n += 1
        if e.get("prev") != prev or not hmac.compare_digest(e.get("mac", ""), _mac(key, e)):
            return {"ok": False, "broken_at": e.get("seq"), "checked": n}
        prev = e["mac"]
    return {"ok": True, "checked": n}
