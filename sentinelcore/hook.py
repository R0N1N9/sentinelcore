"""Claude Code hook client and installer.

Claude Code runs `python -m sentinelcore hook` on PreToolUse, PostToolUse and UserPromptSubmit,
passing the event as JSON on stdin. The client forwards it to the resident daemon, which holds the
session history, and prints the decision back in Claude Code's hook format:

    PreToolUse        allow / ask / deny, with a reason the user sees
    PostToolUse       extra context warning the model that a result carried an injection
    UserPromptSubmit  extra context when pasted text hides invisible instructions

No Lights-Out: if the daemon is down or slow, the client fails open. It still runs the stateless
checks it can do alone (tripwires, injection in the result) but it never blocks you because the
sensor itself is broken.
"""
import json
import os
import shutil
import sys
import time
import urllib.error
import urllib.request

from . import store

TIMEOUT = 2.0
EVENTS = ("PreToolUse", "PostToolUse", "UserPromptSubmit")


def _post(path, body, timeout=TIMEOUT):
    cfg = store.config()
    req = urllib.request.Request(f"http://127.0.0.1:{cfg['port']}{path}", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "X-Sentinel-Token": store.token()})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


def _local(event):
    """Fallback when the daemon is unreachable: a throwaway engine with no session history."""
    from .engine import Engine
    eng = Engine()
    eng.alert = lambda *a, **k: None          # no daemon, no shared alert store: keep it quiet
    return dispatch(eng, event)


def dispatch(engine, ev):
    name = ev.get("hook_event_name")
    sid = ev.get("session_id") or "unknown"
    if name == "PreToolUse":
        return engine.pre_tool(sid, ev.get("tool_name", ""), ev.get("tool_input") or {}, ev.get("cwd"))
    if name == "PostToolUse":
        return engine.post_tool(sid, ev.get("tool_name", ""), ev.get("tool_input") or {}, ev.get("tool_response"),
                                classify=getattr(engine, "classify", None))
    if name == "UserPromptSubmit":
        return engine.user_prompt(sid, ev.get("prompt", ""))
    return {}


def render(name, result):
    """Engine result -> Claude Code hook JSON."""
    if not result:
        return None
    if name == "PreToolUse":
        d = result.get("decision", "allow")
        if d == "allow" and not result.get("reason"):
            return None
        out = {"hookEventName": "PreToolUse", "permissionDecision": d}
        if result.get("reason"):
            out["permissionDecisionReason"] = f"SENTINEL [{result.get('level', '?')}]: {result['reason']}"
        return {"hookSpecificOutput": out}
    if result.get("context"):
        return {"hookSpecificOutput": {"hookEventName": name, "additionalContext": result["context"]}}
    return None


def main():
    try:
        ev = json.load(sys.stdin)
    except ValueError:
        return 0
    name = ev.get("hook_event_name")
    if name not in EVENTS:
        return 0
    t0 = time.time()
    try:
        result = _post("/api/hook", ev)
    except (urllib.error.URLError, OSError, ValueError):
        try:
            result = _local(ev)
            if result and name == "PreToolUse" and result.get("decision") != "allow":
                result["reason"] = (result.get("reason") or "") + " (daemon offline: local check only)"
        except Exception:
            result = None                     # fail open
    out = render(name, result)
    if out:
        print(json.dumps(out))
    if os.environ.get("SENTINELCORE_DEBUG"):
        print(f"sentinel hook {name} {1000 * (time.time() - t0):.0f} ms", file=sys.stderr)
    return 0


# ---------- installer ----------
def settings_path(scope="user", project=None):
    if scope == "project":
        return os.path.join(project or os.getcwd(), ".claude", "settings.json")
    return os.path.join(os.path.expanduser("~"), ".claude", "settings.json")


def command():
    exe = sys.executable or "python3"
    q = f'"{exe}"' if " " in exe else exe
    return f"{q} -m sentinelcore hook"


def install(scope="user", project=None, uninstall=False):
    p = settings_path(scope, project)
    try:
        with open(p, encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        cfg = {}
    if os.path.exists(p):
        shutil.copy2(p, p + ".sentinel-backup")
    hooks = cfg.setdefault("hooks", {})
    cmd = command()
    for ev in EVENTS:
        groups = [g for g in hooks.get(ev, []) if not any("sentinelcore hook" in h.get("command", "")
                                                          for h in g.get("hooks", []))]
        if not uninstall:
            g = {"hooks": [{"type": "command", "command": cmd, "timeout": 10}]}
            if ev != "UserPromptSubmit":
                g["matcher"] = "*"
            groups.append(g)
        if groups:
            hooks[ev] = groups
        else:
            hooks.pop(ev, None)
    if not hooks:
        cfg.pop("hooks", None)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    return p
