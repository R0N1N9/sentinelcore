"""Local persistence: config, the API token and small JSON files under ~/.sentinelcore/."""
import copy
import json
import os
import secrets
import threading

_LOCK = threading.Lock()

DEFAULT_CONFIG = {
    "port": 8790,
    # observe: alert only · ask: high -> ask the human, critical -> deny · block: high and critical -> deny
    "enforce": "ask",
    "eco": True,                      # run the sensor on efficiency cores at low priority
    "clipboard": True,
    "models_watch": True,
    "model_dirs": [],                 # extra folders; Ollama, Hugging Face and LM Studio are found automatically
    "untrusted_tools": ["WebFetch", "WebSearch", "mcp__*"],
    "classifier": {"enabled": "auto", "model_path": "", "tokenizer_path": "", "threshold": 0.8},
    "judge": {"enabled": "auto", "backend": "ollama", "url": "http://127.0.0.1:11434", "model": "",
              "timeout": 90, "min_severity": "high"},
}


def home():
    d = os.environ.get("SENTINELCORE_HOME") or os.path.join(os.path.expanduser("~"), ".sentinelcore")
    os.makedirs(d, exist_ok=True)
    return d


def path(name):
    return os.path.join(home(), name)


def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_json(name, default=None):
    try:
        with open(path(name), encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return copy.deepcopy(default)


def save_json(name, obj, private=False):
    with _LOCK:
        p = path(name)
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=1)
        if private:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, p)


def config():
    return _merge(DEFAULT_CONFIG, load_json("config.json", {}))


def save_config(cfg):
    save_json("config.json", cfg, private=True)


def token():
    """Shared secret between the daemon, the hook client, the MCP proxy and the dashboard."""
    p = path("token")
    try:
        with open(p, encoding="utf-8") as f:
            t = f.read().strip()
        if t:
            return t
    except FileNotFoundError:
        pass
    t = secrets.token_urlsafe(24)
    with open(p, "w", encoding="utf-8") as f:
        f.write(t)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return t
