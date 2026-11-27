"""Desktop sensors that run on the efficiency cores: local model integrity and the clipboard.

MODELS watches the folders where local models live (Ollama, Hugging Face cache, LM Studio, plus any
you add). It baselines every file by size, mtime and a fast fingerprint (SHA-256 of the first and
last MiB), and pulls out a GGUF file's chat template, the place a backdoored system prompt hides.
Later sweeps flag swapped weights, changed templates, new pickle-format files and templates that
read like an injection. Ollama names its blobs after their own SHA-256, so on AC power the
P-cores verify those in full, in the background.

CLIPBOARD polls what you copy and checks it the moment it could enter an agent's context: invisible
Unicode smuggling, role tokens, override phrasing. You see an alert before you paste it anywhere.
"""
import ctypes
import hashlib
import os
import platform
import shutil
import struct
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import hw, store
from .lens import inject

WIN = os.name == "nt"
MIB = 1 << 20
MODEL_EXT = (".gguf", ".safetensors", ".bin", ".pt", ".pth", ".ckpt", ".pkl", ".onnx", ".h5", ".keras", ".npz")
PICKLE_EXT = (".bin", ".pt", ".pth", ".ckpt", ".pkl")


def default_model_dirs():
    h = os.path.expanduser("~")
    dirs = [os.environ.get("OLLAMA_MODELS") or os.path.join(h, ".ollama", "models"),
            os.environ.get("HF_HUB_CACHE") or os.path.join(os.environ.get("HF_HOME") or
                                                            os.path.join(h, ".cache", "huggingface"), "hub"),
            os.path.join(h, ".lmstudio", "models"), os.path.join(h, ".cache", "lm-studio", "models")]
    if WIN and os.environ.get("LOCALAPPDATA"):
        dirs.append(os.path.join(os.environ["LOCALAPPDATA"], "llama.cpp"))
    return dirs


# ---------- GGUF ----------
_SCALAR = {0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i", 6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d"}


def gguf_meta(path, want=("tokenizer.chat_template", "general.name", "general.architecture")):
    """Read selected string keys from a GGUF header without loading any tensors."""
    out = {}
    with open(path, "rb") as f:
        if f.read(4) != b"GGUF":
            return None
        ver = struct.unpack("<I", f.read(4))[0]
        if ver < 2:
            return None
        _tensors, kvs = struct.unpack("<QQ", f.read(16))

        def rstr():
            n = struct.unpack("<Q", f.read(8))[0]
            if n > 64 * MIB:
                raise ValueError("string too long")
            return f.read(n).decode("utf-8", "replace")

        def skip(t):
            if t == 8:
                n = struct.unpack("<Q", f.read(8))[0]
                f.seek(n, 1)
            elif t == 9:
                it, n = struct.unpack("<IQ", f.read(12))
                if it in _SCALAR:
                    f.seek(struct.calcsize(_SCALAR[it]) * n, 1)
                else:
                    for _ in range(n):
                        skip(it)
            elif t in _SCALAR:
                f.seek(struct.calcsize(_SCALAR[t]), 1)
            else:
                raise ValueError(f"unknown GGUF type {t}")

        for _ in range(min(kvs, 100_000)):
            key = rstr()
            t = struct.unpack("<I", f.read(4))[0]
            if key in want and t == 8:
                out[key] = rstr()
            else:
                skip(t)
            if len(out) == len(want):
                break
    return out


def fingerprint(path, size):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read(MIB))
        if size > 2 * MIB:
            f.seek(-MIB, 2)
            h.update(f.read(MIB))
    h.update(str(size).encode())
    return h.hexdigest()


def full_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


class ModelWatch:
    FILE = "model_baseline.json"

    def __init__(self, engine, prof, interval=300):
        self.engine, self.prof, self.interval = engine, prof, interval
        self.base = store.load_json(self.FILE, {})
        self.status = {"files": len(self.base), "last": None, "dirs": []}
        self.verified = set()

    def dirs(self):
        return [d for d in dict.fromkeys(default_model_dirs() + list(self.engine.cfg.get("model_dirs", [])))
                if os.path.isdir(d)]

    def _files(self):
        for d in self.dirs():
            for root, _dirs, files in os.walk(d):
                for n in files:
                    p = os.path.join(root, n)
                    is_blob = os.path.basename(root) == "blobs" and n.startswith("sha256")
                    if n.lower().endswith(MODEL_EXT) or is_blob:
                        yield p, is_blob

    def _template_check(self, p, rec):
        try:
            meta = gguf_meta(p) or {}
        except (OSError, ValueError, struct.error):
            return
        tpl = meta.get("tokenizer.chat_template")
        if tpl is None:
            return
        rec["template"] = hashlib.sha256(tpl.encode()).hexdigest()
        r = inject.scan(tpl)
        risky = [f for f in r["findings"] if f["severity"] in ("high", "critical") and "role" not in f["title"].lower()]
        if risky:
            self.engine.sensor_event("models", "high", "GGUF chat template carries instruction-like text",
                                     f"{p}: {risky[0]['title']}: {risky[0]['excerpt'][:300]}", "AML.T0018", "LLM03")

    def sweep(self):
        first = not self.base
        seen = set()
        for p, is_blob in self._files():
            seen.add(p)
            try:
                st = os.stat(p)
            except OSError:
                continue
            old = self.base.get(p)
            if old and old["size"] == st.st_size and old["mtime"] == st.st_mtime:
                continue
            try:
                rec = {"size": st.st_size, "mtime": st.st_mtime, "fp": fingerprint(p, st.st_size)}
                with open(p, "rb") as f:
                    head = f.read(4)
            except OSError:
                continue
            if head == b"GGUF":
                self._template_check(p, rec)
            if old:
                if old.get("fp") != rec["fp"]:
                    self.engine.sensor_event("models", "high", "Local model file changed in place",
                                             f"{p}: content fingerprint differs from baseline "
                                             f"({old['fp'][:12]} → {rec['fp'][:12]})", "AML.T0010.003", "LLM03")
                if old.get("template") and rec.get("template") and old["template"] != rec["template"]:
                    self.engine.sensor_event("models", "critical", "GGUF chat template changed since baseline",
                                             f"{p}: the embedded system/chat template was rewritten",
                                             "AML.T0018", "LLM03")
            elif not first:
                sev = "medium" if p.lower().endswith(PICKLE_EXT) else "low"
                if sev == "medium":
                    self.engine.sensor_event("models", sev, "New pickle-format model file (can run code on load)",
                                             f"{p} ({st.st_size // MIB} MiB). Triage it in NightLens ARTIFACT "
                                             "before loading.", "AML.T0011.000", "LLM03")
            self.base[p] = rec
        for p in [p for p in self.base if p not in seen]:
            self.base.pop(p)
        store.save_json(self.FILE, self.base)
        self.status = {"files": len(self.base), "last": time.time(), "dirs": self.dirs()}
        self._verify_blobs()

    def _verify_blobs(self):
        """Ollama blobs are named sha256-<digest>: verify in full on the P-cores, only on AC power."""
        if hw.on_ac() is False:
            return
        todo = [p for p in self.base if os.path.basename(p).startswith("sha256") and p not in self.verified]
        if not todo:
            return
        with ThreadPoolExecutor(max_workers=max(1, min(4, len(self.prof["cpu"]["p_cores"]) or 2))) as ex:
            for p, digest in zip(todo, ex.map(lambda q: _safe(full_sha256, q), todo)):
                want = os.path.basename(p).replace("sha256-", "").replace("sha256:", "")
                self.verified.add(p)
                if digest and digest != want:
                    self.engine.sensor_event("models", "critical", "Ollama blob does not match its own digest",
                                             f"{p}: content hashes to {digest[:16]}…, name says {want[:16]}…",
                                             "AML.T0010.003", "LLM03")


def _safe(fn, *a):
    try:
        return fn(*a)
    except OSError:
        return None


# ---------- clipboard ----------
def read_clipboard():
    try:
        if WIN:
            u32, k32 = ctypes.windll.user32, ctypes.windll.kernel32
            u32.GetClipboardData.restype = ctypes.c_void_p
            k32.GlobalLock.restype = ctypes.c_void_p
            k32.GlobalLock.argtypes = [ctypes.c_void_p]
            k32.GlobalUnlock.argtypes = [ctypes.c_void_p]
            if not u32.OpenClipboard(None):
                return None
            try:
                h = u32.GetClipboardData(13)    # CF_UNICODETEXT
                if not h:
                    return None
                p = k32.GlobalLock(h)
                try:
                    return ctypes.wstring_at(p) if p else None
                finally:
                    k32.GlobalUnlock(h)
            finally:
                u32.CloseClipboard()
        if platform.system() == "Darwin":
            cmd = ["pbpaste"]
        elif os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-paste"):
            cmd = ["wl-paste", "--no-newline"]
        elif shutil.which("xclip") and os.environ.get("DISPLAY"):
            cmd = ["xclip", "-selection", "clipboard", "-o"]
        elif shutil.which("termux-clipboard-get"):
            cmd = ["termux-clipboard-get"]
        else:
            return None
        r = subprocess.run(cmd, capture_output=True, timeout=2)
        return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None
    except Exception:
        return None


class ClipboardWatch:
    def __init__(self, engine, interval=1.5):
        self.engine, self.interval, self.last, self.status = engine, interval, None, {"checked": 0, "available": None}

    def check(self, text):
        if not text or len(text) < 8:
            return None
        h = hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
        if h == self.last:
            return None
        self.last = h
        self.status["checked"] += 1
        r = inject.scan(text[:200_000])
        hidden = [x for x in r["hidden"] if x["kind"] in ("unicode-tags", "variation-selectors", "zero-width-binary")]
        if hidden:
            return self.engine.sensor_event(
                "clipboard", "high", "Copied text carries invisible instructions",
                f"Hidden {hidden[0]['kind']} payload: {hidden[0]['text'][:300]!r}. Don't paste this into an AI tool "
                "as-is; NightLens INJECT gives you a sanitised copy.", "AML.T0068", "LLM01")
        if r["verdict"] == "malicious":
            top = r["findings"][0]
            return self.engine.sensor_event("clipboard", "medium", f"Copied text reads like a prompt injection: "
                                            f"{top['title']}", top.get("excerpt", "")[:300], top["atlas"],
                                            top.get("owasp", "LLM01"))
        return None

    def run(self, stop):
        while not stop.is_set():
            t = read_clipboard()
            self.status["available"] = t is not None or self.status["available"]
            if t is not None:
                self.check(t)
            stop.wait(self.interval)


def start(engine, prof, stop):
    threads = []
    if engine.cfg.get("models_watch", True):
        mw = ModelWatch(engine, prof)
        engine.sensors["models"] = mw.status
        t = threading.Thread(target=lambda: _loop_status(engine, "models", mw, stop), daemon=True, name="models")
        threads.append(t)
    if engine.cfg.get("clipboard", True):
        cw = ClipboardWatch(engine)
        engine.sensors["clipboard"] = cw.status
        threads.append(threading.Thread(target=cw.run, args=(stop,), daemon=True, name="clipboard"))
    for t in threads:
        t.start()
    return threads


def _loop_status(engine, name, watcher, stop):
    while not stop.is_set():
        try:
            watcher.sweep()
        except Exception as e:
            watcher.status["error"] = str(e)[:200]
        engine.sensors[name] = watcher.status
        stop.wait(watcher.interval)
