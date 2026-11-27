"""Hardware profile and the compute ladder's placement policy.

Sentinel Core splits its work by silicon, so an always-on sensor costs almost nothing:

    E-cores   always-on sensors (hooks, clipboard, model folders), EcoQoS / low priority
    NPU       tier 1: a small resident injection classifier (OpenVINO), works on battery
    dGPU      tier 2: a local LLM judge, only for alerts that are already suspicious,
              only on AC power, and never while a game is fullscreen or VRAM is tight
    P-cores   bursty jobs: hashing multi-GB model files, walking checkpoints

Everything here is best effort and read-only: a probe that fails just reports "unknown", and
the Low preset (CPU heuristics only) always works.
"""
import ctypes
import glob
import json
import os
import platform
import shutil
import subprocess

WIN = os.name == "nt"
MAC = platform.system() == "Darwin"


def _run(cmd, timeout=6):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=0x08000000 if WIN else 0)  # CREATE_NO_WINDOW
        return r.stdout.strip() if r.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _ps(script):
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=10)


# ---------- CPU ----------
def _hybrid_linux():
    """Intel hybrid parts expose P-cores as cpu_core and E-cores as cpu_atom in sysfs."""
    def cpus(kind):
        try:
            with open(f"/sys/devices/{kind}/cpus") as f:
                spec = f.read().strip()
        except OSError:
            return []
        out = []
        for part in spec.split(","):
            if "-" in part:
                a, b = part.split("-")
                out += range(int(a), int(b) + 1)
            elif part:
                out.append(int(part))
        return out
    return cpus("cpu_core"), cpus("cpu_atom")


def _hybrid_windows():
    """GetSystemCpuSetInformation: EfficiencyClass 0 = most efficient (E-core), higher = P-core."""
    try:
        k32 = ctypes.windll.kernel32
        n = ctypes.c_ulong(0)
        k32.GetSystemCpuSetInformation(None, 0, ctypes.byref(n), None, 0)
        buf = (ctypes.c_ubyte * n.value)()
        if not k32.GetSystemCpuSetInformation(buf, n, ctypes.byref(n), None, 0):
            return [], []
        raw, off, sets = bytes(buf), 0, []
        while off + 19 <= len(raw):
            size = int.from_bytes(raw[off:off + 4], "little")
            if size == 0:
                break
            lp, eff = raw[off + 14], raw[off + 18]
            sets.append((lp, eff))
            off += size
        if not sets:
            return [], []
        top = max(e for _, e in sets)
        if top == 0:
            return [lp for lp, _ in sets], []
        return [lp for lp, e in sets if e == top], [lp for lp, e in sets if e < top]
    except Exception:
        return [], []


def cpu():
    name = platform.processor() or ""
    if os.path.exists("/proc/cpuinfo"):
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    name = line.split(":", 1)[1].strip()
                    break
    elif MAC:
        name = _run(["sysctl", "-n", "machdep.cpu.brand_string"]) or name
    elif WIN:
        name = _ps("(Get-CimInstance Win32_Processor | Select-Object -First 1).Name") or name
    p, e = _hybrid_windows() if WIN else (_hybrid_linux() if not MAC else ([], []))
    if MAC:
        try:
            p = list(range(int(_run(["sysctl", "-n", "hw.perflevel0.logicalcpu"]) or 0)))
            e = list(range(len(p), len(p) + int(_run(["sysctl", "-n", "hw.perflevel1.logicalcpu"]) or 0)))
        except ValueError:
            p, e = [], []
    return {"name": name, "logical": os.cpu_count() or 1, "p_cores": p, "e_cores": e, "hybrid": bool(p and e)}


# ---------- memory ----------
def ram_gb():
    try:
        if WIN:
            class MS(ctypes.Structure):
                _fields_ = [("len", ctypes.c_ulong), ("load", ctypes.c_ulong), ("total", ctypes.c_ulonglong),
                            ("avail", ctypes.c_ulonglong), ("tp", ctypes.c_ulonglong), ("ap", ctypes.c_ulonglong),
                            ("tv", ctypes.c_ulonglong), ("av", ctypes.c_ulonglong), ("ae", ctypes.c_ulonglong)]
            m = MS()
            m.len = ctypes.sizeof(MS)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            return round(m.total / 2**30, 1)
        if MAC:
            return round(int(_run(["sysctl", "-n", "hw.memsize"]) or 0) / 2**30, 1)
        with open("/proc/meminfo") as f:
            return round(int(f.readline().split()[1]) / 2**20, 1)
    except Exception:
        return None


# ---------- GPU ----------
def gpus():
    out = []
    if shutil.which("nvidia-smi"):
        q = _run(["nvidia-smi", "--query-gpu=name,memory.total,memory.used,utilization.gpu,driver_version",
                  "--format=csv,noheader,nounits"])
        for line in q.splitlines():
            parts = [x.strip() for x in line.split(",")]
            if len(parts) >= 5:
                try:
                    out.append({"vendor": "nvidia", "name": parts[0], "vram_gb": round(int(parts[1]) / 1024, 1),
                                "vram_used_gb": round(int(parts[2]) / 1024, 1), "util": int(parts[3]),
                                "driver": parts[4], "backends": ["cuda", "onnx:CUDAExecutionProvider"]})
                except ValueError:
                    pass
    if not out and WIN:
        q = _ps("Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM | ConvertTo-Json")
        try:
            rows = json.loads(q) if q else []
            for r in rows if isinstance(rows, list) else [rows]:
                out.append({"vendor": "other", "name": r.get("Name"), "vram_gb": None,
                            "backends": ["onnx:DmlExecutionProvider"]})
        except ValueError:
            pass
    if MAC and platform.machine() == "arm64":
        out.append({"vendor": "apple", "name": "Apple GPU (unified memory)", "vram_gb": None,
                    "backends": ["metal", "onnx:CoreMLExecutionProvider"]})
    return out


# ---------- NPU ----------
def npu():
    if WIN:
        q = _ps("Get-CimInstance Win32_PnPEntity | Where-Object { $_.Name -match 'AI Boost|NPU|Neural|Ryzen AI|"
                "Hexagon' } | Select-Object -ExpandProperty Name")
        if q:
            name = q.splitlines()[0]
            be = ["openvino:NPU"] if "AI Boost" in name or "Intel" in name else (
                ["onnx:VitisAIExecutionProvider"] if "AMD" in name or "Ryzen" in name else ["onnx:QNNExecutionProvider"])
            return {"present": True, "name": name, "backends": be}
    elif MAC and platform.machine() == "arm64":
        return {"present": True, "name": "Apple Neural Engine", "backends": ["onnx:CoreMLExecutionProvider"]}
    elif glob.glob("/dev/accel/accel*"):
        return {"present": True, "name": "NPU (/dev/accel, intel_vpu)", "backends": ["openvino:NPU"]}
    return {"present": False, "name": None, "backends": []}


# ---------- live state: power and fullscreen ----------
def on_ac():
    """True on mains power, False on battery, None if unknown (desktops report True)."""
    try:
        if WIN:
            class SPS(ctypes.Structure):
                _fields_ = [("ac", ctypes.c_ubyte), ("flag", ctypes.c_ubyte), ("pct", ctypes.c_ubyte),
                            ("saver", ctypes.c_ubyte), ("life", ctypes.c_ulong), ("full", ctypes.c_ulong)]
            s = SPS()
            if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
                return {0: False, 1: True}.get(s.ac)
        elif MAC:
            out = _run(["pmset", "-g", "batt"])
            return "AC Power" in out if out else None
        else:
            supplies = glob.glob("/sys/class/power_supply/*")
            mains = [p for p in supplies if open(os.path.join(p, "type")).read().strip() == "Mains"]
            if not supplies:
                return True
            for p in mains:
                if open(os.path.join(p, "online")).read().strip() == "1":
                    return True
            return False if mains else None
    except Exception:
        return None
    return None


def fullscreen():
    """Windows: SHQueryUserNotificationState says when a D3D game or presentation is fullscreen."""
    if not WIN:
        return False
    try:
        st = ctypes.c_int(0)
        if ctypes.windll.shell32.SHQueryUserNotificationState(ctypes.byref(st)) == 0:
            return st.value in (2, 3, 4)   # busy, D3D fullscreen, presentation mode
    except Exception:
        pass
    return False


# ---------- placement ----------
def judge_model_for(vram_gb):
    """Pick a local judge that fits next to a game: leave ~2 GB of VRAM headroom."""
    if not vram_gb:
        return None
    if vram_gb >= 23:
        return {"tag": "qwen3:32b", "class": "~32B Q4", "need_gb": 21}
    if vram_gb >= 15:
        return {"tag": "qwen3:14b", "class": "~14B Q4", "need_gb": 11}
    if vram_gb >= 7.5:
        return {"tag": "qwen3:8b", "class": "~8B Q4", "need_gb": 6}
    if vram_gb >= 5.5:
        return {"tag": "qwen3:4b", "class": "~4B Q4", "need_gb": 3.5}
    return None


def profile():
    c, g, n = cpu(), gpus(), npu()
    vram = max([x["vram_gb"] or 0 for x in g] or [0])
    judge = judge_model_for(vram)
    if judge and vram >= 15:
        preset = "Ultra"
    elif judge or n["present"]:
        preset = "High"
    elif (c["logical"] or 1) >= 8:
        preset = "Medium"
    else:
        preset = "Low"
    tier1 = n["backends"][:1] or ([b for b in (g[0]["backends"] if g else []) if b.startswith("onnx")][:1]) or ["cpu"]
    return {
        "os": f"{platform.system()} {platform.release()}", "cpu": c, "ram_gb": ram_gb(), "gpus": g, "npu": n,
        "preset": preset,
        "placement": {
            "sensors": "E-cores, EcoQoS" if c["hybrid"] else "low priority",
            "tier0": "CPU heuristics (always on)",
            "tier1": tier1[0] if tier1 else "cpu",
            "tier2": f"{g[0]['name']}: {judge['class']} judge ({judge['tag']})" if judge else "off (no GPU with ≥6 GB)",
            "bulk": "P-cores" if c["hybrid"] else "all cores",
        },
        "judge_model": judge,
    }


def gpu_policy(prof, need_gb=None):
    """May the GPU judge run right now? Returns (ok, reason)."""
    if not prof.get("judge_model"):
        return False, "no suitable GPU"
    ac = on_ac()
    if ac is False:
        return False, "on battery: tier 2 waits for AC so the dGPU can sleep"
    if fullscreen():
        return False, "a fullscreen game or presentation is running"
    g = gpus()
    if g and g[0].get("vram_gb"):
        free = g[0]["vram_gb"] - g[0].get("vram_used_gb", 0)
        need = need_gb or prof["judge_model"]["need_gb"]
        if free < need:
            return False, f"VRAM busy ({free:.1f} GB free, judge needs {need} GB)"
    return True, "ok"


def go_eco(prof=None):
    """Put this process on the efficiency cores at low priority. Safe no-op where unsupported."""
    done = []
    try:
        if WIN:
            k32 = ctypes.windll.kernel32

            class PPT(ctypes.Structure):
                _fields_ = [("Version", ctypes.c_ulong), ("ControlMask", ctypes.c_ulong),
                            ("StateMask", ctypes.c_ulong)]
            st = PPT(1, 1, 1)   # PROCESS_POWER_THROTTLING_EXECUTION_SPEED on = EcoQoS
            if k32.SetProcessInformation(k32.GetCurrentProcess(), 4, ctypes.byref(st), ctypes.sizeof(st)):
                done.append("EcoQoS")
            if k32.SetPriorityClass(k32.GetCurrentProcess(), 0x4000):   # BELOW_NORMAL_PRIORITY_CLASS
                done.append("below-normal priority")
        else:
            os.nice(10)
            done.append("nice 10")
            e = (prof or {}).get("cpu", {}).get("e_cores") or []
            if e and hasattr(os, "sched_setaffinity"):
                os.sched_setaffinity(0, set(e))
                done.append(f"pinned to {len(e)} E-cores")
    except Exception:
        pass
    return done
