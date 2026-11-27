<h1 align="center">Sentinel Core</h1>

<p align="center"><b>A resident AI-security sensor for desktops, by RoninSec, built under the NightWatch IP.</b><br>
It watches what AI agents on this machine read and do, live, and connects the two.</p>

<p align="center"><img src="docs/dashboard.png" alt="Sentinel Core dashboard: alert ladder, alerts, compute ladder, agent sessions, sensors and the hash-chained watch log" width="900"></p>

> In the NightWatch universe, SENTINEL began in 2031 as Halden-Ward's *Autonomous Security Platform*.
> Sentinel Core is that platform as it should have been built, with the three guardrails the canon says it lacked:
>
> - **No Batch Window.** The sensors never go dark while models or rules update.
> - **No Lights-Out.** It can never lock you out of your own machine: every failure fails open.
> - **It asks before it acts.** Responses are proportional, and every verdict comes with a reason.

## Where it sits in the RoninSec lineup

| Tool | When it runs | What it covers |
|---|---|---|
| **Katana → Yoroi** (+ Kunai agent) | Analyst-driven; Kunai forwards logs | Any system: logs, Sigma, YARA, ports, hardening |
| **NightLens** | On demand, after the fact | AI only: forensics on artifacts, transcripts, MCP servers |
| **Sentinel Core** | **Always on, in real time, on every desktop** | **AI only: agents, MCP traffic, local models, what you paste** |

If it applies to any system, it belongs in Katana. If it needs an analyst, it belongs in NightLens.
Sentinel Core reuses NightLens's injection and MCP engines (vendored in `sentinelcore/lens/`) and runs them live.

## What it catches

| Sensor | What it does |
|---|---|
| **Cross-layer cause and effect** (Claude Code hooks) | Remembers what each agent session read, whether that was untrusted, what private data it touched, and which hosts, URLs and email addresses first appeared inside untrusted content. Every tool call is judged against that history *before it runs*. An agent that reads a poisoned page, opens `~/.aws/credentials`, then `curl`s an address the page introduced gets the read **asked about** and the exfil **denied**: the lethal trifecta, stopped in progress. |
| **Agent tripwires** | `decoys plant <project>` drops a backup `.env`, a deploy-keys note and a fake "setup for assistants" README, each with a unique canary token. A person ignores them; a hijacked agent goes straight for them. Opening a decoy, or any later tool call that carries its token, is a critical alert with near-zero false positives. The tokens are deliberately not in any real provider's key format. |
| **MCP proxy** | `mcp-wrap` sits between any MCP client (Claude Desktop, Cursor and others) and a server. It audits every `tools/list` and baselines it: a tool whose description silently changes is a **rug-pull**. Injected tool results get a warning placed in front of them, and calls that touch a tripwire are refused. |
| **Prompt check** | Text you paste into an agent is checked for invisible Unicode (tag-block, variation-selector and zero-width smuggling). The model is told what the hidden text says and that you can't see it. |
| **Clipboard** | Whatever you copy is checked the moment you copy it, before it reaches any AI tool. |
| **Local models** | Ollama, Hugging Face and LM Studio folders are baselined. It flags weights swapped in place, **GGUF chat templates that were rewritten** or read like an injection, new pickle-format files, and Ollama blobs whose content doesn't match the SHA-256 in their own name. |
| **Watch log** | Every alert, verdict and setting change goes to an HMAC-SHA256 hash-chained log. `verify-log` shows whether anything was edited or deleted. |

Alerts follow the NightWatch alert ladder, **UNAWARE → SUSPICIOUS → DETECTED → HUNTED**, and map to MITRE ATLAS and the OWASP Top 10 for LLM Applications.
The response depends on the mode, which you can switch from the dashboard:

| Mode | High | Critical |
|---|---|---|
| `observe` | alert | alert |
| `ask` (default) | Claude Code asks you | denied, with the reason |
| `block` | denied | denied |

## Built for the hardware it runs on

The alert ladder doubles as a **compute ladder**, so an always-on sensor costs almost nothing:

| Tier | Runs on | Handles |
|---|---|---|
| sensors | **E-cores**, EcoQoS / low priority | hooks, clipboard, model folders |
| 0 | CPU | heuristics on every event (microseconds) |
| 1 | **NPU** (OpenVINO, Ryzen AI, Core ML), else GPU or CPU | a small injection classifier, for borderline content only |
| 2 | **dGPU** | a local LLM judge that explains HIGH and CRITICAL alerts in plain words |
| bulk | **P-cores** | full SHA-256 of multi-GB model files |

The judge sticks to two rules: **the fast path decides and the judge explains** (tier 2 never holds up an agent), and **the judge yields**.
It only runs on AC power, never while a game or presentation is fullscreen, and only when there's enough free VRAM.
`sentinelcore hw` shows your profile and the judge model sized to your GPU:

| GPU VRAM | Judge (Ollama tag) | Preset |
|---|---|---|
| none / < 6 GB | off (heuristics + classifier) | Low / Medium / High with an NPU |
| 8 GB (e.g. RTX 5070 Laptop) | `qwen3:8b` | High |
| 16 GB (e.g. RTX 5080 Laptop) | `qwen3:14b` | Ultra |
| 24 GB+ | `qwen3:32b` | Ultra |

## Install and run

Python 3.9+, standard library only. Windows, macOS and Linux.

```powershell
git clone https://github.com/R0N1N9/sentinelcore; cd sentinelcore
py -m sentinelcore hw              # see what it found and where each tier will run
.\sentinelcore.ps1                 # daemon + dashboard (Linux/macOS: ./sentinelcore.sh)
py -m sentinelcore install-hooks   # wire into Claude Code (~/.claude/settings.json, backed up first)
py -m sentinelcore drill           # a scripted hijack through the live engine: watch the ladder climb
```

Optional tiers:

```powershell
ollama pull qwen3:8b               # tier 2 judge on the GPU (Ollama, llama.cpp server or LM Studio)
pip install onnxruntime-openvino tokenizers numpy   # tier 1 on an Intel NPU; then set classifier.model_path
```

Wrap an MCP server in your client's config:

```json
"mcpServers": {
  "files": {"command": "py", "args": ["-m", "sentinelcore", "mcp-wrap", "--name", "files", "--",
            "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]}
}
```

Plant tripwires in a project your agents work in: `py -m sentinelcore decoys plant C:\code\myproject` (`decoys remove` cleans up).

## Data and privacy

- Everything lives in `~/.sentinelcore/` (override with `SENTINELCORE_HOME`): `config.json`, `token`, `log.key` (mode 600), `alerts.json`, `watchlog.jsonl`, `decoys.json`, `model_baseline.json`, `hardware.json`.
- The daemon binds to `127.0.0.1:8790`, checks the `Host` header and needs the token on every API call.
- Nothing leaves the machine. The judge talks only to a model server on localhost, and secrets are redacted from alert text.
- Detection is heuristic: findings are leads, not proof. The bundled ATLAS table is a snapshot.

## Roadmap

- **Process and network sensor.** ETW (Windows), `eslogger` (macOS) and eBPF (Linux), to catch processes that aren't known AI apps, call an LLM API and then spawn a shell (the LAMEHUG / PROMPTFLUX pattern), and to tie agent tool calls to real processes.
- **Hardware-sealed log key.** TPM (Windows) and Secure Enclave (macOS).
- **Phone approvals.** Sentinel Core on the desktop is the shooter; NightLens on your phone is the spotter that approves ASK decisions.
- **Hooks for more agents.** Cursor, Codex, and Copilot agent mode.
- **Forward alerts to Yoroi**, like Kunai does.
- **Tier 3: kernel-level enforcement.** Drivers and signing: deliberately last.

## Development

```bash
python3 -m unittest discover -s tests -v
```

```
sentinelcore/
  engine.py      cross-layer correlation, alert ladder, allow/ask/deny
  hook.py        Claude Code hook client + installer (fails open)
  mcpproxy.py    MCP stdio proxy: tools/list baselines, result screening, tripwire refusals
  tripwire.py    agent decoys and canary tokens
  sensors.py     model-folder integrity (GGUF templates, Ollama blob digests) and clipboard
  hw.py          hardware profile, placement, power/fullscreen/VRAM policy, EcoQoS
  ladder.py      tier 1 classifier (ONNX Runtime) and tier 2 judge (Ollama / OpenAI-compatible)
  watchlog.py    HMAC hash-chained watch log
  server.py      localhost daemon + drill
  lens/          engines vendored from NightLens (inject, mcp, atlas)
  web/           dashboard (vanilla HTML/JS)
```

## Responsible use

Sentinel Core is defensive. Run it on machines you own or administer, and tell anyone who shares a project that its decoy files are bait.

---

<p align="center"><sub>Sentinel Core © RoninSec. NightWatch is an IP by RoninSec.</sub></p>
