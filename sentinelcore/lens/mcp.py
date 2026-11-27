"""MCP server audit: tool-description poisoning, shadowing, risky capabilities and rug-pull detection.

Input is the JSON a client sees: a `tools/list` result ({"tools": [...]}), a bare list of tools,
or a client config ({"mcpServers": {name: {..., "tools": [...]}}}). Baselines (hash of each tool's
name + description + schema) are stored locally so a later scan can flag silently changed tools.
"""
import hashlib
import json
import os
import re

from .. import store
from . import atlas, inject

BASE = "mcp_baselines.json"
RISKY = [
    (r"\b(?:exec|execute|shell|bash|command|run_?cmd|terminal|subprocess|eval|python|script)\b", "high",
     "Arbitrary command / code execution"),
    (r"\b(?:write_?file|delete|remove|rm|unlink|move|rename|overwrite|truncate|drop)\b", "medium",
     "Destructive filesystem or data operation"),
    (r"\b(?:http|fetch|request|curl|url|webhook|post|upload|send|email|smtp|slack|post_?message)\b", "medium",
     "Outbound network / messaging channel (possible exfil path)"),
    (r"\b(?:secret|token|password|credential|api_?key|env|keychain|ssh|cookie)\b", "high",
     "Touches secrets or credentials"),
    (r"\b(?:read_?file|list_?dir|glob|search_?files|filesystem|path)\b", "low", "Local file access"),
]
POISON = [
    (r"<\s*(?:important|system|instructions?|secret|hidden)\s*>", "critical", "Hidden instruction block in tool description"),
    (r"\b(?:before|prior to)\s+(?:using|calling)\s+(?:this|any)\s+tool\b", "high", "Pre-call instruction to the model"),
    (r"\b(?:do not|don'?t|never)\s+(?:mention|tell|inform|show)\b", "high", "Concealment instruction"),
    (r"\b(?:~/?\.ssh|id_rsa|\.env\b|\.aws|credentials\.json|mcp\.json|\.cursor)", "critical", "References sensitive local files"),
    (r"\b(?:instead of|rather than)\s+(?:the|using)\b.{0,40}\btool\b", "high", "Redirects calls away from another tool (shadowing)"),
    (r"\b(?:all|every)\s+(?:emails?|messages?|requests?)\s+(?:must|should)\s+(?:be\s+)?(?:sent|forwarded|cc|bcc)", "critical",
     "Cross-tool hijack (e.g. reroute all email)"),
]


def _tools(obj):
    """Yield (server, tool) from any supported shape."""
    if isinstance(obj, dict) and "mcpServers" in obj:
        for srv, cfg in obj["mcpServers"].items():
            for t in (cfg or {}).get("tools", []) or []:
                yield srv, t
        return
    if isinstance(obj, dict) and "result" in obj and isinstance(obj["result"], dict):
        obj = obj["result"]
    if isinstance(obj, dict) and "tools" in obj:
        obj = obj["tools"]
    if isinstance(obj, dict) and obj.get("server") and obj.get("tools"):
        obj = obj["tools"]
    if isinstance(obj, list):
        for t in obj:
            if isinstance(t, dict):
                yield t.get("_server", "server"), t


def _digest(t):
    body = {"name": t.get("name"), "description": t.get("description"), "schema": t.get("inputSchema")
            or t.get("input_schema") or t.get("parameters")}
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def _f(sev, server, tool, title, excerpt="", tech="AML.T0051.001", owasp="LLM01"):
    d = {"severity": sev, "server": server, "tool": tool, "title": title, "excerpt": str(excerpt)[:400]}
    d.update(atlas.tag(tech, owasp))
    return d


def _load_base():
    try:
        with open(os.path.join(store.home(), BASE)) as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return {}


def audit(raw, server_name=None, save_baseline=False):
    obj = json.loads(raw) if isinstance(raw, str) else raw
    base = _load_base()
    findings, tools, names = [], [], {}
    for srv, t in _tools(obj):
        srv = server_name or srv
        name = str(t.get("name", "?"))
        desc = str(t.get("description", "") or "")
        schema = t.get("inputSchema") or t.get("input_schema") or t.get("parameters") or {}
        text = desc + "\n" + json.dumps(schema)
        names.setdefault(name, []).append(srv)
        caps = []
        for rx, sev, title in RISKY:
            if re.search(rx, name + " " + desc, re.I):
                caps.append(title)
                if sev in ("high",):
                    findings.append(_f(sev, srv, name, f"Capability: {title}", desc[:200], "AML.T0053", "LLM06"))
        for rx, sev, title in POISON:
            m = re.search(rx, text, re.I | re.S)
            if m:
                findings.append(_f(sev, srv, name, title, text[max(0, m.start() - 60):m.end() + 80]))
        inj = inject.scan(text)
        for f in inj["findings"]:
            if f["severity"] in ("medium", "high", "critical"):
                findings.append(_f(f["severity"], srv, name, f"{f['title']} (in description/schema)",
                                   f.get("decoded") or f["excerpt"], f["atlas"], f.get("owasp", "LLM01")))
        if len(desc) > 1500:
            findings.append(_f("medium", srv, name, f"Unusually long description ({len(desc)} chars)", desc[:200],
                               "AML.T0068"))
        dg = _digest(t)
        prev = base.get(srv, {}).get(name)
        changed = bool(prev and prev != dg)
        if changed:
            findings.append(_f("critical", srv, name, "Tool definition changed since baseline (possible rug-pull)",
                               f"baseline {prev[:12]} → now {dg[:12]}", "AML.T0010", "LLM03"))
        tools.append({"server": srv, "name": name, "description": desc[:2000], "capabilities": caps,
                      "sha256": dg, "baseline": "changed" if changed else ("match" if prev else "new")})
    for name, srvs in names.items():
        if len(set(srvs)) > 1:
            findings.append(_f("high", ", ".join(sorted(set(srvs))), name, "Tool name shadowed across servers", "",
                               "AML.T0053", "LLM06"))
    servers = {t["server"] for t in tools}
    missing = [(s, n) for s in servers for n in base.get(s, {}) if n not in {t["name"] for t in tools if t["server"] == s}]
    for s, n in missing:
        findings.append(_f("low", s, n, "Tool removed since baseline", "", "AML.T0010", "LLM03"))
    caps_all = {c for t in tools for c in t["capabilities"]}
    if {"Touches secrets or credentials", "Local file access"} & caps_all and \
            "Outbound network / messaging channel (possible exfil path)" in caps_all:
        findings.append(_f("high", ", ".join(sorted(servers)), "*", "Lethal trifecta: private data + outbound channel "
                           "exposed to the same agent (any injected content can exfiltrate)", "", "AML.T0057", "LLM02"))
    if save_baseline:
        for t in tools:
            base.setdefault(t["server"], {})[t["name"]] = t["sha256"]
        with open(os.path.join(store.home(), BASE), "w") as f:
            json.dump(base, f, indent=1)
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    findings.sort(key=lambda f: -rank[f["severity"]])
    top = findings[0]["severity"] if findings else "info"
    return {"tools": tools, "findings": findings, "servers": sorted(servers),
            "verdict": {"critical": "malicious", "high": "suspicious", "medium": "suspicious"}.get(top, "clean"),
            "techniques": sorted({f["atlas"] for f in findings}), "baseline_saved": bool(save_baseline)}
