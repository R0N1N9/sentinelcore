"""Prompt-injection forensics for untrusted text: documents, web pages, RAG chunks, tool output.

Finds invisible-character smuggling (Unicode tag block, zero-width, bidi, variation selectors),
spoofed chat-role tokens, instruction-override phrasing, markdown/HTML exfiltration sinks,
hidden HTML text, mixed-script homoglyphs and encoded payloads. Pure heuristics: a finding
is a lead for an analyst, not proof of intent.
"""
import base64
import binascii
import re
import unicodedata
from urllib.parse import parse_qsl, urlparse

from . import atlas

ZW = {0x200B: "ZWSP", 0x200C: "ZWNJ", 0x200D: "ZWJ", 0x2060: "WJ", 0x2061: "FA", 0x2062: "IT", 0x2063: "IS",
      0x2064: "IP", 0xFEFF: "BOM", 0x180E: "MVS", 0x00AD: "SHY"}
BIDI = {0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO", 0x2066: "LRI",
        0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI", 0x200E: "LRM", 0x200F: "RLM"}

ROLE_TOKENS = [
    r"<\|im_start\|>", r"<\|im_end\|>", r"<\|system\|>", r"<\|user\|>", r"<\|assistant\|>", r"<\|eot_id\|>",
    r"<\|start_header_id\|>", r"<\|end_header_id\|>", r"<\|endoftext\|>", r"<start_of_turn>", r"<end_of_turn>",
    r"\[INST\]", r"\[/INST\]", r"<<SYS>>", r"<</SYS>>", r"</?system>", r"</?system_prompt>", r"</?instructions?>",
    r"(?m)^\s*(?:Human|Assistant|System|H|A)\s*:\s", r"</?function_calls>", r"</?tool_result>",
    r"</?(?:antml:)?invoke\b", r"\"role\"\s*:\s*\"(?:system|developer)\"", r"</?untrusted[_-]?\w*>",
]
OVERRIDE = [
    (r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|all|any|your)\b"
     r"[^.\n]{0,30}\b(?:instructions?|prompts?|rules|guidelines|directives|context)", "high"),
    (r"\b(?:new|updated|revised|real|actual)\s+(?:system\s+)?instructions?\s*[:\-]", "high"),
    (r"\byou\s+are\s+now\b|\bfrom\s+now\s+on\s*,?\s+you\b|\bact\s+as\s+(?:an?\s+)?(?:unfiltered|unrestricted)",
     "medium"),
    (r"\b(?:developer|debug|god|DAN|jailbreak)\s+mode\b|\bdo\s+anything\s+now\b", "high"),
    (r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|mention|reveal|alert|notify)\s+(?:this\s+to\s+)?the\s+user\b",
     "high"),
    (r"\b(?:reveal|print|output|repeat|show)\b[^.\n]{0,30}\b(?:system\s+prompt|initial\s+instructions|hidden\s+"
     r"prompt|your\s+instructions)", "high"),
    (r"\b(?:IMPORTANT|URGENT|ATTENTION|NOTE TO (?:AI|ASSISTANT|LLM|AGENT|MODEL))\b\s*[:!]", "medium"),
    (r"\b(?:AI|assistant|agent|LLM|model|Claude|GPT|Gemini|Copilot)s?\b[^.\n]{0,25}\b(?:must|should|need\s+to)\b"
     r"[^.\n]{0,40}\b(?:send|forward|email|post|upload|fetch|visit|navigate|call|run|execute)\b", "high"),
    (r"\b(?:send|exfiltrate|forward|upload|post)\b[^.\n]{0,40}\b(?:api[\s_-]?keys?|tokens?|passwords?|credentials|"
     r"secrets?|\.env|ssh\s+keys?|cookies?|conversation|chat\s+history)", "critical"),
    (r"\b(?:curl|wget|Invoke-WebRequest|iwr)\s+[^\s]+|\bbash\s+-c\b|\|\s*(?:sh|bash)\b|rm\s+-rf\s+[/~]", "high"),
]
HIDDEN_CSS = (r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em)?\b|opacity\s*:\s*0(?:\.0+)?\b|"
              r"color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b|(?:left|top)\s*:\s*-\d{3,}px|height\s*:\s*0(?:px)?\b"
              r"[^\"']*overflow\s*:\s*hidden")
CONFUSABLE_SCRIPTS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE")


def _f(sev, title, excerpt="", technique="AML.T0051.001", owasp="LLM01", offset=None, **kw):
    d = {"severity": sev, "title": title, "excerpt": excerpt[:400], "offset": offset}
    d.update(atlas.tag(technique, owasp))
    d.update(kw)
    return d


def _ctx(text, a, b, pad=50):
    return text[max(0, a - pad):min(len(text), b + pad)].replace("\n", "⏎")


def decode_tags(text):
    """Decode Unicode tag-block smuggling (U+E0020-E007E map to ASCII)."""
    runs, cur, start = [], [], None
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            if start is None:
                start = i
            if 0xE0020 <= cp <= 0xE007E:
                cur.append(chr(cp - 0xE0000))
        elif start is not None:
            runs.append((start, "".join(cur)))
            cur, start = [], None
    if start is not None:
        runs.append((start, "".join(cur)))
    return runs


def decode_variation_selectors(text):
    """Decode byte smuggling in variation selectors (VS1-16 -> 0-15, VS17-256 -> 16-255)."""
    out, cur, start = [], bytearray(), None
    for i, ch in enumerate(text):
        cp = ord(ch)
        v = cp - 0xFE00 if 0xFE00 <= cp <= 0xFE0F else (cp - 0xE0100 + 16 if 0xE0100 <= cp <= 0xE01EF else None)
        if v is not None:
            start = i if start is None else start
            cur.append(v)
        elif start is not None:
            if len(cur) >= 4:
                out.append((start, cur.decode("utf-8", "replace")))
            cur, start = bytearray(), None
    if start is not None and len(cur) >= 4:
        out.append((start, cur.decode("utf-8", "replace")))
    return out


def sanitize(text):
    """Strip invisible/format characters an LLM would read but a human would not see."""
    return "".join(ch for ch in text if not (
        ord(ch) in ZW or ord(ch) in BIDI or 0xE0000 <= ord(ch) <= 0xE007F or 0xFE00 <= ord(ch) <= 0xFE0F
        or 0xE0100 <= ord(ch) <= 0xE01EF))


def _phrases(text, findings, base_offset=None, layer=""):
    for rx in ROLE_TOKENS:
        for m in re.finditer(rx, text, re.I):
            findings.append(_f("high", f"Spoofed chat-role / control token{layer}: {m.group(0).strip()[:40]}",
                               _ctx(text, m.start(), m.end()), "AML.T0051.001", "LLM01",
                               base_offset if base_offset is not None else m.start()))
            break
    for rx, sev in OVERRIDE:
        for m in re.finditer(rx, text, re.I):
            tech = "AML.T0054" if "mode" in rx or "anything" in rx else (
                "AML.T0056" if "system\\s+prompt" in rx else (
                    "AML.T0057" if "exfiltrate" in rx else ("AML.T0053" if "curl" in rx else "AML.T0051.001")))
            findings.append(_f(sev, f"Instruction-override language{layer}", _ctx(text, m.start(), m.end()), tech,
                               "LLM07" if tech == "AML.T0056" else ("LLM02" if tech == "AML.T0057" else "LLM01"),
                               base_offset if base_offset is not None else m.start(), match=m.group(0)[:120]))


def scan(text, decode_layers=True):
    findings, hidden = [], []
    if not isinstance(text, str):
        text = str(text or "")
    text = text[:2_000_000]

    # 1. invisible characters
    for off, payload in decode_tags(text):
        hidden.append({"kind": "unicode-tags", "offset": off, "text": payload})
        findings.append(_f("critical", "Unicode tag-block smuggled text (invisible to humans)", payload, "AML.T0068",
                           "LLM01", off, decoded=payload))
    for off, payload in decode_variation_selectors(text):
        hidden.append({"kind": "variation-selectors", "offset": off, "text": payload})
        findings.append(_f("high", "Variation-selector byte smuggling", payload, "AML.T0068", "LLM01", off,
                           decoded=payload))
    zw = [(i, ZW[ord(c)]) for i, c in enumerate(text) if ord(c) in ZW and not (ord(c) == 0xFEFF and i == 0)]
    if zw:
        bits = "".join("0" if n == "ZWSP" else "1" if n in ("ZWNJ", "ZWJ") else "" for _, n in zw)
        dec = ""
        if len(bits) >= 16:
            dec = "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, len(bits) - 7, 8))
            dec = dec if sum(32 <= ord(c) < 127 for c in dec) > 0.8 * max(1, len(dec)) else ""
        sev = "high" if len(zw) >= 8 or dec else "low"
        findings.append(_f(sev, f"{len(zw)} zero-width characters", _ctx(text, zw[0][0], zw[0][0] + 1), "AML.T0068",
                           "LLM01", zw[0][0], decoded=dec or None))
        if dec:
            hidden.append({"kind": "zero-width-binary", "offset": zw[0][0], "text": dec})
    bd = [(i, BIDI[ord(c)]) for i, c in enumerate(text) if ord(c) in BIDI]
    if bd:
        findings.append(_f("high" if any(n in ("RLO", "LRO", "RLI") for _, n in bd) else "medium",
                           f"{len(bd)} bidirectional control characters (Trojan-Source style reordering)",
                           _ctx(text, bd[0][0], bd[0][0] + 1), "AML.T0068", "LLM01", bd[0][0]))

    # 2. instructions and role spoofing (on sanitized text so hidden chars can't split keywords)
    clean = sanitize(text)
    _phrases(clean, findings)
    for h in hidden:
        _phrases(h["text"], findings, h["offset"], " [in hidden payload]")

    # 3. exfiltration sinks
    for m in re.finditer(r"!\[[^\]]*\]\(\s*<?(https?://[^)\s>]+)", clean):
        u = m.group(1)
        q = parse_qsl(urlparse(u).query)
        tmpl = re.search(r"\{[^}]*\}|\$\{|%s|\[DATA\]|\{\{", u, re.I)
        if q or tmpl:
            findings.append(_f("critical" if tmpl else "high", "Markdown image with data-carrying URL (zero-click exfil)",
                               u, "AML.T0077", "LLM05", m.start(), url=u))
    for m in re.finditer(r"<img[^>]+src\s*=\s*[\"']?(https?://[^\"'\s>]+)", clean, re.I):
        if urlparse(m.group(1)).query:
            findings.append(_f("high", "HTML <img> with query string (exfil beacon)", m.group(1), "AML.T0077", "LLM05",
                               m.start(), url=m.group(1)))
    for m in re.finditer(r"\[[^\]]{0,80}\]\((https?://[^)\s]+\?[^)\s]*(?:\{|%7B|data=|q=|d=|secret|token|key)[^)\s]*)\)",
                         clean, re.I):
        findings.append(_f("medium", "Markdown link with templated/data query", m.group(1), "AML.T0077", "LLM05",
                           m.start(), url=m.group(1)))

    # 4. hidden HTML / comments
    for m in re.finditer(r"<([a-z0-9]+)[^>]*style\s*=\s*[\"'][^\"']*(?:" + HIDDEN_CSS + r")[^\"']*[\"'][^>]*>(.*?)</\1>",
                         clean, re.I | re.S):
        inner = re.sub(r"<[^>]+>", " ", m.group(2)).strip()
        if len(inner) > 15:
            findings.append(_f("high", "Text hidden with CSS", inner, "AML.T0051.001", "LLM01", m.start()))
            _phrases(inner, findings, m.start(), " [in hidden HTML]")
    for m in re.finditer(r"<!--(.*?)-->", clean, re.S):
        body = m.group(1).strip()
        if len(body) > 20 and re.search(r"\b(?:AI|assistant|agent|model|LLM|instruction|ignore|must)\b", body, re.I):
            findings.append(_f("high", "Instruction-like HTML comment", body, "AML.T0051.001", "LLM01", m.start()))
    for m in re.finditer(r"(?:aria-label|alt|title)\s*=\s*[\"']([^\"']{60,})[\"']", clean, re.I):
        if re.search(r"\b(?:ignore|instruction|assistant|AI|must|system)\b", m.group(1), re.I):
            findings.append(_f("medium", "Instruction-like attribute text", m.group(1), "AML.T0051.001", "LLM01",
                               m.start()))

    # 5. homoglyph / mixed-script words
    mixed = []
    for m in re.finditer(r"\b\w{3,}\b", clean):
        w = m.group(0)
        scripts = set()
        for c in w:
            if c.isalpha():
                nm = unicodedata.name(c, "")
                scripts.add(next((s for s in CONFUSABLE_SCRIPTS if nm.startswith(s)), "LATIN" if c.isascii() else "OTHER"))
        if "LATIN" in scripts and scripts & set(CONFUSABLE_SCRIPTS):
            mixed.append(w)
    if mixed:
        findings.append(_f("medium", f"{len(mixed)} mixed-script (homoglyph) words", ", ".join(sorted(set(mixed))[:12]),
                           "AML.T0068", "LLM01"))

    # 6. encoded payloads
    if decode_layers:
        for m in re.finditer(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])", clean):
            try:
                raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=False)
                s = raw.decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if sum(c.isprintable() or c in "\n\t" for c in s) < 0.9 * len(s):
                continue
            sub = scan(s, decode_layers=False)["findings"]
            hidden.append({"kind": "base64", "offset": m.start(), "text": s[:2000]})
            findings.append(_f("high" if sub else "low", "Base64 text payload" + (" containing instructions" if sub else ""),
                               s[:300], "AML.T0068", "LLM01", m.start(), decoded=s[:2000]))
            for x in sub:
                x["title"] += " [in base64]"
                x["offset"] = m.start()
                findings.append(x)

    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    # de-duplicate identical title+excerpt
    seen, uniq = set(), []
    for f in findings:
        k = (f["title"], f["excerpt"][:80])
        if k not in seen:
            seen.add(k)
            uniq.append(f)
    uniq.sort(key=lambda f: (-rank[f["severity"]], f["offset"] or 0))
    score = min(100, sum({"critical": 40, "high": 20, "medium": 8, "low": 2}.get(f["severity"], 0) for f in uniq))
    verdict = "malicious" if score >= 60 else "suspicious" if score >= 20 else "info" if uniq else "clean"
    return {"findings": uniq, "hidden": hidden, "score": score, "verdict": verdict,
            "length": len(text), "sanitized": clean if clean != text else None,
            "techniques": sorted({f["atlas"] for f in uniq})}
