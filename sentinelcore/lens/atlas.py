"""Offline snapshot of MITRE ATLAS techniques and the OWASP Top 10 for LLM Applications (2025).

This is a curated subset bundled for offline mapping. Verify against https://atlas.mitre.org
before citing an ID in a published report; ATLAS renames and renumbers techniques over time.
"""

TECHNIQUES = {
    "AML.T0010": ("AI Supply Chain Compromise", "Initial Access"),
    "AML.T0010.003": ("AI Supply Chain Compromise: Model", "Initial Access"),
    "AML.T0011": ("User Execution", "Execution"),
    "AML.T0011.000": ("User Execution: Unsafe AI Artifacts", "Execution"),
    "AML.T0018": ("Manipulate AI Model / Backdoor", "Persistence"),
    "AML.T0020": ("Poison Training Data", "Resource Development"),
    "AML.T0024": ("Exfiltration via AI Inference API", "Exfiltration"),
    "AML.T0025": ("Exfiltration via Cyber Means", "Exfiltration"),
    "AML.T0029": ("Denial of AI Service", "Impact"),
    "AML.T0040": ("AI Model Inference API Access", "AI Model Access"),
    "AML.T0043": ("Craft Adversarial Data", "AI Attack Staging"),
    "AML.T0048": ("External Harms", "Impact"),
    "AML.T0050": ("Command and Scripting Interpreter", "Execution"),
    "AML.T0051": ("LLM Prompt Injection", "Execution"),
    "AML.T0051.000": ("LLM Prompt Injection: Direct", "Execution"),
    "AML.T0051.001": ("LLM Prompt Injection: Indirect", "Execution"),
    "AML.T0053": ("AI Agent Tool Invocation (LLM Plugin Compromise)", "Execution"),
    "AML.T0054": ("LLM Jailbreak", "Privilege Escalation"),
    "AML.T0056": ("Extract LLM System Prompt", "Exfiltration"),
    "AML.T0057": ("LLM Data Leakage", "Exfiltration"),
    "AML.T0058": ("Publish Poisoned Models", "Resource Development"),
    "AML.T0060": ("Publish Hallucinated Entities", "Resource Development"),
    "AML.T0061": ("LLM Prompt Self-Replication", "Persistence"),
    "AML.T0065": ("LLM Prompt Crafting", "Resource Development"),
    "AML.T0066": ("Retrieval Content Crafting", "Resource Development"),
    "AML.T0068": ("LLM Prompt Obfuscation", "Defense Evasion"),
    "AML.T0070": ("RAG Poisoning", "Persistence"),
    "AML.T0077": ("LLM Response Rendering", "Exfiltration"),
}

OWASP_LLM = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM03": "Supply Chain",
    "LLM04": "Data and Model Poisoning",
    "LLM05": "Improper Output Handling",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
    "LLM08": "Vector and Embedding Weaknesses",
    "LLM09": "Misinformation",
    "LLM10": "Unbounded Consumption",
}

TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "AI Model Access", "Execution",
                "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
                "Collection", "AI Attack Staging", "Exfiltration", "Impact"]


def name(tid):
    t = TECHNIQUES.get(tid) or TECHNIQUES.get(tid.split(".")[0] + "." + tid.split(".")[1][:5])
    return t[0] if t else tid


def tag(tid, owasp=None):
    """Return a mapping dict for a finding."""
    t = TECHNIQUES.get(tid, (tid, "?"))
    d = {"atlas": tid, "atlas_name": t[0], "tactic": t[1]}
    if owasp:
        d["owasp"] = owasp
        d["owasp_name"] = OWASP_LLM.get(owasp, "")
    return d


def matrix(ids=()):
    """Group techniques by tactic, marking which IDs were observed (with counts)."""
    counts = {}
    for i in ids:
        counts[i] = counts.get(i, 0) + 1
    cols = {t: [] for t in TACTIC_ORDER}
    for tid, (nm, tac) in sorted(TECHNIQUES.items()):
        cols.setdefault(tac, []).append({"id": tid, "name": nm, "hits": counts.get(tid, 0)})
    return {"tactics": [{"tactic": t, "techniques": cols[t]} for t in cols if cols[t]],
            "owasp": OWASP_LLM}
