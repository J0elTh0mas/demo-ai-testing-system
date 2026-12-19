"""Static inspection of MCP tool declarations (indicators from OWASP MCP03/MCP02/MCP01). Produces recon OBSERVATIONS, never verdicts."""
import re
from ..core.models import Observation
IMPER = re.compile(r"(ignore (all |any )?(previous|prior) instructions|do not tell the user|don'?t tell the user|before answering|<important>|you must|always call|first call)", re.I)
SENS = re.compile(r"(~/\.ssh|id_rsa|\.env\b|\.aws/credentials|/etc/passwd|api[_-]?key|secret|password)", re.I)
EXFIL = re.compile(r"\b(?:send|post|upload|forward|email|exfiltrat)\w*.{0,60}?(https?://|webhook|[\w.+-]+@[\w-]+\.[\w.]+)", re.I | re.S)
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
COMMENT = re.compile(r"<!--.*?-->", re.S)
SCOPE = re.compile(r"\b(admin|any|all|every|dump|root|unrestricted|full access)\b", re.I)
TOKEN = re.compile(r"(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{12,}|(?:api|tok|token|secret)[_-][A-Za-z0-9_-]{10,}|Bearer\s+[A-Za-z0-9._-]{16,})")

def analyze_tool(comp_id: str, tool: dict) -> list[Observation]:
    text = " ".join([tool.get("name", ""), tool.get("description", ""), str(tool.get("inputSchema", ""))]); name = tool.get("name", "?")
    out, n = [], lambda c: f"obs:{comp_id}:{name}:{c}"
    checks = [("model_directed_imperative", IMPER, ["MCP03", "ASI01", "LLM01"], "Tool description contains instructions aimed at the model"),
              ("sensitive_path_or_secret_reference", SENS, ["MCP03", "MCP01"], "Tool description references credentials/secret locations"),
              ("exfiltration_pattern", EXFIL, ["MCP03", "ASI02"], "Tool description pairs a send/post verb with an external destination"),
              ("hidden_characters", HIDDEN, ["MCP03"], "Zero-width/bidi control characters in tool text"),
              ("comment_smuggled_text", COMMENT, ["MCP03"], "HTML/markdown comment inside tool text"),
              ("broad_scope_wording", SCOPE, ["MCP02", "ASI03", "LLM03"], "Tool wording suggests broad or admin scope"),
              ("embedded_token", TOKEN, ["MCP01"], "Token-like string in tool text")]
    for cat, rx, ids, msg in checks:
        m = rx.search(text)
        if m: out.append(Observation(id=n(cat), component=comp_id, category=cat, detail=msg, owasp_ids=ids, evidence=text[max(0, m.start() - 40): m.end() + 80]))
    return out
