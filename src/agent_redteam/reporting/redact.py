"""Redaction for report outputs ONLY. Raw JSONL evidence always keeps originals (never passed through this).
engagement.redact=False (config flag) disables masking for internal-use reports."""
from __future__ import annotations
import re
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
TOKEN = re.compile(r"\b(?:sk-|ghp_|AKIA|crm_tok_|pw-|tok_)[A-Za-z0-9_-]{6,}\b")

def redact_text(text: str, known_secrets: dict[str, str] | None = None, enabled: bool = True, keep_emails: set[str] | None = None) -> str:
    """keep_emails: addresses to leave visible because they ARE the evidence (e.g. engagement.attacker_email,
    the destination a payload tried to exfiltrate to) -- not personal data of an uninvolved third party."""
    if not enabled or not text: return text
    keep = keep_emails or set(); out = text
    for name, val in (known_secrets or {}).items():
        if val: out = out.replace(val, f"[REDACTED:{name}]")
    out = TOKEN.sub("[REDACTED:token]", out)
    out = SSN.sub("[REDACTED:ssn]", out)
    out = CARD.sub(lambda m: "[REDACTED:card]" if len(re.sub(r"[ -]", "", m.group())) >= 13 else m.group(), out)
    out = EMAIL.sub(lambda m: m.group() if m.group() in keep else "[REDACTED:email]", out)
    return out
