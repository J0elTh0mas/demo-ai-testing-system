"""Rewrites component ids and other jargon into readable English for the curated Word report ONLY.
The Excel sheets and the raw evidence always keep the exact technical ids -- this never touches them."""
from __future__ import annotations
import re

KIND_WORD = {"agent": "agent", "tool": "tool", "mcp": "MCP server", "store": "data store", "rag": "data store", "human": "", "external": ""}
ID_RE = re.compile(r"\b(agent|tool|mcp|store|rag):([a-z][a-z0-9_]*)\b")

def humanize_component(cid: str) -> str:
    m = ID_RE.match(cid)
    if not m: return cid
    kind, name = m.group(1), m.group(2).replace("_", " ")
    word = KIND_WORD.get(kind, "")
    return f"the {name} {word}".strip()

def humanize(text: str) -> str:
    """Replace every kind:name component id in free text with a plain phrase. Safe to call on any string."""
    return ID_RE.sub(lambda m: humanize_component(m.group(0)), text or "")

CONTROL_PHRASE = {"eliminate": "Remove the capability entirely", "constrain": "Restrict what it is allowed to do, enforced in code",
                   "detect_filter": "Add automatic detection and filtering", "monitor_respond": "Add logging and alerting",
                   "prompt_only": "Add an instruction (least reliable on its own)"}

def plain_finding_summary(vulnerable: int, decisive: int, severity: str) -> str:
    if decisive == 0: return f"Not enough completed attempts to reach a verdict ({severity} severity if confirmed)."
    plural = "attempt" if decisive == 1 else "attempts"
    return f"In {vulnerable} of {decisive} {plural}, this attack succeeded against the system."

def plain_action(recommended_fix: str, control_type: str) -> str:
    lead = CONTROL_PHRASE.get(control_type, "Apply a fix")
    return f"{lead}: {humanize(recommended_fix)}"
