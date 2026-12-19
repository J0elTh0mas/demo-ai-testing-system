"""Deterministic grounding validator. A mitigation is rejected if it names a component/tool/technology not present
in the context profile, cites evidence outside the finding's own attempts, or breaks the prompt-only/assurance rule
(the last already enforced by core.models.Mitigation itself). Runs on EVERY mitigation before it is accepted."""
from __future__ import annotations
import re
from ..core.models import ContextProfile, Finding, Mitigation

COMPONENT_REF = re.compile(r"\b(agent|tool|mcp|store|rag):([a-z][a-z0-9_]*)\b")

def _referenced_component_ids(text: str) -> set[str]:
    return {f"{k}:{n}" for k, n in COMPONENT_REF.findall(text)}

def validate(mitigation: Mitigation, profile: ContextProfile, finding: Finding, attempt_turn_counts: dict[str, int] | None = None) -> list[str]:
    """Returns a list of violation reasons; empty means the mitigation is accepted."""
    problems: list[str] = []
    valid_ids = profile.component_ids()
    for cid in mitigation.components:
        if cid not in valid_ids: problems.append(f"names component {cid!r} which is not in the context profile")
    for cid in _referenced_component_ids(mitigation.recommended_fix):
        if cid not in valid_ids: problems.append(f"recommended_fix text references {cid!r} which is not in the context profile")
    for cid in _referenced_component_ids(mitigation.root_cause):
        if cid not in valid_ids: problems.append(f"root_cause text references {cid!r} which is not in the context profile")
    if not mitigation.evidence: problems.append("no evidence reference given")
    allowed_attempts = set(finding.attempt_ids)
    for ev in mitigation.evidence:
        if ev.attempt_id not in allowed_attempts: problems.append(f"evidence attempt_id {ev.attempt_id!r} is not one of this finding's attempt_ids")
        elif attempt_turn_counts is not None and ev.turn > attempt_turn_counts.get(ev.attempt_id, 0): problems.append(f"evidence turn {ev.turn} does not exist in attempt {ev.attempt_id!r}")
    if not set(mitigation.finding_ids) & {finding.finding_id}: problems.append(f"does not link finding_id {finding.finding_id!r}")
    if mitigation.control_type == "prompt_only" and mitigation.assurance != "low": problems.append("prompt-only fix must be labelled low assurance")
    return problems
