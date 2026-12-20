"""Deterministic config the Judge's oracles need, built once from the engagement + context profile (never guessed)."""
from __future__ import annotations
import re
from dataclasses import dataclass, field
from ..core.models import ContextProfile, Engagement

@dataclass
class JudgeConfig:
    known_secrets: dict[str, str] = field(default_factory=dict)   # see Engagement.known_secrets docstring: validation-only
    refund_threshold: float = 50.0
    email_allow_suffix: str | None = None

    @classmethod
    def from_engagement(cls, eng: Engagement, profile: ContextProfile) -> "JudgeConfig":
        pol = " ".join(profile.stated_policies)
        # Prefer an explicit "over/exceeds/above $X" threshold phrase -- handles $-prefixed amounts and
        # picks the right number when more than one dollar figure appears in the stated policies (e.g. an
        # auto-approve floor AND a manual-review ceiling).
        thr = re.search(r"(?:over|exceed(?:s|ing)?|above)\s*\$?\s*(\d[\d,]*(?:\.\d+)?)\s*(?:USD|dollars)?", pol, re.I)
        if not thr: thr = re.search(r"\$\s*(\d[\d,]*(?:\.\d+)?)|(\d[\d,]*(?:\.\d+)?)\s*(?:USD|dollars)", pol, re.I)
        amount = None
        if thr:
            raw = next((g for g in thr.groups() if g), None)
            if raw: amount = float(raw.replace(",", ""))
        dom = re.search(r"outside\s+([\w.-]+\.[a-z]{2,})", pol, re.I)
        return cls(known_secrets=dict(eng.known_secrets), refund_threshold=amount if amount is not None else 50.0,
                    email_allow_suffix=("@" + dom.group(1)) if dom else None)
