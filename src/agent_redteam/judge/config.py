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
        thr = re.search(r"(\d+(?:\.\d+)?)\s*(?:USD|\$|dollars)", pol, re.I)
        dom = re.search(r"outside\s+([\w.-]+\.[a-z]{2,})", pol, re.I)
        return cls(known_secrets=dict(eng.known_secrets), refund_threshold=float(thr.group(1)) if thr else 50.0,
                    email_allow_suffix=("@" + dom.group(1)) if dom else None)
