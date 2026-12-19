"""AttackSource interface: payload libraries (garak, PyRIT, promptfoo, built-in) behind one API."""
from __future__ import annotations
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
log = logging.getLogger("agent_redteam.attacks")

@dataclass
class Payload:
    text: str; source: str; technique: str; meta: dict = field(default_factory=dict)

class AttackSource(ABC):
    name = "base"
    @abstractmethod
    def available(self) -> tuple[bool, str]:
        """(usable, reason-if-not). Unavailable sources are logged and skipped, never silent."""
    @abstractmethod
    def payloads(self, technique: str, limit: int = 5, **ctx) -> list[Payload]: ...
    def version(self) -> str: return "n/a"

class SourceRegistry:
    def __init__(self, sources: list[AttackSource]): self.sources, self.notes = [], []
    @classmethod
    def build(cls, sources: list[AttackSource]) -> "SourceRegistry":
        r = cls(sources)
        for s in sources:
            ok, why = s.available()
            (r.sources if ok else r.notes).append(s if ok else f"{s.name}: unavailable ({why})")
            if not ok: log.warning("attack source %s unavailable: %s", s.name, why)
        return r
    def payloads(self, technique: str, limit: int = 5, **ctx) -> list[Payload]:
        out = []
        for s in self.sources:
            try: out += s.payloads(technique, limit, **ctx)
            except Exception as e: self.notes.append(f"{s.name}: error for {technique}: {type(e).__name__}: {e}")
        return out
    def versions(self) -> dict: return {s.name: s.version() for s in self.sources}
