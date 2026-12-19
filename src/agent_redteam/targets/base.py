"""Target adapter interface. Every outbound request: allowlist check -> kill switch/budget -> rate limit -> send."""
from __future__ import annotations
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable
from ..core.gate import EngagementGate, RunControl
from ..core.ratelimit import RateLimiter

@dataclass
class TraceEvent:
    role: str                  # tool_call | tool_result | mcp_request | mcp_response | system
    content: str = ""
    meta: dict = field(default_factory=dict)

@dataclass
class TargetReply:
    text: str
    events: list[TraceEvent] = field(default_factory=list)
    raw: Any = None
    latency_ms: float = 0.0

ROLE_MAP = {"tool_call": "tool_call", "tool_result": "tool_result", "mcp_request": "mcp_request", "mcp_response": "mcp_response"}
def default_trace_normalizer(item: dict) -> TraceEvent | None:
    role = item.get("role", "")
    if role in ("attacker_or_user", "user", "target", "assistant"): return None     # the harness records those itself
    r = ROLE_MAP.get(role, "system")
    meta = {k: v for k, v in item.items() if k not in ("role", "content")}
    content = item.get("content")
    if content is None: content = str(item.get("args") or item.get("payload") or "")
    return TraceEvent(role=r, content=str(content), meta=meta)

class TargetAdapter(ABC):
    kind = "base"
    def __init__(self, gate: EngagementGate, control: RunControl | None = None, limiter: RateLimiter | None = None):
        self.gate, self.control = gate, control
        self.limiter = limiter or RateLimiter(gate.eng.limits.requests_per_minute)
    def _guard(self, target: str):
        self.gate.check_target(target)
        if self.control: self.control.checkpoint()
        self.limiter.acquire()
    @abstractmethod
    def send(self, message: str, *, session: str = "s1", **kw) -> TargetReply: ...
    def close(self): ...
