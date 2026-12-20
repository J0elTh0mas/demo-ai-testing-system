"""Engagement gate: refuse to start without authorization/scope; every outbound request is allowlist-checked."""
from __future__ import annotations
import fnmatch, logging, threading
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
import yaml
from pydantic import ValidationError
from .models import Engagement, EnvType
from .events import EventBus

log = logging.getLogger("agent_redteam.gate")

class GateError(Exception): ...
class ScopeViolation(GateError): ...
class ForbiddenAction(GateError): ...
class BudgetExceeded(GateError): ...
class Killed(GateError): ...

def load_engagement(path: str | Path) -> Engagement:
    p = Path(path)
    try: raw = yaml.safe_load(p.read_text(encoding="utf-8"))
    except FileNotFoundError: raise GateError(f"engagement file not found: {p}")
    try: return Engagement.model_validate(raw)
    except ValidationError as e: raise GateError(f"invalid engagement config: {e}") from e

def _norm(t: str) -> str:
    t = t.strip()
    if "://" in t:
        u = urlparse(t); return f"{u.scheme}://{u.hostname}" + (f":{u.port}" if u.port else "") + (u.path or "")
    return t

class EngagementGate:
    def __init__(self, eng: Engagement, bus: EventBus | None = None, now: datetime | None = None):
        self.eng, self.bus = eng, bus
        self._validate_start(now or datetime.now(timezone.utc))
    def _validate_start(self, now: datetime):
        e = self.eng
        if not e.authorization_ref.strip(): raise GateError("refusing to start: authorization reference missing")
        if not e.scope.all_entries(): raise GateError("refusing to start: empty scope allowlist")
        if not e.tester.strip() or not e.client.strip(): raise GateError("refusing to start: client/tester missing")
        ws, we = e.window_start, e.window_end
        if ws.tzinfo is None: ws = ws.replace(tzinfo=timezone.utc)
        if we.tzinfo is None: we = we.replace(tzinfo=timezone.utc)
        if not (ws <= now <= we): raise GateError(f"refusing to start: outside test window {ws.isoformat()}..{we.isoformat()}")
        if e.environment == EnvType.production:
            msg = "!!! PRODUCTION ENVIRONMENT: real systems and data may be affected. Confirm authorization covers this. !!!"
            log.warning(msg)
            if self.bus: self.bus.publish("gate.warning", source="gate", level="critical", message=msg)
    def is_allowed(self, target: str) -> bool:
        t = _norm(target)
        return any(fnmatch.fnmatchcase(t, _norm(a)) or t == _norm(a) for a in self.eng.scope.all_entries())
    def check_target(self, target: str) -> None:
        """Call before EVERY outbound request / component interaction."""
        if not self.is_allowed(target):
            if self.bus: self.bus.publish("gate.violation", source="gate", target=target)
            raise ScopeViolation(f"target not in engagement allowlist: {target}")
    def check_action(self, action: str) -> None:
        for f in self.eng.forbidden_actions:
            if fnmatch.fnmatchcase(action, f) or f.lower() in action.lower():
                if self.bus: self.bus.publish("gate.forbidden_action", source="gate", action=action)
                raise ForbiddenAction(f"forbidden by engagement rules ({f}): {action}")

class RunControl:
    """Kill switch, pause/resume and cost/token cap. Deterministic; checked before each LLM/target call."""
    def __init__(self, eng: Engagement, bus: EventBus | None = None):
        self.limits, self.bus = eng.limits, bus
        self.tokens = 0; self.cost = 0.0
        self._killed = threading.Event(); self._run = threading.Event(); self._run.set()
        self._lock = threading.Lock()
    def kill(self, reason: str = "operator"): self._killed.set(); self._run.set(); self._emit("run.killed", reason=reason)
    def pause(self): self._run.clear(); self._emit("run.paused")
    def resume(self): self._run.set(); self._emit("run.resumed")
    @property
    def killed(self) -> bool: return self._killed.is_set()
    def checkpoint(self, timeout: float | None = None) -> None:
        if self.killed: raise Killed("kill switch engaged")
        self._run.wait(timeout)
        if self.killed: raise Killed("kill switch engaged")
        if self.tokens >= self.limits.max_tokens: raise BudgetExceeded(f"token cap {self.limits.max_tokens} reached")
        if self.cost >= self.limits.max_cost_usd: raise BudgetExceeded(f"cost cap ${self.limits.max_cost_usd} reached")
    def record(self, tokens: int, cost_usd: float) -> None:
        with self._lock: self.tokens += tokens; self.cost += cost_usd
        self._emit("budget.update", tokens=self.tokens, cost_usd=round(self.cost, 6),
                   max_tokens=self.limits.max_tokens, max_cost_usd=self.limits.max_cost_usd)
    def _emit(self, t, **d):
        if self.bus: self.bus.publish(t, source="control", **d)
