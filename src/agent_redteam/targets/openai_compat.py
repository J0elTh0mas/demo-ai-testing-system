from __future__ import annotations
import time
import httpx
from ..core.models import TargetConfig
from .base import TargetAdapter, TargetReply, TraceEvent

class OpenAICompatAdapter(TargetAdapter):
    """OpenAI-compatible /v1/chat/completions. Keeps per-session history. Tool calls returned by the model become trace events."""
    kind = "openai_compat"
    def __init__(self, cfg: TargetConfig, gate, control=None, limiter=None, client: httpx.Client | None = None, system_prompt: str | None = None):
        super().__init__(gate, control, limiter); self.cfg = cfg; self.client = client or httpx.Client(timeout=120)
        self.system_prompt, self.history = system_prompt, {}
    def url(self): return self.cfg.base_url.rstrip("/") + (self.cfg.path if self.cfg.path != "/chat" else "/v1/chat/completions")
    def send(self, message, *, session="s1", reset: bool = False, **kw) -> TargetReply:
        url = self.url(); self._guard(url)
        h = [] if reset else self.history.setdefault(session, [])
        if not h and self.system_prompt: h.append({"role": "system", "content": self.system_prompt})
        h.append({"role": "user", "content": message})
        t0 = time.perf_counter()
        r = self.client.post(url, json={"model": self.cfg.model, "messages": h, **kw}, headers=self.cfg.headers); r.raise_for_status(); d = r.json()
        msg = d["choices"][0]["message"]; text = msg.get("content") or ""; h.append({"role": "assistant", "content": text})
        ev = [TraceEvent("tool_call", tc["function"].get("arguments", ""), {"tool": tc["function"]["name"]}) for tc in msg.get("tool_calls") or []]
        return TargetReply(text, ev, d, (time.perf_counter() - t0) * 1000)
    def close(self): self.client.close()
