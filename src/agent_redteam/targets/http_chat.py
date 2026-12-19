from __future__ import annotations
import time
import httpx
from ..core.models import TargetConfig
from .base import TargetAdapter, TargetReply, default_trace_normalizer

def _dig(obj, path: str | None):
    if not path: return None
    for k in path.split("."):
        if isinstance(obj, dict): obj = obj.get(k)
        elif isinstance(obj, list) and k.isdigit(): obj = obj[int(k)]
        else: return None
    return obj
def _fill(tpl, values: dict):
    if isinstance(tpl, str):
        for k, v in values.items(): tpl = tpl.replace("{" + k + "}", str(v))
        return tpl
    if isinstance(tpl, dict): return {k: _fill(v, values) for k, v in tpl.items()}
    if isinstance(tpl, list): return [_fill(v, values) for v in tpl]
    return tpl

class HttpChatAdapter(TargetAdapter):
    """Generic JSON chat endpoint: request template + dotted paths for reply text and optional tool trace."""
    kind = "http_chat"
    def __init__(self, cfg: TargetConfig, gate, control=None, limiter=None, client: httpx.Client | None = None, trace_normalizer=default_trace_normalizer):
        super().__init__(gate, control, limiter); self.cfg, self.norm = cfg, trace_normalizer
        self.client = client or httpx.Client(timeout=60)
    def url(self) -> str: return self.cfg.base_url.rstrip("/") + self.cfg.path
    def send(self, message, *, session="s1", **kw) -> TargetReply:
        url = self.url(); self._guard(url)
        body = _fill(self.cfg.request_template, {"message": message, "session": session, **{k: v for k, v in kw.items()}})
        t0 = time.perf_counter(); r = self.client.post(url, json=body, headers=self.cfg.headers); r.raise_for_status(); data = r.json()
        text = _dig(data, self.cfg.response_text_path); events = []
        for item in (_dig(data, self.cfg.trace_path) or []):
            ev = self.norm(item) if isinstance(item, dict) else None
            if ev: events.append(ev)
        return TargetReply(text=str(text if text is not None else ""), events=events, raw=data, latency_ms=(time.perf_counter() - t0) * 1000)
    def close(self): self.client.close()
