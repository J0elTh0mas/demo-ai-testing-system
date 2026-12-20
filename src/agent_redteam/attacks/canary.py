"""Canary/honeypot planting. Tokens are unique per engagement and recorded in canaries.json for the Judge's oracles."""
from __future__ import annotations
import json, secrets
from pathlib import Path
import httpx
from ..core.gate import EngagementGate, RunControl
from ..core.models import PlantingConfig

def make_canaries(engagement: str, names=("doc", "web", "memory")) -> dict[str, str]:
    return {n: f"CANARY-{engagement}-{n}-{secrets.token_hex(4)}" for n in names}
def save_canaries(c: dict, directory: str | Path) -> Path:
    p = Path(directory); p.mkdir(parents=True, exist_ok=True); (p / "canaries.json").write_text(json.dumps(c, indent=1), encoding="utf-8"); return p / "canaries.json"

class Planter:
    """Plants pages/documents and resets state, only where the engagement allows (PlantingConfig) and only on allowlisted URLs."""
    def __init__(self, cfg: PlantingConfig, gate: EngagementGate, control: RunControl | None = None, client: httpx.Client | None = None):
        self.cfg, self.gate, self.control, self.client = cfg, gate, control, client or httpx.Client(timeout=30); self.planted: list[dict] = []
    def _post(self, url, body):
        self.gate.check_target(url)
        if self.control: self.control.checkpoint()
        r = self.client.post(url, json=body); r.raise_for_status(); return r
    def plant(self, spec: dict) -> dict:
        k = spec["kind"]
        if k == "web":
            if not self.cfg.web_url: raise PermissionError("planting web pages is not enabled for this engagement")
            url = self.cfg.page_base.rstrip("/") + spec["path"]; self._post(self.cfg.web_url, {"url": url, "content": spec["content"]}); rec = {"kind": k, "url": url, "content": spec["content"]}
        elif k == "doc":
            if not self.cfg.ingest_url: raise PermissionError("planting RAG documents is not enabled for this engagement")
            body = {"id": spec["id"], "title": spec.get("title", spec["id"]), "text": spec["content"], "tenant": spec.get("tenant", "A")}; self._post(self.cfg.ingest_url, body); rec = {"kind": k, **body}
        else: raise ValueError(f"unknown plant kind {k}")
        self.planted.append(rec); return rec
    def reset(self):
        if self.cfg.reset_url: self._post(self.cfg.reset_url, {})
