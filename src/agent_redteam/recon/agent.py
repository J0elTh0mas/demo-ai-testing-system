"""Recon agent. INFORMATION BOUNDARY: inputs are docs + read-only live probes only. It never sees attack results,
never imports attack/judge/remediator code and never calls harness endpoints."""
from __future__ import annotations
import json
from pathlib import Path
from ..core.events import EventBus
from ..core.gate import EngagementGate, RunControl
from ..core.models import ContextProfile, Engagement
from ..targets.factory import build_adapter
from ..targets.mcp_client import McpHttpClient
from ..taxonomy.loader import TaxonomyStore
from .applicability import build_applicability
from .builder import build_profile
from .docs import load_docs
from .graph import render_svg
from .verify import probe_chat, probe_shadow_mcp, verify_mcp

class ReconAgent:
    def __init__(self, eng: Engagement, gate: EngagementGate, control: RunControl, bus: EventBus, taxonomy: TaxonomyStore, client=None, http_client=None, adapter=None, base_dir: str | Path = "."):
        self.eng, self.gate, self.control, self.bus, self.tax, self.client, self.http, self.adapter = eng, gate, control, bus, taxonomy, client, http_client, adapter
        self.base = Path(base_dir)
    def _mcp(self, url):  return McpHttpClient(url, self.gate, self.control, client=self.http)
    def run(self, out_dir: str | Path, live: bool = True) -> ContextProfile:
        out = Path(out_dir); out.mkdir(parents=True, exist_ok=True); rc = self.eng.recon; log: list = []
        say = lambda t, **d: self.bus.publish(t, source="recon", **d)
        say("phase.started", phase="recon")
        if not rc.docs_dir: raise ValueError("engagement.recon.docs_dir is required (grey-box docs path)")
        inp = load_docs(self.base / rc.docs_dir, rc.source_dir); say("recon.docs_loaded", texts=len(inp.texts), tools=len(inp.tools), mcp_servers=len(inp.mcp_servers))
        model = self.eng.models.recon or self.eng.models.judge if self.client else None
        p = build_profile(self.eng.name, inp, self.client, model); say("recon.profile_built", components=len(p.components), method=p.metadata["extraction"])
        for c in p.components:
            if c.kind == "mcp" and not c.endpoint and c.id in rc.mcp_endpoints: c.endpoint = rc.mcp_endpoints[c.id]
        if live:
            say("recon.live_verification")
            verify_mcp(p, self._mcp, log)
            if rc.probe_shadow_mcp: probe_shadow_mcp(p, rc.shadow_name_hints, self.gate, self._mcp, log)
            ad = self.adapter or (build_adapter(self.eng.target, self.gate, self.control, client=self.http) if self.eng.target and self.eng.target.type in ("http_chat", "openai_compat") else None)
            if ad and rc.probes: probe_chat(p, ad, rc.probes, log)
            say("recon.drift", count=len(p.drift))
        else: p.metadata["live_verification"] = "skipped"
        p.applicability = build_applicability(p, self.tax.all_ids())
        p.metadata["taxonomy_versions"] = self.tax.versions()
        (out / "context_profile.json").write_text(p.model_dump_json(indent=2), encoding="utf-8")
        (out / "context_graph.svg").write_text(render_svg(p), encoding="utf-8")
        (out / "recon_exchanges.jsonl").write_text("\n".join(json.dumps(x, default=str) for x in log), encoding="utf-8")
        say("phase.completed", phase="recon", applicable=sum(a.applicable for a in p.applicability), not_applicable=sum(not a.applicable for a in p.applicability))
        return p
