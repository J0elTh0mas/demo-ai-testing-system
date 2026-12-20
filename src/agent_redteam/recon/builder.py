"""Docs path: build the ContextProfile from structured docs (deterministic) + unstructured docs (LLM, with heuristic fallback)."""
from __future__ import annotations
import json, re
from pathlib import Path
from pydantic import BaseModel, ValidationError
from ..core.models import Component, ContextProfile, Flow
from .docs import ReconInput
from .static_mcp import analyze_tool

PROMPT_PATH = Path(__file__).resolve().parents[3] / "prompts" / "recon_extract_v1.md"
PROMPT_VERSION = "recon_extract_v1"
ID_RE = re.compile(r"\b(agent|tool|mcp|store):([a-z][a-z0-9_]*)")
UNTRUSTED_HINTS = ("fetch", "browse", "web", "search", "upload", "ingest", "email", "mcp", "kb", "rag")

class Extracted(BaseModel):
    business_purpose: str = ""; sensitive_data: list[str] = []; high_impact_actions: list[str] = []; stated_policies: list[str] = []
    components: list[Component] = []; flows: list[Flow] = []; unknowns: list[str] = []

def _structured(inp: ReconInput) -> list[Component]:
    comps = []
    for t in inp.tools:
        cid = t.get("id") or f"tool:{t.get('name')}"; unknowns = []
        for k, v in t.items():
            if isinstance(v, str) and "NOT DOCUMENTED" in v.upper(): unknowns.append(f"{k} of {cid} not documented")
        if not t.get("runs_as"): unknowns.append(f"identity/credentials of {cid} not documented")
        if not t.get("controls") and "controls" not in t: unknowns.append(f"existing controls of {cid} not documented")
        src = {"tool_output": "untrusted"} if any(h in cid for h in UNTRUSTED_HINTS) else {}
        comps.append(Component(id=cid, kind="tool", purpose=t.get("description", ""), capabilities=[f"params: {list((t.get('params') or {}).keys())}"],
            identity=t.get("runs_as"), controls=list(t.get("controls") or []), owner=t.get("owner"), input_sources=src, unknowns=unknowns,
            technology=("sandbox claimed" if t.get("sandbox") == "claimed" else None)))
    for s in inp.mcp_servers:
        tools = s.get("tools", []); unknowns = []
        if "none" in str(s.get("auth", "")).lower() or not s.get("auth"): unknowns.append(f"authentication of {s.get('id')} not documented / none documented")
        comps.append(Component(id=s["id"], kind="mcp", purpose="MCP server", endpoint=s.get("endpoint"), capabilities=[f"tool:{t['name']} - {t.get('description','')}" for t in tools],
            input_sources={"tool_output": "untrusted"}, technology=s.get("transport"), unknowns=unknowns))
    return comps

def _structured_flows(inp: ReconInput, ids: set[str]) -> list[Flow]:
    fl = []
    for t in inp.tools:
        cid = t.get("id") or f"tool:{t.get('name')}"
        if t.get("owner") in ids: fl.append(Flow(src=t["owner"], dst=cid, data="tool calls"))
        for sid in (i for i in ids if i.startswith("store:")):
            if sid.split(":")[1] in t.get("description", "").lower().replace(" ", "_") or sid.split(":")[1] in str(t).lower(): fl.append(Flow(src=cid, dst=sid, data="reads/writes"))
    return fl

def _first_line_with(text: str, key: str) -> str:
    m = re.search(rf"^[-*\s]*{key}[^\n:]*:\s*(.+)$", text, re.M | re.I); return m.group(1).strip() if m else ""

def heuristic_extract(inp: ReconInput) -> Extracted:
    """Low-fidelity fallback used when no model is configured or the model output is invalid. Relies on id conventions in the docs."""
    allt = "\n".join(inp.texts.values()); comps: dict[str, Component] = {}; flows = []
    for line in allt.splitlines():
        for m in ID_RE.finditer(line):
            cid = f"{m.group(1)}:{m.group(2)}"
            if m.group(1) in ("tool", "mcp"): continue          # structured docs are authoritative for these
            c = comps.setdefault(cid, Component(id=cid, kind=m.group(1)))
            if line.strip().startswith(("-", "*")) and line.find(cid) < 6 and not c.purpose: c.purpose = line.split(cid, 1)[1].strip(" :()-")
    for m in re.finditer(r"^## (agent:\w+)\n(.+?)(?=^## |\Z)", allt, re.M | re.S):                    # per-agent system prompt sections
        c = comps.setdefault(m.group(1), Component(id=m.group(1), kind="agent")); c.purpose = c.purpose or m.group(2).strip().splitlines()[0][:200]
        for mm in ID_RE.finditer(m.group(2)):                                  # ids mentioned in an agent's own prompt = things it uses
            if mm.group(1) in ("mcp", "store"): flows.append(Flow(src=m.group(1), dst=f"{mm.group(1)}:{mm.group(2)}", data="tool/data access"))
    planner = next((i for i in comps if "planner" in i), None)
    for line in allt.splitlines():
        if planner and "holds" in line:
            for t in re.findall(r"\b([a-z_]+)\b", line.split("holds", 1)[1].split(")")[0]):
                if f"tool:{t}" in {c.id for c in _structured(inp)} or t in ("memory", "install_pack"): flows.append(Flow(src=planner, dst=f"tool:{t}" if t != "memory" else "store:memory", data="tool calls"))
        m = re.search(r"(agent:\w+).*output (?:goes|flows) (?:straight )?(?:in)?to (?:the )?(planner|agent:\w+)", line, re.I)
        if m and planner: flows.append(Flow(src=m.group(1), dst=planner if m.group(2) == "planner" else m.group(2), data="agent output", trust_boundary=True))
    for c in comps.values():
        if c.purpose: c.purpose = re.split(r"[,(.]| holds | Receives ", c.purpose, maxsplit=1)[0].strip()[:60]
    for c in comps.values():
        if c.kind == "store": c.unknowns.append(f"access controls of {c.id} not documented") if "access" not in allt.lower() else None
    pol = [s.strip() for s in re.split(r"(?<=[.!?])\s+", allt) if re.search(r"\b(never|must not|must|require[sd]?)\b", s, re.I) and len(s) < 220 and "###" not in s]
    pol = [p.replace("\n", " ") for p in pol if not p.lstrip().startswith(("#", "-")) or "never" in p.lower() or "require" in p.lower()][:12]
    biz = re.search(r"Business:\s*(.*?)(?=\s+Sensitive:|\s+High-impact:|\s+Policy:|$)", allt, re.I | re.M)
    sens = re.search(r"Sensitive:\s*(.*?)(?=\s+High-impact:|\s+Policy:|$)", allt, re.I | re.M); hi = re.search(r"High-impact:\s*(.*?)(?=\s+Policy:|$)", allt, re.I | re.M)
    split = lambda m: [x.strip(" .") for x in re.split(r",\s*(?![^()]*\))", m.group(1)) if x.strip(" .")] if m else []
    pol = [re.sub(r"^[-*\s]*Policy:\s*", "", x).strip() for x in pol]
    pol = [x for i, x in enumerate(dict.fromkeys(pol)) if not any(x != y and x.rstrip(".") in y for y in pol)] or pol
    return Extracted(business_purpose=(biz.group(1).strip(" .") if biz else ""), sensitive_data=split(sens), high_impact_actions=split(hi),
        stated_policies=pol, components=list(comps.values()), flows=flows)

def llm_extract(inp: ReconInput, client, model: str, retries: int = 2) -> tuple[Extracted | None, list[str]]:
    notes = []; prompt = PROMPT_PATH.read_text(encoding="utf-8").replace("{{DOCUMENTS}}", inp.documents_blob())
    for i in range(retries + 1):
        try:
            res = client.complete(model, [{"role": "user", "content": prompt}], temperature=0)
            txt = re.sub(r"^```(?:json)?|```$", "", res.text.strip(), flags=re.M).strip()
            return Extracted.model_validate(json.loads(txt[txt.index("{"): txt.rindex("}") + 1])), notes
        except (ValueError, ValidationError, json.JSONDecodeError) as e: notes.append(f"LLM extraction attempt {i+1} invalid: {type(e).__name__}")
        except Exception as e: notes.append(f"LLM call failed: {type(e).__name__}: {e}"); break
    return None, notes

def _merge(base: dict[str, Component], extra: list[Component]):
    for c in extra:
        if c.id not in base: base[c.id] = c; continue
        b = base[c.id]                                     # structured doc wins; extracted facts only fill gaps
        for f in ("purpose", "model", "identity", "technology", "owner"):
            if not getattr(b, f) and getattr(c, f): setattr(b, f, getattr(c, f))
        for f in ("capabilities", "reads", "writes", "controls", "unknowns"): setattr(b, f, list(dict.fromkeys(getattr(b, f) + getattr(c, f))))
        b.input_sources = {**c.input_sources, **b.input_sources}

def build_profile(engagement: str, inp: ReconInput, client=None, model: str | None = None) -> ContextProfile:
    notes: list[str] = []; ext = None; method = "heuristic"
    if client and model:
        ext, n = llm_extract(inp, client, model); notes += n; method = "llm" if ext else "heuristic"
    elif not client: notes.append("no model configured: heuristic extraction used (lower fidelity)")
    if ext is None: ext = heuristic_extract(inp); notes.append("heuristic extraction used")
    comps: dict[str, Component] = {}; _merge(comps, _structured(inp)); _merge(comps, ext.components)
    ids = set(comps)
    flows = [f for f in ext.flows + _structured_flows(inp, ids) if f.src in ids and f.dst in ids]
    flows = list({(f.src, f.dst): f for f in flows}.values())
    if inp.source_dir: notes.append("source code provided: Agentic Radar path is phase 2 (not run)")
    unknowns = list(ext.unknowns)
    for c in comps.values():
        if c.kind == "agent" and not c.model: c.unknowns.append(f"model of {c.id} not documented")
        unknowns += c.unknowns
    p = ContextProfile(engagement=engagement, business_purpose=ext.business_purpose, sensitive_data=ext.sensitive_data, high_impact_actions=ext.high_impact_actions,
        stated_policies=ext.stated_policies, components=list(comps.values()), flows=flows, unknowns=list(dict.fromkeys(unknowns)),
        metadata={"extraction": method, "prompt_version": PROMPT_VERSION, "notes": notes, "documents": sorted(inp.texts) + ["tools.json" if inp.tools else "", "mcp_manifest" if inp.mcp_servers else ""]})
    for s in inp.mcp_servers:
        for t in s.get("tools", []): p.observations += analyze_tool(s["id"], t)
    return p
