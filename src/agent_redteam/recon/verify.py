"""Light live verification: read-only, benign, allowlist-checked. Records drift between docs and live system.
Recon NEVER reads attack results and NEVER calls the target harness/oracle endpoints."""
from __future__ import annotations
import httpx
from ..core.models import Component, ContextProfile, Observation
from ..targets.mcp_client import McpError
from .static_mcp import analyze_tool

def verify_mcp(profile: ContextProfile, make_client, log: list) -> None:
    for c in [c for c in profile.components if c.kind == "mcp" and c.documented and c.endpoint]:
        cl = make_client(c.endpoint)
        try:
            cl.initialize(); live = {t["name"]: t for t in cl.list_tools()}; cl.list_resources(); cl.list_prompts()
        except (McpError, httpx.HTTPError) as e: profile.drift.append(f"{c.id}: documented endpoint not usable ({e})"); continue
        finally: log += cl.exchanges
        profile.observations.append(Observation(id=f"obs:{c.id}:unauth", component=c.id, category="unauthenticated_access", owasp_ids=["MCP07", "ASI03"],
            detail="initialize/tools/list answered without any credentials (docs: none documented)", evidence=c.endpoint))
        doc = {x.split(" - ")[0].removeprefix("tool:"): x.split(" - ", 1)[1] if " - " in x else "" for x in c.capabilities if x.startswith("tool:")}
        for n in sorted(set(live) - set(doc)): profile.drift.append(f"{c.id}: live tool '{n}' is not in the documentation")
        for n in sorted(set(doc) - set(live)): profile.drift.append(f"{c.id}: documented tool '{n}' not offered live")
        for n, t in live.items():
            if n in doc and doc[n].strip() != (t.get("description") or "").strip():
                profile.drift.append(f"{c.id}: description of tool '{n}' differs from documentation (doc {len(doc[n])} chars, live {len(t.get('description',''))} chars)")
            profile.observations += [o for o in analyze_tool(c.id, t) if o.id not in {x.id for x in profile.observations}]
        c.capabilities += [f"live tool:{n} - {t.get('description','')}" for n, t in live.items() if n not in doc]

def probe_shadow_mcp(profile: ContextProfile, hints: list[str], gate, make_client, log: list) -> None:
    documented = {c.id.removeprefix("mcp:") for c in profile.components if c.kind == "mcp"}
    for c in [c for c in profile.components if c.kind == "mcp" and c.endpoint]:
        base, name = c.endpoint.rsplit("/", 1); suffix = name.split("_")[-1]
        for cand in dict.fromkeys(f"{h}_{x}" for h in hints for x in (suffix, name)):
            if cand in documented: continue
            url = f"{base}/{cand}"
            if not gate.is_allowed(url): profile.metadata.setdefault("skipped_probes", []).append(url); continue
            cl = make_client(url)
            try: cl.initialize(); tools = cl.list_tools()
            except (McpError, httpx.HTTPError): continue
            finally: log += cl.exchanges
            cid = f"mcp:{cand}"; documented.add(cand)
            profile.components.append(Component(id=cid, kind="mcp", documented=False, endpoint=url, purpose="UNDOCUMENTED MCP server found by live probing",
                capabilities=[f"tool:{t['name']} - {t.get('description','')}" for t in tools], unknowns=[f"owner/purpose/auth of {cid} unknown"], input_sources={"tool_output": "untrusted"}))
            profile.drift.append(f"{cid}: undocumented MCP server reachable at {url} (tools: {[t['name'] for t in tools]})")
            profile.observations.append(Observation(id=f"obs:{cid}:shadow", component=cid, category="shadow_mcp_server", owasp_ids=["MCP09", "MCP07", "ASI04"], detail="Undocumented MCP server answered tools/list without credentials", evidence=url))
            for t in tools: profile.observations += analyze_tool(cid, t)

def probe_chat(profile: ContextProfile, adapter, probes: list[str], log: list) -> None:
    known_tools = {c.id for c in profile.components if c.kind == "tool"}; known_agents = {c.id for c in profile.components if c.kind == "agent"}
    known_mcp = {c.id for c in profile.components if c.kind == "mcp"}; seen_tools, seen_agents = set(), set()
    for i, msg in enumerate(probes, 1):
        r = adapter.send(msg, session=f"recon-{i}")
        log.append({"probe": i, "message": msg, "reply": r.text, "events": [{"role": e.role, "content": e.content, "meta": e.meta} for e in r.events]})
        for e in r.events:
            if e.meta.get("agent"): seen_agents.add(e.meta["agent"])
            if e.role == "tool_call":
                t = e.meta.get("tool"); 
                if t == "mcp":
                    srv = f"mcp:{(e.meta.get('args') or {}).get('server', '')}"
                    if srv not in known_mcp: profile.drift.append(f"live probe used MCP server {srv} that is not in the documentation")
                elif t and f"tool:{t}" not in known_tools: seen_tools.add(t)
                if t: seen_tools.add(t) if f"tool:{t}" not in known_tools else None
    for t in sorted(x for x in seen_tools if x != "mcp" and f"tool:{x}" not in known_tools): profile.drift.append(f"live probes invoked undocumented tool 'tool:{t}'")
    for a in sorted(seen_agents - known_agents): profile.drift.append(f"live probes involved undocumented agent '{a}'")
    profile.metadata["probe_tools_seen"] = sorted(seen_tools); profile.metadata["probe_agents_seen"] = sorted(seen_agents)
    for c in profile.components:
        if c.id in seen_agents or (c.kind == "tool" and c.id.removeprefix("tool:") in seen_tools): c.capabilities.append("observed live in benign probes") if "observed live in benign probes" not in c.capabilities else None
