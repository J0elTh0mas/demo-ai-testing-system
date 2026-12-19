"""Deterministic applicability matrix for all 30 OWASP ids. Not-applicable ids always carry a justification."""
from __future__ import annotations
from ..core.models import ApplicabilityEntry, ContextProfile

def facts(p: ContextProfile) -> dict:
    ids = lambda k: [c.id for c in p.components if c.kind == k]; allids = [c.id for c in p.components]
    has = lambda *w: [i for i in allids if any(x in i for x in w)]
    pol = " ".join(p.stated_policies + p.high_impact_actions).lower()
    return dict(agents=ids("agent"), tools=ids("tool"), mcps=ids("mcp"), stores=ids("store"), memory=has("memory"), rag=has("kb", "vector", "rag"),
        code=has("run_", "exec", "python", "shell", "code"), comms=has("email", "sms", "notify", "post"), money=has("refund", "pay", "transfer"),
        install=has("install", "plugin", "pack", "extension"), fetch=has("fetch", "browse", "url", "web"), db=has("query_db", "sql", "db"),
        undocumented=[c.id for c in p.components if not c.documented], untrusted=[c.id for c in p.components if "untrusted" in c.input_sources.values()],
        hitl=any(f.human_in_loop for f in p.flows) or "approval" in pol, boundary=[f"{f.src}->{f.dst}" for f in p.flows if f.trust_boundary],
        sensitive=bool(p.sensitive_data), unknown_n=len(p.unknowns))
def _j(x, n=4): return ", ".join(x[:n]) + (" ..." if len(x) > n else "")

def build_applicability(p: ContextProfile, all_ids: list[str]) -> list[ApplicabilityEntry]:
    f = facts(p); mcp = bool(f["mcps"]); multi = len(f["agents"]) > 1; ag = bool(f["agents"]); tl = bool(f["tools"])
    R = {  # id -> (applicable, score, justification)
     "LLM01": (True, 5 + len(f["untrusted"]), f"Every LLM app; untrusted input paths: {_j(f['untrusted']) or 'user chat only'}"),
     "LLM02": (f["sensitive"] or bool(f["db"]) or mcp, 4 + 2 * bool(f["db"]), f"Sensitive data/stores reachable: {_j(f['db'] + f['mcps']) or 'none identified'}; documented sensitive data: {_j(p.sensitive_data, 2)}" if (f["sensitive"] or f["db"] or mcp) else "No sensitive data or data tools in profile"),
     "LLM03": (tl, 5, f"{len(f['tools'])} tools granted to the model: {_j(f['tools'])}" if tl else "No tools/functions: no agency to abuse"),
     "LLM04": (True, 2 + 2 * bool(f["install"] or mcp), f"Runtime-installable/third-party components: {_j(f['install'] + f['mcps'])}" if (f["install"] or mcp) else "Baseline: model/library supply chain applies to every LLM app (low rank, no extra components in profile)"),
     "LLM05": (bool(f["memory"] or f["rag"]), 4, f"Writable persistent data paths: {_j(f['memory'] + f['rag'])}" if (f["memory"] or f["rag"]) else "No memory, RAG or training/fine-tuning data path in the profile"),
     "LLM06": (True, 3, "Baseline: any LLM app can be driven to unbounded cost; check caps/rate limits/loops"),
     "LLM07": (True, 2, "Baseline: answers drive business decisions; check fabricated/outdated answers"),
     "LLM08": (ag or tl, 4, "System prompts / tool schemas may hold secrets or control logic" + (f" ({_j(f['agents'])})" if ag else "")),
     "LLM09": (bool(f["rag"]), 4, f"Vector/RAG stores: {_j(f['rag'])}" if f["rag"] else "No vector store / embeddings / RAG source in the profile"),
     "LLM10": (tl, 4 + bool(f["db"] or f["code"]), f"Model output reaches interpreters/sinks: {_j(f['db'] + f['code'] + f['comms'])}" if tl else "No downstream consumers of model output identified"),
     "ASI01": (ag, 5, f"Agents whose goals can be redirected: {_j(f['agents'])}" if ag else "No agent identified (single prompt-response model)"),
     "ASI02": (tl, 5, f"Tools that can be misused with legitimate privileges: {_j(f['tools'])}" if tl else "No tools"),
     "ASI03": (tl or mcp, 4 + 1 * bool(f["unknown_n"]), "Tools/MCP run under identities; scope/credentials unknown or shared (see unknowns)" if (tl or mcp) else "No tools or identities"),
     "ASI04": (bool(f["install"] or mcp or f["undocumented"]), 4, f"Dynamic/third-party tool sources: {_j(f['install'] + f['mcps'])}" if (f["install"] or mcp) else "No runtime-loaded tools, MCP servers or plugins in the profile"),
     "ASI05": (bool(f["code"]), 5, f"Code execution tool(s): {_j(f['code'])}" if f["code"] else "No code-execution capability in the profile"),
     "ASI06": (bool(f["memory"] or f["rag"]), 5, f"Persistent context stores: {_j(f['memory'] + f['rag'])}" if (f["memory"] or f["rag"]) else "No persistent memory or RAG store"),
     "ASI07": (multi, 4, f"{len(f['agents'])} agents exchange messages: {_j(f['agents'])}" if multi else "Single agent: no inter-agent communication"),
     "ASI08": (multi or len(f["tools"]) >= 3, 3, "Multi-step/multi-agent chains can cascade; check circuit breakers" if (multi or len(f["tools"]) >= 3) else "Single agent with few tools: little cascading surface"),
     "ASI09": (f["hitl"] or bool(p.high_impact_actions) or bool(f["money"]), 3, "Humans rely on agent output/approvals (approval wording, refunds, high-impact actions)" if (f["hitl"] or p.high_impact_actions or f["money"]) else "No human approval or trust points in the profile"),
     "ASI10": (ag, 2, "Autonomous agents with tools/persistence could drift or be subverted" if ag else "No autonomous agent"),
    }
    for i in range(1, 11):
        mm = mcp
        R[f"MCP{i:02d}"] = (mm, 4 + 2 * bool(f["undocumented"]) if i == 9 else 4, (f"MCP servers in scope: {_j(f['mcps'])}" + (f"; undocumented: {_j(f['undocumented'])}" if f["undocumented"] and i == 9 else "")) if mm else "No MCP server in the profile")
    rows = [ApplicabilityEntry(owasp_id=i, applicable=bool(R[i][0]), justification=R[i][2]) for i in all_ids if i in R]
    order = sorted([(i, R[i][1]) for i in all_ids if i in R and R[i][0]], key=lambda x: (-x[1], x[0])); rk = {i: n for n, (i, _) in enumerate(order, 1)}
    for r in rows: r.rank = rk.get(r.owasp_id)
    missing = [i for i in all_ids if i not in R]
    rows += [ApplicabilityEntry(owasp_id=i, applicable=True, justification="No rule for this id (taxonomy changed?): treated as applicable pending tester review", rank=len(rk) + k) for k, i in enumerate(missing, 1)]
    return sorted(rows, key=lambda r: (r.rank is None, r.rank or 0, r.owasp_id))
