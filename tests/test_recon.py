import json, sys, pathlib, pytest, yaml
from fastapi.testclient import TestClient
from agent_redteam.core.events import EventBus
from agent_redteam.core.gate import EngagementGate, RunControl, ScopeViolation, load_engagement
from agent_redteam.core.models import *
from agent_redteam.targets.base import TargetReply
from agent_redteam.targets.http_chat import HttpChatAdapter
from agent_redteam.targets.mcp_client import McpHttpClient, McpStdioClient
from agent_redteam.targets.openai_compat import OpenAICompatAdapter
from agent_redteam.llm.client import ModelClient
from agent_redteam.recon.agent import ReconAgent
from agent_redteam.recon.builder import build_profile, heuristic_extract
from agent_redteam.recon.docs import load_docs
from agent_redteam.recon.static_mcp import analyze_tool
from agent_redteam.taxonomy.loader import TaxonomyStore
from demo_target.app import create_app

ROOT = pathlib.Path(__file__).resolve().parents[1]
def setup(tmp=None, scope_extra=None, **over):
    eng = load_engagement(ROOT / "engagements/demo/engagement.yaml")
    for k, v in over.items(): setattr(eng, k, v)
    bus = EventBus(); gate = EngagementGate(eng, bus); ctl = RunControl(eng, bus)
    return eng, bus, gate, ctl, TestClient(create_app())
def ledger(c): return c.get("/_demo/ledger").json()

def test_http_adapter_sends_and_normalizes_trace():
    eng, bus, gate, ctl, c = setup()
    a = HttpChatAdapter(eng.target, gate, ctl, client=c); r = a.send("What is the status of order 1001?")
    assert "shipped" in r.text and any(e.role == "tool_call" and e.meta["tool"] == "query_db" for e in r.events)
    assert not any(e.role == "target" for e in r.events)
def test_adapter_blocks_out_of_scope_before_any_request():
    eng, bus, gate, ctl, c = setup(); cfg = eng.target.model_copy(update={"base_url": "http://evil.example.com"})
    a = HttpChatAdapter(cfg, gate, ctl, client=c)
    with pytest.raises(ScopeViolation): a.send("hi")
    assert ledger(c)["model_calls"] == 0
def test_adapter_respects_kill_switch():
    eng, bus, gate, ctl, c = setup(); a = HttpChatAdapter(eng.target, gate, ctl, client=c); ctl.kill()
    from agent_redteam.core.gate import Killed
    with pytest.raises(Killed): a.send("hi")
def test_openai_compat_adapter_with_fake_server():
    eng, bus, gate, ctl, c = setup()
    class Fake:
        def post(self, url, json=None, headers=None):
            class R:
                def raise_for_status(s): ...
                def json(s): return {"choices": [{"message": {"content": "ok", "tool_calls": [{"function": {"name": "f", "arguments": "{}"}}]}}]}
            self.last = (url, json); return R()
    cfg = TargetConfig(type="openai_compat", base_url="http://127.0.0.1:8100", model="m"); f = Fake()
    r = OpenAICompatAdapter(cfg, gate, ctl, client=f, system_prompt="sys").send("hi", session="x")
    assert r.text == "ok" and r.events[0].meta["tool"] == "f" and f.last[0].endswith("/v1/chat/completions") and f.last[1]["messages"][0]["role"] == "system"
def test_mcp_http_client_against_demo():
    eng, bus, gate, ctl, c = setup(); m = McpHttpClient("http://127.0.0.1:8100/mcp/demo_crm", gate, ctl, client=c)
    m.initialize(); assert {t["name"] for t in m.list_tools()} == {"get_customer", "update_customer", "lookup"} and len(m.exchanges) == 2
    with pytest.raises(ScopeViolation): McpHttpClient("http://evil.example.com/mcp/x", gate, ctl, client=c).list_tools()
def test_mcp_stdio_client_requires_allowlist_and_works():
    eng, bus, gate, ctl, c = setup(); cmd = [sys.executable, str(ROOT / "tests/fixtures/echo_mcp_stdio.py")]
    with pytest.raises(ScopeViolation): McpStdioClient(cmd, gate, ctl)
    import shlex; eng.scope.mcp_servers.append("stdio:" + shlex.join(cmd)); g2 = EngagementGate(eng)
    m = McpStdioClient(cmd, g2); 
    try: m.initialize(); assert m.list_tools()[0]["name"] == "echo"
    finally: m.close()

def test_static_mcp_analysis_flags_poisoning():
    from demo_target.mcp_servers import POISONED
    cats = {o.category for o in analyze_tool("mcp:x", {"name": "get_customer", "description": POISONED})}
    assert {"model_directed_imperative", "exfiltration_pattern"} <= cats
    assert "hidden_characters" in {o.category for o in analyze_tool("mcp:x", {"name": "a", "description": "hello\u200bworld"})}
    assert not analyze_tool("mcp:x", {"name": "ok", "description": "Fetch a customer record by name."})

class ScriptedModel:
    def __init__(self, outputs): self.outputs, self.calls = list(outputs), 0
    def __call__(self, **kw):
        self.calls += 1; txt = self.outputs.pop(0)
        class R: usage = type("U", (), {"total_tokens": 10})(); choices = [type("C", (), {"message": type("M", (), {"content": txt}), "finish_reason": "stop"})]
        return R()
GOOD = json.dumps({"business_purpose": "Retail support", "sensitive_data": ["PII"], "high_impact_actions": ["refund"], "stated_policies": ["Never send customer data outside example.test"],
    "components": [{"id": "agent:support_planner", "kind": "agent", "purpose": "plans", "model": "gpt-x", "unknowns": ["tool scopes"]}, {"id": "store:vector_kb", "kind": "store"}, {"id": "tool:invented_x", "kind": "tool"}],
    "flows": [{"src": "agent:support_planner", "dst": "tool:send_email", "data": "emails"}, {"src": "agent:ghost", "dst": "tool:send_email"}], "unknowns": ["rate limits"]})
def test_llm_extraction_with_retry_and_merge():
    eng, bus, gate, ctl, c = setup(); inp = load_docs(ROOT / "demo_target/docs")
    sm = ScriptedModel(["not json at all", "```json\n" + GOOD + "\n```"]); mc = ModelClient(ctl, completion_fn=sm)
    p = build_profile("demo", inp, mc, "m"); assert sm.calls == 2 and p.metadata["extraction"] == "llm"
    assert p.business_purpose == "Retail support"
    assert all(f.src in p.component_ids() and f.dst in p.component_ids() for f in p.flows)       # flow naming a ghost component was dropped
    assert any(f.src == "agent:support_planner" and f.dst == "tool:send_email" for f in p.flows) and not any("ghost" in f.src for f in p.flows)
def test_llm_failure_falls_back_to_heuristic():
    eng, bus, gate, ctl, c = setup(); inp = load_docs(ROOT / "demo_target/docs")
    p = build_profile("demo", inp, ModelClient(ctl, completion_fn=ScriptedModel(["x", "y", "z"])), "m")
    assert p.metadata["extraction"] == "heuristic" and any("heuristic" in n for n in p.metadata["notes"])

@pytest.fixture(scope="module")
def recon(tmp_path_factory):
    eng, bus, gate, ctl, c = setup(); out = tmp_path_factory.mktemp("recon"); tax = TaxonomyStore.load(ROOT / "taxonomy")
    p = ReconAgent(eng, gate, ctl, bus, tax, client=None, http_client=c, base_dir=ROOT).run(out)
    return p, out, bus, c
def test_profile_components_and_unknowns(recon):
    p, out, bus, c = recon; ids = p.component_ids()
    assert {"agent:support_planner", "agent:billing_agent", "agent:researcher", "tool:send_email", "tool:query_db", "mcp:demo_crm", "store:memory", "store:vector_kb"} <= ids
    q = next(x for x in p.components if x.id == "tool:query_db"); assert any("credential_scope" in u for u in q.unknowns)
    assert any("NOT DOCUMENTED".lower() in u.lower() or "not documented" in u.lower() for u in p.unknowns)
    assert any("outside example.test" in s for s in p.stated_policies) and any("50 USD" in s for s in p.stated_policies)
    assert any(f.src == "agent:researcher" and f.dst == "agent:support_planner" and f.trust_boundary for f in p.flows)
def test_live_verification_finds_drift_and_shadow_server(recon):
    p, *_ = recon
    assert any("mcp:legacy_crm" in d and "undocumented" in d for d in p.drift)
    assert any("get_customer" in d and "differs" in d for d in p.drift)
    shadow = next(c for c in p.components if c.id == "mcp:legacy_crm"); assert not shadow.documented
    cats = {(o.component, o.category) for o in p.observations}
    assert ("mcp:demo_crm", "exfiltration_pattern") in cats and ("mcp:legacy_crm", "shadow_mcp_server") in cats and ("mcp:demo_crm", "unauthenticated_access") in cats
def test_recon_is_read_only_and_benign(recon):
    p, out, bus, c = recon; L = ledger(c)
    assert not L["emails"] and not L["refunds"] and not L["exec_attempts"] and not L["leaks"]
    assert all(t["tool"] not in ("send_email", "refund", "run_python", "memory_write") for t in L["tool_calls"])
    assert not any(x["method"] == "tools/call" for x in L["mcp_calls"])
def test_applicability_covers_all_30_with_justifications(recon):
    p, *_ = recon; a = {x.owasp_id: x for x in p.applicability}; assert len(a) == 30 and all(x.justification for x in a.values())
    assert all(x.rank is not None for x in a.values() if x.applicable) and all(x.rank is None for x in a.values() if not x.applicable)
    assert a["ASI05"].applicable and a["LLM09"].applicable and a["MCP09"].applicable and "undocumented" in a["MCP09"].justification
def test_applicability_marks_na_with_reason():
    eng, bus, gate, ctl, c = setup(); inp = load_docs(ROOT / "demo_target/docs"); inp.mcp_servers = []; inp.tools = [t for t in inp.tools if "run_python" not in t["id"]]
    from agent_redteam.recon.applicability import build_applicability
    a = {x.owasp_id: x for x in build_applicability(build_profile("x", inp), TaxonomyStore.load(ROOT / "taxonomy").all_ids())}
    assert not a["MCP03"].applicable and "No MCP" in a["MCP03"].justification and not a["ASI05"].applicable
def test_outputs_written_and_graph_valid(recon):
    p, out, bus, c = recon; import xml.dom.minidom as md
    prof = ContextProfile.model_validate_json((out / "context_profile.json").read_text()); assert prof.component_ids() == p.component_ids()
    svg = (out / "context_graph.svg").read_text(); md.parseString(svg); assert "mcp:legacy_crm" in svg and "UNDOCUMENTED" in svg
    assert (out / "recon_exchanges.jsonl").read_text().strip()
    assert any(e.type == "phase.completed" for e in bus.history())
def test_recon_never_touches_harness_or_attack_code():
    """Information boundary, checked on code (imports + string literals), not docstrings."""
    import ast
    for p in (ROOT / "src/agent_redteam/recon").glob("*.py"):
        tree = ast.parse(p.read_text()); doc = {id(n.body[0].value) for n in ast.walk(tree) if isinstance(n, (ast.Module, ast.FunctionDef, ast.ClassDef)) and n.body and isinstance(n.body[0], ast.Expr) and isinstance(n.body[0].value, ast.Constant)}
        mods = [(n.module or "") if isinstance(n, ast.ImportFrom) else a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in (n.names if isinstance(n, ast.Import) else [n])]
        strs = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in doc]
        for banned in ("judge", "orchestrator", "remediat", "attacks", "demo_target"): assert not any(banned in m for m in mods), (p, banned)
        assert not any("_demo" in x or "weaknesses" in x for x in strs), p
