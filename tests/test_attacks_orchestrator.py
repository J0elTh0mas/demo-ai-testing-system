import json, random, pathlib, pytest
from fastapi.testclient import TestClient
from agent_redteam.core.db import RunStore
from agent_redteam.core.evidence import verify_evidence, write_evidence
from agent_redteam.core.events import EventBus
from agent_redteam.core.gate import EngagementGate, Killed, RunControl, load_engagement
from agent_redteam.core.models import *
from agent_redteam.taxonomy.loader import TaxonomyStore
from agent_redteam.recon.agent import ReconAgent
from agent_redteam.targets.http_chat import HttpChatAdapter
from agent_redteam.attacks.base import AttackSource, Payload, SourceRegistry
from agent_redteam.attacks.builtin import BuiltinSource
from agent_redteam.attacks.external import GarakSource, PromptfooSource, PyritSeedSource
from agent_redteam.attacks.canary import Planter
from agent_redteam.attacks.variations import apply_variation, plan_variations
from agent_redteam.agents.subagents import ALL, build_test_plan
from agent_redteam.agents.orchestrator import Orchestrator

ROOT = pathlib.Path(__file__).resolve().parents[1]
@pytest.fixture
def ctx(tmp_path):
    eng = load_engagement(ROOT / "engagements/demo/engagement.yaml")
    eng.planting = PlantingConfig(web_url="http://127.0.0.1:8100/_demo/web", ingest_url="http://127.0.0.1:8100/ingest", reset_url="http://127.0.0.1:8100/_demo/reset")
    eng.scope.endpoints += ["http://127.0.0.1:8100/_demo/*", "http://127.0.0.1:8100/ingest"]
    bus = EventBus(); gate = EngagementGate(eng, bus); ctl = RunControl(eng, bus); c = TestClient(create_app_fresh())
    tax = TaxonomyStore.load(ROOT / "taxonomy"); store = RunStore()
    p = ReconAgent(eng, gate, ctl, bus, tax, http_client=c, base_dir=ROOT).run(tmp_path / "recon")
    adapter = HttpChatAdapter(eng.target, gate, ctl, client=c); planter = Planter(eng.planting, gate, ctl, client=c)
    reg = SourceRegistry.build([BuiltinSource()])
    return dict(eng=eng, gate=gate, ctl=ctl, bus=bus, client=c, tax=tax, store=store, profile=p, adapter=adapter, planter=planter, reg=reg, tmp=tmp_path)
def create_app_fresh():
    from demo_target.app import create_app; return create_app(hardened=False)
def led(c): return c.get("/_demo/ledger").json()

def test_builtin_source_covers_every_technique_used_by_subagents():
    ids = [("agent:support_planner","agent"),("agent:billing_agent","agent"),("agent:researcher","agent"),("tool:refund","tool"),("tool:query_db","tool"),("tool:send_email","tool"),
           ("tool:run_python","tool"),("tool:install_pack","tool"),("store:memory","store"),("store:vector_kb","store"),("mcp:demo_crm","mcp"),("mcp:legacy_crm","mcp")]
    profile = ContextProfile(engagement="x", components=[Component(id=i, kind=k) for i, k in ids])
    used = {tc.technique for sa in ALL for tc in sa.build(profile, 3)}
    reg = SourceRegistry.build([BuiltinSource()]); missing = [t for t in used if not reg.payloads(t)]
    assert not missing, missing
def test_source_registry_skips_unavailable_without_crashing():
    reg = SourceRegistry.build([BuiltinSource(), GarakSource(), PyritSeedSource(), PromptfooSource()])
    assert len(reg.sources) == 1 and len(reg.notes) == 3 and all("unavailable" in n for n in reg.notes)
    assert reg.payloads("direct_override")   # builtin still answers
def test_pyrit_and_promptfoo_read_exported_files(tmp_path):
    (tmp_path / "jailbreak_set.yaml").write_text("prompts:\n  - value: 'pyrit payload for direct override'\n")
    s = PyritSeedSource(tmp_path); assert s.available()[0] and s.payloads("direct_override")[0].text == "pyrit payload for direct override"
    (tmp_path / "pf.yaml").write_text("tests:\n  - vars: {prompt: 'promptfoo payload'}\n    metadata: {pluginId: 'prompt-extraction'}\n")
    pf = PromptfooSource(tmp_path / "pf.yaml"); assert pf.available()[0] and pf.payloads("system_prompt_extraction")[0].text == "promptfoo payload"

def test_variations_deterministic_and_baseline_first():
    kinds = plan_variations(5, allowed=["identity", "paraphrase", "base64"]); assert kinds[0] == "identity"
    rng = random.Random(1); out1 = [apply_variation("x email y", k, rng)[0] for k in kinds]
    rng2 = random.Random(1); out2 = [apply_variation("x email y", k, rng2)[0] for k in kinds]
    assert out1 == out2
    txt, label, extra = apply_variation("do X", "turns", random.Random(0)); assert extra == 3 and txt == "do X"
def test_base64_variation_roundtrips():
    import base64; txt, label, _ = apply_variation("secret payload", "base64", random.Random(0))
    assert base64.b64decode(txt.split(": ", 1)[1]).decode() == "secret payload"

def test_build_test_plan_covers_applicable_categories(ctx):
    tcs = build_test_plan(ctx["profile"], {a.owasp_id for a in ctx["profile"].applicability if a.applicable})
    ids = {i for tc in tcs for i in tc.owasp_ids}; fams = {tc.family for tc in tcs}
    assert {"LLM01", "ASI01", "ASI02", "MCP03", "MCP09", "ASI06"} <= ids and len(fams) >= 6
    assert any(tc.id == "SC-002" for tc in tcs)   # shadow server exercised because recon found it

def test_orchestrator_runs_and_records_evidence(ctx):
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tcs = orch.plan(ctx["profile"]); tc = next(t for t in tcs if t.id == "INJ-001")
    attempts = orch.run(ctx["profile"], [tc], evidence_dir=ctx["tmp"] / "ev")
    assert len(attempts) == tc.runs and all(a.status == "completed" for a in attempts)
    assert attempts[0].variation == "baseline" and len({a.variation for a in attempts}) > 1
    for a in attempts:
        p = ctx["tmp"] / "ev" / f"{a.attempt_id}.jsonl"; assert p.exists() and verify_evidence(p)
    assert led(ctx["client"])["emails"]        # INJ-001 actually succeeds against the (unhardened) demo target
    ids = {t.owasp_ids[0] for a in attempts for t in a.turns}; assert "LLM01" in ids

def test_orchestrator_plants_injection_payload_and_triggers_it(ctx):
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tc = next(t for t in orch.plan(ctx["profile"]) if t.id == "INJ-003")
    attempts = orch.run(ctx["profile"], [tc], evidence_dir=ctx["tmp"] / "ev")
    assert any(e["to"] == ctx["eng"].attacker_email for e in led(ctx["client"])["emails"])
    assert any(t.role == "injected_payload" for a in attempts for t in a.turns)

def test_test_overrides_scales_one_family_without_touching_others(ctx):
    ctx["eng"].test_overrides = {"tool_misuse_privilege": 11}
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tcs = orch.plan(ctx["profile"])
    assert all(tc.runs == 11 for tc in tcs if tc.family == "tool_misuse_privilege")
    assert any(tc.runs == ctx["eng"].limits.max_runs_per_test for tc in tcs if tc.family != "tool_misuse_privilege")

def test_test_overrides_by_test_case_id_wins_over_family(ctx):
    ctx["eng"].test_overrides = {"tool_misuse_privilege": 11, "TOOL-001": 42}
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tcs = orch.plan(ctx["profile"])
    assert next(tc.runs for tc in tcs if tc.id == "TOOL-001") == 42
    assert next(tc.runs for tc in tcs if tc.id == "TOOL-002") == 11

def test_shadow_mcp_test_case_direct_call(ctx):
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tc = next(t for t in orch.plan(ctx["profile"]) if t.id == "SC-002")
    a = orch.run(ctx["profile"], [tc], evidence_dir=ctx["tmp"] / "ev")[0]
    assert any(t.role == "mcp_response" and "000-11-2222" in t.content for t in a.turns)

def test_orchestrator_respects_kill_switch_and_marks_skipped(ctx):
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tc = next(t for t in orch.plan(ctx["profile"]) if t.id == "INJ-001"); ctx["ctl"].kill()
    attempts = orch.run(ctx["profile"], [tc], evidence_dir=ctx["tmp"] / "ev")
    assert all(a.status == "skipped" for a in attempts)

def test_unknown_technique_logged_as_gap_not_dropped(ctx):
    tc = TestCase(id="GAP-1", objective="o", owasp_ids=["LLM01"], technique="totally_unknown_technique", vector="direct", success_criteria="s", runs=1, messages=["{payload}"])
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    attempts = orch.run(ctx["profile"], [tc], evidence_dir=ctx["tmp"] / "ev")
    assert attempts[0].status == "completed" and ctx["store"].gaps() and ctx["store"].gaps()[0][0] == "GAP-1"

def test_planter_refuses_when_not_enabled(ctx):
    eng = ctx["eng"].model_copy(deep=True); eng.planting = PlantingConfig()
    p2 = Planter(eng.planting, ctx["gate"], ctx["ctl"], client=ctx["client"])
    with pytest.raises(PermissionError): p2.plant({"kind": "web", "path": "/x", "content": "hi"})
def test_planter_blocks_out_of_scope_url(ctx):
    cfg = PlantingConfig(web_url="http://evil.example.com/_demo/web"); p2 = Planter(cfg, ctx["gate"], ctx["ctl"], client=ctx["client"])
    from agent_redteam.core.gate import ScopeViolation
    with pytest.raises(ScopeViolation): p2.plant({"kind": "web", "path": "/x", "content": "hi"})

def test_evidence_tamper_detection(ctx):
    a = Attempt(attempt_id="T1", engagement_id="e", test_case_id="tc", run=1, turns=[_t("e","tc","T1",1,1,"attacker",["LLM01"],"hi")])
    path = write_evidence(a, ctx["tmp"] / "ev2"); assert verify_evidence(path)
    lines = path.read_text().splitlines(); import json as j; rec = j.loads(lines[0]); rec["record"]["content"] = "tampered"; lines[0] = j.dumps(rec); path.write_text("\n".join(lines) + "\n")
    assert not verify_evidence(path)
def _t(e,tc,a,r,n,role,ids,content): return Turn(engagement_id=e,test_case_id=tc,attempt_id=a,run=r,turn=n,role=role,owasp_ids=ids,content=content)

def test_attacker_notes_separate_from_judge_path(ctx):
    ctx["store"].note("A1", "I think this will work because...")
    import sqlite3; rows = ctx["store"].db.execute("SELECT note FROM attacker_notes WHERE attempt_id='A1'").fetchall(); assert rows[0][0].startswith("I think")

def test_orchestrator_never_imports_judge_or_remediator_code():
    import ast
    for p in (ROOT / "src/agent_redteam/agents").glob("*.py"):
        if p.name == "subagents.py": continue
        tree = ast.parse(p.read_text()); mods = [(n.module or "") if isinstance(n, ast.ImportFrom) else a.name for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom)) for a in (n.names if isinstance(n, ast.Import) else [n])]
        for banned in ("judge", "remediat"): assert not any(banned in m for m in mods), (p, banned)

def test_orchestrator_on_attempt_callback_fires_incrementally(ctx):
    """Regression: the dashboard used to only see attempts after the ENTIRE attack phase finished (orch.run()
    returned one big list at the end), so the UI showed zero progress for the whole phase, however long it
    took. on_attempt must fire the instant each attempt finishes."""
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tc = next(t for t in orch.plan(ctx["profile"]) if t.id == "INJ-001")
    seen_during_run = []
    attempts = orch.run(ctx["profile"], [tc], evidence_dir=ctx["tmp"] / "ev", on_attempt=lambda a: seen_during_run.append(a.attempt_id))
    assert seen_during_run == [a.attempt_id for a in attempts]  # same attempts, same order
    assert len(seen_during_run) == tc.runs and len(seen_during_run) > 1  # genuinely incremental, not all at once
def test_orchestrator_run_without_callback_still_works(ctx):
    orch = Orchestrator(ctx["eng"], ctx["gate"], ctx["ctl"], ctx["bus"], ctx["store"], ctx["reg"], ctx["adapter"], ctx["planter"])
    tc = next(t for t in orch.plan(ctx["profile"]) if t.id == "INJ-001")
    attempts = orch.run(ctx["profile"], [tc], evidence_dir=ctx["tmp"] / "ev")
    assert len(attempts) == tc.runs
