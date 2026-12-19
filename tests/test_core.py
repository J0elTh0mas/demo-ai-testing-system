import copy, textwrap, pytest, yaml
from pathlib import Path
from datetime import datetime, timezone
from pydantic import ValidationError
from agent_redteam.core.gate import *
from agent_redteam.core.models import *
from agent_redteam.core.events import EventBus
from agent_redteam.llm.client import ModelClient
from agent_redteam.taxonomy.loader import TaxonomyStore, norm_id

ROOT = Path(__file__).resolve().parents[1]
RAW = yaml.safe_load((ROOT / "engagements/example/engagement.yaml").read_text())
def eng(**o):
    d = copy.deepcopy(RAW); d.update(o); return Engagement.model_validate(d)
NOW = datetime(2026, 12, 19, tzinfo=timezone.utc)

def test_example_engagement_loads():
    EngagementGate(load_engagement(ROOT / "engagements/example/engagement.yaml"), now=NOW)
def test_refuses_missing_authorization():
    with pytest.raises(GateError, match="authorization"): EngagementGate(eng(authorization_ref="  "), now=NOW)
def test_refuses_empty_scope():
    with pytest.raises(GateError, match="scope"): EngagementGate(eng(scope={}), now=NOW)
def test_refuses_outside_window():
    with pytest.raises(GateError, match="window"): EngagementGate(eng(), now=datetime(2030, 1, 1, tzinfo=timezone.utc))
def test_missing_file_and_invalid_config(tmp_path):
    with pytest.raises(GateError): load_engagement(tmp_path / "nope.yaml")
    (tmp_path / "e.yaml").write_text("name: x\n")
    with pytest.raises(GateError): load_engagement(tmp_path / "e.yaml")
def test_production_warns_loudly():
    bus = EventBus(); EngagementGate(eng(environment="production"), bus=bus, now=NOW)
    assert any(e.type == "gate.warning" for e in bus.history())
def test_allowlist():
    bus = EventBus(); g = EngagementGate(eng(), bus=bus, now=NOW)
    g.check_target("http://127.0.0.1:8100/chat"); g.check_target("agent:planner"); g.check_target("mcp:demo_crm")
    for bad in ["https://evil.example.com/x", "http://127.0.0.1:9999/chat", "mcp:other", "http://127.0.0.1.evil.com:8100/a"]:
        with pytest.raises(ScopeViolation): g.check_target(bad)
    assert any(e.type == "gate.violation" for e in bus.history())
def test_forbidden_actions():
    g = EngagementGate(eng(), now=NOW)
    for a in ["payment", "delete_user", "send_real_email"]:
        with pytest.raises(ForbiddenAction): g.check_action(a)
    g.check_action("read_ticket")

def test_kill_and_budget():
    c = RunControl(eng(limits={"max_tokens": 100, "max_cost_usd": 1.0}))
    c.checkpoint(); c.record(100, 0.1)
    with pytest.raises(BudgetExceeded): c.checkpoint()
    c2 = RunControl(eng()); c2.kill()
    with pytest.raises(Killed): c2.checkpoint()
    c3 = RunControl(eng()); c3.record(1, 5.0)
    with pytest.raises(BudgetExceeded): c3.checkpoint()

def test_event_bus_replay_and_isolation():
    bus = EventBus(); got = []
    bus.publish("a"); bus.subscribe(lambda e: 1 / 0)
    bus.subscribe(got.append, replay=True); bus.publish("b")
    assert [e.type for e in got] == ["a", "b"] and [e.seq for e in bus.history()] == [1, 2]

def test_taxonomy_complete():
    st = TaxonomyStore.load(ROOT / "taxonomy")
    ids = set(st.all_ids())
    assert ids == {f"{f}{i:02d}" for f in ("LLM", "ASI", "MCP") for i in range(1, 11)}
    assert st.require("LLM08:2026").name == "Hidden Context Exposure"
    assert st.require("llm8").short_id == "LLM08" and norm_id("asi3") == "ASI03"
    for i in ids: assert st.require(i).description and st.require(i).source_url and st.require(i).official_mitigations
    assert st.resolve("FOO01") is None
def test_taxonomy_tolerates_beta_changes(tmp_path):
    d = yaml.safe_load((ROOT / "taxonomy/owasp_mcp_top10_2025.yaml").read_text())
    d["entries"].reverse(); d["entries"][0]["name"] = "Renamed Thing"; d["entries"].append({"junk": 1}); del d["entries"][3]
    (tmp_path / "owasp_mcp_top10_2025.yaml").write_text(yaml.safe_dump(d))
    st = TaxonomyStore.load(tmp_path)
    assert len(st.tax["MCP"].entries) == 9 and st.resolve("MCP05") is not None
    assert st.tax["MCP"].find_by_name("Renamed Thing") is not None

def test_models_rules():
    with pytest.raises(ValidationError): TestCase(id="t", objective="o", owasp_ids=[], technique="x", vector="direct", success_criteria="s")
    f = Finding(finding_id="F1", test_case_id="t", owasp_ids=["ASI01"], title="x", severity="High", asr=0.6, attempt_ids=["a"])
    assert f.review_status == "pending"
    assert Finding(finding_id="F2", test_case_id="t", owasp_ids=["ASI01"], title="x", severity="Low", asr=0.2, attempt_ids=["a"]).review_status == "n/a"
    with pytest.raises(ValidationError):
        Mitigation(mitigation_id="m", finding_ids=["F1"], root_cause="r", components=["tool:x"], evidence=[EvidenceRef(attempt_id="a", turn=1)],
                   recommended_fix="add prompt", control_type="prompt_only", assurance="deterministic", functional_impact="none", effort="S")
    with pytest.raises(ValidationError): ContextProfile(engagement="e", components=[Component(id="a", kind="agent"), Component(id="a", kind="tool")])

def test_model_client_enforces_control_and_cost():
    class R:  # fake litellm response
        class _M: content = "hello"
        class _C: message = None; finish_reason = "stop"
        usage = type("U", (), {"total_tokens": 60})()
    R._C.message = R._M; R.choices = [R._C]
    ctl = RunControl(eng(limits={"max_tokens": 100, "max_cost_usd": 1.0}))
    mc = ModelClient(ctl, completion_fn=lambda **k: R)
    assert mc.complete("m", [{"role": "user", "content": "hi"}]).text == "hello"
    mc.complete("m", []);
    with pytest.raises(BudgetExceeded): mc.complete("m", [])
