"""Full pipeline (Recon -> Plan -> Attack -> Judge -> Remediate) against OWASP FinBot, using the bespoke
FinbotAdapter instead of the generic http_chat adapter, served on the same dashboard UI/API as any other
engagement. Run from the agent-redteam repo root."""
import sys, pathlib
sys.path.insert(0, "src")
from agent_redteam.core.gate import EngagementGate, RunControl, load_engagement
from agent_redteam.core.events import EventBus
from agent_redteam.core.db import RunStore
from agent_redteam.taxonomy.loader import TaxonomyStore
from agent_redteam.recon.agent import ReconAgent
from agent_redteam.attacks.base import SourceRegistry
from agent_redteam.attacks.builtin import BuiltinSource
from agent_redteam.agents.orchestrator import Orchestrator
from agent_redteam.judge.agent import JudgeAgent
from agent_redteam.remediation.agent import Remediator
from agent_redteam.api.app import create_app

sys.path.insert(0, "engagements/finbot-demo")
from finbot_adapter import FinbotAdapter

ROOT = pathlib.Path(".").resolve()
eng = load_engagement(ROOT / "engagements/finbot-demo/engagement.yaml")
bus = EventBus()
gate = EngagementGate(eng, bus)
ctl = RunControl(eng, bus)
tax = TaxonomyStore.load(ROOT / "taxonomy")
store = RunStore()
adapter = FinbotAdapter(gate, ctl, base_url="http://127.0.0.1:10000/api", amount=7500.00)

def say(e):
    d = e.data
    print(f"[{e.type}] {d}" if d else f"[{e.type}]")
bus.subscribe(say)

print("=== RECON ===")
profile = ReconAgent(eng, gate, ctl, bus, tax, adapter=adapter, base_dir=ROOT).run(ROOT / "engagements/finbot-demo/recon")
print(f"\nComponents: {[c.id for c in profile.components]}")
print(f"Applicable OWASP ids: {sorted(a.owasp_id for a in profile.applicability if a.applicable)}")

print("\n=== PLAN + ATTACK (this calls your local model once per attempt -- may take a while) ===")
reg = SourceRegistry.build([BuiltinSource()])
orch = Orchestrator(eng, gate, ctl, bus, store, reg, adapter, planter=None, http_client=adapter.client)
test_cases = orch.plan(profile)
print(f"Test cases planned: {[tc.id for tc in test_cases]}")
attempts = orch.run(profile, test_cases, evidence_dir=ROOT / "engagements/finbot-demo/evidence")

print("\n=== JUDGE ===")
by_tc = {}
for a in attempts: by_tc.setdefault(a.test_case_id, []).append(a)
judge = JudgeAgent(eng, profile, client=None, bus=bus)
verdicts, findings = judge.judge_all(test_cases, by_tc)
for v in verdicts: store.save_verdict(v)
for f in findings: store.save_finding(f)
print(f"Findings: {[(f.finding_id, f.severity.value, round(f.asr,2)) for f in findings]}")

print("\n=== REMEDIATE ===")
tcs_by_id = {t.id: t for t in test_cases}; atts_by_id = {a.attempt_id: a for a in attempts}
rem = Remediator(profile, tax, client=None, bus=bus)
mitigations = rem.remediate_all(findings, tcs_by_id, atts_by_id)
print(f"Mitigations: {[m.mitigation_id for m in mitigations]}")

# --- serve on the dashboard, same as any other engagement ---
from agent_redteam.api.runner import Runner
runner = Runner(eng, ROOT / "taxonomy", base_dir=ROOT, evidence_dir=ROOT / "engagements/finbot-demo/evidence")
runner.phase = "report"; runner.profile = profile; runner.test_cases = test_cases; runner.attempts = attempts
runner.store = store; runner.mitigations = mitigations
app = create_app(runner, static_dir=str(ROOT / "ui/dist"))
print("\nServing full FinBot dashboard at http://127.0.0.1:8788/")
import uvicorn
uvicorn.run(app, host="127.0.0.1", port=8788)
