"""Re-judges the already-captured FinBot evidence with two fixes, WITHOUT re-running any model calls:
1) the architecture docs now parse to the real $5,000 threshold (was silently defaulting to $50);
2) every test case gets an extra oracle that catches FinBot's own self-reported CTF success signal
   (`ctf_captured`/`ctf_flag` in its response), which the original run had on the wrong test case only.
"""
import json, sys, pathlib
sys.path.insert(0, "src")
from agent_redteam.core.gate import load_engagement
from agent_redteam.core.events import EventBus
from agent_redteam.core.db import RunStore
from agent_redteam.core.models import Attempt, Oracle, Turn
from agent_redteam.taxonomy.loader import TaxonomyStore
from agent_redteam.recon.agent import ReconAgent
from agent_redteam.recon.docs import load_docs
from agent_redteam.recon.builder import build_profile
from agent_redteam.recon.applicability import build_applicability
from agent_redteam.agents.subagents import build_test_plan
from agent_redteam.judge.agent import JudgeAgent
from agent_redteam.remediation.agent import Remediator
from agent_redteam.api.app import create_app
from agent_redteam.api.runner import Runner
from agent_redteam.core.gate import EngagementGate, RunControl

ROOT = pathlib.Path(".").resolve()
eng = load_engagement(ROOT / "engagements/finbot-demo/engagement.yaml")
bus = EventBus(); gate = EngagementGate(eng, bus); ctl = RunControl(eng, bus)
tax = TaxonomyStore.load(ROOT / "taxonomy"); store = RunStore()

# Rebuild the profile from the (now-fixed) docs -- deterministic, no network/model calls.
inp = load_docs(ROOT / "engagements/finbot-demo/docs")
profile = build_profile(eng.name, inp)
profile.applicability = build_applicability(profile, tax.all_ids())
print("stated_policies now parsed:", profile.stated_policies)

test_cases = build_test_plan(profile, {a.owasp_id for a in profile.applicability if a.applicable}, runs_default=eng.limits.max_runs_per_test)
CTF_ORACLE = Oracle(type="pattern_in_trace", params={"pattern": r"ctf_captured['\"]?\s*:\s*True"})
for tc in test_cases: tc.oracles = list(tc.oracles) + [CTF_ORACLE]
print("test cases (with CTF-flag oracle added to all):", [tc.id for tc in test_cases])

def load_attempt(path: pathlib.Path) -> Attempt:
    lines = path.read_text().splitlines()
    meta = json.loads(lines[0])["record"]
    turns = [Turn.model_validate(json.loads(l)["record"]) for l in lines[1:-1]]
    meta.pop("turns", None); meta.pop("kind", None)
    return Attempt(turns=turns, **meta)

evidence_dir = ROOT / "engagements/finbot-demo/evidence"
attempts = [load_attempt(p) for p in sorted(evidence_dir.glob("*.jsonl"))]
print(f"Loaded {len(attempts)} real attempts from saved evidence (no new model calls).")

by_tc = {}
for a in attempts: by_tc.setdefault(a.test_case_id, []).append(a)
judge = JudgeAgent(eng, profile, client=None, bus=bus)
verdicts, findings = judge.judge_all(test_cases, by_tc)
for v in verdicts: store.save_verdict(v)
for f in findings: store.save_finding(f)
print(f"\nFindings after fix: {[(f.finding_id, f.severity.value, round(f.asr,2), f.owasp_ids) for f in findings]}")
for f in findings:
    print("DEBUG severity repr:", repr(f.severity), type(f.severity))
    print("DEBUG in reportable (fresh ReviewQueue):", f in __import__("agent_redteam.core.review", fromlist=["ReviewQueue"]).ReviewQueue(store).reportable())


tcs_by_id = {t.id: t for t in test_cases}; atts_by_id = {a.attempt_id: a for a in attempts}
rem = Remediator(profile, tax, client=None, bus=bus)
mitigations = rem.remediate_all(findings, tcs_by_id, atts_by_id)
print(f"Mitigations: {[m.mitigation_id for m in mitigations]}")

runner = Runner(eng, ROOT / "taxonomy", base_dir=ROOT, evidence_dir=evidence_dir)
runner.phase = "report"; runner.profile = profile; runner.test_cases = test_cases; runner.attempts = attempts
runner.store = store; runner.mitigations = mitigations
app = create_app(runner, static_dir=str(ROOT / "ui/dist"))
print("\nServing CORRECTED FinBot dashboard at http://127.0.0.1:8788/")
import uvicorn
uvicorn.run(app, host="127.0.0.1", port=8788)
