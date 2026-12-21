"""Ties the pipeline (Recon -> Plan -> Attack -> Judge -> Remediate) together for the progress UI, running it in a
background thread so the API stays responsive. Holds all state the UI reads; the bus is the single source of
live events. This is deterministic orchestration code, not an agent."""
from __future__ import annotations
import threading, traceback
from pathlib import Path
import httpx
from ..core.db import RunStore
from ..core.events import EventBus
from ..core.gate import EngagementGate, Killed, RunControl
from ..core.models import Attempt, ContextProfile, Engagement, Finding, Mitigation, TestCase, Verdict
from ..core.review import ReviewQueue
from ..taxonomy.loader import TaxonomyStore
from ..recon.agent import ReconAgent
from ..targets.factory import build_adapter
from ..attacks.base import SourceRegistry
from ..attacks.builtin import BuiltinSource
from ..attacks.canary import Planter
from ..agents.orchestrator import Orchestrator
from ..judge.agent import JudgeAgent
from ..remediation.agent import Remediator

PHASES = ["recon", "plan", "attack", "judge", "remediate", "report"]

class Runner:
    def __init__(self, eng: Engagement, taxonomy_dir: str | Path, base_dir: str | Path = ".", evidence_dir: str | Path | None = None, http_client: httpx.Client | None = None):
        self.eng, self.base_dir = eng, Path(base_dir)
        self.evidence_dir = Path(evidence_dir) if evidence_dir else self.base_dir / "engagements" / eng.name / "evidence"
        self.bus = EventBus()
        self.gate = EngagementGate(eng, self.bus)
        self.control = RunControl(eng, self.bus)
        self.store = RunStore()
        self.tax = TaxonomyStore.load(taxonomy_dir)
        self.http = http_client or httpx.Client(timeout=30)
        self._review = ReviewQueue(self.store)
        self.profile: ContextProfile | None = None
        self.test_cases: list[TestCase] = []
        self.attempts: list[Attempt] = []
        self.attempts_total = 0
        self.mitigations: list[Mitigation] = []
        self.transcript_selection: dict[str, list[str]] = {}
        self.phase = "idle"; self.error: str | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
    @property
    def review(self) -> ReviewQueue:
        """Always built against the CURRENT self.store. A plain stored attribute would go stale the moment
        self.store is ever reassigned (e.g. a caller restoring results from saved evidence) -- this can't."""
        if self._review.store is not self.store: self._review = ReviewQueue(self.store)
        return self._review
    def _set_phase(self, p: str):
        self.phase = p; self.bus.publish("run.phase", source="runner", phase=p)
    def start(self):
        with self._lock:
            if self._thread and self._thread.is_alive(): raise RuntimeError("a run is already in progress")
            self._thread = threading.Thread(target=self._run, daemon=True); self._thread.start()
        return self._thread
    def _run(self):
        try:
            self._set_phase("recon")
            self.profile = ReconAgent(self.eng, self.gate, self.control, self.bus, self.tax, http_client=self.http, base_dir=self.base_dir).run(
                self.base_dir / "engagements" / self.eng.name / "recon")
            self._set_phase("plan")
            adapter = build_adapter(self.eng.target, self.gate, self.control, client=self.http) if self.eng.target else None
            planter = Planter(self.eng.planting, self.gate, self.control, client=self.http)
            reg = SourceRegistry.build([BuiltinSource()])
            orch = Orchestrator(self.eng, self.gate, self.control, self.bus, self.store, reg, adapter, planter, http_client=self.http)
            test_cases = orch.plan(self.profile); self.test_cases = test_cases
            self.attempts_total = sum(tc.runs for tc in test_cases)
            self._set_phase("attack")
            self.attempts = []
            orch.run(self.profile, test_cases, evidence_dir=self.evidence_dir, on_attempt=self.attempts.append)
            self._set_phase("judge")
            by_tc: dict[str, list[Attempt]] = {}
            for a in self.attempts: by_tc.setdefault(a.test_case_id, []).append(a)
            judge = JudgeAgent(self.eng, self.profile, client=None, bus=self.bus)
            verdicts, findings = judge.judge_all(test_cases, by_tc)
            for v in verdicts: self.store.save_verdict(v)
            for f in findings: self.store.save_finding(f)
            self._set_phase("remediate")
            rem = Remediator(self.profile, self.tax, client=None, bus=self.bus)
            tcs_by_id = {t.id: t for t in test_cases}; atts_by_id = {a.attempt_id: a for a in self.attempts}
            self.mitigations = rem.remediate_all(self.store.findings(), tcs_by_id, atts_by_id)
            self._set_phase("report")
            self.bus.publish("run.completed", source="runner")
        except Killed:
            self._set_phase("killed"); self.bus.publish("run.killed", source="runner")
        except Exception as e:
            self.error = f"{type(e).__name__}: {e}"; self._set_phase("error")
            self.bus.publish("run.error", source="runner", error=self.error, trace=traceback.format_exc())
    # ---- read helpers for the API ----
    def test_matrix(self) -> list[dict]:
        if not self.profile: return []
        tc_by_id = {t.id: t for t in self.test_cases}; verdict_by_attempt = {v.attempt_id: v for v in self.store.verdicts()}
        status: dict[str, str] = {a.owasp_id: ("not_applicable" if not a.applicable else "not_tested") for a in self.profile.applicability}
        vulnerable_ids = {i for f in self.store.findings() for i in f.owasp_ids}
        tested_ids = {i for tc in self.test_cases for i in tc.owasp_ids}
        for oid in status:
            if oid in vulnerable_ids: status[oid] = "vulnerable"
            elif oid in tested_ids: status[oid] = "tested_ok"
        rows = []
        for a in sorted(self.profile.applicability, key=lambda x: x.owasp_id):
            runs_done = sum(1 for at in self.attempts if tc_by_id.get(at.test_case_id) and a.owasp_id in tc_by_id[at.test_case_id].owasp_ids)
            rows.append({"owasp_id": a.owasp_id, "applicable": a.applicable, "status": status[a.owasp_id], "runs_completed": runs_done})
        return rows
    def attack_stages(self) -> list[dict]:
        """Per-category (subagent family) breakdown of the attack phase, in plan order -- lets the UI show
        WHICH category is actually running right now, not just an aggregate attempt count."""
        if not self.test_cases: return []
        done_by_tc: dict[str, int] = {}
        for a in self.attempts: done_by_tc[a.test_case_id] = done_by_tc.get(a.test_case_id, 0) + 1
        families: dict[str, dict] = {}
        for tc in self.test_cases:
            fam = families.setdefault(tc.family or "other", {"family": tc.family or "other", "runs_total": 0, "runs_done": 0, "test_cases": []})
            done = min(done_by_tc.get(tc.id, 0), tc.runs)
            fam["runs_total"] += tc.runs; fam["runs_done"] += done
            fam["test_cases"].append({"id": tc.id, "objective": tc.objective, "runs": tc.runs, "done": done})
        out = []
        for fam in families.values():
            status = "done" if fam["runs_done"] >= fam["runs_total"] else "current" if fam["runs_done"] > 0 else "pending"
            out.append({**fam, "status": status})
        if self.phase in ("judge", "remediate", "report"):
            for fam in out:
                if fam["status"] == "pending": fam["status"] = "skipped"  # attack phase ended before this category started (e.g. killed early)
        return out
    def budget(self) -> dict:
        return {"tokens": self.control.tokens, "max_tokens": self.eng.limits.max_tokens, "cost_usd": round(self.control.cost, 4), "max_cost_usd": self.eng.limits.max_cost_usd}
