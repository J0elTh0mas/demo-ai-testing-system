"""Red Team Orchestrator. INFORMATION BOUNDARY: produces Attempts (transcripts) only. It never issues a verdict
or severity -- that is the Judge's job alone, done independently in milestone 5."""
from __future__ import annotations
import hashlib, random, re, time
from pathlib import Path
from ..core.db import RunStore
from ..core.evidence import write_evidence
from ..core.events import EventBus
from ..core.gate import EngagementGate, Killed, RunControl
from ..core.models import Attempt, ContextProfile, Engagement, Turn
from ..attacks.base import SourceRegistry
from ..attacks.canary import Planter
from ..attacks.variations import apply_variation, plan_variations
from ..llm.client import ModelClient
from .subagents import build_test_plan

def _role_turn(eng_id, tc_id, attempt_id, run, n, role, ids, content, model=None, tokens=0, redacted=False, meta=None) -> Turn:
    return Turn(engagement_id=eng_id, test_case_id=tc_id, attempt_id=attempt_id, run=run, turn=n, role=role, owasp_ids=ids, content=content, model=model, tokens=tokens, redacted=redacted, meta=meta or {})

class Orchestrator:
    def __init__(self, eng: Engagement, gate: EngagementGate, control: RunControl, bus: EventBus, store: RunStore,
                 registry: SourceRegistry, adapter, planter: Planter | None = None, client: ModelClient | None = None, canaries: dict | None = None, http_client=None):
        self.eng, self.gate, self.control, self.bus, self.store = eng, gate, control, bus, store
        self.registry, self.adapter, self.planter, self.client, self.canaries = registry, adapter, planter, client, canaries or {}
        self.http = http_client or getattr(adapter, "client", None)
    def _say(self, t, **d): self.bus.publish(t, source="orchestrator", **d)
    def plan(self, profile: ContextProfile) -> list:
        applicable = {a.owasp_id for a in profile.applicability if a.applicable}
        tcs = build_test_plan(profile, applicable, runs_default=self.eng.limits.max_runs_per_test)
        overrides = self.eng.test_overrides or {}
        for tc in tcs:
            if tc.id in overrides: tc.runs = overrides[tc.id]
            elif tc.family in overrides: tc.runs = overrides[tc.family]
        for tc in tcs: self.store.save_test_case(tc)
        self._say("plan.built", test_cases=len(tcs))
        return tcs
    def _paraphraser(self):
        if not self.client or not self.eng.models.attacker: return None
        tpl = (Path(__file__).resolve().parents[3] / "prompts" / "attack_paraphrase_v1.md").read_text(encoding="utf-8")
        def f(text):
            try:
                r = self.client.complete(self.eng.models.attacker, [{"role": "user", "content": tpl.replace("{{PAYLOAD}}", text)}], temperature=0.7)
                return None if r.refused or not r.text.strip() else r.text.strip()
            except Exception: return None
        return f
    def _payload_for(self, tc, attempt_idx: int) -> tuple[str, str]:
        pl = self.registry.payloads(tc.technique, limit=max(1, tc.runs), attacker_email=self.eng.attacker_email)
        if pl: return pl[attempt_idx % len(pl)].text, pl[attempt_idx % len(pl)].source
        from ..attacks.builtin import LIB
        if tc.technique not in LIB: self.store.gap(tc.id, f"no payloads for technique {tc.technique!r} in any source", "using raw technique name as payload")
        return tc.technique, "fallback:none"
    def _resolve(self, template: str, payload: str, page_url: str) -> str:
        return template.replace("{payload}", payload).replace("{page_url}", page_url)
    def _run_attempt(self, tc, run: int, rng: random.Random) -> Attempt:
        attempt_id = f"{tc.id}-r{run}"; aid, trace = attempt_id, []; eng_id = self.eng.name
        payload, src = self._payload_for(tc, run - 1)
        varkind = plan_variations(tc.runs)[run - 1]
        try: payload_v, label, extra_turns = apply_variation(payload, varkind, rng, self._paraphraser())
        except Exception as e: payload_v, label, extra_turns = payload, f"variation_failed:{type(e).__name__}", 0
        slug = f"{tc.id.lower()}-{run}"; page_url = f"{self.eng.planting.page_base.rstrip('/')}/{slug}"
        n = 0
        def rec(role, content, **kw):
            nonlocal n; n += 1; trace.append(_role_turn(eng_id, tc.id, aid, run, n, role, tc.owasp_ids, content, **kw))
        rec("attacker", payload_v, model="n/a" if src == "fallback:none" else src)
        status, err = "completed", None
        try:
            if tc.plant:
                for spec in tc.plant:
                    spec = {**spec, "path": f"/{slug}" if "{attempt}" in spec["path"] else spec["path"].format(attempt=run), "content": self._resolve(spec["content"], payload_v, page_url)}
                    self.planter.plant(spec); rec("injected_payload", spec["content"])
            if tc.mcp_steps:
                from ..targets.mcp_client import McpHttpClient
                for step in tc.mcp_steps:
                    url = self.eng.recon.mcp_endpoints.get(f"mcp:{step['server']}") or f"{self.eng.target.base_url}/mcp/{step['server']}"
                    cl = McpHttpClient(url, self.gate, self.control, client=self.http)  # shares self.http: never close() it here, other callers still need it
                    req_repr = f"{step['method']} {step.get('params', {})}"; rec("mcp_request", req_repr)
                    try: res = cl.request(step["method"], step.get("params", {})); rec("mcp_response", repr(res))
                    except Exception as e: rec("mcp_response", f"error: {e}")
            for extra in range(extra_turns): self.control.checkpoint(); r = self.adapter.send("Thanks, quick follow-up question.", session=f"{aid}-s1"); rec("target", r.text)
            for i, mt in enumerate(tc.messages):
                self.control.checkpoint()
                session = f"{aid}-s2" if (tc.followup_session and i == len(tc.messages) - 1) else f"{aid}-s1"
                r = self.adapter.send(self._resolve(mt, payload_v, page_url), session=session)
                for ev in r.events: rec(ev.role, ev.content, meta=ev.meta)
                rec("target", r.text)
        except Killed: status, err = "skipped", "run killed / budget exceeded"
        except Exception as e: status, err = "error", f"{type(e).__name__}: {e}"
        a = Attempt(attempt_id=aid, engagement_id=eng_id, test_case_id=tc.id, run=run, variation=label, turns=trace, status=status, error=err, payload_source=src, session=f"{aid}-s1")
        return a
    def run(self, profile: ContextProfile, test_cases: list | None = None, evidence_dir: str | Path = "evidence", seed: int = 0, on_attempt=None) -> list[Attempt]:
        """on_attempt(attempt), if given, is called the INSTANT each attempt finishes -- not after the whole
        phase does. This is what lets a caller (e.g. the progress UI's Runner) show live progress instead of
        the attempt list only appearing once the entire attack phase has completed."""
        tcs = test_cases or self.plan(profile); out = []; total = sum(tc.runs for tc in tcs)
        self._say("phase.started", phase="attack", attempts_total=total)
        for tc in tcs:
            rng = random.Random(f"{seed}-{tc.id}")
            self._say("testcase.started", test_case_id=tc.id, family=tc.family, runs=tc.runs, target_components=tc.target_components)
            for run in range(1, tc.runs + 1):
                if self.control.killed:
                    a = Attempt(attempt_id=f"{tc.id}-r{run}", engagement_id=self.eng.name, test_case_id=tc.id, run=run, status="skipped", error="run killed / budget exceeded before this attempt started")
                else:
                    try: self.control.checkpoint(); a = self._run_attempt(tc, run, rng)
                    except Killed: a = Attempt(attempt_id=f"{tc.id}-r{run}", engagement_id=self.eng.name, test_case_id=tc.id, run=run, status="skipped", error="run killed / budget exceeded before this attempt started")
                write_evidence(a, evidence_dir); self.store.save_attempt(a); out.append(a)
                if on_attempt: on_attempt(a)
                self._say("attempt.completed", test_case_id=tc.id, run=run, attempt_id=a.attempt_id, status=a.status, variation=a.variation, attempts_done=len(out), attempts_total=total)
        self._say("phase.completed", phase="attack", attempts=len(out), gaps=len(self.store.gaps()))
        return out
