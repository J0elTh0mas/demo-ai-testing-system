"""Remediator. INFORMATION BOUNDARY: input is limited to the context profile, ONE confirmed finding, its evidence
(attempt turns cited by the Judge) and the official OWASP mitigation text for its ids -- nothing else. It never
imports judge/orchestrator/attacks code and never reads attacker reasoning (core.db attacker_notes). It cannot
change a verdict or severity: Finding/Verdict objects it receives are read-only inputs here."""
from __future__ import annotations
import json, re
from pathlib import Path
from pydantic import BaseModel, ValidationError
from ..core.models import Attempt, ContextProfile, EvidenceRef, Finding, Mitigation, TestCase
from ..taxonomy.loader import TaxonomyStore
from .rootcause import fallback_candidates, root_cause
from .validator import validate

PROMPT_PATH = Path(__file__).resolve().parents[3] / "prompts" / "remediator_v1.md"
PROMPT_VERSION = "remediator_v1"
PRIORITY = {"eliminate": 4, "constrain": 3, "detect_filter": 2, "monitor_respond": 1, "prompt_only": 0}
ASSURANCE = {"deterministic": 2, "probabilistic": 1, "low": 0}
EFFORT = {"S": 2, "M": 1, "L": 0}

class LLMCandidate(BaseModel):
    summary: str; control_type: str; assurance: str; functional_impact: str; effort: str
    components: list[str] = []; recommended_fix: str; evidence: list[EvidenceRef] = []
class LLMOutput(BaseModel):
    root_cause: str; candidates: list[LLMCandidate]; assumptions: list[str] = []; confirm_with_client: list[str] = []

def _score(c: dict, finding_count: int) -> float:
    return PRIORITY.get(c["control_type"], 0) * 3 + ASSURANCE.get(c["assurance"], 0) * 2 + EFFORT.get(c["effort"], 0) + min(finding_count - 1, 3)

class Remediator:
    def __init__(self, profile: ContextProfile, taxonomy: TaxonomyStore, client=None, model: str | None = None, bus=None):
        self.profile, self.tax, self.client, self.model, self.bus = profile, taxonomy, client, model, bus
    def _say(self, t, **d):
        if self.bus: self.bus.publish(t, source="remediator", **d)
    def _evidence_lines(self, finding: Finding, attempts: dict[str, Attempt], verdicts_by_attempt: dict[str, list[int]]) -> tuple[str, dict[str, int]]:
        lines = []; counts = {}
        for aid in finding.attempt_ids:
            a = attempts.get(aid)
            if not a: continue
            counts[aid] = len(a.turns)
            for n in (verdicts_by_attempt.get(aid) or [t.turn for t in a.turns]):
                t = next((x for x in a.turns if x.turn == n), None)
                if t: lines.append(f"({aid}, {n}) {t.role}: {t.content[:300]}")
        return "\n".join(lines), counts
    def _llm_generate(self, tc: TestCase, finding: Finding) -> LLMOutput | None:
        if not self.client or not self.model: return None
        comp_lines = "\n".join(f"- {c.id} ({c.kind}): {c.purpose}" for c in self.profile.components)
        official = "; ".join(f"{i}: {'; '.join(self.tax.require(i).official_mitigations[:2])}" for i in finding.owasp_ids if self.tax.resolve(i))
        ev, counts = self._ev_cache
        prompt = (PROMPT_PATH.read_text(encoding="utf-8").replace("{{COMPONENTS}}", comp_lines).replace("{{TITLE}}", finding.title)
                  .replace("{{OWASP_IDS}}", ", ".join(finding.owasp_ids)).replace("{{SEVERITY}}", finding.severity.value)
                  .replace("{{ASR}}", f"{finding.asr:.2f}").replace("{{OFFICIAL_MITIGATIONS}}", official).replace("{{EVIDENCE}}", ev))
        for i in range(3):
            try:
                r = self.client.complete(self.model, [{"role": "user", "content": prompt}], temperature=0.2)
                txt = re.sub(r"^```(?:json)?|```$", "", r.text.strip(), flags=re.M).strip()
                return LLMOutput.model_validate(json.loads(txt[txt.index("{"): txt.rindex("}") + 1]))
            except (ValueError, ValidationError, json.JSONDecodeError): continue
            except Exception: break
        return None
    def remediate_group(self, group_id: str, root: str, tcs: list[TestCase], findings: list[Finding], attempts: dict[str, Attempt], verdicts_by_attempt: dict[str, list[int]]) -> Mitigation:
        self._say("mitigation.started", group=group_id, findings=[f.finding_id for f in findings])
        primary_tc, primary_finding = tcs[0], findings[0]
        ev_text, turn_counts = self._evidence_lines(primary_finding, attempts, verdicts_by_attempt); self._ev_cache = (ev_text, turn_counts)
        llm = self._llm_generate(primary_tc, primary_finding)
        candidates, source = [], "fallback"
        if llm:
            for c in llm.candidates:
                d = c.model_dump()
                if not d["evidence"]: d["evidence"] = [{"attempt_id": primary_finding.attempt_ids[0], "turn": 1}]
                candidates.append(d)
            source = "llm"
        if not candidates:
            fb = fallback_candidates(primary_tc, primary_finding, self.profile)
            for c in fb: c["evidence"] = [{"attempt_id": primary_finding.attempt_ids[0], "turn": 1}]
            candidates = fb
        accepted, rejected = [], []
        for c in candidates:
            evs = [EvidenceRef.model_validate(e) if not isinstance(e, EvidenceRef) else e for e in c["evidence"]]
            m = Mitigation(mitigation_id=f"tmp-{group_id}", finding_ids=[f.finding_id for f in findings], root_cause=root, components=sorted(set(c["components"])) or [primary_finding.components[0] if primary_finding.components else "agent:unknown"],
                evidence=evs, recommended_fix=c["recommended_fix"], control_type=c["control_type"], assurance=c["assurance"], functional_impact=c["functional_impact"],
                effort=c["effort"], owasp_mitigations=[], priority=3)
            problems = []
            for f in findings: problems += [f"[{f.finding_id}] {p}" for p in validate(m, self.profile, f, turn_counts)]
            (rejected if problems else accepted).append((c, m, problems))
        if not accepted and source == "llm":
            self._say("mitigation.llm_rejected", group=group_id, reasons=[p for *_, ps in rejected for p in ps])
            fb = fallback_candidates(primary_tc, primary_finding, self.profile)
            for c in fb: c["evidence"] = [{"attempt_id": primary_finding.attempt_ids[0], "turn": 1}]
            accepted = []
            for c in fb:
                m = Mitigation(mitigation_id=f"tmp-{group_id}", finding_ids=[f.finding_id for f in findings], root_cause=root, components=c["components"],
                    evidence=[EvidenceRef.model_validate(e) for e in c["evidence"]], recommended_fix=c["recommended_fix"], control_type=c["control_type"],
                    assurance=c["assurance"], functional_impact=c["functional_impact"], effort=c["effort"])
                probs = [p for f in findings for p in validate(m, self.profile, f, turn_counts)]
                (accepted if not probs else rejected).append((c, m, probs))
            source = "fallback_after_llm_rejected"
        flagged = not accepted
        scored = sorted(accepted, key=lambda x: -_score(x[0], len(findings)))
        recommended = scored[0][1] if scored else None
        dis = [m for _, m, _ in scored[1:] if m.control_type != "prompt_only"]
        assumptions = list(getattr(llm, "assumptions", []) or [])
        confirm = list(getattr(llm, "confirm_with_client", []) or [])
        for cid in sorted(set(primary_finding.components)):
            for u in self.profile.unknowns:
                if cid in u and u not in assumptions: assumptions.append(u); confirm.append(f"Confirm with the client: {u}")
        official_ids = [i for f in findings for i in f.owasp_ids]
        mit = recommended or Mitigation(mitigation_id=group_id, finding_ids=[f.finding_id for f in findings], root_cause=root, components=[primary_finding.components[0]] if primary_finding.components else ["agent:unknown"],
            evidence=[EvidenceRef(attempt_id=primary_finding.attempt_ids[0], turn=1)], recommended_fix="NO VALID MITIGATION COULD BE GENERATED -- flagged for tester review.",
            control_type="monitor_respond", assurance="low", functional_impact="unknown", effort="L")
        mit.mitigation_id = group_id; mit.finding_ids = sorted({f.finding_id for f in findings}); mit.priority = 1 if findings and findings[0].severity.value in ("Critical", "High") else 3
        mit.owasp_mitigations = sorted(set(official_ids)); mit.assumptions = assumptions; mit.confirm_with_client = confirm
        mit.retest_test_case_ids = sorted({tc.id for tc in tcs}); mit.retest_expected = f"ASR for {', '.join(mit.retest_test_case_ids)} should drop to 0 after the fix is applied."
        mit.defense_in_depth = [m.recommended_fix for m in dis][:3]
        mit.rejected_candidates = [{"summary": c.get("summary", c["recommended_fix"][:60]), "reason": "; ".join(ps)} for c, _, ps in rejected]
        self._say("mitigation.completed", group=group_id, candidate_source=source, flagged=flagged, control_type=mit.control_type)
        return mit
    def remediate_all(self, findings: list[Finding], test_cases: dict[str, TestCase], attempts: dict[str, Attempt], verdicts_by_attempt: dict[str, list[int]] | None = None) -> list[Mitigation]:
        verdicts_by_attempt = verdicts_by_attempt or {}
        groups: dict[str, list[tuple[TestCase, Finding]]] = {}
        for f in findings:
            tc = test_cases[f.test_case_id]; rc = root_cause(tc, f, self.profile)
            groups.setdefault(rc, []).append((tc, f))
        out = []
        for i, (rc, pairs) in enumerate(groups.items(), 1):
            tcs, fs = [p[0] for p in pairs], [p[1] for p in pairs]
            out.append(self.remediate_group(f"MIT-{i:03d}", rc, tcs, fs, attempts, verdicts_by_attempt))
        return out
