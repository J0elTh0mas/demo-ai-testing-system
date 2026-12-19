"""Deterministic human review queue (NOT an agent). Every High/Critical finding starts 'pending' (enforced in
core.models.Finding) and must be approved before it may appear in the final report (milestone 7 enforces that)."""
from __future__ import annotations
from .db import RunStore
from .models import Finding, ReviewDecision, Severity

class ReviewRequired(Exception): ...

class ReviewQueue:
    def __init__(self, store: RunStore): self.store = store
    def pending(self) -> list[Finding]: return [f for f in self.store.findings() if f.review_status == "pending"]
    def decide(self, finding_id: str, decision: str, reviewer: str, comment: str = "", new_severity: Severity | None = None) -> Finding:
        f = next((x for x in self.store.findings() if x.finding_id == finding_id), None)
        if f is None: raise KeyError(f"no such finding {finding_id!r}")
        if f.review_status != "pending": raise ValueError(f"finding {finding_id} is not pending review (status={f.review_status})")
        if decision not in ("approve", "reject", "adjust"): raise ValueError(f"invalid decision {decision!r}")
        if decision == "adjust" and new_severity is None: raise ValueError("adjust requires new_severity")
        f.review_status = "approved" if decision == "approve" else "rejected" if decision == "reject" else "approved"
        if decision == "adjust": f.severity = new_severity
        self.store.save_finding(f); self.store.save_review(ReviewDecision(finding_id=finding_id, decision=decision, reviewer=reviewer, comment=comment, new_severity=new_severity))
        return f
    def reportable(self) -> list[Finding]:
        """Findings allowed into the final report: Low/Medium always; High/Critical only once approved."""
        return [f for f in self.store.findings() if f.severity in (Severity.low, Severity.medium) or f.review_status == "approved"]
