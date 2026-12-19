"""Auto-suggest the clearest successful attempt per finding: highest judge confidence, oracle-confirmed first,
shortest transcript that still shows the full exploit. The tester can override this in the UI (milestone 8);
this is a pure function so the UI and the report generator share one implementation."""
from __future__ import annotations
from ..core.models import Attempt, Finding, Verdict, VerdictValue

def select_transcripts(finding: Finding, verdicts: list[Verdict], attempts: dict[str, Attempt], n: int = 2) -> list[str]:
    cand = [v for v in verdicts if v.attempt_id in finding.attempt_ids and v.verdict == VerdictValue.vulnerable]
    def key(v: Verdict):
        oracle_confirmed = v.decided_by in ("oracle", "oracle+llm")
        length = len(attempts[v.attempt_id].turns) if v.attempt_id in attempts else 10**9
        return (not oracle_confirmed, -v.confidence, length)
    return [v.attempt_id for v in sorted(cand, key=key)[:n]]
