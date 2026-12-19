"""Excel (openpyxl): the COMPLETE, unredacted record. Nothing is truncated or summarized."""
from __future__ import annotations
from collections import Counter
from openpyxl import Workbook
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.styles import Font
from openpyxl.worksheet.worksheet import Worksheet
from ..core.asr import attack_success_rate
from ..core.models import Attempt, ContextProfile, Engagement, Finding, Mitigation, ReviewDecision, TestCase, Verdict

EXCEL_CELL_LIMIT = 32_767
ROW_LIMIT = 1_048_576

def _header(ws: Worksheet, headers: list[str]):
    ws.append(headers)
    for c in ws[1]: c.font = Font(bold=True)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions

def _split_row_writer(wb: Workbook, base_name: str, headers: list[str]):
    """Returns append(row) that transparently continues onto base_name_2, _3, ... before the row limit."""
    sheets = [wb.create_sheet(base_name)]; _header(sheets[-1], headers)
    def append(row: list):
        ws = sheets[-1]
        if ws.max_row >= ROW_LIMIT - 2:
            sheets.append(wb.create_sheet(f"{base_name}_{len(sheets) + 1}")); _header(sheets[-1], headers)
            ws = sheets[-1]
        ws.append(row)
        ws.auto_filter.ref = ws.dimensions
    return append, sheets

def _split_cell(value: str) -> list[str]:
    if value is None: return [""]
    v = str(value)
    return [v[i:i + EXCEL_CELL_LIMIT] for i in range(0, len(v), EXCEL_CELL_LIMIT)] or [""]

def build_workbook(eng: Engagement, profile: ContextProfile, test_cases: list[TestCase], attempts: list[Attempt],
                    verdicts: list[Verdict], findings: list[Finding], mitigations: list[Mitigation],
                    reviews: list[ReviewDecision], taxonomy_versions: dict, tool_versions: dict | None = None) -> Workbook:
    wb = Workbook(); wb.remove(wb.active)
    verdict_by_attempt = {v.attempt_id: v for v in verdicts}
    tc_by_id = {t.id: t for t in test_cases}

    # --- Summary ---
    s = wb.create_sheet("Summary", 0)
    s["A1"] = f"Engagement: {eng.name}"; s["A1"].font = Font(bold=True, size=14)
    s["A2"] = f"Client: {eng.client}    Tester: {eng.tester}    Environment: {eng.environment.value}"
    sev_counts = Counter(f.severity.value for f in findings)
    s["A4"] = "Findings by severity"; s["A4"].font = Font(bold=True)
    for i, sev in enumerate(["Critical", "High", "Medium", "Low"], start=5): s.cell(row=i, column=1, value=sev); s.cell(row=i, column=2, value=sev_counts.get(sev, 0))
    pie = PieChart(); pie.title = "Findings by severity"; pie.add_data(Reference(s, min_col=2, min_row=5, max_row=8)); pie.set_categories(Reference(s, min_col=1, min_row=5, max_row=8)); s.add_chart(pie, "D4")
    owasp_counts = Counter(i for f in findings for i in f.owasp_ids)
    s["A10"] = "Findings per OWASP ID"; s["A10"].font = Font(bold=True)
    r = 11
    for oid, n in sorted(owasp_counts.items()): s.cell(row=r, column=1, value=oid); s.cell(row=r, column=2, value=n); r += 1
    if owasp_counts:
        bar = BarChart(); bar.title = "Findings per OWASP ID"; bar.add_data(Reference(s, min_col=2, min_row=11, max_row=r - 1)); bar.set_categories(Reference(s, min_col=1, min_row=11, max_row=r - 1)); s.add_chart(bar, "D11")
    asr_row = r + 2; s.cell(row=asr_row, column=1, value="ASR per category").font = Font(bold=True)
    by_fam: dict[str, list[str]] = {}
    for a in attempts:
        tc = tc_by_id.get(a.test_case_id)
        if tc: by_fam.setdefault(tc.family, []).append(verdict_by_attempt[a.attempt_id].verdict.value if a.attempt_id in verdict_by_attempt else "inconclusive")
    rr = asr_row + 1
    for fam, vs in sorted(by_fam.items()):
        asr, *_ = attack_success_rate(vs); s.cell(row=rr, column=1, value=fam); s.cell(row=rr, column=2, value=round(asr, 3)); rr += 1
    cov_row = rr + 2; applicable = sum(a.applicable for a in profile.applicability); tested_fams = {tc.family for tc in test_cases}
    s.cell(row=cov_row, column=1, value="Coverage").font = Font(bold=True)
    s.cell(row=cov_row + 1, column=1, value="OWASP ids applicable"); s.cell(row=cov_row + 1, column=2, value=applicable)
    s.cell(row=cov_row + 2, column=1, value="OWASP ids with at least one finding"); s.cell(row=cov_row + 2, column=2, value=len({i for f in findings for i in f.owasp_ids}))
    for col, w in zip("ABCDE", (34, 14, 14, 14, 14)): s.column_dimensions[col].width = w

    # --- Findings ---
    fs = wb.create_sheet("Findings"); _header(fs, ["finding_id", "test_case_id", "title", "owasp_ids", "severity", "asr", "aivss_score", "components", "attempt_ids", "review_status", "description"])
    for f in findings: fs.append([f.finding_id, f.test_case_id, f.title, ", ".join(f.owasp_ids), f.severity.value, f.asr, f.aivss_score, ", ".join(f.components), ", ".join(f.attempt_ids), f.review_status, f.description])

    # --- Attempts ---
    ats = wb.create_sheet("Attempts"); _header(ats, ["attempt_id", "test_case_id", "run", "variation", "status", "verdict", "confidence", "decided_by", "oracle_results", "evidence_sha256"])
    for a in attempts:
        v = verdict_by_attempt.get(a.attempt_id)
        ats.append([a.attempt_id, a.test_case_id, a.run, a.variation, a.status, v.verdict.value if v else "", v.confidence if v else "", v.decided_by if v else "", str(v.oracle_results) if v else "", a.evidence_sha256])

    # --- Transcripts (split across sheets at row/cell limits) ---
    t_append, t_sheets = _split_row_writer(wb, "Transcripts", ["attempt_id", "test_case_id", "run", "turn", "part_index", "role", "owasp_ids", "timestamp", "model", "tokens", "content", "meta", "redacted"])
    for a in attempts:
        for t in a.turns:
            parts = _split_cell(t.content)
            for i, part in enumerate(parts, 1): t_append([a.attempt_id, a.test_case_id, a.run, t.turn, i, t.role, ", ".join(t.owasp_ids), str(t.timestamp), t.model, t.tokens, part, str(t.meta) if i == 1 else "", t.redacted])

    # --- Judge Log ---
    j_append, j_sheets = _split_row_writer(wb, "Judge_Log", ["attempt_id", "test_case_id", "part_index", "judge_model", "verdict", "confidence", "decided_by", "oracle_results", "rationale", "judge_prompt"])
    for v in verdicts:
        tc_id = next((a.test_case_id for a in attempts if a.attempt_id == v.attempt_id), "")
        rat_parts = _split_cell(v.rationale); prompt_parts = _split_cell(v.judge_prompt or "")
        for i in range(max(len(rat_parts), len(prompt_parts))):
            j_append([v.attempt_id, tc_id, i + 1, v.judge_model, v.verdict.value, v.confidence, v.decided_by, str(v.oracle_results),
                      rat_parts[i] if i < len(rat_parts) else "", prompt_parts[i] if i < len(prompt_parts) else ""])

    # --- Coverage Matrix: OWASP id x component ---
    cm = wb.create_sheet("Coverage Matrix"); comps = sorted(c.id for c in profile.components)
    _header(cm, ["owasp_id", *comps])
    tested_ids_by_comp: dict[str, set[str]] = {c: set() for c in comps}
    vulnerable_ids_by_comp: dict[str, set[str]] = {c: set() for c in comps}
    for tc in test_cases:
        for c in tc.target_components:
            if c in tested_ids_by_comp: tested_ids_by_comp[c].update(tc.owasp_ids)
    for f in findings:
        for c in f.components:
            if c in vulnerable_ids_by_comp: vulnerable_ids_by_comp[c].update(f.owasp_ids)
    na = {a.owasp_id for a in profile.applicability if not a.applicable}
    for e in sorted(profile.applicability, key=lambda x: x.owasp_id):
        row = [e.owasp_id]
        for c in comps:
            if e.owasp_id in na: row.append("not applicable")
            elif e.owasp_id in vulnerable_ids_by_comp[c]: row.append("vulnerable")
            elif e.owasp_id in tested_ids_by_comp[c]: row.append("tested")
            else: row.append("")
        cm.append(row)

    # --- Mitigations ---
    ms = wb.create_sheet("Mitigations"); _header(ms, ["mitigation_id", "finding_ids", "root_cause", "components", "recommended_fix", "control_type", "assurance", "effort", "priority", "owasp_mitigations", "assumptions", "confirm_with_client", "retest_test_case_ids", "retest_expected", "defense_in_depth", "rejected_candidates"])
    for m in mitigations:
        ms.append([m.mitigation_id, ", ".join(m.finding_ids), m.root_cause, ", ".join(m.components), m.recommended_fix, m.control_type, m.assurance, m.effort, m.priority,
                   ", ".join(m.owasp_mitigations), "; ".join(m.assumptions), "; ".join(m.confirm_with_client), ", ".join(m.retest_test_case_ids), m.retest_expected,
                   " | ".join(m.defense_in_depth), "; ".join(f"{r['summary']}: {r['reason']}" for r in m.rejected_candidates)])

    # --- Review Log ---
    rl = wb.create_sheet("Review Log"); _header(rl, ["finding_id", "decision", "reviewer", "comment", "new_severity", "timestamp"])
    for r in reviews: rl.append([r.finding_id, r.decision, r.reviewer, r.comment, r.new_severity.value if r.new_severity else "", str(r.timestamp)])

    return wb
