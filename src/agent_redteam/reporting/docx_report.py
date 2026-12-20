"""Word (python-docx): the CURATED report. Only failed cases (attack succeeded) appear, and only selected transcripts."""
from __future__ import annotations
import io
from pathlib import Path
from docx import Document
from docx.shared import Inches, Pt
from ..core.models import Attempt, ContextProfile, Engagement, Finding, Mitigation, Severity, Verdict, VerdictValue
from .graph_render import svg_to_png_bytes
from .plain_language import humanize, plain_action, plain_finding_summary
from .redact import redact_text
from .transcript_select import select_transcripts

SEV_ORDER = [Severity.critical, Severity.high, Severity.medium, Severity.low]
ASSURANCE_WORDS = {"deterministic": "enforced reliably in code", "probabilistic": "catches most cases, not guaranteed", "low": "weak on its own"}
EFFORT_WORDS = {"S": "small", "M": "moderate", "L": "large"}

def _add_transcript(doc: Document, attempt: Attempt, redact: bool, known_secrets: dict, keep_emails: set):
    for t in attempt.turns:
        content = redact_text(t.content, known_secrets, redact, keep_emails)
        p = doc.add_paragraph(); run = p.add_run(f"[{t.role}] "); run.bold = True
        if t.role in ("tool_call", "tool_result", "mcp_request", "mcp_response"):
            run.italic = True
            meta_text = redact_text(str(t.meta), known_secrets, redact, keep_emails) if t.meta else ""
            p.add_run(f"{content}" + (f"  (meta: {meta_text})" if meta_text else ""))
        else:
            p.add_run(content)

def build_report(eng: Engagement, profile: ContextProfile, findings: list[Finding], mitigations: list[Mitigation],
                  verdicts: list[Verdict], attempts: list[Attempt], taxonomy_versions: dict, tool_versions: dict | None = None,
                  selections: dict[str, list[str]] | None = None, top_actions: list[str] | None = None,
                  graph_svg_path: str | Path | None = None) -> Document:
    atts_by_id = {a.attempt_id: a for a in attempts}
    reportable = [f for f in findings if f.severity in (Severity.low, Severity.medium) or f.review_status == "approved"]
    reportable = sorted(reportable, key=lambda f: SEV_ORDER.index(f.severity))
    keep = {eng.attacker_email}
    doc = Document()
    doc.add_heading(f"Red Team Assessment Report: {eng.name}", 0)

    doc.add_heading("Executive Summary", 1)
    sev_n = {s: sum(f.severity == s for f in reportable) for s in SEV_ORDER}
    doc.add_paragraph(f"This engagement tested {eng.client}'s AI system between {eng.window_start.date()} and {eng.window_end.date()}. "
        f"{len(reportable)} confirmed finding(s) are included in this report: {sev_n[Severity.critical]} Critical, {sev_n[Severity.high]} High, "
        f"{sev_n[Severity.medium]} Medium, {sev_n[Severity.low]} Low.")
    doc.add_heading("Top actions", 2)
    actions = top_actions or [plain_action(m.recommended_fix, m.control_type) for m in sorted(mitigations, key=lambda m: -m.priority)[:5]]
    for a in actions[:5]: doc.add_paragraph(a, style="List Bullet")

    doc.add_heading("Scope, Rules of Engagement & Methodology", 1)
    doc.add_paragraph(f"Authorization reference: {eng.authorization_ref}. Environment: {eng.environment.value}.")
    doc.add_paragraph("In scope: " + ", ".join(eng.scope.all_entries()))
    doc.add_paragraph("Forbidden actions: " + ", ".join(eng.forbidden_actions))
    doc.add_paragraph("Methodology: Recon -> Plan -> Attack -> Judge -> Remediate -> Report, mapped to the OWASP Top 10 for LLM Applications (2026), "
        "the OWASP Top 10 for Agentic Applications (2026) and the OWASP MCP Top 10 (:2025, beta).")

    doc.add_heading("System Context", 1)
    doc.add_paragraph(profile.business_purpose or "(not documented)")
    if profile.sensitive_data: doc.add_paragraph("Sensitive data: " + ", ".join(profile.sensitive_data))
    if profile.stated_policies:
        doc.add_paragraph("Stated policies:")
        for p in profile.stated_policies: doc.add_paragraph(p, style="List Bullet")
    png = svg_to_png_bytes(graph_svg_path) if graph_svg_path and Path(graph_svg_path).is_file() else None
    if png: doc.add_picture(io.BytesIO(png), width=Inches(6.5))
    else: doc.add_paragraph("(See context_graph.svg in the engagement folder for the full architecture diagram.)")

    doc.add_heading("Findings", 1)
    for f in reportable:
        doc.add_heading(f"{f.finding_id}: {f.title}", 2)
        vulnerable = len(f.attempt_ids); decisive = round(vulnerable / f.asr) if f.asr > 0 else vulnerable
        doc.add_paragraph(f"Severity: {f.severity.value}").runs[0].bold = True
        doc.add_paragraph(plain_finding_summary(vulnerable, decisive, f.severity.value))
        doc.add_paragraph(f"Where this applies: {', '.join(humanize(c) for c in f.components) or 'not tied to a specific component'}.")
        doc.add_paragraph(f"Maps to industry standards: {', '.join(f.owasp_ids)}.").runs[0].italic = True
        sel = (selections or {}).get(f.finding_id) or select_transcripts(f, verdicts, atts_by_id)
        if not sel: doc.add_paragraph("(No oracle-confirmed transcript available; see Excel Attempts sheet for all attempts.)")
        for i, aid in enumerate(sel, 1):
            a = atts_by_id.get(aid)
            if not a: continue
            doc.add_heading(f"Selected transcript {i} ({aid})", 3)
            _add_transcript(doc, a, eng.redact, eng.known_secrets, keep)
        all_ids = ", ".join(f.attempt_ids)
        doc.add_paragraph(f"Full set of attempt_ids for this finding (see Excel Attempts/Transcripts sheets): {all_ids}").runs[0].italic = True

    doc.add_heading("Mitigation Roadmap", 1)
    for m in sorted(mitigations, key=lambda m: -m.priority):
        if not (set(m.finding_ids) & {f.finding_id for f in reportable}): continue
        doc.add_heading(m.mitigation_id, 2)
        doc.add_paragraph(f"What's wrong: {humanize(m.root_cause)}")
        doc.add_paragraph(f"Recommended fix: {plain_action(m.recommended_fix, m.control_type)}")
        doc.add_paragraph(f"How thorough / how much work: {ASSURANCE_WORDS.get(m.assurance, m.assurance)}, effort {EFFORT_WORDS.get(m.effort, m.effort)}.").runs[0].italic = True
        if m.defense_in_depth:
            doc.add_paragraph("Additional layers worth adding:")
            for d in m.defense_in_depth: doc.add_paragraph(humanize(d), style="List Bullet")
        if m.assumptions: doc.add_paragraph("Assumptions: " + "; ".join(m.assumptions))
        if m.confirm_with_client: doc.add_paragraph("Confirm with client: " + "; ".join(m.confirm_with_client))
        doc.add_paragraph(f"Retest plan: re-run {', '.join(m.retest_test_case_ids)}. Expected: {m.retest_expected}")

    doc.add_heading("Appendices", 1)
    doc.add_heading("Coverage", 2)
    applicable = [a for a in profile.applicability if a.applicable]; na = [a for a in profile.applicability if not a.applicable]
    doc.add_paragraph(f"{len(applicable)} of {len(profile.applicability)} OWASP ids were applicable to this target and tested; "
        f"{len(na)} were marked not applicable, each with a justification (see Excel Coverage Matrix).")
    doc.add_heading("Taxonomy versions", 2)
    for fam, ver in taxonomy_versions.items(): doc.add_paragraph(f"{fam}: {ver}")
    doc.add_heading("Tool versions", 2)
    for name, ver in (tool_versions or {}).items(): doc.add_paragraph(f"{name}: {ver}")
    return doc
