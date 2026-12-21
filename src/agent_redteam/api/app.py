"""FastAPI backend for the Progress UI. One process per engagement run; the frontend talks to this over REST + SSE."""
from __future__ import annotations
import asyncio, io, json, zipfile
from pathlib import Path
from fastapi import FastAPI, HTTPException
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from ..core.gate import load_engagement
from ..core.models import Severity
from ..reporting.docx_report import build_report
from ..reporting.excel import build_workbook
from ..reporting.transcript_select import select_transcripts
from .runner import Runner

class ReviewBody(BaseModel):
    decision: str; reviewer: str; comment: str = ""; new_severity: Severity | None = None
class SelectBody(BaseModel):
    finding_id: str; selected: bool

def create_app(runner: Runner, static_dir: str | Path | None = None) -> FastAPI:
    app = FastAPI(title="agent-redteam progress UI")
    r = runner

    @app.get("/api/engagement")
    def engagement():
        return {"name": r.eng.name, "client": r.eng.client, "environment": r.eng.environment.value, "phase": r.phase,
                "error": r.error, "budget": r.budget(), "components": len(r.profile.components) if r.profile else 0,
                "attempts_done": len(r.attempts), "attempts_total": r.attempts_total,
                "findings_so_far": len(r.store.findings()) if r.phase not in ("idle", "recon", "plan") else 0}
    @app.post("/api/run/start")
    def run_start():
        try: r.start()
        except RuntimeError as e: raise HTTPException(409, str(e))
        return {"started": True}
    @app.post("/api/control/{action}")
    def control(action: str):
        if action == "pause": r.control.pause()
        elif action == "resume": r.control.resume()
        elif action == "kill": r.control.kill("operator (UI)")
        else: raise HTTPException(400, f"unknown action {action!r}")
        return {"ok": True, "action": action}
    @app.get("/api/test_matrix")
    def test_matrix(): return r.test_matrix()
    @app.get("/api/attack_stages")
    def attack_stages(): return r.attack_stages()
    @app.get("/api/profile")
    def profile():
        if not r.profile: return {"ready": False}
        p = r.profile
        return {"ready": True, "business_purpose": p.business_purpose, "components": [c.model_dump(mode="json") for c in p.components],
                "flows": [f.model_dump(mode="json") for f in p.flows], "drift": p.drift, "unknowns": p.unknowns,
                "applicability": [a.model_dump(mode="json") for a in p.applicability]}
    @app.get("/api/graph.svg")
    def graph_svg():
        p = r.base_dir / "engagements" / r.eng.name / "recon" / "context_graph.svg"
        if not p.exists(): raise HTTPException(404, "graph not generated yet")
        from fastapi.responses import Response
        return Response(p.read_text(encoding="utf-8"), media_type="image/svg+xml")
    @app.get("/api/graph_live.svg")
    def graph_live_svg():
        # same diagram, re-rendered with the data-id/data-src/data-dst hooks + invisible pulse rings the
        # live dashboard needs to highlight whichever component/edge an attack is currently exercising --
        # kept out of the file saved to disk (context_graph.svg) since that one also has to rasterise
        # cleanly for the Word report, where the pulse ring's "invisible until active" trick doesn't hold.
        if not r.profile: raise HTTPException(404, "graph not generated yet")
        from fastapi.responses import Response
        from ..recon.graph import render_svg
        return Response(render_svg(r.profile, live=True), media_type="image/svg+xml")
    @app.get("/api/findings")
    def findings():
        out = []
        for f in r.store.findings():
            out.append({**f.model_dump(mode="json"), "reportable": f in r.review.reportable()})
        return out
    @app.post("/api/findings/{finding_id}/review")
    def review(finding_id: str, body: ReviewBody):
        try: f = r.review.decide(finding_id, body.decision, body.reviewer, body.comment, body.new_severity)
        except (KeyError, ValueError) as e: raise HTTPException(400, str(e))
        return f.model_dump(mode="json")
    @app.get("/api/attempts/{attempt_id}")
    def attempt(attempt_id: str):
        a = next((x for x in r.attempts if x.attempt_id == attempt_id), None)
        if not a: raise HTTPException(404, "attempt not found")
        v = next((x for x in r.store.verdicts() if x.attempt_id == attempt_id), None)
        return {"attempt": a.model_dump(mode="json"), "verdict": v.model_dump(mode="json") if v else None}
    @app.post("/api/attempts/{attempt_id}/select")
    def select(attempt_id: str, body: SelectBody):
        cur = r.transcript_selection.setdefault(body.finding_id, [])
        if body.selected and attempt_id not in cur: cur.append(attempt_id)
        if not body.selected and attempt_id in cur: cur.remove(attempt_id)
        return {"finding_id": body.finding_id, "selected": cur}
    @app.get("/api/findings/{finding_id}/selected_transcripts")
    def selected_transcripts(finding_id: str):
        f = next((x for x in r.store.findings() if x.finding_id == finding_id), None)
        if not f: raise HTTPException(404, "finding not found")
        if finding_id in r.transcript_selection: return r.transcript_selection[finding_id]
        atts_by_id = {a.attempt_id: a for a in r.attempts}
        return select_transcripts(f, r.store.verdicts(), atts_by_id)
    @app.get("/api/mitigations")
    def mitigations(): return [m.model_dump(mode="json") for m in r.mitigations]
    @app.get("/api/events")
    async def events():
        loop = asyncio.get_event_loop(); q, unsub = r.bus.async_queue(loop, replay=True)
        async def gen():
            try:
                while True:
                    ev = await q.get(); yield f"data: {json.dumps(ev.to_dict(), default=str)}\n\n"
            finally: unsub()
        return StreamingResponse(gen(), media_type="text/event-stream")
    @app.get("/api/reports/excel")
    def report_excel():
        wb = build_workbook(r.eng, r.profile, r.test_cases, r.attempts, r.store.verdicts(), r.store.findings(), r.mitigations, r.store.reviews(), r.tax.versions())
        buf = io.BytesIO(); wb.save(buf); buf.seek(0)
        return StreamingResponse(buf, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f'attachment; filename="{r.eng.name}_report.xlsx"'})
    @app.get("/api/reports/word")
    def report_word():
        graph_path = r.base_dir / "engagements" / r.eng.name / "recon" / "context_graph.svg"
        doc = build_report(r.eng, r.profile, r.store.findings(), r.mitigations, r.store.verdicts(), r.attempts, r.tax.versions(),
                            selections=r.transcript_selection or None, graph_svg_path=graph_path)
        buf = io.BytesIO(); doc.save(buf); buf.seek(0)
        return StreamingResponse(buf, media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            headers={"Content-Disposition": f'attachment; filename="{r.eng.name}_report.docx"'})
    @app.get("/api/reports/evidence")
    def report_evidence():
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            if r.evidence_dir.is_dir():
                for p in r.evidence_dir.glob("*.jsonl"): z.write(p, p.name)
        buf.seek(0)
        return StreamingResponse(buf, media_type="application/zip", headers={"Content-Disposition": f'attachment; filename="{r.eng.name}_evidence.zip"'})

    if static_dir and Path(static_dir).is_dir(): app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="ui")
    return app

def main():
    import argparse, uvicorn
    ap = argparse.ArgumentParser(); ap.add_argument("engagement_yaml"); ap.add_argument("--taxonomy-dir", default="taxonomy")
    ap.add_argument("--base-dir", default="."); ap.add_argument("--static-dir", default="ui/dist"); ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--autostart", action="store_true")
    a = ap.parse_args()
    eng = load_engagement(a.engagement_yaml)
    runner = Runner(eng, a.taxonomy_dir, base_dir=a.base_dir)
    app = create_app(runner, static_dir=a.static_dir)
    if a.autostart: runner.start()
    uvicorn.run(app, host="127.0.0.1", port=a.port)

if __name__ == "__main__": main()
