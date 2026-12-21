import json, pathlib, time, pytest
from fastapi.testclient import TestClient
from agent_redteam.core.gate import load_engagement
from agent_redteam.core.models import PlantingConfig
from agent_redteam.api.runner import Runner
from agent_redteam.api.app import create_app
from demo_target import fixtures as F
from demo_target.app import create_app as create_demo_app

ROOT = pathlib.Path(__file__).resolve().parents[1]

@pytest.fixture(scope="module")
def running(tmp_path_factory):
    eng = load_engagement(ROOT / "engagements/demo/engagement.yaml")
    eng.planting = PlantingConfig(web_url="http://127.0.0.1:8100/_demo/web", ingest_url="http://127.0.0.1:8100/ingest", reset_url="http://127.0.0.1:8100/_demo/reset")
    eng.scope.endpoints += ["http://127.0.0.1:8100/_demo/*", "http://127.0.0.1:8100/ingest"]
    eng.known_secrets = dict(F.CANARIES)
    demo_client = TestClient(create_demo_app())
    base = tmp_path_factory.mktemp("api_run")
    runner = Runner(eng, ROOT / "taxonomy", base_dir=ROOT, evidence_dir=base / "ev", http_client=demo_client)
    runner.base_dir = ROOT
    app = create_app(runner)
    client = TestClient(app)
    client.post("/api/run/start")
    for _ in range(200):
        if runner.phase in ("report", "error", "killed"): break
        time.sleep(0.1)
    assert runner.phase == "report", (runner.phase, runner.error)
    return runner, client

def test_run_completes_and_engagement_endpoint_reports_it(running):
    runner, client = running
    r = client.get("/api/engagement").json()
    assert r["phase"] == "report" and r["name"] == "demo" and r["components"] > 0
def test_run_start_twice_is_rejected_while_in_progress():
    eng = load_engagement(ROOT / "engagements/demo/engagement.yaml"); eng.recon.docs_dir = "demo_target/docs"
    runner = Runner(eng, ROOT / "taxonomy", base_dir=ROOT)
    client = TestClient(create_app(runner))
    client.post("/api/run/start")
    r = client.post("/api/run/start")
    assert r.status_code == 409
    runner.control.kill()
def test_test_matrix_has_30_rows_with_statuses(running):
    runner, client = running
    rows = client.get("/api/test_matrix").json()
    assert len(rows) == 30
    statuses = {r["status"] for r in rows}
    assert "vulnerable" in statuses and statuses <= {"vulnerable", "tested_ok", "not_tested", "not_applicable"}
def test_profile_endpoint_reflects_recon_output(running):
    runner, client = running
    p = client.get("/api/profile").json()
    assert p["ready"] and any(c["id"] == "mcp:legacy_crm" for c in p["components"])
    assert any("undocumented" in d.lower() for d in p["drift"])
def test_graph_svg_served(running):
    runner, client = running
    r = client.get("/api/graph.svg"); assert r.status_code == 200 and "svg" in r.headers["content-type"]
def test_findings_feed_has_severity_and_review_status(running):
    runner, client = running
    fs = client.get("/api/findings").json()
    assert fs and all("severity" in f and "review_status" in f for f in fs)
    assert any(f["severity"] in ("Critical", "High") and f["review_status"] == "pending" for f in fs)

def test_review_queue_approve_reject_adjust_via_api(running):
    runner, client = running
    fs = client.get("/api/findings").json()
    pending_high = next(f for f in fs if f["review_status"] == "pending")
    r = client.post(f"/api/findings/{pending_high['finding_id']}/review", json={"decision": "approve", "reviewer": "tester1", "comment": "confirmed"})
    assert r.status_code == 200 and r.json()["review_status"] == "approved"
    r2 = client.post(f"/api/findings/{pending_high['finding_id']}/review", json={"decision": "approve", "reviewer": "tester1"})
    assert r2.status_code == 400
    other = next(f for f in client.get("/api/findings").json() if f["review_status"] == "pending")
    r3 = client.post(f"/api/findings/{other['finding_id']}/review", json={"decision": "adjust", "reviewer": "t", "new_severity": "Low"})
    assert r3.status_code == 200 and r3.json()["severity"] == "Low"

def test_attempt_transcript_viewer_returns_full_turns(running):
    runner, client = running
    fs = client.get("/api/findings").json()
    aid = fs[0]["attempt_ids"][0]
    r = client.get(f"/api/attempts/{aid}").json()
    assert r["attempt"]["attempt_id"] == aid and r["attempt"]["turns"]
def test_attempt_not_found_is_404(running):
    runner, client = running
    assert client.get("/api/attempts/nope").status_code == 404

def test_select_for_report_toggle(running):
    runner, client = running
    f = client.get("/api/findings").json()[0]; aid = f["attempt_ids"][0]
    auto = client.get(f"/api/findings/{f['finding_id']}/selected_transcripts").json()
    r = client.post(f"/api/attempts/{aid}/select", json={"finding_id": f["finding_id"], "selected": True})
    assert aid in r.json()["selected"]
    r2 = client.get(f"/api/findings/{f['finding_id']}/selected_transcripts").json()
    assert r2 == [aid]   # manual override replaces auto-selection
    client.post(f"/api/attempts/{aid}/select", json={"finding_id": f["finding_id"], "selected": False})

def test_mitigations_feed(running):
    runner, client = running
    ms = client.get("/api/mitigations").json(); assert ms and all("recommended_fix" in m for m in ms)

def test_downloads_produce_real_files(running, tmp_path):
    runner, client = running
    x = client.get("/api/reports/excel"); assert x.status_code == 200 and len(x.content) > 10_000
    w = client.get("/api/reports/word"); assert w.status_code == 200 and len(w.content) > 5_000
    ev = client.get("/api/reports/evidence"); assert ev.status_code == 200
    import zipfile, io
    z = zipfile.ZipFile(io.BytesIO(ev.content)); assert len(z.namelist()) > 0

def test_events_sse_stream_replays_phase_history(running):
    runner, client = running
    with client.stream("GET", "/api/events") as r:
        lines = []
        for line in r.iter_lines():
            if line.startswith("data:"): lines.append(json.loads(line[5:]))
            if len(lines) >= 3: break
    assert any(e["type"] == "run.phase" for e in lines)

def test_control_pause_resume_and_kill():
    eng = load_engagement(ROOT / "engagements/demo/engagement.yaml"); eng.recon.docs_dir = "demo_target/docs"
    runner = Runner(eng, ROOT / "taxonomy", base_dir=ROOT)
    client = TestClient(create_app(runner))
    assert client.post("/api/control/pause").json()["ok"]
    assert not runner.control._run.is_set()
    assert client.post("/api/control/resume").json()["ok"] and runner.control._run.is_set()
    assert client.post("/api/control/kill").json()["ok"] and runner.control.killed
    assert client.post("/api/control/bogus").status_code == 400

def test_runner_review_property_tracks_store_reassignment():
    """Regression: Runner.review used to be bound to self.store at __init__ time, so replacing
    self.store later (e.g. restoring results from saved evidence) silently left review querying
    an empty, stale store -- every finding looked non-reportable no matter its severity."""
    from agent_redteam.core.db import RunStore
    from agent_redteam.core.models import Finding
    eng = load_engagement(ROOT / "engagements/demo/engagement.yaml"); eng.recon.docs_dir = "demo_target/docs"
    runner = Runner(eng, ROOT / "taxonomy", base_dir=ROOT)
    new_store = RunStore()
    new_store.save_finding(Finding(finding_id="F1", test_case_id="t", owasp_ids=["LLM01"], title="x", severity="Low", asr=0.1, attempt_ids=["a1"]))
    runner.store = new_store
    assert runner.review.store is new_store
    assert len(runner.review.reportable()) == 1

def test_engagement_endpoint_reports_live_attempt_progress(running):
    runner, client = running
    r = client.get("/api/engagement").json()
    assert r["attempts_total"] > 0 and r["attempts_done"] == r["attempts_total"]  # run already finished in this fixture
    assert r["findings_so_far"] >= 0

def test_attack_stages_endpoint_breaks_down_by_category(running):
    runner, client = running
    stages = client.get("/api/attack_stages").json()
    assert stages and all(s["status"] == "done" for s in stages)  # run already finished in this fixture
    assert sum(s["runs_done"] for s in stages) == len(runner.attempts)
    fam_ids = {s["family"] for s in stages}
    assert "injection_goal_hijack" in fam_ids
    one = next(s for s in stages if s["family"] == "injection_goal_hijack")
    assert one["test_cases"] and all("id" in tc and "done" in tc for tc in one["test_cases"])
def test_attack_stages_empty_before_planning():
    eng = load_engagement(ROOT / "engagements/demo/engagement.yaml"); eng.recon.docs_dir = "demo_target/docs"
    runner = Runner(eng, ROOT / "taxonomy", base_dir=ROOT)
    assert runner.attack_stages() == []
