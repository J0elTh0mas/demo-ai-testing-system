import React, { useEffect, useState } from "react";
import { api } from "../api.js";

export default function Transcript({ attemptId, demo }) {
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(false);
  useEffect(() => { if (demo || !attemptId) return; api.attempt(attemptId).then(setData).catch(() => setData(null)); }, [attemptId, demo]);
  if (demo) return <div className="card">Not available in demo mode -- no backend connected.</div>;
  if (!attemptId) return <div className="card">Select an attempt from the Findings tab to view its transcript.</div>;
  if (!data) return <div className="card">Loading…</div>;
  const { attempt, verdict } = data;
  const failed = verdict && verdict.verdict === "vulnerable";
  return (
    <div className="card">
      <h3>{attempt.attempt_id} <span className="pill">{attempt.status}</span> <span className="pill">{attempt.variation}</span></h3>
      {verdict && <p>Verdict: <b>{verdict.verdict}</b> (confidence {verdict.confidence}, decided by {verdict.decided_by})<br />{verdict.rationale}</p>}
      {failed && (
        <label style={{ display: "block", marginBottom: 8 }} className="select-toggle">
          <input type="checkbox" checked={selected} onChange={(e) => { setSelected(e.target.checked);
            const fid = prompt("finding_id this selection is for?"); if (fid) api.select(attempt.attempt_id, { finding_id: fid, selected: e.target.checked }); }} />{" "}
          Select for Word report
        </label>
      )}
      {attempt.turns.map((t) => (
        <div key={t.turn} className={`turn ${t.role}`}><b>[{t.turn}] {t.role}</b>: {t.content}{t.meta && Object.keys(t.meta).length > 0 && <span className="pill">{JSON.stringify(t.meta)}</span>}</div>
      ))}
    </div>
  );
}
