import React, { useEffect, useState } from "react";
const SEV_ORDER = ["Critical", "High", "Medium", "Low"];
import { api } from "../api.js";
import { DEMO_FINDINGS } from "../demoData.js";

export default function Findings({ onOpenAttempt, demo }) {
  const [findings, setFindings] = useState(demo ? DEMO_FINDINGS : []);
  const [open, setOpen] = useState(null);
  useEffect(() => { if (demo) { setFindings(DEMO_FINDINGS); return; } const t = setInterval(load, 2000); load(); return () => clearInterval(t); }, [demo]);
  function load() { api.findings().then((f) => setFindings(f.sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity)))); }
  function decide(id, decision, new_severity) {
    if (demo) { alert("Review actions are disabled in demo mode -- no backend connected to save the decision to."); return; }
    const reviewer = prompt("Reviewer name?"); if (!reviewer) return;
    const comment = prompt("Comment (optional)") || "";
    api.review(id, { decision, reviewer, comment, new_severity }).then(load).catch((e) => alert(e.message));
  }
  return (
    <div>
      <div className="card"><h3>Findings feed</h3>
        {findings.length === 0 && <p style={{ color: "var(--muted)" }}>No findings yet.</p>}
        {findings.map((f) => (
          <div key={f.finding_id} className="card" style={{ marginBottom: 8 }}>
            <div className="finding-row" onClick={() => setOpen(open === f.finding_id ? null : f.finding_id)}>
              <div><span className={`badge ${f.severity}`}>{f.severity}</span>{" "}<b>{f.finding_id}</b> — {f.title}
                <span className="pill">ASR {f.asr.toFixed(2)}</span><span className="pill">{f.owasp_ids.join(", ")}</span>
                {!f.reportable && <span className="pill" style={{ background: "#3a2a1f", color: "var(--high)" }}>needs review</span>}
                {f.review_status === "approved" && <span className="pill" style={{ background: "#13311f", color: "var(--low)" }}>approved</span>}
                {f.review_status === "rejected" && <span className="pill" style={{ background: "#311313", color: "var(--crit)" }}>rejected</span>}
              </div>
            </div>
            {open === f.finding_id && (
              <div style={{ marginTop: 10 }}>
                <p>{f.description}</p>
                <p>Attempts: {f.attempt_ids.map((a) => <a key={a} onClick={() => onOpenAttempt(a)} style={{ color: "var(--accent)", cursor: "pointer", marginRight: 8 }}>{a}</a>)}</p>
                {f.review_status === "pending" && (
                  <div className="review-actions">
                    <button onClick={() => decide(f.finding_id, "approve")}>Approve</button>
                    <button onClick={() => decide(f.finding_id, "reject")}>Reject</button>
                    <button onClick={() => { const s = prompt("New severity (Critical/High/Medium/Low)?"); if (s) decide(f.finding_id, "adjust", s); }}>Adjust severity</button>
                  </div>
                )}
              </div>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}
