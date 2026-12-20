import React, { useEffect, useState } from "react";
import { api } from "../api.js";
const PHASES = ["recon", "plan", "attack", "judge", "remediate", "report"];

export default function Overview({ engagement }) {
  const [profile, setProfile] = useState(null);
  useEffect(() => { const t = setInterval(() => api.profile().then(setProfile).catch(() => {}), 2000); api.profile().then(setProfile).catch(() => {}); return () => clearInterval(t); }, []);
  if (!engagement) return <div className="card">Loading…</div>;
  const idx = PHASES.indexOf(engagement.phase);
  return (
    <div>
      <div className="card">
        <h3>Engagement</h3>
        <p>Client: {engagement.client}<br />Environment: <b>{engagement.environment}</b>{engagement.environment === "production" && <span className="badge Critical" style={{ marginLeft: 8 }}>PRODUCTION</span>}</p>
        {engagement.error && <p style={{ color: "var(--crit)" }}>Error: {engagement.error}</p>}
      </div>
      <div className="card">
        <h3>Phase progress</h3>
        <div style={{ display: "flex", gap: 8 }}>
          {PHASES.map((p, i) => <span key={p} className="badge" style={{ background: i <= idx ? "#1f2733" : "transparent", color: i <= idx ? "var(--accent)" : "var(--muted)", border: "1px solid var(--border)" }}>{p}</span>)}
        </div>
      </div>
      {profile?.ready && (
        <div className="card">
          <h3>System context</h3>
          <p>{profile.business_purpose || "(not documented)"}</p>
          <p>{profile.components.length} components, {profile.flows.length} flows</p>
          {profile.drift.length > 0 && (<><b>Drift found vs. documentation:</b><ul>{profile.drift.map((d, i) => <li key={i}>{d}</li>)}</ul></>)}
          <img src="/api/graph.svg" alt="architecture graph" style={{ maxWidth: "100%", background: "#fff", borderRadius: 6 }} onError={(e) => (e.target.style.display = "none")} />
        </div>
      )}
    </div>
  );
}
