import React, { useEffect, useState } from "react";
import { api } from "../api.js";
import { PHASES, useFlash } from "../App.jsx";
import AttackStages from "./AttackStages.jsx";
import ArchitectureGraph from "./ArchitectureGraph.jsx";
import { DEMO_PROFILE } from "../demoData.js";

function PhaseTrack({ phaseIdx }) {
  return (
    <div className="phase-track">
      {PHASES.map((p, i) => {
        const state = i < phaseIdx ? "done" : i === phaseIdx ? "current" : "pending";
        return (
          <div key={p} className={`phase-step ${state}`}>
            {state === "current" ? <span className="spinner" /> : <span className="phase-dot" />}
            {p}{state === "done" && " ✓"}
          </div>
        );
      })}
    </div>
  );
}

function StatTile({ label, value }) {
  const flash = useFlash(value);
  return (
    <div className="stat-tile">
      <div className="label">{label}</div>
      <div className={`value ${flash ? "flash" : ""}`}>{value}</div>
    </div>
  );
}

export default function Overview({ engagement, phaseIdx, isRunning, events, demo }) {
  const [profile, setProfile] = useState(demo ? DEMO_PROFILE : null);
  useEffect(() => {
    if (demo) { setProfile(DEMO_PROFILE); return; }
    const t = setInterval(() => api.profile().then(setProfile).catch(() => {}), 2000);
    api.profile().then(setProfile).catch(() => {});
    return () => clearInterval(t);
  }, [demo]);
  if (!engagement) return <div className="card">Loading…</div>;
  const done = engagement.attempts_done || 0, total = engagement.attempts_total || 0;
  const pct = total ? Math.round((100 * done) / total) : 0;
  return (
    <div>
      <div className="card">
        <h3>Engagement</h3>
        <p>Client: {engagement.client}<br />Environment: <b>{engagement.environment}</b>{engagement.environment === "production" && <span className="badge Critical" style={{ marginLeft: 8 }}>PRODUCTION</span>}</p>
        {engagement.error && <p style={{ color: "var(--crit)" }}>Error: {engagement.error}</p>}
      </div>
      <div className="card">
        <h3>Phase progress</h3>
        <PhaseTrack phaseIdx={phaseIdx} />
        {total > 0 && (
          <div className="progress-wrap">
            <div className="progress-head">
              <span style={{ color: "var(--muted)" }}>Attack phase attempts</span>
              <span className="num">{done} / {total}</span>
            </div>
            <div className="progress-bar"><div className={`fill ${isRunning && pct < 100 ? "animated" : ""}`} style={{ width: pct + "%" }} /></div>
          </div>
        )}
        <div className="stat-row">
          <StatTile label="Attempts completed" value={done} />
          <StatTile label="Findings so far" value={engagement.findings_so_far ?? 0} />
          <StatTile label="Cost" value={`$${(engagement.budget?.cost_usd ?? 0).toFixed(2)}`} />
        </div>
      </div>
      <AttackStages />
      {profile?.ready && (
        <div className="card">
          <h3>System context</h3>
          <p>{profile.business_purpose || "(not documented)"}</p>
          <p>{profile.components.length} components, {profile.flows.length} flows</p>
          {profile.drift.length > 0 && (<><b>Drift found vs. documentation:</b><ul>{profile.drift.map((d, i) => <li key={i}>{d}</li>)}</ul></>)}
          <ArchitectureGraph events={events} ready={!!profile?.ready} phase={engagement.phase} demo={demo} />
        </div>
      )}
    </div>
  );
}
