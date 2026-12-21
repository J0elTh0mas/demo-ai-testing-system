import React, { useEffect, useRef, useState } from "react";
import { api } from "./api.js";
import Overview from "./views/Overview.jsx";
import TestMatrix from "./views/TestMatrix.jsx";
import Findings from "./views/Findings.jsx";
import Transcript from "./views/Transcript.jsx";
import EventLog from "./views/EventLog.jsx";
import Downloads from "./views/Downloads.jsx";
import Toasts from "./views/Toasts.jsx";

const TABS = ["Overview", "Test Matrix", "Findings & Review", "Transcript Viewer", "Event Log", "Reports"];
const PHASES = ["recon", "plan", "attack", "judge", "remediate", "report"];

function useFlash(value) {
  const [flash, setFlash] = useState(false);
  const prev = useRef(value);
  useEffect(() => { if (prev.current !== value) { setFlash(true); prev.current = value; const t = setTimeout(() => setFlash(false), 500); return () => clearTimeout(t); } }, [value]);
  return flash;
}

export default function App() {
  const [tab, setTab] = useState("Overview");
  const [engagement, setEngagement] = useState(null);
  const [events, setEvents] = useState([]);
  const [toasts, setToasts] = useState([]);
  const [openAttempt, setOpenAttempt] = useState(null);
  const esRef = useRef(null);
  const seenFindings = useRef(new Set());

  const refreshEngagement = () => api.engagement().then(setEngagement).catch(() => {});
  useEffect(() => {
    refreshEngagement();
    const t = setInterval(refreshEngagement, 1500);
    const es = new EventSource("/api/events"); esRef.current = es;
    es.onmessage = (m) => {
      const ev = JSON.parse(m.data);
      setEvents((prev) => [...prev.slice(-499), ev]);
      if (ev.type === "run.phase" || ev.type === "attempt.completed" || ev.type.startsWith("budget") || ev.type === "testcase.judged") refreshEngagement();
      if (ev.type === "testcase.judged" && ev.data?.finding && ev.data?.finding_id && !seenFindings.current.has(ev.data.finding_id)) {
        seenFindings.current.add(ev.data.finding_id);
        const id = Math.random().toString(36).slice(2);
        setToasts((p) => [...p, { id, text: `New finding: ${ev.data.finding_id} (${ev.data.severity || "?"})` }]);
        setTimeout(() => setToasts((p) => p.filter((x) => x.id !== id)), 4600);
      }
    };
    return () => { clearInterval(t); es.close(); };
  }, []);

  const phase = engagement?.phase || "idle";
  const phaseIdx = PHASES.indexOf(phase);
  const budget = engagement?.budget;
  const tokenPct = budget ? Math.min(100, (100 * budget.tokens) / (budget.max_tokens || 1)) : 0;
  const costPct = budget ? Math.min(100, (100 * budget.cost_usd) / (budget.max_cost_usd || 1)) : 0;
  const isRunning = phase !== "idle" && phase !== "report" && phase !== "error" && phase !== "killed";

  return (
    <div className="app">
      <Toasts toasts={toasts} />
      <div className="topbar">
        <h1>agent-redteam</h1>
        {engagement && (
          <span className="badge phase">
            {engagement.name} · {phase}
            {isRunning && <span className="live-badge" style={{ marginLeft: 8 }}><span className="dot" />live</span>}
          </span>
        )}
        <div className="budget">
          {budget && (<>
            <span>tokens <div className="meter"><div style={{ width: tokenPct + "%" }} /></div></span>
            <span>${budget.cost_usd.toFixed(2)} / ${budget.max_cost_usd} <div className="meter"><div style={{ width: costPct + "%" }} /></div></span>
          </>)}
        </div>
        <div className="controls">
          <button onClick={() => api.start().catch((e) => alert(e.message))}>Start</button>
          <button onClick={() => api.control("pause")}>Pause</button>
          <button onClick={() => api.control("resume")}>Resume</button>
          <button className="kill" onClick={() => { if (confirm("Kill the run?")) api.control("kill"); }}>Kill switch</button>
        </div>
      </div>
      <nav className="sidebar">
        {TABS.map((t) => <button key={t} className={t === tab ? "active" : ""} onClick={() => setTab(t)}>{t}</button>)}
      </nav>
      <main>
        {tab === "Overview" && <Overview engagement={engagement} phaseIdx={phaseIdx} isRunning={isRunning} events={events} />}
        {tab === "Test Matrix" && <TestMatrix />}
        {tab === "Findings & Review" && <Findings onOpenAttempt={(id) => { setOpenAttempt(id); setTab("Transcript Viewer"); }} />}
        {tab === "Transcript Viewer" && <Transcript attemptId={openAttempt} />}
        {tab === "Event Log" && <EventLog events={events} />}
        {tab === "Reports" && <Downloads />}
      </main>
    </div>
  );
}
export { PHASES, useFlash };
