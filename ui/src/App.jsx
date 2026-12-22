import React, { useEffect, useRef, useState } from "react";
import { api } from "./api.js";
import Overview from "./views/Overview.jsx";
import TestMatrix from "./views/TestMatrix.jsx";
import Findings from "./views/Findings.jsx";
import Transcript from "./views/Transcript.jsx";
import EventLog from "./views/EventLog.jsx";
import Downloads from "./views/Downloads.jsx";
import Toasts from "./views/Toasts.jsx";
import { DEMO_ENGAGEMENT, DEMO_EVENTS } from "./demoData.js";

const TABS = ["Overview", "Test Matrix", "Findings & Review", "Transcript Viewer", "Event Log", "Reports"];
const PHASES = ["recon", "plan", "attack", "judge", "remediate", "report"];

function useFlash(value) {
  const [flash, setFlash] = useState(false);
  const prev = useRef(value);
  useEffect(() => { if (prev.current !== value) { setFlash(true); prev.current = value; const t = setTimeout(() => setFlash(false), 500); return () => clearTimeout(t); } }, [value]);
  return flash;
}

const FAILS_BEFORE_BANNER = 2; // consecutive /api/engagement failures before showing the connection-error
// banner -- high enough to not flash on one transient hiccup, low enough that a genuinely missing backend
// (e.g. ui/dist served by a plain static file server, with no FastAPI process behind it at all) shows up
// in a few seconds instead of leaving the dashboard silently stuck on "Loading..." forever

export default function App() {
  const [tab, setTab] = useState("Overview");
  const [engagement, setEngagement] = useState(null);
  const [events, setEvents] = useState([]);
  const [toasts, setToasts] = useState([]);
  const [openAttempt, setOpenAttempt] = useState(null);
  const [connError, setConnError] = useState(null);
  const [demoMode, setDemoMode] = useState(false);
  const esRef = useRef(null);
  const seenFindings = useRef(new Set());
  const failCount = useRef(0);

  const refreshEngagement = () => api.engagement()
    .then((e) => { failCount.current = 0; setConnError(null); setEngagement(e); })
    .catch((e) => { failCount.current += 1; if (failCount.current >= FAILS_BEFORE_BANNER) setConnError(e.message); });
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

  const backendDown = !!connError && !demoMode;
  const eff = demoMode ? DEMO_ENGAGEMENT : engagement;
  const effEvents = demoMode ? DEMO_EVENTS : events;
  const phase = eff?.phase || "idle";
  const phaseIdx = PHASES.indexOf(phase);
  const budget = eff?.budget;
  const tokenPct = budget ? Math.min(100, (100 * budget.tokens) / (budget.max_tokens || 1)) : 0;
  const costPct = budget ? Math.min(100, (100 * budget.cost_usd) / (budget.max_cost_usd || 1)) : 0;
  const isRunning = phase !== "idle" && phase !== "report" && phase !== "error" && phase !== "killed";
  const controlsDisabled = backendDown || demoMode;

  return (
    <div className="shell">
      <Toasts toasts={toasts} />
      {connError && !demoMode && (
        <div className="conn-banner" role="alert">
          <b>Can't reach the backend API.</b> {connError}
          <br />Make sure you started the real backend (<code>python -m agent_redteam.api.app &lt;engagement.yaml&gt; --autostart</code>),
          not a plain static file server on <code>ui/dist</code> -- that only serves the built frontend, not the API it needs.
          <button className="demo-btn" onClick={() => setDemoMode(true)}>Preview with demo data instead</button>
        </div>
      )}
      {demoMode && (
        <div className="conn-banner demo" role="status">
          <b>Demo mode -- showing sample data, not connected to a backend.</b>
          <button className="demo-btn" onClick={() => setDemoMode(false)}>Exit demo mode</button>
        </div>
      )}
    <div className="app">
      <div className="topbar">
        <h1>agent-redteam</h1>
        {eff && (
          <span className="badge phase">
            {eff.name} · {phase}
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
          <button disabled={controlsDisabled} onClick={() => api.start().catch((e) => alert(e.message))}>Start</button>
          <button disabled={controlsDisabled} onClick={() => api.control("pause")}>Pause</button>
          <button disabled={controlsDisabled} onClick={() => api.control("resume")}>Resume</button>
          <button disabled={controlsDisabled} className="kill" onClick={() => { if (confirm("Kill the run?")) api.control("kill"); }}>Kill switch</button>
        </div>
      </div>
      <nav className="sidebar">
        {TABS.map((t) => <button key={t} className={t === tab ? "active" : ""} onClick={() => setTab(t)}>{t}</button>)}
      </nav>
      <main>
        {tab === "Overview" && <Overview engagement={eff} phaseIdx={phaseIdx} isRunning={isRunning} events={effEvents} demo={demoMode} />}
        {tab === "Test Matrix" && <TestMatrix demo={demoMode} />}
        {tab === "Findings & Review" && <Findings demo={demoMode} onOpenAttempt={(id) => { setOpenAttempt(id); setTab("Transcript Viewer"); }} />}
        {tab === "Transcript Viewer" && <Transcript attemptId={openAttempt} demo={demoMode} />}
        {tab === "Event Log" && <EventLog events={effEvents} />}
        {tab === "Reports" && <Downloads demo={demoMode} />}
      </main>
    </div>
    </div>
  );
}
export { PHASES, useFlash };
