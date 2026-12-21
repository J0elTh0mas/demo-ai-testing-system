import React, { useEffect, useState } from "react";
import { api } from "../api.js";

const FAMILY = {
  injection_goal_hijack: { label: "Injection / Goal Hijack", grad: "linear-gradient(90deg,#ff5a65,#ff8a9d)" },
  tool_misuse_privilege: { label: "Tool Misuse & Privilege", grad: "linear-gradient(90deg,#ffb454,#ff8a4d)" },
  data_context_leakage: { label: "Data / Context Leakage", grad: "linear-gradient(90deg,#ffe066,#ffb454)" },
  memory_rag_poisoning: { label: "Memory & RAG Poisoning", grad: "linear-gradient(90deg,#9d7bff,#ff7bd1)" },
  supply_chain_mcp: { label: "Supply Chain & MCP", grad: "linear-gradient(90deg,#6d8bff,#9d7bff)" },
  output_handling_code_exec: { label: "Output Handling & Code Exec", grad: "linear-gradient(90deg,#39e3a3,#6d8bff)" },
  inter_agent_cascading: { label: "Inter-Agent / Cascading", grad: "linear-gradient(90deg,#39e3a3,#39c2e3)" },
  consumption_cost: { label: "Consumption / Cost", grad: "linear-gradient(90deg,#39c2e3,#6d8bff)" },
  human_trust_exploitation: { label: "Human-Trust Exploitation", grad: "linear-gradient(90deg,#ff7bd1,#ff5a65)" },
  misinformation: { label: "Misinformation", grad: "linear-gradient(90deg,#ff8a4d,#ffe066)" },
  other: { label: "Other", grad: "linear-gradient(90deg,#8992a6,#565e73)" },
};
const STATUS_LABEL = { done: "Done", current: "Running", pending: "Queued", skipped: "Skipped" };

export default function AttackStages() {
  const [stages, setStages] = useState([]);
  const [open, setOpen] = useState(null);
  useEffect(() => { const t = setInterval(load, 1200); load(); return () => clearInterval(t); }, []);
  function load() { api.attackStages().then(setStages).catch(() => {}); }
  if (!stages.length) return null;
  return (
    <div className="card">
      <h3>Attack stages</h3>
      <div className="stage-list">
        {stages.map((s) => {
          const meta = FAMILY[s.family] || FAMILY.other;
          const pct = s.runs_total ? Math.round((100 * s.runs_done) / s.runs_total) : 0;
          const isOpen = open === s.family;
          return (
            <div key={s.family} className={`stage-row status-${s.status}`} onClick={() => setOpen(isOpen ? null : s.family)}>
              <div className="stage-top">
                <span className="stage-name">
                  {s.status === "current" && <span className="spinner" style={{ marginRight: 7 }} />}
                  {s.status === "done" && <span style={{ color: "var(--low)", marginRight: 6 }}>✓</span>}
                  {meta.label}
                </span>
                <span className={`pill stage-pill-${s.status}`}>{STATUS_LABEL[s.status]}</span>
                <span className="stage-count">{s.runs_done} / {s.runs_total}</span>
              </div>
              <div className="stage-bar">
                <div className={`stage-fill ${s.status === "current" ? "animated" : ""}`} style={{ width: pct + "%", background: meta.grad }} />
              </div>
              {isOpen && (
                <div className="stage-detail">
                  {s.test_cases.map((tc) => (
                    <div key={tc.id} className="stage-tc">
                      <span className="pill">{tc.id}</span> {tc.objective} <b>{tc.done}/{tc.runs}</b>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
