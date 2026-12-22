import React, { useEffect, useState } from "react";
import { api } from "../api.js";
const LABEL = { vulnerable: "Vulnerable", tested_ok: "Tested, no finding", not_tested: "Not yet tested", not_applicable: "Not applicable" };

export default function TestMatrix({ demo }) {
  const [rows, setRows] = useState([]);
  useEffect(() => { if (demo) return; const t = setInterval(load, 1500); load(); return () => clearInterval(t); }, [demo]);
  function load() { api.testMatrix().then(setRows).catch(() => {}); }
  if (demo) return <div className="card"><h3>Live test matrix (OWASP ID × status)</h3><p style={{ color: "var(--muted)" }}>Not available in demo mode -- no backend connected.</p></div>;
  return (
    <div className="card">
      <h3>Live test matrix (OWASP ID × status)</h3>
      <table><thead><tr><th>OWASP ID</th><th>Status</th><th>Applicable</th><th>Runs completed</th></tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r.owasp_id}><td>{r.owasp_id}</td>
            <td><span className={`status-dot ${r.status}`} />{LABEL[r.status] || r.status}</td>
            <td>{r.applicable ? "yes" : "no"}</td><td>{r.runs_completed}</td>
          </tr>))}
        </tbody>
      </table>
    </div>
  );
}
