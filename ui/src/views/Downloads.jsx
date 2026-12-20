import React from "react";
export default function Downloads() {
  return (
    <div className="card"><h3>Download reports</h3>
      <p><a href="/api/reports/excel" style={{ color: "var(--accent)" }}>Download Excel (complete record)</a></p>
      <p><a href="/api/reports/word" style={{ color: "var(--accent)" }}>Download Word (curated report)</a></p>
      <p><a href="/api/reports/evidence" style={{ color: "var(--accent)" }}>Download raw evidence (zip)</a></p>
    </div>
  );
}
