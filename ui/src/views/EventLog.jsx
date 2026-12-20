import React from "react";
export default function EventLog({ events }) {
  return (
    <div className="card"><h3>Streaming event log</h3>
      <div className="eventlog">
        {events.map((e, i) => <div key={i} className="ev">#{e.seq} <b>{e.type}</b> ({e.source}) {JSON.stringify(e.data)}</div>)}
        {events.length === 0 && <div className="ev">Waiting for events…</div>}
      </div>
    </div>
  );
}
