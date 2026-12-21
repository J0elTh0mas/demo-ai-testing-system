import React from "react";
export default function Toasts({ toasts }) {
  if (!toasts.length) return null;
  return (
    <div className="toast">
      {toasts.map((t) => <div key={t.id} className="card" style={{ marginBottom: 0 }}>{t.text}</div>)}
    </div>
  );
}
