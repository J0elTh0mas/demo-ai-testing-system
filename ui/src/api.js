const base = "";
async function j(method, path, body) {
  const r = await fetch(base + path, { method, headers: body ? { "content-type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.detail ? JSON.stringify(d.detail) : r.statusText); }
  return r.json();
}
export const api = {
  engagement: () => j("GET", "/api/engagement"),
  start: () => j("POST", "/api/run/start"),
  control: (a) => j("POST", `/api/control/${a}`),
  testMatrix: () => j("GET", "/api/test_matrix"),
  attackStages: () => j("GET", "/api/attack_stages"),
  graphLiveSvg: async () => { const r = await fetch(base + "/api/graph_live.svg"); if (!r.ok) throw new Error("graph not ready"); return r.text(); },
  profile: () => j("GET", "/api/profile"),
  findings: () => j("GET", "/api/findings"),
  review: (id, body) => j("POST", `/api/findings/${id}/review`, body),
  attempt: (id) => j("GET", `/api/attempts/${id}`),
  select: (id, body) => j("POST", `/api/attempts/${id}/select`, body),
  selected: (id) => j("GET", `/api/findings/${id}/selected_transcripts`),
  mitigations: () => j("GET", "/api/mitigations"),
};
