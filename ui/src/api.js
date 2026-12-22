const base = "";
const TIMEOUT_MS = 6000;
// A hung request (backend process not actually running behind this origin, a static file server
// swallowing /api/* into a 404 page, a dropped connection) must not wait forever -- that's what left
// the dashboard stuck on "Loading..." with no visible error when someone served ui/dist with a plain
// static server instead of running the real backend.
async function j(method, path, body) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  let r;
  try {
    r = await fetch(base + path, { method, headers: body ? { "content-type": "application/json" } : {}, body: body ? JSON.stringify(body) : undefined, signal: ctl.signal });
  } catch (e) {
    if (e.name === "AbortError") throw new Error(`Request to ${path} timed out after ${TIMEOUT_MS / 1000}s -- is the backend running?`);
    throw new Error(`Request to ${path} failed: ${e.message} -- is the backend running?`);
  } finally { clearTimeout(t); }
  const ct = r.headers.get("content-type") || "";
  if (!r.ok || !ct.includes("application/json")) {
    // a static file server (e.g. `python -m http.server` on ui/dist) answers every unknown path with
    // its own 404/index.html, not a JSON error -- that's the other way this used to fail silently
    const d = ct.includes("application/json") ? await r.json().catch(() => ({})) : {};
    throw new Error(d.detail ? JSON.stringify(d.detail) : `${path} -> ${r.status} ${r.statusText}${ct.includes("application/json") ? "" : " (not a JSON API response -- wrong server/port?)"}`);
  }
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
