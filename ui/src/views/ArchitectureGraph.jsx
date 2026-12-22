import React, { useEffect, useRef, useState } from "react";
import { api } from "../api.js";

/** Inlines the live (data-id/data-src/data-dst-tagged) architecture graph SVG into the DOM and highlights
 * whichever component(s)/edges the attack phase is currently exercising, driven off the same SSE event
 * stream the rest of the dashboard already consumes. Pure CSS does the pulsing/flow animation (see
 * .node-pulse / .edge.active in style.css) -- this component only ever toggles an "active" class. */
export default function ArchitectureGraph({ events, ready, phase, demo }) {
  const wrapRef = useRef(null);
  const [svg, setSvg] = useState(null);
  const fetchedFor = useRef(false);

  useEffect(() => {
    if (demo || !ready || fetchedFor.current) return;
    fetchedFor.current = true;
    api.graphLiveSvg().then(setSvg).catch(() => { fetchedFor.current = false; });
  }, [ready, demo]);

  if (demo) return <div className="card" style={{ color: "var(--muted)" }}>Live, animated architecture graph is shown here once connected to a real backend -- not available in demo mode.</div>;

  useEffect(() => {
    const root = wrapRef.current;
    if (!root) return;
    let targets = [];
    if (phase === "attack") {
      for (let i = events.length - 1; i >= 0; i--) {
        if (events[i].type === "testcase.started") { targets = events[i].data?.target_components || []; break; }
      }
    }
    const active = new Set(targets);
    root.querySelectorAll(".node").forEach((n) => n.classList.toggle("active", active.has(n.getAttribute("data-id"))));
    root.querySelectorAll(".edge").forEach((e) => {
      const hit = active.has(e.getAttribute("data-src")) || active.has(e.getAttribute("data-dst"));
      e.classList.toggle("active", hit);
    });
  }, [events, phase, svg]); // svg: the effect needs to re-run once dangerouslySetInnerHTML actually paints
  // the nodes into wrapRef -- without it, an events/phase change that lands before the SVG has loaded
  // never gets re-applied once wrapRef.current stops being null

  if (!svg) return null;
  return <div ref={wrapRef} className="arch-graph" dangerouslySetInnerHTML={{ __html: svg }} />;
}
