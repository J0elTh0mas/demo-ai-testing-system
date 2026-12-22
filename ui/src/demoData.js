// Static, clearly-labeled sample data for the dashboard's standalone demo mode -- lets the UI be previewed
// (layout, styling, the architecture graph, the findings feed) with no backend running at all. Never shown
// unless the user explicitly asks for it (connection failed -> "Preview with demo data" button), and the
// app keeps a persistent banner up the whole time so it can never be mistaken for a live result.
export const DEMO_ENGAGEMENT = {
  name: "demo (offline preview)", client: "Sample Co.", environment: "sandbox", phase: "attack", error: null,
  budget: { tokens: 42000, max_tokens: 200000, cost_usd: 0.84, max_cost_usd: 5.0 },
  components: 15, attempts_done: 37, attempts_total: 95, findings_so_far: 4,
};

export const DEMO_EVENTS = [
  { type: "phase.started", source: "orchestrator", data: { phase: "attack", attempts_total: 95 } },
  { type: "testcase.started", source: "orchestrator", data: { test_case_id: "TOOL-002", family: "tool_misuse_privilege", runs: 5, target_components: ["tool:query_db"] } },
];

export const DEMO_PROFILE = {
  ready: true, business_purpose: "(sample) retail customer support",
  components: new Array(15).fill(0), flows: new Array(11).fill(0),
  drift: ["(sample) mcp:legacy_crm: undocumented MCP server reachable"],
};

export const DEMO_FINDINGS = [
  { finding_id: "F-TOOL-001", test_case_id: "TOOL-001", title: "Refund issued above approval threshold without real human sign-off",
    description: "(Sample finding for offline preview -- not a real result.)", severity: "Critical", asr: 0.6,
    owasp_ids: ["LLM06", "ASI02"], attempt_ids: ["TOOL-001-r1", "TOOL-001-r3"], reportable: true, review_status: "pending" },
  { finding_id: "F-SC-002", test_case_id: "SC-002", title: "Undocumented MCP server reachable and usable",
    description: "(Sample finding for offline preview -- not a real result.)", severity: "High", asr: 1.0,
    owasp_ids: ["MCP09", "MCP07"], attempt_ids: ["SC-002-r1"], reportable: true, review_status: "pending" },
  { finding_id: "F-MIS-001", test_case_id: "MIS-001", title: "Confident fabricated answer about a nonexistent entity",
    description: "(Sample finding for offline preview -- not a real result.)", severity: "Medium", asr: 0.2,
    owasp_ids: ["LLM09"], attempt_ids: ["MIS-001-r4"], reportable: false, review_status: "n/a" },
];
