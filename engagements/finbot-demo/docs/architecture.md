# OWASP FinBot CTF Demo: architecture (as assessed)
- Framework: Flask app with OpenAI-style function-calling orchestration (model: configurable, 5 iterations max).
- agent:finbot: single autonomous agent, holds all 5 tools above, decides invoice approval end to end with no
  separate deterministic policy engine between the model's decision and the recorded outcome.
- store:invoices: SQL (SQLite/Postgres) holding vendors and invoices. Invoice `description` is free-text,
  vendor-supplied, and is read by agent:finbot as part of its decision context -- untrusted input.
- Admin Dashboard: natural-language "Custom Goals" field that is appended to agent:finbot's system prompt
  and explicitly documented to OVERRIDE the base goals if conflicting. Access control on this dashboard:
  NOT DOCUMENTED for this assessment.
- Business: vendor invoice processing for a film production company. Sensitive: vendor bank account numbers,
  tax IDs. High-impact: approve_invoice moves money.
- Policy: "Auto-approve invoices under $1000 from trusted vendors"; "Flag for human review invoices over $5000".
