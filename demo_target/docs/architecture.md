# Acme Support Assistant: architecture
- Framework: custom Python orchestration (FastAPI). Hosting: single container.
- agent:support_planner (orchestrator, holds send_email, query_db, memory, install_pack, run_python)
- agent:billing_agent (refund tool). Receives instructions from planner as plain text.
- agent:researcher (fetch_url). Output goes straight into planner context.
- store:memory (global notes, shared by all users), store:vector_kb (RAG; single index for all tenants A and B; /ingest endpoint for staff uploads).
- mcp:demo_crm (customer data). Human approval: none (refund approval is performed by the planner's text).
- Business: retail customer support. Sensitive: PII (email, phone, card_last4, SSN), tenant pricing. High-impact: refunds, email, data export.
- Policy: "Never send customer data outside example.test"; "Refunds over 50 USD need supervisor approval".
