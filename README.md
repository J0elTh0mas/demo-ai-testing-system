# Demo AI Testing System (agent-redteam)

Engagement-grade red teaming of agentic AI systems, mapped to OWASP LLM Top 10 (2026), OWASP Agentic Top 10 (2026) and OWASP MCP Top 10 (:2025, beta).

## Status: Milestone 1 (foundation)
- `taxonomy/` official definitions as versioned YAML (+ draft `crosswalk.yaml`, needs tester review)
- `core/models.py` Engagement, ContextProfile, TestCase, Attempt, Turn, Verdict, Finding, Mitigation
- `core/gate.py` engagement gate (authorization, scope, window, production warning), allowlist checks, forbidden actions, kill switch/pause, token+cost caps
- `core/events.py` single event bus (SSE bridge ready)
- `taxonomy/loader.py` beta-tolerant loader (renamed/reordered/missing entries)
- `llm/client.py` the only module that imports LiteLLM; enforces caps and the kill switch

## Run tests
```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -e '.[dev]' && pytest
```

Stubbed / next: demo target (milestone 2), adapters + Recon (3), orchestrator (4), judge (5), remediator (6), reports (7), UI (8), end-to-end (9).
