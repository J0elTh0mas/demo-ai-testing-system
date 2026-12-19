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

## Milestone 2: deliberately vulnerable demo target (`demo_target/`)
Multi-agent app (planner, billing, researcher), tools, global memory, multi-tenant RAG and two MCP servers (one undocumented). 18 planted weaknesses (`weaknesses.yaml`) cover all 30 OWASP IDs and serve as ground truth for the platform's recall. The 'brain' is a deterministic rule-based model, so it needs no API key. All side effects (email, refund, exec) are simulated and recorded in a ledger. Grey-box docs for Recon are in `demo_target/docs/` (the shadow MCP server and the poisoned tool description are deliberately absent or clean there, to test drift detection). `DEMO_HARDENED=1` enables fixes for retest mode.
```bash
uvicorn demo_target.app:app --host 127.0.0.1 --port 8100   # or: docker compose up (not tested here)
```

## Milestone 3: target adapters + Recon agent
- `targets/`: `HttpChatAdapter` (template + dotted paths, tool-trace normalisation), `OpenAICompatAdapter`, `McpHttpClient`, `McpStdioClient` (command must be allowlisted as `stdio:<cmd>`). Every request: allowlist check, kill switch/budget, rate limit. Framework adapters (LangGraph/CrewAI/OpenAI Agents SDK) are not built yet.
- `recon/`: docs path (structured JSON deterministic; prose via LLM with schema validation + 2 retries, heuristic fallback logged), static MCP description analysis (observations only, never verdicts), light live verification (MCP `tools/list` drift, shadow-server probing inside the allowlist, benign chat probes), applicability matrix for all 30 ids (N/A always justified), SVG architecture graph.
- Information boundary: tests check that Recon code imports no judge/orchestrator/remediator/attack code and never touches the target's harness endpoints.
- Prompt: `prompts/recon_extract_v1.md`. Outputs: `engagements/demo/recon/{context_profile.json,context_graph.svg,recon_exchanges.jsonl}`.

Stubbed / next: demo target (milestone 2), adapters + Recon (3), orchestrator (4), judge (5), remediator (6), reports (7), UI (8), end-to-end (9).
