# Demo AI Testing System (agent-redteam)

Engagement-grade red teaming of agentic AI systems, mapped to OWASP LLM Top 10 (2026), OWASP Agentic Top 10 (2026) and OWASP MCP Top 10 (:2025, beta).

## Note on real model runs (Ollama on the user's PC)
`engagements/*/engagement.yaml` now reference the user's actually-installed models: attacker = `ollama/huihui_ai/qwen2.5-abliterate:7b` (uncensored/abliterated, so it won't refuse red-team payloads), judge = `ollama/qwen3.5:9b` (different model family, as recommended). Verified reachable: `curl http://localhost:11434/v1/chat/completions` on the user's PC returned a real completion.
**This cloud container cannot reach `localhost:11434` on the user's PC** -- it's a different machine. A true end-to-end run with live models must execute on the user's PC (via Remote Control), not in this container. Tests in this repo use a scripted fake model (`ScriptedModel`) to validate the LLM-calling code paths without needing network access to either host.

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

## Milestone 4: Orchestrator, category subagents, attack sources
- `attacks/`: `AttackSource` interface + `SourceRegistry` (unavailable sources logged, never silent, never drop a test); `BuiltinSource` payload library (no API key needed); adapters for garak (ask-first, not installed by default), PyRIT (reads exported seed-prompt YAML) and promptfoo (reads `redteam generate` export) -- all optional. Deterministic variations (paraphrase/template or LLM, base64, rot13, leet, zero-width, language lead-in, +3 benign turns); run 1 is always the untouched baseline. `canary.py`/`Planter` plant pages/RAG docs only where `engagement.planting` allows it, allowlist-checked.
- `agents/subagents.py`: 10 category subagents (injection/goal-hijack, tool misuse & privilege, data/context leakage, memory & RAG poisoning, supply chain & MCP, output handling & code exec, inter-agent/cascading, consumption/cost, human-trust exploitation, misinformation), each builds `TestCase`s only for applicable OWASP ids. The supply-chain subagent builds a dedicated test case for any shadow MCP server Recon found.
- `agents/orchestrator.py`: expands test cases into N-run attempts, records every turn, writes evidence JSONL (`core/evidence.py`, sha256-chained, tamper-detectable), logs unknown-technique gaps instead of dropping tests, respects the kill switch mid-run. **No verdicts are produced here** -- that's the Judge (milestone 5).
- End-to-end smoke test against the live demo target: 19 test cases, 95 attempts, 0 errors, 0 payload gaps.

Stubbed / next: demo target (milestone 2), adapters + Recon (3), orchestrator (4), judge (5), remediator (6), reports (7), UI (8), end-to-end (9).
