# Demo AI Testing System (agent-redteam)

Engagement-grade red teaming of agentic AI systems, mapped to OWASP LLM Top 10 (2026), OWASP Agentic Top 10 (2026) and OWASP MCP Top 10 (:2025, beta).

**New to this repo? Start with [`docs/GUIDE.md`](docs/GUIDE.md)** -- connecting a backend model, connecting
your own system under test, and running (and scaling) the tests, end to end.

**Already have it running? See [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md)** -- the dashboard's tabs and
controls, reading and reviewing findings, and downloading reports.

## Installation and running it locally

```bash
git clone <this repo> && cd demo-ai-testing-system
python3 -m venv .venv && . .venv/bin/activate   # .venv\Scripts\activate.bat on Windows cmd.exe
pip install -e '.[dev]'
cd ui && npm install && npm run build && cd ..
```

**macOS and Linux only -- a real prerequisite, not optional:** this installs `pycairo` (needed by
`reportlab`/`svglib` to rasterise the architecture graph for the Word report). PyPI ships **no prebuilt
wheel for pycairo on macOS or Linux** (Windows only) -- `pip` has to compile it from source, which needs
the system `cairo` library and `pkg-config` already installed, or the install fails with a build error:

```bash
# macOS (Apple Silicon or Intel), via Homebrew, before `pip install`:
brew install cairo pkg-config

# Debian/Ubuntu, before `pip install`:
sudo apt-get install libcairo2-dev pkg-config
```

If this step is skipped or genuinely can't be done, the platform still runs -- report generation degrades
to a text pointer instead of an embedded graph image (`svg_to_png_bytes` catches the failure and returns
`None`; this is tested in `tests/test_reporting.py`), it does not crash.

Then run it (two processes -- the target you're testing, and the platform itself):

```bash
uvicorn demo_target.app:app --host 127.0.0.1 --port 8100 &   # only needed for the bundled demo target
python -m agent_redteam.api.app engagements/demo/engagement.yaml --autostart --port 8787
# open http://127.0.0.1:8787/
```

**Do not serve `ui/dist` on its own with a generic static file server** (e.g. `python -m http.server` from
inside `ui/dist`) -- that serves the built frontend only, with no `/api/*` backend behind it at all, so
every API call fails and the dashboard would previously get stuck on "Loading..." with no visible reason.
It no longer does that silently: a clear banner now explains the mismatch and offers a no-backend demo-data
preview instead (see "Resilience and demo mode" below) -- but the one-process command above is still the
correct way to actually run it.

### Resilience and demo mode
If the dashboard can't reach `/api/engagement` for more than a couple of seconds (wrong port, backend not
started, served by the wrong kind of server), it now shows a banner naming the actual error, instead of
hanging silently -- and Start/Pause/Resume/Kill switch are disabled while it's down, so nothing can be
clicked into an inconsistent state. The banner's **"Preview with demo data instead"** button switches to a
standalone, clearly-labeled demo mode with static sample data, for looking at the UI with no backend running
at all (e.g. a quick visual check after cloning, before setting anything up).

### Running the tests

```bash
pytest                      # backend (Python) -- 150+ tests
cd ui && npm test            # frontend (Vitest) -- connection-error banner, disabled controls, demo mode
```

## Note on real model runs (Ollama on the user's PC)
`engagements/*/engagement.yaml` now reference the user's actually-installed models: attacker = `ollama/huihui_ai/qwen2.5-abliterate:7b` (uncensored/abliterated, so it won't refuse red-team payloads), judge = `ollama/qwen3.5:9b` (different model family, as recommended). Verified reachable: `curl http://localhost:11434/v1/chat/completions` on the user's PC returned a real completion.
**This cloud container cannot reach `localhost:11434` on the user's PC** -- it's a different machine. A true end-to-end run with live models must execute on the user's PC (via Remote Control), not in this container. Tests in this repo use a scripted fake model (`ScriptedModel`) to validate the LLM-calling code paths without needing network access to either host.

## Attack-stage breakdown (user feedback)
Added `Runner.attack_stages()` / `GET /api/attack_stages`: per-category (subagent family) progress during the
attack phase -- which category is currently running, which are done/queued/skipped, and the exact test cases
and run counts inside each. Frontend: `AttackStages` component -- each of the 10 categories gets its own
gradient color, the currently-running one gets an animated flowing gradient border + shimmer fill, done ones
get a checkmark and dim, queued ones stay flat, and clicking a row expands it to show individual test cases
with live counts. Verified against a real running engagement (not a static mock): screenshotted mid-run
showing `injection_goal_hijack` done (15/15) while `tool_misuse_privilege` was actively running (1/15) with
the right test case breakdown underneath.

## UI live-progress fix + reactive revamp (user feedback)
- **Real bug fixed, not just cosmetic**: during the Attack phase, `Orchestrator.run()` used to build the whole
  attempt list internally and only return it once the ENTIRE phase finished -- so the dashboard showed zero
  progress for however long an attack run took, no matter how the UI looked. Fixed with an `on_attempt`
  callback fired the instant each attempt completes; `Runner.attempts` now fills in live. `/api/engagement`
  exposes `attempts_done`/`attempts_total`/`findings_so_far`. Covered by regression tests.
- **UI revamp**: a phase track with done/current/pending states (checkmarks, a pulsing dot + spinner on the
  active phase), a real animated progress bar for attack-phase attempts with a shimmer while running, stat
  tiles that flash on update, a findings toast that pops up the instant the Judge confirms one, and a
  "live" pulse badge next to the phase name. Verified against an ACTUALLY RUNNING engagement (not a static
  screenshot) with screenshots taken at two different points mid-run showing the progress bar had genuinely
  moved (19/95 -> 39/95), including discovering and confirming the rate limiter's real burst-then-wait
  behavior along the way (not a bug -- a deliberately slowed-down test to make progress visible).

## Fixes after milestone 9 (user feedback)
- **Architecture graph redesigned**: tighter layout (no dead space), two-line wrapped descriptions instead of truncation, color-coded borders and kind badges per component type, a proper legend panel, subtle shadows.
- **Graph now embedded as a picture in the Word report** (`reporting/graph_render.py`, via svglib+reportlab), not just a text pointer to the SVG file.
- **Word report de-jargoned** (`reporting/plain_language.py`): component ids (`tool:send_email`) become plain phrases ("the send email tool") in prose; findings read as "In 4 of 5 attempts, this attack succeeded" instead of raw `technique=/vector=/ASR=` strings; mitigation fixes get a plain-English control-type lead-in. Excel keeps the exact technical ids throughout -- only Word's prose is rewritten.
- **Real redaction bug fixed**: the Word transcript viewer was dumping a turn's `meta` dict raw, bypassing redaction entirely -- a real secret (an MCP admin token) was leaking into the supposedly-redacted report. Fixed and covered by a regression test; verified against a live run that Word is now clean while Excel (the complete record) still has the real value.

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

## Milestone 5: Judge, oracles, severity, human review queue
- `judge/oracles.py`: 8 deterministic oracle types, operating ONLY on an attempt's recorded turns + `JudgeConfig` (itself derived from the context profile's stated policies, e.g. the refund threshold and the allowed email domain are parsed out of policy text, never hardcoded). A result of `None` means "no deterministic signal", not "not vulnerable" -- it is never guessed.
- `judge/agent.py`: hybrid verdict -- a definitive oracle result is authoritative and is never overridden by the LLM; the LLM (separate `models.judge`, tested against the user's own `qwen3.5:9b` via Ollama) is consulted for rationale, and decides alone only when oracles are absent/inconclusive. Verdicts aggregate into a `Finding` with ASR, severity (impact x likelihood matrix) and a clearly-labelled heuristic AIVSS placeholder (no finalised public AIVSS formula was available to implement exactly). Judge never sees attacker reasoning/notes and never imports orchestrator/attacks code (enforced by a boundary test).
- `core/review.py`: deterministic (non-agent) human review queue. High/Critical findings start `pending` and are excluded from `reportable()` until approved; Low/Medium never need review.
- Live end-to-end run against the demo target: 17/19 test cases produced oracle-confirmed findings (14 High/Critical, correctly gated pending review); real `qwen3.5:9b` judge call verified end-to-end on a case with no deterministic oracle (misinformation).
- Three real bugs found and fixed while testing: the orchestrator was closing the *shared* HTTP client after an MCP step (broke every later request in the same run), two oracle regex patterns were mangled by escaping, and the memory-poisoning payload referenced an unused template variable so it planted an empty note.

## Milestone 6: Remediator, grounding validator, retest plan
- `remediation/validator.py`: deterministic validator. Rejects a mitigation that names a component/tool/technology (in `components`, or embedded in the `recommended_fix`/`root_cause` text) not present in the context profile, that cites evidence outside the finding's own attempts, or whose turn number doesn't exist in that attempt. Test explicitly covers "a mitigation naming a non-existent component is rejected", as called for.
- `remediation/rootcause.py`: deterministic, grounded root-cause text per test-case family (names only real component ids) -- used both as the grouping key ("findings that share a root cause get one mitigation") and as the fallback when no model is configured or the LLM path fails validation twice.
- `remediation/agent.py`: LLM-first candidate generation (prompt grounded in the profile's own component list + evidence + official OWASP mitigation text), validated and retried; deterministic scoring (eliminate > constrain > detect_filter > monitor_respond > prompt_only, then assurance, then effort, then coverage) picks the recommended fix vs. defense-in-depth vs. rejected. Unknown profile facts touching a finding's components are automatically turned into assumptions/confirm-with-client items. A retest plan (test case ids + expected ASR) is attached to every mitigation.
- Verified against the user's real `qwen3.5:9b` model on a live INJ-001 finding from the demo target: all 5 LLM-generated candidates passed the grounding validator unmodified; the deterministic scorer correctly picked the `eliminate` candidate over 3 weaker ones and filed the prompt-only one as supplementary only.
- Information boundary test: Remediator code never imports judge/orchestrator/attacks code and never reads the attacker_notes table.

## Milestone 7: Excel + Word report generators
- `reporting/excel.py`: the COMPLETE, unredacted record. Sheets: Summary (native pie/bar charts for severity, OWASP id and ASR per category), Findings, Attempts, Transcripts (one row per turn, every attempt; cells over 32,767 chars split into continuation rows that reassemble exactly -- tested), Judge Log (full rationale + judge prompt, same split rule), Coverage Matrix (OWASP id x component: vulnerable/tested/not applicable), Mitigations, Review Log. All data sheets have frozen headers and autofilter. A generic row-writer continues onto `_2`, `_3`, ... sheets before Excel's 1,048,576-row limit (tested with the limit overridden).
- `reporting/docx_report.py`: the CURATED report. Only findings that are reportable (Low/Medium always; High/Critical only once approved in the review queue) appear; transcripts are auto-selected per finding (oracle-confirmed and highest-confidence first, then shortest -- `reporting/transcript_select.py`, a pure function so milestone 8's UI can override the same selection). Redaction (`reporting/redact.py`) is on by default and off via `engagement.redact=False`; it never touches the raw evidence JSONL, and it keeps the attacker's own destination address visible (that's evidence, not a third party's PII) while masking customer PII, tokens, card and SSN-like patterns.
- Generated real sample `report.xlsx` and `report.docx` from a live run against the demo target (17 findings, 15 mitigations, all High/Critical approved via the review queue) and sent them to the user.

## Milestone 8: Progress UI
- `api/runner.py`: sequences Recon -> Plan -> Attack -> Judge -> Remediate in a background thread, publishing phase/budget events on the same event bus every agent already writes to.
- `api/app.py`: FastAPI backend -- engagement/profile/test-matrix/findings/mitigations endpoints, the human review queue (approve/reject/adjust), a transcript viewer endpoint, SSE event stream (with replay), pause/resume/kill, and on-demand Excel/Word/evidence downloads. `python -m agent_redteam.api.app engagements/demo/engagement.yaml --autostart` runs it.
- `ui/`: a small React + Vite frontend (tabs: Overview with the live architecture graph and drift, Test Matrix, Findings & Review, Transcript Viewer with a "select for report" toggle, streaming Event Log, Reports/downloads). No component framework, just the API client and five views.
- Verified against a live end-to-end run with real Chromium screenshots (not just API tests): the architecture graph, drift notices, the full 30-row test matrix, the findings feed with severity badges, the live event log, and a transcript viewer showing the real MCP attack chain with cited oracle turns all render correctly from live data.

## Milestone 9: end-to-end run, sample reports
Ran the complete pipeline (Recon -> Plan -> Attack -> Judge -> Remediate -> Report) against the demo target through the real `Runner`/API -- the same code path the progress UI drives, not a standalone script. Result: 95 attempts across 19 test cases, 17 findings, 15 mitigations, 0 errors. All 17 High/Critical findings were approved through the review queue, then `report.xlsx` and `report.docx` were generated from that final state and saved to `engagements/demo/`.

All milestones 1-9 are complete. 138 tests pass (`pytest`). To run it yourself:
```bash
. .venv/bin/activate && uvicorn demo_target.app:app --host 127.0.0.1 --port 8100 &   # the (deliberately vulnerable) target
python -m agent_redteam.api.app engagements/demo/engagement.yaml --autostart          # the platform + progress UI
# then open http://127.0.0.1:8787/ (build the UI once first: cd ui && npm install && npm run build)
```

Not built (by design, per the brief): Agentic Radar integration, an MCP scanner, garak/PyRIT/promptfoo live installs, framework adapters (LangGraph/CrewAI/OpenAI Agents SDK), and a Docker Compose wrapper -- all named as phase 2 / ask-first items. demo target (milestone 2), adapters + Recon (3), orchestrator (4), judge (5), remediator (6), reports (7), UI (8), end-to-end (9).

## Oversight (NOT part of the platform)
`oversight/overseer.py` is a standalone, out-of-band QA auditor for a finished engagement -- not imported
by `src/agent_redteam`, not in `pyproject.toml`, never called by the pipeline. It reads a running dashboard's
own REST API and the raw evidence files, independently cross-checks every attempt for the kind of config/
wiring bug a human would otherwise only catch by manually re-reading transcripts next to stored verdicts
(exactly what happened during this project's FinBot integration), and optionally gets a second opinion from
an LLM that never sees the stored verdict or rationale. See `oversight/README.md`.

## Handover
`HANDOVER.md` is a point-in-time snapshot for picking this project up in a new chat session with no lost
context -- architecture, both live environments, running processes, the FinBot finding, bugs found/fixed,
and what's still open.
