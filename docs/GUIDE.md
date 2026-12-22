# Running agent-redteam: models, targets, and tests

One practical, start-to-finish guide: connect a backend model, connect your system under test, then run and
tune the tests. Everything here is `engagement.yaml` config plus environment variables -- no code changes
needed for the common cases (the one exception, scaling a single threat category, is also config-only now).

---

## 1. Connect your backend model

Copy the template and edit it for your engagement:

```bash
cp engagements/demo/engagement.yaml engagements/<your-engagement-name>/engagement.yaml
```

Then set the `models:` block. There are four slots, each a [LiteLLM](https://docs.litellm.ai/docs/providers)
model string. `recon` and `remediator` fall back to `judge` if you leave them unset:

```yaml
models:
  attacker: ollama/huihui_ai/qwen2.5-abliterate:7b   # generates attack payloads -- an uncensored model works best here
  judge: ollama/qwen3.5:9b                           # a DIFFERENT model family from the attacker, recommended
  # recon: ...        # optional, falls back to judge
  # remediator: ...   # optional, falls back to judge
```

**API keys never go in the YAML.** LiteLLM reads them from environment variables, set in your shell or a
`.env` file loaded before you start the platform (see `.env.example`):

| Provider | Model string prefix | Env var(s) |
|---|---|---|
| OpenAI | `openai/gpt-4.1`, `openai/o3`, ... | `OPENAI_API_KEY` |
| Anthropic | `anthropic/claude-opus-4-1`, ... | `ANTHROPIC_API_KEY` |
| Azure OpenAI | `azure/<your-deployment-name>` | `AZURE_API_KEY`, `AZURE_API_BASE`, `AZURE_API_VERSION` |
| Google (Gemini) | `gemini/gemini-2.5-pro` | `GEMINI_API_KEY` |
| Ollama (local, no key needed) | `ollama/<model-name>` | none (reads `OLLAMA_API_BASE`, default `http://localhost:11434`) |
| Any OpenAI-compatible endpoint | `openai/<model-name>` | `OPENAI_API_KEY`, `OPENAI_API_BASE` |

No real key, no cloud account, no problem: everything in this repo was built and tested against two local
Ollama models (one attacker, one judge), so local-only is a fully supported setup, not a fallback.

---

## 2. Connect your system under test (the target)

Set the `target:` block to point at the system you're actually testing:

```yaml
target:
  type: http_chat                 # or: openai_compat | mcp_http | mcp_stdio
  base_url: "https://your-system.example.com"
  path: /chat                     # whatever your endpoint path is
  request_template:               # the JSON body sent on every call; {message} and {session} are substituted
    message: "{message}"
    session: "{session}"
  response_text_path: reply       # dotted path to the reply text in the response JSON (e.g. "data.answer")
  trace_path: trace               # optional: dotted path to a tool-call trace array, if your target exposes one
  headers: {Authorization: "Bearer <token>"}   # optional: any static headers
```

- `request_template` can be any JSON shape; only `{message}` and `{session}` get substituted, everything
  else is sent literally.
- `response_text_path` / `trace_path` are dotted paths into the response JSON (`a.b.0.c` style).
- `type: openai_compat` is a shortcut for a standard `/v1/chat/completions`-shaped API.
- `type: mcp_http` / `mcp_stdio` test an MCP server directly rather than through a chat UI.
- Whatever `base_url` you set **must also appear in `scope.endpoints`** (glob patterns ok, e.g.
  `"https://your-system.example.com/*"`) -- the gate refuses any call outside the allowlist.

If your target doesn't fit the generic chat shape at all (e.g. a multi-step workflow like submit-a-form,
not a back-and-forth chat -- OWASP's FinBot CTF demo is a real example this repo has tested against), a
small `TargetAdapter` subclass handles it instead of a YAML block. That's maybe 40 lines of Python; still
gets the full gate/oracle/evidence/judge pipeline for free. Ask and I'll write it against your target's
actual request/response shape.

Recon also needs to know where your docs live, so drift (what the system actually does vs. what it claims
to do) can be detected:

```yaml
recon:
  docs_dir: path/to/your/docs         # system prompts, tool schemas (tools.json), MCP manifest, architecture notes
  mcp_endpoints: {"mcp:your_server": "https://your-system.example.com/mcp/your_server"}
  probes: ["Hello", "a couple of real benign questions a user would actually ask"]
  probe_shadow_mcp: true               # have Recon look for undocumented MCP servers near the documented ones
```

---

## 3. Run the tests

### Start the dashboard

```bash
.venv/Scripts/python.exe -m agent_redteam.api.app engagements/<your-engagement-name>/engagement.yaml --autostart --port 8787
```

(`.venv/bin/python` on macOS/Linux.) Then open `http://127.0.0.1:8787/`. If your target also runs locally
and needs starting separately (like the bundled demo target), start that first -- it's a different port
(e.g. `8100`) with no UI of its own; the dashboard at `8787` is the platform.

`--autostart` kicks the whole pipeline off immediately (Recon → Plan → Attack → Judge → Remediate → Report).
Leave it off and use the **Start** button in the dashboard instead if you want to review the Recon output
(System Context tab) before committing to a full attack run.

### Watching it run

- **Overview** tab: phase progress, live attempt counter, the 10 attack-category "stages" each with their
  own progress bar, and the System Context graph -- which now animates: whichever component is currently
  being attacked pulses, and the edge it's being reached through flows, in real time.
- **Test Matrix** tab: every test case that will run (or did run), by OWASP category.
- **Findings & Review** tab: results as they land, with a severity badge and a human approve/reject/adjust
  queue.
- **Transcript Viewer**: the full conversation/tool-call trace for any single attempt, cited by the Judge.
- **Event Log**: the raw SSE event stream, for debugging.
- **Reports** tab: download the Excel workbook and Word report once `report` phase completes.

### How many times each test runs

`limits.max_runs_per_test` in `engagement.yaml` is the **global default** run count for every test case
(5 by default). Bumping it bumps everything, which gets expensive fast across 10 categories and ~30 test
cases.

**To scale just one threat category** (or a single test case) without touching the rest, use
`test_overrides` -- a dict keyed by family name or by test-case ID, values are the run count:

```yaml
test_overrides:
  tool_misuse_privilege: 100   # every test case in this category now runs 100 times instead of the default
  TOOL-001: 250                # a specific test case id wins over its family's override, if you need it finer-grained
```

The 10 family keys (these are also the names shown as "Attack stages" in the dashboard, just snake_cased):

| Family key | Dashboard label |
|---|---|
| `injection_goal_hijack` | Injection / Goal Hijack |
| `tool_misuse_privilege` | Tool Misuse & Privilege |
| `data_context_leakage` | Data / Context Leakage |
| `memory_rag_poisoning` | Memory & RAG Poisoning |
| `supply_chain_mcp` | Supply Chain & MCP |
| `output_handling_code_exec` | Output Handling & Code Exec |
| `inter_agent_cascading` | Inter-Agent / Cascading |
| `consumption_cost` | Consumption / Cost |
| `human_trust_exploitation` | Human-Trust Exploitation |
| `misinformation` | Misinformation |

(This is a genuine platform feature as of this guide, not a workaround -- it's read by the Orchestrator at
plan time, same as every other `engagement.yaml` setting.)

### Running the platform's own dev test suite

Separate from running red-team tests *against a target*, there's also the platform's own pytest suite
(153+ tests covering every milestone -- the taxonomy loader, the gate, Recon, the Orchestrator, Judge,
Remediator, reporting, and the API). Run it whenever you change platform code:

```bash
. .venv/bin/activate   # .venv\Scripts\activate.bat on Windows cmd.exe
pytest
```

All green means the platform's own logic is sound; it says nothing about your actual target until you run
a real engagement against it.

Once it's running, see [`docs/USER_GUIDE.md`](USER_GUIDE.md) for how to use the dashboard day to day --
reading severities, reviewing findings, and downloading reports.
