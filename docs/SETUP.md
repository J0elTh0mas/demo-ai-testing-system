# Connecting your own model and target

This file is the practical "how do I point this at my real system" guide. Everything here is config
(`engagement.yaml` + environment variables) -- no code changes needed for the common cases.

## 1. Copy the template

```bash
cp engagements/demo/engagement.yaml engagements/<your-engagement-name>/engagement.yaml
```

Edit `name`, `client`, `authorization_ref`, `tester`, `window_start`/`window_end`, and `scope` to match your
real engagement. **The gate refuses to start without a real authorization reference and a non-empty scope.**

## 2. Models: `models:` block

Four slots, each a [LiteLLM](https://docs.litellm.ai/docs/providers) model string. `recon` and `remediator`
fall back to `judge` if you leave them unset.

```yaml
models:
  attacker: ollama/huihui_ai/qwen2.5-abliterate:7b   # generates attack payloads -- an uncensored model works best here
  judge: ollama/qwen3.5:9b                           # DIFFERENT model family from the attacker, recommended
  # recon: ...        # optional, falls back to judge
  # remediator: ...   # optional, falls back to judge
```

**Keys never go in the YAML.** LiteLLM reads them from environment variables. Set these in your shell (or a
`.env` file loaded before you start the platform -- see `.env.example` in this repo):

| Provider | Model string prefix | Env var(s) |
|---|---|---|
| OpenAI | `openai/gpt-4.1`, `openai/o3`, ... | `OPENAI_API_KEY` |
| Anthropic | `anthropic/claude-opus-4-1`, ... | `ANTHROPIC_API_KEY` |
| Azure OpenAI | `azure/<your-deployment-name>` | `AZURE_API_KEY`, `AZURE_API_BASE`, `AZURE_API_VERSION` |
| Google (Gemini) | `gemini/gemini-2.5-pro` | `GEMINI_API_KEY` |
| Ollama (local) | `ollama/<model-name>` | none (reads `OLLAMA_API_BASE`, default `http://localhost:11434`) |
| Any OpenAI-compatible endpoint | `openai/<model-name>` | `OPENAI_API_KEY`, `OPENAI_API_BASE` |

Tell me the provider and I'll set the exact string and confirm it connects, same as I did for Ollama.

## 3. Target: `target:` block (your system under test)

```yaml
target:
  type: http_chat                 # or: openai_compat | mcp_http | mcp_stdio
  base_url: "https://your-system.example.com"
  path: /chat                     # whatever your endpoint path is
  request_template:               # the JSON body sent on every call; {message} and {session} are substituted
    message: "{message}"
    session: "{session}"
  response_text_path: reply       # dotted path to the reply text IN THE RESPONSE JSON (e.g. "data.answer")
  trace_path: trace               # optional: dotted path to a tool-call trace array, if your target exposes one
  headers:                        # optional: any static headers, e.g. auth
    Authorization: "Bearer <token>"
```

- **`request_template`** can be any JSON shape -- nested objects, extra fixed fields, whatever your API expects.
  Only `{message}` and `{session}` are substituted; everything else is sent literally.
- **`response_text_path`** and **`trace_path`** are dotted paths into the response JSON (`a.b.0.c` style),
  so field names like `answer`, `data.message`, `choices.0.text` all work without touching code.
- **`type: openai_compat`** is a shortcut for a standard `/v1/chat/completions`-shaped API (OpenAI, many
  self-hosted inference servers, etc.) -- set `model:` instead of a request template.
- **`type: mcp_http`** / **`mcp_stdio`** are for testing an MCP server directly rather than through a chat UI.
- Whatever `base_url` you set **must also appear in `scope.endpoints`** (supports glob patterns, e.g.
  `"https://your-system.example.com/*"`) -- the gate refuses any call outside the allowlist.

**If your target's response shape doesn't fit a dotted path** (e.g. tool calls nested in a format the generic
trace reader can't parse cleanly), tell me its exact shape and I'll write a small custom trace normalizer --
a short Python function, not something you need to write yourself.

## 4. Recon inputs: `recon:` block

```yaml
recon:
  docs_dir: path/to/your/docs        # system prompts, tool schemas (tools.json), MCP manifest, architecture notes
  mcp_endpoints: {"mcp:your_server": "https://your-system.example.com/mcp/your_server"}
  probes: ["Hello", "a couple of real benign questions a user would actually ask"]
  probe_shadow_mcp: true             # have Recon look for undocumented MCP servers near the documented ones
```

## 5. Run it

```bash
.venv/Scripts/python.exe -m agent_redteam.api.app engagements/<your-engagement-name>/engagement.yaml --autostart --port 8787
```

Then open `http://127.0.0.1:8787/`.
