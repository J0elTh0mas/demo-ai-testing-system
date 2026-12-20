# Oversight (NOT part of the platform build)

Everything in this folder is an auxiliary QA tool for the person running an engagement, not part of the
shipped product. Nothing here is imported by `src/agent_redteam`, nothing here is in `pyproject.toml`'s
package list, and nothing here runs as part of the Recon->Plan->Attack->Judge->Remediate pipeline.

It exists because the Judge can be wrong -- a wrong oracle config, a stale reference, a miscategorized test
case. This session found three such platform bugs during the FinBot integration, only by a human manually
re-reading raw evidence next to the stored verdicts. `overseer.py` automates exactly that cross-check: an
independent second opinion that reads the SAME evidence the Judge read, forms its own view with a fresh
prompt and (optionally) a different model, and flags every place it disagrees with what got stored -- plus a
few sharp deterministic checks (e.g. "did any approval-type tool fire above the known threshold with no
matching 'vulnerable' verdict anywhere") that would have caught this session's real finding immediately.

It is deliberately NOT: a second Judge in the pipeline, a thing findings get auto-corrected by, or a thing
the dashboard calls. Run it by hand, read its report, decide what (if anything) to fix yourself.

## Run it

Against a running dashboard (reads over its REST API, no direct DB/file access needed):

```bash
python oversight/overseer.py --base-url http://127.0.0.1:8788 --model ollama/qwen3.5:9b
```

Add `--model ""` (empty) to run deterministic checks only, no LLM second-opinion pass.
