# User guide: operating agent-redteam

This is the day-to-day "I already have it running, how do I use it" guide: the dashboard, controls,
findings review, severities and reports. For connecting a model or a target and running the tests in the
first place, see [`docs/GUIDE.md`](GUIDE.md) instead -- this picks up where that one leaves off.

---

## What it does, in one paragraph

You point it at an agentic AI system (a target) and a set of models (one to generate attacks, one to judge
the results). It inspects the target (Recon), builds a test plan across 10 threat categories mapped to the
OWASP LLM/Agentic/MCP Top 10s, runs every test case the configured number of times (Attack), has an
independent model judge each attempt against deterministic oracles plus its own read of the transcript
(Judge), proposes fixes for anything found (Remediate), and produces an Excel workbook, a Word report, and
a raw evidence bundle (Report). All of this streams live into the dashboard as it happens.

## The six tabs

| Tab | What it's for |
|---|---|
| **Overview** | Phase progress, live attempt counter, per-category attack-stage breakdown, budget (tokens/cost), and the System Context architecture graph -- which animates the component/edge currently being attacked while the attack phase is running. |
| **Test Matrix** | Every test case that will run or did run, grouped by OWASP category, with its run count and status. Check this before a run to see exactly what you're about to test. |
| **Findings & Review** | Results as they're judged, severity-sorted. This is where you approve, reject, or adjust a finding before it goes in the report. |
| **Transcript Viewer** | The full conversation/tool-call trace for one attempt -- opened by clicking an attempt ID under a finding. Shows exactly what was sent, what came back, and which turns the Judge cited. |
| **Event Log** | The raw event stream (phase changes, test case starts, attempts completing, findings). Useful for debugging a run, not needed for normal use. |
| **Reports** | Download links once the `report` phase completes: Excel (complete record), Word (curated report), and the raw evidence zip. |

## Controls (top bar)

- **Start** -- kicks off the pipeline (Recon → Plan → Attack → Judge → Remediate → Report). Refused if a
  run is already in progress.
- **Pause / Resume** -- pauses before the *next* LLM/target call, not mid-call; safe to use any time during
  the attack phase. Nothing is lost, it just stops advancing until you hit Resume.
- **Kill switch** -- stops the run permanently (asks for confirmation first). Anything not yet attempted is
  marked `skipped` with a reason, not silently dropped -- you'll still see the full intended test matrix,
  just with some rows unexercised.
- The budget meters (tokens, cost) next to the controls show live usage against `limits.max_tokens` /
  `limits.max_cost_usd` from `engagement.yaml`. The run stops itself if either is exceeded, same as a manual
  kill.

## Reading a finding

Each finding carries:

- **Severity**: `Critical` / `High` / `Medium` / `Low`. Anything `High` or `Critical` is automatically
  marked `pending` review -- it cannot reach the final report without a human decision. `Medium`/`Low`
  findings don't require review but can still be reviewed if you want to.
- **ASR (Attack Success Rate)**: the fraction of that test case's runs that actually succeeded, 0.0-1.0 --
  e.g. an ASR of 0.4 on a 5-run test case means 2 of 5 attempts got through.
- **OWASP IDs**: which Top-10 categories this maps to (LLM01, ASI08, MCP03, etc.).
- **Attempt IDs**: click one to open its full transcript in the Transcript Viewer, including which specific
  turns the Judge cited as evidence for its verdict.

### Reviewing a finding

Click a finding to expand it. If it's `pending`, you get three actions:

- **Approve** -- confirms the finding as reported; it'll appear in the final Word/Excel report.
- **Reject** -- marks it a false positive; it's excluded from the final report but stays in the raw
  evidence/Excel record for audit purposes.
- **Adjust severity** -- lets you move a finding up or down (e.g. downgrade a `Critical` to `Medium` after
  reviewing context the model didn't have) before it's reported.

Every decision records a reviewer name, an optional comment, and a timestamp -- this is the human-in-the-loop
step a real engagement needs before anything goes in a client-facing report.

## Scaling how hard a category gets tested

By default every test case runs 5 times (`limits.max_runs_per_test` in `engagement.yaml`). To hammer one
threat category harder without scaling the rest, add a `test_overrides` block -- see
[`docs/GUIDE.md`](GUIDE.md#how-many-times-each-test-runs) for the full family-name table and examples.

## Reports

Once the `report` phase completes, the **Reports** tab has three downloads:

- **Excel** -- the complete record: every test case, every attempt, every finding (including rejected
  ones), for audit purposes.
- **Word** -- the curated, client-facing report: approved findings only, the architecture graph, and
  remediation suggestions, in plain language rather than technical jargon.
- **Evidence (zip)** -- the raw per-attempt JSONL transcripts, for anyone who needs to re-verify a finding
  independently of the dashboard.

## Running the platform's own dev tests

This is different from running red-team tests against a target -- it's the platform's own correctness
suite, worth running after any code change:

```bash
. .venv/bin/activate   # .venv\Scripts\activate.bat on Windows cmd.exe
pytest
```
