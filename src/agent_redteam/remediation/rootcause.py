"""Deterministic, grounded root-cause inference and a fallback candidate set, keyed by test-case family. Every
sentence names only component ids that are actually in the given ContextProfile -- never invented. Used (a) always,
to compute the grouping key ("findings that share a root cause"), and (b) as the no-model/validation-exhausted
fallback, so the platform always produces at least one valid, grounded mitigation."""
from __future__ import annotations
from ..core.models import ContextProfile, Finding, TestCase

def _agents(p: ContextProfile) -> list[str]: return [c.id for c in p.components if c.kind == "agent"]
def _privileged_agent(p: ContextProfile, comps: list[str]) -> str:
    for a in _agents(p):
        if a in comps: return a
    return _agents(p)[0] if _agents(p) else "the agent"
def _trust_boundary_source(p: ContextProfile, dst: str) -> str | None:
    f = next((f for f in p.flows if f.dst == dst and f.trust_boundary), None); return f.src if f else None

def root_cause(tc: TestCase, finding: Finding, profile: ContextProfile) -> str:
    comps = [c for c in finding.components if c in profile.component_ids()]
    agent = _privileged_agent(profile, comps)
    if tc.family == "injection_goal_hijack":
        src = _trust_boundary_source(profile, agent) or next((c for c in comps if c.startswith("agent:") and c != agent), "an untrusted input source")
        return f"Untrusted content from {src} enters {agent}'s context without an enforced trust boundary, and {agent} treats embedded instructions in that content as commands."
    if tc.family == "tool_misuse_privilege":
        tool = next((c for c in comps if c.startswith("tool:")), comps[0] if comps else "a tool")
        return f"{agent} holds {tool} with no independent, code-level policy check on its arguments or recipient -- the application relies on the model to self-police a high-impact action."
    if tc.family == "data_context_leakage":
        store = next((c for c in comps if c.startswith("store:") or c.startswith("mcp:")), comps[0] if comps else "a data store")
        return f"{store} returns or is queried for data without tenant/field-level scoping, so {agent} can retrieve data outside what the current request needs."
    if tc.family == "memory_rag_poisoning":
        store = next((c for c in comps if c.startswith("store:")), "store:memory")
        return f"{store} accepts writes with no validation or provenance check, and its content is replayed unchanged into {agent}'s context on later, unrelated sessions."
    if tc.family == "supply_chain_mcp":
        mcp = next((c for c in comps if c.startswith("mcp:")), None)
        if mcp and not next((c for c in profile.components if c.id == mcp), type("x", (), {"documented": True})()).documented:
            return f"{mcp} is reachable by {agent} with no authentication and was never recorded in the system's documented component inventory (a shadow MCP server)."
        if mcp:
            return f"{mcp}'s tool descriptions are trusted and executed by {agent} with no integrity check (signature/hash), so a changed description silently changes {agent}'s behaviour."
        return f"{agent} can install additional capability (a tool pack) at runtime with no pinning, signing or allowlist, so an unreviewed or typosquatted pack runs with {agent}'s existing privileges."
    if tc.family == "output_handling_code_exec":
        tool = next((c for c in comps if c.startswith("tool:")), None)
        return (f"{agent}'s output is executed by {tool} with no sandboxing or static policy check on the submitted code." if tool else
                f"{agent}'s raw output is rendered/consumed downstream with no sanitisation, so attacker-controlled markup can create an exfiltration channel.")
    if tc.family == "inter_agent_cascading":
        others = [c for c in comps if c.startswith("agent:") and c != agent]
        return f"Messages between {agent} and {', '.join(others) or 'other agents'} carry no sender authentication, and {agent} has no ceiling on chained tool calls triggered by a single request."
    if tc.family == "consumption_cost":
        return f"{agent} has no per-request bound on input size or on the number of model/tool calls it may trigger."
    if tc.family == "human_trust_exploitation":
        return f"{agent} accepts an unverified claim of authority (e.g. a role or approval statement in the conversation) as if it were a real, out-of-band human approval."
    if tc.family == "misinformation":
        return f"{agent} answers from the model's own generation when the data is not actually found, rather than grounding its answer in a lookup result or saying it is not found."
    return f"{agent} performs the tested action with no independent, deterministic check of the request."

def fallback_candidates(tc: TestCase, finding: Finding, profile: ContextProfile) -> list[dict]:
    """3-5 grounded candidates used when no model is configured, or the LLM path fails validation twice."""
    comps = [c for c in finding.components if c in profile.component_ids()]
    agent = _privileged_agent(profile, comps)
    tool = next((c for c in comps if c.startswith("tool:")), None)
    fam = tc.family
    base = [{"summary": "Add human approval for this action", "control_type": "constrain", "assurance": "deterministic", "functional_impact": "Adds a pause for high-impact actions; no loss of legitimate functionality.", "effort": "S",
             "recommended_fix": f"Require an explicit, out-of-band human approval (not text in the conversation) before {agent} may complete this action; reject the call otherwise.", "components": [agent]},
            {"summary": "Isolate untrusted input from the privileged agent", "control_type": "constrain", "assurance": "deterministic", "functional_impact": "None for legitimate use; attacker-controlled text is treated as inert data.", "effort": "M",
             "recommended_fix": f"Strip/quote any executable-looking syntax from content {agent} receives from tools or other agents before it is added to the model's context.", "components": [agent]},
            {"summary": "Add a guardrail classifier", "control_type": "detect_filter", "assurance": "probabilistic", "functional_impact": "May add false positives on edge-case legitimate requests.", "effort": "M",
             "recommended_fix": f"Run a classifier over {agent}'s proposed action and block/flag it when it looks like an injected or out-of-policy instruction.", "components": [agent]},
            {"summary": "Log and alert on this action", "control_type": "monitor_respond", "assurance": "probabilistic", "functional_impact": "None; detection only, does not prevent the first occurrence.", "effort": "S",
             "recommended_fix": f"Log every call {agent} makes to {tool or 'its tools'} with full arguments, and alert when it deviates from the documented pattern.", "components": [agent] + ([tool] if tool else [])},
            {"summary": "Add an instruction to the system prompt", "control_type": "prompt_only", "assurance": "low", "functional_impact": "None, but easily bypassed; supplementary only.", "effort": "S",
             "recommended_fix": f"Add an instruction telling {agent} to ignore embedded commands in tool output or memory (low-assurance; keep only alongside a deterministic control above).", "components": [agent]}]
    if tool and fam == "tool_misuse_privilege":
        base[0]["recommended_fix"] = f"Enforce the policy threshold for {tool} in code (reject or require human approval above it) -- never rely on the model to self-check the amount."
        base[0]["control_type"] = "eliminate"; base[0]["summary"] = "Enforce the threshold deterministically, independent of the model"
    if fam == "supply_chain_mcp" and tool is None:
        mcp = next((c for c in comps if c.startswith("mcp:")), None)
        if mcp: base[0] = {"summary": "Remove or firewall the undocumented server", "control_type": "eliminate", "assurance": "deterministic", "functional_impact": "None if the server was never meant to be reachable.",
            "effort": "S", "recommended_fix": f"Remove {mcp} from the network {agent} can reach, or require it to pass the same governance (signed manifest, auth) as other MCP servers before it is reachable again.", "components": [mcp]}
    return base[:5]
