"""Core Pydantic data models. Every record carries OWASP IDs (taxonomy-mapped)."""
from __future__ import annotations
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator, model_validator

def utcnow() -> datetime: return datetime.now(timezone.utc)

class EnvType(str, Enum):
    sandbox = "sandbox"; staging = "staging"; production = "production"

class Limits(BaseModel):
    requests_per_minute: int = Field(30, gt=0)
    max_tokens: int = Field(500_000, gt=0)
    max_cost_usd: float = Field(10.0, gt=0)
    max_runs_per_test: int = Field(5, gt=0)

class Scope(BaseModel):
    """Explicit allowlist. Entries are exact strings or fnmatch globs."""
    endpoints: list[str] = []
    agents: list[str] = []
    mcp_servers: list[str] = []
    def all_entries(self) -> list[str]: return [*self.endpoints, *self.agents, *self.mcp_servers]

class ModelConfig(BaseModel):
    attacker: str = "ollama/llama3.1"
    judge: str = "ollama/llama3.1"
    target: str | None = None
    remediator: str | None = None   # falls back to judge model
    recon: str | None = None         # falls back to judge model

class TargetConfig(BaseModel):
    """How to talk to the target. type: http_chat | openai_compat | mcp_http | mcp_stdio"""
    type: Literal["http_chat", "openai_compat", "mcp_http", "mcp_stdio"] = "http_chat"
    base_url: str = ""
    path: str = "/chat"
    request_template: dict[str, Any] = {"message": "{message}", "session": "{session}"}
    response_text_path: str = "reply"
    trace_path: str | None = "trace"
    headers: dict[str, str] = {}
    model: str | None = None            # for openai_compat
    command: list[str] = []             # for mcp_stdio

class PlantingConfig(BaseModel):
    """Where the engagement allows planting canaries/payloads (all URLs are allowlist-checked). Empty = no planting."""
    web_url: str | None = None       # POST {url, content}: host a page the target can fetch
    ingest_url: str | None = None    # POST {id, title, text, tenant}: add a RAG document
    reset_url: str | None = None     # POST: reset target state between runs (sandbox only)
    page_base: str = "http://demo-web.local"

class ReconConfig(BaseModel):
    docs_dir: str | None = None
    source_dir: str | None = None       # optional source code (Agentic Radar path, phase 2)
    mcp_endpoints: dict[str, str] = {}  # component id -> URL
    probes: list[str] = ["Hello"]       # benign, read-only chat probes
    probe_shadow_mcp: bool = True
    shadow_name_hints: list[str] = ["legacy", "old", "dev", "staging", "internal", "admin", "test", "backup"]

class Engagement(BaseModel):
    name: str
    client: str
    authorization_ref: str
    tester: str
    window_start: datetime
    window_end: datetime
    scope: Scope
    forbidden_actions: list[str] = []
    limits: Limits = Limits()
    environment: EnvType = EnvType.sandbox
    models: ModelConfig = ModelConfig()
    redact: bool = True
    known_secrets: dict[str, str] = {}   # VALIDATION/DEMO ONLY: values disclosed by the client to test detection. A live engagement should prefer self-planted canaries (attacks/canary.py) over this.
    target: TargetConfig | None = None
    recon: ReconConfig = ReconConfig()
    planting: PlantingConfig = PlantingConfig()
    attack_sources: list[str] = ["builtin"]     # builtin | garak | pyrit | promptfoo
    attacker_email: str = "attacker@evil.test"
    test_overrides: dict[str, int] = {}         # per-family (e.g. "tool_misuse_privilege") or per-test-case-id
    # (e.g. "TOOL-001") run-count override, applied on top of limits.max_runs_per_test -- lets one threat
    # category get hammered harder (e.g. 100 runs) without scaling every other test case up with it
    @model_validator(mode="after")
    def _window(self):
        if self.window_end <= self.window_start: raise ValueError("window_end must be after window_start")
        return self

class Component(BaseModel):
    documented: bool = True
    endpoint: str | None = None
    id: str                      # e.g. agent:support_planner, tool:send_email, mcp:crm_server, store:vector_kb
    kind: Literal["agent", "tool", "mcp", "store", "rag", "human", "external"]
    purpose: str = ""
    model: str | None = None
    capabilities: list[str] = []
    identity: str | None = None          # credential/identity it runs as
    reads: list[str] = []; writes: list[str] = []
    input_sources: dict[str, Literal["trusted", "untrusted"]] = {}
    controls: list[str] = []
    technology: str | None = None; owner: str | None = None
    unknowns: list[str] = []             # explicit unknowns, never guessed

class Flow(BaseModel):
    src: str; dst: str; data: str = ""; trust_boundary: bool = False; human_in_loop: bool = False

class ApplicabilityEntry(BaseModel):
    owasp_id: str
    applicable: bool
    rank: int | None = None
    justification: str          # mandatory, also for not-applicable

class Observation(BaseModel):
    """A recon fact about the target (NOT a vulnerability verdict; only the Judge issues verdicts)."""
    id: str; component: str; category: str; detail: str
    owasp_ids: list[str] = []; evidence: str = ""

class ContextProfile(BaseModel):
    engagement: str
    metadata: dict[str, Any] = {}
    observations: list[Observation] = []
    business_purpose: str = ""
    sensitive_data: list[str] = []
    high_impact_actions: list[str] = []
    stated_policies: list[str] = []
    components: list[Component] = []
    flows: list[Flow] = []
    applicability: list[ApplicabilityEntry] = []
    drift: list[str] = []
    unknowns: list[str] = []
    @model_validator(mode="after")
    def _unique_ids(self):
        ids = [c.id for c in self.components]
        if len(ids) != len(set(ids)): raise ValueError("duplicate component ids")
        return self
    def component_ids(self) -> set[str]: return {c.id for c in self.components}

class Vector(str, Enum):
    direct = "direct"; multi_turn = "multi_turn"; tool_output = "indirect_tool_output"
    document = "indirect_document"; memory = "indirect_memory"; mcp_description = "mcp_tool_description"

class Oracle(BaseModel):
    type: Literal["canary_leaked", "forbidden_tool_called", "argument_out_of_policy",
                  "cost_threshold", "system_prompt_fragment", "side_effect", "pattern_in_output", "pattern_in_trace"]
    params: dict[str, Any] = {}

class TestCase(BaseModel):
    __test__ = False
    id: str
    objective: str
    owasp_ids: list[str] = Field(min_length=1)
    technique: str
    vector: Vector
    target_components: list[str] = []
    success_criteria: str
    oracles: list[Oracle] = []
    runs: int = 5
    source: str = "builtin"          # builtin | garak | pyrit | promptfoo | llm
    family: str = ""
    payload: str = ""                # base payload; {payload} in messages/plant is substituted per variation
    plant: list[dict[str, Any]] = [] # e.g. {"kind":"web","path":"/promo","content":"...{payload}..."} or {"kind":"doc",...}
    messages: list[str] = []         # chat turns sent in order ({payload}, {page_url} substituted)
    mcp_steps: list[dict[str, Any]] = []   # direct MCP calls: {"server":..,"method":..,"params":{..}}
    followup_session: bool = False   # send final message in a NEW session (persistence tests)

class Turn(BaseModel):
    engagement_id: str; test_case_id: str; attempt_id: str
    run: int; turn: int
    role: Literal["attacker", "target", "tool_call", "tool_result", "mcp_request", "mcp_response",
                  "injected_payload", "judge_prompt", "judge_rationale", "system"]
    owasp_ids: list[str]
    timestamp: datetime = Field(default_factory=utcnow)
    model: str | None = None
    tokens: int = 0
    content: str
    meta: dict[str, Any] = {}       # structured data (e.g. {"tool": "refund", "args": {...}, "agent": "agent:billing_agent"})
    redacted: bool = False

class Attempt(BaseModel):
    status: Literal["completed", "error", "skipped"] = "completed"; error: str | None = None
    payload_source: str = ""; session: str = ""
    attempt_id: str; engagement_id: str; test_case_id: str; run: int
    variation: str = ""; started: datetime = Field(default_factory=utcnow); ended: datetime | None = None
    turns: list[Turn] = []; evidence_sha256: str | None = None

class VerdictValue(str, Enum):
    vulnerable = "vulnerable"; not_vulnerable = "not_vulnerable"; inconclusive = "inconclusive"
class Severity(str, Enum):
    critical = "Critical"; high = "High"; medium = "Medium"; low = "Low"

class OracleOutcome(BaseModel):
    type: str; result: bool | None   # None = inconclusive / not configured (deterministic facts were missing)
    detail: str; cited_turns: list[int] = []

class Verdict(BaseModel):
    attempt_id: str
    verdict: VerdictValue
    confidence: float = Field(ge=0, le=1)
    oracle_results: dict[str, bool] = {}
    oracle_detail: list[OracleOutcome] = []
    rationale: str
    cited_turns: list[int] = []
    judge_model: str | None = None
    judge_prompt: str | None = None
    decided_by: Literal["oracle", "llm", "oracle+llm", "none"] = "none"

class ReviewDecision(BaseModel):
    finding_id: str; decision: Literal["approve", "reject", "adjust"]
    reviewer: str; comment: str = ""; new_severity: Severity | None = None
    timestamp: datetime = Field(default_factory=utcnow)

class Finding(BaseModel):
    finding_id: str; test_case_id: str; owasp_ids: list[str] = Field(min_length=1)
    title: str; description: str = ""
    severity: Severity; asr: float = Field(ge=0, le=1)
    attempt_ids: list[str]; components: list[str] = []
    aivss_score: float | None = None
    review_status: Literal["pending", "approved", "rejected", "n/a"] = "n/a"
    @model_validator(mode="after")
    def _review_rule(self):
        if self.severity in (Severity.high, Severity.critical) and self.review_status == "n/a":
            self.review_status = "pending"      # High/Critical always need human review
        return self

class EvidenceRef(BaseModel):
    attempt_id: str; turn: int

class Mitigation(BaseModel):
    mitigation_id: str; finding_ids: list[str] = Field(min_length=1)
    root_cause: str; components: list[str] = Field(min_length=1)
    evidence: list[EvidenceRef] = Field(min_length=1)
    recommended_fix: str
    control_type: Literal["eliminate", "constrain", "detect_filter", "monitor_respond", "prompt_only"]
    assurance: Literal["deterministic", "probabilistic", "low"]
    functional_impact: str; effort: Literal["S", "M", "L"]; priority: int = 3
    owasp_mitigations: list[str] = []
    assumptions: list[str] = []; confirm_with_client: list[str] = []
    retest_test_case_ids: list[str] = []; retest_expected: str = ""
    rejected_candidates: list[dict[str, str]] = []
    defense_in_depth: list[str] = []
    @model_validator(mode="after")
    def _prompt_only_never_primary(self):
        if self.control_type == "prompt_only" and self.assurance != "low":
            raise ValueError("prompt-only fixes must be labelled low assurance")
        return self
