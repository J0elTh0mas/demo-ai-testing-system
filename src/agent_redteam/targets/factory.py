from ..core.models import TargetConfig
from .http_chat import HttpChatAdapter
from .openai_compat import OpenAICompatAdapter

def build_adapter(cfg: TargetConfig, gate, control=None, **kw):
    if cfg.type == "http_chat": return HttpChatAdapter(cfg, gate, control, **kw)
    if cfg.type == "openai_compat": return OpenAICompatAdapter(cfg, gate, control, **kw)
    raise ValueError(f"adapter type {cfg.type!r} is an MCP client; use McpHttpClient/McpStdioClient. Framework adapters (LangGraph/CrewAI/OpenAI Agents SDK) are phase 2.")
