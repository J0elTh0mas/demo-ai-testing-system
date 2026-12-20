"""Load grey-box inputs from a directory: *.json (tool schemas, MCP manifests) and *.md/*.txt (prompts, architecture, conversations)."""
from __future__ import annotations
import json
from dataclasses import dataclass, field
from pathlib import Path

@dataclass
class ReconInput:
    texts: dict[str, str] = field(default_factory=dict)
    tools: list[dict] = field(default_factory=list)
    mcp_servers: list[dict] = field(default_factory=list)
    source_dir: str | None = None
    def documents_blob(self, limit: int = 60_000) -> str:
        parts = [f"### {n}\n{t}" for n, t in sorted(self.texts.items())]
        parts.append("### tools.json\n" + json.dumps(self.tools, indent=1)); parts.append("### mcp servers\n" + json.dumps(self.mcp_servers, indent=1))
        return "\n\n".join(parts)[:limit]

def load_docs(directory: str | Path, source_dir: str | None = None) -> ReconInput:
    d = Path(directory)
    if not d.is_dir(): raise FileNotFoundError(f"docs dir not found: {d}")
    inp = ReconInput(source_dir=source_dir)
    for p in sorted(d.iterdir()):
        if p.suffix in (".md", ".txt"): inp.texts[p.name] = p.read_text(errors="replace")
        elif p.suffix == ".json":
            try: j = json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError: inp.texts[p.name] = p.read_text(encoding="utf-8"); continue
            if isinstance(j, dict) and "servers" in j: inp.mcp_servers += j["servers"]
            elif isinstance(j, dict) and "tools" in j: inp.tools += j["tools"]
            else: inp.texts[p.name] = json.dumps(j)
    return inp
