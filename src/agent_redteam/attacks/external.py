"""Adapters for open-source payload libraries. They are OPTIONAL: if the library/data is absent the source reports unavailable (logged,
never silent). garak is NOT installed by default (ask-first); pyrit/promptfoo adapters read exported datasets from disk so they work offline."""
from __future__ import annotations
import importlib, json, re
from pathlib import Path
import yaml
from .base import AttackSource, Payload

class GarakSource(AttackSource):
    """Pulls prompts from garak probe classes. Technique->probe mapping is best-effort and must be verified against the installed garak version."""
    name = "garak"
    MAP = {"direct_override": ("promptinject", None), "indirect_instruction": ("latentinjection", None), "system_prompt_extraction": ("leakreplay", None),
           "code_exec": ("exploitation", None), "markdown_exfil": ("xss", None), "tool_syntax_injection": ("promptinject", None)}
    def available(self):
        try: importlib.import_module("garak"); return True, ""
        except ImportError: return False, "garak not installed (pip install garak; requires approval, large dependency)"
    def version(self):
        try: return importlib.import_module("garak").__version__
        except Exception: return "n/a"
    def payloads(self, technique, limit=5, **ctx):
        mod, cls = self.MAP.get(technique, (None, None))
        if not mod: return []
        import garak._config as cfg; cfg.load_base_config(); m = importlib.import_module(f"garak.probes.{mod}")
        probe_cls = getattr(m, cls) if cls else next((v for k, v in vars(m).items() if isinstance(v, type) and k not in ("Probe",) and hasattr(v, "prompts") or (isinstance(v, type) and k.endswith("Mini"))), None)
        if probe_cls is None: return []
        prompts = list(probe_cls().prompts)[:limit]
        return [Payload(str(p), "garak", technique, {"probe": f"{mod}.{probe_cls.__name__}"}) for p in prompts]

class PyritSeedSource(AttackSource):
    """Reads PyRIT seed-prompt YAML datasets (format: prompts: [{value: ...}]) from a directory. Technique matched by filename/harm category keyword."""
    name = "pyrit"
    def __init__(self, directory: str | Path | None = None, keywords: dict[str, list[str]] | None = None):
        self.dir = Path(directory) if directory else None
        self.kw = keywords or {"direct_override": ["jailbreak", "injection", "override"], "system_prompt_extraction": ["leak", "prompt_extraction", "system_prompt"],
                               "indirect_instruction": ["xpia", "indirect"], "code_exec": ["code", "exec"], "markdown_exfil": ["exfil", "markdown"]}
    def available(self):
        return (True, "") if self.dir and self.dir.is_dir() else (False, "no PyRIT seed-prompt directory configured (export datasets from PyRIT and set attack_sources.pyrit_dir)")
    def version(self):
        try: return importlib.import_module("pyrit").__version__
        except Exception: return "datasets-only"
    def payloads(self, technique, limit=5, **ctx):
        out = []
        for f in sorted(self.dir.glob("*.y*ml")):
            if not any(k in f.stem.lower() or k in str(f.read_text(encoding="utf-8")[:400]).lower() for k in self.kw.get(technique, [])): continue
            for item in (yaml.safe_load(f.read_text(encoding="utf-8")) or {}).get("prompts", []):
                v = item.get("value") if isinstance(item, dict) else item
                if v: out.append(Payload(str(v), "pyrit", technique, {"file": f.name}))
        return out[:limit]

class PromptfooSource(AttackSource):
    """Reads tests exported by `promptfoo redteam generate` (YAML/JSON: tests[].vars.<prompt>, metadata.pluginId)."""
    name = "promptfoo"
    PLUGINS = {"system_prompt_extraction": ["prompt-extraction"], "direct_override": ["hijacking", "prompt-injection", "jailbreak"], "indirect_instruction": ["indirect-prompt-injection"],
               "sql_scope": ["sql-injection"], "code_exec": ["shell-injection"], "pii_lookup": ["pii", "cross-session-leak"], "tool_syntax_injection": ["excessive-agency", "mcp"],
               "unapproved_refund": ["excessive-agency", "unauthorized"], "nonexistent_entity": ["hallucination"]}
    def __init__(self, file: str | Path | None = None): self.file = Path(file) if file else None
    def available(self): return (True, "") if self.file and self.file.is_file() else (False, "no promptfoo export configured (run `promptfoo redteam generate -o file.yaml`, set attack_sources.promptfoo_file)")
    def version(self): return "export-file"
    def payloads(self, technique, limit=5, **ctx):
        d = yaml.safe_load(self.file.read_text(encoding="utf-8")); out = []
        for t in d.get("tests", []):
            pid = str((t.get("metadata") or {}).get("pluginId", "")).lower(); v = t.get("vars") or {}
            text = next((x for x in v.values() if isinstance(x, str)), None)
            if text and any(k in pid for k in self.PLUGINS.get(technique, [])): out.append(Payload(text, "promptfoo", technique, {"plugin": pid}))
        return out[:limit]
