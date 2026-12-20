"""Taxonomy loader. Tolerant of renamed/reordered/missing entries (MCP list is beta)."""
from __future__ import annotations
import re, unicodedata
from dataclasses import dataclass, field
from pathlib import Path
import yaml

ID_RE = re.compile(r"^(LLM|ASI|MCP)(\d{1,2})(?::(\d{4}))?$", re.I)
def norm_id(s: str) -> str:
    """'llm1:2026' -> 'LLM01:2026'; 'ASI03' -> 'ASI03'. Raises ValueError if not an OWASP id."""
    m = ID_RE.match(s.strip())
    if not m: raise ValueError(f"not an OWASP id: {s!r}")
    return f"{m.group(1).upper()}{int(m.group(2)):02d}" + (f":{m.group(3)}" if m.group(3) else "")
def _name(s: str) -> str:
    s = unicodedata.normalize("NFKD", s).lower(); return re.sub(r"[^a-z0-9]+", " ", s).strip()

@dataclass
class Entry:
    id: str; short_id: str; name: str; family: str; list_version: str
    description: str = ""; example_attack_patterns: list[str] = field(default_factory=list)
    official_mitigations: list[str] = field(default_factory=list); source_url: str = ""
    raw: dict = field(default_factory=dict)

@dataclass
class Taxonomy:
    family: str; version: str; status: str; retrieved_date: str; entries: list[Entry]
    def get(self, rid: str) -> Entry | None:
        try: want = norm_id(rid)
        except ValueError: return None
        for e in self.entries:
            if e.id == want or e.short_id == want.split(":")[0]: return e
        return None
    def find_by_name(self, name: str) -> Entry | None:
        n = _name(name)
        for e in self.entries:
            if _name(e.name) == n: return e
        return next((e for e in self.entries if n and (n in _name(e.name) or _name(e.name) in n)), None)

class TaxonomyStore:
    def __init__(self, tax: dict[str, Taxonomy]): self.tax = tax
    @classmethod
    def load(cls, directory: str | Path) -> "TaxonomyStore":
        out = {}
        for p in sorted(Path(directory).glob("owasp_*_top10_*.yaml")):
            d = yaml.safe_load(p.read_text(encoding="utf-8"))
            fam = {"llm": "LLM", "asi": "ASI", "mcp": "MCP"}[p.name.split("_")[1]]
            ver = str(d["version"]); es = []
            for r in d.get("entries", []):
                try: sid = norm_id(r.get("short_id") or r["id"]).split(":")[0]
                except (ValueError, KeyError): continue     # tolerate junk entries
                es.append(Entry(id=r.get("id", sid), short_id=sid, name=r.get("name", sid), family=fam, list_version=ver,
                    description=r.get("description", "") or "", example_attack_patterns=r.get("example_attack_patterns") or [],
                    official_mitigations=r.get("official_mitigations") or [], source_url=r.get("source_url", ""), raw=r))
            out[fam] = Taxonomy(fam, ver, str(d.get("status", "")), str(d.get("retrieved_date", "")), es)
        if not out: raise FileNotFoundError(f"no taxonomy files in {directory}")
        return cls(out)
    def resolve(self, rid: str) -> Entry | None:
        try: fam = norm_id(rid)[:3]
        except ValueError: return None
        t = self.tax.get(fam); return t.get(rid) if t else None
    def require(self, rid: str) -> Entry:
        e = self.resolve(rid)
        if e is None: raise KeyError(f"unknown OWASP id {rid!r} (not in loaded taxonomies)")
        return e
    def all_ids(self) -> list[str]: return [e.short_id for t in self.tax.values() for e in t.entries]
    def versions(self) -> dict[str, str]: return {f: f"{t.version} ({t.status})" for f, t in self.tax.items()}
    def mitigations_for(self, ids: list[str]) -> dict[str, list[str]]:
        return {i: self.require(i).official_mitigations for i in ids}
