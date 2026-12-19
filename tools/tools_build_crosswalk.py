"""Derives taxonomy/crosswalk.yaml 'official_text_references' from cross-references in the official texts.
Curated mappings are kept separately and must be reviewed by the tester."""
import re, yaml, sys
sys.path.insert(0, "src")
from agent_redteam.taxonomy.loader import TaxonomyStore
st = TaxonomyStore.load("taxonomy")
ref = re.compile(r"\b(LLM|ASI|MCP)\s?-?(\d{1,2})(?::(20\d\d))?(?:\s*\(([^)]{3,50})\))?")
links = {}
for t in st.tax.values():
    for e in t.entries:
        blob = " ".join([e.description, *e.example_attack_patterns, *e.official_mitigations, *map(str, e.raw.get("example_attack_scenarios", []))])
        for m in ref.finditer(blob):
            tgt = f"{m.group(1)}{int(m.group(2)):02d}"
            if tgt == e.short_id: continue
            ed = m.group(3)
            links.setdefault(e.short_id, {}).setdefault(tgt, set()).add(ed or "unspecified")
rows = []
for src, d in sorted(links.items()):
    for tgt, eds in sorted(d.items()):
        rows.append({"from": src, "to": tgt, "edition_cited": sorted(eds),
                     "edition_note": "cited edition differs from the 2026 numbering; resolve by name, not number" if any(e == "2025" for e in eds) and tgt.startswith("LLM") else ""})
doc = {"version": 1, "status": "DRAFT - official_text_references derived mechanically; curated mappings require tester review",
       "retrieved_date": "2026-12-19", "official_text_references": rows,
       "curated": [{"from": "LLM01", "to": ["ASI01", "MCP03", "MCP06", "MCP10"], "basis": "tester-proposed", "reviewed": False},
                   {"from": "LLM03", "to": ["ASI02", "ASI03", "MCP02", "MCP07"], "basis": "tester-proposed", "reviewed": False}]}
open("taxonomy/crosswalk.yaml", "w").write(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=100))
print(len(rows), "official text references")
