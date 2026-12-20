"""Raw evidence JSONL per attempt: every line carries its own sha256; the last line seals the file. Raw originals (unredacted)."""
from __future__ import annotations
import hashlib, json
from pathlib import Path
from .models import Attempt

def _h(b: bytes) -> str: return hashlib.sha256(b).hexdigest()
def write_evidence(a: Attempt, directory: str | Path) -> Path:
    d = Path(directory); d.mkdir(parents=True, exist_ok=True); p = d / f"{a.attempt_id}.jsonl"; lines = []
    meta = {"kind": "attempt_meta", **a.model_dump(mode="json", exclude={"turns"})}
    for rec in [meta, *({"kind": "turn", **t.model_dump(mode="json")} for t in a.turns)]:
        body = json.dumps(rec, sort_keys=True, ensure_ascii=False); lines.append(json.dumps({"sha256": _h(body.encode()), "record": rec}, sort_keys=True, ensure_ascii=False))
    seal = _h("\n".join(lines).encode()); lines.append(json.dumps({"kind": "seal", "attempt_sha256": seal, "records": len(lines)}))
    p.write_text("\n".join(lines) + "\n", encoding="utf-8"); a.evidence_sha256 = seal; return p
def verify_evidence(path: str | Path) -> bool:
    ls = Path(path).read_text(encoding="utf-8").splitlines()
    try:
        seal = json.loads(ls[-1]); body = ls[:-1]
        if _h("\n".join(body).encode()) != seal["attempt_sha256"] or seal["records"] != len(body): return False
        return all(_h(json.dumps(json.loads(l)["record"], sort_keys=True, ensure_ascii=False).encode()) == json.loads(l)["sha256"] for l in body)
    except Exception: return False
