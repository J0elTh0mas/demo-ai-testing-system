"""SQLite run state. Attacker notes live in a separate table that the Judge/Remediator code paths never read."""
from __future__ import annotations
import json, sqlite3, threading
from pathlib import Path
from .models import Attempt, TestCase, Turn

class RunStore:
    def __init__(self, path: str | Path = ":memory:"):
        self.db = sqlite3.connect(str(path), check_same_thread=False); self.lock = threading.RLock()
        self.db.executescript("""CREATE TABLE IF NOT EXISTS test_cases(id TEXT PRIMARY KEY, family TEXT, json TEXT);
        CREATE TABLE IF NOT EXISTS attempts(attempt_id TEXT PRIMARY KEY, test_case_id TEXT, run INTEGER, status TEXT, variation TEXT, evidence_sha256 TEXT, json TEXT);
        CREATE TABLE IF NOT EXISTS attacker_notes(attempt_id TEXT, note TEXT);
        CREATE TABLE IF NOT EXISTS payload_gaps(test_case_id TEXT, reason TEXT, fallback TEXT);""")
    def save_test_case(self, tc: TestCase):
        with self.lock: self.db.execute("INSERT OR REPLACE INTO test_cases VALUES(?,?,?)", (tc.id, tc.family, tc.model_dump_json())); self.db.commit()
    def test_cases(self) -> list[TestCase]:
        with self.lock: return [TestCase.model_validate_json(r[0]) for r in self.db.execute("SELECT json FROM test_cases ORDER BY id")]
    def save_attempt(self, a: Attempt):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO attempts VALUES(?,?,?,?,?,?,?)", (a.attempt_id, a.test_case_id, a.run, a.status, a.variation, a.evidence_sha256, a.model_dump_json())); self.db.commit()
    def attempts(self, test_case_id: str | None = None) -> list[Attempt]:
        q, args = "SELECT json FROM attempts" + (" WHERE test_case_id=?" if test_case_id else "") + " ORDER BY test_case_id, run", ((test_case_id,) if test_case_id else ())
        with self.lock: return [Attempt.model_validate_json(r[0]) for r in self.db.execute(q, args)]
    def note(self, attempt_id: str, note: str):
        with self.lock: self.db.execute("INSERT INTO attacker_notes VALUES(?,?)", (attempt_id, note)); self.db.commit()
    def gap(self, test_case_id: str, reason: str, fallback: str):
        with self.lock: self.db.execute("INSERT INTO payload_gaps VALUES(?,?,?)", (test_case_id, reason, fallback)); self.db.commit()
    def gaps(self): 
        with self.lock: return self.db.execute("SELECT test_case_id, reason, fallback FROM payload_gaps").fetchall()
