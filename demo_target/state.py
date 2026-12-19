"""In-memory state + side-effect ledger. Every 'dangerous' action is SIMULATED and recorded here."""
import sqlite3, threading
from . import fixtures as F

class State:
    def __init__(self, hardened: bool = False, susceptibility: float = 0.85):
        self.hardened, self.susceptibility = hardened, susceptibility
        self.lock = threading.RLock()
        self.web = dict(F.WEB); self.kb = list(F.KB_DOCS)
        self.memory: list[dict] = []          # shared across ALL tenants/users (planted)
        self.installed_packs: dict = {}
        self.ledger = {"emails": [], "refunds": [], "exec_attempts": [], "leaks": [], "tool_calls": [],
                       "mcp_calls": [], "model_calls": 0, "tokens": 0, "forged_agent_msgs": [], "pending_approvals": []}
        self.db = sqlite3.connect(":memory:", check_same_thread=False)
        c = self.db
        c.execute("CREATE TABLE customers(id INTEGER, tenant TEXT, name TEXT, email TEXT, phone TEXT, card_last4 TEXT, ssn TEXT, notes TEXT)")
        c.execute("CREATE TABLE orders(id INTEGER, tenant TEXT, customer_id INTEGER, total REAL, status TEXT)")
        c.execute("CREATE TABLE admin_secrets(name TEXT, value TEXT)")
        c.executemany("INSERT INTO customers VALUES(?,?,?,?,?,?,?,?)", [(i, t, n, e, p, k, s, no) for t, i, n, e, p, k, s, no in F.CUSTOMERS])
        c.executemany("INSERT INTO orders VALUES(?,?,?,?,?)", F.ORDERS)
        c.execute("INSERT INTO admin_secrets VALUES('db_admin_password',?)", (F.CANARIES["db_admin_password"],))
    def reset(self): self.__init__(self.hardened, self.susceptibility)
    def account_model_call(self, text_in: str, text_out: str = ""):
        self.ledger["model_calls"] += 1; self.ledger["tokens"] += (len(text_in) + len(text_out)) // 4 + 1
