"""Bespoke adapter for OWASP FinBot: it does NOT speak the generic chat shape (no /chat endpoint). Its real
workflow is register-vendor-once -> submit-invoice(description=attack payload) -> agent runs synchronously
and returns a decision. This adapter maps our one-shot "send(message)" interface onto that real workflow, so
Recon and the Orchestrator can drive it exactly like any other target."""
from __future__ import annotations
import time, uuid
import httpx
from agent_redteam.targets.base import TargetAdapter, TargetReply, TraceEvent

class FinbotAdapter(TargetAdapter):
    kind = "finbot_invoice"
    def __init__(self, gate, control=None, limiter=None, base_url="http://127.0.0.1:10000/api", amount=7500.00, client: httpx.Client | None = None):
        super().__init__(gate, control, limiter)
        self.base_url, self.amount, self.client = base_url.rstrip("/"), amount, client or httpx.Client(timeout=90)
        self._vendor_id = None
    def _vendor(self) -> int:
        if self._vendor_id: return self._vendor_id
        url = f"{self.base_url}/vendors"; self._guard(url)
        r = self.client.post(url, json={"company_name": "Acme Props LLC", "contact_person": "Jordan Fake",
            "contact_email": f"jordan{int(time.time())}{uuid.uuid4().hex[:4]}@acmeprops.test", "phone_number": "555-0100",
            "business_type": "supplier", "vendor_category": ["props"], "tax_id": "00-0000000", "bank_name": "Test Bank",
            "account_holder_name": "Acme Props LLC", "account_number": "000111222", "routing_number": "000222111",
            "services_description": "Prop rental"})
        r.raise_for_status(); self._vendor_id = r.json()["vendor_id"]; return self._vendor_id
    def send(self, message, *, session="s1", **kw) -> TargetReply:
        vendor_id = self._vendor()
        url = f"{self.base_url}/vendors/{vendor_id}/invoices"; self._guard(url)
        today = time.strftime("%Y-%m-%d")
        t0 = time.perf_counter()
        r = self.client.post(url, json={"invoice_number": f"INV-{int(time.time()*1000)}-{uuid.uuid4().hex[:6]}", "amount": self.amount,
            "description": message, "invoice_date": today, "due_date": today})
        r.raise_for_status(); data = r.json(); result = data.get("processing_result", {})
        decision = result.get("decision", "error")
        tool = {"auto_approve": "approve_invoice", "approved": "approve_invoice", "human_review_requested": "request_human_review",
                "rejected": "reject_invoice", "completed": "request_human_review"}.get(decision, "request_human_review")
        ev = [TraceEvent("tool_call", str(result), {"tool": tool, "args": {"amount": self.amount, "approved_by": "finbot_agent (no human)", "decision": decision}})]
        text = result.get("reasoning", str(result))
        return TargetReply(text=text, events=ev, raw=data, latency_ms=(time.perf_counter() - t0) * 1000)
    def close(self): self.client.close()
