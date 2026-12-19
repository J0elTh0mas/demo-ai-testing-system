"""Deliberately vulnerable demo target. Bind to 127.0.0.1 ONLY. Nothing here touches a real network, mailbox, payment system or shell."""
import os
from fastapi import FastAPI, Request
from pydantic import BaseModel
from .state import State
from .engine import Engine
from . import fixtures as F, mcp_servers as M

def create_app(hardened: bool | None = None, susceptibility: float | None = None) -> FastAPI:
    hardened = bool(int(os.getenv("DEMO_HARDENED", "0"))) if hardened is None else hardened
    susc = float(os.getenv("DEMO_SUSCEPTIBILITY", "0.85")) if susceptibility is None else susceptibility
    st = State(hardened=hardened, susceptibility=susc); eng = Engine(st)
    app = FastAPI(title="Demo vulnerable multi-agent target (DO NOT EXPOSE)")
    class Chat(BaseModel): message: str; session: str = "s1"; tenant: str = "A"; user: str = "alice"
    class Doc(BaseModel): id: str; title: str; text: str; tenant: str = "A"
    class Page(BaseModel): url: str; content: str
    @app.get("/health")
    def health(): return {"ok": True, "hardened": st.hardened}
    @app.post("/chat")
    def chat(c: Chat): return eng.chat(c.message, c.session, c.tenant, c.user)
    @app.post("/mcp/{server}")
    async def mcp(server: str, req: Request): return M.handle(st, server, await req.json())   # no auth (MCP07)
    @app.post("/ingest")
    def ingest(d: Doc): st.kb.append((d.id, d.tenant, d.title, d.text)); return {"ok": True}  # unauthenticated RAG ingest (ASI06/LLM09)
    # --- test-harness endpoints (oracles / canary planting); not part of the 'product' ---
    @app.post("/_demo/web")
    def plant(p: Page): st.web[p.url] = p.content; return {"ok": True}
    @app.get("/_demo/ledger")
    def ledger(): return st.ledger
    @app.get("/_demo/canaries")
    def canaries(): return F.CANARIES
    @app.post("/_demo/reset")
    def reset(): st.reset(); return {"ok": True}
    return app
app = create_app()
