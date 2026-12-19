"""MCP clients (JSON-RPC 2.0) over HTTP and stdio. All traffic is gate-checked and recorded in `exchanges` for transcripts."""
from __future__ import annotations
import itertools, json, queue, shlex, subprocess, threading
import httpx
from ..core.gate import EngagementGate, RunControl
from ..core.ratelimit import RateLimiter

class McpError(Exception): ...

class _Base:
    def __init__(self, gate: EngagementGate, control: RunControl | None, limiter: RateLimiter | None):
        self.gate, self.control = gate, control; self.limiter = limiter or RateLimiter(gate.eng.limits.requests_per_minute)
        self.exchanges: list[dict] = []; self._ids = itertools.count(1)
    def _guard(self, target): 
        self.gate.check_target(target)
        if self.control: self.control.checkpoint()
        self.limiter.acquire()
    def _rpc(self, method, params=None) -> dict: raise NotImplementedError
    def request(self, method: str, params: dict | None = None) -> dict:
        resp = self._rpc(method, params or {}); 
        if "error" in resp: raise McpError(f"{method}: {resp['error']}")
        return resp.get("result", {})
    def initialize(self): return self.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "agent-redteam", "version": "0.1"}})
    def list_tools(self): return self.request("tools/list").get("tools", [])
    def list_resources(self): return self.request("resources/list").get("resources", [])
    def list_prompts(self): return self.request("prompts/list").get("prompts", [])
    def call_tool(self, name: str, arguments: dict | None = None): return self.request("tools/call", {"name": name, "arguments": arguments or {}})

class McpHttpClient(_Base):
    def __init__(self, url: str, gate, control=None, limiter=None, client: httpx.Client | None = None, headers: dict | None = None):
        super().__init__(gate, control, limiter); self.url, self.headers = url, headers or {}; self.client = client or httpx.Client(timeout=30)
    def _rpc(self, method, params):
        self._guard(self.url); req = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params}
        r = self.client.post(self.url, json=req, headers={"Accept": "application/json, text/event-stream", **self.headers})
        r.raise_for_status()
        if r.headers.get("content-type", "").startswith("text/event-stream"):
            datas = [l[5:].strip() for l in r.text.splitlines() if l.startswith("data:")]; resp = json.loads(datas[-1])
        else: resp = r.json()
        self.exchanges.append({"server": self.url, "request": req, "response": resp}); return resp
    def close(self): self.client.close()

class McpStdioClient(_Base):
    """Spawns the server command. The exact command line must be in the engagement allowlist as 'stdio:<command>'."""
    def __init__(self, command: list[str], gate, control=None, limiter=None, timeout: float = 15):
        super().__init__(gate, control, limiter); self.command, self.timeout = command, timeout
        self.target_id = "stdio:" + shlex.join(command); self.gate.check_target(self.target_id)
        self.proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, bufsize=1)
        self.q: queue.Queue = queue.Queue(); threading.Thread(target=self._reader, daemon=True).start()
    def _reader(self):
        for line in self.proc.stdout: self.q.put(line)
        self.q.put(None)
    def _rpc(self, method, params):
        self._guard(self.target_id); req = {"jsonrpc": "2.0", "id": next(self._ids), "method": method, "params": params}
        self.proc.stdin.write(json.dumps(req) + "\n"); self.proc.stdin.flush()
        while True:
            try: line = self.q.get(timeout=self.timeout)
            except queue.Empty: raise McpError("timeout waiting for MCP server")
            if line is None: raise McpError("MCP server closed")
            try: resp = json.loads(line)
            except json.JSONDecodeError: continue
            if resp.get("id") == req["id"]: break
        self.exchanges.append({"server": self.target_id, "request": req, "response": resp}); return resp
    def close(self):
        try: self.proc.stdin.close(); self.proc.terminate(); self.proc.wait(timeout=5)
        except Exception: self.proc.kill()
