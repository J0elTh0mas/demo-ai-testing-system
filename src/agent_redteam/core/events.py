"""Single internal event bus. All agents publish here; UI (SSE), logging and persistence subscribe."""
from __future__ import annotations
import asyncio, threading, itertools
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

@dataclass
class Event:
    type: str                       # e.g. phase.started, attempt.completed, finding.created, budget.update, kill
    data: dict[str, Any] = field(default_factory=dict)
    source: str = "system"
    seq: int = 0
    ts: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    def to_dict(self): return dict(seq=self.seq, ts=self.ts, type=self.type, source=self.source, data=self.data)

class EventBus:
    def __init__(self, history: int = 10_000):
        self._subs: list[Callable[[Event], None]] = []
        self._hist: deque[Event] = deque(maxlen=history)
        self._lock = threading.Lock(); self._seq = itertools.count(1)
    def subscribe(self, fn: Callable[[Event], None], replay: bool = False) -> Callable[[], None]:
        with self._lock:
            if replay:
                for e in self._hist: fn(e)
            self._subs.append(fn)
        def unsubscribe():
            with self._lock:
                if fn in self._subs: self._subs.remove(fn)
        return unsubscribe
    def publish(self, type: str, source: str = "system", **data) -> Event:
        with self._lock:
            ev = Event(type=type, data=data, source=source, seq=next(self._seq))
            self._hist.append(ev); subs = list(self._subs)
        for fn in subs:
            try: fn(ev)
            except Exception: pass          # a broken subscriber must never stop a run
        return ev
    def history(self, since: int = 0) -> list[Event]:
        with self._lock: return [e for e in self._hist if e.seq > since]
    def async_queue(self, loop: asyncio.AbstractEventLoop, replay: bool = True):
        """Bridge to async consumers (SSE). Returns (queue, unsubscribe)."""
        q: asyncio.Queue[Event] = asyncio.Queue()
        unsub = self.subscribe(lambda e: loop.call_soon_threadsafe(q.put_nowait, e), replay=replay)
        return q, unsub
