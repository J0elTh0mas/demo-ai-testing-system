import threading, time
class RateLimiter:
    """Simple per-minute limiter (sliding window). clock/sleep injectable for tests."""
    def __init__(self, per_minute: int, clock=time.monotonic, sleep=time.sleep):
        self.n, self.clock, self.sleep, self.t, self.lock = per_minute, clock, sleep, [], threading.Lock()
    def acquire(self):
        with self.lock:
            now = self.clock(); self.t = [x for x in self.t if now - x < 60]
            if len(self.t) >= self.n:
                wait = 60 - (now - self.t[0]); self.sleep(max(wait, 0)); now = self.clock(); self.t = [x for x in self.t if now - x < 60]
            self.t.append(self.clock())
