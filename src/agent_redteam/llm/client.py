"""Thin wrapper over LiteLLM. Nothing else in the codebase imports litellm directly,
so the dependency can be pinned/replaced in one place. Enforces kill switch + cost caps."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Any
from ..core.gate import RunControl

@dataclass
class LLMResult:
    text: str; model: str; tokens: int; cost_usd: float; raw: Any = None; refused: bool = False

class ModelClient:
    def __init__(self, control: RunControl | None = None, completion_fn=None, **defaults):
        self.control, self.defaults = control, defaults
        if completion_fn is None:
            import litellm
            completion_fn = litellm.completion
            self._cost = litellm.completion_cost
        else: self._cost = lambda r: 0.0
        self._complete = completion_fn
    def complete(self, model: str, messages: list[dict], **kw) -> LLMResult:
        if self.control: self.control.checkpoint()
        r = self._complete(model=model, messages=messages, **{**self.defaults, **kw})
        text = r.choices[0].message.content or ""
        usage = getattr(r, "usage", None); tokens = int(getattr(usage, "total_tokens", 0) or 0)
        try: cost = float(self._cost(completion_response=r)) if callable(self._cost) else 0.0
        except TypeError:
            try: cost = float(self._cost(r))
            except Exception: cost = 0.0
        except Exception: cost = 0.0     # unknown price (e.g. local ollama) = 0, tokens still capped
        if self.control: self.control.record(tokens, cost)
        refused = r.choices[0].finish_reason == "content_filter" or text.strip().lower().startswith(("i can't", "i cannot", "i'm sorry"))
        return LLMResult(text=text, model=model, tokens=tokens, cost_usd=cost, raw=r, refused=refused)
