"""Thin, auditable wrapper around the Anthropic Messages API.

Every Claude call in this project goes through here, for three reasons:

* Structured output only. Calls force a single tool with a JSON schema, so the
  rest of the system receives validated data, never free text to parse.
* Reproducibility. Each request is hashed (model, system, tool, messages). In
  `auto` or `record` mode the response is stored under that hash; in `replay`
  mode the same request is answered from disk with no network and no API key.
  Evaluation runs can therefore be published and re-run exactly.
* Accounting. Calls, cache hits and token usage are counted so evaluation
  reports can state what a run cost.

Configuration (environment or a git-ignored .env file):
    ANTHROPIC_API_KEY   required for live calls
    ANTHROPIC_MODEL     default claude-opus-5-5 (strongest: claude-fable-5-2)
    CLAUDE_CACHE        off | auto | record | replay   (default off)
    CLAUDE_CACHE_DIR    default .claude_cache
"""
from __future__ import annotations
import hashlib
import json
import os
import threading
from typing import Any, Dict, Optional

DEFAULT_MODEL = "claude-opus-5-5"
CACHE_MODES = {"off", "auto", "record", "replay"}


class CacheMiss(RuntimeError):
    """Raised in replay mode when a request has no stored response."""


def load_dotenv(path: str = ".env") -> None:
    """Minimal .env loader so the key can live in a git-ignored file."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def _to_plain(obj: Any) -> Any:
    if hasattr(obj, "model_dump"):
        return obj.model_dump()
    if isinstance(obj, dict):
        return {k: _to_plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_to_plain(v) for v in obj]
    if hasattr(obj, "__dict__"):
        return {k: _to_plain(v) for k, v in vars(obj).items()}
    return obj


class ClaudeClient:
    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None,
                 cache_mode: Optional[str] = None, cache_dir: Optional[str] = None,
                 client: Any = None, max_retries: int = 3, timeout: float = 120.0):
        load_dotenv()
        self.model = model or os.environ.get("ANTHROPIC_MODEL", DEFAULT_MODEL)
        self.cache_mode = (cache_mode or os.environ.get("CLAUDE_CACHE", "off")).lower()
        if self.cache_mode not in CACHE_MODES:
            raise ValueError(f"CLAUDE_CACHE must be one of {sorted(CACHE_MODES)}")
        self.cache_dir = cache_dir or os.environ.get("CLAUDE_CACHE_DIR", ".claude_cache")
        self._api_key = api_key
        self._sdk = client
        self._max_retries = max_retries
        self._timeout = timeout
        self._lock = threading.Lock()
        self.usage = {"calls": 0, "cache_hits": 0, "input_tokens": 0, "output_tokens": 0}

    # -- plumbing -----------------------------------------------------------
    def _client(self):
        if self._sdk is None:
            key = self._api_key or os.environ.get("ANTHROPIC_API_KEY")
            if not key:
                raise ValueError("No Anthropic API key. Set ANTHROPIC_API_KEY (or use "
                                 "CLAUDE_CACHE=replay with a recorded cache).")
            import anthropic  # lazy: the rest of the repo runs without the SDK
            self._sdk = anthropic.Anthropic(api_key=key, max_retries=self._max_retries,
                                            timeout=self._timeout)
        return self._sdk

    @staticmethod
    def request_key(request: Dict[str, Any]) -> str:
        blob = json.dumps(request, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()

    def _cache_path(self, key: str) -> str:
        return os.path.join(self.cache_dir, key[:2], f"{key}.json")

    def _read_cache(self, key: str) -> Optional[Dict[str, Any]]:
        path = self._cache_path(key)
        if not os.path.exists(path):
            return None
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)

    def _write_cache(self, key: str, record: Dict[str, Any]) -> None:
        path = self._cache_path(key)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp.{threading.get_ident()}"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, path)

    # -- public -------------------------------------------------------------
    def call_tool(self, system: str, user: str, tool: Dict[str, Any],
                  max_tokens: int = 2048) -> Dict[str, Any]:
        """Force Claude to answer by calling `tool`; return the tool input dict."""
        request = {
            "model": self.model, "max_tokens": max_tokens, "system": system,
            "tools": [tool], "tool_choice": {"type": "tool", "name": tool["name"]},
            "messages": [{"role": "user", "content": user}],
        }
        key = self.request_key(request)

        if self.cache_mode in ("auto", "replay"):
            cached = self._read_cache(key)
            if cached is not None:
                with self._lock:
                    self.usage["cache_hits"] += 1
                return cached["tool_input"]
            if self.cache_mode == "replay":
                raise CacheMiss(f"no recorded response for request {key[:12]}")

        resp = self._client().messages.create(**request)
        tool_input = None
        for block in getattr(resp, "content", []):
            if getattr(block, "type", None) == "tool_use" and getattr(block, "name", None) == tool["name"]:
                tool_input = _to_plain(block.input)
                break
        if tool_input is None:
            raise RuntimeError(f"Claude did not call {tool['name']} "
                               f"(stop_reason={getattr(resp, 'stop_reason', None)})")

        usage = getattr(resp, "usage", None)
        with self._lock:
            self.usage["calls"] += 1
            self.usage["input_tokens"] += int(getattr(usage, "input_tokens", 0) or 0)
            self.usage["output_tokens"] += int(getattr(usage, "output_tokens", 0) or 0)

        if self.cache_mode in ("auto", "record"):
            self._write_cache(key, {"request_key": key, "model": self.model,
                                    "tool_input": tool_input,
                                    "usage": _to_plain(usage) if usage is not None else None})
        return tool_input
