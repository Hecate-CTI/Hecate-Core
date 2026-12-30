"""Model budget, verified-response cache and telemetry for one source stage."""

import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urldefrag

EXTRACTOR_VERSION = "1"
MAX_CACHE_ENTRIES = 512
MAX_CACHE_REPLY_BYTES = 128000


def _backend_identity(backend: Any) -> Dict[str, Any]:
    identity: Dict[str, Any] = {
        attr: getattr(backend, attr, None)
        for attr in ("provider_name", "model", "model_id", "base_url", "region", "num_ctx", "think")
    }
    if (schema := getattr(backend, "response_schema", None)) is not None:
        identity["response_schema"] = schema
    return identity


def _non_negative_int(value: Any) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _non_negative_float(value: Any) -> float:
    try:
        return max(0.0, float(value or 0.0))
    except (TypeError, ValueError):
        return 0.0


class SourceBudgetExceeded(RuntimeError):
    """No further source model calls fit in the stage's budget."""


class SourceExtractionSession:
    """Shared by extraction and classification; providers are created lazily once.

    Token limits use conservative UTF-8 prompt-byte reservations plus the
    provider's capped output allowance. These reservations are separate from
    reported/billable token usage, which is never estimated in telemetry.
    """

    def __init__(
        self,
        *,
        max_calls: int = 16,
        max_tokens: int = 256000,
        cache_path: Optional[Path] = None,
        cache_ttl_sec: int = 86400,
        provider: Any = None,
    ) -> None:
        if max_calls < 1 or max_tokens < 1 or cache_ttl_sec < 0:
            raise ValueError("Source budgets must be positive and cache TTL nonnegative")
        self.max_calls = max_calls
        self.max_tokens = max_tokens
        self.cache_path = cache_path
        self.cache_ttl_sec = cache_ttl_sec
        self.calls = 0
        self.tokens_used = 0
        self.exhausted = False
        self.attempts: List[Dict[str, Any]] = []
        self._provider: Any = provider
        self._source = ""

    def bind_source(self, url: str, text: str) -> None:
        self._source = self._hash([urldefrag(url.strip())[0], text])

    @staticmethod
    def _hash(value: Any) -> str:
        return hashlib.sha256(json.dumps(value, sort_keys=True).encode("utf-8")).hexdigest()

    def snapshot(self) -> Dict[str, Any]:
        return {
            "max_calls": self.max_calls,
            "max_tokens": self.max_tokens,
            "model_calls": self.calls,
            "token_budget_used": self.tokens_used,
            "budget_exhausted": self.exhausted,
            "cache_hits": sum(row["cache_hit"] for row in self.attempts),
            "attempts": list(self.attempts),
        }

    def section_chars(self, text: str, whole: int, small: int) -> int:
        """How much of a source fits one extraction call on the model that would answer."""
        from hecate_agent.core.data_rules import reads_whole_reports
        from hecate_agent.core.llm_router import create_router

        if self._provider is None:
            self._provider = create_router()
        return whole if reads_whole_reports(self._provider, text, "source_extraction") else small

    def _cache_read(self, key: str) -> Optional[str]:
        if not self.cache_path or not self.cache_ttl_sec or not self.cache_path.exists():
            return None
        try:
            with closing(sqlite3.connect(self.cache_path, timeout=0.2)) as conn:
                row = conn.execute(
                    "SELECT reply FROM responses WHERE key = ? AND created_at > ?",
                    (key, time.time() - self.cache_ttl_sec),
                ).fetchone()
            return row[0] if row and isinstance(row[0], str) else None
        except (OSError, sqlite3.Error):
            return None  # A cache failure never changes grounding or stops a hunt.

    def _cache_write(self, key: str, reply: str) -> None:
        if not self.cache_path or not self.cache_ttl_sec or len(reply.encode("utf-8")) > MAX_CACHE_REPLY_BYTES:
            return
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(self.cache_path, timeout=0.2)) as conn, conn:
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS responses (key TEXT PRIMARY KEY, reply TEXT NOT NULL, created_at REAL NOT NULL)"
                )
                conn.execute("CREATE INDEX IF NOT EXISTS response_age ON responses(created_at)")
                conn.execute("INSERT OR REPLACE INTO responses VALUES (?, ?, ?)", (key, reply, time.time()))
                conn.execute("DELETE FROM responses WHERE created_at <= ?", (time.time() - self.cache_ttl_sec,))
                conn.execute(
                    "DELETE FROM responses WHERE key IN (SELECT key FROM responses ORDER BY created_at DESC LIMIT -1 OFFSET ?)",
                    (MAX_CACHE_ENTRIES,),
                )
        except (OSError, sqlite3.Error):
            pass

    def complete(
        self,
        messages: List[Dict[str, str]],
        usage: Dict[str, Any],
        *,
        phase: str,
        chunk: int = 0,
        depth: int = 0,
        validate: Callable[[str], bool],
    ) -> str:
        from hecate_agent.core.data_rules import effective_provider
        from hecate_agent.core.llm_provider import LLMProvider, LLMTruncatedError, OllamaProvider
        from hecate_agent.core.llm_router import LLMRouter, create_router

        started = time.monotonic()
        capability = "feed_classification" if phase == "classification" else "source_extraction"
        row: Dict[str, Any] = {
            "phase": phase,
            "chunk": chunk,
            "retry_depth": depth,
            "cache_hit": False,
            "status": "error",
            "input_tokens": None,
            "output_tokens": None,
            "capability": capability,
        }
        try:
            if self._provider is None:
                self._provider = create_router()
            provider = self._provider
            backend = provider.provider_for(capability=capability) if isinstance(provider, LLMRouter) else provider
            # Key the cache on the model that would really answer under the data rules.
            backend = effective_provider(backend, messages) if isinstance(backend, LLMProvider) else backend
            # A whole report needs a longer list of artifacts than one section does.
            reply_limit = 3000 if isinstance(backend, OllamaProvider) else max(3000, len(messages[-1]["content"]) // 8)
            reply_limit = min(reply_limit, 16000)
            from hecate_agent.core.llm_escalate import can_escalate

            escalatable = isinstance(provider, LLMRouter) and can_escalate(provider, capability=capability)
            identity = _backend_identity(backend)
            if escalatable:
                larger = provider.complex
                larger = effective_provider(larger, messages) if isinstance(larger, LLMProvider) else larger
                identity["escalation"] = _backend_identity(larger)
            key = self._hash([EXTRACTOR_VERSION, self._source, identity, messages, reply_limit, 0.0])
            cached = self._cache_read(key)
            if cached is not None and validate(cached):
                row.update(cache_hit=True, status="cached")
                return cached

            # UTF-8 bytes bound ordinary text tokens conservatively; allow for
            # chat framing as well. Reserve output before dispatch, so even
            # failed calls or providers omitting usage cannot bypass the cap.
            prompt_bound = sum(len(message["content"].encode("utf-8")) + 256 for message in messages)
            allowance = min(reply_limit, self.max_tokens - self.tokens_used - prompt_bound)
            if self.calls >= self.max_calls or allowance <= 0:
                self.exhausted = True
                row["status"] = "budget_exhausted"
                raise SourceBudgetExceeded("source extraction call/token budget exhausted")
            reservation = prompt_bound + allowance
            self.calls += 1
            self.tokens_used += reservation
            row["reserved_tokens"] = reservation
            usage["llm_calls"] = usage.get("llm_calls", 0) + 1
            usage.setdefault("input_token_samples", 0)

            skip_simple = escalatable and provider.would_clip(messages)

            def _record_usage(resp: Any) -> tuple[int, int]:
                in_tokens = _non_negative_int(getattr(resp, "input_tokens", 0))
                out_tokens = _non_negative_int(getattr(resp, "output_tokens", 0))
                duration_ms = _non_negative_int(getattr(resp, "duration_ms", 0))
                cost_usd = _non_negative_float(getattr(resp, "cost_usd", 0.0))
                usage["input_tokens"] = usage.get("input_tokens", 0) + in_tokens
                usage["output_tokens"] = usage.get("output_tokens", 0) + out_tokens
                usage["input_token_samples"] = usage.get("input_token_samples", 0) + int(in_tokens > 0)
                usage["max_input_tokens"] = max(usage.get("max_input_tokens", 0), in_tokens)
                usage["llm_duration_ms"] = usage.get("llm_duration_ms", 0) + duration_ms
                usage["cost_usd"] = usage.get("cost_usd", 0.0) + cost_usd
                usage["models"] = sorted({*usage.get("models", []), resp.model})
                return in_tokens, out_tokens

            if skip_simple:
                row["escalated"] = True
                from hecate_agent.core.llm_activity import call_meta

                with call_meta(escalated="true", escalate_from="simple_over_budget"):
                    response = provider.complete(
                        messages,
                        max_tokens=allowance,
                        temperature=0.0,
                        tier="complex",
                        capability=capability,
                    )
            elif isinstance(provider, LLMRouter):
                response = provider.complete(
                    messages,
                    max_tokens=allowance,
                    temperature=0.0,
                    capability=capability,
                )
            else:
                response = provider.complete(messages, max_tokens=allowance, temperature=0.0)

            in_tokens, out_tokens = _record_usage(response)
            output_bound = out_tokens if out_tokens > 0 else allowance
            self.tokens_used += max(prompt_bound, in_tokens) + output_bound - reservation
            reply_text = response.text if isinstance(response.text, str) else ""
            valid = isinstance(response.text, str) and bool(validate(reply_text))

            if not skip_simple and not valid and escalatable:
                escalate_allowance = min(reply_limit, self.max_tokens - self.tokens_used - prompt_bound)
                if self.calls < self.max_calls and escalate_allowance > 0:
                    row.update(
                        status="invalid_response",
                        input_tokens=in_tokens or None,
                        output_tokens=out_tokens or None,
                        duration_ms=max(0, round((time.monotonic() - started) * 1000)),
                    )
                    self.attempts.append(row)
                    started = time.monotonic()
                    escalate_reservation = prompt_bound + escalate_allowance
                    row = {
                        "phase": phase,
                        "chunk": chunk,
                        "retry_depth": depth,
                        "cache_hit": False,
                        "status": "error",
                        "input_tokens": None,
                        "output_tokens": None,
                        "capability": capability,
                        "reserved_tokens": escalate_reservation,
                        "escalated": True,
                    }
                    self.calls += 1
                    self.tokens_used += escalate_reservation
                    usage["llm_calls"] = usage.get("llm_calls", 0) + 1
                    from hecate_agent.core.llm_activity import call_meta

                    with call_meta(escalated="true", escalate_from="simple"):
                        response = provider.complete(
                            messages,
                            max_tokens=escalate_allowance,
                            temperature=0.0,
                            tier="complex",
                            capability=capability,
                        )
                    in_tokens, out_tokens = _record_usage(response)
                    escalate_output = out_tokens if out_tokens > 0 else escalate_allowance
                    self.tokens_used += max(prompt_bound, in_tokens) + escalate_output - escalate_reservation
                    reply_text = response.text if isinstance(response.text, str) else ""
                    valid = isinstance(response.text, str) and bool(validate(reply_text))

            row.update(
                status="ok" if valid else "invalid_response",
                input_tokens=in_tokens or None,
                output_tokens=out_tokens or None,
            )
            if row["status"] == "ok":
                self._cache_write(key, reply_text)
            return reply_text
        except LLMTruncatedError as exc:
            row["status"] = "truncated"
            usage["cost_usd"] = usage.get("cost_usd", 0.0) + exc.cost_usd
            raise
        finally:
            row["duration_ms"] = max(0, round((time.monotonic() - started) * 1000))
            self.attempts.append(row)
