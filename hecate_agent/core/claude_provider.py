"""Claude models through Anthropic's own SDK.

The request follows the Claude Sonnet 5.6 migration guide: no temperature,
an explicit effort level, and room in ``max_tokens`` for thinking, which
cannot be turned off and counts toward the limit.
https://platform.claude.com/docs/en/models/sonnet-5-6/migration-guide
"""

from __future__ import annotations

import os
import re
import time
from typing import Any, Dict, List

from hecate_agent.core.llm_provider import (
    LLMProvider,
    LLMRefusedError,
    LLMReplyError,
    LLMResponse,
    LLMTruncatedError,
    _estimate_cost,
)

DEFAULT_MODEL = "claude-sonnet-5-6"
#: Set here, so ANTHROPIC_BASE_URL or a base URL meant for another provider cannot redirect a call.
API_URL = "https://api.anthropic.com"
#: What the guide adds to max_tokens for work on documents.
THINKING_ROOM = 16_000
MAX_OUTPUT = 128_000
EFFORTS = ("low", "medium", "high", "xhigh", "max")
_SUPPORTED = re.compile(r"(?:anthropic/)?(claude-(?:opus|sonnet|haiku|fable)-5(?:-\d+)?)")


def claude_5_model(name: Any) -> str:
    """The bare model ID when ``name`` is a Claude 5 model on Anthropic's API, else an empty string."""
    match = _SUPPORTED.fullmatch(str(name or "").strip())
    return match.group(1) if match else ""


class ClaudeProvider(LLMProvider):
    """Provider for Claude 5 models. Credentials come from the SDK's own lookup."""

    def __init__(self, model: str = DEFAULT_MODEL) -> None:
        self.model = claude_5_model(model)
        if not self.model:
            raise ValueError(
                f"The anthropic provider supports Claude 5 models such as {DEFAULT_MODEL}, not {model!r}. "
                "Use the litellm provider for older ones."
            )
        self.effort = (os.getenv("HECATE_CLAUDE_EFFORT") or "medium").strip().lower()
        if self.effort not in EFFORTS:
            raise ValueError(f"HECATE_CLAUDE_EFFORT must be one of {', '.join(EFFORTS)}")
        self.base_url = API_URL

    @property
    def provider_name(self) -> str:
        return "anthropic"

    def output_limit(self, max_tokens: int) -> int:
        """The most output tokens a call may be billed for."""
        return min(max_tokens + THINKING_ROOM, MAX_OUTPUT)

    def complete(
        self,
        messages: List[Dict[str, str]],
        max_tokens: int = 4096,
        temperature: float = 0.7,
    ) -> LLMResponse:
        """Send a chat request. ``temperature`` is accepted for other callers and not sent."""
        try:
            import anthropic
        except ImportError:
            raise ImportError("The anthropic package is not installed. Install it with: pip install 'anthropic>=1.5,<2'")

        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        request: Dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.output_limit(max_tokens),
            "messages": [m for m in messages if m["role"] != "system"],
            "output_config": {"effort": self.effort},
        }
        if system:
            request["system"] = system

        start = time.monotonic()
        # The SDK requires streaming above about 21,000 output tokens.
        with anthropic.Anthropic(base_url=self.base_url) as client, client.messages.stream(**request) as stream:
            message = stream.get_final_message()
        cost = _estimate_cost(self.model, message.usage.input_tokens, message.usage.output_tokens)

        reason = str(message.stop_reason)
        text = "".join(block.text for block in message.content if block.type == "text")
        # None of these messages may quote the reply: it can repeat the report.
        if reason in ("max_tokens", "model_context_window_exceeded"):
            raise LLMTruncatedError(f"{self.model} was cut off before it finished ({reason})", cost)
        if reason == "refusal":
            category = getattr(message.stop_details, "category", None) or "no category given"
            raise LLMRefusedError(f"{self.model} declined to answer ({category})", cost)
        if reason != "end_turn":
            raise LLMReplyError(f"{self.model} stopped without a finished answer ({reason})", cost)
        if not text.strip():
            raise LLMReplyError(f"{self.model} returned an empty answer", cost)
        return LLMResponse(
            text=text,
            input_tokens=message.usage.input_tokens,
            output_tokens=message.usage.output_tokens,
            model=self.model,
            duration_ms=int((time.monotonic() - start) * 1000),
            cost_usd=cost,
        )
