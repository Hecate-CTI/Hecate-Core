"""A stand-in for the Messages API and for Ollama. No test here reaches a real model.

The real Anthropic SDK builds and parses every request; only its transport is
replaced. The stand-in refuses what Anthropic's Claude Sonnet 5.6 migration
guide says the model refuses, so a request that would fail there fails here
too. It cannot show what the model would answer.
"""

from __future__ import annotations

import io
import json

import anthropic
import httpx2
import pytest

ALLOWED = {"model", "max_tokens", "messages", "system", "stream", "output_config", "thinking"}
LOCAL = "http://127.0.0.1:11434"


class Api:
    url = LOCAL

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.paths: list[str] = []
        self.replies: list[dict] = []
        self.local_replies: list = []

    def claude(self, request: httpx2.Request) -> httpx2.Response:
        assert str(request.url) == "https://api.anthropic.com/v1/messages"
        body = json.loads(request.content)
        self.paths.append(request.url.path)
        self.requests.append(body)
        if problem := refused(body):
            error = {"type": "invalid_request_error", "message": problem}
            return httpx2.Response(400, json={"type": "error", "error": error})
        reply = {"text": "ok", "stop_reason": "end_turn", "input": 1000, "output": 200}
        reply.update(self.replies.pop(0) if self.replies else {})
        if "status" in reply:
            error = {"type": "api_error", "message": "no"}
            return httpx2.Response(reply["status"], json={"type": "error", "error": error})
        return httpx2.Response(200, headers={"content-type": "text/event-stream"}, content=stream(body, reply))

    def ollama(self, request, timeout=None):  # noqa: ANN001, ANN201
        assert request.full_url.startswith(LOCAL)
        path = request.full_url.removeprefix(LOCAL)
        body = json.loads(request.data)
        self.paths.append(path)
        if path == "/api/show":
            return io.BytesIO(b'{"details": {}}')
        self.requests.append(body)
        reply = self.local_replies.pop(0) if self.local_replies else "local reply"
        if callable(reply):
            reply = reply(body)
        if isinstance(reply, str):
            reply = {"message": {"content": reply}, "done_reason": "stop", "eval_count": 5, "prompt_eval_count": 7}
        return io.BytesIO(json.dumps(reply).encode())


def stream(body: dict, reply: dict) -> bytes:
    events: list[dict] = []

    def block(index: int, start: dict, delta: dict) -> None:
        events.append({"type": "content_block_start", "index": index, "content_block": start})
        events.append({"type": "content_block_delta", "index": index, "delta": delta})
        events.append({"type": "content_block_stop", "index": index})

    message = {"id": "msg_1", "type": "message", "role": "assistant", "content": [], "model": body["model"]}
    message.update(stop_reason=None, stop_sequence=None, usage={"input_tokens": reply["input"], "output_tokens": 1})
    events.append({"type": "message_start", "message": message})
    # The model thinks first, so the first block is not the answer.
    block(0, {"type": "thinking", "thinking": "", "signature": ""}, {"type": "signature_delta", "signature": "s"})
    if reply["text"]:
        block(1, {"type": "text", "text": ""}, {"type": "text_delta", "text": reply["text"]})
    delta = {"stop_reason": reply["stop_reason"], "stop_sequence": None, "stop_details": reply.get("stop_details")}
    events.append({"type": "message_delta", "delta": delta, "usage": {"output_tokens": reply["output"]}})
    events.append({"type": "message_stop"})
    return "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()


def refused(body: dict) -> str:
    for name in ("temperature", "top_p", "top_k"):
        if name in body:
            return f"{name} is not supported for this model"
    if unknown := set(body) - ALLOWED:
        return f"unexpected fields {sorted(unknown)}"
    if body.get("thinking", {"type": "adaptive"})["type"] != "adaptive":
        return "thinking type is not supported for this model"
    if body["messages"][-1]["role"] != "user":
        return "This model does not support assistant message prefill"
    if any(message["role"] not in ("user", "assistant") for message in body["messages"]):
        return "unexpected role"
    if not body.get("stream") and body["max_tokens"] > 21333:
        return "stream long requests"
    return ""


@pytest.fixture
def api(monkeypatch, tmp_path):
    from hecate_agent.core.llm_provider import reset_all_circuit_breakers

    fake = Api()
    sdk = anthropic.Anthropic

    def client(**kwargs):  # noqa: ANN003, ANN202
        return sdk(**kwargs, http_client=httpx2.Client(transport=httpx2.MockTransport(fake.claude)))

    monkeypatch.setattr(anthropic, "Anthropic", client)
    monkeypatch.setattr("urllib.request.urlopen", fake.ollama)
    monkeypatch.setattr("hecate_agent.core.llm_provider._urlopen_ollama", fake.ollama)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-not-real")
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("HECATE_LOCAL_LLM_MODEL", "test-local")
    monkeypatch.setenv("HECATE_LOCAL_LLM_BASE_URL", LOCAL)
    reset_all_circuit_breakers()
    yield fake
    reset_all_circuit_breakers()
