"""Requests to Claude Sonnet 5.6, its stop reasons, and which jobs may use it."""

from __future__ import annotations

import pytest

from hecate_agent.core import data_rules
from hecate_agent.core.llm_provider import create_provider
from hecate_agent.core.llm_router import create_router

ASK = [{"role": "system", "content": "Be exact."}, {"role": "user", "content": "Read this report."}]


def test_the_request_follows_the_migration_guide(api):
    reply = create_provider().complete(ASK, max_tokens=4096, temperature=0.0)
    (sent,) = api.requests
    assert reply.text == "ok"
    assert reply.model == sent["model"] == "claude-sonnet-5-6"
    assert "temperature" not in sent
    assert sent["system"] == "Be exact."
    assert [m["role"] for m in sent["messages"]] == ["user"]
    assert sent["output_config"] == {"effort": "medium"}
    assert sent["max_tokens"] >= 4096 + 16000  # thinking counts toward the limit


@pytest.mark.parametrize("capability", ["source_extraction", "hypothesis", "sigma_draft", "sigma_review"])
def test_extraction_drafting_and_review_use_sonnet_by_default(api, capability):
    assert create_router().complete(ASK, capability=capability).model == "claude-sonnet-5-6"


@pytest.mark.parametrize(
    "provider,model",
    [("anthropic", None), ("litellm", None), ("anthropic", "claude-sonnet-5-6"), ("litellm", "anthropic/claude-sonnet-5-6")],
)
def test_every_way_to_name_it_reaches_the_same_code(api, monkeypatch, provider, model):
    monkeypatch.setenv("HECATE_LLM_PROVIDER", provider)
    if model:
        monkeypatch.setenv("HECATE_LLM_MODEL", model)
    assert create_provider().complete(ASK).model == "claude-sonnet-5-6"


@pytest.mark.parametrize("reason", ["max_tokens", "model_context_window_exceeded"])
def test_a_cut_off_reply_is_an_error(api, reason):
    from hecate_agent.core.llm_provider import LLMTruncatedError

    api.replies = [{"text": '{"artifacts": [', "stop_reason": reason}]
    with pytest.raises(LLMTruncatedError) as caught:
        create_provider().complete(ASK)
    assert "artifacts" not in str(caught.value)  # it can quote the report
    assert len(api.requests) == 1


def test_a_refusal_is_an_error_that_names_its_category(api):
    from hecate_agent.core.llm_provider import LLMRefusedError

    api.replies = [{"text": "", "stop_reason": "refusal", "stop_details": {"type": "refusal", "category": "cyber"}}]
    with pytest.raises(LLMRefusedError, match="cyber"):
        create_provider().complete(ASK)


def test_an_empty_or_unknown_ending_is_not_an_answer(api):
    from hecate_agent.core.llm_provider import LLMReplyError

    for reply in ({"text": ""}, {"stop_reason": "something_new"}):
        api.replies = [reply]
        with pytest.raises(LLMReplyError):
            create_provider().complete(ASK)


def test_unusable_replies_do_not_trip_the_circuit_breaker(api):
    from hecate_agent.core.llm_provider import LLMTruncatedError

    api.replies = [{"stop_reason": "max_tokens", "output": 5000}] * 8
    for _ in range(8):
        with pytest.raises(LLMTruncatedError):
            create_provider().complete(ASK, max_tokens=5000)
    assert create_provider().complete(ASK).text == "ok"


def test_a_cut_off_local_reply_is_an_error_too(api):
    from hecate_agent.core.llm_provider import LLMTruncatedError

    api.local_replies = [{"message": {"content": "half"}, "done_reason": "length", "eval_count": 10}]
    token = data_rules._job.set(None)
    try:
        with data_rules.job("private") as job:
            with pytest.raises(LLMTruncatedError):
                create_router().complete(ASK)
            # The model worked, so a caller may ask again with a smaller section.
            assert create_router().complete(ASK).text == "local reply"
        assert job.summary()["generated"] == "local"
    finally:
        data_rules._job.reset(token)
    assert "/v1/messages" not in api.paths


@pytest.mark.parametrize("tier", ["SIMPLE", "COMPLEX"])
def test_tier_settings_never_send_a_private_job_to_sonnet(api, monkeypatch, tier):
    for name in ("SIMPLE", "COMPLEX"):
        monkeypatch.setenv(f"HECATE_LLM_{name}_PROVIDER", "anthropic")
        monkeypatch.setenv(f"HECATE_LLM_{name}_MODEL", "claude-sonnet-5-6")
    token = data_rules._job.set(None)
    try:
        with data_rules.job("private"):
            reply = create_router().complete(ASK, tier=tier.lower())
    finally:
        data_rules._job.reset(token)
    assert reply.model == "test-local"
    assert "/v1/messages" not in api.paths


def test_tier_settings_do_not_replace_the_private_model(api, monkeypatch):
    """A local tier is not the model a person chose for private data."""
    monkeypatch.setenv("HECATE_LLM_SIMPLE_PROVIDER", "ollama")
    monkeypatch.setenv("HECATE_LLM_SIMPLE_MODEL", "some-other-local")
    monkeypatch.setenv("HECATE_LLM_SIMPLE_BASE_URL", api.url)
    token = data_rules._job.set(None)
    try:
        with data_rules.job("private"):
            assert create_router().complete(ASK, tier="simple").model == "test-local"
    finally:
        data_rules._job.reset(token)
