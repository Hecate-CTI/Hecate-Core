"""Sonnet reads a report whole. The local model reads all of it too, in sections."""

from __future__ import annotations

import json

import pytest

from hecate_agent.core import data_rules
from hecate_agent.core.llm_router import create_router

LAST = "Finally the operator ran wevtutil.exe cl Security to clear the log."


def report(chars: int) -> str:
    lines, size = [], 0
    while size < chars:
        lines.append(f"Paragraph {len(lines)} describes the background of the campaign in general terms.")
        size += len(lines[-1]) + 1
    return "\n".join([*lines, LAST])


@pytest.fixture
def private():
    token = data_rules._job.set(None)
    with data_rules.job("private") as job:
        yield job
    data_rules._job.reset(token)


def sent_text(body: dict) -> str:
    return "\n".join(m["content"] for m in body["messages"])


def test_the_12000_character_cut_is_gone_for_sonnet(api):
    text = report(40_000)
    create_router().complete([{"role": "user", "content": text}], capability="source_extraction")
    assert api.requests[0]["messages"][0]["content"] == text


def extraction_reply(body: dict) -> str:
    if LAST not in sent_text(body):
        return '{"artifacts": []}'
    return json.dumps(
        {"artifacts": [{"kind": "command_line", "value": "wevtutil.exe cl Security", "role": "attacker", "evidence": LAST}]}
    )


def test_sonnet_extracts_from_the_whole_report_in_one_call(api):
    from hecate_agent.core.source_evidence import extract_source_evidence

    api.replies = [{"text": extraction_reply({"messages": [{"content": LAST}]})}]
    evidence = extract_source_evidence("https://report.example/x", page_text=report(60_000))
    assert len(api.requests) == 1
    assert LAST in sent_text(api.requests[0])
    assert evidence.error in (None, "")


def test_the_local_model_extracts_every_section(api, private):
    from hecate_agent.core.source_evidence import extract_source_evidence

    text = report(60_000)
    api.local_replies = [extraction_reply] * 40
    extract_source_evidence("https://report.example/x", page_text=text)
    prompts = [sent_text(body) for body in api.requests]
    assert len(prompts) > 1
    assert all(len(prompt) <= 12_000 and "truncated" not in prompt for prompt in prompts)
    assert all(any(line in prompt for prompt in prompts) for line in text.splitlines())


def test_a_cut_off_section_is_read_again_in_halves(api):
    from hecate_agent.core.source_evidence import extract_source_evidence

    api.replies = [{"stop_reason": "max_tokens"}, {"text": '{"artifacts": []}'}, {"text": '{"artifacts": []}'}]
    evidence = extract_source_evidence("https://report.example/x", page_text=report(8_000))
    assert len(api.requests) == 3
    assert any("cut off" in note for note in evidence.dropped)


def sigma_prompt(intel: str) -> str:
    from hecate_agent.agents.llm.sigma_generator import SigmaGenerationInput, SigmaGeneratorAgent

    agent = SigmaGeneratorAgent(llm_enabled=True)
    data = SigmaGenerationInput(hypothesis="The operator clears logs.", techniques=["T1070.001"], threat_intel=intel)
    return agent._build_prompt(data, "process_creation")


def test_the_2000_character_cut_is_gone_for_sonnet(api):
    assert LAST in sigma_prompt(report(9_000))
    assert api.requests == []  # nothing to condense


def copy_last(body: dict) -> str:
    """Selects the one useful line, and invents another that is not in the report."""
    found = [LAST] if LAST in sent_text(body) else []
    return "\n".join([*found, "The actor also deployed ransomware."])


def test_the_local_model_picks_passages_from_every_section_for_sigma(api, private):
    api.local_replies = [copy_last] * 40
    prompt = sigma_prompt(report(30_000))
    assert LAST in prompt
    assert "ransomware" not in prompt  # not in the report, so not passed on
    assert len(api.requests) > 1


def researcher(text: str):
    from hecate_agent.agents.llm.hunt_researcher import HuntResearcherAgent

    agent = HuntResearcherAgent(llm_enabled=True)
    agent._set_source_context(text)
    return agent


def test_research_synthesis_sees_the_whole_report_with_sonnet(api):
    assert LAST in researcher(report(40_000))._source_block()


def test_research_synthesis_sees_every_section_locally(api, private):
    api.local_replies = [copy_last] * 40
    block = researcher(report(40_000))._source_block()
    assert LAST in block and "ransomware" not in block
    assert len(block) < 13_000


def test_a_job_that_turns_private_stops_using_the_whole_report(api):
    """Private context can join after the report was read. The local model must not get it uncut."""
    agent = researcher(report(40_000))
    assert len(agent._source_block()) > 40_000
    token = data_rules._job.set(data_rules.Job("private"))
    api.local_replies = [copy_last] * 40
    try:
        assert len(agent._source_block()) < 13_000
    finally:
        data_rules._job.reset(token)


def test_a_prompt_the_local_model_would_silently_cut_is_an_error(api, monkeypatch):
    from hecate_agent.core.llm_provider import LLMPromptTooLongError, OllamaProvider

    provider = OllamaProvider(model="m", base_url=api.url, num_ctx=2048)
    with pytest.raises(LLMPromptTooLongError):
        provider.complete([{"role": "user", "content": report(20_000)}], max_tokens=512)
    assert api.requests == []


def hypothesis_prompt(text: str) -> str:
    from hecate_agent.agents.llm.hypothesis_generator import HypothesisGenerationInput, HypothesisGeneratorAgent

    data = HypothesisGenerationInput(threat_intel=text, past_hunts=[], environment={})
    return HypothesisGeneratorAgent(llm_enabled=True)._build_prompt(data)


def test_the_hypothesis_sees_the_whole_report_with_sonnet(api):
    text = report(40_000)
    assert text in hypothesis_prompt(text)
    assert api.requests == []


def test_the_hypothesis_sees_every_section_locally(api, private):
    api.local_replies = [copy_last] * 40
    text = report(60_000)
    prompt = hypothesis_prompt(text)
    assert LAST in prompt and "ransomware" not in prompt
    assert len(prompt) < len(hypothesis_prompt("A short report.")) + 14_000


CUT_OFF = {"message": {"content": "Paragraph 0"}, "done_reason": "length", "eval_count": 1500, "prompt_eval_count": 7}


def test_a_section_with_too_many_passages_is_read_again_in_halves(api, private):
    api.local_replies = [CUT_OFF, *[copy_last] * 40]
    text = f"{LAST}\n" + report(30_000)
    assert LAST in hypothesis_prompt(text)
    first, half = (sent_text(body) for body in api.requests[:2])
    assert len(half) < len(first) * 0.7


def test_a_model_that_never_finishes_is_an_error_not_a_partial_report(api, private):
    from hecate_agent.core.llm_provider import LLMTruncatedError

    api.local_replies = [CUT_OFF] * 60
    with pytest.raises(LLMTruncatedError):
        hypothesis_prompt(report(30_000))
    assert len(api.requests) < 10  # it gives up on the first section it cannot read
