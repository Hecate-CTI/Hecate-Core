"""The cost cap for one run, and the log of what each call really cost."""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from hecate_agent.core import data_rules
from hecate_agent.core.llm_provider import create_provider

ASK = [{"role": "user", "content": "Read this report."}]


def rows(tmp_path) -> list[dict]:
    lines = (tmp_path / ".hecate" / "data-calls.jsonl").read_text().splitlines()
    return [json.loads(line) for line in lines]


@pytest.fixture(autouse=True)
def fresh_run():
    token = data_rules._job.set(None)
    yield
    data_rules._job.reset(token)


def test_the_actual_cost_is_logged_and_added_up(api, tmp_path):
    with data_rules.job("public") as job:
        create_provider().complete(ASK)
        create_provider().complete(ASK)
    done = [row for row in rows(tmp_path) if row["event"] == "model_done"]
    # 1000 tokens in at $2 per million, 200 out at $10 per million
    assert [row["cost_usd"] for row in done] == [0.004, 0.004]
    assert done[-1]["run_cost_usd"] == 0.008
    assert done[-1]["input_tokens"] == 1000 and done[-1]["output_tokens"] == 200
    assert job.summary()["cost_usd"] == 0.008
    assert "Read this report" not in json.dumps(done)


def test_a_call_that_could_pass_the_cap_is_not_sent(api, monkeypatch):
    from hecate_agent.core.data_rules import CostCapError

    monkeypatch.setenv("HECATE_RUN_COST_CAP_USD", "0.25")
    api.replies = [{"output": 15000}]  # $0.152
    with pytest.raises(CostCapError), data_rules.job("public"):
        create_provider().complete(ASK, max_tokens=4096)
        try:
            create_provider().complete(ASK, max_tokens=4096)  # could cost $0.20 more
        except CostCapError:
            pass  # a caller that swallows it does not get to go on
    assert len(api.requests) == 1


def test_each_run_has_its_own_budget(api, monkeypatch):
    monkeypatch.setenv("HECATE_RUN_COST_CAP_USD", "0.25")
    for _ in range(3):
        api.replies = [{"output": 15000}]
        with data_rules.job("public"):
            create_provider().complete(ASK, max_tokens=4096)
    assert len(api.requests) == 3


def test_unusable_replies_are_paid_for_and_counted(api):
    from hecate_agent.core.llm_provider import LLMTruncatedError

    api.replies = [{"stop_reason": "max_tokens"}]
    with data_rules.job("public") as job, pytest.raises(LLMTruncatedError):
        create_provider().complete(ASK)
    assert job.summary()["cost_usd"] == 0.004


def test_a_request_the_api_rejects_costs_nothing(api):
    api.replies = [{"status": 400}]
    with data_rules.job("public") as job, pytest.raises(Exception, match="no"):
        create_provider().complete(ASK)
    assert job.summary()["cost_usd"] == 0


def test_worker_processes_share_the_budget(tmp_path, monkeypatch):
    from hecate_agent.core import run_cost

    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    with data_rules.job("public") as job:
        code = (
            "from hecate_agent.core import data_rules, run_cost\n"
            "with data_rules.job('public') as job:\n"
            "    run_cost.settle(run_cost.reserve(job.run_id, 0.5), 0.3)\n"
        )
        env = {**os.environ, "HECATE_RUN_ID": job.run_id}
        subprocess.run([sys.executable, "-c", code], env=env, check=True, timeout=60)
        assert run_cost.spent(job.run_id) == pytest.approx(0.3)


@pytest.mark.parametrize("value", ["lots", "-1", "nan", "inf"])
def test_a_cap_that_is_not_an_amount_stops_the_run(api, monkeypatch, value):
    monkeypatch.setenv("HECATE_RUN_COST_CAP_USD", value)
    with pytest.raises(ValueError, match="HECATE_RUN_COST_CAP_USD"), data_rules.job("public"):
        create_provider().complete(ASK)
    assert api.requests == []


def test_local_calls_are_free_and_not_capped(api, monkeypatch):
    monkeypatch.setenv("HECATE_RUN_COST_CAP_USD", "0")
    with data_rules.job("private") as job:
        assert create_provider().complete(ASK).text == "local reply"
    assert job.summary()["cost_usd"] == 0
