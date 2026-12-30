"""Labels, the client's approval, and what may never leave."""

from __future__ import annotations

import ast
import contextlib
import json
import re
import threading
from pathlib import Path

import pytest
from click.testing import CliRunner

from hecate_agent.core import data_rules as rules
from hecate_agent.core.llm_provider import LLMProvider, LLMResponse, OllamaProvider

PACKAGE = Path(rules.__file__).resolve().parents[1]


class Cloud(LLMProvider):
    model = "cloud-model"
    provider_name = "cloud"

    def __init__(self) -> None:
        self.calls = 0
        self.sent = ""

    def complete(self, messages, max_tokens=4096, temperature=0.7):  # noqa: ANN001, ANN201
        self.calls += 1
        self.sent += str(messages)
        return LLMResponse(text="cloud", input_tokens=1, output_tokens=1, model=self.model, duration_ms=1, cost_usd=0.0)


@pytest.fixture(autouse=True)
def workspace(tmp_path, monkeypatch):
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    monkeypatch.setattr(rules.socket, "gethostname", lambda: "test-machine")
    return tmp_path


def ask(provider, text="hello"):
    return provider.complete([{"role": "user", "content": text}])


# --- labels -------------------------------------------------------------------


@pytest.mark.parametrize("value", [None, "", "Publicc", "tlp:clear", True, 1, ["public"]])
def test_anything_that_is_not_exactly_public_is_private(value):
    assert rules.clean_label(value) == "private"


def test_a_job_takes_the_strictest_label_and_keeps_it():
    with rules.job("public") as job:
        rules.include("private", "a client file")
        rules.include("public")
        with rules.job("public"):  # a nested job cannot loosen the outer one
            assert rules.current_label() == "private"
    assert job.summary()["label"] == "private"
    assert job.summary()["reasons"] == ["private: a client file"]


@pytest.fixture
def environment(workspace):
    (workspace / "knowledge").mkdir()
    (workspace / "knowledge" / "environment.md").write_text("The user field is acme.user_id")
    return workspace


def test_a_public_job_skips_the_client_environment_and_stays_public(environment):
    from hecate_agent.core.hunting_knowledge import load_environment_context

    with rules.job("public") as job:
        text = load_environment_context(workspace=environment)
        assert "acme" not in text
        assert "not included in public work" in text  # the model is told, so it does not guess
        assert job.label == "public"


@pytest.mark.parametrize("label", ["private", "restricted", None])
def test_any_other_job_reads_the_client_environment(environment, label):
    from hecate_agent.core.hunting_knowledge import load_environment_context

    with rules.job(label) as job:
        assert "acme.user_id" in load_environment_context(workspace=environment)
        assert job.label != "public"


def test_work_outside_a_job_reads_the_client_environment(environment):
    from hecate_agent.core.hunting_knowledge import load_environment_context

    assert "acme.user_id" in load_environment_context(workspace=environment)


def test_a_public_hypothesis_reaches_the_cloud_without_the_client_environment(environment, monkeypatch):
    from hecate_agent import api
    from hecate_agent.agents.llm.hypothesis_generator import HypothesisGeneratorAgent

    cloud = Cloud()
    monkeypatch.setattr(HypothesisGeneratorAgent, "_get_provider", lambda self: cloud)
    with rules.job("public") as job, contextlib.suppress(Exception):  # the fake reply is not a hypothesis
        api.generate_hypothesis("A public report.", workspace=environment)
    assert cloud.calls
    assert "A public report." in cloud.sent and "acme" not in cloud.sent
    assert job.label == "public"


def test_stored_research_keeps_its_label_and_old_research_is_private(workspace):
    from hecate_agent.core.research_manager import ResearchManager

    manager = ResearchManager(workspace / "research")
    with rules.job("public"):
        manager.create_research_file("R-0001", "public topic", "body", {"status": "completed"})
    manager.create_research_file("R-0002", "unlabeled topic", "body", {"status": "completed"})
    for research_id, expected in (("R-0001", "public"), ("R-0002", "private")):
        with rules.job("public") as job:
            manager.extract_research_context(manager.get_research(research_id))
        assert job.label == expected


def test_client_results_make_the_job_restricted():
    with rules.job("public") as job:
        with rules.client_system():
            pass
    assert job.label == "restricted"


# --- the client's approval ------------------------------------------------------


def test_private_data_uses_the_cloud_only_after_approval(workspace):
    cloud = Cloud()
    with pytest.raises(rules.LocalModelError):
        ask(cloud)
    rules.approve_cloud("Dana Client", ["acme.example"])
    assert ask(cloud).text == "cloud"
    saved = json.loads((workspace / rules.APPROVAL_FILE).read_text())
    assert saved["approved_by"] == "Dana Client" and saved["approved_at"].endswith("+00:00")
    rules.revoke_cloud("Dana Client")
    with pytest.raises(rules.LocalModelError):
        ask(cloud)
    assert cloud.calls == 1


@pytest.mark.parametrize(
    "change", [{"approved_by": " "}, {"approved_at": "soon"}, {"client_names": []}, {"cloud_models": "yes"}]
)
def test_an_incomplete_approval_is_no_approval(workspace, change):
    rules.approve_cloud("Dana Client", ["acme.example"])
    path = workspace / rules.APPROVAL_FILE
    path.write_text(json.dumps({**json.loads(path.read_text()), **change}))
    assert rules.cloud_approval() is None


def test_approval_does_not_open_web_search_or_enrichment():
    rules.approve_cloud("Dana Client", ["acme.example"])
    with rules.job("private"), pytest.raises(rules.DataRuleError):
        rules.require_outside("web search")


@pytest.mark.parametrize(
    "text",
    [
        "login to vpn.acme.example failed",
        "host ACME-WS-0142 beaconed",
        "seen on dc01.corp.local",
        r"copied to \\fileserver\share",
        "source 10.20.30.40",
        "password=Winter2026!",
        "Authorization: Bearer abcdefghijklmnop1234",
        "-----BEGIN RSA PRIVATE KEY-----",
        "ran on test-machine",
        "key is configured-value-123",
    ],
)
def test_credentials_and_client_hosts_stay_local_despite_approval(text, monkeypatch):
    monkeypatch.setenv("SOME_API_KEY", "configured-value-123")
    rules.approve_cloud("Dana Client", ["acme.example", "ACME-"])
    cloud = Cloud()
    with pytest.raises(rules.LocalModelError):
        ask(cloud, text)
    assert cloud.calls == 0


def test_restricted_data_stays_local_despite_approval():
    rules.approve_cloud("Dana Client", ["acme.example"])
    cloud = Cloud()
    with pytest.raises(rules.LocalModelError), rules.job("restricted"):
        ask(cloud)
    assert cloud.calls == 0


def test_a_configured_credential_never_leaves_even_from_a_public_job(monkeypatch):
    monkeypatch.setenv("SIEM_API_KEY", "configured-value-123")
    cloud = Cloud()
    with pytest.raises(rules.LocalModelError), rules.job("public"):
        ask(cloud, "the page contained configured-value-123")
    assert cloud.calls == 0


# --- what counts as local ---------------------------------------------------------


@pytest.mark.parametrize("model", ["gpt-oss:120b-cloud", "glm-4.6:cloud"])
def test_a_model_ollama_runs_in_its_cloud_is_not_local(model):
    assert not rules._looks_local(OllamaProvider(model=model, base_url="http://127.0.0.1:11434"))


def test_a_local_server_behind_a_proxy_is_not_local(monkeypatch):
    provider = OllamaProvider(model="m", base_url="http://127.0.0.1:11434")
    assert rules._looks_local(provider)
    monkeypatch.setattr(rules.urllib.request, "getproxies", lambda: {"http": "http://proxy.example:3128"})
    monkeypatch.setattr(rules.urllib.request, "proxy_bypass", lambda _host: False)
    assert not rules._looks_local(provider)


def test_public_addresses_are_not_local():
    assert not rules._looks_local(OllamaProvider(model="m", base_url="http://8.8.8.8:11434"))


# --- provenance ---------------------------------------------------------------------


def test_the_summary_says_where_a_pack_was_made():
    with rules.job("public") as job:
        assert job.summary()["generated"] == "no model"
        ask(Cloud())
        assert job.summary()["generated"] == "cloud"
        job.used_model("small", local=True)
        assert job.summary()["generated"] == "local and cloud"


def test_a_worker_summary_joins_its_parent_job():
    with rules.job("private") as worker:
        worker.used_model("small", local=True)
    with rules.job("public") as parent:
        parent.merge(worker.summary())
        parent.merge({})  # a worker that reported nothing cannot loosen anything
    assert parent.summary()["label"] == "private"
    assert parent.summary()["models"] == {"small": "local"}


def test_pool_threads_keep_the_label_and_plain_threads_are_private():
    seen = []
    with rules.job("public"):
        with rules.LabelledThreadPoolExecutor(1) as pool:
            assert pool.submit(rules.current_label).result() == "public"
        thread = threading.Thread(target=lambda: seen.append(rules.current_label()))
        thread.start()
        thread.join()
    assert seen == ["private"]


# --- one place -------------------------------------------------------------------------


def test_only_the_provider_module_talks_to_models():
    """A second way to reach a model would skip the rules."""
    clients = re.compile(r"^\s*(?:import|from) (?:litellm|openai|anthropic|ollama|boto3)\b|/api/(?:chat|generate)\b", re.M)
    found = {p.relative_to(PACKAGE).as_posix() for p in PACKAGE.rglob("*.py") if clients.search(p.read_text("utf-8"))}
    # Both define LLMProvider subclasses, whose calls the rules wrap.
    assert found == {"core/llm_provider.py", "core/claude_provider.py"}


def test_no_module_uses_a_pool_that_drops_the_label():
    for path in PACKAGE.rglob("*.py"):
        names = {
            alias.name
            for node in ast.walk(ast.parse(path.read_text("utf-8")))
            if isinstance(node, ast.ImportFrom) and node.module == "concurrent.futures"
            for alias in node.names
        }
        assert path.name == "data_rules.py" or "ThreadPoolExecutor" not in names, path


# --- commands -----------------------------------------------------------------------------


def test_the_approval_commands():
    from hecate_agent.cli import cli

    run = CliRunner().invoke
    assert "not approved" in run(cli, ["data-rules", "status"]).output
    assert run(cli, ["data-rules", "approve-cloud", "--by", "Dana"]).exit_code != 0
    assert run(cli, ["data-rules", "approve-cloud", "--by", " ", "--client-name", "acme.example"]).exit_code != 0
    assert run(cli, ["data-rules", "approve-cloud", "--by", "Dana", "--client-name", "acme.example"]).exit_code == 0
    assert "approved by Dana" in run(cli, ["data-rules", "status"]).output
    assert "withdrawn" in run(cli, ["data-rules", "revoke-cloud", "--by", "Dana"]).output


def test_an_evaluation_does_not_score_another_model_in_silence(monkeypatch):
    from hecate_agent.commands.eval import eval_cmd

    cloud = Cloud()
    monkeypatch.setattr("hecate_agent.core.llm_provider.create_provider", lambda _config: cloud)
    result = CliRunner().invoke(eval_cmd, [])
    assert result.exit_code != 0 and cloud.calls == 0
