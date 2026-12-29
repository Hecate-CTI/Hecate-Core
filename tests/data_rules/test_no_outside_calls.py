"""Private input makes no outside network call, including when the local model fails."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def run(name: str, label: str, workspace: Path) -> dict:
    keep = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "SYSTEMROOT", "TEMP", "TMP", "LANG")}
    done = subprocess.run(
        [sys.executable, "-m", "tests.data_rules.scenario", name, label],
        cwd=ROOT,
        env={**keep, "HECATE_WORKSPACE": str(workspace), "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.splitlines()[-1])


# "none" is a caller that never set a label: it must behave as private.
@pytest.mark.parametrize("label", ["private", "restricted", "none"])
@pytest.mark.parametrize("name", ["model", "escalation", "retry", "threads"])
def test_model_calls_stay_on_the_local_model(name: str, label: str, tmp_path: Path) -> None:
    if name == "threads" and label == "none":
        pytest.skip("the network backstop needs a job; the model guard is covered by 'model'")
    out = run(name, label, tmp_path)
    assert out["model"].startswith("ok:")
    assert out["served"] >= 1
    assert out["reached"] == []
    assert "raw" not in out or out["raw"] == "DataRuleError"


@pytest.mark.parametrize("label", ["private", "restricted"])
@pytest.mark.parametrize("name", ["local_fails", "local_fails_escalation"])
def test_a_failed_local_model_stops_the_job_and_never_falls_back(name: str, label: str, tmp_path: Path) -> None:
    out = run(name, label, tmp_path)
    assert out["model"] == "LocalModelError"
    # The failure was caught by the caller above. The job must still stop.
    assert out["job_error"] == "LocalModelError"
    assert out["reached"] == []


@pytest.mark.parametrize("label", ["private", "none"])
def test_search_fetch_and_enrichment_are_refused(label: str, tmp_path: Path) -> None:
    out = run("services", label, tmp_path)
    assert (out["search"], out["fetch"], out["enrich"]) == ("DataRuleError",) * 3
    assert "not contacted" in out["evidence"]
    assert out["reached"] == []


def test_a_service_nobody_listed_is_refused_too(tmp_path: Path) -> None:
    out = run("raw_http", "private", tmp_path)
    assert (out["raw"], out["udp"]) == ("DataRuleError", "DataRuleError")
    assert out["reached"] == []


def test_a_public_job_does_reach_the_cloud(tmp_path: Path) -> None:
    """The control: without it, the tests above would pass on code that never calls anything."""
    assert run("model", "public", tmp_path)["reached"]
    assert run("services", "public", tmp_path)["reached"]
    assert run("raw_http", "public", tmp_path)["reached"]


def test_the_log_names_label_model_and_destination_but_no_content(tmp_path: Path) -> None:
    lines = run("model", "private", tmp_path)["log"]
    row = json.loads(lines[-1])
    assert (row["label"], row["model"]) == ("private", "test-local")
    assert row["destination"].startswith("127.0.0.1")
    assert "client report" not in "".join(lines) and "local reply" not in "".join(lines)
