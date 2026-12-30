"""Conversion reuse must not share mutable results or bypass validation."""

from concurrent.futures import ThreadPoolExecutor
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from hecate_agent import api
from hecate_agent.core import sigma_transpiler as st
from hecate_agent.core.query_validator import QueryValidationResult, ValidationIssue

RULE = "title: Test process\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n  condition: selection\n"
TARGET = st.SigmaTranspiler.TARGET_SPLUNK


@pytest.fixture
def harness(monkeypatch):
    st.SigmaTranspiler.clear_cache()
    state = {"calls": [], "validations": [], "valid": True, "fail": False}
    monkeypatch.setattr(st, "PYSIGMA_AVAILABLE", True)

    def convert(self, rule, target):
        state["calls"].append((rule, target))
        if state["fail"]:
            raise ValueError("Backend temporarily unavailable")
        return f"{target}: {rule}"

    def validate(target, query):
        state["validations"].append((target, query))
        issues = [] if state["valid"] else [ValidationIssue("error", "policy", "Rejected by current validator")]
        return QueryValidationResult(target, target, query, state["valid"], 1.0, issues)

    monkeypatch.setattr(st.SigmaTranspiler, "_transpile_single_target", convert)
    monkeypatch.setattr(st, "QueryValidator", lambda: SimpleNamespace(validate=validate))
    yield state
    st.SigmaTranspiler.clear_cache()


def test_api_instances_reuse_queries_but_not_mutable_results(harness):
    first = api.transpile_sigma_rule(RULE, [TARGET])[TARGET]
    expected = first.query
    first.query = "caller changed this result"
    first.validation.issues.append(ValidationIssue("error", "caller", "caller mutation"))
    second = api.transpile_sigma_rule(RULE, [TARGET])[TARGET]
    assert second.query == expected
    assert second.validation.issues == []
    assert second is not first
    assert len(harness["calls"]) == 1
    assert len(harness["validations"]) == 2


def test_exact_yaml_and_target_changes_do_not_reuse_old_conversion(harness):
    api.transpile_sigma_rule(RULE, [TARGET])
    changed = RULE.replace("cmd.exe", "powershell.exe")
    assert "powershell" in api.transpile_sigma_rule(changed, [TARGET])[TARGET].query
    api.transpile_sigma_rule(RULE, [st.SigmaTranspiler.TARGET_MDE])
    assert len(harness["calls"]) == 3
    api.transpile_sigma_rule(RULE, [TARGET])
    assert len(harness["calls"]) == 3


def test_cached_query_is_revalidated_and_invalid_results_are_not_retained(harness):
    assert api.transpile_sigma_rule(RULE, [TARGET])[TARGET].success
    harness["valid"] = False
    assert not api.transpile_sigma_rule(RULE, [TARGET])[TARGET].success
    assert len(harness["calls"]) == 1
    harness["valid"] = True
    assert api.transpile_sigma_rule(RULE, [TARGET])[TARGET].success
    assert len(harness["calls"]) == 2


def test_failed_conversion_can_recover_without_cache_clear(harness):
    harness["fail"] = True
    assert not api.transpile_sigma_rule(RULE, [TARGET])[TARGET].success
    harness["fail"] = False
    assert api.transpile_sigma_rule(RULE, [TARGET])[TARGET].success
    assert len(harness["calls"]) == 2


def test_clear_backend_cache_also_invalidates_query_text(harness):
    api.transpile_sigma_rule(RULE, [TARGET])
    st.clear_backend_cache()
    api.transpile_sigma_rule(RULE, [TARGET])
    assert len(harness["calls"]) == 2


def test_concurrent_identical_requests_convert_once(harness, monkeypatch):
    start = threading.Barrier(4, timeout=10)
    original = st.SigmaTranspiler._transpile_single_target

    def slow(self, rule, target):
        time.sleep(0.05)  # release the GIL while the result is still pending
        return original(self, rule, target)

    def request(_):
        start.wait()
        return api.transpile_sigma_rule(RULE, [TARGET])[TARGET].query

    monkeypatch.setattr(st.SigmaTranspiler, "_transpile_single_target", slow)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(request, range(4)))
    assert len(set(results)) == 1
    assert len(harness["calls"]) == 1
    assert len(harness["validations"]) == 4


def test_unrelated_conversions_never_overlap(harness, monkeypatch):
    """The cached backends keep the state of one conversion at a time."""
    running, overlaps = [], []
    original = st.SigmaTranspiler._transpile_single_target

    def convert(self, rule, target):
        running.append(rule)
        time.sleep(0.02)  # give another thread the chance to enter
        overlaps.append(len(running) > 1)
        running.pop()
        return original(self, rule, target)

    monkeypatch.setattr(st.SigmaTranspiler, "_transpile_single_target", convert)
    rules = [RULE + "\n" * i for i in range(4)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda rule: api.transpile_sigma_rule(rule, [TARGET])[TARGET], rules))
    assert all(result.success for result in results)
    assert overlaps == [False] * 4


def test_clear_during_conversion_does_not_repopulate_cache(harness, monkeypatch):
    def convert(self, rule, target):
        st.clear_backend_cache()
        return "converted"

    monkeypatch.setattr(st.SigmaTranspiler, "_transpile_single_target", convert)
    assert api.transpile_sigma_rule(RULE, [TARGET])[TARGET].success
    assert not st._QUERY_CACHE


def test_cache_is_bounded_and_large_queries_are_not_retained(harness, monkeypatch):
    monkeypatch.setattr(st, "MAX_QUERY_CACHE_ENTRIES", 2)
    for title in ("one", "two", "three", "one"):
        api.transpile_sigma_rule(RULE.replace("Test process", title), [TARGET])
    assert len(harness["calls"]) == 4
    assert len(st._QUERY_CACHE) == 2
    st.clear_backend_cache()
    monkeypatch.setattr(st, "MAX_CACHED_QUERY_BYTES", 1)
    api.transpile_sigma_rule(RULE, [TARGET])
    api.transpile_sigma_rule(RULE, [TARGET])
    assert len(harness["calls"]) == 6


def test_subclass_instance_settings_are_not_shared(harness):
    class Custom(st.SigmaTranspiler):
        def _transpile_single_target(self, rule, target):
            return self.query_text

    one, two = Custom(), Custom()
    one.query_text, two.query_text = "first custom mapping", "second custom mapping"
    assert one.transpile(RULE, [TARGET])[TARGET].query == one.query_text
    assert two.transpile(RULE, [TARGET])[TARGET].query == two.query_text


def test_unchanged_native_files_keep_identity_and_permissions(tmp_path):
    path = tmp_path / "query.spl"
    assert st.write_query_if_changed(path, "  index=test  ")
    path.chmod(0o600)
    before = path.stat()
    assert not st.write_query_if_changed(path, "index=test\n")
    assert (path.stat().st_ino, path.stat().st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert st.write_query_if_changed(path, "index=updated")
    assert path.read_text() == "index=updated\n"
    if sys.platform != "win32":
        assert path.stat().st_mode & 0o777 == 0o600
    path.unlink()
    assert st.write_query_if_changed(path, "index=updated")


def test_partial_artifact_write_keeps_already_returned_paths(tmp_path, monkeypatch):
    original = st.write_query_if_changed

    def write(path, query):
        if path.suffix == ".kql":
            raise PermissionError("Destination is read-only")
        return original(path, query)

    monkeypatch.setattr(st, "write_query_if_changed", write)
    results = {
        "splunk": SimpleNamespace(success=True, query="index=test", file_extension=".spl"),
        "kql": SimpleNamespace(success=True, query="DeviceEvents", file_extension=".kql"),
    }
    paths = []
    with pytest.raises(PermissionError):
        paths.extend(st.write_transpiled_queries(tmp_path / "rule.yml", results))
    assert paths == [tmp_path / "rule.spl"]


def test_generated_revision_prunes_only_its_stale_formats(tmp_path):
    path = tmp_path / "service.yml"
    path.write_text("before\n")
    path.with_suffix(".kql").write_text("stale\n")
    untouched = tmp_path / "other.kql"
    untouched.write_text("owned by another rule\n")
    results = {
        "splunk_spl": SimpleNamespace(success=True, query="new", file_extension=".spl"),
        "sentinel_kql": SimpleNamespace(success=False, query=None, file_extension=".kql"),
    }
    assert st.write_generated_rule(path, "after\n", results) == [path, path.with_suffix(".spl")]
    assert path.read_text() == "after\n"
    assert path.with_suffix(".spl").read_text() == "new\n"
    assert not path.with_suffix(".kql").exists()
    assert untouched.read_text() == "owned by another rule\n"


def test_generated_revision_failure_restores_previous_set(tmp_path, monkeypatch):
    path = tmp_path / "service.yml"
    path.write_text("prior\n")
    path.with_suffix(".eql").write_bytes(b"old eql\r\n")
    path.with_suffix(".spl").write_bytes(b"old spl\n")
    previous = {p: p.read_bytes() for p in tmp_path.iterdir()}
    with pytest.raises(ValueError, match="No native query"):
        st.write_generated_rule(path, "after", {})
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == previous

    results = {
        "splunk_spl": SimpleNamespace(success=True, query="new", file_extension=".spl"),
        "sentinel_kql": SimpleNamespace(success=True, query="new", file_extension=".kql"),
    }
    with pytest.raises(ValueError, match="Incomplete conversion"):
        st.write_generated_rule(path, "new YAML", results)
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == previous
    results["elastic_eql"] = SimpleNamespace(success=False, query=None, file_extension=".eql")
    write = st.atomic_write_text

    def fail_yaml(destination, content, **kwargs):
        if destination == path:
            raise PermissionError("failed YAML write")
        return write(destination, content, **kwargs)

    monkeypatch.setattr(st, "atomic_write_text", fail_yaml)
    with pytest.raises(PermissionError, match="failed YAML write"):
        st.write_generated_rule(path, "new YAML\n", results)
    assert {p: p.read_bytes() for p in tmp_path.iterdir()} == previous


def test_generated_revision_refuses_collisions_and_invalid_extensions(tmp_path):
    path = tmp_path / "service.yml"
    results = {"splunk_spl": SimpleNamespace(success=True, query="new", file_extension=".md")}
    with pytest.raises(ValueError, match="extension"):
        st.write_generated_rule(path, "new", results)
    path.with_suffix(".yaml").write_text("other\n")
    with pytest.raises(ValueError, match="same native filenames"):
        st.write_generated_rule(path, "new", {})
    assert not path.exists()


def test_generated_revision_keeps_explicit_line_endings(tmp_path):
    path = tmp_path / "service.yml"
    rule = "title: Service\r\nstatus: test\n"
    results = {"splunk_spl": SimpleNamespace(success=True, query="index=test", file_extension=".spl")}
    st.write_generated_rule(path, rule, results)
    assert path.read_bytes() == rule.encode("utf-8")
    assert path.with_suffix(".spl").read_bytes() == b"index=test\n"
