"""Tests for hecate_agent.core.cycle_events."""

from __future__ import annotations

import json
from pathlib import Path
import threading

import pytest

from hecate_agent.core import cycle_events


def test_bind_and_current_cycle() -> None:
    cycle_events.bind_cycle("cycle-abc")
    assert cycle_events.current_cycle() == "cycle-abc"

    seen: list[str] = []

    def _worker() -> None:
        seen.append(cycle_events.current_cycle())

    thread = threading.Thread(target=_worker)
    thread.start()
    thread.join()
    # ContextVar defaults to "" on unrelated threads
    assert seen == [""]
    cycle_events.bind_cycle("")


def test_emit_noop_when_env_unset(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("HECATE_EVENTS_LOG", raising=False)
    cycle_events.emit({"event": "skipped"})
    assert list(tmp_path.iterdir()) == []


def test_emit_appends_jsonl_with_bound_and_explicit_cycle_id(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    log_path = tmp_path / "nested" / "events.jsonl"
    monkeypatch.setenv("HECATE_EVENTS_LOG", str(log_path))
    cycle_events.bind_cycle("bound-1")
    try:
        cycle_events.emit({"event": "one", "value": object()})
        cycle_events.emit({"event": "two", "cycle_id": "explicit-2"})
    finally:
        cycle_events.bind_cycle("")

    rows = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 2
    assert rows[0]["event"] == "one"
    assert rows[0]["cycle_id"] == "bound-1"
    assert isinstance(rows[0]["ts"], float)
    assert isinstance(rows[0]["value"], str)
    assert rows[1]["event"] == "two"
    assert rows[1]["cycle_id"] == "explicit-2"


def test_emit_swallows_os_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Point HECATE_EVENTS_LOG at an existing directory so open(..., "a") raises IsADirectoryError
    monkeypatch.setenv("HECATE_EVENTS_LOG", str(tmp_path))
    cycle_events.emit({"event": "ignored"})
