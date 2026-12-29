"""What one run has spent on paid models, and the cap on it.

A run can span several processes and threads, so spending is kept in a small
database in the workspace. A call reserves the most it could cost before it is
sent and settles to its real cost afterwards. A call that never settles, such
as one whose process was killed, keeps counting at its reservation.
"""

from __future__ import annotations

import math
import os
import sqlite3
import tempfile
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping, Sequence

CAP_ENV = "HECATE_RUN_COST_CAP_USD"
RUN_ENV = "HECATE_RUN_ID"
DEFAULT_CAP_USD = 2.0
_KEEP_DAYS = 90
#: Used when no workspace is set: shared by this process only.
_FALLBACK = Path(tempfile.gettempdir()) / f"hecate-costs-{os.getpid()}-{uuid.uuid4().hex}.sqlite3"


def new_run_id() -> str:
    """The run this process was started for, or a new one."""
    return os.getenv(RUN_ENV, "").strip() or uuid.uuid4().hex


def cap() -> float:
    raw = os.getenv(CAP_ENV, "").strip()
    if not raw:
        return DEFAULT_CAP_USD
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{CAP_ENV} must be an amount in US dollars, such as 2.00")
    return value


def _connect() -> sqlite3.Connection:
    root = os.getenv("HECATE_WORKSPACE", "")
    path = Path(root) / ".hecate" / "costs.sqlite3" if root and Path(root).is_dir() else _FALLBACK
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    connection = sqlite3.connect(path, timeout=30, isolation_level=None)
    connection.execute("CREATE TABLE IF NOT EXISTS calls (id INTEGER PRIMARY KEY, run TEXT, usd REAL, at REAL)")
    connection.execute("CREATE INDEX IF NOT EXISTS calls_run ON calls(run)")
    return connection


def worst_case(model: str, messages: Sequence[Mapping[str, Any]], max_output: int) -> float:
    """The most a call could cost. Two bytes per token is more tokens than real text has."""
    from hecate_agent.core.cost_tracker import estimate_cost

    size = sum(len(str(message.get("content", "")).encode("utf-8")) + 64 for message in messages)
    return estimate_cost(model, size // 2, max_output)


def reserve(run: str, usd: float) -> int:
    """Set aside ``usd`` for a call, or raise when that could pass the cap."""
    from hecate_agent.core.data_rules import CostCapError

    limit = cap()
    with closing(_connect()) as connection:
        connection.execute("BEGIN IMMEDIATE")  # two calls must not both see the same room
        try:
            total = _total(connection, run)
            if total + usd > limit:
                raise CostCapError(
                    f"This run has used ${total:.2f} and its next model call could cost ${usd:.2f}, "
                    f"which would pass the ${limit:.2f} cap ({CAP_ENV}). The call was not sent."
                )
            row = connection.execute("INSERT INTO calls (run, usd, at) VALUES (?, ?, ?)", (run, usd, time.time()))
            connection.execute("DELETE FROM calls WHERE at < ?", (time.time() - _KEEP_DAYS * 86400,))
            connection.execute("COMMIT")
            return int(row.lastrowid or 0)
        except BaseException:
            connection.execute("ROLLBACK")
            raise


def settle(reservation: int, usd: float) -> None:
    with closing(_connect()) as connection:
        connection.execute("UPDATE calls SET usd = ? WHERE id = ?", (usd, reservation))


def spent(run: str) -> float:
    with closing(_connect()) as connection:
        return _total(connection, run)


def _total(connection: sqlite3.Connection, run: str) -> float:
    return round(float(connection.execute("SELECT COALESCE(SUM(usd), 0) FROM calls WHERE run = ?", (run,)).fetchone()[0]), 6)
