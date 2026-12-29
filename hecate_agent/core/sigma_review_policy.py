"""Shared rejection policy for generated Sigma rules and their consumers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Optional

from hecate_agent.core.sigma_quality import quality_block_reason


def review_block_reason(document: Any, *, filename: str = "") -> Optional[str]:
    """A rejection blocks use even when its explanation has no verified quote.

    Quote verification describes the evidence for a review, not permission to
    ignore its verdict. Rejected and revision-required proposals remain diagnostics,
    not accepted rules. Echo/README titles and documentation IOCs are also blocked.
    """
    if not isinstance(document, Mapping):
        return None
    quality = quality_block_reason(document, filename=filename)
    if quality:
        return quality
    from hecate_agent.core.sigma_precision import precision_problem

    source = document.get("logsource")
    detection = document.get("detection")
    if isinstance(source, Mapping) and isinstance(detection, dict):
        problem = precision_problem(
            detection,
            str(source.get("category") or ""),
            f"{document.get('title', '')} {document.get('description', '')}",
        )
        if problem:
            return problem
    review = document.get("hecate_review")
    if not isinstance(review, Mapping) or str(review.get("verdict", "")).strip().lower() not in {"reject", "revise"}:
        return None
    issues = review.get("issues") or []
    if isinstance(issues, str):
        issues = [issues]
    reason = review.get("unverified_contradiction") or review.get("contradiction")
    if not reason and isinstance(issues, (list, tuple)):
        reason = "; ".join(str(issue) for issue in issues if str(issue).strip())
    reason = str(reason or "Not approved during automated rule review")[:2000]
    return "Revision required: " + reason if str(review.get("verdict")).strip().lower() == "revise" else reason
