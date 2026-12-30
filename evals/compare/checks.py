"""The checks every version's hunts go through. They are the product's own."""

from hecate_agent.core.report_hunts import check_hunt as check
from hecate_agent.core.report_hunts import elastic_fields, used_fields

__all__ = ["check", "elastic_fields", "used_fields"]
