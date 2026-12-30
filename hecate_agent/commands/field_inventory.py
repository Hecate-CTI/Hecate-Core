"""Commands for building, verifying, and inspecting field inventories."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Tuple

import click

from hecate_agent.core.field_inventory import (
    DEFAULT_MAX_SAMPLE_EVENTS,
    build_draft_inventory_from_elastic_mapping,
    load_field_inventory,
    promote_inventory_from_events,
)


@click.group("field-inventory")
def field_inventory() -> None:
    """Build declared draft inventories, verify from event samples, and inspect metadata."""


@field_inventory.command("from-elastic-mapping")
@click.argument("mapping", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("output", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--index", "index_name", default=None, help="Select one index when the mapping file contains several.")
@click.option(
    "--dataset", "datasets", multiple=True, help="Declare an event.dataset covered by this mapping. Repeat for each."
)
@click.option("--note", default=None, help="Optional provenance note to store in the draft inventory.")
def from_elastic_mapping(
    mapping: Path,
    output: Path,
    index_name: Optional[str],
    datasets: Tuple[str, ...],
    note: Optional[str],
) -> None:
    """Build a draft status='declared' inventory JSON from a saved Elastic mapping file."""
    try:
        inv = build_draft_inventory_from_elastic_mapping(
            mapping,
            index_name=index_name,
            datasets=datasets,
            notes=note,
        )
        inv.write_json(output)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None
    queryable = len(inv.queryable_fields())
    non_searchable = len(inv.non_searchable_fields())
    click.echo(
        f"Wrote {inv.status} draft inventory ({len(inv.fields)} fields: {queryable} queryable, "
        f"{non_searchable} non-searchable) -> {output}"
    )


@field_inventory.command("verify")
@click.argument("inventory_path", metavar="INVENTORY", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("events_path", metavar="EVENTS", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.argument("output", type=click.Path(dir_okay=False, path_type=Path))
@click.option("--min-observed", default=1, show_default=True, type=int, help="Minimum distinct events containing a field.")
@click.option(
    "--max-events",
    default=DEFAULT_MAX_SAMPLE_EVENTS,
    show_default=True,
    type=int,
    help="Maximum events to read from the sample file.",
)
@click.option("--time-start", default=None, help="Optional sample window start timestamp (ISO 8601).")
@click.option("--time-end", default=None, help="Optional sample window end timestamp (ISO 8601).")
@click.option(
    "--report",
    "report_path",
    default=None,
    type=click.Path(dir_okay=False, path_type=Path),
    help="Write promotion report JSON.",
)
def verify(
    inventory_path: Path,
    events_path: Path,
    output: Path,
    min_observed: int,
    max_events: int,
    time_start: Optional[str],
    time_end: Optional[str],
    report_path: Optional[Path],
) -> None:
    """Promote only observed queryable fields from a declared inventory into status='verified'."""
    try:
        inv = load_field_inventory(inventory_path)
        report = promote_inventory_from_events(
            inv,
            events_path,
            min_observed=min_observed,
            max_events=max_events,
            time_window_start=time_start,
            time_window_end=time_end,
        )
        report.verified_inventory.write_json(output)
        if report_path is not None:
            report.write_json(report_path)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(
        f"Verified {len(report.promoted_fields)} field(s) from {report.sample_count} event(s) "
        f"({len(report.unobserved_declared_fields)} unobserved, {len(report.non_searchable_declared_fields)} non-searchable, "
        f"{len(report.unknown_event_fields)} unknown in sample) -> {output}"
    )


@field_inventory.command("inspect")
@click.argument("inventory_path", metavar="INVENTORY", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def inspect_inventory(inventory_path: Path) -> None:
    """Print provenance status and field counts without printing field values."""
    try:
        inv = load_field_inventory(inventory_path)
    except (OSError, ValueError) as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(f"schema_version: {inv.schema_version}")
    click.echo(f"status: {inv.status}")
    click.echo(f"draft: {inv.draft}")
    click.echo(f"source_sha256: {inv.source_sha256 or 'none'}")
    click.echo(f"indices: {', '.join(inv.indices) if inv.indices else 'none'}")
    click.echo(f"datasets: {', '.join(inv.datasets) if inv.datasets else 'none'}")
    click.echo(
        f"fields: {len(inv.fields)} total ({len(inv.queryable_fields())} queryable, "
        f"{len(inv.non_searchable_fields())} non-searchable)"
    )
