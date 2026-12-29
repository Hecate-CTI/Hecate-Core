"""Commands for the data rules: label an input, and approve or revoke cloud models."""

from __future__ import annotations

import functools
from typing import Any, Callable, Optional, Tuple

import click

from hecate_agent.core import data_rules as rules


def labelled_input(command: Callable[..., Any]) -> Callable[..., Any]:
    """Add ``--public-by`` to a command and run it as one job.

    Without the option the input is unlabeled, so it is private. Apply this
    below every other option.
    """

    @click.option(
        "--public-by",
        metavar="NAME",
        help="Your name, to label this input public. Without it the input is private: local model only, no web.",
    )
    @functools.wraps(command)
    def wrapper(*args: Any, public_by: Optional[str] = None, **kwargs: Any) -> Any:
        try:
            with rules.job(rules.person_label(public_by)):
                return command(*args, **kwargs)
        except rules.DataRuleError as exc:
            raise click.ClickException(str(exc)) from None

    return wrapper


def require_same_model(provider: Any) -> None:
    """An evaluation must not quietly score a different model than the one named."""
    if rules.effective_provider(provider, []) is not provider:
        raise click.ClickException(
            "This input is private, so the named cloud model would not be used. "
            "Give --public-by NAME to label the evaluation cases public."
        )


@click.group("data-rules")
def data_rules() -> None:
    """Show or change where this workspace's private data may go."""


@data_rules.command()
def status() -> None:
    """Show whether cloud models are approved, by whom and when."""
    approval = rules.cloud_approval()
    if approval is None:
        click.echo("Cloud models: not approved. Private data uses the local model only.")
        return
    click.echo(f"Cloud models: approved by {approval['approved_by']} at {approval['approved_at']}.")
    click.echo("Never sent: client logs, query results, credentials and host names.")
    click.echo("Client names kept local: " + ", ".join(approval["client_names"]))


@data_rules.command("approve-cloud")
@click.option("--by", required=True, help="The person at the client who approves this.")
@click.option(
    "--client-name",
    "client_names",
    multiple=True,
    required=True,
    help="A client domain or host-name prefix to keep out of cloud calls. Repeat for each.",
)
def approve_cloud(by: str, client_names: Tuple[str, ...]) -> None:
    """Allow cloud models for this workspace's private data."""
    try:
        path = rules.approve_cloud(by, client_names)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(f"Recorded in {path}. Web search and enrichment stay off for private data.")


@data_rules.command("revoke-cloud")
@click.option("--by", required=True, help="The person withdrawing the approval.")
def revoke_cloud(by: str) -> None:
    """Return to the local model only."""
    try:
        existed = rules.revoke_cloud(by)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from None
    click.echo("Approval withdrawn." if existed else "Cloud models were not approved.")
