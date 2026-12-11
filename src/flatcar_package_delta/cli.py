"""Local-file command line front end."""

import functools
import json
from collections import Counter
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path
from typing import Any

import click
from pydantic import ValidationError

from flatcar_package_delta import findings, inventory, notes, packages, security
from flatcar_package_delta.errors import DeltaError


@click.group()
@click.version_option(version("flatcar-package-delta"), prog_name="package-delta")
def main() -> None:
    """Offline package and CVE deltas between explicit releases A and B."""


def _options[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    for side in ("new", "old"):
        function = click.option(
            f"--{side}",
            type=click.Path(exists=True, dir_okay=False, path_type=Path),
            multiple=True,
            required=True,
            help=f"{side.title()} SPDX or inventory JSON; repeat for more scopes.",
        )(function)
        function = click.option(
            f"--{side}-release",
            help="Override the SPDX document name; inventory releases must agree.",
        )(function)
    function = click.option(
        "--arch",
        default="amd64",
        show_default=True,
        help="Architecture of SPDX inputs; inventories carry their own.",
    )(function)
    function = click.option(
        "--component",
        default="image",
        show_default=True,
        help="Component of SPDX inputs; inventories carry their own.",
    )(function)
    return click.option(
        "-o",
        "--output",
        type=click.Path(dir_okay=False, path_type=Path),
        help="Output file; default is stdout.",
    )(function)


def _security_options[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    for side in ("new", "old"):
        function = click.option(
            f"--{side}-findings",
            type=click.Path(exists=True, dir_okay=False, path_type=Path),
            multiple=True,
            required=True,
            help="Source findings pinned to the same advisory snapshot on A and B.",
        )(function)
    return click.option(
        "--decisions",
        type=click.Path(exists=True, dir_okay=False, path_type=Path),
        multiple=True,
        help="Resolver-produced decisions bound to an exact release/arch/component.",
    )(function)


def _errors[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    @functools.wraps(function)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
        try:
            return function(*args, **kwargs)
        except (DeltaError, ValidationError, OSError) as error:
            raise click.ClickException(str(error)) from error

    return wrapped


def _inventories(
    options: dict[str, Any],
) -> tuple[tuple[inventory.Inventory, ...], tuple[inventory.Inventory, ...]]:
    result = []
    for side in ("old", "new"):
        loaded = tuple(
            inventory.load(
                path,
                release=options[f"{side}_release"],
                arch=options["arch"],
                component=options["component"],
            )
            for path in options[side]
        )
        inventory.index(loaded)
        result.append(loaded)
    return result[0], result[1]


def _security(
    old: tuple[inventory.Inventory, ...],
    new: tuple[inventory.Inventory, ...],
    options: dict[str, Any],
) -> security.Result:
    return security.compare(
        old,
        new,
        findings.load(options["old_findings"], old),
        findings.load(options["new_findings"], new),
        decisions=security.load_decisions(options["decisions"]),
    )


def _document(
    old: tuple[inventory.Inventory, ...],
    new: tuple[inventory.Inventory, ...],
    entries: list[dict[str, Any]],
    **extra: Any,
) -> dict[str, Any]:
    return {
        "schema_version": "0.1.0",
        "old": [inv.scope().model_dump() for inv in sorted(old, key=lambda i: i.key)],
        "new": [inv.scope().model_dump() for inv in sorted(new, key=lambda i: i.key)],
        "summary": dict(
            sorted(
                Counter(
                    entry.get("bucket", entry.get("kind")) for entry in entries
                ).items()
            )
        ),
        "entries": entries,
        **extra,
    }


def _write(text: str, output: Path | None) -> None:
    if output is None:
        click.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8")


@main.command("packages")
@_options
@click.option(
    "--format", "format_", type=click.Choice(["json", "markdown"]), default="json"
)
@_errors
def packages_command(format_: str, **options: Any) -> None:
    """Report added, removed, updated, downgraded and unorderable packages."""
    old, new = _inventories(options)
    changes = packages.compare(old, new)
    text = (
        notes.render(changes)
        if format_ == "markdown"
        else json.dumps(
            _document(old, new, [c.model_dump(mode="json") for c in changes]),
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    _write(text, options["output"])


@main.command("security")
@_options
@_security_options
@_errors
def security_command(**options: Any) -> None:
    """Compare explicit source verdicts; missing verdicts require review."""
    old, new = _inventories(options)
    result = _security(old, new, options)
    document = _document(
        old,
        new,
        [entry.model_dump(mode="json") for entry in result.entries],
        not_checked=[item.model_dump(mode="json") for item in result.not_checked],
    )
    _write(json.dumps(document, indent=2, ensure_ascii=False) + "\n", options["output"])


@main.command("notes")
@_options
@_security_options
@_errors
def notes_command(**options: Any) -> None:
    """Draft package changes and confirmed CVE fixes as Markdown."""
    old, new = _inventories(options)
    _write(
        notes.render(packages.compare(old, new), _security(old, new, options)),
        options["output"],
    )
