"""Local-file command line front end."""

import functools
import json
from collections import Counter
from collections.abc import Callable
from importlib.metadata import version
from pathlib import Path
from typing import Any

import rich_click as click
from pydantic import ValidationError

from flatcar_package_delta import (
    findings,
    inventory,
    notes,
    package_inputs,
    packages,
    reviewed_fixes,
    security,
)
from flatcar_package_delta.errors import DeltaError

_FINDINGS_HELP = """
### Findings requirements

Use OSV/Gentoo findings JSON (`source`, `advisories`, `matches`), not raw
advisory databases or VEX documents. Both releases need the same sources.
For each source, use the same immutable advisory dataset on both releases,
identified by `source.snapshot`, `source.glsa_commit` or
`source.snapshot_sha256`. A query timestamp or unpinned live OSV response is
not a snapshot.

Missing findings or unchecked installed copies require review, never a
confirmed fix. Optional decision files must already be resolved for these
exact releases, architectures, components, packages and advisory fingerprints.
"""


@click.group(
    epilog="Run `package-delta COMMAND --help` for full usage and runnable examples."
)
@click.rich_config(help_config=click.RichHelpConfiguration(text_markup="markdown"))
@click.version_option(version("flatcar-package-delta"), prog_name="package-delta")
def main() -> None:
    """Compare packages and CVE findings between an older and a newer release.

    All inputs are local files. This tool does not download releases or scan
    for vulnerabilities; supply findings from the OSV and Gentoo tools.

    Options marked **\\*** are required.
    """


def _options[**P, R](
    function: Callable[P, R], *, directories: bool = False
) -> Callable[P, R]:
    inputs = (
        "SPDX SBOM, inventory JSON, package list, or directory"
        if directories
        else "SPDX SBOM or inventory JSON file"
    )
    file_types = "SPDX SBOMs and package lists" if directories else "SPDX SBOMs"
    component_help = (
        "Ignored for inventory JSON and when either side includes a directory."
        if directories
        else "Inventory JSON keeps its own component."
    )
    for side in ("new", "old"):
        release = "newer" if side == "new" else "older"
        function = click.option(
            f"--{side}",
            type=click.Path(exists=True, dir_okay=directories, path_type=Path),
            multiple=True,
            required=True,
            panel="Release inputs",
            help=(
                f"The {release} release's {inputs}. "
                "Repeat for additional architectures or components from that release."
            ),
        )(function)
        function = click.option(
            f"--{side}-release",
            panel="Input metadata",
            help=f"Version/name of the {release} release; must match inventory JSON.",
        )(function)
    function = click.option(
        "--arch",
        default="amd64",
        show_default=True,
        panel="Input metadata",
        help=f"Architecture for {file_types}. Inventory JSON keeps its own value.",
    )(function)
    function = click.option(
        "--component",
        default="image",
        show_default=True,
        panel="Input metadata",
        help=(
            f"Component for standalone {file_types}, e.g. image or oem-azure. "
            f"{component_help}"
        ),
    )(function)
    for panel in reversed(
        ("Release inputs", "Scanner findings", "Input metadata", "Output")
    ):
        function = click.option_panel(panel)(function)
    return click.option(
        "-o",
        "--output",
        type=click.Path(dir_okay=False, path_type=Path),
        panel="Output",
        help="Write the report to this file instead of printing it to stdout.",
    )(function)


def _security_options[**P, R](function: Callable[P, R]) -> Callable[P, R]:
    for side in ("new", "old"):
        release = "newer" if side == "new" else "older"
        function = click.option(
            f"--{side}-findings",
            type=click.Path(exists=True, dir_okay=False, path_type=Path),
            multiple=True,
            required=True,
            panel="Scanner findings",
            help=(
                f"The {release} release's scanner findings JSON from OSV or Gentoo. "
                "Repeat for each source or architecture/component."
            ),
        )(function)
    return click.option(
        "--decisions",
        type=click.Path(exists=True, dir_okay=False, path_type=Path),
        multiple=True,
        panel="Scanner findings",
        help=(
            "Decision JSON already resolved for an exact release, architecture "
            "and component. Repeat for more files; not raw triage records or VEX."
        ),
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
@functools.partial(_options, directories=True)
@click.option(
    "--format",
    "format_",
    type=click.Choice(["json", "markdown", "changelog"]),
    metavar="FORMAT",
    default="json",
    show_default=True,
    panel="Output",
    help=(
        "json: full report; markdown: changes per architecture/component; "
        "changelog: group identical changes across components."
    ),
)
@click.option(
    "--ignore-missing-components",
    is_flag=True,
    panel="Release inputs",
    help=(
        "Skip components absent from either release. "
        "Still report package additions/removals within shared components."
    ),
)
@_errors
def packages_command(
    format_: str, ignore_missing_components: bool, **options: Any
) -> None:
    r"""Show added, removed, updated and downgraded packages.

    ### Compare two inventories or SPDX SBOMs

    ```sh
    package-delta packages --old old.json --new new.json
    ```

    `--old` is the older release; `--new` is the newer release. Each side
    must describe one release. Repeat either option for additional inventory
    files covering different architectures or components.

    ### Compare release directories as a short changelog

    ```sh
    package-delta packages --old old/ --new new/ --format changelog
    ```

    Directories contain `<component>_packages.txt` and/or
    `<component>_sbom.json`, for example `image_packages.txt`.
    Package lists contain Gentoo `category/package-version` entries, as
    produced by `qlist -Iv`. Standalone package-list files are also accepted.
    Directory names label the releases unless overridden.

    ### Compare a file with a directory

    ```sh
    package-delta packages --old old/image_packages.txt --new new/
    ```

    If either side includes a directory, filenames set the component for all
    non-inventory inputs and `--component` is ignored. File component names must
    match across releases: `image_packages.txt` pairs with `image_sbom.json`
    or `image_packages.txt`, but `old.txt` would be a different component.

    Packages inside added or removed components are included. Use
    `--ignore-missing-components` to compare only shared components instead.
    This does not hide package additions/removals inside shared components.
    Unorderable version changes are reported as `changed`, never guessed.
    """
    old, new = package_inputs.load_pair(
        options["old"],
        options["new"],
        old_release=options["old_release"],
        new_release=options["new_release"],
        arch=options["arch"],
        component=options["component"],
        ignore_missing_components=ignore_missing_components,
    )
    changes = packages.compare(old, new)
    if format_ == "changelog":
        text = notes.package_changelog(changes)
    elif format_ == "markdown":
        text = notes.render(changes)
    else:
        text = (
            json.dumps(
                _document(old, new, [c.model_dump(mode="json") for c in changes]),
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        )
    _write(text, options["output"])


@main.command("security", epilog=_FINDINGS_HELP)
@_options
@_security_options
@click.option(
    "--format",
    "format_",
    type=click.Choice(["json", "markdown"]),
    metavar="FORMAT",
    default="json",
    show_default=True,
    panel="Output",
    help="json: all CVE changes and unchecked packages; markdown: confirmed fixes.",
)
@_errors
def security_command(format_: str, **options: Any) -> None:
    r"""Show which CVEs were fixed, introduced or still affect installed packages.

    Requires each release's SPDX SBOM/inventory JSON **and** scanner findings.
    Package-list text files and directories are not supported here.

    ### Compare findings from one source

    ```sh
    package-delta security --old old.json --new new.json \
      --old-findings old-glsa.json --new-findings new-glsa.json
    ```

    ### Combine sources and print confirmed fixes

    ```sh
    package-delta security --old old.json --new new.json \
      --old-findings old-glsa.json --old-findings old-osv.json \
      --new-findings new-glsa.json --new-findings new-osv.json \
      --format markdown
    ```

    Supply separate findings files for each source and architecture/component.
    JSON reports `fixed`, `removed`, `introduced`, `still_affected` and
    `review`, plus unchecked packages. Markdown lists confirmed fixes with
    review counts. A removed package is not reported as a fixed vulnerability.
    """
    old, new = _inventories(options)
    result = _security(old, new, options)
    if format_ == "markdown":
        _write(notes.render((), result), options["output"])
        return
    document = _document(
        old,
        new,
        [entry.model_dump(mode="json") for entry in result.entries],
        not_checked=[item.model_dump(mode="json") for item in result.not_checked],
    )
    _write(json.dumps(document, indent=2, ensure_ascii=False) + "\n", options["output"])


@main.command("notes", epilog=_FINDINGS_HELP)
@_options
@_security_options
@click.option(
    "--reviewed-fixes",
    "review_paths",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    multiple=True,
    panel="Scanner findings",
    help="Reviewed fix JSON for an exact release pair and inventory scope. Repeat for more files.",
)
@_errors
def notes_command(review_paths: tuple[Path, ...], **options: Any) -> None:
    r"""Draft a Markdown changelog with package changes and confirmed CVE fixes.

    Requires each release's SPDX SBOM/inventory JSON **and** scanner findings.
    Package-list text files and directories are not supported here.

    ### Save a draft for review

    ```sh
    package-delta notes --old old.json --new new.json \
      --old-findings old-glsa.json --new-findings new-glsa.json \
      --output notes.md
    ```

    Without `--output`, Markdown is printed to stdout. Repeat `--old`/`--new`
    for additional architecture/component inventories, and repeat the findings
    options for each source and architecture/component. Review the draft before
    publishing; uncertain CVEs are counted for review, not listed as fixes.
    """
    old, new = _inventories(options)
    result = _security(old, new, options)
    _write(
        notes.render(
            packages.compare(old, new),
            result,
            reviewed=reviewed_fixes.load(review_paths, old, new, result),
        ),
        options["output"],
    )
