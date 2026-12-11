"""Deterministic Markdown drafts, preserving architecture and component scope."""

import html
from collections import defaultdict
from collections.abc import Iterable

from flatcar_package_delta.packages import Change
from flatcar_package_delta.security import Result


def render(changes: Iterable[Change], security: Result | None = None) -> str:
    sections: dict[tuple[str, str], list[str]] = defaultdict(list)
    for change in changes:
        name = _code(change.package)
        versions = " -> ".join(
            ", ".join(_code(v or "(unknown)") for v in side) or "(absent)"
            for side in (change.old, change.new)
        )
        line = f"- {name}: {versions} ({change.kind})"
        if change.note:
            line += "; version order unknown"
        sections[(change.arch, change.component)].append(line)
    output: list[str] = []
    for (arch, component), lines in sorted(sections.items()):
        output.extend(
            (
                f"### {_code(arch)} / {_code(component)}",
                "",
                "#### Packages",
                "",
                *lines,
                "",
            )
        )
    if security is not None:
        fixes: dict[tuple[str, str, str], set[str]] = defaultdict(set)
        for entry in security.entries:
            if entry.bucket != "fixed":
                continue
            fixes[(entry.arch, entry.component, entry.package)].add(entry.id)
        output.extend(("## Security fixes", ""))
        for (arch, component, name), ids in sorted(fixes.items()):
            output.append(
                f"- {_code(name)} ({_code(arch)} / {_code(component)}): {', '.join(_link(id) for id in sorted(ids))}"
            )
        if not fixes:
            output.append("No confirmed security fixes.")
        review_count = sum(entry.bucket == "review" for entry in security.entries)
        output.extend(
            (
                "",
                f"Manual review: {review_count} transitions; {len(security.not_checked)} installed copies without evaluated findings.",
                "",
            )
        )
    return "\n".join(output) if output else "No package changes.\n"


def _code(text: str) -> str:
    return (
        "<code>"
        + html.escape(text).replace("\n", "&#10;").replace("\r", "&#13;")
        + "</code>"
    )


def _link(value: str) -> str:
    from flatcar_package_delta.security import _CVE

    if _CVE.fullmatch(value):
        return f"[{value}](https://www.cve.org/CVERecord?id={value})"
    return _code(value)
