"""Deterministic Markdown drafts, preserving architecture and component scope."""

import html
from collections import defaultdict
from collections.abc import Iterable

from flatcar_package_delta.packages import Change
from flatcar_package_delta.reviewed_fixes import Note
from flatcar_package_delta.security import Result


def render(
    changes: Iterable[Change],
    security: Result | None = None,
    *,
    reviewed: Iterable[Note] = (),
) -> str:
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
        for arch, component, name, advisory in reviewed:
            fixes[(arch, component, name)].add(advisory)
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


def package_changelog(changes: Iterable[Change]) -> str:
    """Group identical changes across components, separately per architecture."""
    grouped: dict[
        tuple[str, str, str, tuple[str, ...], tuple[str, ...]], list[Change]
    ] = defaultdict(list)
    identities: dict[str, set[str]] = defaultdict(set)
    for change in changes:
        identities[change.package].add(change.purl)
        grouped[(change.arch, change.purl, change.kind, change.old, change.new)].append(
            change
        )
    sections_by_arch: dict[str, dict[str, list[str]]] = {}
    for copies in grouped.values():
        change = copies[0]
        section = change.kind if change.kind in ("added", "removed") else "updated"
        name = change.purl if len(identities[change.package]) > 1 else change.package
        line = _package_line(change, name)
        components = sorted({_short_component(c.component) for c in copies})
        sections = sections_by_arch.setdefault(change.arch, {})
        sections.setdefault(section, []).append(f"  * {line} ({','.join(components)})")
    output: list[str] = []
    for arch, sections in sorted(sections_by_arch.items()):
        if len(sections_by_arch) > 1:
            output.extend((f"### {_code(arch)}", ""))
        for section in ("removed", "added", "updated"):
            if section not in sections:
                continue
            output.append(f"* {section}")
            output.extend(sorted(sections[section]))
    return "\n".join(output) + "\n" if output else "No package changes.\n"


def _package_line(change: Change, name: str) -> str:
    line = _plain(name)
    if change.kind == "removed":
        return line
    versions = (change.new,) if change.kind == "added" else (change.old, change.new)
    line += " " + " ==> ".join(", ".join(_plain(v) for v in side) for side in versions)
    warnings = {
        "downgraded": " ( DOWNGRADE !!! )",
        "changed": " (version order unknown)",
    }
    return line + warnings.get(change.kind, "")


def _short_component(component: str) -> str:
    names = {
        "flatcar_production_image": "base",
        "flatcar_developer_container": "dev",
        "flatcar_sdk": "SDK",
    }
    if component.startswith("flatcar_sdk_"):
        return _plain(component.removeprefix("flatcar_sdk_") + "-usr")
    if component.startswith("flatcar-"):
        return _plain("sysext-" + component.removeprefix("flatcar-"))
    return _plain(names.get(component, component))


def _plain(text: str) -> str:
    return html.escape(text).replace("\n", "&#10;").replace("\r", "&#13;")


def _code(text: str) -> str:
    return f"<code>{_plain(text)}</code>"


def _link(value: str) -> str:
    from flatcar_package_delta.security import _CVE

    if _CVE.fullmatch(value):
        return f"[{value}](https://www.cve.org/CVERecord?id={value})"
    return _code(value)
