"""Compare source-computed verdicts, never advisory version ranges."""

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pydantic import Field

from flatcar_package_delta.errors import DeltaError
from flatcar_package_delta.findings import Findings, Status, Verdict, validate_snapshots
from flatcar_package_delta.inventory import (
    Inventory,
    Model,
    Name,
    Package,
    Scope,
    index,
    parse_purl,
    read_json,
)

STATES = ("affected", "under_investigation", "unchecked", "fixed", "not_affected")
BUCKETS = ("fixed", "removed", "introduced", "still_affected", "review")
_CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}\Z")
type VerdictKey = tuple[tuple[str, str], str, str]


class Decision(Model):
    cve: str = Field(pattern=_CVE)
    purl: Name
    version: str
    advisory_id: Name
    fingerprint: Name
    status: Status
    rationale: Name


class Decisions(Scope):
    """Only resolver-produced, release-bound decisions enter the delta."""

    schema_version: Literal["0.1.0"]
    decisions: tuple[Decision, ...]


class Side(Model):
    state: str
    versions: tuple[str, ...]


class Transition(Model):
    id: str
    arch: str
    component: str
    package: str
    ecosystem: str
    purl: str
    bucket: str
    old: Side
    new: Side
    sources: tuple[str, ...]
    advisories: tuple[str, ...]
    notes: tuple[str, ...]


class Unchecked(Model):
    scope: Scope
    package: Package
    reason: str = "no evaluated finding for this installed copy"


class Result(Model):
    entries: tuple[Transition, ...]
    not_checked: tuple[Unchecked, ...]


def compare(
    old: Iterable[Inventory],
    new: Iterable[Inventory],
    old_findings: Findings,
    new_findings: Findings,
    *,
    decisions: Iterable[Decisions] = (),
) -> Result:
    before, after = index(old), index(new)
    validate_snapshots(old_findings, new_findings, before.values(), after.values())
    ids = _alias_ids(old_findings, new_findings)
    old_verdicts = [
        v.model_copy(update={"ids": ids[v.advisory_id]}) for v in old_findings.verdicts
    ]
    new_verdicts = [
        v.model_copy(update={"ids": ids[v.advisory_id]}) for v in new_findings.verdicts
    ]
    _apply_decisions(
        decisions, old_verdicts, new_verdicts, (*before.values(), *after.values())
    )
    old_evidence, new_evidence = (
        _index_verdicts(old_verdicts),
        _index_verdicts(new_verdicts),
    )
    old_packages = {key: inventory.grouped() for key, inventory in before.items()}
    new_packages = {key: inventory.grouped() for key, inventory in after.items()}
    entries = []
    for key in sorted(old_evidence.keys() | new_evidence.keys()):
        (arch, component), identity, vulnerability = key
        scope_key = (arch, component)
        old_matches = old_evidence.get(key, [])
        new_matches = new_evidence.get(key, [])
        relevant = (*old_matches, *new_matches)
        old_side = _side(old_packages.get(scope_key, {}).get(identity, ()), old_matches)
        new_side = _side(new_packages.get(scope_key, {}).get(identity, ()), new_matches)
        bucket = _classify(old_side.state, new_side.state)
        if not bucket:
            continue
        package = relevant[0].package
        notes = {v.note for v in relevant if v.note}
        if "unchecked" in (old_side.state, new_side.state):
            notes.add(
                "an installed copy lacks an explicit verdict; missing findings do not establish a fix"
            )
        entries.append(
            Transition(
                id=vulnerability,
                arch=arch,
                component=component,
                package=package.name,
                ecosystem=package.ecosystem,
                purl=identity,
                bucket=bucket,
                old=old_side,
                new=new_side,
                sources=tuple(sorted({v.source for v in relevant})),
                advisories=tuple(sorted({v.advisory_id for v in relevant})),
                notes=tuple(sorted(notes)),
            )
        )
    entries.sort(
        key=lambda e: (
            BUCKETS.index(e.bucket),
            e.arch,
            e.component,
            e.package,
            e.purl,
            e.id,
        )
    )
    unchecked = []
    for inventories, verdicts in ((before, old_verdicts), (after, new_verdicts)):
        evaluated = {(v.scope, v.package) for v in verdicts if not v.candidate}
        for _, inventory in sorted(inventories.items()):
            scope = inventory.scope()
            for package in sorted(
                inventory.packages, key=lambda p: (p.identity, p.version, p.spdx_id)
            ):
                if (scope, package) not in evaluated:
                    unchecked.append(Unchecked(scope=scope, package=package))
    return Result(entries=tuple(entries), not_checked=tuple(unchecked))


def _index_verdicts(verdicts: list[Verdict]) -> dict[VerdictKey, list[Verdict]]:
    result: dict[VerdictKey, list[Verdict]] = {}
    for verdict in verdicts:
        identity = verdict.package.identity
        for vulnerability in verdict.ids:
            key = (verdict.scope.key, identity, vulnerability)
            result.setdefault(key, []).append(verdict)
    return result


def _side(packages: tuple[Package, ...], verdicts: list[Verdict]) -> Side:
    if not packages:
        return Side(state="absent", versions=())
    by_copy: dict[Package, list[Verdict]] = {}
    for verdict in verdicts:
        by_copy.setdefault(verdict.package, []).append(verdict)
    states: list[str] = []
    for package in packages:
        matches = by_copy.get(package, [])
        evaluated = [v for v in matches if not v.candidate]
        if evaluated:
            states.append(min((v.status for v in evaluated), key=STATES.index))
        else:
            states.append("under_investigation" if matches else "unchecked")
    return Side(
        state=min(states, key=STATES.index),
        versions=tuple(sorted({p.version for p in packages})),
    )


def _classify(old: str, new: str) -> str:
    if old == "affected" and new in ("fixed", "not_affected"):
        return "fixed"
    if old == "affected" and new == "absent":
        return "removed"
    if old == new == "affected":
        return "still_affected"
    if old in ("under_investigation", "unchecked") or new in (
        "under_investigation",
        "unchecked",
    ):
        return "review"
    return "introduced" if new == "affected" else ""


def _alias_ids(old: Findings, new: Findings) -> dict[str, tuple[str, ...]]:
    graph: dict[str, set[str]] = {}
    cves: dict[str, set[str]] = {}
    records: dict[str, set[str]] = {}
    for source in (*old.sources, *new.sources):
        for advisory_id, record in source.advisories.items():
            aliases = {advisory_id, *record.get("aliases", [])}
            records[advisory_id] = aliases
            names = {name for name in aliases if not _CVE.fullmatch(name)}
            vulnerabilities = aliases - names
            # A GLSA can bundle unrelated CVEs. A shared CVE is not a bridge
            # that makes every other CVE in those records equivalent.
            for name in names:
                graph.setdefault(name, set()).update(names)
                cves.setdefault(name, set()).update(vulnerabilities)
    resolved: dict[str, set[str]] = {}
    for start in sorted(graph):
        if start in resolved:
            continue
        group: set[str] = set()
        pending = [start]
        while pending:
            name = pending.pop()
            if name in group:
                continue
            group.add(name)
            pending.extend(graph[name] - group)
        ids = set().union(*(cves[name] for name in group)) or {min(group)}
        for name in group:
            resolved[name] = ids
    result = {}
    for advisory_id, aliases in records.items():
        ids = {name for name in aliases if _CVE.fullmatch(name)}
        for name in aliases:
            ids.update(resolved.get(name, set()))
        result[advisory_id] = tuple(sorted(ids))
    return result


def load_decisions(paths: Iterable[Path]) -> tuple[Decisions, ...]:
    return tuple(Decisions.model_validate(read_json(path)) for path in paths)


def _apply_decisions(
    documents: Iterable[Decisions],
    old: list[Verdict],
    new: list[Verdict],
    inventories: Iterable[Inventory],
) -> None:
    documents = tuple(documents)
    if not documents:
        return
    installed: dict[tuple[Scope, str, str], set[Package]] = {}
    for inventory in inventories:
        scope = inventory.scope()
        for package in inventory.packages:
            installed.setdefault((scope, package.identity, package.version), set()).add(
                package
            )
    seen: set[tuple[str, ...]] = set()
    for document in documents:
        scope = Scope(
            release=document.release, arch=document.arch, component=document.component
        )
        for decision in document.decisions:
            parse_purl(decision.purl)
            package = Package(purl=decision.purl, version=decision.version)
            key = (
                scope.release,
                *scope.key,
                package.identity,
                decision.version,
                decision.cve,
                decision.advisory_id,
            )
            if key in seen:
                raise DeltaError(f"duplicate resolved decision for {key}")
            seen.add(key)
            copies = installed.get((scope, package.identity, decision.version), set())
            if len(copies) > 1:
                raise DeltaError(
                    f"{decision.cve}: resolved decision is ambiguous across installed copies"
                )
            matches = [
                (verdicts, position, verdict)
                for verdicts in (old, new)
                for position, verdict in enumerate(verdicts)
                if verdict.scope == scope
                and verdict.package.identity == package.identity
                and verdict.package.version == decision.version
                and verdict.advisory_id == decision.advisory_id
                and decision.cve in verdict.ids
            ]
            if not matches:
                raise DeltaError(
                    f"{decision.cve}: resolved decision does not match an input finding and exact release scope"
                )
            for verdicts, position, verdict in matches:
                if verdict.fingerprint != decision.fingerprint:
                    raise DeltaError(
                        f"{decision.cve}: stale decision advisory fingerprint"
                    )
                # A decision about one CVE must not alter sibling CVEs in a GLSA.
                remaining = tuple(name for name in verdict.ids if name != decision.cve)
                replacement = verdict.model_copy(
                    update={
                        "ids": (decision.cve,),
                        "status": decision.status,
                        "candidate": False,
                        "note": decision.rationale,
                    }
                )
                if remaining:
                    verdicts[position] = verdict.model_copy(update={"ids": remaining})
                    verdicts.append(replacement)
                else:
                    verdicts[position] = replacement
