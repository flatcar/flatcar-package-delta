"""Validate offline source verdicts and bind them to exact inventory copies."""

import hashlib
import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from flatcar_package_delta.errors import DeltaError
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

Status = Literal["affected", "fixed", "not_affected", "under_investigation"]


class PackageReference(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    purl: Name
    spdx_id: str = ""


class Match(Model):
    release: Name
    arch: Name | None = None
    component: Name | None = None
    package: PackageReference
    installed_version: str
    advisory_id: Name
    match_type: Literal["evaluated", "candidate"]
    status: Status
    note: str = ""
    reason: str = ""


class Document(Model):
    schema_version: Literal["0.1.0"]
    source: dict[str, Any]
    advisories: tuple[dict[str, Any], ...]
    matches: tuple[Match, ...]


class Verdict(Model):
    scope: Scope
    package: Package
    advisory_id: str
    ids: tuple[str, ...]
    source: str
    snapshot: str
    status: Status
    candidate: bool
    note: str
    fingerprint: str


class Source(Model):
    scope: Scope
    name: str
    snapshot: str
    origin: str
    advisories: dict[str, dict[str, Any]]


class Findings(Model):
    verdicts: tuple[Verdict, ...]
    sources: tuple[Source, ...]


def fingerprint(advisory: dict[str, Any]) -> str:
    fields = {
        key: advisory[key]
        for key in ("affected", "severity", "summary", "details")
        if key in advisory
    }
    encoded = json.dumps(
        fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def load(paths: Iterable[Path], inventories: Iterable[Inventory]) -> Findings:
    inventory_by_scope = index(inventories)
    copies_by_scope: dict[tuple[str, str], dict[tuple[str, str], list[Package]]] = {}
    for key, scoped_inventory in inventory_by_scope.items():
        copies_by_scope[key] = {}
        for package in scoped_inventory.packages:
            copy_key = (str(parse_purl(package.purl)), package.version)
            copies_by_scope[key].setdefault(copy_key, []).append(package)
    verdicts, sources = [], []
    seen_sources: set[tuple[tuple[str, str], str]] = set()
    for path in paths:
        document = Document.model_validate(read_json(path))
        source = document.source
        name = _required_string(source, "name")
        snapshot = _snapshot(source)
        scope = _source_scope(source, document.matches, inventory_by_scope)
        inventory = inventory_by_scope.get(scope.key)
        if inventory is None or inventory.release != scope.release:
            raise DeltaError(f"{path}: source scope does not name an input inventory")
        source_key = (scope.key, name)
        if source_key in seen_sources:
            raise DeltaError(f"{path}: duplicate source {name} for {scope.key}")
        seen_sources.add(source_key)
        advisories = _advisories(document.advisories)
        sources.append(
            Source(
                scope=scope,
                name=name,
                snapshot=snapshot,
                origin=str(source.get("base_url", "")),
                advisories=advisories,
            )
        )
        for match in document.matches:
            if (
                match.release != scope.release
                or (match.arch or scope.arch) != scope.arch
                or (match.component or scope.component) != scope.component
            ):
                raise DeltaError(f"{path}: mixed release/arch/component in findings")
            advisory = advisories.get(match.advisory_id)
            if advisory is None:
                raise DeltaError(f"{path}: unknown advisory {match.advisory_id}")
            if (
                match.match_type == "candidate"
                and match.status != "under_investigation"
            ):
                raise DeltaError(
                    f"{path}: a candidate cannot assert an evaluated status"
                )
            package = _installed_package(match, copies_by_scope[scope.key])
            verdicts.append(
                Verdict(
                    scope=scope,
                    package=package,
                    advisory_id=match.advisory_id,
                    ids=(match.advisory_id, *advisory.get("aliases", [])),
                    source=name,
                    snapshot=snapshot,
                    status=match.status,
                    candidate=match.match_type == "candidate",
                    note=match.reason or match.note,
                    fingerprint=fingerprint(advisory),
                )
            )
    if not sources:
        raise DeltaError(
            "security comparison requires findings for both explicit sides"
        )
    return Findings(verdicts=tuple(verdicts), sources=tuple(sources))


def _source_scope(
    source: dict[str, Any],
    matches: tuple[Match, ...],
    inventories: dict[tuple[str, str], Inventory],
) -> Scope:
    fields = (
        ("release", "arch")
        if source.get("name") == "bugzilla"
        else ("release", "arch", "component")
    )
    scope_fields = {
        field: _required_string(source, field) for field in fields if field in source
    }
    candidates = [
        inventory
        for inventory in inventories.values()
        if all(
            (
                field not in scope_fields
                or scope_fields[field] == getattr(inventory, field)
            )
            and all(
                not getattr(match, field)
                or getattr(match, field) == getattr(inventory, field)
                for match in matches
            )
            for field in ("release", "arch", "component")
        )
    ]
    if len(candidates) != 1:
        raise DeltaError(
            "findings must identify one release/arch/component unambiguously"
        )
    return candidates[0].scope()


def _required_string(source: dict[str, Any], key: str) -> str:
    value = source.get(key)
    if not isinstance(value, str) or not value.strip():
        raise DeltaError(f"source requires a nonempty {key}")
    return value


def _snapshot(source: dict[str, Any]) -> str:
    for key in ("snapshot", "glsa_commit", "snapshot_sha256"):
        if source.get(key):
            return _required_string(source, key)
    raise DeltaError(
        "source has no advisory snapshot: supply snapshot, glsa_commit or snapshot_sha256; live OSV results alone cannot establish a release delta"
    )


def _advisories(records: tuple[dict[str, Any], ...]) -> dict[str, dict[str, Any]]:
    result = {}
    for record in records:
        advisory_id = _required_string(record, "id")
        aliases = record.get("aliases", [])
        if not isinstance(aliases, list) or not all(
            isinstance(alias, str) and alias for alias in aliases
        ):
            raise DeltaError(f"{advisory_id}: aliases must be nonempty strings")
        if advisory_id in result:
            raise DeltaError(f"duplicate advisory {advisory_id}")
        result[advisory_id] = record
    return result


def _installed_package(
    match: Match, packages: dict[tuple[str, str], list[Package]]
) -> Package:
    package = Package(
        purl=match.package.purl,
        version=match.installed_version,
        spdx_id=match.package.spdx_id,
    )
    copy_key = (str(parse_purl(package.purl)), package.version)
    copies = [
        installed
        for installed in packages.get(copy_key, ())
        if not package.spdx_id or installed.spdx_id == package.spdx_id
    ]
    if len(copies) != 1:
        raise DeltaError(
            f"{match.advisory_id}: match does not identify exactly one installed copy of {package.name}"
        )
    if match.package.name != package.name:
        raise DeltaError(f"{match.advisory_id}: package name disagrees with PURL")
    return copies[0]


def validate_snapshots(
    old: Findings,
    new: Findings,
    old_inventories: Iterable[Inventory],
    new_inventories: Iterable[Inventory],
) -> None:
    before, after = index(old_inventories), index(new_inventories)
    for findings, inventories in ((old, before), (new, after)):
        installed = {inv.scope(): set(inv.packages) for inv in inventories.values()}
        for source in findings.sources:
            if source.scope not in installed:
                raise DeltaError(
                    "findings source scope does not match an input inventory"
                )
        for verdict in findings.verdicts:
            if (
                verdict.scope not in installed
                or verdict.package not in installed[verdict.scope]
            ):
                raise DeltaError(
                    "finding does not match an installed copy and exact release scope"
                )
    for scope in before.keys() & after.keys():
        a = {s.name: s for s in old.sources if s.scope.key == scope}
        b = {s.name: s for s in new.sources if s.scope.key == scope}
        if not a or a.keys() != b.keys():
            raise DeltaError(f"{scope}: both sides must use the same source set")
        for name in a:
            if (a[name].snapshot, a[name].origin) != (b[name].snapshot, b[name].origin):
                raise DeltaError(f"{scope}: different advisory snapshots for {name}")
    records: dict[str, dict[str, Any]] = {}
    for source in (*old.sources, *new.sources):
        for advisory_id, record in source.advisories.items():
            if advisory_id in records and records[advisory_id] != record:
                raise DeltaError(
                    f"advisory {advisory_id} differs despite the snapshot identity"
                )
            records[advisory_id] = record
