"""Validate explicit release-note additions without changing scanner verdicts."""

from collections.abc import Iterable
from pathlib import Path
from typing import Literal

from pydantic import Field

from flatcar_package_delta.errors import DeltaError
from flatcar_package_delta.inventory import (
    Inventory,
    Model,
    Name,
    Package,
    Scope,
    index,
    read_json,
)
from flatcar_package_delta.security import Result


class Fix(Model):
    id: str = Field(
        pattern=r"\A(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-(?:[a-z0-9]{4}-){2}[a-z0-9]{4}|RUSTSEC-[0-9]{4}-[0-9]{4,})\z"
    )
    purl: Name
    old_version: Name
    new_version: Name
    evidence: Name


class Review(Scope):
    schema_version: Literal["0.1.0"]
    old_release: Name
    fixes: tuple[Fix, ...]


type Note = tuple[str, str, str, str]


def load(
    paths: Iterable[Path],
    old: Iterable[Inventory],
    new: Iterable[Inventory],
    result: Result,
) -> tuple[Note, ...]:
    before, after = index(old), index(new)
    affected = {
        (entry.arch, entry.component, entry.purl, entry.id)
        for entry in result.entries
        if entry.new.state == "affected"
    }
    notes: list[Note] = []
    for path in paths:
        review = Review.model_validate(read_json(path))
        previous, current = before.get(review.key), after.get(review.key)
        if (
            previous is None
            or current is None
            or previous.release != review.old_release
            or current.release != review.release
        ):
            raise DeltaError(
                f"{path}: review scope does not match the release inventories"
            )
        previous_packages, current_packages = previous.grouped(), current.grouped()
        for fix in review.fixes:
            package = Package(purl=fix.purl, version=fix.new_version)
            label = f"{path}: {fix.id} for {fix.purl}"
            if package.identity != fix.purl:
                raise DeltaError(f"{label}: expected a canonical versionless PURL")
            old_versions = {p.version for p in previous_packages.get(fix.purl, ())}
            new_versions = {p.version for p in current_packages.get(fix.purl, ())}
            if (
                old_versions != {fix.old_version}
                or new_versions != {fix.new_version}
                or old_versions == new_versions
            ):
                raise DeltaError(
                    f"{label}: review does not match the installed versions or they did not change"
                )
            if (*review.key, fix.purl, fix.id) in affected:
                raise DeltaError(
                    f"{label}: conflicts with an affected verdict in the new release"
                )
            notes.append((*review.key, package.name, fix.id))
    return tuple(notes)
