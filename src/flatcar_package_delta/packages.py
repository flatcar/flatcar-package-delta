"""Compare installed versions, without implementing an ecosystem comparator."""

import re
from collections.abc import Iterable
from functools import cmp_to_key, partial

from packaging.version import InvalidVersion, Version
from portage.versions import vercmp, ververify
from semantic_version import Version as Semver

from flatcar_package_delta.errors import DeltaError
from flatcar_package_delta.inventory import Inventory, Model, Package, index

_GO_RELEASE = re.compile(r"(?:go)?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:(?:beta|rc)[0-9]+)?\Z")


class Change(Model):
    arch: str
    component: str
    package: str
    ecosystem: str
    purl: str
    kind: str
    old: tuple[str, ...]
    new: tuple[str, ...]
    note: str = ""


def compare(old: Iterable[Inventory], new: Iterable[Inventory]) -> tuple[Change, ...]:
    before, after = index(old), index(new)
    changes = []
    for scope in sorted(before.keys() | after.keys()):
        old_packages = before[scope].grouped() if scope in before else {}
        new_packages = after[scope].grouped() if scope in after else {}
        for identity in sorted(old_packages.keys() | new_packages.keys()):
            old_copies, new_copies = (
                old_packages.get(identity, ()),
                new_packages.get(identity, ()),
            )
            package = (new_copies or old_copies)[0]
            old_versions = tuple(sorted({p.version for p in old_copies}))
            new_versions = tuple(sorted({p.version for p in new_copies}))
            if old_versions == new_versions:
                continue
            kind, note = "updated", ""
            if not old_versions:
                kind = "added"
            elif not new_versions:
                kind = "removed"
            else:
                try:
                    order = cmp_to_key(partial(compare_versions, package))
                    if (
                        compare_versions(
                            package,
                            max(new_versions, key=order),
                            max(old_versions, key=order),
                        )
                        < 0
                    ):
                        kind = "downgraded"
                except DeltaError as error:
                    kind, note = "changed", str(error)
            changes.append(
                Change(
                    arch=scope[0],
                    component=scope[1],
                    package=package.name,
                    ecosystem=package.ecosystem,
                    purl=identity,
                    kind=kind,
                    old=old_versions,
                    new=new_versions,
                    note=note,
                )
            )
    return tuple(changes)


def compare_versions(package: Package, left: str, right: str) -> int:
    """Order versions through Portage, PEP 440 for Go releases, or SemVer."""
    try:
        if package.ecosystem == "ebuild":
            if not all(
                v.isascii() and v.isprintable() and ververify(v) for v in (left, right)
            ):
                raise ValueError("invalid Portage version")
            return int(vercmp(left, right))
        if package.ecosystem == "golang" and package.name in ("stdlib", "toolchain"):
            versions = tuple(
                re.split(r"[- ]X:", v, maxsplit=1)[0] for v in (left, right)
            )
            if not all(_GO_RELEASE.fullmatch(v) for v in versions):
                raise ValueError("not a Go toolchain release")
            a, b = (Version(v.removeprefix("go")) for v in versions)
            if any(
                v.pre is None and len(v.release) == 2 and v.release >= (1, 21)
                for v in (a, b)
            ):
                raise ValueError("Go language versions require Go-specific ordering")
            return (a > b) - (a < b)
        if package.ecosystem not in ("golang", "cargo"):
            raise ValueError(f"unsupported ecosystem {package.ecosystem}")
        a_sem, b_sem = (Semver(v.removeprefix("v")) for v in (left, right))
        return int(a_sem > b_sem) - int(a_sem < b_sem)
    except (ValueError, InvalidVersion) as error:
        raise DeltaError(
            f"cannot order {package.name}: {left!r} vs {right!r}: {error}"
        ) from error
