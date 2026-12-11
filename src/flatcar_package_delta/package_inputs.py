"""Local package-list and SPDX inputs for package comparisons."""

import json
import logging
from collections.abc import Iterable
from pathlib import Path

from packageurl import PackageURL
from portage.dep import Atom
from portage.exception import InvalidAtom

from flatcar_package_delta import inventory
from flatcar_package_delta.errors import DeltaError
from flatcar_package_delta.inventory import Inventory, Package


def load_pair(
    old: Iterable[Path],
    new: Iterable[Path],
    *,
    old_release: str | None = None,
    new_release: str | None = None,
    arch: str = "amd64",
    component: str = "image",
    ignore_missing_components: bool = False,
) -> tuple[tuple[Inventory, ...], tuple[Inventory, ...]]:
    old, new = tuple(old), tuple(new)
    named_files = any(path.is_dir() for path in (*old, *new))
    before = _load_sources(old, old_release, arch, component, named_files)
    after = _load_sources(new, new_release, arch, component, named_files)
    # Validate releases before filtering, so ignored scopes cannot hide bad inputs.
    for sources in (before, after):
        inventory.index(next(iter(files.values())) for files in sources.values())
    shared = before.keys() & after.keys()
    if ignore_missing_components:
        if not shared:
            raise DeltaError("the inputs have no component in common")
        before = {key: before[key] for key in sorted(shared)}
        after = {key: after[key] for key in sorted(shared)}
    for key in sorted(shared):
        old_kinds, new_kinds = before[key].keys(), after[key].keys()
        if old_kinds == new_kinds:
            continue
        common = old_kinds & new_kinds
        logging.getLogger(__name__).warning(
            "%s: different input kinds; comparing %s",
            key,
            ", ".join(sorted(common)) if common else "only ebuilds",
        )
        for side in (before, after):
            if common:
                side[key] = {
                    kind: value for kind, value in side[key].items() if kind in common
                }
            else:
                side[key] = {
                    kind: value.model_copy(
                        update={
                            "packages": tuple(
                                p for p in value.packages if p.ecosystem == "ebuild"
                            )
                        }
                    )
                    for kind, value in side[key].items()
                }
    return (
        tuple(_merge(files) for _, files in sorted(before.items())),
        tuple(_merge(files) for _, files in sorted(after.items())),
    )


def _load_sources(
    paths: Iterable[Path],
    release: str | None,
    arch: str,
    component: str,
    named_files: bool,
) -> dict[tuple[str, str], dict[str, Inventory]]:
    sources: dict[tuple[str, str], dict[str, Inventory]] = {}
    for path in paths:
        directory = path.is_dir()
        files = (
            sorted([*path.glob("*_packages.txt"), *path.glob("*_sbom.json")])
            if directory
            else [path]
        )
        if not files:
            raise DeltaError(f"{path}: no *_packages.txt or *_sbom.json files")
        scope_release = release or (path.resolve().name if directory else None)
        for file in files:
            kind = "JSON" if _is_json(file) else "package list"
            scope_component = (
                _component_name(file) if directory or named_files else component
            )
            inv = (
                inventory.load(
                    file, release=scope_release, arch=arch, component=scope_component
                )
                if kind == "JSON"
                else load_package_list(
                    file,
                    release=scope_release or file.stem,
                    arch=arch,
                    component=scope_component,
                )
            )
            existing = sources.setdefault(inv.key, {})
            if any(other.release != inv.release for other in existing.values()):
                raise DeltaError("each side must contain exactly one explicit release")
            if kind in existing:
                raise DeltaError(f"{file}: duplicate {kind} input for scope {inv.key}")
            existing[kind] = inv
    return sources


def _is_json(path: Path) -> bool:
    if path.suffix.lower() == ".json":
        return True
    with path.open("rb") as stream:
        for line in stream:
            if text := line.lstrip():
                return (
                    text.startswith(b"{") or json.detect_encoding(text[:4]) != "utf-8"
                )
    return False


def load_package_list(
    path: Path, *, release: str, arch: str, component: str
) -> Inventory:
    packages: dict[str, Package] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except UnicodeError as error:
        raise DeltaError(f"{path}: package list must be UTF-8: {error}") from error
    for number, line in enumerate(lines, 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        try:
            atom = Atom("=" + text)
            if atom.without_repo != "=" + atom.cpv:
                raise InvalidAtom(text)
        except InvalidAtom as error:
            raise DeltaError(
                f"{path}:{number}: expected category/package-version[::repository], got {text!r}"
            ) from error
        category, name = atom.cp.split("/", 1)
        package = Package(
            purl=str(PackageURL("ebuild", category, name, version=atom.version)),
            version=atom.version,
        )
        packages[package.purl] = package
    return Inventory(
        release=release,
        arch=arch,
        component=component,
        packages=tuple(packages.values()),
    )


def _merge(files: dict[str, Inventory]) -> Inventory:
    primary = files.get("JSON") or files["package list"]
    packages = list(primary.packages)
    present = {(p.identity, p.version) for p in packages}
    if "JSON" in files and "package list" in files:
        packages.extend(
            p
            for p in files["package list"].packages
            if (p.identity, p.version) not in present
        )
    return primary.model_copy(update={"packages": tuple(packages)})


def _component_name(path: Path) -> str:
    for suffix in ("_packages.txt", "_sbom.json"):
        if path.name.endswith(suffix):
            return path.name.removesuffix(suffix)
    return path.stem
