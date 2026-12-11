"""Release inventories, with SPDX and PURL parsing delegated to upstream."""

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Annotated, Any, Literal

from packageurl import PackageURL
from pydantic import BaseModel, ConfigDict, Field, model_validator
from spdx_tools.spdx.model import PackagePurpose, RelationshipType
from spdx_tools.spdx.parser.error import SPDXParsingError
from spdx_tools.spdx.parser.jsonlikedict.json_like_dict_parser import JsonLikeDictParser

from flatcar_package_delta.errors import DeltaError

Name = Annotated[str, Field(min_length=1, pattern=r"^\S(?:[^\r\n]*\S)?$")]


class Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Scope(Model):
    release: Name
    arch: Name
    component: Name

    @property
    def key(self) -> tuple[str, str]:
        return self.arch, self.component


class Package(Model):
    purl: Name
    version: str
    spdx_id: str = ""

    @model_validator(mode="before")
    @classmethod
    def from_purl(cls, value: Any) -> Any:
        if isinstance(value, str):
            return {"purl": value, "version": parse_purl(value).version or ""}
        if (
            isinstance(value, dict)
            and isinstance(value.get("purl"), str)
            and "version" not in value
        ):
            return {**value, "version": parse_purl(value["purl"]).version or ""}
        return value

    @model_validator(mode="after")
    def valid_purl(self) -> "Package":
        parse_purl(self.purl)
        return self

    @property
    def identity(self) -> str:
        purl = parse_purl(self.purl)
        name, subpath = purl.name, purl.subpath
        if purl.type == "golang" and subpath:
            name, subpath = name + "/" + subpath, None
        return str(
            PackageURL(
                purl.type,
                purl.namespace,
                name,
                qualifiers=purl.qualifiers,
                subpath=subpath,
            )
        )

    @property
    def name(self) -> str:
        purl = parse_purl(self.identity)
        return "/".join(part for part in (purl.namespace, purl.name) if part)

    @property
    def ecosystem(self) -> str:
        return str(parse_purl(self.purl).type)


class Inventory(Scope):
    schema_version: Literal["0.1.0"] = "0.1.0"
    packages: tuple[Package, ...]

    @model_validator(mode="after")
    def unique_spdx_ids(self) -> "Inventory":
        ids = [p.spdx_id for p in self.packages if p.spdx_id]
        if len(set(ids)) != len(ids):
            raise ValueError("inventory repeats an SPDX package ID")
        copies = [(p.purl, p.version, p.spdx_id) for p in self.packages]
        if len(set(copies)) != len(copies):
            raise ValueError("inventory repeats an installed package copy")
        return self

    def grouped(self) -> dict[str, tuple[Package, ...]]:
        result: dict[str, list[Package]] = {}
        for package in self.packages:
            result.setdefault(package.identity, []).append(package)
        return {key: tuple(value) for key, value in result.items()}

    def scope(self) -> Scope:
        return Scope(release=self.release, arch=self.arch, component=self.component)


def parse_purl(value: str) -> PackageURL:
    try:
        purl = PackageURL.from_string(value)
    except ValueError as error:
        raise DeltaError(f"invalid package URL {value!r}: {error}") from error
    if purl.type == "ebuild" and (not purl.namespace or "/" in purl.namespace):
        raise DeltaError(f"ebuild PURL must name category/package: {value!r}")
    return purl


def read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_bytes(), parse_constant=_reject_constant)
    except (ValueError, RecursionError) as error:
        raise DeltaError(f"reading JSON {path}: {error}") from error
    if not isinstance(value, dict):
        raise DeltaError(f"{path}: expected a JSON object")
    return value


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-JSON constant {value}")


def load(
    path: Path,
    *,
    release: str | None = None,
    arch: str = "amd64",
    component: str = "image",
) -> Inventory:
    raw = read_json(path)
    if "spdxVersion" not in raw:
        inventory = Inventory.model_validate(raw)
        if release is not None and inventory.release != release:
            raise DeltaError(f"{path}: inventory release disagrees with --release")
        return inventory
    try:
        document = JsonLikeDictParser().parse(raw)
    except SPDXParsingError as error:
        raise DeltaError(
            f"{path}: invalid SPDX: {'; '.join(map(str, error.messages))}"
        ) from error
    described = {
        relationship.related_spdx_element_id
        for relationship in document.relationships
        if relationship.spdx_element_id == document.creation_info.spdx_id
        and relationship.relationship_type == RelationshipType.DESCRIBES
    }
    packages = []
    for package in document.packages:
        purls = [
            ref.locator
            for ref in package.external_references
            if ref.reference_type == "purl"
        ]
        if not purls:
            if (
                package.spdx_id in described
                and package.primary_package_purpose == PackagePurpose.FILE
            ):
                continue
            raise DeltaError(f"{path}: package {package.spdx_id} has no PURL")
        purl = min(purls, key=lambda value: _purl_priority(value))
        packages.append(
            Package(purl=purl, version=package.version or "", spdx_id=package.spdx_id)
        )
    return Inventory(
        release=release or document.creation_info.name,
        arch=arch,
        component=component,
        packages=tuple(packages),
    )


def _purl_priority(value: str) -> int:
    ecosystem = parse_purl(value).type
    return 0 if ecosystem == "ebuild" else 1 if ecosystem in ("golang", "cargo") else 2


def index(inventories: Iterable[Inventory]) -> dict[tuple[str, str], Inventory]:
    result: dict[tuple[str, str], Inventory] = {}
    releases = set()
    for inventory in inventories:
        if inventory.key in result:
            raise DeltaError(f"duplicate inventory scope: {inventory.key}")
        result[inventory.key] = inventory
        releases.add(inventory.release)
    if len(releases) != 1:
        raise DeltaError("each side must contain exactly one explicit release")
    return result
