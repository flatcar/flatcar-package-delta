import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from flatcar_package_delta.inventory import Inventory, Package


@pytest.fixture
def write_json(tmp_path: Path) -> Callable[[str, dict[str, Any]], Path]:
    def write(name: str, data: dict[str, Any]) -> Path:
        path = tmp_path / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    return write


def inventory(
    release: str = "A",
    *versions: str,
    name: str = "sys-apps/example",
    arch: str = "amd64",
    component: str = "image",
    ecosystem: str = "ebuild",
) -> Inventory:
    return Inventory(
        release=release,
        arch=arch,
        component=component,
        packages=tuple(
            Package(
                purl=f"pkg:{ecosystem}/{name}@{v}", version=v, spdx_id=f"SPDXRef-{i}"
            )
            for i, v in enumerate(versions or ("1.0",))
        ),
    )


def source_document(
    inv: Inventory,
    status: str | None = "affected",
    *,
    source: str = "glsa",
    snapshot: str = "same",
    advisory_id: str = "GLSA-202612-01",
    aliases: list[str] | None = None,
    candidate: bool = False,
) -> dict[str, Any]:
    return {
        "schema_version": "0.1.0",
        "source": {"name": source, "snapshot": snapshot, **inv.scope().model_dump()},
        "advisories": [
            {
                "id": advisory_id,
                "aliases": aliases if aliases is not None else ["CVE-2026-1234"],
                "summary": "Example advisory",
                "affected": [],
            }
        ],
        "matches": []
        if status is None
        else [
            {
                **inv.scope().model_dump(),
                "package": {"name": p.name, "purl": p.purl, "spdx_id": p.spdx_id},
                "installed_version": p.version,
                "advisory_id": advisory_id,
                "match_type": "candidate" if candidate else "evaluated",
                "status": status,
            }
            for p in inv.packages
        ],
    }


def spdx(*purls: str) -> dict[str, Any]:
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "release-build-path",
        "documentNamespace": "https://example.org/sbom",
        "dataLicense": "CC0-1.0",
        "creationInfo": {"creators": ["Tool: test"], "created": "2026-12-11T00:00:00Z"},
        "packages": [
            {
                "SPDXID": f"SPDXRef-{i}",
                "name": f"package-{i}",
                "versionInfo": purl.split("@", 1)[-1].split("#")[0],
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": purl,
                    }
                ],
            }
            for i, purl in enumerate(purls)
        ],
    }
