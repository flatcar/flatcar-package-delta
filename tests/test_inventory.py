from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from flatcar_package_delta.errors import DeltaError
from flatcar_package_delta.inventory import Inventory, Package, index, load, read_json
from tests.conftest import inventory, spdx


def test_spdx_uses_upstream_parser_and_preserves_installed_version(
    write_json: Callable[..., Path],
) -> None:
    raw = spdx("pkg:ebuild/sys-apps/foo@1.2", "pkg:golang/stdlib@1.27rc1")
    raw["packages"][1]["versionInfo"] = "go1.27rc1"
    result = load(write_json("sbom.json", raw), release="A")
    assert result.release == "A"
    assert [(p.name, p.version) for p in result.packages] == [
        ("sys-apps/foo", "1.2"),
        ("stdlib", "go1.27rc1"),
    ]


def test_inventory_accepts_purl_list_and_decodes_identity(
    write_json: Callable[..., Path],
) -> None:
    raw = {
        "schema_version": "0.1.0",
        "release": "A",
        "arch": "arm64",
        "component": "podman",
        "packages": [
            "pkg:ebuild/sys-apps/f%6Fo@1.2",
            {"purl": "pkg:golang/github.com/a/b@v1.0.0#v2", "version": "v1.0.0"},
        ],
    }
    result = load(write_json("inventory.json", raw))
    assert result.key == ("arm64", "podman")
    assert result.packages[0].identity == "pkg:ebuild/sys-apps/foo"
    assert result.packages[1].name == "github.com/a/b/v2"


@pytest.mark.parametrize(
    "purl", ["not-a-purl", "pkg:ebuild/foo@1", "pkg:ebuild/a/b/c@1"]
)
def test_rejects_bad_package_identity(purl: str) -> None:
    with pytest.raises((DeltaError, ValidationError)):
        Package(purl=purl, version="1")


def test_rejects_missing_purls_instead_of_dropping_packages(
    write_json: Callable[..., Path],
) -> None:
    raw = spdx("pkg:ebuild/sys-apps/foo@1")
    raw["packages"][0]["externalRefs"] = []
    with pytest.raises(DeltaError, match="has no PURL"):
        load(write_json("bad.json", raw))


def test_rejects_malformed_spdx_with_context(write_json: Callable[..., Path]) -> None:
    with pytest.raises(DeltaError, match="invalid SPDX"):
        load(write_json("bad.json", {"spdxVersion": "SPDX-2.3", "packages": []}))


def test_rejects_duplicate_scopes_and_mixed_releases() -> None:
    with pytest.raises(DeltaError, match="duplicate inventory scope"):
        index((inventory("A"), inventory("A")))
    with pytest.raises(DeltaError, match="one explicit release"):
        index((inventory("A"), inventory("B", arch="arm64")))


def test_rejects_duplicate_spdx_ids() -> None:
    package = Package(purl="pkg:ebuild/a/b@1", version="1", spdx_id="one")
    with pytest.raises(ValidationError, match="repeats an SPDX"):
        Inventory(
            release="A", arch="amd64", component="image", packages=(package, package)
        )


@pytest.mark.parametrize("text", ["[]", '{"a":NaN}', '{"a":Infinity}', "{"])
def test_rejects_invalid_json(tmp_path: Path, text: str) -> None:
    path = tmp_path / "input.json"
    path.write_text(text)
    with pytest.raises(DeltaError):
        read_json(path)


def test_ebuild_purl_wins_over_language_purl(write_json: Callable[..., Path]) -> None:
    raw = spdx("pkg:cargo/foo@1.0.0")
    raw["packages"][0]["externalRefs"].append(
        {
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": "pkg:ebuild/dev-util/foo@1.0.0",
        }
    )
    assert load(write_json("sbom.json", raw)).packages[0].ecosystem == "ebuild"


def test_spdx_described_directory_is_not_an_installed_software_package(
    write_json: Callable[..., Path],
) -> None:
    raw = spdx("pkg:ebuild/sys-apps/foo@1")
    raw["packages"].append(
        {
            "SPDXID": "SPDXRef-Root",
            "name": "/build/rootfs",
            "downloadLocation": "NOASSERTION",
            "primaryPackagePurpose": "FILE",
            "filesAnalyzed": False,
        }
    )
    raw["relationships"] = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": "SPDXRef-Root",
        }
    ]
    assert len(load(write_json("sbom.json", raw)).packages) == 1


def test_inventory_release_override_cannot_relabel_an_existing_inventory(
    write_json: Callable[..., Path],
) -> None:
    raw: dict[str, Any] = inventory().model_dump(mode="json")
    with pytest.raises(DeltaError, match="disagrees"):
        load(write_json("inventory.json", raw), release="different")
