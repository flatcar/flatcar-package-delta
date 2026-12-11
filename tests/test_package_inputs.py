import json
from pathlib import Path

import pytest

from flatcar_package_delta.errors import DeltaError
from flatcar_package_delta.package_inputs import load_package_list, load_pair
from flatcar_package_delta.packages import compare
from tests.conftest import inventory, spdx


def test_added_components_include_every_installed_package(tmp_path: Path) -> None:
    old, new = tmp_path / "4757.2.4", tmp_path / "4865.1.0"
    for path in (old, new):
        path.mkdir()
        (path / "flatcar_production_image_packages.txt").write_text(
            "sys-apps/systemd-255::coreos-overlay\n"
        )
    for component in ("nvidia-drivers-580", "nvidia-drivers-580-open"):
        (new / f"flatcar-{component}_packages.txt").write_text(
            "x11-drivers/nvidia-drivers-580.178.04::gentoo\n"
            "acct-user/nvpd-0-r2::coreos-overlay\n"
        )
    before, after = load_pair((old,), (new,))
    changes = compare(before, after)
    assert {(c.component, c.package, c.new, c.kind) for c in changes} == {
        (f"flatcar-{component}", package, (version,), "added")
        for component in ("nvidia-drivers-580", "nvidia-drivers-580-open")
        for package, version in (
            ("x11-drivers/nvidia-drivers", "580.178.04"),
            ("acct-user/nvpd", "0-r2"),
        )
    }
    assert compare(*load_pair((old,), (new,), ignore_missing_components=True)) == ()
    assert {c.kind for c in compare(*load_pair((new,), (old,)))} == {"removed"}


def test_package_lists_use_portage_atoms_and_retain_all_versions(
    tmp_path: Path,
) -> None:
    path = tmp_path / "qlist.txt"
    path.write_text(
        "# comment\n\nsys-libs/libfoo-bar-1.0_rc1-r2::gentoo\n"
        "sys-libs/libfoo-bar-1.0_rc1-r2::coreos-overlay\n"
        "sys-libs/libfoo-bar-2.0\n"
    )
    inv = load_package_list(path, release="A", arch="arm64", component="SDK")
    assert inv.scope().model_dump() == {
        "release": "A",
        "arch": "arm64",
        "component": "SDK",
    }
    assert [(p.name, p.version) for p in inv.packages] == [
        ("sys-libs/libfoo-bar", "1.0_rc1-r2"),
        ("sys-libs/libfoo-bar", "2.0"),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "sys-apps/foo",
        ">=sys-apps/foo-1",
        "sys-apps/foo-1:0",
        "sys-apps/foo-1:*",
        "sys-apps/foo-1:=",
        "sys-apps/foo-1[bar]",
        "sys-apps/foo-1*",
        "bad",
    ],
)
def test_bad_package_lists_report_file_and_line(tmp_path: Path, text: str) -> None:
    path = tmp_path / "bad.txt"
    path.write_text("# comment\n" + text)
    with pytest.raises(DeltaError, match="bad.txt:2: expected"):
        load_package_list(path, release="A", arch="amd64", component="image")


def test_non_utf8_package_list_is_a_contextual_error(tmp_path: Path) -> None:
    path = tmp_path / "bad.txt"
    path.write_bytes(b"\xff")
    with pytest.raises(DeltaError, match="bad.txt: package list must be UTF-8"):
        load_package_list(path, release="A", arch="amd64", component="image")


def test_merges_shared_sources_without_inventing_changes(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    old, new = tmp_path / "A", tmp_path / "B"
    for directory, version in ((old, "1"), (new, "2")):
        directory.mkdir()
        raw = spdx(
            f"pkg:ebuild/sys-apps/foo@{version}",
            f"pkg:ebuild/sys-apps/foo@{version}",
            f"pkg:cargo/bar@{version}.0.0",
        )
        (directory / "base_sbom.json").write_text(json.dumps(raw))
        (directory / "base_packages.txt").write_text(
            f"sys-apps/foo-{version}\nsys-devel/gcc-14\n"
        )
    before, after = load_pair((old,), (new,))
    assert len(before[0].packages) == 4
    assert len(compare(before, after)) == 2
    (new / "base_packages.txt").unlink()
    before, after = load_pair((old,), (new,))
    assert len(compare(before, after)) == 2
    assert "comparing JSON" in caplog.text
    (old / "base_sbom.json").unlink()
    before, after = load_pair((old,), (new,))
    assert {c.ecosystem for c in compare(before, after)} == {"ebuild"}
    assert "comparing only ebuilds" in caplog.text


def test_single_file_matches_its_named_component_against_directory(
    tmp_path: Path,
) -> None:
    old, new = tmp_path / "oem-azure.txt", tmp_path / "B"
    old.write_text("sys-apps/foo-1\n")
    new.mkdir()
    (new / "oem-azure_packages.txt").write_text("sys-apps/foo-2\n")
    (change,) = compare(*load_pair((old,), (new,)))
    assert (change.component, change.kind) == ("oem-azure", "updated")


def test_two_single_files_use_the_requested_scope(tmp_path: Path) -> None:
    old, new = tmp_path / "old.txt", tmp_path / "new.txt"
    old.write_text("sys-apps/foo-1\n")
    new.write_text("sys-apps/foo-2\n")
    before, after = load_pair((old,), (new,), component="base", arch="arm64")
    assert (before[0].release, after[0].release) == ("old", "new")
    (change,) = compare(before, after)
    assert (change.arch, change.component, change.kind) == ("arm64", "base", "updated")


def test_current_directory_uses_one_release_for_all_components(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    old, new = tmp_path / "A", tmp_path / "B"
    for path in (old, new):
        path.mkdir()
        for component in ("base", "dev"):
            (path / f"{component}_packages.txt").write_text("sys-apps/foo-1\n")
    expected = load_pair((old,), (new,))
    monkeypatch.chdir(old)
    assert load_pair((Path("."),), (new,)) == expected


@pytest.mark.parametrize("filename", ["inventory", "inventory.spdx", "inventory.JSON"])
def test_json_inventory_does_not_require_a_filename_extension(
    tmp_path: Path, filename: str
) -> None:
    path = tmp_path / filename
    expected = inventory("A")
    path.write_text(json.dumps(expected.model_dump(mode="json")))
    assert load_pair((path,), (path,)) == ((expected,), (expected,))


@pytest.mark.parametrize(
    "encoding",
    [
        "utf-8-sig",
        "utf-16",
        "utf-16-be",
        "utf-16-le",
        "utf-32",
        "utf-32-be",
        "utf-32-le",
    ],
)
def test_extensionless_json_preserves_supported_encodings(
    tmp_path: Path, encoding: str
) -> None:
    path = tmp_path / "inventory"
    expected = inventory("A")
    path.write_bytes(
        (" \n" + json.dumps(expected.model_dump(mode="json"))).encode(encoding)
    )
    assert load_pair((path,), (path,)) == ((expected,), (expected,))


def test_rejects_empty_directories_duplicate_inputs_and_disjoint_scopes(
    tmp_path: Path,
) -> None:
    with pytest.raises(DeltaError, match="no .* files"):
        load_pair((tmp_path,), (tmp_path,))
    old = tmp_path / "old.json"
    old.write_text(json.dumps(inventory("A").model_dump(mode="json")))
    with pytest.raises(DeltaError, match="duplicate JSON input"):
        load_pair((old, old), (old,))
    new = tmp_path / "new.json"
    new.write_text(json.dumps(inventory("B", component="oem").model_dump(mode="json")))
    with pytest.raises(DeltaError, match="no component in common"):
        load_pair((old,), (new,), ignore_missing_components=True)
