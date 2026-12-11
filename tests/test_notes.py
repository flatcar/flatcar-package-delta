from flatcar_package_delta.inventory import Inventory
from flatcar_package_delta.notes import package_changelog
from flatcar_package_delta.packages import compare
from tests.conftest import inventory


def test_changelog_groups_changes_but_keeps_architectures_separate() -> None:
    old = (
        inventory("A", "1", component="flatcar_production_image"),
        inventory("A", "1", component="flatcar_developer_container"),
        inventory("A", "1", arch="arm64"),
        inventory("A", name="a/removed"),
    )
    new = (
        inventory("B", "2", component="flatcar_production_image"),
        inventory("B", "2", component="flatcar_developer_container"),
        inventory("B", "3", arch="arm64"),
        inventory("B", name="a/added", component="flatcar-podman"),
    )
    changes = compare(old, new)
    text = package_changelog(changes)
    assert "sys-apps/example 1 ==> 2 (base,dev)" in text
    assert "sys-apps/example 1 ==> 3 (image)" in text
    assert "a/added 1.0 (sysext-podman)" in text
    assert "a/removed (image)" in text
    assert text.count("###") == 2
    assert package_changelog(reversed(changes)) == text


def test_changelog_retains_unknown_version_order_without_claiming_downgrade() -> None:
    text = package_changelog(
        compare((inventory("A", "invalid"),), (inventory("B", "2"),))
    )
    assert "version order unknown" in text
    assert "DOWNGRADE" not in text
    assert package_changelog(()) == "No package changes.\n"


def test_changelog_does_not_merge_different_package_identities() -> None:
    def inv(release: str, version: str) -> Inventory:
        return Inventory.model_validate(
            {
                "release": release,
                "arch": "amd64",
                "component": "image",
                "packages": [
                    f"pkg:golang/example@{version}",
                    f"pkg:cargo/example@{version}",
                    f"pkg:ebuild/sys-apps/foo@{version}?slot=0",
                    f"pkg:ebuild/sys-apps/foo@{version}?slot=1",
                ],
            }
        )

    text = package_changelog(compare((inv("A", "1.0.0"),), (inv("B", "2.0.0"),)))
    assert text.count("1.0.0 ==> 2.0.0") == 4
    for identity in (
        "pkg:golang/example",
        "pkg:cargo/example",
        "pkg:ebuild/sys-apps/foo?slot=0",
        "pkg:ebuild/sys-apps/foo?slot=1",
    ):
        assert identity in text
