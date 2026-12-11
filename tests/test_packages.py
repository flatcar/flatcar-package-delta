import pytest

from flatcar_package_delta.packages import compare
from tests.conftest import inventory


@pytest.mark.parametrize(
    ("old", "new", "kind"),
    [
        ("1.0_rc1", "1.0", "updated"),
        ("1.02", "1.1", "updated"),
        ("1.0-r0", "1.0", "updated"),
        ("2.0-r2", "2.0-r1", "downgraded"),
        ("1.0_p1", "1.0", "downgraded"),
    ],
)
def test_portage_orders_gentoo_versions(old: str, new: str, kind: str) -> None:
    (change,) = compare((inventory("A", old),), (inventory("B", new),))
    assert change.kind == kind


def test_reports_removed_components_both_architectures_and_all_slots() -> None:
    before = (
        inventory("A", "1", "3"),
        inventory("A", arch="arm64"),
        inventory("A", component="oem"),
    )
    after = (inventory("B", "2", "2.9"), inventory("B", "2", arch="arm64"))
    changes = compare(before, after)
    assert [(c.arch, c.component, c.kind) for c in changes] == [
        ("amd64", "image", "downgraded"),
        ("amd64", "oem", "removed"),
        ("arm64", "image", "updated"),
    ]
    assert changes[0].old == ("1", "3") and changes[0].new == ("2", "2.9")
    assert compare(reversed(before), reversed(after)) == changes


@pytest.mark.parametrize(
    ("ecosystem", "name", "old", "new", "kind"),
    [
        ("golang", "stdlib", "go1.27rc1", "go1.27.0", "updated"),
        ("golang", "toolchain", "go1.27.2-X:nodwarf5", "go1.27.1", "downgraded"),
        ("golang", "stdlib", "go1.21", "go1.21rc1", "changed"),
        ("golang", "toolchain", "go1.21rc1", "go1.21", "changed"),
        ("golang", "stdlib", "go1.20rc1", "go1.20", "updated"),
        ("golang", "example.org/mod", "v1.0.0-rc.1", "v1.0.0", "updated"),
        ("cargo", "example", "1.9.0", "1.10.0", "updated"),
        ("golang", "example.org/mod", "(devel)", "v1.0.0", "changed"),
        ("generic", "example", "one", "two", "changed"),
        ("ebuild", "a/b", "invalid", "2", "changed"),
        ("ebuild", "a/b", "", "2", "changed"),
    ],
)
def test_other_versions_use_upstream_order_or_report_unknown(
    ecosystem: str, name: str, old: str, new: str, kind: str
) -> None:
    a = inventory("A", old, name=name, ecosystem=ecosystem)
    b = inventory("B", new, name=name, ecosystem=ecosystem)
    (change,) = compare((a,), (b,))
    assert change.kind == kind
    assert bool(change.note) == (kind == "changed")


def test_added_and_removed_packages_do_not_need_version_order() -> None:
    changes = compare((inventory("A", name="a/old"),), (inventory("B", name="a/new"),))
    assert [(c.package, c.kind) for c in changes] == [
        ("a/new", "added"),
        ("a/old", "removed"),
    ]
