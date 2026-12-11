from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from flatcar_package_delta.errors import DeltaError
from flatcar_package_delta.findings import Findings, fingerprint, load
from flatcar_package_delta.inventory import Inventory
from flatcar_package_delta.notes import render
from flatcar_package_delta.security import Decisions, compare
from tests.conftest import inventory, source_document


def findings(
    write_json: Callable[..., Path],
    inv: Inventory,
    status: str | None = "affected",
    **kwargs: Any,
) -> Findings:
    document = source_document(inv, status, **kwargs)
    return load(
        (
            write_json(
                f"{inv.release}-{inv.arch}-{kwargs.get('source', 'glsa')}.json",
                document,
            ),
        ),
        (inv,),
    )


@pytest.mark.parametrize(
    ("old", "new", "bucket"),
    [
        ("affected", "fixed", "fixed"),
        ("affected", "not_affected", "fixed"),
        ("affected", "affected", "still_affected"),
        ("not_affected", "affected", "introduced"),
        ("under_investigation", "affected", "review"),
        ("affected", "under_investigation", "review"),
        ("affected", None, "review"),
        (None, "affected", "review"),
    ],
)
def test_transitions_require_explicit_verdicts(
    write_json: Callable[..., Path], old: str | None, new: str | None, bucket: str
) -> None:
    a, b = inventory("A", "1"), inventory("B", "2")
    result = compare(
        (a,), (b,), findings(write_json, a, old), findings(write_json, b, new)
    )
    (entry,) = result.entries
    assert entry.bucket == bucket
    assert entry.old.versions == ("1",) and entry.new.versions == ("2",)
    if new is None:
        assert entry.new.state == "unchecked"
        assert result.not_checked[0].scope.release == "B"
        assert "No confirmed security fixes." in render((), result)


def test_package_removal_is_not_a_fix(write_json: Callable[..., Path]) -> None:
    a, b = inventory("A", name="a/old"), inventory("B", name="a/new")
    result = compare((a,), (b,), findings(write_json, a), findings(write_json, b, None))
    assert result.entries[0].bucket == "removed"
    assert "CVE-2026-1234" not in render((), result)


def test_one_unchecked_installed_copy_prevents_false_fix(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A", "1"), inventory("B", "2", "(devel)")
    raw = source_document(b, "fixed")
    raw["matches"] = raw["matches"][:1]
    new = load((write_json("new.json", raw),), (b,))
    result = compare((a,), (b,), findings(write_json, a), new)
    assert result.entries[0].bucket == "review"


@pytest.mark.parametrize("change", ["snapshot", "origin", "advisory"])
def test_rejects_mixed_or_falsely_identical_snapshots(
    write_json: Callable[..., Path], change: str
) -> None:
    a, b = inventory("A"), inventory("B")
    raw = source_document(b, "fixed")
    if change == "snapshot":
        raw["source"]["snapshot"] = "different"
    elif change == "origin":
        raw["source"]["base_url"] = "https://different.example.org"
    else:
        raw["advisories"][0]["summary"] = "corrected"
    new = load((write_json("b.json", raw),), (b,))
    with pytest.raises(DeltaError, match="snapshot"):
        compare((a,), (b,), findings(write_json, a), new)


def test_live_osv_data_without_snapshot_cannot_establish_a_delta(
    write_json: Callable[..., Path],
) -> None:
    a = inventory("A")
    raw = source_document(a, source="osv")
    del raw["source"]["snapshot"]
    with pytest.raises(DeltaError, match="no advisory snapshot"):
        load((write_json("osv.json", raw),), (a,))


def test_source_set_must_be_identical(write_json: Callable[..., Path]) -> None:
    a, b = inventory("A"), inventory("B")
    with pytest.raises(DeltaError, match="same source set"):
        compare(
            (a,), (b,), findings(write_json, a), findings(write_json, b, source="osv")
        )


@pytest.mark.parametrize("mismatch", ["source_scope", "verdict_scope", "package"])
def test_library_rejects_findings_loaded_for_a_different_inventory(
    write_json: Callable[..., Path], mismatch: str
) -> None:
    a, b = inventory("A"), inventory("B")
    foreign = inventory("A", "999") if mismatch == "package" else inventory("C")
    old = findings(write_json, foreign)
    if mismatch == "verdict_scope":
        correct = findings(write_json, a)
        old = old.model_copy(update={"sources": correct.sources})
    with pytest.raises(DeltaError, match="scope|installed copy"):
        compare((a,), (b,), old, findings(write_json, b, "fixed"))


@pytest.mark.parametrize(
    "change",
    [
        "release",
        "arch",
        "component",
        "purl",
        "version",
        "spdx",
        "name",
        "candidate",
        "advisory",
    ],
)
def test_findings_must_bind_to_the_exact_inventory(
    write_json: Callable[..., Path], change: str
) -> None:
    a = inventory()
    raw = source_document(a)
    match = raw["matches"][0]
    if change in ("release", "arch", "component"):
        match[change] = "wrong"
    elif change == "purl":
        match["package"]["purl"] = "pkg:ebuild/sys-apps/example@999"
    elif change == "version":
        match["installed_version"] = "999"
    elif change == "spdx":
        match["package"]["spdx_id"] = "wrong"
    elif change == "name":
        match["package"]["name"] = "a/wrong"
    elif change == "candidate":
        match["match_type"] = "candidate"
    else:
        match["advisory_id"] = "missing"
    with pytest.raises((DeltaError, ValidationError)):
        load((write_json("bad.json", raw),), (a,))


@pytest.mark.parametrize(
    ("field", "value"), [("release", ""), ("arch", False), ("component", [])]
)
def test_invalid_source_scope_is_not_treated_as_omitted(
    write_json: Callable[..., Path], field: str, value: Any
) -> None:
    a = inventory()
    document = source_document(a)
    document["source"][field] = value
    with pytest.raises(DeltaError, match=field):
        load((write_json("bad.json", document),), (a,))


def test_empty_match_scope_is_not_treated_as_omitted(
    write_json: Callable[..., Path],
) -> None:
    a = inventory()
    document = source_document(a)
    document["matches"][0]["arch"] = ""
    with pytest.raises(ValidationError):
        load((write_json("bad.json", document),), (a,))


@pytest.mark.parametrize("scope", ["inferred", "explicit", "empty"])
def test_existing_bugzilla_query_component_is_not_inventory_scope(
    write_json: Callable[..., Path], scope: str
) -> None:
    a = inventory()
    document = source_document(
        a,
        "under_investigation",
        source="bugzilla",
        advisory_id="GENTOO-BUG-1",
        candidate=True,
    )
    document["source"] = {
        "name": "bugzilla",
        "base_url": "https://bugs.gentoo.org",
        "product": "Gentoo Security",
        "component": "Vulnerabilities",
        "snapshot_sha256": "pinned",
    }
    inventories: tuple[Inventory, ...] = (a,)
    if scope == "explicit":
        inventories = (a, inventory(component="oem"))
    else:
        for match in document["matches"]:
            del match["arch"], match["component"]
    if scope == "empty":
        document["matches"] = []
    loaded = load((write_json("bugzilla.json", document),), inventories)
    assert loaded.sources[0].scope == a.scope()
    assert all(v.scope == a.scope() and v.candidate for v in loaded.verdicts)


def test_aliases_are_grouped_transitively_without_collapsing_distinct_cves(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B")
    old = findings(
        write_json, a, advisory_id="GO-2026-1", aliases=["GHSA-abcd-efgh-ijkl"]
    )
    new = findings(
        write_json,
        b,
        "fixed",
        advisory_id="CVE-2026-1234",
        aliases=["GHSA-abcd-efgh-ijkl", "CVE-2026-9999"],
    )
    result = compare((a,), (b,), old, new)
    assert [(e.id, e.bucket) for e in result.entries] == [
        ("CVE-2026-1234", "fixed"),
        ("CVE-2026-9999", "fixed"),
    ]


def test_evaluated_fix_resolves_candidate_only_for_same_installed_copy(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B")
    old = findings(write_json, a)
    raw = source_document(b, "fixed")
    candidate = source_document(
        b,
        "under_investigation",
        source="bugzilla",
        candidate=True,
        advisory_id="GENTOO-BUG-1",
    )
    new = load(
        (write_json("evaluated.json", raw), write_json("candidate.json", candidate)),
        (b,),
    )
    old_candidate = source_document(
        a,
        "under_investigation",
        source="bugzilla",
        candidate=True,
        advisory_id="GENTOO-BUG-1",
    )
    old = load(
        (
            write_json("old-evaluated.json", source_document(a)),
            write_json("old-candidate.json", old_candidate),
        ),
        (a,),
    )
    result = compare((a,), (b,), old, new)
    assert result.entries[0].bucket == "fixed"
    assert result.entries[0].sources == ("bugzilla", "glsa")


def decision_document(inv: Inventory, **changes: Any) -> Decisions:
    advisory = source_document(inv)["advisories"][0]
    decision = {
        "cve": "CVE-2026-1234",
        "purl": inv.packages[0].identity,
        "version": inv.packages[0].version,
        "advisory_id": advisory["id"],
        "fingerprint": fingerprint(advisory),
        "status": "not_affected",
        "rationale": "Reviewed build omits the vulnerable code",
        **changes,
    }
    return Decisions.model_validate(
        {"schema_version": "0.1.0", **inv.scope().model_dump(), "decisions": [decision]}
    )


def test_resolved_decision_applies_to_one_cve_not_whole_advisory(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B")
    aliases = ["CVE-2026-1234", "CVE-2026-9999"]
    old, new = (
        findings(write_json, a, aliases=aliases),
        findings(write_json, b, aliases=aliases),
    )
    result = compare((a,), (b,), old, new, decisions=(decision_document(b),))
    by_id = {entry.id: entry for entry in result.entries}
    assert by_id["CVE-2026-1234"].bucket == "fixed"
    assert by_id["CVE-2026-9999"].bucket == "still_affected"
    assert by_id["CVE-2026-1234"].advisories == ("GLSA-202612-01",)


def test_decisions_cannot_override_a_non_cve_advisory(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B")
    advisory_id = "GHSA-abcd-efgh-ijkl"
    old = findings(write_json, a, advisory_id=advisory_id, aliases=[])
    new = findings(write_json, b, advisory_id=advisory_id, aliases=[])
    assert compare((a,), (b,), old, new).entries[0].bucket == "still_affected"
    with pytest.raises(ValidationError, match="cve"):
        compare(
            (a,),
            (b,),
            old,
            new,
            decisions=(decision_document(b, cve=advisory_id, advisory_id=advisory_id),),
        )


@pytest.mark.parametrize(
    "coverage", ["same_advisory", "different_advisory", "unchecked"]
)
def test_decisions_cannot_implicitly_override_multiple_installed_copies(
    write_json: Callable[..., Path], coverage: str
) -> None:
    a, b = inventory("A", "1.0", "1.0"), inventory("B", "1.0", "1.0")
    raw = source_document(b)
    if coverage == "different_advisory":
        advisory_id = "GLSA-202612-02"
        raw["advisories"].append({**raw["advisories"][0], "id": advisory_id})
        raw["matches"][1].update(advisory_id=advisory_id, status="fixed")
    elif coverage == "unchecked":
        raw["matches"] = raw["matches"][:1]
    old, new = findings(write_json, a), load((write_json("new.json", raw),), (b,))
    assert compare((a,), (b,), old, new).entries[0].bucket == "still_affected"
    with pytest.raises(DeltaError, match="ambiguous"):
        compare((a,), (b,), old, new, decisions=(decision_document(b),))


@pytest.mark.parametrize(
    "change",
    [
        {"fingerprint": "sha256:stale"},
        {"version": "999"},
        {"purl": "pkg:ebuild/a/wrong"},
    ],
)
def test_rejects_stale_or_unmatched_decisions(
    write_json: Callable[..., Path], change: dict[str, str]
) -> None:
    a, b = inventory("A"), inventory("B")
    with pytest.raises(DeltaError, match="stale|does not match"):
        compare(
            (a,),
            (b,),
            findings(write_json, a),
            findings(write_json, b),
            decisions=(decision_document(b, **change),),
        )


def test_decisions_never_cross_release_arch_or_component(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B")
    for changed in ({"release": "C"}, {"arch": "arm64"}, {"component": "podman"}):
        wrong_scope = decision_document(b).model_copy(update=changed)
        with pytest.raises(DeltaError, match="exact release scope"):
            compare(
                (a,),
                (b,),
                findings(write_json, a),
                findings(write_json, b),
                decisions=(wrong_scope,),
            )


def test_duplicate_decisions_are_not_last_writer_wins(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B")
    decision = decision_document(b)
    with pytest.raises(DeltaError, match="duplicate resolved decision"):
        compare(
            (a,),
            (b,),
            findings(write_json, a),
            findings(write_json, b),
            decisions=(decision, decision),
        )


def test_security_comparison_is_deterministic(write_json: Callable[..., Path]) -> None:
    a, b = inventory("A", "1", "2"), inventory("B", "3", "4")
    old, new = findings(write_json, a), findings(write_json, b, "fixed")
    result = compare((a,), (b,), old, new)
    shuffled = new.model_copy(update={"verdicts": tuple(reversed(new.verdicts))})
    assert (
        compare((a,), (b,), old, shuffled).model_dump_json() == result.model_dump_json()
    )


def test_bundled_glsa_cves_do_not_spread_a_single_cve_osv_verdict(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B")
    old_paths: list[Path] = []
    new_paths: list[Path] = []
    for inv, paths, glsa_status, osv_status in (
        (a, old_paths, "affected", "affected"),
        (b, new_paths, "fixed", "affected"),
    ):
        paths.append(
            write_json(
                f"{inv.release}-glsa.json",
                source_document(
                    inv, glsa_status, aliases=["CVE-2026-1234", "CVE-2026-9999"]
                ),
            )
        )
        paths.append(
            write_json(
                f"{inv.release}-osv.json",
                source_document(
                    inv, osv_status, source="osv", advisory_id="CURL-CVE-2026-1234"
                ),
            )
        )
    result = compare((a,), (b,), load(old_paths, (a,)), load(new_paths, (b,)))
    assert {e.id: e.bucket for e in result.entries} == {
        "CVE-2026-1234": "still_affected",
        "CVE-2026-9999": "fixed",
    }


@pytest.mark.parametrize("sibling_status", ["not_affected", "affected", "fixed"])
def test_go_notes_name_only_the_package_with_a_confirmed_fix(
    write_json: Callable[..., Path], sibling_status: str
) -> None:
    old_stdlib = inventory("A", "1.25.0", name="stdlib", ecosystem="golang")
    old_toolchain = inventory("A", "1.25.0", name="toolchain", ecosystem="golang")
    a = Inventory(
        **old_stdlib.scope().model_dump(),
        packages=(
            *old_stdlib.packages,
            old_toolchain.packages[0].model_copy(
                update={"spdx_id": "SPDXRef-toolchain"}
            ),
        ),
    )
    b = a.model_copy(update={"release": "B"})
    old_document = source_document(a)
    new_document = source_document(b, "fixed")
    for document in (old_document, new_document):
        document["advisories"].append(
            {
                **document["advisories"][0],
                "id": "GO-2026-9999",
                "aliases": ["CVE-2026-9999"],
            }
        )
        document["matches"][1]["advisory_id"] = "GO-2026-9999"
        document["matches"][1]["status"] = sibling_status
    result = compare(
        (a,),
        (b,),
        load((write_json("old.json", old_document),), (a,)),
        load((write_json("new.json", new_document),), (b,)),
    )
    notes = render((), result)
    assert "<code>stdlib</code>" in notes
    assert "<code>Go</code>" not in notes
    assert "CVE-2026-1234" in notes
