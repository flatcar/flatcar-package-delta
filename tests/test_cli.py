import json
from collections.abc import Callable
from pathlib import Path

from click.testing import CliRunner

from flatcar_package_delta.cli import main
from tests.conftest import inventory, source_document


def test_packages_cli_outputs_json_or_scoped_markdown(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A", "1"), inventory("B", "2")
    paths = [
        write_json(f"{inv.release}.json", inv.model_dump(mode="json")) for inv in (a, b)
    ]
    args = ["packages", "--old", str(paths[0]), "--new", str(paths[1])]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    document = json.loads(result.output)
    assert document["entries"][0]["kind"] == "updated"
    rendered = CliRunner().invoke(main, [*args, "--format", "markdown"])
    assert (
        rendered.exit_code == 0
        and "amd64" in rendered.output
        and "sys-apps/example" in rendered.output
    )


def test_security_and_notes_run_offline_with_existing_source_envelope(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A", "1"), inventory("B", "2")
    paths = [
        write_json(f"{inv.release}.json", inv.model_dump(mode="json")) for inv in (a, b)
    ]
    source_paths = []
    for inv, status in ((a, "affected"), (b, "fixed")):
        raw = source_document(inv, status)
        # Existing Gentoo findings carry arch and commit on source, not component.
        raw["source"] = {"name": "glsa", "arch": "amd64", "glsa_commit": "same"}
        for match in raw["matches"]:
            del match["arch"], match["component"]
        source_paths.append(write_json(f"{inv.release}-findings.json", raw))
    args = [
        "--old",
        str(paths[0]),
        "--new",
        str(paths[1]),
        "--old-findings",
        str(source_paths[0]),
        "--new-findings",
        str(source_paths[1]),
    ]
    result = CliRunner().invoke(main, ["security", *args])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["entries"][0]["bucket"] == "fixed"
    result = CliRunner().invoke(main, ["notes", *args])
    assert (
        result.exit_code == 0
        and "Security fixes" in result.output
        and "CVE-2026-1234" in result.output
    )


def test_failed_comparison_preserves_existing_output(
    write_json: Callable[..., Path], tmp_path: Path
) -> None:
    a, b = inventory("A"), inventory("B")
    old, new = (
        write_json(f"{inv.release}.json", inv.model_dump(mode="json")) for inv in (a, b)
    )
    fa, fb = (
        write_json(f"{inv.release}-f.json", source_document(inv, snapshot=inv.release))
        for inv in (a, b)
    )
    output = tmp_path / "output.json"
    output.write_text("keep")
    result = CliRunner().invoke(
        main,
        [
            "security",
            "--old",
            str(old),
            "--new",
            str(new),
            "--old-findings",
            str(fa),
            "--new-findings",
            str(fb),
            "-o",
            str(output),
        ],
    )
    assert result.exit_code == 1 and "snapshot" in result.output
    assert output.read_text() == "keep"


def test_invalid_input_is_a_diagnostic_not_a_traceback(
    write_json: Callable[..., Path],
) -> None:
    path = write_json("bad.json", {})
    result = CliRunner().invoke(
        main, ["packages", "--old", str(path), "--new", str(path)]
    )
    assert result.exit_code == 1 and "Error:" in result.output


def test_no_implicit_latest_release_or_network_source() -> None:
    runner = CliRunner()
    assert runner.invoke(main, ["packages"]).exit_code == 2
    assert runner.invoke(main, ["--version"]).exit_code == 0
    assert runner.invoke(main, ["security", "--help"]).exit_code == 0
