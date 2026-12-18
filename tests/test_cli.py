import inspect
import json
import re
import shlex
from collections.abc import Callable
from pathlib import Path

import pytest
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


@pytest.mark.parametrize(
    ("arch", "new_version", "new_status", "error"),
    [
        ("amd64", "2", "under_investigation", ""),
        ("x86", "2", "under_investigation", "does not match the release inventories"),
        ("amd64", "3", "under_investigation", "does not match the installed versions"),
        ("amd64", "2", "affected", "conflicts with an affected verdict"),
    ],
)
def test_notes_publish_only_exact_reviewed_fixes(
    write_json: Callable[..., Path],
    arch: str,
    new_version: str,
    new_status: str,
    error: str,
) -> None:
    args = ["notes"]
    for side, inv in (("old", inventory("A", "1")), ("new", inventory("B", "2"))):
        source = source_document(
            inv,
            "under_investigation",
            source="bugzilla",
            advisory_id="GENTOO-BUG-12345",
            candidate=True,
        )
        evaluated = source_document(
            inv,
            new_status if side == "new" else "under_investigation",
            aliases=["CVE-2026-4567"],
        )
        args += [
            f"--{side}",
            str(write_json(f"{side}.json", inv.model_dump(mode="json"))),
            f"--{side}-findings",
            str(write_json(f"{side}-findings.json", source)),
            f"--{side}-findings",
            str(write_json(f"{side}-evaluated.json", evaluated)),
        ]
    review = write_json(
        "review.json",
        {
            "schema_version": "0.1.0",
            "old_release": "A",
            "release": "B",
            "arch": arch,
            "component": "image",
            "fixes": [
                {
                    "id": "CVE-2026-4567",
                    "purl": "pkg:ebuild/sys-apps/example",
                    "old_version": "1",
                    "new_version": new_version,
                    "evidence": "Maintainer verified the upstream fix on amd64.",
                },
            ],
        },
    )
    result = CliRunner().invoke(
        main, [*args, "--reviewed-fixes", str(review)], env={"COLUMNS": "240"}
    )
    if error:
        assert result.exit_code == 1
        assert error in result.output
        assert "Security fixes" not in result.output
    else:
        assert result.exit_code == 0, result.output
        assert "[CVE-2026-4567]" in result.output
        assert "CVE-2026-1234" not in result.output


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
    assert result.exit_code == 1
    assert result.stdout == ""
    assert "Error" in result.stderr and "validation errors" in result.stderr
    assert "Traceback" not in result.stderr


def test_no_implicit_latest_release_or_network_source() -> None:
    runner = CliRunner()
    assert runner.invoke(main, ["packages"]).exit_code == 2
    assert runner.invoke(main, ["--version"]).exit_code == 0
    assert runner.invoke(main, ["security", "--help"]).exit_code == 0


@pytest.mark.parametrize("command", ["packages", "security", "notes"])
def test_help_examples_run_and_options_remain_readable(
    command: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    for side, version, status in (("old", "1", "affected"), ("new", "2", "fixed")):
        inv = inventory(side, version)
        Path(f"{side}.json").write_text(json.dumps(inv.model_dump(mode="json")))
        directory = Path(side)
        directory.mkdir()
        (directory / "image_packages.txt").write_text(f"sys-apps/example-{version}\n")
        for source in ("glsa", "osv"):
            Path(f"{side}-{source}.json").write_text(
                json.dumps(source_document(inv, status, source=source))
            )

    cli_command = main.commands[command]
    examples = re.findall(
        r"```sh\n(.*?)\n```", inspect.cleandoc(cli_command.help or ""), re.DOTALL
    )
    assert examples, "Command help must include runnable examples"
    runner = CliRunner()
    for example in examples:
        executable, *arguments = shlex.split(example.replace("\\\n", ""))
        assert executable == "package-delta"
        result = runner.invoke(main, arguments)
        assert result.exit_code == 0, result.output
        if command == "packages" and "--format" not in arguments:
            assert json.loads(result.stdout)["summary"] == {"updated": 1}

    help_result = runner.invoke(main, [command, "--help"], terminal_width=80)
    assert help_result.exit_code == 0, help_result.output
    assert "```" not in help_result.output
    for parameter in cli_command.params:
        for option in parameter.opts:
            assert option in help_result.output


def test_package_directory_cli_groups_changelog_and_marks_downgrades(
    tmp_path: Path,
) -> None:
    old, new = tmp_path / "A", tmp_path / "B"
    for directory, version in ((old, "2.0"), (new, "1.0_rc1")):
        directory.mkdir()
        for component in ("flatcar_production_image", "flatcar_developer_container"):
            (directory / f"{component}_packages.txt").write_text(
                f"sys-apps/example-{version}::gentoo\n"
            )
    args = ["packages", "--old", str(old), "--new", str(new)]
    result = CliRunner().invoke(main, [*args, "--format", "changelog"])
    assert result.exit_code == 0, result.output
    assert result.output == (
        "* updated\n  * sys-apps/example 2.0 ==> 1.0_rc1 ( DOWNGRADE !!! ) (base,dev)\n"
    )
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    document = json.loads(result.output)
    assert "\x1b" not in result.stdout and not result.stderr
    assert document["old"][0]["release"] == "A"
    assert document["new"][0]["release"] == "B"
    assert document["summary"] == {"downgraded": 2}


def test_security_markdown_contains_only_confirmed_fixes(
    write_json: Callable[..., Path],
) -> None:
    a, b = inventory("A"), inventory("B", "2")
    args = ["security", "--format", "markdown"]
    for side, inv, verdict in (("old", a, "affected"), ("new", b, "fixed")):
        args += [
            f"--{side}",
            str(write_json(f"{side}.json", inv.model_dump(mode="json"))),
            f"--{side}-findings",
            str(write_json(f"{side}-f.json", source_document(inv, verdict))),
        ]
    result = CliRunner().invoke(main, args)
    assert result.exit_code == 0, result.output
    assert "Security fixes" in result.output and "CVE-2026-1234" in result.output
    assert "#### Packages" not in result.output
