import os
import subprocess
from pathlib import Path

import pytest
import yaml


def action_script(step_id: str) -> str:
    document = yaml.safe_load((Path(__file__).parents[1] / "action.yml").read_text())
    step = next(s for s in document["runs"]["steps"] if s.get("id") == step_id)
    script = step["run"]
    assert isinstance(script, str)
    return script


@pytest.fixture
def action_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    commands = tmp_path / "commands"
    commands.mkdir()
    uv = commands / "uv"
    uv.write_text(
        """#!/usr/bin/env python3
import os
from pathlib import Path
import sys

assert sys.argv[1:] == [
    "tool", "install", "--python", os.environ["PYTHON_VERSION"], os.environ["ACTION_PATH"]
]
exit_code = int(os.environ.get("UV_INSTALL_EXIT", "0"))
if exit_code:
    sys.exit(exit_code)
directory = Path(os.environ["UV_TOOL_BIN_DIR"])
directory.mkdir(parents=True)
command = directory / "package-delta"
command.write_text("#!/bin/sh\\nexit " + os.environ.get("UV_EXECUTABLE_EXIT", "0") + "\\n")
command.chmod(0o755)
"""
    )
    uv.chmod(0o755)
    path_file = tmp_path / "github-path"
    monkeypatch.setenv("PATH", str(commands) + os.pathsep + os.environ["PATH"])
    monkeypatch.setenv("RUNNER_TEMP", str(tmp_path))
    monkeypatch.setenv("GITHUB_PATH", str(path_file))
    monkeypatch.setenv("ACTION_PATH", str(tmp_path / "action source"))
    monkeypatch.setenv("PYTHON_VERSION", "3.13")
    return path_file


def test_setup_action_installs_selected_revision_in_isolated_environment(
    action_environment: Path,
) -> None:
    result = subprocess.run(
        ["bash", "-c", action_script("install")], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    directory = Path(action_environment.read_text().strip())
    assert directory.parent.parent == action_environment.parent
    assert (directory / "package-delta").is_file()


@pytest.mark.parametrize(
    ("install_exit", "executable_exit"), [("23", "0"), ("0", "23")]
)
def test_failed_action_install_does_not_publish_a_path(
    action_environment: Path,
    monkeypatch: pytest.MonkeyPatch,
    install_exit: str,
    executable_exit: str,
) -> None:
    monkeypatch.setenv("UV_INSTALL_EXIT", install_exit)
    monkeypatch.setenv("UV_EXECUTABLE_EXIT", executable_exit)
    result = subprocess.run(
        ["bash", "-c", action_script("install")], capture_output=True, text=True
    )
    assert result.returncode == 23
    assert not action_environment.exists()


def test_setup_action_rejects_non_posix_runners(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RUNNER_OS", "Windows")
    result = subprocess.run(
        ["bash", "-c", action_script("check-platform")], capture_output=True, text=True
    )
    assert result.returncode == 1
    assert "Portage requires POSIX" in result.stdout
