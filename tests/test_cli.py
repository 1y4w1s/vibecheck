from __future__ import annotations

import json
import sys
from pathlib import Path

from vibecheck import cli


def test_cli_passes_on_empty_directory(tmp_path: Path, capsys) -> None:
    exit_code = cli.main([str(tmp_path), "--format", "json"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is True
    assert payload["findings"] == []


def test_cli_returns_exit_2_on_missing_target(tmp_path: Path, capsys) -> None:
    missing = tmp_path / "does-not-exist"
    exit_code = cli.main([str(missing)])
    assert exit_code == 2
    assert "Target not found" in capsys.readouterr().err


def test_cli_detects_and_runs_project_guards(tmp_path: Path, capsys) -> None:
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"build": "vite build"}}), encoding="utf-8")
    (tmp_path / ".dev-skills.json").write_text(
        json.dumps({"project_guards": [{"name": "py-ver", "command": f'"{sys.executable}" --version'}]}),
        encoding="utf-8",
    )
    exit_code = cli.main([str(tmp_path), "--format", "json", "--profile", "strict", "--run-guards"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["profile"] == "strict"
    assert payload["passed"] is True
    guard_names = {item["name"] for item in payload["project_guards"]}
    assert {"build", "py-ver"}.issubset(guard_names)
    assert len(payload["guard_results"]) == 1
    assert payload["guard_results"][0]["name"] == "py-ver"
    assert payload["guard_results"][0]["passed"] is True


def test_cli_strict_profile_flags_unignored_claude_local_settings(tmp_path: Path, capsys) -> None:
    claude_dir = tmp_path / ".claude"
    claude_dir.mkdir()
    (claude_dir / "settings.local.json").write_text("{}", encoding="utf-8")
    exit_code = cli.main([str(tmp_path), "--format", "json", "--profile", "strict"])
    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["passed"] is False
    assert any(".claude/settings.local.json" in item["file"] for item in payload["findings"])


def test_cli_resolves_project_guards_from_git_root_on_subdir(tmp_path: Path, capsys) -> None:
    (tmp_path / ".git").mkdir()
    (tmp_path / "AGENTS.md").write_text("# Policy\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text("[tool.pytest.ini_options]\n", encoding="utf-8")
    subdir = tmp_path / "backend" / "app"
    subdir.mkdir(parents=True)

    exit_code = cli.main([str(subdir), "--format", "json", "--no-html"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    guard_names = {item["name"] for item in payload["project_guards"]}
    assert {"pytest", "policy:AGENTS.md"}.issubset(guard_names)
