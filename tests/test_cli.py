from __future__ import annotations

import json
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
