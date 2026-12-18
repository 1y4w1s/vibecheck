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


def test_cli_changed_only_scans_only_dirty_and_untracked_files(tmp_path: Path, capsys) -> None:
    import subprocess

    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "AGENTS.md").write_text("# Policy\n", encoding="utf-8")
    (tmp_path / "committed.ts").write_text("res.status(500).json({ error: err.stack });\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    (tmp_path / "dirty.py").write_text("x = 1\n", encoding="utf-8")
    exit_code = cli.main([str(tmp_path), "--changed", "--format", "json", "--no-html"])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scanned_files"] == 1
    assert payload["findings"] == []
    assert any(item["name"] == "policy:AGENTS.md" for item in payload["project_guards"])


def test_cli_base_scans_committed_branch_diff_and_untracked(tmp_path: Path, capsys) -> None:
    import subprocess

    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    (tmp_path / "api.ts").write_text("res.status(500).json({ error: err.stack });\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "feat"], cwd=tmp_path, check=True, capture_output=True)

    (tmp_path / "new_leak.ts").write_text("res.status(500).json({ error: err.stack });\n", encoding="utf-8")

    exit_code = cli.main([str(tmp_path), "--base", "HEAD~1", "--format", "json", "--no-html"])
    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["scanned_files"] == 2
    assert len(payload["findings"]) == 2

    exit_range = cli.main([str(tmp_path), "--base", "HEAD~1..HEAD", "--format", "json", "--no-html"])
    assert exit_range == 1
    payload_range = json.loads(capsys.readouterr().out)
    assert payload_range["scanned_files"] == 1
    assert payload_range["findings"][0]["file"] == "api.ts"

def test_cli_base_and_changed_fail_explicitly_on_invalid_inputs(tmp_path: Path, capsys) -> None:
    import subprocess

    import pytest

    (tmp_path / 'api.ts').write_text('res.status(500).json({ error: err.stack });\n', encoding='utf-8')
    # Non-git directory must fail with exit 2 instead of falling back to full scan
    rc_nogit = cli.main([str(tmp_path), '--base', 'HEAD', '--format', 'json', '--no-html'])
    assert rc_nogit == 2
    assert '[ERROR]' in capsys.readouterr().err

    subprocess.run(['git', 'init'], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['git', 'config', 'user.email', 'test@example.com'], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['git', 'config', 'user.name', 'Test'], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['git', 'add', '.'], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['git', 'commit', '-m', 'init'], cwd=tmp_path, check=True, capture_output=True)

    # Invalid ref / option-like ref / empty --base must fail with exit 2
    assert cli.main([str(tmp_path), '--base', 'nonexistent_ref_xyz', '--format', 'json', '--no-html']) == 2
    assert cli.main([str(tmp_path), '--base=-U0', '--format', 'json', '--no-html']) == 2
    assert cli.main([str(tmp_path), '--base', '   ', '--format', 'json', '--no-html']) == 2
    with pytest.raises(SystemExit) as exc_info:
        cli.main([str(tmp_path), '--changed', '--base', 'HEAD'])
    assert exc_info.value.code == 2


def test_cli_base_works_in_monorepo_subdirectory(tmp_path: Path, capsys) -> None:
    import subprocess

    subprocess.run(['git', 'init'], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['git', 'config', 'user.email', 'test@example.com'], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['git', 'config', 'user.name', 'Test'], cwd=tmp_path, check=True, capture_output=True)
    sub = tmp_path / 'packages' / 'app'
    sub.mkdir(parents=True)
    (sub / 'pyproject.toml').write_text('[project]\nname=pp\
', encoding='utf-8')
    (sub / 'old.ts').write_text('res.status(500).json({ error: err.stack });\n', encoding='utf-8')
    subprocess.run(['git', 'add', '.'], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(['git', 'commit', '-m', 'init'], cwd=tmp_path, check=True, capture_output=True)
    (sub / 'clean.py').write_text('x = 1\n', encoding='utf-8')
    rc = cli.main([str(sub), '--base', 'HEAD', '--format', 'json', '--no-html'])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload['scanned_files'] == 1
    assert payload['findings'] == []


def test_cli_extracts_safe_ci_lint_commands_from_workflow(tmp_path: Path, capsys) -> None:
    wf_dir = tmp_path / '.github' / 'workflows'
    wf_dir.mkdir(parents=True)
    (wf_dir / 'ci.yml').write_text(
        'permissions:\n'
        '  contents: read\n'
        'jobs:\n'
        '  test:\n'
        '    steps:\n'
        '      - run: pip install -e . pytest ruff\n'
        '      - run: ruff check src tests\n'
        '      - run: python scripts/install_skills.py --doctor\n'
        '      - run: python -m pytest -q\n'
        '      - run: echo ${{ secrets.TOKEN }}\n',
        encoding='utf-8',
    )
    exit_code = cli.main([str(tmp_path), '--format', 'json', '--no-html'])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    ci_lints = [g for g in payload['project_guards'] if g.get('kind') == 'ci-lint']
    assert [g['command'] for g in ci_lints] == [
        'ruff check src tests',
        'python scripts/install_skills.py --doctor',
    ]


def test_cli_runs_standalone_vibecheck_json_guards_with_utf8_output(tmp_path: Path, capsys) -> None:
    helper = tmp_path / 'emit_utf8.py'
    helper.write_text(
        'import sys\n'
        'sys.stdout.buffer.write(b"ok \\xe4\\xb8\\xad\\xe6\\x96\\x87\\n")\n',
        encoding='utf-8',
    )
    (tmp_path / '.vibecheck.json').write_text(
        json.dumps({'project_guards': [{'name': 'utf8-guard', 'command': f'"{sys.executable}" "{helper}"'}]}),
        encoding='utf-8',
    )
    exit_code = cli.main([str(tmp_path), '--format', 'json', '--run-guards', '--no-html'])
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload['schema_version'] == 1
    assert payload['passed'] is True
    assert len(payload['guard_results']) == 1
    assert payload['guard_results'][0]['name'] == 'utf8-guard'
    assert payload['guard_results'][0]['status'] == 'PASS'
    assert payload['guard_results'][0]['passed'] is True
    assert '\u4e2d\u6587' in payload['guard_results'][0]['output_tail']


def test_cli_reports_unknown_status_for_missing_guard_runtime(tmp_path: Path, capsys) -> None:
    (tmp_path / '.vibecheck.json').write_text(
        json.dumps({'project_guards': [{'name': 'missing-bin', 'command': 'nonexistent_guard_binary_xyz --check'}]}),
        encoding='utf-8',
    )
    exit_code = cli.main([str(tmp_path), '--format', 'json', '--run-guards', '--no-html'])
    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload['status'] == 'UNKNOWN'
    assert payload['passed'] is False
    assert payload['guard_results'][0]['status'] == 'UNKNOWN'
    assert payload['guard_results'][0]['reason'] == 'missing_or_denied_runtime'
    assert payload['guard_results'][0]['exit_code'] is None


def test_cli_reports_fail_over_unknown_when_guard_fails(tmp_path: Path, capsys) -> None:
    (tmp_path / '.vibecheck.json').write_text(
        json.dumps(
            {
                'project_guards': [
                    {'name': 'missing-bin', 'command': 'nonexistent_guard_binary_xyz --check'},
                    {'name': 'fail-guard', 'command': f'"{sys.executable}" -c "import sys; sys.exit(1)"'},
                ]
            }
        ),
        encoding='utf-8',
    )
    exit_code = cli.main([str(tmp_path), '--format', 'json', '--run-guards', '--no-html'])
    assert exit_code == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload['status'] == 'FAIL'
    assert payload['passed'] is False
    statuses = {g['name']: g['status'] for g in payload['guard_results']}
    assert statuses == {'missing-bin': 'UNKNOWN', 'fail-guard': 'FAIL'}
