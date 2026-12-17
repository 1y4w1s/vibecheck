from __future__ import annotations

import json
import re
from pathlib import Path

from .git_scope import resolve_guard_root

_NODE_GUARD_SCRIPTS = ('build', 'typecheck', 'check', 'lint', 'test', 'test:unit', 'test:e2e', 'verify')
_NODE_MANIFEST_PATHS = ('package.json', 'desktop/package.json', 'frontend/package.json', 'web/package.json')
_POLICY_FILES = ('AGENTS.md', 'CLAUDE.md')



_CI_LINT_RE = re.compile(
    r'^(?:'
    r'(?:python(?:3)?\s+-m\s+)?ruff\s+(?:check|format\s+--check)\b'
    r'|(?:python(?:3)?\s+-m\s+)?mypy\b'
    r'|(?:npx\s+)?(?:eslint|tsc\s+--noEmit)\b'
    r'|(?:npm|pnpm)\s+(?:--prefix\s+\S+\s+)?run\s+(?:check|lint|typecheck)(?::\S+)?\b'
    r'|cargo\s+(?:check|clippy)\b'
    r'|bash\s+-n\b'
    r')'
)


def _extract_ci_lint_commands(wf_text: str) -> list[str]:
    cmds: list[str] = []
    seen: set[str] = set()
    for raw in wf_text.splitlines():
        m = re.match(r'^\s*(?:-\s*)?run\s*:\s*(.+?)\s*$', raw)
        if not m:
            continue
        cmd = m.group(1).strip()
        if not cmd or cmd in {'|', '>', '|-', '>-'}:
            continue
        if len(cmd) >= 2 and cmd[0] == cmd[-1] and cmd[0] in ('"', "'"):
            cmd = cmd[1:-1].strip()
        if any(tok in cmd for tok in ('${{', '$', '&&', '||', ';', '|', '>', '<', '`')):
            continue
        is_py_gate = bool(
            re.match(r'^python(?:3)?\s+\S+\.py\b', cmd)
            and any(flag in cmd.split() for flag in ('--doctor', '--ci'))
        )
        if not (_CI_LINT_RE.match(cmd) or is_py_gate):
            continue
        if cmd not in seen:
            seen.add(cmd)
            cmds.append(cmd)
    return cmds


def detect_project_guards(root: Path) -> list[dict[str, str]]:
    guards: list[dict[str, str]] = []
    root = resolve_guard_root(root)
    if not root.is_dir():
        return guards

    for rel in _NODE_MANIFEST_PATHS:
        pkg_path = root / rel
        if not pkg_path.is_file():
            continue
        try:
            pkg = json.loads(pkg_path.read_text(encoding='utf-8-sig', errors='replace'))
        except (OSError, ValueError):
            continue
        scripts = pkg.get('scripts')
        if not isinstance(scripts, dict):
            continue
        prefix = Path(rel).parent.as_posix()
        for key in _NODE_GUARD_SCRIPTS:
            if key not in scripts:
                continue
            cmd = f'npm run {key}' if prefix == '.' else f'npm --prefix {prefix} run {key}'
            name = key if prefix == '.' else f'{prefix}:{key}'
            guards.append({'name': name, 'command': cmd, 'source': rel, 'kind': 'node'})

    pyproject = root / 'pyproject.toml'
    py_text = ''
    if pyproject.is_file():
        try:
            py_text = pyproject.read_text(encoding='utf-8-sig', errors='replace')
        except OSError:
            py_text = ''
    if '[tool.ruff]' in py_text or (root / 'ruff.toml').is_file() or (root / '.ruff.toml').is_file():
        guards.append({'name': 'ruff', 'command': 'ruff check .', 'source': 'pyproject.toml' if '[tool.ruff]' in py_text else 'ruff.toml', 'kind': 'python'})
    if '[tool.pytest' in py_text or (root / 'pytest.ini').is_file():
        src_name = 'pyproject.toml' if '[tool.pytest' in py_text else 'pytest.ini'
        guards.append({'name': 'pytest', 'command': 'python -m pytest -q', 'source': src_name, 'kind': 'python'})
    if '[tool.mypy]' in py_text or (root / 'mypy.ini').is_file():
        src_name = 'pyproject.toml' if '[tool.mypy]' in py_text else 'mypy.ini'
        guards.append({'name': 'mypy', 'command': 'mypy .', 'source': src_name, 'kind': 'python'})

    if (root / 'Cargo.toml').is_file():
        guards.append({'name': 'cargo-check', 'command': 'cargo check', 'source': 'Cargo.toml', 'kind': 'rust'})
        guards.append({'name': 'cargo-test', 'command': 'cargo test', 'source': 'Cargo.toml', 'kind': 'rust'})

    wf_dir = root / '.github' / 'workflows'
    if wf_dir.is_dir():
        for wf in sorted(wf_dir.iterdir()):
            if wf.suffix.lower() in {'.yml', '.yaml'} and wf.is_file():
                rel_wf = wf.relative_to(root).as_posix()
                guards.append(
                    {'name': f'ci:{wf.stem}', 'command': '', 'source': rel_wf, 'kind': 'ci'}
                )
                try:
                    wf_text = wf.read_text(encoding='utf-8-sig', errors='replace')
                except OSError:
                    wf_text = ''
                lint_cmds = _extract_ci_lint_commands(wf_text)
                for idx, cmd in enumerate(lint_cmds, start=1):
                    g_name = (
                        f'ci-lint:{wf.stem}'
                        if len(lint_cmds) == 1
                        else f'ci-lint:{wf.stem}:{idx}'
                    )
                    guards.append(
                        {'name': g_name, 'command': cmd, 'source': rel_wf, 'kind': 'ci-lint'}
                    )

    if (root / '.pre-commit-config.yaml').is_file():
        guards.append({'name': 'pre-commit', 'command': 'pre-commit run --all-files', 'source': '.pre-commit-config.yaml', 'kind': 'hook'})

    for policy_name in _POLICY_FILES:
        if (root / policy_name).is_file():
            guards.append({'name': f'policy:{policy_name}', 'command': '', 'source': policy_name, 'kind': 'policy'})

    for cfg_name, cfg_kind in (('.vibecheck.json', 'configured'), ('.dev-skills.json', 'dev-skills')):
        cfg_path = root / cfg_name
        if not cfg_path.is_file():
            continue
        try:
            parsed = json.loads(cfg_path.read_text(encoding='utf-8-sig', errors='replace'))
        except (OSError, ValueError):
            parsed = {}
        if isinstance(parsed, dict):
            raw_guards = parsed.get('project_guards')
            if isinstance(raw_guards, list):
                for idx, entry in enumerate(raw_guards, start=1):
                    if isinstance(entry, str) and entry.strip():
                        guards.append({'name': f'guard-{idx}', 'command': entry.strip(), 'source': cfg_name, 'kind': cfg_kind})
                    elif isinstance(entry, dict) and isinstance(entry.get('command'), str) and entry['command'].strip():
                        g_name = str(entry.get('name') or f'guard-{idx}')
                        guards.append({'name': g_name, 'command': entry['command'].strip(), 'source': cfg_name, 'kind': cfg_kind})

    return guards


