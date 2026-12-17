from __future__ import annotations

import fnmatch
import subprocess
from pathlib import Path


def _load_gitignore_patterns(root: Path) -> list[str]:
    gitignore = root / '.gitignore'
    if not gitignore.is_file():
        return []
    patterns: list[str] = []
    for raw in gitignore.read_text(encoding='utf-8', errors='replace').splitlines():
        line = raw.strip()
        if not line or line.startswith(('#', '!')):
            continue
        patterns.append(line.lstrip('/'))
    return patterns


def _load_gitignore_negations(root: Path) -> list[str]:
    gitignore = root / '.gitignore'
    if not gitignore.is_file():
        return []
    negations: list[str] = []
    for raw in gitignore.read_text(encoding='utf-8', errors='replace').splitlines():
        line = raw.strip()
        if not line.startswith('!'):
            continue
        cleaned = line[1:].strip().lstrip('/').rstrip('/')
        if cleaned:
            negations.append(cleaned)
    return negations


def _is_ignored_by_gitignore(rel_posix: str, name: str, patterns: list[str]) -> bool:
    for pat in patterns:
        cleaned = pat.rstrip('/')
        if fnmatch.fnmatch(rel_posix, cleaned) or fnmatch.fnmatch(name, cleaned):
            return True
        if fnmatch.fnmatch(rel_posix, f'*/{cleaned}'):
            return True
    return False


def _is_dir_prunable_by_gitignore(
    rel_dir_posix: str,
    dir_name: str,
    patterns: list[str],
    negations: list[str],
    tracked_dir_prefixes: set[str],
) -> bool:
    if not patterns:
        return False
    if rel_dir_posix in tracked_dir_prefixes:
        return False
    if not _is_ignored_by_gitignore(rel_dir_posix, dir_name, patterns):
        return False
    prefix = f'{rel_dir_posix}/'
    for neg in negations:
        if neg == rel_dir_posix or neg.startswith(prefix) or rel_dir_posix.startswith(f'{neg}/'):
            return False
    return True


def _get_git_tracked_files(root: Path) -> set[str]:
    if not (root / '.git').exists():
        return set()
    try:
        proc = subprocess.run(
            ['git', 'ls-files'],
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return set()
    if proc.returncode != 0:
        return set()
    return {line.strip().replace('\\', '/') for line in proc.stdout.splitlines() if line.strip()}



def _resolve_git_root(root: Path) -> Path | None:
    start = (root.parent if root.is_file() else root).resolve()
    try:
        proc = subprocess.run(
            ['git', 'rev-parse', '--show-toplevel'],
            cwd=str(start),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return Path(proc.stdout.strip()).resolve()
    except (OSError, subprocess.SubprocessError):
        pass
    for candidate in (start, *start.parents):
        if (candidate / '.git').exists():
            return candidate
    return None


def _get_git_changed_files(git_root: Path, diff_base: str | None = None) -> set[Path]:
    if not (git_root / '.git').exists():
        raise RuntimeError(f'Not a git repository: {git_root}')
    base_spec = (diff_base or '').strip()
    if base_spec:
        if base_spec.startswith('-'):
            raise ValueError(f'Invalid --base git ref: {base_spec}')
        try:
            proc = subprocess.run(
                ['git', 'diff', '--name-only', '-z', '--diff-filter=ACMR', base_spec, '--'],
                cwd=str(git_root),
                capture_output=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f'git diff failed for base {base_spec}: {exc}') from exc
        if proc.returncode != 0:
            err = proc.stderr.decode('utf-8', errors='replace').strip()
            raise RuntimeError(f'git diff failed for base {base_spec}: {err or proc.returncode}')
        changed: set[Path] = set()
        for raw in proc.stdout.split(b'\0'):
            if not raw:
                continue
            rel = raw.decode('utf-8', errors='replace')
            candidate = (git_root / rel).resolve()
            if candidate.is_file():
                changed.add(candidate)
        if '..' not in base_spec:
            try:
                untracked = subprocess.run(
                    ['git', 'ls-files', '--others', '--exclude-standard', '-z'],
                    cwd=str(git_root),
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                untracked = None
            if untracked is not None and untracked.returncode == 0:
                for raw in untracked.stdout.split(b'\0'):
                    if not raw:
                        continue
                    rel = raw.decode('utf-8', errors='replace')
                    candidate = (git_root / rel).resolve()
                    if candidate.is_file():
                        changed.add(candidate)
        return changed
    try:
        proc = subprocess.run(
            ['git', 'status', '--porcelain', '-z', '--untracked-files=all'],
            cwd=str(git_root),
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f'git status failed: {exc}') from exc
    if proc.returncode != 0:
        err = proc.stderr.decode('utf-8', errors='replace').strip()
        raise RuntimeError(f'git status failed: {err or proc.returncode}')
    changed = set()
    entries = proc.stdout.split(b'\0')
    idx = 0
    while idx < len(entries):
        raw = entries[idx]
        idx += 1
        if len(raw) < 4:
            continue
        status = raw[:2].decode('utf-8', errors='replace')
        rel = raw[3:].decode('utf-8', errors='replace')
        if status[0] in {'R', 'C'} and idx < len(entries):
            idx += 1
        if 'D' in status:
            continue
        candidate = (git_root / rel).resolve()
        if candidate.is_file():
            changed.add(candidate)
    return changed


def resolve_guard_root(root: Path) -> Path:
    start = (root.parent if root.is_file() else root).resolve()
    for candidate in (start, *start.parents):
        if (candidate / '.git').exists():
            return candidate
    return start


