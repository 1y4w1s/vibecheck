from __future__ import annotations

import ast
import os
import re
from pathlib import Path

from .checks_config import (
    DEPLOY_CONFIG_NAMES,
    VITE_DEFINE_SECRET_RE,
    _check_credential_file,
    _check_deploy_file,
    _check_env_file,
    _check_gha_workflow,
    _check_strict_local_settings,
    _is_dockerfile,
    _is_env_file,
    _is_env_template,
    _is_sensitive_credential_file,
)
from .checks_sql import _check_sql_file
from .git_scope import (
    _get_git_changed_files,
    _get_git_tracked_files,
    _is_dir_prunable_by_gitignore,
    _load_gitignore_negations,
    _load_gitignore_patterns,
    _resolve_git_root,
)
from .git_scope import (
    resolve_guard_root as resolve_guard_root,
)
from .guards import detect_project_guards as detect_project_guards
from .models import (
    Finding as Finding,
)
from .models import (
    ScanReport as ScanReport,
)
from .models import _line_for_offset
from .text_mask import strip_c_comments_keep_lines

SKIP_DIRS = {
    '.git',
    'node_modules',
    '.next',
    'dist',
    'build',
    '.venv',
    'venv',
    '__pycache__',
    '.pytest_cache',
    '.mypy_cache',
    '.ruff_cache',
    'coverage',
    'vendor',
    'target',
    '.output',
    '.nuxt',
    '.svelte-kit',
    '.turbo',
    '.cache',
}


def _is_skipped_dir(name: str) -> bool:
    return (
        name in SKIP_DIRS
        or name == 'site-packages'
        or name.startswith(('.venv-', '.venv_', 'venv-', 'venv_', 'dist-'))
    )


TEST_DIRS = {'tests', 'test', '__tests__'}

CLIENT_CODE_EXTS = {'.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.vue', '.svelte'}
JS_ERROR_EXTS = {'.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'}
SQL_EXTS = {'.sql'}

HARDCODED_SECRET_RES = (
    re.compile(r'["\'](sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,})["\']'),
    re.compile(r'["\'](sk_live_[A-Za-z0-9]{16,})["\']'),
    re.compile(r'["\'](gh[po]_[A-Za-z0-9]{20,})["\']'),
    re.compile(r'["\'](AIza[0-9A-Za-z_-]{20,})["\']'),
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
)
HARDCODED_PREFIX_HINTS = ('sk-', 'sk_live_', 'ghp_', 'gho_', 'AIza', 'PRIVATE KEY-----')
PLACEHOLDER_RE = re.compile(r'(?:your[-_]|example|placeholder|redacted|xxxx|dummy|changeme)', re.IGNORECASE)

JS_RESPONSE_STACK_RE = re.compile(
    r'(?:res(?:\.status\([^)]*\))?\.(?:json|send)|(?:Next)?Response\.json|reply\.send|c\.json)\s*\([^;]*\b(?:err|error|e|exc)\.stack\b',
    re.DOTALL,
)
PY_RESPONSE_TRACEBACK_RE = re.compile(
    r'(?:JSONResponse|HTTPException|jsonify)\s*\([^)]*\btraceback\.format_(?:exc|exception)\s*\(',
    re.DOTALL,
)

LOCALHOST_URL_RE = re.compile(r'https?://(?:localhost|127\.0\.0\.1)(?::\d+)?\b', re.IGNORECASE)


def _check_client_code(rel_posix: str, name: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if any(hint in text for hint in HARDCODED_PREFIX_HINTS):
        for idx, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(('//', '#', '*', '/*')):
                continue
            for regex in HARDCODED_SECRET_RES:
                match = regex.search(line)
                if not match:
                    continue
                if PLACEHOLDER_RE.search(match.group(0)):
                    continue
                findings.append(
                    Finding(
                        rule_id='VC_CLIENT_SECRET_EXPOSURE',
                        severity='critical',
                        file=rel_posix,
                        line=idx,
                        summary='Hardcoded API key or private key detected in client-facing source code.',
                        fix_prompt=(
                            f'Remove the hardcoded credential at {rel_posix}:{idx}, rotate the key if already pushed, '
                            'and move the call behind a server-side environment variable.'
                        ),
                    )
                )
                break

    if name.startswith('vite.config.') and 'define' in text and 'process.env.' in text:
        for idx, line in enumerate(text.splitlines(), start=1):
            if VITE_DEFINE_SECRET_RE.search(line):
                findings.append(
                    Finding(
                        rule_id='VC_CLIENT_SECRET_EXPOSURE',
                        severity='critical',
                        file=rel_posix,
                        line=idx,
                        summary='Vite define() injects a server secret env var directly into the client bundle.',
                        fix_prompt=(
                            f'Remove the server secret from define() at {rel_posix}:{idx} '
                            'and proxy those calls through a backend API endpoint.'
                        ),
                    )
                )

    return findings


def _check_error_leak(rel_posix: str, suffix: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if suffix in JS_ERROR_EXTS and '.stack' in text:
        for match in JS_RESPONSE_STACK_RE.finditer(text):
            line = _line_for_offset(text, match.start())
            findings.append(
                Finding(
                    rule_id='VC_ERROR_LEAK',
                    severity='high',
                    file=rel_posix,
                    line=line,
                    summary='API error handler returns raw error.stack to the client, exposing internal file paths and implementation.',
                    fix_prompt=(
                        f'Log the stack trace server-side at {rel_posix}:{line} and return a safe generic error '
                        'message and request ID to the HTTP response.'
                    ),
                )
            )
    elif suffix == '.py' and 'traceback' in text:
        for match in PY_RESPONSE_TRACEBACK_RE.finditer(text):
            line = _line_for_offset(text, match.start())
            findings.append(
                Finding(
                    rule_id='VC_ERROR_LEAK',
                    severity='high',
                    file=rel_posix,
                    line=line,
                    summary='Python HTTP response returns traceback.format_exc()/format_exception(), leaking server internals.',
                    fix_prompt=(
                        f'Log the traceback with logger.exception() at {rel_posix}:{line} and return a safe '
                        'generic error detail to the client.'
                    ),
                )
            )
    return findings


JS_CORS_WILDCARD_RE = re.compile(
    r'\bcors\s*\(\s*\{[^}]{0,400}(?:origin\s*:\s*["\']\*["\'][^}]{0,300}credentials\s*:\s*true'
    r'|credentials\s*:\s*true[^}]{0,300}origin\s*:\s*["\']\*["\'])',
    re.DOTALL,
)
_SAFE_YAML_LOADERS = frozenset({'SafeLoader', 'CSafeLoader', 'BaseLoader', 'CBaseLoader'})



def _py_expr_contains_star(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant) and node.value == '*':
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return any(isinstance(el, ast.Constant) and el.value == '*' for el in node.elts)
    return False


def _check_python_redlines(rel_posix: str, text: str) -> list[Finding]:
    has_yaml = 'yaml' in text and 'load' in text
    has_cors = 'allow_credentials' in text and '*' in text
    if not (has_yaml or has_cors):
        return []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return []
    findings: list[Finding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if has_yaml and isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == 'yaml':
            if func.attr == 'unsafe_load':
                findings.append(
                    Finding(
                        rule_id='VC_UNSAFE_YAML_LOAD',
                        severity='critical',
                        file=rel_posix,
                        line=node.lineno,
                        summary=f'yaml.unsafe_load() in {rel_posix}:{node.lineno} allows arbitrary Python object execution.',
                        fix_prompt=f'Replace yaml.unsafe_load() at {rel_posix}:{node.lineno} with yaml.safe_load().',
                    )
                )
            elif func.attr == 'load':
                safe_loader = False
                for kw in node.keywords:
                    if kw.arg == 'Loader':
                        if isinstance(kw.value, ast.Name) and kw.value.id in _SAFE_YAML_LOADERS:
                            safe_loader = True
                        elif isinstance(kw.value, ast.Attribute) and kw.value.attr in _SAFE_YAML_LOADERS:
                            safe_loader = True
                if not safe_loader:
                    findings.append(
                        Finding(
                            rule_id='VC_UNSAFE_YAML_LOAD',
                            severity='critical',
                            file=rel_posix,
                            line=node.lineno,
                            summary=f'yaml.load() without SafeLoader in {rel_posix}:{node.lineno} allows arbitrary code execution.',
                            fix_prompt=f'Use yaml.safe_load() or pass Loader=yaml.SafeLoader at {rel_posix}:{node.lineno}.',
                        )
                    )
        if has_cors:
            is_cors_call = False
            if isinstance(func, ast.Name) and func.id in {'CORSMiddleware', 'CORS'}:
                is_cors_call = True
            elif isinstance(func, ast.Attribute) and func.attr == 'add_middleware':
                if node.args and (
                    (isinstance(node.args[0], ast.Name) and node.args[0].id == 'CORSMiddleware')
                    or (isinstance(node.args[0], ast.Attribute) and node.args[0].attr == 'CORSMiddleware')
                ):
                    is_cors_call = True
            if is_cors_call:
                creds_true = False
                star_origin = False
                for kw in node.keywords:
                    if kw.arg == 'allow_credentials' and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        creds_true = True
                    elif kw.arg == 'allow_origins' and _py_expr_contains_star(kw.value):
                        star_origin = True
                if creds_true and star_origin:
                    findings.append(
                        Finding(
                            rule_id='VC_WILDCARD_CORS_CREDENTIALS',
                            severity='high',
                            file=rel_posix,
                            line=node.lineno,
                            summary=f'Wildcard CORS allow_origins=["*"] combined with allow_credentials=True in {rel_posix}:{node.lineno}.',
                            fix_prompt=f'Replace wildcard "*" in allow_origins at {rel_posix}:{node.lineno} with explicit trusted origins.',
                        )
                    )
    return findings


def _check_js_cors_wildcard(rel_posix: str, text: str) -> list[Finding]:
    if 'cors(' not in text or 'credentials' not in text or '*' not in text:
        return []
    code = strip_c_comments_keep_lines(text)
    m = JS_CORS_WILDCARD_RE.search(code)
    if not m:
        return []
    line = _line_for_offset(code, m.start())
    return [
        Finding(
            rule_id='VC_WILDCARD_CORS_CREDENTIALS',
            severity='high',
            file=rel_posix,
            line=line,
            summary=f'Wildcard CORS origin "*" combined with credentials: true in {rel_posix}:{line}.',
            fix_prompt=f'Replace origin: "*" at {rel_posix}:{line} with an explicit allowlist of trusted origins.',
        )
    ]


def _scan_single_file(
    file_path: Path,
    root: Path,
    gitignore_patterns: list[str],
    tracked_files: set[str],
) -> tuple[bool, list[Finding]]:
    name = file_path.name
    suffix = file_path.suffix.lower()
    rel_posix = file_path.relative_to(root).as_posix()
    is_env = _is_env_file(name) and not _is_env_template(name)
    is_cred = _is_sensitive_credential_file(name) and not _is_env_template(name)
    is_client = suffix in CLIENT_CODE_EXTS
    is_sql = suffix in SQL_EXTS
    is_err_src = suffix in JS_ERROR_EXTS or suffix == '.py'
    is_deploy = name in DEPLOY_CONFIG_NAMES or _is_dockerfile(name)
    is_gha = rel_posix.startswith('.github/workflows/') and suffix in {'.yml', '.yaml'}

    if not (is_env or is_cred or is_client or is_sql or is_err_src or is_deploy or is_gha):
        return False, []

    findings: list[Finding] = []
    if is_cred:
        findings.extend(_check_credential_file(rel_posix, name, gitignore_patterns, tracked_files))

    if not (is_env or is_client or is_sql or is_err_src or is_deploy or is_gha):
        return True, findings

    try:
        text = file_path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return bool(is_cred), findings

    if is_env:
        findings.extend(_check_env_file(rel_posix, name, text, gitignore_patterns, tracked_files))
    if is_client:
        findings.extend(_check_client_code(rel_posix, name, text))
    if is_sql:
        findings.extend(_check_sql_file(rel_posix, text))
    if is_err_src:
        findings.extend(_check_error_leak(rel_posix, suffix, text))
        if suffix == '.py':
            findings.extend(_check_python_redlines(rel_posix, text))
        else:
            findings.extend(_check_js_cors_wildcard(rel_posix, text))
    if is_deploy:
        findings.extend(_check_deploy_file(rel_posix, name, text, file_path, root))
    if is_gha:
        findings.extend(_check_gha_workflow(rel_posix, text))

    return True, findings


def scan_project(
    target: Path,
    *,
    include_tests: bool = False,
    profile: str = 'fast',
    changed_only: bool = False,
    diff_base: str | None = None,
) -> ScanReport:
    if profile not in {'fast', 'strict'}:
        raise ValueError(f'Unsupported profile: {profile}')
    if not target.exists():
        raise FileNotFoundError(f'Target not found: {target}')

    root = target.parent if target.is_file() else target
    gitignore_patterns = _load_gitignore_patterns(root)
    tracked_files = _get_git_tracked_files(root)
    project_guards = detect_project_guards(root)
    findings: list[Finding] = []
    scanned_files = 0

    if target.is_file():
        counted, file_findings = _scan_single_file(target, root, gitignore_patterns, tracked_files)
        return ScanReport(
            target=target.as_posix(),
            scanned_files=1 if counted else 0,
            findings=file_findings,
            profile=profile,
            project_guards=project_guards,
        )

    if diff_base is not None and not diff_base.strip():
        raise ValueError('--base cannot be empty')
    use_git_scope = changed_only or bool(diff_base and diff_base.strip())
    if use_git_scope:
        git_root = _resolve_git_root(root)
        if git_root is None:
            raise RuntimeError(f'Not a git repository: {root}')
        changed_files: set[Path] | None = _get_git_changed_files(git_root, diff_base=diff_base)
    else:
        changed_files = None
    if changed_files is not None:
        resolved_root = root.resolve()
        for candidate in sorted(changed_files):
            try:
                rel_parts = candidate.relative_to(resolved_root).parts
            except ValueError:
                continue
            if any(_is_skipped_dir(part) or (not include_tests and part in TEST_DIRS) for part in rel_parts[:-1]):
                continue
            counted, file_findings = _scan_single_file(
                candidate,
                resolved_root,
                gitignore_patterns,
                tracked_files,
            )
            if counted:
                scanned_files += 1
                findings.extend(file_findings)
    else:
        gitignore_negations = _load_gitignore_negations(root)
        tracked_dir_prefixes: set[str] = set()
        for tf in tracked_files:
            parts = tf.split('/')
            for idx in range(1, len(parts)):
                tracked_dir_prefixes.add('/'.join(parts[:idx]))
        for dirpath, dirnames, filenames in os.walk(root):
            current_dir = Path(dirpath)
            rel_dir = '' if current_dir == root else current_dir.relative_to(root).as_posix()
            kept_dirs: list[str] = []
            for d in dirnames:
                if (
                    _is_skipped_dir(d)
                    or (not include_tests and d in TEST_DIRS)
                    or (current_dir / d / 'pyvenv.cfg').is_file()
                ):
                    continue
                child_rel = f'{rel_dir}/{d}' if rel_dir else d
                if _is_dir_prunable_by_gitignore(
                    child_rel,
                    d,
                    gitignore_patterns,
                    gitignore_negations,
                    tracked_dir_prefixes,
                ):
                    continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for filename in sorted(filenames):
                counted, file_findings = _scan_single_file(
                    current_dir / filename,
                    root,
                    gitignore_patterns,
                    tracked_files,
                )
                if counted:
                    scanned_files += 1
                    findings.extend(file_findings)

    if profile == 'strict':
        findings.extend(_check_strict_local_settings(root, gitignore_patterns, tracked_files))

    return ScanReport(
        target=root.as_posix(),
        scanned_files=scanned_files,
        findings=findings,
        profile=profile,
        project_guards=project_guards,
    )
