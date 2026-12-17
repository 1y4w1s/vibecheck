from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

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

ENV_TEMPLATE_SUFFIXES = ('.example', '.sample', '.template', '.dist')
CLIENT_CODE_EXTS = {'.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.vue', '.svelte'}
JS_ERROR_EXTS = {'.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'}
SQL_EXTS = {'.sql'}
DEPLOY_CONFIG_NAMES = {
    'vite.config.ts',
    'vite.config.js',
    'vite.config.mjs',
    'next.config.js',
    'next.config.mjs',
    'next.config.ts',
    'nuxt.config.ts',
    'nuxt.config.js',
    'vercel.json',
    'wrangler.toml',
}

CLIENT_ENV_VAR_RE = re.compile(
    r'^(?:export\s+)?((?:NEXT_PUBLIC|VITE|PUBLIC|REACT_APP)_[A-Z0-9_]+)\s*=\s*(.+?)\s*$'
)
SENSITIVE_ENV_NAME_RE = re.compile(
    r'(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|ACCESS_TOKEN|AUTH_TOKEN|DATABASE_URL)'
)
HARDCODED_SECRET_RES = (
    re.compile(r'["\'](sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,})["\']'),
    re.compile(r'["\'](sk_live_[A-Za-z0-9]{16,})["\']'),
    re.compile(r'["\'](gh[po]_[A-Za-z0-9]{20,})["\']'),
    re.compile(r'["\'](AIza[0-9A-Za-z_-]{20,})["\']'),
    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----'),
)
HARDCODED_PREFIX_HINTS = ('sk-', 'sk_live_', 'ghp_', 'gho_', 'AIza', 'PRIVATE KEY-----')
PLACEHOLDER_RE = re.compile(r'(?:your[-_]|example|placeholder|redacted|xxxx|dummy|changeme)', re.IGNORECASE)
VITE_DEFINE_SECRET_RE = re.compile(
    r'process\.env\.[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD)[A-Z0-9_]*'
)

RLS_CONTEXT_RE = re.compile(
    r'(?:ENABLE\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY|auth\.uid\s*\(|auth\.role\s*\()',
    re.IGNORECASE,
)
CREATE_TABLE_RE = re.compile(
    r'CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[a-zA-Z_][\w]*\.)?([a-zA-Z_][\w]*)\s*\((.*?)\)\s*;',
    re.IGNORECASE | re.DOTALL,
)
PII_COL_RE = re.compile(
    r'\b(?:email|phone|password|token|secret|ssn|api_key|address)\b',
    re.IGNORECASE,
)
ENABLE_RLS_RE = re.compile(
    r'ALTER\s+TABLE\s+(?:[a-zA-Z_][\w]*\.)?([a-zA-Z_][\w]*)\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY',
    re.IGNORECASE,
)
POLICY_USING_TRUE_RE = re.compile(
    r'CREATE\s+POLICY\b[^;]*?USING\s*\(\s*true\s*\)',
    re.IGNORECASE | re.DOTALL,
)
CREATE_VIEW_RE = re.compile(
    r'CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+(?:[a-zA-Z_][\w]*\.)?([a-zA-Z_][\w]*)\b(.*?)\bAS\b',
    re.IGNORECASE | re.DOTALL,
)
SECURITY_INVOKER_RE = re.compile(r'security_invoker\s*=\s*(?:true|on|1)\b', re.IGNORECASE)

TENANT_SCOPE_COLS = {
    'user_id',
    'tenant_id',
    'org_id',
    'organization_id',
    'account_id',
    'workspace_id',
    'team_id',
}
UNIQUE_INDEX_RE = re.compile(
    r'CREATE\s+UNIQUE\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?'
    r'(?:[a-zA-Z_][\w]*\s+)?ON\s+(?:[a-zA-Z_][\w]*\.)?([a-zA-Z_][\w]*)\s*'
    r'(?:USING\s+\w+\s*)?\(([^)]+)\)(.*?);',
    re.IGNORECASE | re.DOTALL,
)
TABLE_UNIQUE_RE = re.compile(
    r'(?:CONSTRAINT\s+[a-zA-Z_][\w]*\s+)?UNIQUE\s*(?:NULLS\s+(?:NOT\s+)?DISTINCT\s*)?\(([^)]+)\)',
    re.IGNORECASE,
)
INLINE_IDEMPOTENCY_UNIQUE_RE = re.compile(
    r'\bidempotency_key\b[^,\n;]*\bUNIQUE\b',
    re.IGNORECASE,
)

JS_RESPONSE_STACK_RE = re.compile(
    r'(?:res(?:\.status\([^)]*\))?\.(?:json|send)|(?:Next)?Response\.json|reply\.send|c\.json)\s*\([^;]*\b(?:err|error|e|exc)\.stack\b',
    re.DOTALL,
)
PY_RESPONSE_TRACEBACK_RE = re.compile(
    r'(?:JSONResponse|HTTPException|jsonify)\s*\([^)]*\btraceback\.format_(?:exc|exception)\s*\(',
    re.DOTALL,
)

DOCKER_COPY_DOT_RE = re.compile(r'^\s*(?:COPY|ADD)\s+(?:--[^\s]+\s+)*\.(?:/|\s)', re.IGNORECASE | re.MULTILINE)
LOCALHOST_URL_RE = re.compile(r'https?://(?:localhost|127\.0\.0\.1)(?::\d+)?\b', re.IGNORECASE)
SOURCEMAP_TRUE_RE = re.compile(r'\bsourcemap\s*:\s*true\b')
NEXT_SOURCEMAP_TRUE_RE = re.compile(r'\bproductionBrowserSourceMaps\s*:\s*true\b')


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    summary: str
    fix_prompt: str


@dataclass
class ScanReport:
    target: str
    scanned_files: int
    findings: list[Finding] = field(default_factory=list)
    profile: str = 'fast'
    project_guards: list[dict[str, str]] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return not self.findings


def _line_for_offset(text: str, offset: int) -> int:
    return text.count('\n', 0, offset) + 1


def _is_env_file(name: str) -> bool:
    return name == '.env' or name.startswith('.env.')


def _is_env_template(name: str) -> bool:
    lower = name.lower()
    return any(lower.endswith(suffix) for suffix in ENV_TEMPLATE_SUFFIXES)


_SENSITIVE_CREDENTIAL_NAMES = frozenset({
    'userlist.txt',
    '.pgpass',
    '.netrc',
    '.htpasswd',
    'id_rsa',
    'id_ed25519',
    'id_ecdsa',
    'id_dsa',
    'credentials.json',
    'service-account.json',
    'service_account.json',
})

_SENSITIVE_CREDENTIAL_SUFFIXES = (
    '.pem',
    '.key',
    '.p12',
    '.pfx',
    '.jks',
    '.keystore',
    '.kdbx',
)


def _is_sensitive_credential_file(name: str) -> bool:
    lower = name.lower()
    if lower in _SENSITIVE_CREDENTIAL_NAMES:
        return True
    if any(lower.endswith(suffix) for suffix in _SENSITIVE_CREDENTIAL_SUFFIXES):
        return True
    if lower.endswith('.json') and ('service-account' in lower or 'service_account' in lower):
        return True
    return False


def _check_credential_file(
    rel_posix: str,
    name: str,
    gitignore_patterns: list[str],
    tracked_files: set[str],
) -> list[Finding]:
    is_tracked = rel_posix in tracked_files
    is_ignored = _is_ignored_by_gitignore(rel_posix, name, gitignore_patterns)
    if not is_tracked and is_ignored:
        return []
    reason = 'already tracked by git' if is_tracked else 'not ignored by .gitignore'
    return [
        Finding(
            rule_id='VC_CREDENTIAL_FILE_NOT_IGNORED',
            severity='high',
            file=rel_posix,
            line=1,
            summary=f'Credential or key file {rel_posix} is {reason} and risks leaking secrets into version control.',
            fix_prompt=(
                f'Add "{rel_posix}" to .gitignore'
                + (f' and run "git rm --cached {rel_posix}"' if is_tracked else '')
                + ' so real credentials or private keys are never committed.'
            ),
        )
    ]


def _is_dockerfile(name: str) -> bool:
    return name == 'Dockerfile' or name.startswith('Dockerfile.')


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


def _check_env_file(
    rel_posix: str,
    name: str,
    text: str,
    gitignore_patterns: list[str],
    tracked_files: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    is_tracked = rel_posix in tracked_files
    is_ignored = _is_ignored_by_gitignore(rel_posix, name, gitignore_patterns)
    if is_tracked or not is_ignored:
        reason = 'already tracked by git' if is_tracked else 'not ignored by .gitignore'
        findings.append(
            Finding(
                rule_id='VC_ENV_NOT_IGNORED',
                severity='high',
                file=rel_posix,
                line=1,
                summary=f'Environment file {rel_posix} is {reason} and risks leaking secrets into version control.',
                fix_prompt=(
                    f'Add "{rel_posix}" (or ".env*") to .gitignore'
                    + (f' and run "git rm --cached {rel_posix}"' if is_tracked else '')
                    + ' so real credentials are never committed.'
                ),
            )
        )

    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        match = CLIENT_ENV_VAR_RE.match(stripped)
        if not match:
            continue
        var_name, var_value = match.group(1), match.group(2).strip().strip('"\'')
        if not var_value or not SENSITIVE_ENV_NAME_RE.search(var_name):
            continue
        findings.append(
            Finding(
                rule_id='VC_CLIENT_SECRET_EXPOSURE',
                severity='critical',
                file=rel_posix,
                line=idx,
                summary=f'Publicly prefixed client env var {var_name} looks like a server-only secret.',
                fix_prompt=(
                    f'Rename {var_name} in {rel_posix}:{idx} to remove the public browser prefix '
                    'and read it only inside server-side routes or functions.'
                ),
            )
        )

    if name.startswith('.env.production'):
        findings.extend(_check_localhost_lines(rel_posix, text))

    return findings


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


def _parse_table_columns(body: str) -> dict[str, bool]:
    cols: dict[str, bool] = {}
    for raw_line in body.splitlines():
        line = raw_line.strip().rstrip(',')
        if not line or line.startswith('--'):
            continue
        upper = line.upper()
        if upper.startswith(('PRIMARY KEY', 'UNIQUE', 'CONSTRAINT', 'FOREIGN KEY', 'CHECK')):
            continue
        col_match = re.match(r'^"?([a-zA-Z_][\w]*)"?\s+[A-Z]+', line, re.IGNORECASE)
        if not col_match:
            continue
        col_name = col_match.group(1).lower()
        is_non_null = bool(re.search(r'\b(?:NOT\s+NULL|PRIMARY\s+KEY)\b', line, re.IGNORECASE))
        cols[col_name] = is_non_null
    return cols


def _normalize_col_list(raw_cols: str) -> list[str]:
    cols: list[str] = []
    for part in raw_cols.split(','):
        token = part.strip().strip('"').split()[0].lower() if part.strip() else ''
        if token:
            cols.append(token)
    return cols


def _check_sql_file(rel_posix: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    has_rls_context = bool(RLS_CONTEXT_RE.search(text))
    rls_enabled_tables = {m.group(1).lower() for m in ENABLE_RLS_RE.finditer(text)}
    table_columns: dict[str, dict[str, bool]] = {}

    for match in CREATE_TABLE_RE.finditer(text):
        table_name = match.group(1)
        body = match.group(2)
        line = _line_for_offset(text, match.start())
        cols = _parse_table_columns(body)
        table_columns[table_name.lower()] = cols

        if has_rls_context and PII_COL_RE.search(body) and table_name.lower() not in rls_enabled_tables:
            findings.append(
                Finding(
                    rule_id='VC_UNSAFE_RLS',
                    severity='high',
                    file=rel_posix,
                    line=line,
                    summary=f'Table "{table_name}" stores sensitive columns in an RLS schema without ENABLE ROW LEVEL SECURITY.',
                    fix_prompt=(
                        f'Add "ALTER TABLE {table_name} ENABLE ROW LEVEL SECURITY;" and explicit per-user policies '
                        f'for "{table_name}" in {rel_posix}:{line}.'
                    ),
                )
            )

        if INLINE_IDEMPOTENCY_UNIQUE_RE.search(body):
            findings.append(
                Finding(
                    rule_id='VC_DB_PROD_TRAP',
                    severity='high',
                    file=rel_posix,
                    line=line,
                    summary=f'Global UNIQUE(idempotency_key) on "{table_name}" collides across different users/tenants.',
                    fix_prompt=(
                        f'Replace inline UNIQUE on idempotency_key in "{table_name}" ({rel_posix}:{line}) '
                        'with a tenant/user-scoped composite key such as UNIQUE (user_id, idempotency_key).'
                    ),
                )
            )

        for u_match in TABLE_UNIQUE_RE.finditer(body):
            u_cols = _normalize_col_list(u_match.group(1))
            u_line = _line_for_offset(text, match.start(2) + u_match.start())
            if 'idempotency_key' in u_cols and not any(c in TENANT_SCOPE_COLS for c in u_cols):
                findings.append(
                    Finding(
                        rule_id='VC_DB_PROD_TRAP',
                        severity='high',
                        file=rel_posix,
                        line=u_line,
                        summary=f'Global UNIQUE({", ".join(u_cols)}) on "{table_name}" is missing tenant/user scope.',
                        fix_prompt=(
                            f'Scope the idempotency unique constraint in "{table_name}" ({rel_posix}:{u_line}) '
                            'by including user_id or tenant_id.'
                        ),
                    )
                )
            elif 'NULLS NOT DISTINCT' not in u_match.group(0).upper():
                nullable = [c for c in u_cols if c in cols and not cols[c]]
                if nullable:
                    findings.append(
                        Finding(
                            rule_id='VC_DB_PROD_TRAP',
                            severity='medium',
                            file=rel_posix,
                            line=u_line,
                            summary=(
                                f'UNIQUE({", ".join(u_cols)}) on "{table_name}" includes nullable column '
                                f'"{nullable[0]}", which allows duplicate NULL rows in Postgres.'
                            ),
                            fix_prompt=(
                                f'Add NULLS NOT DISTINCT or replace with a partial unique index '
                                f'WHERE {nullable[0]} IS NOT NULL in {rel_posix}:{u_line}.'
                            ),
                        )
                    )

    for idx_match in UNIQUE_INDEX_RE.finditer(text):
        table_name = idx_match.group(1).lower()
        u_cols = _normalize_col_list(idx_match.group(2))
        tail = idx_match.group(3).upper()
        u_line = _line_for_offset(text, idx_match.start())
        if 'idempotency_key' in u_cols and not any(c in TENANT_SCOPE_COLS for c in u_cols):
            findings.append(
                Finding(
                    rule_id='VC_DB_PROD_TRAP',
                    severity='high',
                    file=rel_posix,
                    line=u_line,
                    summary=f'Global unique index on "{table_name}" ({", ".join(u_cols)}) is missing tenant/user scope.',
                    fix_prompt=(
                        f'Include user_id or tenant_id in the unique index on "{table_name}" at {rel_posix}:{u_line}.'
                    ),
                )
            )
        elif 'NULLS NOT DISTINCT' not in tail and 'WHERE' not in tail:
            cols = table_columns.get(table_name, {})
            nullable = [c for c in u_cols if c in cols and not cols[c]]
            if nullable:
                findings.append(
                    Finding(
                        rule_id='VC_DB_PROD_TRAP',
                        severity='medium',
                        file=rel_posix,
                        line=u_line,
                        summary=(
                            f'Unique index on "{table_name}" ({", ".join(u_cols)}) includes nullable column '
                            f'"{nullable[0]}" without NULLS NOT DISTINCT or WHERE ... IS NOT NULL.'
                        ),
                        fix_prompt=(
                            f'Add NULLS NOT DISTINCT or a WHERE {nullable[0]} IS NOT NULL clause '
                            f'to the unique index at {rel_posix}:{u_line}.'
                        ),
                    )
                )

    if has_rls_context:
        for p_match in POLICY_USING_TRUE_RE.finditer(text):
            line = _line_for_offset(text, p_match.start())
            findings.append(
                Finding(
                    rule_id='VC_UNSAFE_RLS',
                    severity='critical',
                    file=rel_posix,
                    line=line,
                    summary='RLS policy uses USING (true), allowing any authenticated/anonymous caller to read all rows.',
                    fix_prompt=(
                        f'Replace USING (true) at {rel_posix}:{line} with an ownership or role check '
                        '(e.g. USING (auth.uid() = user_id)).'
                    ),
                )
            )
        for v_match in CREATE_VIEW_RE.finditer(text):
            view_name = v_match.group(1)
            options = v_match.group(2)
            if not SECURITY_INVOKER_RE.search(options):
                line = _line_for_offset(text, v_match.start())
                findings.append(
                    Finding(
                        rule_id='VC_UNSAFE_RLS',
                        severity='high',
                        file=rel_posix,
                        line=line,
                        summary=f'View "{view_name}" in an RLS schema is missing WITH (security_invoker = true) and bypasses caller RLS.',
                        fix_prompt=(
                            f'Add WITH (security_invoker = true) to CREATE VIEW {view_name} at {rel_posix}:{line} '
                            'so the view enforces the querying user\'s RLS policies.'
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


def _check_localhost_lines(rel_posix: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    if 'localhost' not in text.lower() and '127.0.0.1' not in text:
        return findings
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(('#', '//')):
            continue
        if LOCALHOST_URL_RE.search(line):
            findings.append(
                Finding(
                    rule_id='VC_DEPLOY_BLINDSPOT',
                    severity='high',
                    file=rel_posix,
                    line=idx,
                    summary='Hardcoded localhost / 127.0.0.1 URL found in production deployment configuration.',
                    fix_prompt=(
                        f'Replace the hardcoded localhost URL at {rel_posix}:{idx} with an environment variable '
                        'or production service URL.'
                    ),
                )
            )
    return findings


def _check_deploy_file(rel_posix: str, name: str, text: str, file_path: Path, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    if name.startswith(('vite.config.', 'nuxt.config.')) and 'sourcemap' in text:
        for idx, line in enumerate(text.splitlines(), start=1):
            if line.strip().startswith('//'):
                continue
            if SOURCEMAP_TRUE_RE.search(line):
                findings.append(
                    Finding(
                        rule_id='VC_DEPLOY_BLINDSPOT',
                        severity='medium',
                        file=rel_posix,
                        line=idx,
                        summary='Production sourcemap: true exposes original unminified source code in deployed static assets.',
                        fix_prompt=(
                            f'Set sourcemap to false or "hidden" in {rel_posix}:{idx} so source maps are not '
                            'publicly served to end users.'
                        ),
                    )
                )

    if name.startswith('next.config.') and 'productionBrowserSourceMaps' in text:
        for idx, line in enumerate(text.splitlines(), start=1):
            if line.strip().startswith('//'):
                continue
            if NEXT_SOURCEMAP_TRUE_RE.search(line):
                findings.append(
                    Finding(
                        rule_id='VC_DEPLOY_BLINDSPOT',
                        severity='medium',
                        file=rel_posix,
                        line=idx,
                        summary='productionBrowserSourceMaps: true exposes original client source code in production.',
                        fix_prompt=(
                            f'Disable productionBrowserSourceMaps (or remove it) in {rel_posix}:{idx} before deploying.'
                        ),
                    )
                )

    if name in {'vercel.json', 'wrangler.toml'}:
        findings.extend(_check_localhost_lines(rel_posix, text))

    if _is_dockerfile(name):
        match = DOCKER_COPY_DOT_RE.search(text)
        if match:
            line = _line_for_offset(text, match.start())
            dockerignore = file_path.parent / '.dockerignore'
            if not dockerignore.is_file():
                dockerignore = root / '.dockerignore'
            if not dockerignore.is_file():
                findings.append(
                    Finding(
                        rule_id='VC_DEPLOY_BLINDSPOT',
                        severity='high',
                        file=rel_posix,
                        line=line,
                        summary='Dockerfile copies the entire workspace (COPY/ADD .) without a .dockerignore, risking .env and .git leaks into the image.',
                        fix_prompt=(
                            f'Create a .dockerignore alongside {rel_posix} that excludes at least .env*, .git, and node_modules/.venv.'
                        ),
                    )
                )
            else:
                ignore_lines = {
                    raw.strip().lstrip('/').rstrip('/')
                    for raw in dockerignore.read_text(encoding='utf-8', errors='replace').splitlines()
                    if raw.strip() and not raw.strip().startswith('#')
                }
                has_env = any(p == '.env' or p.startswith('.env') for p in ignore_lines)
                has_git = '.git' in ignore_lines
                if not (has_env and has_git):
                    missing = [item for item, ok in (('.env', has_env), ('.git', has_git)) if not ok]
                    findings.append(
                        Finding(
                            rule_id='VC_DEPLOY_BLINDSPOT',
                            severity='high',
                            file=rel_posix,
                            line=line,
                            summary=f'Dockerfile copies workspace (COPY/ADD .), but .dockerignore is missing {", ".join(missing)}.',
                            fix_prompt=(
                                f'Add {", ".join(missing)} to .dockerignore so {rel_posix}:{line} does not bake secrets or git history into the image.'
                            ),
                        )
                    )

    return findings


GHA_PERMISSIONS_RE = re.compile(r'^\s*permissions\s*:', re.MULTILINE)
GHA_WRITE_ALL_RE = re.compile(r'^\s*permissions\s*:\s*write-all\b', re.MULTILINE)
GHA_JOBS_RE = re.compile(r'^\s*jobs\s*:', re.MULTILINE)
JS_CORS_WILDCARD_RE = re.compile(
    r'\bcors\s*\(\s*\{[^}]{0,400}(?:origin\s*:\s*["\']\*["\'][^}]{0,300}credentials\s*:\s*true'
    r'|credentials\s*:\s*true[^}]{0,300}origin\s*:\s*["\']\*["\'])',
    re.DOTALL,
)
_SAFE_YAML_LOADERS = frozenset({'SafeLoader', 'CSafeLoader', 'BaseLoader', 'CBaseLoader'})


def _check_gha_workflow(rel_posix: str, text: str) -> list[Finding]:
    if not GHA_JOBS_RE.search(text):
        return []
    m_wa = GHA_WRITE_ALL_RE.search(text)
    if m_wa:
        return [
            Finding(
                rule_id='VC_GHA_BROAD_PERMISSIONS',
                severity='high',
                file=rel_posix,
                line=_line_for_offset(text, m_wa.start()),
                summary=f'GitHub Actions workflow {rel_posix} grants overly broad "permissions: write-all".',
                fix_prompt=f'Replace "permissions: write-all" in {rel_posix} with minimal permissions (e.g. "permissions:\\n  contents: read").',
            )
        ]
    if not GHA_PERMISSIONS_RE.search(text):
        m_jobs = GHA_JOBS_RE.search(text)
        line = _line_for_offset(text, m_jobs.start()) if m_jobs else 1
        return [
            Finding(
                rule_id='VC_GHA_BROAD_PERMISSIONS',
                severity='high',
                file=rel_posix,
                line=line,
                summary=f'GitHub Actions workflow {rel_posix} is missing explicit minimal permissions.',
                fix_prompt=f'Add top-level "permissions:\\n  contents: read" to {rel_posix} to follow least privilege for GITHUB_TOKEN.',
            )
        ]
    return []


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
    m = JS_CORS_WILDCARD_RE.search(text)
    if not m:
        return []
    line = _line_for_offset(text, m.start())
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


_NODE_GUARD_SCRIPTS = ('build', 'typecheck', 'check', 'lint', 'test', 'test:unit', 'test:e2e', 'verify')
_NODE_MANIFEST_PATHS = ('package.json', 'desktop/package.json', 'frontend/package.json', 'web/package.json')
_POLICY_FILES = ('AGENTS.md', 'CLAUDE.md')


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


def _check_strict_local_settings(
    root: Path,
    gitignore_patterns: list[str],
    tracked_files: set[str],
) -> list[Finding]:
    local_settings = root / '.claude' / 'settings.local.json'
    if not local_settings.is_file():
        return []
    rel_posix = '.claude/settings.local.json'
    is_tracked = rel_posix in tracked_files
    is_ignored = _is_ignored_by_gitignore(rel_posix, 'settings.local.json', gitignore_patterns) or _is_ignored_by_gitignore('.claude', '.claude', gitignore_patterns)
    if not is_tracked and is_ignored:
        return []
    reason = 'already tracked by git' if is_tracked else 'not ignored by .gitignore'
    return [
        Finding(
            rule_id='VC_ENV_NOT_IGNORED',
            severity='high',
            file=rel_posix,
            line=1,
            summary=f'Local agent settings {rel_posix} is {reason} and may leak machine-local hooks or permissions.',
            fix_prompt=(
                f'Add "{rel_posix}" to .gitignore'
                + (f' and run "git rm --cached {rel_posix}"' if is_tracked else '')
                + ' so local Claude settings are never committed.'
            ),
        )
    ]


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
