from __future__ import annotations

import re
from pathlib import Path

from .git_scope import _is_ignored_by_gitignore
from .models import Finding, _line_for_offset
from .text_mask import strip_hash_comments_keep_lines

ENV_TEMPLATE_SUFFIXES = ('.example', '.sample', '.template', '.dist')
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
PLACEHOLDER_RE = re.compile(r'(?:your[-_]|example|placeholder|redacted|xxxx|dummy|changeme)', re.IGNORECASE)
VITE_DEFINE_SECRET_RE = re.compile(
    r'process\.env\.[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD)[A-Z0-9_]*'
)

DOCKER_COPY_DOT_RE = re.compile(r'^\s*(?:COPY|ADD)\s+(?:--[^\s]+\s+)*\.(?:/|\s)', re.IGNORECASE | re.MULTILINE)
LOCALHOST_URL_RE = re.compile(r'https?://(?:localhost|127\.0\.0\.1)(?::\d+)?\b', re.IGNORECASE)
SOURCEMAP_TRUE_RE = re.compile(r'\bsourcemap\s*:\s*true\b')
NEXT_SOURCEMAP_TRUE_RE = re.compile(r'\bproductionBrowserSourceMaps\s*:\s*true\b')


GHA_PERMISSIONS_RE = re.compile(r'^\s*permissions\s*:', re.MULTILINE)
GHA_WRITE_ALL_RE = re.compile(r'^\s*permissions\s*:\s*write-all\b', re.MULTILINE)
GHA_JOBS_RE = re.compile(r'^\s*jobs\s*:', re.MULTILINE)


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


def _check_gha_workflow(rel_posix: str, text: str) -> list[Finding]:
    text = strip_hash_comments_keep_lines(text)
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

