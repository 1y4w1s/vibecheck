from __future__ import annotations

import re

from .models import Finding, _line_for_offset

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

