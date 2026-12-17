from __future__ import annotations

from pathlib import Path

from vibecheck import checks, report


def test_env_not_ignored_tp_and_tn(tmp_path: Path) -> None:
    (tmp_path / '.env').write_text('DATABASE_URL=postgres://localhost/app\n', encoding='utf-8')
    (tmp_path / '.env.example').write_text('DATABASE_URL=\n', encoding='utf-8')

    findings_no_gitignore = checks.scan_project(tmp_path).findings
    assert [f.rule_id for f in findings_no_gitignore] == ['VC_ENV_NOT_IGNORED']
    assert findings_no_gitignore[0].file == '.env'

    (tmp_path / '.gitignore').write_text('.env\nnode_modules/\n', encoding='utf-8')
    findings_ignored = checks.scan_project(tmp_path).findings
    assert findings_ignored == []


def test_env_example_only_is_not_flagged(tmp_path: Path) -> None:
    (tmp_path / '.env.example').write_text('API_KEY=[redacted]', encoding='utf-8')
    (tmp_path / '.env.sample').write_text('API_KEY=[redacted]', encoding='utf-8')
    (tmp_path / '.env.template').write_text('API_KEY=[redacted]', encoding='utf-8')

    result = checks.scan_project(tmp_path)
    assert result.findings == []


def test_client_secret_exposure_tp_and_tn(tmp_path: Path) -> None:
    (tmp_path / '.gitignore').write_text('.env*\n', encoding='utf-8')
    (tmp_path / '.env.local').write_text(
        '\n'.join(
            [
                'NEXT_PUBLIC_SUPABASE_ANON_KEY=public-anon-value',
                'VITE_FIREBASE_API_KEY=public-firebase-value',
                'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_test_12345',
                'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY=secret-role-value',
                'VITE_ADMIN_SECRET=secret-admin-value',
            ]
        )
        + '\n',
        encoding='utf-8',
    )
    src = tmp_path / 'src'
    src.mkdir()
    (src / 'client.ts').write_text(
        '\n'.join(
            [
                'const placeholder = "sk-your-api-key-here";',
                'const liveOpenAi = "sk-proj-1234567890abcdef1234567890";',
                'const ghToken = "ghp_1234567890abcdefghijklmnopqr";',
            ]
        )
        + '\n',
        encoding='utf-8',
    )
    (tmp_path / 'vite.config.ts').write_text(
        'export default { define: { "process.env.OPENAI_SECRET": JSON.stringify(env.OPENAI_SECRET) } };\n',
        encoding='utf-8',
    )

    findings = checks.scan_project(tmp_path).findings
    assert all(f.rule_id == 'VC_CLIENT_SECRET_EXPOSURE' for f in findings)
    flagged_lines = {(f.file, f.line) for f in findings}
    assert ('.env.local', 4) in flagged_lines
    assert ('.env.local', 5) in flagged_lines
    assert ('src/client.ts', 2) in flagged_lines
    assert ('src/client.ts', 3) in flagged_lines
    assert ('vite.config.ts', 1) in flagged_lines
    assert ('.env.local', 1) not in flagged_lines
    assert ('.env.local', 2) not in flagged_lines
    assert ('.env.local', 3) not in flagged_lines
    assert ('src/client.ts', 1) not in flagged_lines


def test_unsafe_rls_tp_and_tn(tmp_path: Path) -> None:
    migrations = tmp_path / 'supabase' / 'migrations'
    migrations.mkdir(parents=True)
    (migrations / '001_init.sql').write_text(
        '\n'.join(
            [
                'CREATE TABLE safe_users (id uuid PRIMARY KEY, email text);',
                'ALTER TABLE safe_users ENABLE ROW LEVEL SECURITY;',
                'CREATE POLICY "own_row" ON safe_users FOR SELECT USING (auth.uid() = id);',
                'CREATE VIEW safe_view WITH (security_invoker = true) AS SELECT id, email FROM safe_users;',
                '',
                'CREATE TABLE exposed_profiles (id uuid PRIMARY KEY, email text, phone text);',
                'CREATE POLICY "open_all" ON safe_users FOR ALL USING (true);',
                'CREATE VIEW exposed_view AS SELECT id, email FROM safe_users;',
            ]
        )
        + '\n',
        encoding='utf-8',
    )

    findings = checks.scan_project(tmp_path).findings
    assert len(findings) == 3
    assert all(f.rule_id == 'VC_UNSAFE_RLS' for f in findings)
    assert {f.line for f in findings} == {6, 7, 8}


def test_non_rls_sql_is_not_flagged_for_rls(tmp_path: Path) -> None:
    (tmp_path / 'schema.sql').write_text(
        'CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);\nCREATE VIEW user_emails AS SELECT id, email FROM users;\n',
        encoding='utf-8',
    )

    result = checks.scan_project(tmp_path)
    assert result.findings == []


def test_db_prod_trap_tp_and_tn(tmp_path: Path) -> None:
    (tmp_path / '002_orders.sql').write_text(
        '\n'.join(
            [
                'CREATE TABLE safe_orders (',
                '  id uuid PRIMARY KEY,',
                '  user_id uuid NOT NULL,',
                '  idempotency_key text NOT NULL,',
                '  source_command_id text,',
                '  UNIQUE (user_id, idempotency_key)',
                ');',
                'CREATE UNIQUE INDEX idx_safe_cmd ON safe_orders (user_id, source_command_id) WHERE source_command_id IS NOT NULL;',
                'CREATE UNIQUE INDEX idx_safe_nulls ON safe_orders (user_id, source_command_id) NULLS NOT DISTINCT;',
                '',
                'CREATE TABLE bad_orders (',
                '  id uuid PRIMARY KEY,',
                '  user_id uuid NOT NULL,',
                '  idempotency_key text UNIQUE,',
                '  source_command_id text,',
                '  UNIQUE (user_id, source_command_id)',
                ');',
                'CREATE UNIQUE INDEX idx_bad_idem ON bad_orders (idempotency_key);',
            ]
        )
        + '\n',
        encoding='utf-8',
    )

    findings = checks.scan_project(tmp_path).findings
    assert len(findings) == 3
    assert all(f.rule_id == 'VC_DB_PROD_TRAP' for f in findings)
    assert {f.line for f in findings} == {11, 16, 18}


def test_error_leak_tp_and_tn(tmp_path: Path) -> None:
    (tmp_path / 'api.ts').write_text(
        '\n'.join(
            [
                'try { run(); } catch (err) {',
                '  console.error(err.stack);',
                '  return res.status(500).json({ error: "Internal error" });',
                '}',
                'try { run(); } catch (err) {',
                '  return res.status(500).json({ error: err.stack });',
                '}',
            ]
        )
        + '\n',
        encoding='utf-8',
    )
    (tmp_path / 'server.py').write_text(
        '\n'.join(
            [
                'import traceback',
                'def safe_handler():',
                '    logger.error(traceback.format_exc())',
                '    return JSONResponse({"error": "failed"}, status_code=500)',
                'def leaky_handler():',
                '    return JSONResponse({"detail": traceback.format_exc()}, status_code=500)',
            ]
        )
        + '\n',
        encoding='utf-8',
    )

    findings = checks.scan_project(tmp_path).findings
    assert len(findings) == 2
    assert all(f.rule_id == 'VC_ERROR_LEAK' for f in findings)
    assert {(f.file, f.line) for f in findings} == {('api.ts', 6), ('server.py', 6)}


def test_deploy_blindspot_tp_and_tn(tmp_path: Path) -> None:
    (tmp_path / '.gitignore').write_text('.env*\n', encoding='utf-8')
    (tmp_path / 'vite.config.ts').write_text('export default { build: { sourcemap: true } };\n', encoding='utf-8')
    (tmp_path / 'next.config.mjs').write_text('export default { productionBrowserSourceMaps: true };\n', encoding='utf-8')
    (tmp_path / 'vercel.json').write_text('{"rewrites": [{"source": "/api/:path*", "destination": "http://localhost:8000/:path*"}]}\n', encoding='utf-8')
    (tmp_path / '.env.production').write_text('API_URL=http://127.0.0.1:3001\n', encoding='utf-8')
    (tmp_path / 'Dockerfile').write_text('FROM node:20\nCOPY . .\n', encoding='utf-8')

    findings = checks.scan_project(tmp_path).findings
    assert all(f.rule_id == 'VC_DEPLOY_BLINDSPOT' for f in findings)
    assert {(f.file, f.line) for f in findings} == {
        ('vite.config.ts', 1),
        ('next.config.mjs', 1),
        ('vercel.json', 1),
        ('.env.production', 1),
        ('Dockerfile', 2),
    }

    (tmp_path / '.dockerignore').write_text('.env*\n.git\nnode_modules\n', encoding='utf-8')
    (tmp_path / 'vite.config.ts').write_text('export default { build: { sourcemap: false } };\n', encoding='utf-8')
    (tmp_path / 'next.config.mjs').write_text('export default { productionBrowserSourceMaps: false };\n', encoding='utf-8')
    (tmp_path / 'vercel.json').write_text('{"rewrites": []}\n', encoding='utf-8')
    (tmp_path / '.env.production').write_text('API_URL=https://api.example.com\n', encoding='utf-8')

    assert checks.scan_project(tmp_path).findings == []


def test_write_html_report_escapes_untrusted_content_and_includes_copy_prompt(tmp_path: Path) -> None:
    scan_report = checks.ScanReport(
        target=tmp_path.as_posix(),
        scanned_files=3,
        findings=[
            checks.Finding(
                rule_id='VC_ERROR_LEAK',
                severity='high',
                file='src/<script>bad</script>.ts',
                line=12,
                summary='API error handler returns raw error.stack to the client.',
                fix_prompt='Log the stack server-side in src/<script>bad</script>.ts:12.',
            )
        ],
    )
    out_file = tmp_path / 'vibecheck-report.html'
    written = report.write_html_report(scan_report, out_file)

    assert written == out_file
    html_text = out_file.read_text(encoding='utf-8')
    assert '<script>bad</script>' not in html_text
    assert '&lt;script&gt;bad&lt;/script&gt;' in html_text
    assert 'VC_ERROR_LEAK' in html_text
    assert 'copy' in html_text.lower()


def test_test_directories_skipped_by_default_unless_include_tests(tmp_path: Path) -> None:
    tests_dir = tmp_path / 'tests'
    tests_dir.mkdir()
    (tests_dir / 'test_leak.ts').write_text('res.status(500).json({ error: err.stack });\n', encoding='utf-8')

    assert checks.scan_project(tmp_path).findings == []
    assert len(checks.scan_project(tmp_path, include_tests=True).findings) == 1


def test_unignored_credential_files_flagged_while_ignored_and_templates_pass(tmp_path: Path) -> None:
    pgbouncer_dir = tmp_path / 'docker' / 'pgbouncer'
    pgbouncer_dir.mkdir(parents=True)
    (pgbouncer_dir / 'userlist.txt').write_text('"postgres" "md5deadbeef"\n', encoding='utf-8')
    (pgbouncer_dir / 'userlist.txt.example').write_text('"postgres" "changeme"\n', encoding='utf-8')
    (tmp_path / 'server.key').write_text('-----BEGIN PRIVATE KEY-----\n', encoding='utf-8')
    (tmp_path / 'ignored.pem').write_text('-----BEGIN PRIVATE KEY-----\n', encoding='utf-8')
    (tmp_path / '.gitignore').write_text('ignored.pem\n', encoding='utf-8')

    report_out = checks.scan_project(tmp_path)
    cred_files = {
        f.file for f in report_out.findings if f.rule_id == 'VC_CREDENTIAL_FILE_NOT_IGNORED'
    }
    assert cred_files == {'docker/pgbouncer/userlist.txt', 'server.key'}


def test_scan_prunes_gitignored_dirs_without_skipping_negated_or_tracked(tmp_path: Path) -> None:
    (tmp_path / '.gitignore').write_text(
        'tmp/\ndocs/*\n!docs/allowed/\n',
        encoding='utf-8',
    )
    (tmp_path / 'tmp').mkdir()
    (tmp_path / 'tmp' / 'scratch.py').write_text('API_KEY = "sk-live-secret-1234567890abcdef"\n', encoding='utf-8')
    (tmp_path / 'docs' / 'allowed').mkdir(parents=True)
    (tmp_path / 'docs' / 'allowed' / 'ok.md').write_text('# ok\n', encoding='utf-8')
    (tmp_path / 'app.py').write_text('x = 1\n', encoding='utf-8')

    report = checks.scan_project(tmp_path)
    assert report.scanned_files == 1
    assert not any(f.file.startswith('tmp/') for f in report.findings)


def test_scan_skips_named_virtualenvs_and_site_packages(tmp_path: Path) -> None:
    (tmp_path / 'app.py').write_text('x = 1\n', encoding='utf-8')
    for skip_rel in (
        '.venv-mcp/Lib/site-packages/pkg.py',
        'venv_dev/lib/mod.py',
        'custom_env/lib/tool.py',
    ):
        fp = tmp_path / skip_rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text('API_KEY = "sk-live-secret-1234567890abcdef"\n', encoding='utf-8')
    (tmp_path / 'custom_env' / 'pyvenv.cfg').write_text('home = /usr\n', encoding='utf-8')

    report = checks.scan_project(tmp_path, profile='strict')
    assert report.scanned_files == 1
    assert report.findings == []


def test_gha_broad_permissions_flagged_and_minimal_passes(tmp_path: Path) -> None:
    wf_dir = tmp_path / '.github' / 'workflows'
    wf_dir.mkdir(parents=True)
    (wf_dir / 'bad_missing.yml').write_text(
        'name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n',
        encoding='utf-8',
    )
    (wf_dir / 'bad_write.yaml').write_text(
        'name: CI\non: [push]\npermissions: write-all\njobs:\n  test:\n    runs-on: ubuntu-latest\n',
        encoding='utf-8',
    )
    (wf_dir / 'good.yml').write_text(
        'name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n',
        encoding='utf-8',
    )
    report_out = checks.scan_project(tmp_path)
    flagged = {f.file for f in report_out.findings if f.rule_id == 'VC_GHA_BROAD_PERMISSIONS'}
    assert flagged == {'.github/workflows/bad_missing.yml', '.github/workflows/bad_write.yaml'}


def test_python_unsafe_yaml_and_wildcard_cors_ast_checked(tmp_path: Path) -> None:
    (tmp_path / 'bad.py').write_text(
        'import yaml\n'
        'from fastapi.middleware.cors import CORSMiddleware\n'
        'def parse(s):\n'
        '    return yaml.load(s)\n'
        'def setup(app):\n'
        '    app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n',
        encoding='utf-8',
    )
    (tmp_path / 'good.py').write_text(
        'import yaml\n'
        'DOC = "yaml.load(s) allow_credentials=True allow_origins=[\'*\']"\n'
        'def parse(s):\n'
        '    return yaml.load(s, Loader=yaml.SafeLoader)\n'
        'def setup(app):\n'
        '    app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)\n',
        encoding='utf-8',
    )
    (tmp_path / 'server.ts').write_text(
        'app.use(cors({ origin: "*", credentials: true }));\n',
        encoding='utf-8',
    )
    report_out = checks.scan_project(tmp_path)
    got = {(f.file, f.rule_id) for f in report_out.findings}
    assert got == {
        ('bad.py', 'VC_UNSAFE_YAML_LOAD'),
        ('bad.py', 'VC_WILDCARD_CORS_CREDENTIALS'),
        ('server.ts', 'VC_WILDCARD_CORS_CREDENTIALS'),
    }


def test_commented_out_js_cors_and_gha_permissions_do_not_false_positive(tmp_path: Path) -> None:
    wf = tmp_path / '.github' / 'workflows'
    wf.mkdir(parents=True)
    (wf / 'ci.yml').write_text(
        'name: CI\n'
        '# permissions: write-all\n'
        'permissions:\n'
        '  contents: read\n'
        'jobs:\n'
        '  test:\n'
        '    runs-on: ubuntu-latest\n',
        encoding='utf-8',
    )
    (tmp_path / 'commented.ts').write_text(
        '// app.use(cors({ origin: "*", credentials: true }));\n'
        '/*\n'
        'app.use(cors({ origin: "*", credentials: true }));\n'
        '*/\n'
        'export const ok = true;\n',
        encoding='utf-8',
    )
    report_out = checks.scan_project(tmp_path)
    assert report_out.findings == []


