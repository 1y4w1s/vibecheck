from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from vibecheck import __version__
from vibecheck.checks import ScanReport, resolve_guard_root, scan_project
from vibecheck.report import write_html_report


def scan_path(
    target: Path,
    *,
    include_tests: bool = False,
    profile: str = 'fast',
    changed_only: bool = False,
    diff_base: str | None = None,
) -> ScanReport:
    return scan_project(target, include_tests=include_tests, profile=profile, changed_only=changed_only, diff_base=diff_base)


def _run_configured_guards(root: Path, project_guards: list[dict[str, str]]) -> list[dict[str, Any]]:
    import shlex
    import shutil

    results: list[dict[str, Any]] = []
    for guard in project_guards:
        if guard.get('kind') not in {'configured', 'dev-skills'}:
            continue
        cmd = guard.get('command', '').strip()
        if not cmd:
            continue
        argv = shlex.split(cmd)
        if not argv:
            continue
        resolved = shutil.which(argv[0])
        if resolved:
            argv[0] = resolved
        try:
            proc = subprocess.run(
                argv,
                cwd=str(root),
                capture_output=True,
                text=True,
                encoding='utf-8',
                errors='replace',
                timeout=60,
                check=False,
            )
            is_pytest = any('pytest' in Path(tok).name.lower() for tok in argv[:3])
            if proc.returncode == 0:
                g_status, reason = 'PASS', ''
            elif proc.returncode == 5 and is_pytest:
                g_status, reason = 'UNKNOWN', 'no_tests_collected'
            else:
                g_status, reason = 'FAIL', 'exit_nonzero'
            results.append(
                {
                    'name': guard.get('name', cmd),
                    'command': cmd,
                    'status': g_status,
                    'passed': g_status == 'PASS',
                    'reason': reason,
                    'exit_code': proc.returncode,
                    'output_tail': (proc.stdout + '\n' + proc.stderr).strip()[-400:],
                }
            )
        except subprocess.TimeoutExpired as exc:
            results.append(
                {
                    'name': guard.get('name', cmd),
                    'command': cmd,
                    'status': 'UNKNOWN',
                    'passed': False,
                    'reason': 'timeout',
                    'exit_code': None,
                    'output_tail': str(exc)[-400:],
                }
            )
        except (FileNotFoundError, PermissionError) as exc:
            results.append(
                {
                    'name': guard.get('name', cmd),
                    'command': cmd,
                    'status': 'UNKNOWN',
                    'passed': False,
                    'reason': 'missing_or_denied_runtime',
                    'exit_code': None,
                    'output_tail': str(exc)[-400:],
                }
            )
        except (OSError, subprocess.SubprocessError) as exc:
            results.append(
                {
                    'name': guard.get('name', cmd),
                    'command': cmd,
                    'status': 'UNKNOWN',
                    'passed': False,
                    'reason': 'execution_error',
                    'exit_code': None,
                    'output_tail': str(exc)[-400:],
                }
            )
    return results


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='vibecheck',
        description='Zero-dependency pre-flight scanner for Vibe-coded apps.',
    )
    parser.add_argument('target', nargs='?', default='.', help='Project directory or file to scan.')
    parser.add_argument('--format', choices=('text', 'json'), default='text', help='Output format.')
    parser.add_argument('--profile', choices=('fast', 'strict'), default='fast', help='Scan profile.')
    parser.add_argument('--report', default='vibecheck-report.html', help='HTML report output path.')
    parser.add_argument('--include-tests', action='store_true', help='Include tests/test/__tests__ directories in scan.')
    scope_group = parser.add_mutually_exclusive_group()
    scope_group.add_argument('--changed', action='store_true', help='Scan only modified, staged, or untracked git files.')
    scope_group.add_argument('--base', dest='diff_base', default=None, help='Scan files changed relative to a git ref or range.')
    parser.add_argument(
        '--run-guards',
        action='store_true',
        help='Run configured project_guards from .vibecheck.json or .dev-skills.json.',
    )
    parser.add_argument('--no-html', action='store_true', help='Skip writing the HTML report file.')
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    target = Path(args.target)
    try:
        scan_result = scan_path(
            target,
            include_tests=args.include_tests,
            profile=args.profile,
            changed_only=args.changed,
            diff_base=args.diff_base,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f'[ERROR] {exc}', file=sys.stderr)
        return 2

    root = resolve_guard_root(target)
    guard_results = _run_configured_guards(root, scan_result.project_guards) if args.run_guards else []
    has_fail = (not scan_result.passed) or any(item.get('status') == 'FAIL' for item in guard_results)
    has_unknown = any(item.get('status') == 'UNKNOWN' for item in guard_results)
    overall_status = 'FAIL' if has_fail else ('UNKNOWN' if has_unknown else 'PASS')
    all_passed = overall_status == 'PASS'

    if args.format == 'json':
        payload = {
            'schema_version': 1,
            'target': scan_result.target,
            'profile': scan_result.profile,
            'scanned_files': scan_result.scanned_files,
            'status': overall_status,
            'passed': all_passed,
            'findings': [asdict(item) for item in scan_result.findings],
            'project_guards': scan_result.project_guards,
            'guard_results': guard_results,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        if overall_status == 'PASS':
            status = 'PASS'
        elif overall_status == 'UNKNOWN':
            unknown_count = sum(1 for item in guard_results if item.get('status') == 'UNKNOWN')
            status = f'UNKNOWN ({unknown_count} guard(s) unverified)'
        else:
            status = f'FAIL ({len(scan_result.findings)} issue(s))'
        print(
            f'[vibecheck] {status} ({scan_result.profile}) — scanned {scan_result.scanned_files} file(s) '
            f'in {scan_result.target}; detected {len(scan_result.project_guards)} project guard(s)'
        )
        for item in scan_result.findings:
            print(f'  - {item.file}:{item.line} [{item.rule_id}] {item.summary}')
        for g in guard_results:
            st = g.get('status') or ('PASS' if g['passed'] else 'FAIL')
            if st == 'PASS':
                g_status = 'PASS'
            elif st == 'UNKNOWN':
                g_status = f"UNKNOWN ({g.get('reason') or 'unverified'})"
            else:
                g_status = f"FAIL (exit {g['exit_code']})"
            print(f"  - guard {g['name']} [{g_status}]: {g['command']}")
        if not args.no_html:
            report_path = write_html_report(scan_result, Path(args.report))
            print(f'[vibecheck] Report written: {report_path}')

    return 0 if all_passed else 1


if __name__ == '__main__':
    sys.exit(main())
