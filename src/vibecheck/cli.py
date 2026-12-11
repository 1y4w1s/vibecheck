from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from vibecheck import __version__
from vibecheck.checks import Finding, ScanReport, scan_project
from vibecheck.report import write_html_report


def scan_path(target: Path, *, include_tests: bool = False) -> ScanReport:
    return scan_project(target, include_tests=include_tests)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='vibecheck',
        description='Zero-dependency pre-flight scanner for Vibe-coded apps.',
    )
    parser.add_argument('target', nargs='?', default='.', help='Project directory or file to scan.')
    parser.add_argument('--format', choices=('text', 'json'), default='text', help='Output format.')
    parser.add_argument('--report', default='vibecheck-report.html', help='HTML report output path.')
    parser.add_argument('--include-tests', action='store_true', help='Include tests/test/__tests__ directories in scan.')
    parser.add_argument('--no-html', action='store_true', help='Skip writing the HTML report file.')
    parser.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    target = Path(args.target)
    try:
        scan_result = scan_path(target, include_tests=args.include_tests)
    except FileNotFoundError as exc:
        print(f'[ERROR] {exc}', file=sys.stderr)
        return 2

    if args.format == 'json':
        payload = {
            'target': scan_result.target,
            'scanned_files': scan_result.scanned_files,
            'passed': scan_result.passed,
            'findings': [asdict(item) for item in scan_result.findings],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        status = 'PASS' if scan_result.passed else f'FAIL ({len(scan_result.findings)} issue(s))'
        print(f'[vibecheck] {status} — scanned {scan_result.scanned_files} file(s) in {scan_result.target}')
        for item in scan_result.findings:
            print(f'  - {item.file}:{item.line} [{item.rule_id}] {item.summary}')
        if not args.no_html:
            report_path = write_html_report(scan_result, Path(args.report))
            print(f'[vibecheck] Report written: {report_path}')

    return 0 if scan_result.passed else 1


if __name__ == '__main__':
    sys.exit(main())
