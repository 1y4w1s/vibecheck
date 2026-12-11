from __future__ import annotations

import html
from pathlib import Path

from vibecheck.checks import Finding, ScanReport


def _render_finding_card(idx: int, finding: Finding) -> str:
    rule_id = html.escape(finding.rule_id, quote=True)
    severity = html.escape(finding.severity.upper(), quote=True)
    location = html.escape(f'{finding.file}:{finding.line}', quote=True)
    summary = html.escape(finding.summary, quote=True)
    prompt = html.escape(finding.fix_prompt, quote=True)
    return (
        f'<article class="card">'
        f'<div class="card-head">'
        f'<span class="badge">{severity}</span>'
        f'<strong>{rule_id}</strong>'
        f'<code>{location}</code>'
        f'</div>'
        f'<p>{summary}</p>'
        f'<div class="prompt-box">'
        f'<pre id="prompt-{idx}">{prompt}</pre>'
        f'<button type="button" class="copy-btn" data-target="prompt-{idx}">Copy AI Fix Prompt</button>'
        f'</div>'
        f'</article>'
    )


def render_html_report(report: ScanReport) -> str:
    target = html.escape(report.target, quote=True)
    status_text = 'PASS' if report.passed else f'FAIL ({len(report.findings)} issue(s))'
    status_class = 'pass' if report.passed else 'fail'
    if report.findings:
        body_html = '\n'.join(_render_finding_card(i, item) for i, item in enumerate(report.findings, start=1))
    else:
        body_html = '<p class="empty">No launch-blocking issues found across vibecheck rules.</p>'

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>vibecheck report</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 880px; margin: 32px auto; padding: 0 16px; color: #111827; background: #f9fafb; }}
header {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 20px; margin-bottom: 20px; }}
.status.pass {{ color: #065f46; font-weight: 700; }}
.status.fail {{ color: #991b1b; font-weight: 700; }}
.card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 16px; margin-bottom: 14px; }}
.card-head {{ display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }}
.badge {{ background: #fee2e2; color: #991b1b; font-size: 12px; font-weight: 700; padding: 2px 8px; border-radius: 999px; }}
.prompt-box {{ background: #f3f4f6; border-radius: 8px; padding: 12px; margin-top: 10px; }}
pre {{ margin: 0 0 8px 0; white-space: pre-wrap; word-break: break-word; font-size: 13px; }}
button.copy-btn {{ background: #111827; color: #fff; border: none; border-radius: 6px; padding: 6px 12px; cursor: pointer; font-size: 13px; }}
.empty {{ background: #ecfdf5; color: #065f46; padding: 16px; border-radius: 10px; border: 1px solid #a7f3d0; }}
</style>
</head>
<body>
<header>
<h1>vibecheck pre-flight report</h1>
<p class="status {status_class}">{status_text}</p>
<p>Target: <code>{target}</code> · Scanned {report.scanned_files} file(s)</p>
</header>
<main>
{body_html}
</main>
<script>
document.querySelectorAll('.copy-btn').forEach((btn) => {{
  btn.addEventListener('click', () => {{
    const el = document.getElementById(btn.dataset.target);
    if (el && navigator.clipboard) {{
      navigator.clipboard.writeText(el.textContent || '');
      btn.textContent = 'Copied!';
      setTimeout(() => {{ btn.textContent = 'Copy AI Fix Prompt'; }}, 1500);
    }}
  }});
}});
</script>
</body>
</html>
"""


def write_html_report(report: ScanReport, output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(report), encoding='utf-8')
    return output_path
