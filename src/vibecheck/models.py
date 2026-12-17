from __future__ import annotations

from dataclasses import dataclass, field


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

