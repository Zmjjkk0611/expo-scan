"""检查结果的统一表示。"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return {
            Severity.INFO: "INFO",
            Severity.LOW: "LOW",
            Severity.MEDIUM: "MEDIUM",
            Severity.HIGH: "HIGH",
            Severity.CRITICAL: "CRITICAL",
        }[self]

    @property
    def icon(self) -> str:
        return {
            Severity.INFO: "·",
            Severity.LOW: "🟢",
            Severity.MEDIUM: "🟡",
            Severity.HIGH: "🟠",
            Severity.CRITICAL: "🔴",
        }[self]


@dataclass
class Finding:
    """一条可解释的发现：问题 + 证据 + 怎么修。"""

    code: str
    severity: Severity
    target: str
    title: str
    evidence: str = ""
    fix: str = ""
    category: str = "exposure"

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity.label,
            "target": self.target,
            "category": self.category,
            "title": self.title,
            "evidence": self.evidence,
            "fix": self.fix,
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    def extend(self, findings: list[Finding]) -> None:
        self.findings.extend(findings)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (-f.severity, f.target, f.code),
        )

    def counts(self) -> dict[str, int]:
        counts = {s.label: 0 for s in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return counts

    def exit_code(self, threshold: Severity = Severity.HIGH) -> int:
        """有达到阈值（默认 HIGH）的发现就返回 1，方便接 CI。"""
        return 1 if any(f.severity >= threshold for f in self.findings) else 0

    def to_dict(self) -> dict:
        return {
            "tool": "expo-scan",
            "targets": self.targets,
            "summary": self.counts(),
            "notes": self.notes,
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
