"""输出：终端文本与 Markdown。"""
from __future__ import annotations

from .findings import Report, Severity


def _summary_line(report: Report) -> str:
    counts = report.counts()
    parts = []
    for severity in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        if counts[severity.label]:
            parts.append(f"{severity.label} {counts[severity.label]}")
    return " · ".join(parts) if parts else "没有发现"


def render_text(report: Report, version: str) -> str:
    lines = [f"Expo-scan {version}", f"目标: {', '.join(report.targets)}", ""]
    for note in report.notes:
        lines.append(f"· {note}")
    if report.notes:
        lines.append("")

    findings = report.sorted_findings()
    if not findings:
        lines.append("✅ 没有发现明显的暴露面问题。")
        lines.append("   这只代表常见风险项未命中，不等于绝对安全。")
        return "\n".join(lines)

    current = None
    for finding in findings:
        if finding.severity != current:
            current = finding.severity
            lines.append(f"── {current.label} ──")
        lines.append(f"{current.icon} {finding.target}  {finding.title}")
        lines.append(f"   编号: {finding.code}")
        if finding.evidence:
            lines.append(f"   证据: {finding.evidence}")
        if finding.fix:
            lines.append(f"   修复: {finding.fix}")
        lines.append("")

    lines.append(f"汇总: {_summary_line(report)}")
    lines.append("提示: 只扫描你拥有或获授权的资产。")
    return "\n".join(lines)


def render_markdown(report: Report, version: str) -> str:
    lines = [
        f"# Expo-scan 报告（v{version}）",
        "",
        f"- 目标：`{', '.join(report.targets)}`",
        f"- 汇总：{_summary_line(report)}",
        "",
    ]
    findings = report.sorted_findings()
    if not findings:
        lines.append("✅ 没有发现明显的暴露面问题。")
        return "\n".join(lines) + "\n"

    lines += ["| 级别 | 目标 | 问题 | 编号 |", "|------|------|------|------|"]
    for finding in findings:
        lines.append(
            f"| {finding.severity.label} | `{finding.target}` | {finding.title} | `{finding.code}` |"
        )
    lines.append("")
    lines.append("## 明细")
    for finding in findings:
        lines += [
            f"### [{finding.severity.label}] {finding.title}",
            "",
            f"- 目标：`{finding.target}`",
            f"- 编号：`{finding.code}`",
            f"- 证据：{finding.evidence or '—'}",
            f"- 修复：{finding.fix or '—'}",
            "",
        ]
    return "\n".join(lines)
