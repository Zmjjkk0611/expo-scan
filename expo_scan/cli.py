"""命令行入口。"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import __version__
from . import docker_checks, http_checks, local_exposure, ports, report, targets, tls_checks
from .findings import Finding, Report, Severity
from .targets import TargetError

FAIL_LEVELS = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def parse_ports(value: str) -> list[int]:
    result: set[int] = set()
    for chunk in value.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, _, end = chunk.partition("-")
            try:
                low, high = int(start), int(end)
            except ValueError as exc:
                raise TargetError(f"端口范围不合法: {chunk}") from exc
            if low > high or low < 1 or high > 65535:
                raise TargetError(f"端口范围不合法: {chunk}")
            result.update(range(low, high + 1))
        else:
            try:
                port = int(chunk)
            except ValueError as exc:
                raise TargetError(f"端口不合法: {chunk}") from exc
            if not 1 <= port <= 65535:
                raise TargetError(f"端口越界: {port}")
            result.add(port)
    if len(result) > 512:
        raise TargetError("一次最多扫描 512 个端口")
    return sorted(result)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="expo-scan",
        description="暴露面体检：检查你自己的服务/容器的常见暴露风险。",
    )
    parser.add_argument("targets", nargs="*", default=["127.0.0.1"], help="host、host:port 或 http://host:port")
    parser.add_argument("--ports", help="逗号分隔，支持 80,443,8000-8010（默认 65 个常见端口）")
    parser.add_argument("--full", action="store_true", help="扫描 1-1024 端口（更慢，但能发现冷门服务）")
    parser.add_argument("--workers", type=int, default=128, help="并发连接数，默认 128")
    parser.add_argument("--timeout", type=float, default=0.6, help="单个端口超时秒数，默认 0.6")
    parser.add_argument("--http-timeout", type=float, default=3.0, help="HTTP/TLS 超时秒数，默认 3")
    parser.add_argument("--json", action="store_true", help="输出 JSON")
    parser.add_argument("--md", metavar="PATH", help="同时写一份 Markdown 报告")
    parser.add_argument("--deep", action="store_true", help="额外检查 .git/.env 等固定敏感路径")
    parser.add_argument("--no-http", action="store_true", help="跳过 HTTP/TLS/横幅检查")
    parser.add_argument("--no-docker", action="store_true", help="跳过 Docker 检查")
    parser.add_argument("--no-local", action="store_true", help="跳过本机监听面解析")
    parser.add_argument(
        "--fail-on",
        choices=list(FAIL_LEVELS),
        default="high",
        help="达到该级别就以退出码 1 结束，默认 high",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="确认对公网目标有授权（默认拒绝扫描公网地址）",
    )
    parser.add_argument("--version", action="version", version=f"expo-scan {__version__}")
    return parser


def _check_port(
    target: targets.Target,
    port: int,
    args,
    scope: str,
    wildcard_ports: set[int],
    local_info_available: bool,
) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    notes: list[str] = []
    info = ports.PORT_CATALOG.get(port)
    base = info.risk if info else Severity.INFO
    if scope == "loopback" and local_info_available and port not in wildcard_ports:
        severity = Severity.LOW
        evidence = "TCP 端口开放，仅监听 127.0.0.1"
    else:
        severity = base
        evidence = "TCP 端口开放"
        if port in wildcard_ports:
            evidence += "，监听所有网卡"
    findings.append(
        Finding(
            code=f"EXPO-PORT-{port}",
            severity=severity,
            target=f"{target.host}:{port}",
            title=f"{info.service if info else '未知服务'} 端口开放",
            evidence=evidence,
            fix=info.fix if info else "确认这个端口是否需要暴露",
            category="port",
        )
    )
    if args.no_http or info is None:
        return findings, notes

    display = f"{target.host}:{port}"
    if info.http:
        response = http_checks.fetch(target.host, port, tls=info.tls, timeout=args.http_timeout)
        findings.extend(http_checks.analyze(display, response, tls=info.tls, port=port))
        if args.deep:
            findings.extend(
                http_checks.probe_deep(target.host, port, tls=info.tls, timeout=args.http_timeout)
            )
    if info.tls:
        tls_findings, tls_info = tls_checks.inspect(target.host, port, timeout=args.http_timeout)
        findings.extend(tls_findings)
        if tls_info.not_after:
            notes.append(f"{display} 证书到期 {tls_info.not_after}（剩余 {tls_info.days_left} 天）")
    if info.banner:
        banner = ports.grab_banner(target.host, port, timeout=min(1.5, args.http_timeout))
        if banner:
            findings.append(
                Finding(
                    code="EXPO-BANNER",
                    severity=Severity.LOW,
                    target=display,
                    title="服务 banner 泄露版本信息",
                    evidence=banner,
                    fix="隐藏或精简 banner，限制来源 IP",
                    category="banner",
                )
            )
    return findings, notes


def select_ports(target: targets.Target, args) -> list[int]:
    if target.port:
        return [target.port]
    if args.ports:
        return parse_ports(args.ports)
    if getattr(args, "full", False):
        return list(range(1, 1025))
    return list(ports.DEFAULT_PORTS)


def scan_target(target: targets.Target, args) -> tuple[list[Finding], list[str]]:
    findings: list[Finding] = []
    notes: list[str] = []
    scope = targets.describe_scope(target.host)
    notes.append(f"{target.host}（{scope}）")

    chosen = select_ports(target, args)
    open_ports = ports.scan_ports(target.host, chosen, timeout=args.timeout, workers=args.workers)
    notes.append(f"开放端口: {', '.join(map(str, open_ports)) if open_ports else '无'}")

    wildcard_ports: set[int] = set()
    local_info_available = False
    if scope == "loopback" and not args.no_local:
        local_listeners = local_exposure.listeners()
        local_info_available = bool(local_listeners)
        wildcard_ports = {item.port for item in local_listeners if item.wildcard}
        if wildcard_ports:
            notes.append(f"本机绑定所有网卡的端口: {', '.join(map(str, sorted(wildcard_ports)))}")

    if open_ports:
        with ThreadPoolExecutor(max_workers=max(1, min(8, len(open_ports)))) as pool:
            results = pool.map(
                lambda port: _check_port(target, port, args, scope, wildcard_ports, local_info_available),
                open_ports,
            )
            for port_findings, port_notes in results:
                findings.extend(port_findings)
                notes.extend(port_notes)

    if scope == "loopback" and not args.no_local:
        known = set(ports.PORT_CATALOG)
        for item in local_exposure.listeners():
            if item.wildcard and item.port not in known:
                findings.append(
                    Finding(
                        code="EXPO-LOCAL-WILDCARD",
                        severity=Severity.LOW,
                        target=f"{target.host}:{item.port}",
                        title="服务监听在所有网卡",
                        evidence=f"{item.address}:{item.port} 处于 LISTEN",
                        fix="不需要对外时改为绑定 127.0.0.1",
                        category="local",
                    )
                )
    return findings, notes


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.workers < 1:
        print("--workers 必须 >= 1", file=sys.stderr)
        return 2

    parsed = []
    try:
        for spec in args.targets:
            target = targets.parse_target(spec)
            if targets.requires_authorization(target.host) and not args.authorized:
                print(
                    f"拒绝扫描公网目标 {target.host}：请确认你拥有该资产，并加 --authorized。",
                    file=sys.stderr,
                )
                return 2
            parsed.append(target)
    except TargetError as exc:
        print(f"目标不合法: {exc}", file=sys.stderr)
        return 2

    result = Report(targets=[t.display for t in parsed])
    for target in parsed:
        try:
            target_findings, target_notes = scan_target(target, args)
        except TargetError as exc:
            print(f"{target.host}: {exc}", file=sys.stderr)
            continue
        result.extend(target_findings)
        result.notes.extend(target_notes)

    if not args.no_docker and any(
        targets.describe_scope(t.host) == "loopback" for t in parsed
    ):
        docker_findings, docker_notes = docker_checks.scan()
        result.extend(docker_findings)
        result.notes.extend(docker_notes)

    if args.json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(report.render_text(result, __version__))

    if args.md:
        Path(args.md).write_text(report.render_markdown(result, __version__), encoding="utf-8")
        if not args.json:
            print(f"\n已写入 Markdown 报告: {args.md}")

    return result.exit_code(FAIL_LEVELS[args.fail_on])


def run() -> None:  # pragma: no cover - 入口包装
    raise SystemExit(main())


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
