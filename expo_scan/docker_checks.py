"""Docker 暴露面检查：危险挂载、host 网络、特权模式、全接口发布。

需要本机有 docker CLI；没有就静默跳过。
"""
from __future__ import annotations

import json
import shutil
import subprocess

from .findings import Finding, Severity

DANGEROUS_MOUNTS = {
    "/var/run/docker.sock": ("EXPO-DOCKER-SOCK", Severity.CRITICAL, "挂载了 docker.sock（等于宿主机 root）"),
    "/": ("EXPO-DOCKER-ROOT", Severity.HIGH, "把宿主机根目录挂进容器"),
    "/etc": ("EXPO-DOCKER-ETC", Severity.HIGH, "挂载了宿主机 /etc"),
}


def available() -> bool:
    return shutil.which("docker") is not None


def _run(args: list[str], timeout: float = 10.0) -> str:
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout if proc.returncode == 0 else ""


def scan() -> tuple[list[Finding], list[str]]:
    """返回 (findings, notes)。"""
    findings: list[Finding] = []
    notes: list[str] = []
    if not available():
        notes.append("没有找到 docker CLI，跳过容器检查")
        return findings, notes

    listing = _run(["docker", "ps", "--format", "{{json .}}"])
    if not listing.strip():
        notes.append("docker 没有运行或没有容器")
        return findings, notes

    containers = []
    for line in listing.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            containers.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    for item in containers:
        name = item.get("Names") or item.get("ID", "?")[:12]
        ports = item.get("Ports", "")
        if "0.0.0.0:" in ports or "[::]:" in ports or ":::" in ports:
            findings.append(
                Finding(
                    code="EXPO-DOCKER-PUBLIC-PORT",
                    severity=Severity.MEDIUM,
                    target=f"docker:{name}",
                    title="容器端口发布在所有网卡",
                    evidence=f"ports={ports}",
                    fix="改成 127.0.0.1:端口:容器端口，或用反向代理",
                    category="docker",
                )
            )

    ids = _run(["docker", "ps", "-q"]).split()
    if not ids:
        return findings, notes
    details = _run(["docker", "inspect", *ids], timeout=20.0)
    try:
        inspected = json.loads(details) if details else []
    except json.JSONDecodeError:
        inspected = []

    for container in inspected:
        name = (container.get("Name") or "?").lstrip("/")
        host_config = container.get("HostConfig") or {}
        if host_config.get("NetworkMode") == "host":
            findings.append(
                Finding(
                    code="EXPO-DOCKER-HOSTNET",
                    severity=Severity.HIGH,
                    target=f"docker:{name}",
                    title="容器使用 host 网络",
                    evidence="NetworkMode=host",
                    fix="改用 bridge 网络，只发布必要端口",
                    category="docker",
                )
            )
        if host_config.get("Privileged"):
            findings.append(
                Finding(
                    code="EXPO-DOCKER-PRIVILEGED",
                    severity=Severity.HIGH,
                    target=f"docker:{name}",
                    title="容器以 privileged 运行",
                    evidence="Privileged=true",
                    fix="去掉 --privileged，按需添加 capability",
                    category="docker",
                )
            )
        user = (container.get("Config") or {}).get("User", "")
        if user in ("", "0", "root", "0:0"):
            findings.append(
                Finding(
                    code="EXPO-DOCKER-ROOT-USER",
                    severity=Severity.LOW,
                    target=f"docker:{name}",
                    title="容器以 root 用户运行",
                    evidence=f"Config.User={user or '(默认 root)'}",
                    fix="在 Dockerfile 里 USER 非 root，并去掉多余 capability",
                    category="docker",
                )
            )
        for mount in container.get("Mounts") or []:
            source = (mount.get("Source") or "").rstrip("/") or "/"
            destination = (mount.get("Destination") or "").rstrip("/")
            key = source if source in DANGEROUS_MOUNTS else None
            if source == "/":
                key = "/"
            if key is None and destination == "/var/run/docker.sock":
                key = "/var/run/docker.sock"
            if key is None:
                continue
            code, severity, title = DANGEROUS_MOUNTS[key]
            findings.append(
                Finding(
                    code=code,
                    severity=severity,
                    target=f"docker:{name}",
                    title=title,
                    evidence=f"挂载 {mount.get('Source')} -> {mount.get('Destination')}",
                    fix="移除该挂载；需要控制 Docker 时用受限代理",
                    category="docker",
                )
            )
    return findings, notes
