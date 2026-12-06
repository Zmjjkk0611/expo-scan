"""端口目录与 TCP 探测。

只做一次 connect，不发任何应用层数据，尽可能温和。
"""
from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .findings import Severity


@dataclass(frozen=True)
class PortInfo:
    port: int
    service: str
    risk: Severity
    fix: str
    http: bool = False
    tls: bool = False


# 只收录「家庭 / 小团队常见，且暴露后通常意味着风险」的端口
PORT_CATALOG: dict[int, PortInfo] = {
    21: PortInfo(21, "FTP", Severity.HIGH, "改用 SFTP；至少关闭匿名登录"),
    22: PortInfo(22, "SSH", Severity.INFO, "建议只允许密钥登录，并限制来源 IP"),
    23: PortInfo(23, "Telnet", Severity.CRITICAL, "关闭 Telnet，改用 SSH"),
    25: PortInfo(25, "SMTP", Severity.MEDIUM, "确认不是开放中继；非必要不暴露"),
    80: PortInfo(80, "HTTP", Severity.INFO, "确保跳转到 HTTPS", http=True),
    443: PortInfo(443, "HTTPS", Severity.INFO, "检查证书与安全头", http=True, tls=True),
    445: PortInfo(445, "SMB", Severity.HIGH, "不要暴露到公网；确认没有匿名共享"),
    1883: PortInfo(1883, "MQTT", Severity.MEDIUM, "启用认证与 TLS"),
    2375: PortInfo(2375, "Docker API（明文）", Severity.CRITICAL, "关闭 2375；它等于把 root 交给对方"),
    2376: PortInfo(2376, "Docker API（TLS）", Severity.MEDIUM, "确认只允许受信客户端证书", tls=True),
    3000: PortInfo(3000, "常见开发服务", Severity.MEDIUM, "开发服务不要长期监听公网", http=True),
    3306: PortInfo(3306, "MySQL", Severity.HIGH, "只允许内网访问，绑定 127.0.0.1"),
    5000: PortInfo(5000, "Flask / 开发服务", Severity.MEDIUM, "开发服务器不要暴露", http=True),
    5432: PortInfo(5432, "PostgreSQL", Severity.HIGH, "只允许内网访问，检查 pg_hba.conf"),
    5601: PortInfo(5601, "Kibana", Severity.HIGH, "加认证或只允许内网", http=True),
    5984: PortInfo(5984, "CouchDB", Severity.HIGH, "设置管理员并只允许内网", http=True),
    6379: PortInfo(6379, "Redis", Severity.CRITICAL, "绑定 127.0.0.1 并设置密码"),
    7860: PortInfo(7860, "Gradio", Severity.MEDIUM, "加认证或只允许内网", http=True),
    8080: PortInfo(8080, "HTTP 备用端口", Severity.INFO, "确认服务是否需要暴露", http=True),
    8086: PortInfo(8086, "InfluxDB", Severity.HIGH, "启用认证并限制来源", http=True),
    8443: PortInfo(8443, "HTTPS 备用端口", Severity.INFO, "检查证书与安全头", http=True, tls=True),
    8500: PortInfo(8500, "Consul", Severity.HIGH, "启用 ACL，不要暴露 UI", http=True),
    8888: PortInfo(8888, "Jupyter", Severity.HIGH, "加 token/密码，或只监听 127.0.0.1", http=True),
    9000: PortInfo(9000, "Portainer / MinIO", Severity.HIGH, "加认证并只允许内网", http=True),
    9090: PortInfo(9090, "Prometheus", Severity.MEDIUM, "加认证或只允许内网", http=True),
    9200: PortInfo(9200, "Elasticsearch", Severity.CRITICAL, "启用安全功能，绝不裸奔"),
    11211: PortInfo(11211, "Memcached", Severity.HIGH, "绑定 127.0.0.1 并禁用 UDP"),
    11434: PortInfo(11434, "Ollama", Severity.MEDIUM, "设置 OLLAMA_HOST=127.0.0.1，避免被白嫖"),
    27017: PortInfo(27017, "MongoDB", Severity.HIGH, "启用认证并只允许内网"),
}

DEFAULT_PORTS = tuple(sorted(PORT_CATALOG))


def scan_port(host: str, port: int, timeout: float = 0.6) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_ports(
    host: str,
    ports: list[int] | tuple[int, ...] = DEFAULT_PORTS,
    timeout: float = 0.6,
    workers: int = 32,
) -> list[int]:
    """并发做 TCP connect，返回开放的端口（升序）。"""
    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
        results = pool.map(lambda p: (p, scan_port(host, p, timeout)), ports)
        for port, is_open in results:
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)
