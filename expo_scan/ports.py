"""端口目录、TCP 探测与 banner 抓取。

只做一次 connect（banner 端口额外读一行，不发任何数据），尽可能温和。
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
    banner: bool = False


# 只收录「家庭 / 小团队常见，且暴露后通常意味着风险」的端口
PORT_CATALOG: dict[int, PortInfo] = {
    21: PortInfo(21, "FTP", Severity.HIGH, "改用 SFTP；至少关闭匿名登录", banner=True),
    22: PortInfo(22, "SSH", Severity.INFO, "建议只允许密钥登录，并限制来源 IP", banner=True),
    23: PortInfo(23, "Telnet", Severity.CRITICAL, "关闭 Telnet，改用 SSH"),
    25: PortInfo(25, "SMTP", Severity.MEDIUM, "确认不是开放中继；非必要不暴露", banner=True),
    53: PortInfo(53, "DNS", Severity.MEDIUM, "确认没有开放递归解析"),
    80: PortInfo(80, "HTTP", Severity.INFO, "确保跳转到 HTTPS", http=True),
    110: PortInfo(110, "POP3", Severity.MEDIUM, "改用 POP3S 并限制来源", banner=True),
    111: PortInfo(111, "rpcbind", Severity.HIGH, "不需要时关闭 rpcbind，或限制来源"),
    143: PortInfo(143, "IMAP", Severity.MEDIUM, "改用 IMAPS 并限制来源", banner=True),
    443: PortInfo(443, "HTTPS", Severity.INFO, "检查证书与安全头", http=True, tls=True),
    445: PortInfo(445, "SMB", Severity.HIGH, "不要暴露到公网；确认没有匿名共享"),
    587: PortInfo(587, "SMTP 提交", Severity.MEDIUM, "要求 STARTTLS 并限制来源", banner=True),
    993: PortInfo(993, "IMAPS", Severity.INFO, "确认证书与访问控制", tls=True),
    995: PortInfo(995, "POP3S", Severity.INFO, "确认证书与访问控制", tls=True),
    1433: PortInfo(1433, "MSSQL", Severity.HIGH, "只允许内网，禁用 sa 弱口令"),
    1521: PortInfo(1521, "Oracle", Severity.HIGH, "只允许内网访问"),
    1883: PortInfo(1883, "MQTT", Severity.MEDIUM, "启用认证与 TLS"),
    2049: PortInfo(2049, "NFS", Severity.HIGH, "限制导出网段，不要对公网开放"),
    2375: PortInfo(2375, "Docker API（明文）", Severity.CRITICAL, "关闭 2375；它等于把 root 交给对方"),
    2376: PortInfo(2376, "Docker API（TLS）", Severity.MEDIUM, "确认只允许受信客户端证书", tls=True),
    2379: PortInfo(2379, "etcd", Severity.CRITICAL, "启用 TLS + 认证，绝不裸奔"),
    3000: PortInfo(3000, "常见开发服务", Severity.MEDIUM, "开发服务不要长期监听公网", http=True),
    3306: PortInfo(3306, "MySQL", Severity.HIGH, "只允许内网访问，绑定 127.0.0.1"),
    3389: PortInfo(3389, "RDP", Severity.HIGH, "只允许 VPN/内网访问，开启 NLA"),
    4369: PortInfo(4369, "Erlang EPMD", Severity.MEDIUM, "限制来源，避免信息泄露"),
    5000: PortInfo(5000, "Flask / 开发服务", Severity.MEDIUM, "开发服务器不要暴露", http=True),
    5060: PortInfo(5060, "SIP", Severity.MEDIUM, "确认不是开放注册/中继"),
    5432: PortInfo(5432, "PostgreSQL", Severity.HIGH, "只允许内网访问，检查 pg_hba.conf"),
    5601: PortInfo(5601, "Kibana", Severity.HIGH, "加认证或只允许内网", http=True),
    5900: PortInfo(5900, "VNC", Severity.CRITICAL, "VNC 常无认证，改用 SSH 隧道"),
    5901: PortInfo(5901, "VNC :1", Severity.CRITICAL, "VNC 常无认证，改用 SSH 隧道"),
    5984: PortInfo(5984, "CouchDB", Severity.HIGH, "设置管理员并只允许内网", http=True),
    6379: PortInfo(6379, "Redis", Severity.CRITICAL, "绑定 127.0.0.1 并设置密码"),
    6443: PortInfo(6443, "Kubernetes API", Severity.HIGH, "启用 RBAC，限制来源 IP", tls=True),
    7001: PortInfo(7001, "WebLogic", Severity.HIGH, "升级并加认证，限制来源"),
    7860: PortInfo(7860, "Gradio", Severity.MEDIUM, "加认证或只允许内网", http=True),
    8000: PortInfo(8000, "开发服务", Severity.MEDIUM, "开发服务不要长期暴露", http=True),
    8009: PortInfo(8009, "AJP", Severity.HIGH, "关闭 AJP，或设置 secret + 只允许本机"),
    5001: PortInfo(5001, "Synology DSM", Severity.HIGH, "加认证/2FA，限制来源", http=True, tls=True),
    6080: PortInfo(6080, "noVNC", Severity.HIGH, "加认证，改用 SSH 隧道"),
    8006: PortInfo(8006, "Proxmox VE", Severity.HIGH, "限制来源，启用 2FA", http=True, tls=True),
    8080: PortInfo(8080, "HTTP 备用端口", Severity.INFO, "确认服务是否需要暴露", http=True),
    8081: PortInfo(8081, "HTTP 备用端口", Severity.MEDIUM, "确认服务是否需要暴露", http=True),
    8096: PortInfo(8096, "Jellyfin", Severity.LOW, "加认证，限制来源", http=True),
    8123: PortInfo(8123, "Home Assistant", Severity.MEDIUM, "加认证，限制来源", http=True),
    9091: PortInfo(9091, "Transmission", Severity.MEDIUM, "加认证，限制来源", http=True),
    9443: PortInfo(9443, "HTTPS 备用端口", Severity.INFO, "检查证书与安全头", http=True, tls=True),
    32400: PortInfo(32400, "Plex", Severity.LOW, "确认是否需要公网访问", http=True),
    8086: PortInfo(8086, "InfluxDB", Severity.HIGH, "启用认证并限制来源", http=True),
    8161: PortInfo(8161, "ActiveMQ 控制台", Severity.HIGH, "加认证，限制来源", http=True),
    8200: PortInfo(8200, "Vault", Severity.CRITICAL, "确认已初始化且不对外", http=True),
    8443: PortInfo(8443, "HTTPS 备用端口", Severity.INFO, "检查证书与安全头", http=True, tls=True),
    8500: PortInfo(8500, "Consul", Severity.HIGH, "启用 ACL，不要暴露 UI", http=True),
    8888: PortInfo(8888, "Jupyter", Severity.HIGH, "加 token/密码，或只监听 127.0.0.1", http=True),
    8983: PortInfo(8983, "Solr", Severity.HIGH, "加认证或只允许内网", http=True),
    9000: PortInfo(9000, "Portainer / MinIO", Severity.HIGH, "加认证并只允许内网", http=True),
    9001: PortInfo(9001, "Supervisor / Portainer", Severity.HIGH, "加认证并限制来源", http=True),
    9090: PortInfo(9090, "Prometheus", Severity.MEDIUM, "加认证或只允许内网", http=True),
    9200: PortInfo(9200, "Elasticsearch", Severity.CRITICAL, "启用安全功能，绝不裸奔"),
    10000: PortInfo(10000, "Webmin", Severity.CRITICAL, "加认证并限制来源，或关闭"),
    10250: PortInfo(10250, "Kubelet", Severity.CRITICAL, "启用认证授权，限制来源"),
    11211: PortInfo(11211, "Memcached", Severity.HIGH, "绑定 127.0.0.1 并禁用 UDP"),
    11434: PortInfo(11434, "Ollama", Severity.MEDIUM, "设置 OLLAMA_HOST=127.0.0.1，避免被白嫖"),
    15672: PortInfo(15672, "RabbitMQ 控制台", Severity.HIGH, "改默认口令，限制来源", http=True),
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
    workers: int = 64,
) -> list[int]:
    """并发做 TCP connect，返回开放的端口（升序）。"""
    open_ports: list[int] = []
    if not ports:
        return open_ports
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
        results = pool.map(lambda p: (p, scan_port(host, p, timeout)), ports)
        for port, is_open in results:
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def grab_banner(host: str, port: int, timeout: float = 1.0) -> str:
    """连接后只读一行 banner，不发送任何数据；失败返回空串。"""
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            data = connection.recv(256)
    except OSError:
        return ""
    text = data.decode("latin-1", "replace").splitlines()[0] if data else ""
    printable = "".join(ch for ch in text if 32 <= ord(ch) < 127)
    return printable.strip()[:120]
