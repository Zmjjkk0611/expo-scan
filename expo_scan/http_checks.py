"""HTTP 表面检查：服务指纹、安全头、版本泄露、目录列表。

只发一个 GET /，不跟随跳转、不带任何凭证。
"""
from __future__ import annotations

import http.client
import re
import ssl
from dataclasses import dataclass, field

from .findings import Finding, Severity

# 标题 / 响应头里的指纹 -> (服务名, 风险)
FINGERPRINTS: list[tuple[str, str, Severity]] = [
    ("jupyter", "Jupyter Notebook", Severity.HIGH),
    ("grafana", "Grafana", Severity.HIGH),
    ("portainer", "Portainer", Severity.HIGH),
    ("kibana", "Kibana", Severity.HIGH),
    ("prometheus", "Prometheus", Severity.MEDIUM),
    ("minio", "MinIO Console", Severity.HIGH),
    ("jenkins", "Jenkins", Severity.HIGH),
    ("phpmyadmin", "phpMyAdmin", Severity.HIGH),
    ("adminer", "Adminer", Severity.HIGH),
    ("elasticsearch", "Elasticsearch", Severity.CRITICAL),
    ("ollama", "Ollama", Severity.MEDIUM),
    ("open webui", "Open WebUI", Severity.HIGH),
    ("home assistant", "Home Assistant", Severity.MEDIUM),
]

REQUIRED_HEADERS = {
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}


@dataclass
class HttpResponse:
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    error: str | None = None


def fetch(host: str, port: int, tls: bool = False, timeout: float = 3.0) -> HttpResponse:
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("GET", "/", headers={"User-Agent": "expo-scan", "Accept": "*/*"})
        response = connection.getresponse()
        body = response.read(65536).decode("utf-8", "replace")
        headers = {key.lower(): value for key, value in response.getheaders()}
        return HttpResponse(status=response.status, headers=headers, body=body)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return HttpResponse(error=str(exc))
    finally:
        connection.close()


def fingerprint(response: HttpResponse) -> tuple[str, Severity] | None:
    haystack = " ".join(
        [response.headers.get("server", ""), response.headers.get("x-powered-by", "")]
        + re.findall(r"<title[^>]*>(.*?)</title>", response.body, re.I | re.S)[:1]
    ).lower()
    for keyword, name, severity in FINGERPRINTS:
        if keyword in haystack:
            return name, severity
    return None


def analyze(
    target: str, response: HttpResponse, tls: bool, port: int
) -> list[Finding]:
    findings: list[Finding] = []
    if response.error:
        return findings

    detected = fingerprint(response)
    if detected:
        name, severity = detected
        findings.append(
            Finding(
                code="EXPO-HTTP-FINGERPRINT",
                severity=severity,
                target=target,
                title=f"暴露了 {name} 管理界面",
                evidence=f"HTTP {response.status}，标题/响应头命中 {name}",
                fix="加认证并限制来源 IP；非必要不要对公网开放",
                category="http",
            )
        )

    server = response.headers.get("server", "")
    powered = response.headers.get("x-powered-by", "")
    if server or powered:
        findings.append(
            Finding(
                code="EXPO-HTTP-BANNER",
                severity=Severity.LOW,
                target=target,
                title="响应头泄露了服务版本",
                evidence=", ".join(filter(None, [server and f"Server: {server}", powered and f"X-Powered-By: {powered}"])),
                fix="关闭版本号输出（如 nginx server_tokens off）",
                category="http",
            )
        )

    if tls and "strict-transport-security" not in response.headers:
        findings.append(
            Finding(
                code="EXPO-HTTP-HSTS",
                severity=Severity.MEDIUM,
                target=target,
                title="HTTPS 缺少 HSTS",
                evidence="响应头没有 Strict-Transport-Security",
                fix="加 Strict-Transport-Security: max-age=31536000; includeSubDomains",
                category="http",
            )
        )

    missing = [label for key, label in REQUIRED_HEADERS.items() if key not in response.headers]
    if missing:
        findings.append(
            Finding(
                code="EXPO-HTTP-HEADERS",
                severity=Severity.LOW,
                target=target,
                title=f"缺少 {len(missing)} 个安全响应头",
                evidence="缺少：" + ", ".join(missing),
                fix="在反向代理或应用里补齐安全响应头",
                category="http",
            )
        )

    if re.search(r"<title>\s*Index of /", response.body, re.I):
        findings.append(
            Finding(
                code="EXPO-HTTP-DIRLIST",
                severity=Severity.HIGH,
                target=target,
                title="目录列表可浏览",
                evidence="GET / 返回 “Index of /”",
                fix="关闭 autoindex（如 nginx autoindex off）",
                category="http",
            )
        )
    return findings
