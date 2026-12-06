"""HTTP 表面检查：服务指纹、安全头、Cookie、CORS、跳转、敏感路径。

普通模式只发一个 GET /；--deep 才检查少量固定路径，不做枚举/爆破。
"""
from __future__ import annotations

import http.client
import re
import ssl
from concurrent.futures import ThreadPoolExecutor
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
    ("rabbitmq", "RabbitMQ 控制台", Severity.HIGH),
    ("webmin", "Webmin", Severity.CRITICAL),
    ("vault", "Vault", Severity.CRITICAL),
    ("nextcloud", "Nextcloud", Severity.MEDIUM),
    ("diskstation", "Synology DSM", Severity.HIGH),
    ("synology", "Synology DSM", Severity.HIGH),
    ("qnap", "QNAP 管理界面", Severity.HIGH),
    ("pi-hole", "Pi-hole", Severity.MEDIUM),
    ("adguard", "AdGuard Home", Severity.MEDIUM),
    ("truenas", "TrueNAS", Severity.HIGH),
    ("proxmox", "Proxmox VE", Severity.HIGH),
    ("unifi", "UniFi", Severity.MEDIUM),
    ("gitea", "Gitea", Severity.MEDIUM),
    ("zabbix", "Zabbix", Severity.HIGH),
    ("nagios", "Nagios", Severity.HIGH),
    ("tomcat", "Tomcat 管理界面", Severity.HIGH),
    ("weblogic", "WebLogic 控制台", Severity.HIGH),
    ("supervisor", "Supervisor", Severity.HIGH),
    ("solr", "Solr", Severity.HIGH),
    ("activemq", "ActiveMQ", Severity.HIGH),
]

REQUIRED_HEADERS = {
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}

# --deep 检查的固定路径：路径 -> (判定标记, 级别, 标题, 修复)
DEEP_PATHS: dict[str, tuple[str, Severity, str, str]] = {
    "/.git/config": ("[core]", Severity.CRITICAL, "Git 配置可被下载", "禁止访问 .git 目录"),
    "/.env": ("=", Severity.CRITICAL, ".env 可被下载", "禁止访问点文件，并轮换已泄露的密钥"),
    "/server-status": ("server status", Severity.HIGH, "Apache server-status 暴露", "关闭 server-status 或限制来源"),
    "/actuator/env": ("propertysources", Severity.HIGH, "Spring Actuator 环境变量暴露", "关闭或加认证，限制来源"),
    "/phpinfo.php": ("phpinfo", Severity.HIGH, "phpinfo 页面暴露", "删除 phpinfo 文件"),
    "/.DS_Store": ("bud1", Severity.MEDIUM, ".DS_Store 可被下载", "禁止访问 .DS_Store"),
    "/debug/pprof/": ("pprof", Severity.HIGH, "Go pprof 调试接口暴露", "关闭 pprof 或限制来源"),
    "/server-info": ("server settings", Severity.HIGH, "Apache server-info 暴露", "关闭 mod_info 或限制来源"),
}


@dataclass
class HttpResponse:
    status: int = 0
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    body: str = ""
    error: str | None = None


def fetch(
    host: str, port: int, tls: bool = False, timeout: float = 3.0, path: str = "/"
) -> HttpResponse:
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=context)
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("GET", path, headers={"User-Agent": "expo-scan", "Accept": "*/*"})
        response = connection.getresponse()
        body = response.read(65536).decode("utf-8", "replace")
        headers = {key.lower(): value for key, value in response.getheaders()}
        cookies = response.msg.get_all("Set-Cookie") or []
        return HttpResponse(status=response.status, headers=headers, cookies=cookies, body=body)
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return HttpResponse(error=str(exc))
    finally:
        connection.close()


def fingerprint(response: HttpResponse) -> tuple[str, Severity] | None:
    title = " ".join(re.findall(r"<title[^>]*>(.*?)</title>", response.body, re.I | re.S)[:1])
    generator = " ".join(
        re.findall(r'<meta[^>]+name=["\']?generator["\']?[^>]+content=["\']?([^"\'>]+)', response.body, re.I)[:1]
    )
    haystack = " ".join(
        [
            response.headers.get("server", ""),
            response.headers.get("x-powered-by", ""),
            title,
            generator,
            " ".join(response.cookies),
        ]
    ).lower()
    for keyword, name, severity in FINGERPRINTS:
        if keyword in haystack:
            return name, severity
    return None


def _cookie_findings(target: str, response: HttpResponse, tls: bool) -> list[Finding]:
    problems: list[str] = []
    for cookie in response.cookies:
        name = cookie.split("=", 1)[0].strip()
        lowered = cookie.lower()
        if tls and "secure" not in lowered:
            problems.append(f"{name} 缺少 Secure")
        if "httponly" not in lowered:
            problems.append(f"{name} 缺少 HttpOnly")
        if "samesite" not in lowered:
            problems.append(f"{name} 缺少 SameSite")
    if not problems:
        return []
    return [
        Finding(
            code="EXPO-HTTP-COOKIE",
            severity=Severity.LOW,
            target=target,
            title="Cookie 缺少安全属性",
            evidence="；".join(sorted(set(problems))[:6]),
            fix="为 Cookie 设置 Secure、HttpOnly、SameSite",
            category="http",
        )
    ]


def analyze(target: str, response: HttpResponse, tls: bool, port: int) -> list[Finding]:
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
                evidence=", ".join(
                    filter(None, [server and f"Server: {server}", powered and f"X-Powered-By: {powered}"])
                ),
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

    # 明文 HTTP 没有跳到 HTTPS
    if not tls and response.status < 400:
        location = response.headers.get("location", "")
        if not location.lower().startswith("https://"):
            severity = Severity.MEDIUM if port == 80 else Severity.LOW
            findings.append(
                Finding(
                    code="EXPO-HTTP-NO-REDIRECT",
                    severity=severity,
                    target=target,
                    title="明文 HTTP 没有跳转到 HTTPS",
                    evidence=f"HTTP {response.status}，Location={location or '无'}",
                    fix="把所有 HTTP 请求 301 到 HTTPS",
                    category="http",
                )
            )

    # CORS 通配
    allow_origin = response.headers.get("access-control-allow-origin", "")
    allow_credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"
    if allow_origin == "*":
        findings.append(
            Finding(
                code="EXPO-HTTP-CORS",
                severity=Severity.HIGH if allow_credentials else Severity.LOW,
                target=target,
                title="CORS 允许任意来源" + ("（且允许携带凭证）" if allow_credentials else ""),
                evidence=f"Access-Control-Allow-Origin: *，credentials={allow_credentials}",
                fix="改为白名单来源；不要与 credentials 同时使用 *",
                category="http",
            )
        )

    findings.extend(_cookie_findings(target, response, tls))
    return findings


def probe_deep(host: str, port: int, tls: bool, timeout: float = 3.0) -> list[Finding]:
    """只探测固定几个高价值路径，命中标记才报，避免 SPA 误报。

    五个路径并发请求，最坏情况从 5×timeout 降到约 1×timeout。
    """
    target = f"{host}:{port}"
    paths = list(DEEP_PATHS)

    def probe(path: str):
        return path, fetch(host, port, tls=tls, timeout=timeout, path=path)

    responses = {}
    with ThreadPoolExecutor(max_workers=min(5, len(paths))) as pool:
        for path, response in pool.map(probe, paths):
            responses[path] = response

    findings: list[Finding] = []
    for path in paths:
        response = responses[path]
        marker, severity, title, fix = DEEP_PATHS[path]
        if response.error or response.status != 200:
            continue
        body = response.body.lower()
        if marker not in body:
            continue
        if path == "/.env" and "<html" in body:
            continue
        findings.append(
            Finding(
                code=f"EXPO-DEEP-{path.strip('/').replace('/', '-').replace('.', '')}",
                severity=severity,
                target=target,
                title=title,
                evidence=f"GET {path} 返回 200 且命中特征（{len(response.body)} bytes）",
                fix=fix,
                category="http",
            )
        )
    return findings
