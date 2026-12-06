"""TLS 检查：证书有效性、到期时间、协议版本、弱加密套件。

只做握手，不发送任何应用数据。
"""
from __future__ import annotations

import datetime as dt
import socket
import ssl
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .findings import Finding, Severity

WEAK_CIPHER_MARKERS = ("RC4", "3DES", "DES_", "_DES", "EXPORT", "MD5", "NULL")


@dataclass
class TlsInfo:
    version: str = ""
    cipher: str = ""
    not_after: str = ""
    days_left: int | None = None
    verified: bool = False
    errors: list[str] | None = None


def classify_error(message: str) -> str:
    """把证书校验错误归类成一句人话（纯函数，方便测试）。"""
    text = message.lower()
    if "expired" in text:
        return "证书已过期"
    if "hostname" in text or "match" in text:
        return "证书与域名不匹配"
    if "self-signed" in text or "self signed" in text:
        return "自签名证书"
    return "证书校验失败"


def _decode_der(der: bytes) -> dict:
    if not der:
        return {}
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False, encoding="ascii") as handle:
        handle.write(pem)
        path = handle.name
    try:
        return ssl._ssl._test_decode_cert(path)  # type: ignore[attr-defined]
    except Exception:
        return {}
    finally:
        Path(path).unlink(missing_ok=True)


def _verified_handshake(host: str, port: int, timeout: float):
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert() or {}, tls.version() or "", tls.cipher()


def _unverified_probe(host: str, port: int, timeout: float):
    """证书校验失败时再看一眼：拿到版本、套件和证书内容。"""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True) or b""
            return _decode_der(der), tls.version() or "", tls.cipher()


def inspect(host: str, port: int, timeout: float = 3.0) -> tuple[list[Finding], TlsInfo]:
    target = f"{host}:{port}"
    info = TlsInfo(errors=[])
    findings: list[Finding] = []
    cert: dict = {}

    try:
        cert, info.version, cipher = _verified_handshake(host, port, timeout)
        info.verified = True
        info.cipher = cipher[0] if cipher else ""
    except ssl.SSLCertVerificationError as exc:
        info.verified = False
        reason = classify_error(str(exc))
        info.errors = [reason]
        findings.append(
            Finding(
                code="EXPO-TLS-INVALID",
                severity=Severity.MEDIUM,
                target=target,
                title=f"TLS 证书不可信（{reason}）",
                evidence=str(exc),
                fix="使用受信任 CA 签发的证书（如 Let's Encrypt）",
                category="tls",
            )
        )
        try:
            cert, info.version, cipher = _unverified_probe(host, port, timeout)
            info.cipher = cipher[0] if cipher else ""
        except (OSError, ssl.SSLError):
            return findings, info
    except (OSError, ssl.SSLError) as exc:
        info.errors = [str(exc)]
        return findings, info

    not_after = cert.get("notAfter", "")
    if not_after:
        info.not_after = not_after
        try:
            expiry = ssl.cert_time_to_seconds(not_after)
            days = int((expiry - dt.datetime.now(dt.timezone.utc).timestamp()) // 86400)
            info.days_left = days
            if 0 <= days <= 14:
                findings.append(
                    Finding(
                        code="EXPO-TLS-EXPIRING",
                        severity=Severity.MEDIUM,
                        target=target,
                        title=f"证书将在 {days} 天后过期",
                        evidence=f"notAfter={not_after}",
                        fix="续期证书，并检查自动续期是否正常",
                        category="tls",
                    )
                )
        except (ValueError, OverflowError):
            info.errors = (info.errors or []) + ["无法解析证书到期时间"]

    if info.version in {"TLSv1", "TLSv1.1"}:
        findings.append(
            Finding(
                code="EXPO-TLS-LEGACY",
                severity=Severity.HIGH,
                target=target,
                title=f"仍支持过时协议 {info.version}",
                evidence=f"协商结果 {info.version} / {info.cipher}",
                fix="只允许 TLS 1.2+（如 nginx: ssl_protocols TLSv1.2 TLSv1.3）",
                category="tls",
            )
        )

    if info.cipher and any(marker in info.cipher.upper() for marker in WEAK_CIPHER_MARKERS):
        findings.append(
            Finding(
                code="EXPO-TLS-WEAK-CIPHER",
                severity=Severity.HIGH,
                target=target,
                title="协商到了弱加密套件",
                evidence=f"cipher={info.cipher}",
                fix="禁用 RC4/3DES/EXPORT 等弱套件，优先 AEAD（AES-GCM/ChaCha20）",
                category="tls",
            )
        )
    return findings, info
