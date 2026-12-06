"""目标解析与授权判断。

Expo-scan 只检查「你自己的资产」：默认只扫本机；
扫描公网地址必须显式加 --authorized。
"""
from __future__ import annotations

import functools
import ipaddress
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class Target:
    host: str
    port: int | None = None

    @property
    def display(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host


class TargetError(ValueError):
    pass


def parse_target(spec: str) -> Target:
    """支持 host、host:port、[::1]:port、http(s)://host:port。"""
    text = spec.strip()
    if not text:
        raise TargetError("空的目标")
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.rstrip("/")
    if text.startswith("["):  # [::1]:8080
        host, _, rest = text[1:].partition("]")
        port = rest.lstrip(":")
        if port:
            return Target(host, _parse_port(port))
        return Target(host)
    if text.count(":") > 1:  # 裸 IPv6，不猜端口
        return Target(text)
    if text.endswith(":"):
        text = text[:-1]
    if ":" in text:
        host, _, port = text.rpartition(":")
        if port.isdigit():
            return Target(host, _parse_port(port))
    return Target(text)


def _parse_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise TargetError(f"端口不是数字: {value}") from exc
    if not 1 <= port <= 65535:
        raise TargetError(f"端口越界: {port}")
    return port


@functools.lru_cache(maxsize=256)
def resolve(host: str) -> tuple[str, ...]:
    """解析成 IP；失败时抛 TargetError。结果在单次运行内缓存。"""
    try:
        return (str(ipaddress.ip_address(host)),)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError as exc:
        raise TargetError(f"无法解析 {host}: {exc}") from exc
    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise TargetError(f"无法解析 {host}")
    return tuple(addresses)


def is_local(host: str) -> bool:
    return all(ipaddress.ip_address(a).is_loopback for a in resolve(host))


def is_private(host: str) -> bool:
    return all(
        ipaddress.ip_address(a).is_private
        or ipaddress.ip_address(a).is_loopback
        or ipaddress.ip_address(a).is_link_local
        for a in resolve(host)
    )


def requires_authorization(host: str) -> bool:
    """公网地址默认拒绝，必须 --authorized。"""
    return not is_private(host)


def describe_scope(host: str) -> str:
    addresses = resolve(host)
    if all(ipaddress.ip_address(a).is_loopback for a in addresses):
        return "loopback"
    if all(ipaddress.ip_address(a).is_private for a in addresses):
        return "private"
    return "public"
