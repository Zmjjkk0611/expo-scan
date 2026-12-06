"""本机监听面：Linux /proc，macOS lsof，Windows netstat。

解析函数都是纯函数，方便测试；拿不到数据时返回空列表。
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class LocalListener:
    port: int
    address: str
    wildcard: bool


def _decode_address(raw: str, ipv6: bool) -> tuple[str, bool]:
    import ipaddress
    import struct

    order = ">" if sys.byteorder == "big" else "<"
    if ipv6:
        raw = raw.zfill(32)
        packed = b"".join(
            struct.pack(order + "I", int(raw[index : index + 8], 16))
            for index in range(0, 32, 8)
        )
        address = str(ipaddress.IPv6Address(packed))
        return address, address == "::"

    value = int(raw, 16)
    if value == 0:
        return "0.0.0.0", True
    packed = struct.pack(order + "I", value)
    address = ".".join(str(byte) for byte in packed)
    return address, address == "0.0.0.0"


def _dedupe(items: list[LocalListener]) -> list[LocalListener]:
    return sorted(set(items), key=lambda item: (item.port, item.address))


def _from_proc(path_root: Path) -> list[LocalListener]:
    found: list[LocalListener] = []
    for name, ipv6 in (("tcp", False), ("tcp6", True)):
        try:
            lines = (path_root / name).read_text(encoding="ascii", errors="replace").splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 4 or fields[3] != "0A":  # 0A = LISTEN
                continue
            local = fields[1]
            if ":" not in local:
                continue
            raw_ip, raw_port = local.rsplit(":", 1)
            try:
                port = int(raw_port, 16)
            except ValueError:
                continue
            address, wildcard = _decode_address(raw_ip, ipv6)
            found.append(LocalListener(port=port, address=address, wildcard=wildcard))
    return found


def parse_lsof(text: str) -> list[LocalListener]:
    """解析 `lsof -nP -iTCP -sTCP:LISTEN` 的输出。"""
    found: list[LocalListener] = []
    for line in text.splitlines():
        if "TCP" not in line:
            continue
        tokens = line.split()
        try:
            tcp_index = tokens.index("TCP")
            endpoint = tokens[tcp_index + 1]
        except (ValueError, IndexError):
            continue
        endpoint = endpoint.split()[0]
        if endpoint.endswith("(LISTEN)"):
            endpoint = endpoint[: -len("(LISTEN)")]
        endpoint = endpoint.strip().rstrip(",")
        host, _, port_text = endpoint.rpartition(":")
        if not port_text.isdigit():
            continue
        port = int(port_text)
        host = host.strip("[]")
        wildcard = host in {"*", "0.0.0.0", "", "::"}
        found.append(LocalListener(port=port, address=host or "*", wildcard=wildcard))
    return _dedupe(found)


def parse_netstat(text: str) -> list[LocalListener]:
    """解析 Windows `netstat -ano -p tcp` 的输出。"""
    found: list[LocalListener] = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 4 or fields[0].upper() != "TCP":
            continue
        if "LISTEN" not in fields[3].upper():
            continue
        endpoint = fields[1]
        host, _, port_text = endpoint.rpartition(":")
        if not port_text.isdigit():
            continue
        host = host.strip("[]")
        wildcard = host in {"0.0.0.0", "::", "", "*"}
        found.append(LocalListener(port=int(port_text), address=host or "0.0.0.0", wildcard=wildcard))
    return _dedupe(found)


def _run(command: list[str], timeout: float = 3.0) -> str:
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout


def listeners(path_root: Path = Path("/proc/net")) -> list[LocalListener]:
    found = _from_proc(path_root)
    if found:
        return _dedupe(found)
    if sys.platform == "darwin":
        return parse_lsof(_run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"]))
    if sys.platform.startswith("win"):
        return parse_netstat(_run(["netstat", "-ano", "-p", "tcp"]))
    return []
