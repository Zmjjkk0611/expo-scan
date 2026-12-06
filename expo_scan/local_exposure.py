"""本机监听面：解析 /proc/net/tcp，看谁绑在所有网卡上。

Linux 才有 /proc；其它系统返回空，不影响其它检查。
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class LocalListener:
    port: int
    address: str
    wildcard: bool


def _decode_address(raw: str, ipv6: bool) -> tuple[str, bool]:
    if ipv6:
        chunks = [raw[i : i + 8] for i in range(0, 32, 8)]
        parts = []
        for chunk in chunks:
            words = [chunk[i : i + 4] for i in range(0, 8, 4)]
            for word in words:
                parts.append(f"{(int(word, 16) & 0xFF):02x}{(int(word, 16) >> 8) & 0xFF:02x}")
        packed = b"".join(bytes.fromhex(p) for p in parts)
        try:
            import ipaddress

            address = str(ipaddress.IPv6Address(packed))
        except Exception:
            address = raw
        return address, address == "::"

    value = int(raw, 16)
    if value == 0:
        return "0.0.0.0", True
    packed = struct.pack("<I", value)
    address = ".".join(str(b) for b in packed)
    return address, address == "0.0.0.0"


def listeners(path_root: Path = Path("/proc/net")) -> list[LocalListener]:
    found: list[LocalListener] = []
    for name, ipv6 in (("tcp", False), ("tcp6", True)):
        path = path_root / name
        try:
            lines = path.read_text(encoding="ascii", errors="replace").splitlines()[1:]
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
    return sorted(found, key=lambda item: (item.port, item.address))
