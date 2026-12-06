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
    import ipaddress
    import struct
    import sys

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
    return sorted(set(found), key=lambda item: (item.port, item.address))
