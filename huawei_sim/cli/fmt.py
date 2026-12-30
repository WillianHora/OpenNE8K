"""Formatação usada nas saídas no estilo Huawei."""
import re


def hw_mac(mac: str) -> str:
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "").lower().ljust(12, "0")[:12]
    return f"{h[0:4]}-{h[4:8]}-{h[8:12]}"


def short_if(name: str) -> str:
    return name.replace("GigabitEthernet", "GE")


def hms(sec: int) -> str:
    return f"{sec // 3600}:{(sec % 3600) // 60:02d}:{sec % 60:02d}"


def hl(n: int) -> str:
    """Contador no formato (high,low) usado pela Huawei."""
    return f"({n >> 32},{n & 0xFFFFFFFF})"


SEP = "  " + "-" * 78


def kv(k, v, width=33):
    return f"  {k:<{width}}: {v}"


def link_local(mac: str) -> str:
    """Endereço link-local IPv6 EUI-64 derivado do MAC."""
    import ipaddress
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "").lower().ljust(12, "0")[:12]
    b = bytearray.fromhex(h[:6] + "fffe" + h[6:])
    b[0] ^= 0x02
    return str(ipaddress.IPv6Address(bytes.fromhex("fe80000000000000") + bytes(b)))
