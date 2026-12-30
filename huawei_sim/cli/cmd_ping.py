"""ping, tracert e display arp de verdade.

Nada aqui é inventado: o ping e o tracert usam a pilha IP da VM (os comandos ping/traceroute do Linux), com os
endereços e rotas que a configuração aplicou nas placas (hostnet.py). O display arp lê a tabela de vizinhos do
kernel. Fora da VM (Docker, Windows, Ubuntu) os comandos usam a rede da própria máquina.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import shutil

from .engine import ALL_VIEWS, ERR_WRONG_PARAM, TYPES, CliError, ParamType
from .fmt import short_if

TYPES["PINGARGS"] = ParamType("STRING<1-255>", lambda t: t, rest=True)

REPLY_RE = re.compile(r"bytes from ([0-9a-fA-F:.]+)(?: \([^)]*\))?: icmp_seq=(\d+) (?:ttl|hlim)=(\d+) time=([\d.]+) ms")


async def _exec(*cmd, timeout: float) -> tuple[int, str]:
    """Roda um comando do sistema sem travar o simulador (o asyncio continua atendendo BGP, RADIUS etc.)."""
    try:
        p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE,
                                                 stderr=asyncio.subprocess.STDOUT,
                                                 env={**os.environ, "LC_ALL": "C", "LANG": "C"})
    except OSError as e:
        return 127, str(e)
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        p.kill()
        out, _ = await p.communicate()
    return p.returncode if p.returncode is not None else 1, out.decode(errors="replace")


def _local_ips(dev) -> set[str]:
    from .cmd_iface import if_addresses
    ips = set()
    for name in dev.interface_names():
        lines = dev.running.interfaces.get(name, [])
        ips.update(ip for ip, _m, _s in if_addresses(lines))
        ips.update(a.split("/")[0] for a in dev.host_addrs.get(name, []))
        ips.update(ln.split()[2].split("/")[0] for ln in lines if ln.startswith("ipv6 address ") and "/" in ln)
    return {str(ipaddress.ip_address(i)) for i in ips if i}


def canon_if(dev, name: str) -> str | None:
    """'GigabitEthernet0/0/1', 'GE0/0/1', 'gi0/0/1', 'LoopBack0', 'loop0' -> nome completo (ou None)."""
    from .cmd_iface import IF_TYPES
    m = re.fullmatch(r"([A-Za-z-]+)\s*(\d+(?:/\d+)*(?:\.\d+)?)", name.strip())
    if not m:
        return None
    t, num = m.group(1).lower(), m.group(2)
    types = [full for full, _ in IF_TYPES if full.lower().startswith(t)]
    if t == "ge":
        types = ["GigabitEthernet"]
    if len(types) != 1:
        return None
    full = types[0] + num
    return full if full in dev.interface_names() else None


def _if_mac(dev, name: str) -> str:
    mac = dev.hostnet.mac_of(name) if dev.hostnet else None
    return mac or "00e0-fc%02x-%04x" % (dev.if_index(name.split(".")[0]) & 0xff, 0x1000 + dev.if_index(name))


def _iface_arg(c, toks, i) -> tuple[str, int]:
    """-i GigabitEthernet0/0/1 ou -i GigabitEthernet 0/0/1 (como no VRP)."""
    if i >= len(toks):
        raise CliError(ERR_WRONG_PARAM)
    name = toks[i]
    if i + 1 < len(toks) and re.fullmatch(r"\d+(/\d+)*(\.\d+)?", toks[i + 1]) and not re.search(r"\d$", name):
        name, i = name + toks[i + 1], i + 1
    canon = canon_if(c.dev, name)
    if not canon:
        raise CliError("Error: The interface does not exist.")
    return canon, i + 1


def _parse(c, text: str, opts_spec: dict) -> tuple[dict, str]:
    toks = text.split()
    opts, i = {}, 0
    while i < len(toks) - 1 or (i < len(toks) and toks[i].startswith("-")):
        t = toks[i]
        if t == "-i" and "-i" in opts_spec:
            opts["-i"], i = _iface_arg(c, toks, i + 1)
            continue
        if t not in opts_spec or i + 1 >= len(toks):
            raise CliError(ERR_WRONG_PARAM)
        conv = opts_spec[t]
        try:
            opts[t] = conv(toks[i + 1])
        except ValueError:
            raise CliError(ERR_WRONG_PARAM)
        i += 2
    if i != len(toks) - 1:
        raise CliError("Error: Incomplete command found at '^' position.")
    return opts, toks[-1]


def _rng(lo, hi):
    def conv(v):
        n = int(v)
        if not lo <= n <= hi:
            raise ValueError
        return n
    return conv


def _ip4(v):
    return str(ipaddress.IPv4Address(v))


def _ip6(v):
    return str(ipaddress.IPv6Address(v))


def _bind(c, opts, v6: bool) -> list[str]:
    """Origem do pacote: -a (endereço local) ou -i (placa da interface)."""
    args = []
    src = opts.get("-a")
    if src:
        if src not in _local_ips(c.dev):
            raise CliError("Error: The source IP address is not a local address.")
        args += ["-I", src]
    elif "-i" in opts:
        hn = c.dev.hostnet
        nic = hn.nic_of(opts["-i"]) if hn else None
        if nic:
            args += ["-I", nic]
    return args


async def _ping(c, text: str, v6: bool) -> str:
    spec = {"-a": _ip6 if v6 else _ip4, "-c": _rng(1, 4294967295), "-s": _rng(20, 9600), "-t": _rng(0, 65535),
            "-m": _rng(1, 10000), "-i": None}
    if not v6:
        spec["-h"] = _rng(1, 255)
    opts, host = _parse(c, text, spec)
    try:
        dest = str(ipaddress.ip_address(host))
        if (ipaddress.ip_address(dest).version == 6) != v6:
            raise CliError(ERR_WRONG_PARAM)
    except ValueError:
        dest = host                                            # nome: o Linux resolve (DNS da VM)
    count, size = opts.get("-c", 5), opts.get("-s", 56)
    timeout_ms, interval_ms = opts.get("-t", 2000), opts.get("-m", 500)
    exe = shutil.which("ping")
    if not exe:
        raise CliError("Error: The ping function is not available on this device.")
    cmd = [exe, "-n", "-c", str(count), "-s", str(size), "-W", str(max(1, -(-timeout_ms // 1000))),
           "-i", f"{max(interval_ms, 200) / 1000:.3f}"] + (["-6"] if v6 else ["-4"]) + _bind(c, opts, v6)
    if "-h" in opts:
        cmd += ["-t", str(opts["-h"])]
    rc, out = await _exec(*cmd, dest, timeout=count * (interval_ms / 1000 + timeout_ms / 1000) + 5)
    if rc != 0 and re.search(r"(Cannot assign requested address|bind:)", out):
        raise CliError("Error: The source IP address is not a local address.")
    if re.search(r"(unknown host|Name or service not known|Temporary failure in name resolution)", out):
        raise CliError(f"Error: The host name {host} cannot be resolved.")
    replies = {}
    for m in REPLY_RE.finditer(out):
        seq = int(m.group(2))
        replies.setdefault(seq, (m.group(1), int(m.group(3)), max(1, round(float(m.group(4))))))
    shown = dest if dest != host else host
    lines = [f"  PING {shown}{' ' if v6 else ''}: {size}  data bytes, press CTRL_C to break"]
    for seq in range(1, count + 1):
        r = replies.get(seq)
        if not r:
            lines.append("    Request time out")
        elif v6:
            lines += [f"    Reply from {r[0]}", f"    bytes={size} Sequence={seq} hop limit={r[1]}  time = {r[2]} ms"]
        else:
            lines.append(f"    Reply from {r[0]}: bytes={size} Sequence={seq} ttl={r[1]} time={r[2]} ms")
    got = sum(1 for s in range(1, count + 1) if s in replies)
    lines += ["", f"  --- {shown} ping statistics ---", f"    {count} packet(s) transmitted",
              f"    {got} packet(s) received", f"    {(count - got) * 100 / count:.2f}% packet loss"]
    if got:
        t = [replies[s][2] for s in range(1, count + 1) if s in replies]
        lines.append(f"    round-trip min/avg/max = {min(t)}/{round(sum(t) / len(t))}/{max(t)} ms")
    return "\n".join(lines)


async def ping(c, a):
    return await _ping(c, a["args"], v6=False)


async def ping6(c, a):
    return await _ping(c, a["args"], v6=True)


HOP_RE = re.compile(r"^\s*(\d+)\s+(.*)$")


async def _tracert(c, text: str, v6: bool) -> str:
    spec = {"-a": _ip6 if v6 else _ip4, "-f": _rng(1, 255), "-m": _rng(1, 255), "-p": _rng(1, 65535),
            "-q": _rng(1, 65535), "-w": _rng(1, 65535)}
    opts, host = _parse(c, text, spec)
    exe = shutil.which("traceroute")
    if not exe:
        raise CliError("Error: The tracert function is not available on this device.")
    first, maxh, q, wait_ms = opts.get("-f", 1), opts.get("-m", 30), opts.get("-q", 3), opts.get("-w", 5000)
    if first > maxh:
        raise CliError("Error: The first TTL must be less than or equal to the maximum TTL.")
    cmd = [exe, "-n", "-6" if v6 else "-4", "-f", str(first), "-m", str(maxh), "-q", str(q),
           "-w", f"{max(1, wait_ms // 1000)}"]
    if "-p" in opts:
        cmd += ["-p", str(opts["-p"])]
    if "-a" in opts:
        if opts["-a"] not in _local_ips(c.dev):
            raise CliError("Error: The source IP address is not a local address.")
        cmd += ["-s", opts["-a"]]
    rc, out = await _exec(*cmd, host, "40", timeout=maxh * q * max(1, wait_ms / 1000) + 10)
    if re.search(r"(Name or service not known|Cannot handle \"host\"|unknown host)", out):
        raise CliError(f"Error: The host name {host} cannot be resolved.")
    head = out.splitlines()[0] if out else ""
    m = re.search(r"traceroute to \S+ \(([^)]+)\)", head)
    dest = m.group(1) if m else host
    lines = [f" traceroute to  {host}({dest}), max hops: {maxh} ,packet length: 40,press CTRL_C to break"]
    for ln in out.splitlines()[1:]:
        hm = HOP_RE.match(ln)
        if not hm:
            continue
        parts, toks = [], hm.group(2).split()
        i = 0
        while i < len(toks):
            t = toks[i]
            if t == "*":
                parts.append("*")
            elif i + 1 < len(toks) and toks[i + 1] == "ms":
                parts.append(f"{max(1, round(float(t)))} ms")
                i += 1
            elif t.startswith("!"):
                parts.append(t)
            else:
                parts.append(t)                        # endereço do salto
            i += 1
        lines.append(f" {hm.group(1)} " + "  ".join(parts))
    if len(lines) == 1:                         # sem rota para o destino: o VRP mostra os saltos sem resposta
        lines += [f" {ttl} " + "  ".join(["*"] * q) for ttl in range(first, maxh + 1)]
    return "\n".join(lines)


async def tracert(c, a):
    return await _tracert(c, a["args"], v6=False)


async def tracert6(c, a):
    return await _tracert(c, a["args"], v6=True)


# ------------------------------------------------------------------ display arp
def _mac(m: str) -> str:
    h = m.replace(":", "").lower()
    return f"{h[0:4]}-{h[4:8]}-{h[8:12]}" if len(h) == 12 else m


async def _kernel_neighbors() -> list[dict]:
    exe = shutil.which("ip")
    if not exe:
        return []
    rc, out = await _exec(exe, "-j", "-4", "neigh", "show", timeout=5)
    if rc != 0:
        return []
    try:
        return json.loads(out or "[]")
    except ValueError:
        return []


async def d_arp(c, a):
    from .cmd_iface import if_addresses
    dev, hn = c.dev, c.dev.hostnet
    only = a.get("ifname")
    if only:
        only = canon_if(dev, only)
        if not only:
            raise CliError("Error: The interface does not exist.")
    rows = []                                                  # (ip, mac, expire, type, interface)
    for name in dev.interface_names():
        if only and name != only:
            continue
        lines = dev.running.interfaces.get(name, [])
        ips = [ip for ip, _m, _s in if_addresses(lines)] + [x.split("/")[0] for x in dev.host_addrs.get(name, [])]
        if not ips or name.startswith(("LoopBack", "NULL", "Virtual-Template")):
            continue
        for ip in ips:
            rows.append((ip, _mac(_if_mac(dev, name).replace("-", "")), "", "I -", name))
    dynamic = static = 0
    if hn and a.get("kind") != "interface":
        rev = {nic: sim for sim, nic in list(hn.map.items()) + list(hn.vlan_links.items())}
        for n in await _kernel_neighbors():
            sim = rev.get(n.get("dev", ""))
            state = n.get("state", [])
            if not sim or not n.get("lladdr") or any(s in ("FAILED", "INCOMPLETE") for s in state):
                continue
            if only and sim != only:
                continue
            if "PERMANENT" in state:
                static += 1
                rows.append((n["dst"], _mac(n["lladdr"]), "", "S--", sim))
            else:
                dynamic += 1
                rows.append((n["dst"], _mac(n["lladdr"]), "20", "D-0", sim))
    kind = a.get("kind")
    if kind == "dynamic":
        rows = [r for r in rows if r[3].startswith("D")]
    elif kind == "static":
        rows = [r for r in rows if r[3].startswith("S")]
    elif kind == "interface":
        rows = [r for r in rows if r[3].startswith("I")]
    rows.sort(key=lambda r: (r[4], int(ipaddress.IPv4Address(r[0]))))
    out = ["IP ADDRESS      MAC ADDRESS     EXPIRE(M) TYPE        INTERFACE      VPN-INSTANCE",
           "                                          VLAN/CEVLAN(SIP/DIP)",
           "------------------------------------------------------------------------------"]
    for ip, mac, exp, typ, itf in rows:
        out.append(f"{ip:<15} {mac:<15} {exp:<9} {typ:<11} {short_if(itf)}")
    nd = sum(1 for r in rows if r[3].startswith("D"))
    ns = sum(1 for r in rows if r[3].startswith("S"))
    ni = sum(1 for r in rows if r[3].startswith("I"))
    out += ["------------------------------------------------------------------------------",
            f"Total:{len(rows):<10}Dynamic:{nd:<8}Static:{ns:<6}Interface:{ni}"]
    return "\n".join(out)


def register(r):
    from .engine import KW_HELP, PARAM_HELP
    KW_HELP.setdefault("tracert", "Trace route function")
    KW_HELP.setdefault("arp", "ARP")
    KW_HELP.setdefault("all", "All entries")
    KW_HELP.setdefault("dynamic", "Dynamic entries")
    KW_HELP.setdefault("static", "Static entries")
    PARAM_HELP.setdefault("args", "[-a source-ip | -c count | -s packetsize | -t timeout | -m interval | "
                                  "-i interface]* host")
    r.cmd(ALL_VIEWS, "ping {args:PINGARGS}", ping, level=0)
    r.cmd(ALL_VIEWS, "ping ipv6 {args:PINGARGS}", ping6, level=0)
    r.cmd(ALL_VIEWS, "tracert {args:PINGARGS}", tracert, level=0)
    r.cmd(ALL_VIEWS, "tracert ipv6 {args:PINGARGS}", tracert6, level=0)
    r.cmd(ALL_VIEWS, "display arp [(all|dynamic|static)=kind]", d_arp)
    r.cmd(ALL_VIEWS, "display arp interface {ifname:IFNAME}", d_arp)
