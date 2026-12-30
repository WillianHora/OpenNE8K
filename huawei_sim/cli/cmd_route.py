"""Rotas estáticas (ip/ipv6 route-static) e display ip/ipv6 routing-table."""
from __future__ import annotations

import ipaddress

from .cmd_iface import if_addresses
from .engine import ALL_VIEWS, TYPES, CliError, ParamType, _int_range

TYPES["PLEN6"] = ParamType("INTEGER<0-128>", _int_range(0, 128))


def _net(ip, mask=None, plen=None) -> str:
    if plen is not None:
        return str(ipaddress.IPv6Network(f"{ip}/{plen}", strict=False))
    return str(ipaddress.IPv4Network(f"{ip}/{mask}", strict=False))


def _add(c, prefix, nh, desc):
    routes = c.cfg().static_routes
    for r in routes:
        if r["prefix"] == prefix and r["nh"] == nh:
            r["description"] = desc or r.get("description", "")
            return
    routes.append({"prefix": prefix, "nh": nh, "description": desc or ""})


def _del(c, prefix, nh):
    routes = c.cfg().static_routes
    keep = [r for r in routes if not (r["prefix"] == prefix and (nh is None or r["nh"] == nh))]
    if len(keep) == len(routes):
        raise CliError("Error: The static route does not exist.")
    routes[:] = keep


def route4(c, a):
    _add(c, _net(a["ip"], a["mask"]), "NULL0" if "null" in a else a["nh"], a.get("text"))


def undo_route4(c, a):
    _del(c, _net(a["ip"], a["mask"]), "NULL0" if "null" in a else a.get("nh"))


def route6(c, a):
    nh = "NULL0" if "null" in a else str(ipaddress.IPv6Address(a["nh6"]))
    _add(c, _net(a["prefix"], plen=a["plen"]), nh, a.get("text"))


def undo_route6(c, a):
    nh = "NULL0" if "null" in a else (str(ipaddress.IPv6Address(a["nh6"])) if "nh6" in a else None)
    _del(c, _net(a["prefix"], plen=a["plen"]), nh)


# ------------------------------------------------------------------ tabela
def routes(dev, version: int) -> list[tuple]:
    """[(rede, proto, pref, cost, flags, next-hop, interface)] a partir da config, DHCP e BGP."""
    out, connected = [], []
    for name in dev.interface_names():
        lines = dev.running.interfaces.get(name, [])
        if not dev.if_oper_up(name):
            continue
        addrs = []
        if version == 4:
            addrs = [f"{ip}/{mask}" for ip, mask, _ in if_addresses(lines)] + dev.host_addrs.get(name, [])
        else:
            addrs = [ln.split()[2] for ln in lines if ln.startswith("ipv6 address ") and "/" in ln]
        for a in addrs:
            try:
                itf = ipaddress.ip_interface(a)
            except ValueError:
                continue
            connected.append((itf.network, name))
            lo = "127.0.0.1" if version == 4 else "::1"
            if itf.network.prefixlen == itf.max_prefixlen:          # /32 (LoopBack): como no VRP, via 127.0.0.1
                out.append((itf.network, "Direct", 0, 0, "D", lo, name))
                continue
            out.append((itf.network, "Direct", 0, 0, "D", str(itf.ip), name))
            out.append((ipaddress.ip_network(f"{itf.ip}/{itf.max_prefixlen}"), "Direct", 0, 0, "D", lo, name))
            if version == 4 and itf.network.prefixlen <= 30:        # broadcast da sub-rede
                out.append((ipaddress.ip_network(f"{itf.network.broadcast_address}/32"), "Direct", 0, 0, "D",
                            lo, name))

    def iface_for(nh):
        try:
            addr = ipaddress.ip_address(nh)
        except ValueError:
            return "-"
        hit = [n for net, n in connected if addr in net]
        return hit[0] if hit else "-"

    if version == 4:
        for pfx in ("127.0.0.0/8", "127.0.0.1/32", "127.255.255.255/32", "255.255.255.255/32"):
            out.append((ipaddress.ip_network(pfx), "Direct", 0, 0, "D", "127.0.0.1", "InLoopBack0"))
    else:
        out.append((ipaddress.ip_network("::1/128"), "Direct", 0, 0, "D", "::1", "InLoopBack0"))
    for r in dev.running.static_routes:
        net = ipaddress.ip_network(r["prefix"])
        if net.version == version and r["nh"] == "NULL0":       # rota de descarte (segura o bloco para o BGP)
            out.append((net, "Static", 60, 0, "DB", "0.0.0.0" if version == 4 else "::", "NULL0"))
        elif net.version == version:
            out.append((net, "Static", 60, 0, "RD", r["nh"], iface_for(r["nh"])))
    sp = dev.bgp
    if sp is not None:
        af = "ipv4" if version == 4 else "ipv6"
        for prefix, attrs, best, local in sp.table(af):
            if best and not local:
                nh = attrs.get("next_hop", "")
                out.append((ipaddress.ip_network(prefix), "IBGP" if attrs.get("ibgp") else "EBGP", 255,
                            attrs.get("med") or 0, "RD", nh, iface_for(nh)))
    return sorted(out, key=lambda r: (int(r[0].network_address), r[0].prefixlen))


HEAD = ["Route Flags: R - relay, D - download to fib, T - to vpn-instance, B - black hole route",
        "------------------------------------------------------------------------------"]


PROTO_FILTER = {"bgp": ("EBGP", "IBGP"), "static": ("Static",), "direct": ("Direct",)}


def d_routing(c, a):
    rows = routes(c.dev, 4)
    if a.get("proto"):
        rows = [r for r in rows if r[1] in PROTO_FILTER[a["proto"]]]
    dests = len({r[0] for r in rows})
    out = HEAD + ["Routing Table : _public_", f"         Destinations : {dests:<8} Routes : {len(rows)}", "",
                  "Destination/Mask    Proto   Pre  Cost        Flags NextHop         Interface", ""]
    for net, proto, pre, cost, flags, nh, itf in rows:
        out.append(f"{str(net):>19} {proto:<7} {pre:<4} {cost:<11} {flags:<5} {nh:<15} {itf}")
    return "\n".join(out)


def d_routing6(c, a):
    rows = routes(c.dev, 6)
    if a.get("proto"):
        rows = [r for r in rows if r[1] in PROTO_FILTER[a["proto"]]]
    out = HEAD + ["Routing Table : _public_", f"         Destinations : {len({r[0] for r in rows})}   "
                  f"Routes : {len(rows)}", ""]
    for net, proto, pre, cost, flags, nh, itf in rows:
        out += [f" Destination  : {str(net.network_address).upper():<40} PrefixLength : {net.prefixlen}",
                f" NextHop      : {nh.upper():<40} Preference   : {pre}",
                f" Cost         : {cost:<40} Protocol     : {proto}",
                f" RelayNextHop : {'::':<40} TunnelID     : 0x0",
                f" Interface    : {itf:<40} Flags        : {flags}", ""]
    return "\n".join(out).rstrip()


def register(r):
    r.cmd("system", "ip route-static {ip:IPV4} {mask:MASK} {nh:IPV4} [description {text:REST}]", route4,
          level=2, cfg=True)
    r.cmd("system", "undo ip route-static {ip:IPV4} {mask:MASK} [{nh:IPV4}]", undo_route4, level=2, cfg=True)
    r.cmd("system", "ip route-static {ip:IPV4} {mask:MASK} (NULL0)=null [description {text:REST}]", route4,
          level=2, cfg=True)
    r.cmd("system", "undo ip route-static {ip:IPV4} {mask:MASK} (NULL0)=null", undo_route4, level=2, cfg=True)
    r.cmd("system", "ipv6 route-static {prefix:IPV6} {plen:PLEN6} (NULL0)=null [description {text:REST}]", route6,
          level=2, cfg=True)
    r.cmd("system", "undo ipv6 route-static {prefix:IPV6} {plen:PLEN6} (NULL0)=null", undo_route6, level=2,
          cfg=True)
    r.cmd("system", "ipv6 route-static {prefix:IPV6} {plen:PLEN6} {nh6:IPV6} [description {text:REST}]", route6,
          level=2, cfg=True)
    r.cmd("system", "undo ipv6 route-static {prefix:IPV6} {plen:PLEN6} [{nh6:IPV6}]", undo_route6, level=2, cfg=True)
    r.cmd(ALL_VIEWS, "display ip routing-table [protocol (bgp|static|direct)=proto]", d_routing)
    r.cmd(ALL_VIEWS, "display ipv6 routing-table [protocol (bgp|static|direct)=proto]", d_routing6)
