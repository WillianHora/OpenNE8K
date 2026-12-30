"""Pools IPv4, prefixos e pools IPv6 (dual-stack)."""
from __future__ import annotations

import ipaddress

from ..state import IpPool, Ipv6Pool, Ipv6Prefix
from .engine import ALL_VIEWS, CliError
from .fmt import hw_mac


# ------------------------------------------------------------------ IPv4
def ip_pool(c, a):
    c.cfg().pools.setdefault(a["name"], IpPool(a["name"]))
    c.enter("pool", a["name"])


def undo_ip_pool(c, a):
    cfg = c.cfg()
    if a["name"] not in cfg.pools:
        raise CliError("Error: The pool does not exist.")
    if any(d.ip_pool == a["name"] for d in cfg.domains.values()):
        raise CliError("Error: The IP pool is being used by a domain.")
    if c.dev.pool_used(a["name"]):
        raise CliError("Error: The IP pool has online users.")
    del cfg.pools[a["name"]]


def _pool(c):
    return c.cfg().pools[c.arg]


def gateway(c, a):
    p = _pool(c)
    p.gateway, p.mask = a["ip"], a["mask"]


def section(c, a):
    s, e = int(ipaddress.IPv4Address(a["start"])), int(ipaddress.IPv4Address(a["end"]))
    if e < s:
        raise CliError(c.caret(c.line, 3, "Error: Wrong parameter found at '^' position."))
    if e - s >= 65536:
        raise CliError("Error: A section can contain a maximum of 65536 addresses.")
    _pool(c).sections[str(a["id"])] = [a["start"], a["end"]]


def undo_section(c, a):
    if _pool(c).sections.pop(str(a["id"]), None) is None:
        raise CliError("Error: The section does not exist.")


def dns(c, a):
    _pool(c).dns = [a[k] for k in ("d1", "d2") if k in a]


# ------------------------------------------------------------------ IPv6
def v6prefix(c, a):
    cfg = c.cfg()
    p = cfg.ipv6_prefixes.get(a["name"])
    if p and p.kind != a["kind"]:
        raise CliError(f"Error: The prefix {a['name']} already exists with type {p.kind}.")
    cfg.ipv6_prefixes.setdefault(a["name"], Ipv6Prefix(a["name"], a["kind"], "",
                                                       64 if a["kind"] == "local" else 56))
    c.enter("v6prefix", a["name"])


def undo_v6prefix(c, a):
    cfg = c.cfg()
    if any(p.prefix == a["name"] for p in cfg.ipv6_pools.values()):
        raise CliError("Error: The prefix is being used by an IPv6 pool.")
    if cfg.ipv6_prefixes.pop(a["name"], None) is None:
        raise CliError("Error: The prefix does not exist.")


def v6prefix_prefix(c, a):
    """VRP8: 'prefix X/L' (local: um /64 por usuário) ou 'prefix X/L delegating-prefix-length N' (delegation, PD)."""
    p = c.cfg().ipv6_prefixes[c.arg]
    net = ipaddress.IPv6Network(a["prefix"], strict=False)
    if p.kind == "local":
        if "len" in a:
            raise CliError("Error: The delegating-prefix-length parameter is valid only for a delegation prefix.")
        length = 64
    else:
        length = a.get("len", 64)
    if net.prefixlen >= length:
        raise CliError(f"Error: The prefix length must be shorter than the delegating prefix length ({length}).")
    p.prefix, p.assign_len = a["prefix"], length


def v6pool(c, a):
    cfg = c.cfg()
    p = cfg.ipv6_pools.get(a["name"])
    if p and p.kind != a["kind"]:
        raise CliError(f"Error: The pool {a['name']} already exists with type {p.kind}.")
    cfg.ipv6_pools.setdefault(a["name"], Ipv6Pool(a["name"], a["kind"]))
    c.enter("v6pool", a["name"])


def undo_v6pool(c, a):
    cfg = c.cfg()
    if any(a["name"] in d.ipv6_pools for d in cfg.domains.values()):
        raise CliError("Error: The IPv6 pool is being used by a domain.")
    if cfg.ipv6_pools.pop(a["name"], None) is None:
        raise CliError("Error: The IPv6 pool does not exist.")


def v6pool_prefix(c, a):
    cfg = c.cfg()
    pfx = cfg.ipv6_prefixes.get(a["pname"])
    pool = cfg.ipv6_pools[c.arg]
    if not pfx:
        raise CliError(f"Error: The prefix {a['pname']} does not exist.")
    if pfx.kind != pool.kind:
        raise CliError(f"Error: The prefix type ({pfx.kind}) does not match the pool type ({pool.kind}).")
    pool.prefix = a["pname"]


def v6pool_dns(c, a):
    c.cfg().ipv6_pools[c.arg].dns = [a[k] for k in ("d1", "d2") if k in a]


# ------------------------------------------------------------------ display
def d_ip_pool(c, a):
    pools = c.dev.running.pools
    if "name" in a:
        if a["name"] not in pools:
            return "Error: The pool does not exist."
        p = pools[a["name"]]
        sess = [s for s in c.dev.sessions.values() if s.pool == p.name]
        if a.get("used"):
            out = ["  -----------------------------------------------------------------",
                   f"  {'Index':<7} {'IP':<16} {'MAC':<15} {'UserID':<8} Username",
                   "  -----------------------------------------------------------------"]
            for i, s in enumerate(sorted(sess, key=lambda s: int(ipaddress.IPv4Address(s.ip))), 1):
                out.append(f"  {i:<7} {s.ip:<16} {hw_mac(s.mac):<15} {s.user_id:<8} {s.username}")
            out.append("  -----------------------------------------------------------------")
            return "\n".join(out)
        out = [f"  Pool-Name      : {p.name}",
               f"  Pool-No        : {list(pools).index(p.name)}",
               "  Lease          : 3 Days 0 Hours 0 Minutes",
               "  Position       : Local           Status           : Unlocked",
               f"  Gateway-0      : {p.gateway or '-':<15} Mask             : {p.mask or '-'}"]
        for i, d in enumerate(p.dns):
            out.append(f"  DNS-Server{i}    : {d}")
        out += ["  -----------------------------------------------------------------------------",
                "  ID    start           end             total  used   idle   conflict  disable",
                "  -----------------------------------------------------------------------------"]
        for sid in sorted(p.sections, key=int):
            st, en = p.sections[sid]
            lo, hi = int(ipaddress.IPv4Address(st)), int(ipaddress.IPv4Address(en))
            tot = hi - lo + 1
            used = sum(1 for s in sess if lo <= int(ipaddress.IPv4Address(s.ip)) <= hi)
            out.append(f"  {sid:<5} {st:<15} {en:<15} {tot:<6} {used:<6} {tot - used:<6} 0         0")
        out.append("  -----------------------------------------------------------------------------")
        return "\n".join(out)
    out = ["  ---------------------------------------------------------------------------",
           f"  {'Pool-Name':<24} {'Pool-No':<8} {'Position':<9} {'Status':<10} {'Total':>7} {'Used':>7}",
           "  ---------------------------------------------------------------------------"]
    for i, p in enumerate(pools.values()):
        out.append(f"  {p.name:<24} {i:<8} {'Local':<9} {'Unlocked':<10} {p.size():>7} {c.dev.pool_used(p.name):>7}")
    out.append("  ---------------------------------------------------------------------------")
    out.append(f"  Total : {len(pools)}")
    return "\n".join(out)


def d_v6pool(c, a):
    cfg = c.dev.running
    pools = cfg.ipv6_pools
    if "name" in a:
        p = pools.get(a["name"])
        if not p:
            return "Error: The IPv6 pool does not exist."
        pfx = cfg.ipv6_prefixes.get(p.prefix)
        return "\n".join([
            f"  Pool name      : {p.name}",
            f"  Pool type      : {p.kind}",
            f"  Prefix name    : {p.prefix or '-'}",
            f"  Prefix         : {pfx.prefix if pfx else '-'}",
            f"  Assign length  : {pfx.assign_len if pfx else '-'}",
            f"  Total          : {pfx.size() if pfx else 0}",
            f"  Used           : {c.dev.v6_used(p.prefix) if pfx else 0}",
            f"  DNS server     : {' '.join(p.dns) or '-'}",
        ])
    out = ["  ---------------------------------------------------------------------------",
           f"  {'Pool-Name':<20} {'Type':<11} {'Prefix':<30} {'Used':>8}",
           "  ---------------------------------------------------------------------------"]
    for p in pools.values():
        pfx = cfg.ipv6_prefixes.get(p.prefix)
        out.append(f"  {p.name:<20} {p.kind:<11} {(pfx.prefix if pfx else '-'):<30} "
                   f"{(c.dev.v6_used(p.prefix) if pfx else 0):>8}")
    out += ["  ---------------------------------------------------------------------------", f"  Total : {len(pools)}"]
    return "\n".join(out)


def d_v6prefix(c, a):
    cfg = c.dev.running
    items = [cfg.ipv6_prefixes[a["name"]]] if a.get("name") in cfg.ipv6_prefixes else (
        [] if "name" in a else list(cfg.ipv6_prefixes.values()))
    if not items:
        return "Error: The prefix does not exist." if "name" in a else "Info: No prefix."
    out = ["  ---------------------------------------------------------------------------",
           f"  {'Prefix-Name':<18} {'Type':<11} {'Prefix':<30} {'Assign':>6} {'Used':>7}",
           "  ---------------------------------------------------------------------------"]
    for p in items:
        out.append(f"  {p.name:<18} {p.kind:<11} {p.prefix or '-':<30} {'/' + str(p.assign_len):>6} "
                   f"{c.dev.v6_used(p.name):>7}")
    out.append("  ---------------------------------------------------------------------------")
    return "\n".join(out)


def register(r):
    ALL = ALL_VIEWS
    r.cmd("system", "ip pool {name:NAME} [bas local]", ip_pool, level=2, cfg=True)
    r.cmd("system", "undo ip pool {name:NAME}", undo_ip_pool, level=2, cfg=True)
    r.cmd("pool", "gateway {ip:IPV4} {mask:MASK}", gateway, level=2, cfg=True)
    r.cmd("pool", "section {id:SECTION} {start:IPV4} {end:IPV4}", section, level=2, cfg=True)
    r.cmd("pool", "undo section {id:SECTION}", undo_section, level=2, cfg=True)
    r.cmd("pool", "dns-server {d1:IPV4} [{d2:IPV4}]", dns, level=2, cfg=True)

    r.cmd("system", "ipv6 prefix {name:NAME} (local|delegation)=kind", v6prefix, level=2, cfg=True)
    r.cmd("system", "undo ipv6 prefix {name:NAME}", undo_v6prefix, level=2, cfg=True)
    r.cmd("v6prefix", "prefix {prefix:IPV6P} [delegating-prefix-length {len:DPLEN}]", v6prefix_prefix, level=2,
          cfg=True)
    r.cmd("system", "ipv6 pool {name:NAME} bas (local|delegation)=kind", v6pool, level=2, cfg=True)
    r.cmd("system", "undo ipv6 pool {name:NAME}", undo_v6pool, level=2, cfg=True)
    r.cmd("v6pool", "prefix {pname:NAME}", v6pool_prefix, level=2, cfg=True)
    r.cmd("v6pool", "dns-server {d1:IPV6} [{d2:IPV6}]", v6pool_dns, level=2, cfg=True)

    r.cmd(ALL, "display ip pool [name {name:NAME} [(used)=used]]", d_ip_pool)
    r.cmd(ALL, "display ipv6 pool [name {name:NAME}]", d_v6pool)
    r.cmd(ALL, "display ipv6 prefix [name {name:NAME}]", d_v6prefix)
