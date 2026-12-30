"""Interfaces (com BAS) e qos-profile."""
from __future__ import annotations

import ipaddress

import re

from .. import ifcfg
from ..ifcfg import if_kind
from ..state import Device, QosProfile
from .engine import ALL_VIEWS, ERR_WRONG_PARAM, TYPES, CliError, ParamType


def expand_if(name: str) -> str:
    n = name.replace(" ", "")
    low = n.lower()
    for short, full in (("gigabitethernet", "GigabitEthernet"), ("ge", "GigabitEthernet"),
                        ("gi", "GigabitEthernet"), ("eth-trunk", "Eth-Trunk"), ("virtual-template", "Virtual-Template"),
                        ("loopback", "LoopBack"), ("xgigabitethernet", "XGigabitEthernet")):
        if low.startswith(short):
            return full + n[len(short):]
    return n


# ------------------------------------------------------------------ interface <tipo><número>
def _ge_label():
    nums = [[int(x) for x in n[len("GigabitEthernet"):].split("/")] for n in Device.DEFAULT_PHYS]
    rng = ["<{}-{}>".format(min(v[i] for v in nums), max(v[i] for v in nums)) for i in range(3)]
    return "/".join(rng) + "[.<1-4094>]"


def _ge_num(t):
    if not re.fullmatch(r"\d+/\d+/\d+(\.\d+)?", t):
        raise ValueError(t)
    if "." in t and not 1 <= int(t.split(".")[1]) <= 4094:
        raise ValueError(t)
    return t


def _trunk_num(t):
    m = re.fullmatch(r"(\d+)(\.(\d+))?", t)
    if not m or int(m[1]) > 511 or (m[3] and not 1 <= int(m[3]) <= 4094):
        raise ValueError(t)
    return t


def _num(lo, hi):
    def conv(t):
        if not re.fullmatch(r"\d+", t) or not lo <= int(t) <= hi:
            raise ValueError(t)
        return str(int(t))
    return conv


TYPES["GEIF"] = ParamType(_ge_label(), _ge_num)
TYPES["TRUNKIF"] = ParamType("<0-511>[.<1-4094>]", _trunk_num)
TYPES["LOOPIF"] = ParamType("<0-2047>", _num(0, 2047))
TYPES["VTIF"] = ParamType("<0-1023>", _num(0, 1023))
TYPES["NULLIF"] = ParamType("<0-0>", _num(0, 0))
TYPES["VTNUM"] = ParamType("INTEGER<0-1023>", _num(0, 1023))
TYPES["VLAN"] = ParamType("INTEGER<1-4094>", _num(1, 4094))
TYPES["MTUV"] = ParamType("INTEGER<46-9600>", _num(46, 9600))


def _v6if(t):
    if "/" not in t:
        raise ValueError(t)
    return str(ipaddress.IPv6Interface(t))


TYPES["IPV6IF"] = ParamType("IPV6_ADDR_MASK<X:X::X:X/M>", _v6if)

IF_TYPES = (("GigabitEthernet", "GEIF"), ("Eth-Trunk", "TRUNKIF"), ("LoopBack", "LOOPIF"),
            ("Virtual-Template", "VTIF"), ("NULL", "NULLIF"))


def _wrong_param(c, idx=1):
    return CliError(c.caret(c.line, idx, ERR_WRONG_PARAM))


def _ifname(c, a):
    name = a["type"] + a["num"]
    if a["type"] == "GigabitEthernet":
        parent = name.split(".")[0]
        if parent not in c.dev.physical_interfaces():
            raise _wrong_param(c)
        if "." in name and parent == c.dev.mgmt_interface():
            raise CliError("Error: The management interface does not support sub-interfaces.")
    return name


def _exists(c, name):
    return name in c.cfg().interfaces or name in c.dev.physical_interfaces()


def interface(c, a):
    name = _ifname(c, a)
    if not _exists(c, name):
        c.cfg().interfaces[name] = []          # interface lógica nova (subinterface, LoopBack, VT, Eth-Trunk)
    c.enter(if_kind(name, c.dev.mgmt_interface()), name)


def undo_interface(c, a):
    name = _ifname(c, a)
    if name in c.dev.physical_interfaces():
        raise CliError("Error: The physical interface cannot be deleted.")
    cfg = c.cfg()
    if name not in cfg.interfaces:
        raise CliError("Error: The interface does not exist.")
    if name.startswith("Virtual-Template"):
        vt = name[len("Virtual-Template"):]
        for other, lines in cfg.interfaces.items():
            if f"pppoe-server bind Virtual-Template {vt}" in lines:
                raise CliError(f"Error: The virtual template is bound to {other}. Unbind it first.")
    if any(s.interface == name for s in c.dev.sessions.values()):
        raise CliError("Error: Users are online on the interface. Cut them first.")
    for sub in [n for n in cfg.interfaces if n.startswith(name + ".")]:
        del cfg.interfaces[sub]
    del cfg.interfaces[name]


def _lines(c):
    return c.cfg().interfaces.setdefault(c.arg, [])


def _set_line(c, prefix, line=None):
    """Comando de valor único: substitui a linha anterior (ou remove, se line=None)."""
    lines = _lines(c)
    keep = [ln for ln in lines if not (ln == prefix or ln.startswith(prefix + " "))]
    if line:
        keep.append(line)
    lines[:] = keep


# ------------------------------------------------------------------ bas
def bas(c, a):
    lines = _lines(c)
    if "bas" not in lines:
        lines.append("bas")
    c.enter("bas", c.arg)


def undo_bas(c, a):
    if any(s.interface == c.arg for s in c.dev.sessions.values()):
        raise CliError("Error: Users are online on the interface. Cut them first.")
    lines = _lines(c)
    lines[:] = [ln for ln in lines if ln != "bas" and not ln.startswith(" ")]


def _set_bas(c, prefix, line=None):
    lines = _lines(c)
    main, _has, sub = ifcfg.split_bas(lines)
    sub = [b for b in sub if not (b == prefix or b.startswith(prefix + " "))]
    if line:
        sub.append(line)
    lines[:] = ifcfg.join_bas(main, True, sub)


def access_type(c, a):
    line = "access-type layer2-subscriber"
    if "pre" in a or "dom" in a:
        line += " default-domain"
        if "pre" in a:
            line += f" pre-authentication {a['pre']}"
        if "dom" in a:
            line += f" authentication {a['dom']}"
    _set_bas(c, "access-type", line)


def undo_access_type(c, a):
    _set_bas(c, "access-type")


def auth_method(c, a):
    methods = [a[k] for k in ("m1", "m2", "m3") if a.get(k)]
    _set_bas(c, "authentication-method", "authentication-method " + " ".join(dict.fromkeys(methods)))


def undo_auth_method(c, a):
    _set_bas(c, "authentication-method")


# ------------------------------------------------------------------ user-vlan e pppoe-server bind
def _vlan_ranges(lines):
    out = []
    for ln in lines:
        t = ln.split()
        if t[:1] == ["user-vlan"] and len(t) >= 2:
            lo = int(t[1])
            out.append((lo, int(t[2]) if len(t) >= 3 else lo))
    return out


def user_vlan(c, a):
    lo = int(a["vlan"])
    hi = int(a.get("vlan2", lo))
    if hi < lo:
        raise _wrong_param(c, 2)
    _check_encap(c, "user-vlan", [(lo, hi)])
    lines = _lines(c)
    ranges = _vlan_ranges(lines)
    if (lo, hi) not in ranges:
        for r_lo, r_hi in ranges:
            if lo <= r_hi and r_lo <= hi:
                raise CliError("Error: The VLAN range overlaps an existing user VLAN range.")
        lines.append(f"user-vlan {lo}" + (f" {hi}" if hi != lo else ""))
    c.enter("uvlan", (c.arg, lo, hi))


def undo_user_vlan(c, a):
    lo = int(a["vlan"])
    hi = int(a.get("vlan2", lo))
    lines = _lines(c)
    line = f"user-vlan {lo}" + (f" {hi}" if hi != lo else "")
    if line not in lines:
        raise CliError("Error: The user VLAN does not exist.")
    lines.remove(line)


# ------------------------------------------------------------------ dot1q / QinQ em subinterface
_KIND_NAME = {"dot1q": "vlan-type dot1q", "dot1q-term": "dot1q termination", "qinq-term": "qinq termination",
              "user-vlan": "user-vlan"}


def _overlap(a, b):
    return a[0] <= b[1] and b[0] <= a[1]


def _check_encap(c, kind, ranges):
    """Um tipo de encapsulamento por subinterface e nenhuma VLAN repetida entre subinterfaces da mesma porta."""
    cfg = c.cfg()
    mine = ifcfg.encapsulation(cfg.interfaces.get(c.arg, []))
    if mine["kind"] and mine["kind"] != kind:
        raise CliError(f"Error: The sub-interface has been configured with {_KIND_NAME[mine['kind']]}. "
                       "Delete the configuration first.")
    want_cv = {"dot1q-term": "dot1q-termination", "qinq-term": "qinq-termination"}.get(kind)
    if mine["control_type"] and mine["control_type"] != want_cv:
        raise CliError(f"Error: The control-vid of the sub-interface is {mine['control_type']}.")
    parent = c.arg.split(".")[0]
    for other, lines in cfg.interfaces.items():
        if other == c.arg or other.split(".")[0] != parent or "." not in other:
            continue
        e = ifcfg.encapsulation(lines)
        for r in ranges:
            for o in e["ranges"]:
                if kind == "qinq-term" and e["kind"] == "qinq-term":
                    clash = _overlap(r[0], o[0]) and _overlap(r[1], o[1])
                else:
                    ra = r[0] if kind == "qinq-term" else r
                    oa = o[0] if e["kind"] == "qinq-term" else o
                    clash = _overlap(ra, oa)
                if clash:
                    raise CliError(f"Error: The VLAN conflicts with the VLAN configured on {other}.")


def _vid_range(c, a, k1, k2, idx):
    lo = int(a[k1])
    hi = int(a.get(k2, lo))
    if hi < lo:
        raise _wrong_param(c, idx)
    return lo, hi


def _fmt_range(r):
    return f"{r[0]}" if r[0] == r[1] else f"{r[0]} to {r[1]}"


def vlan_type_dot1q(c, a):
    vid = int(a["vid"])
    _check_encap(c, "dot1q", [(vid, vid)])
    _set_line(c, "vlan-type dot1q", f"vlan-type dot1q {vid}")


def undo_vlan_type_dot1q(c, a):
    lines = _lines(c)
    cur = [ln for ln in lines if ln.startswith("vlan-type dot1q ")]
    if not cur or ("vid" in a and cur[0] != f"vlan-type dot1q {a['vid']}"):
        raise CliError("Error: The VLAN ID does not exist on the sub-interface.")
    _set_line(c, "vlan-type dot1q")


def control_vid(c, a):
    cvid, enc = int(a["cvid"]), a["enc"]
    lines = _lines(c)
    mine = ifcfg.encapsulation(lines)
    kind = {"dot1q-termination": "dot1q-term", "qinq-termination": "qinq-term"}[enc]
    if mine["kind"] and mine["kind"] != kind:
        raise CliError(f"Error: The sub-interface has been configured with {_KIND_NAME[mine['kind']]}. "
                       "Delete the configuration first.")
    parent = c.arg.split(".")[0]
    for other, olines in c.cfg().interfaces.items():
        if other != c.arg and other.split(".")[0] == parent and \
                ifcfg.encapsulation(olines)["control_vid"] == cvid:
            raise CliError(f"Error: The control-vid has been used by {other}.")
    _set_line(c, "control-vid", f"control-vid {cvid} {enc}")


def undo_control_vid(c, a):
    lines = _lines(c)
    e = ifcfg.encapsulation(lines)
    if e["control_vid"] is None:
        raise CliError("Error: The control-vid does not exist.")
    if e["kind"] in ("dot1q-term", "qinq-term"):
        raise CliError("Error: Delete the termination configuration first.")
    _set_line(c, "control-vid")


def dot1q_termination(c, a):
    r = _vid_range(c, a, "vid", "vid2", 5)
    _check_encap(c, "dot1q-term", [r])
    lines = _lines(c)
    line = f"dot1q termination vid {_fmt_range(r)}"
    if line in lines:
        return
    for o in ifcfg.encapsulation(lines)["ranges"]:
        if _overlap(o, r):
            raise CliError("Error: The VLAN range overlaps an existing termination VLAN range.")
    lines.append(line)


def undo_dot1q_termination(c, a):
    r = _vid_range(c, a, "vid", "vid2", 6)
    lines = _lines(c)
    line = f"dot1q termination vid {_fmt_range(r)}"
    if line not in lines:
        raise CliError("Error: The termination VLAN does not exist.")
    lines.remove(line)


def qinq_termination(c, a):
    pe = _vid_range(c, a, "pe", "pe2", 5)
    ce = _vid_range(c, a, "ce", "ce2", 7 if "pe2" not in a else 9)
    _check_encap(c, "qinq-term", [(pe, ce)])
    lines = _lines(c)
    line = f"qinq termination pe-vid {_fmt_range(pe)} ce-vid {_fmt_range(ce)}"
    if line in lines:
        return
    for o in ifcfg.encapsulation(lines)["ranges"]:
        if _overlap(o[0], pe) and _overlap(o[1], ce):
            raise CliError("Error: The VLAN range overlaps an existing termination VLAN range.")
    lines.append(line)


def undo_qinq_termination(c, a):
    pe = _vid_range(c, a, "pe", "pe2", 6)
    ce = _vid_range(c, a, "ce", "ce2", 8)
    lines = _lines(c)
    line = f"qinq termination pe-vid {_fmt_range(pe)} ce-vid {_fmt_range(ce)}"
    if line not in lines:
        raise CliError("Error: The termination VLAN does not exist.")
    lines.remove(line)


def arp_broadcast(c, a):
    lines = _lines(c)
    if "arp broadcast enable" not in lines:
        lines.append("arp broadcast enable")


def undo_arp_broadcast(c, a):
    lines = _lines(c)
    lines[:] = [ln for ln in lines if ln != "arp broadcast enable"]


def pppoe_bind(c, a):
    vt = a["vt"]
    if f"Virtual-Template{vt}" not in c.cfg().interfaces:
        raise CliError("Error: The virtual template does not exist.")
    _set_line(c, "pppoe-server bind", f"pppoe-server bind Virtual-Template {vt}")


def undo_pppoe_bind(c, a):
    lines = _lines(c)
    if not any(ln.startswith("pppoe-server bind ") for ln in lines):
        raise CliError("Error: The interface is not bound to a virtual template.")
    if any(s.interface == c.arg and s.real for s in c.dev.sessions.values()):
        raise CliError("Error: Users are online on the interface. Cut them first.")
    _set_line(c, "pppoe-server bind")


def ppp_auth_mode(c, a):
    modes = [a[k] for k in ("m1", "m2") if a.get(k)]
    if "auto" in modes and len(modes) > 1:
        raise _wrong_param(c, 3)
    _set_line(c, "ppp authentication-mode", "ppp authentication-mode " + " ".join(dict.fromkeys(modes)))


def undo_ppp_auth_mode(c, a):
    _set_line(c, "ppp authentication-mode")


def mtu(c, a):
    _set_line(c, "mtu", f"mtu {a['mtu']}")


def undo_mtu(c, a):
    _set_line(c, "mtu")


# ------------------------------------------------------------------ IPv6
def ipv6_enable(c, a):
    lines = _lines(c)
    if "ipv6 enable" not in lines:
        lines.append("ipv6 enable")


def undo_ipv6_enable(c, a):
    lines = _lines(c)
    lines[:] = [ln for ln in lines if ln != "ipv6 enable" and not ln.startswith("ipv6 address ")]


def ipv6_address(c, a):
    lines = _lines(c)
    if "ipv6 enable" not in lines:
        raise CliError("Error: Please enable IPv6 on the interface first.")
    if a.get("ll"):
        line = "ipv6 address auto link-local"
    else:
        iface = ipaddress.IPv6Interface(a["prefix6"])
        line = f"ipv6 address {str(iface.ip).upper()}/{iface.network.prefixlen}"
    if line not in lines:
        lines.append(line)


def undo_ipv6_address(c, a):
    lines = _lines(c)
    if a.get("ll"):
        target = ["ipv6 address auto link-local"]
    elif a.get("prefix6"):
        iface = ipaddress.IPv6Interface(a["prefix6"])
        target = [f"ipv6 address {str(iface.ip).upper()}/{iface.network.prefixlen}"]
    else:
        target = [ln for ln in lines if ln.startswith("ipv6 address ")]
    if not any(t in lines for t in target):
        raise CliError("Error: The IPv6 address does not exist.")
    lines[:] = [ln for ln in lines if ln not in target]


# ------------------------------------------------------------------ L3: ip address, shutdown, description
def if_addresses(lines):
    """[(ip, máscara, é_sub)] a partir das linhas de configuração da interface."""
    out = []
    for ln in lines:
        t = ln.split()
        if len(t) >= 4 and t[0] == "ip" and t[1] == "address":
            out.append((t[2], t[3], len(t) > 4 and t[4] == "sub"))
    return out


def is_shutdown(lines):
    return any(ln.strip() == "shutdown" for ln in lines)


def _plen(mask):
    return ipaddress.IPv4Network(f"0.0.0.0/{mask}").prefixlen


def ip_address(c, a):
    cfg = c.cfg()
    new = ipaddress.IPv4Interface(f"{a['ip']}/{a['mask']}")
    if new.ip == new.network.network_address and new.network.prefixlen < 31:
        raise CliError("Error: The specified IP address is invalid.")
    for name, lines in cfg.interfaces.items():
        for ip, mask, _sub in if_addresses(lines):
            if name == c.arg and ip == a["ip"]:
                continue
            other = ipaddress.IPv4Interface(f"{ip}/{mask}")
            if name != c.arg and (other.network.overlaps(new.network)):
                raise CliError(f"Error: The specified address conflicts with another address ({name}).")
    lines = cfg.interfaces.setdefault(c.arg, [])
    if a.get("sub"):
        if not if_addresses(lines):
            raise CliError("Error: Configure the primary IP address first.")
        lines.append(f"ip address {a['ip']} {a['mask']} sub")
        return
    # o endereço principal substitui o anterior (como no VRP)
    keep = [ln for ln in lines if not (ln.startswith("ip address ") and not ln.endswith(" sub"))]
    idx = next((i for i, ln in enumerate(keep) if ln.startswith("ip address ")), len(keep))
    keep.insert(idx, f"ip address {a['ip']} {a['mask']}")
    lines[:] = keep


def dhcp_alloc(c, a):
    lines = c.cfg().interfaces.setdefault(c.arg, [])
    lines[:] = [ln for ln in lines if not ln.startswith("ip address ")] + ["ip address dhcp-alloc"]


def is_dhcp(lines):
    return "ip address dhcp-alloc" in lines


def undo_dhcp_alloc(c, a):
    lines = c.cfg().interfaces.setdefault(c.arg, [])
    if not is_dhcp(lines):
        raise CliError("Error: The interface is not configured to obtain an address through DHCP.")
    lines.remove("ip address dhcp-alloc")


def undo_ip_address(c, a):
    lines = c.cfg().interfaces.setdefault(c.arg, [])
    if is_dhcp(lines) and "ip" not in a:
        lines.remove("ip address dhcp-alloc")
        return
    if not if_addresses(lines):
        raise CliError("Error: The interface has no IP address.")
    if "ip" in a:
        target = [ln for ln in lines if ln.startswith(f"ip address {a['ip']} ")]
        if not target:
            raise CliError("Error: The IP address does not exist.")
        if not target[0].endswith(" sub") and len(if_addresses(lines)) > 1:
            raise CliError("Error: Delete the sub IP addresses first.")
        lines.remove(target[0])
    else:
        lines[:] = [ln for ln in lines if not ln.startswith("ip address ")]


def shutdown(c, a):
    lines = c.cfg().interfaces.setdefault(c.arg, [])
    if "shutdown" not in lines:
        lines.append("shutdown")


def undo_shutdown(c, a):
    lines = c.cfg().interfaces.setdefault(c.arg, [])
    lines[:] = [ln for ln in lines if ln.strip() != "shutdown"]


def description(c, a):
    lines = c.cfg().interfaces.setdefault(c.arg, [])
    lines[:] = [ln for ln in lines if not ln.startswith("description ")]
    lines.insert(0, f"description {a['text'][:242]}")


def undo_description(c, a):
    lines = c.cfg().interfaces.setdefault(c.arg, [])
    lines[:] = [ln for ln in lines if not ln.startswith("description ")]


def _all_interfaces(c):
    return ifcfg.sort_names(c.dev.interface_names(), brief=True)


def _state(c, name, lines):
    """(físico, protocolo) no estilo VRP."""
    if is_shutdown(lines):
        return "*down", "down"
    if name.startswith("LoopBack"):
        return "up", "up(s)"
    if name.startswith(("Virtual-Template", "NULL")):
        return "up", "up(s)"
    if not c.dev.if_admin_up(name.split(".")[0]) or not c.dev.if_phy_up(name):
        return "down", "down"
    return "up", ("up" if c.dev.if_oper_up(name) else "down")


def d_if_brief(c, a):
    out = ["PHY: Physical", "*down: administratively down", "^down: standby", "(l): loopback", "(s): spoofing",
           "(b): BFD down", "(e): ETHOAM down", "(d): Dampening Suppressed", "",
           f"{'Interface':<34} {'PHY':<6} {'Protocol':<9} {'InUti':<7} {'OutUti':<7} inErrors  outErrors"]
    for n in _all_interfaces(c):
        lines = c.dev.running.interfaces.get(n, [])
        phy, proto = _state(c, n, lines)
        out.append(f"{n:<34} {phy:<6} {proto:<9} {'0.01%':<7} {'0.01%':<7} 0         0")
    return "\n".join(out)


def d_ip_if_brief(c, a):
    rows = []
    for n in _all_interfaces(c):
        lines = c.dev.running.interfaces.get(n, [])
        addrs = if_addresses(lines)
        if is_dhcp(lines):
            for cidr in c.dev.host_addrs.get(n, []):
                ip, plen = cidr.split("/")
                addrs.append((ip, str(ipaddress.IPv4Network(f"0.0.0.0/{plen}").netmask), False))
        phy, proto = _state(c, n, lines)
        if not addrs:
            addr = "unassigned"
            if proto == "up" and not n.startswith(("LoopBack", "Virtual-Template")):
                proto = "down"
        else:
            ip, mask, _ = next((x for x in addrs if not x[2]), addrs[0])
            addr = f"{ip}/{_plen(mask)}"
        rows.append((n, addr, phy, proto))
        for ip, mask, sub in addrs:
            if sub:
                rows.append(("", f"{ip}/{_plen(mask)}", "", ""))
    real = [r for r in rows if r[0]]
    up_phy = sum(1 for r in real if r[2] == "up")
    up_proto = sum(1 for r in real if r[3].startswith("up"))
    out = ["*down: administratively down", "^down: standby", "(l): loopback", "(s): spoofing", "(E): E-Trunk down",
           f"The number of interface that is UP in Physical is {up_phy}",
           f"The number of interface that is DOWN in Physical is {len(real) - up_phy}",
           f"The number of interface that is UP in Protocol is {up_proto}",
           f"The number of interface that is DOWN in Protocol is {len(real) - up_proto}", "",
           f"{'Interface':<34}{'IP Address/Mask':<21}{'Physical':<11}{'Protocol':<10}VPN"]
    for n, addr, phy, proto in rows:
        out.append(f"{n:<34}{addr:<21}{phy:<11}{proto:<10}{'--' if n else ''}".rstrip())
    return "\n".join(out)


def _mac_h(mac: str) -> str:
    h = mac.replace(":", "").replace("-", "").lower()
    return f"{h[0:4]}-{h[4:8]}-{h[8:12]}"


def _encap_line(lines):
    e = ifcfg.encapsulation(lines)
    k, rs = e["kind"], e["ranges"]
    if k == "dot1q":
        return f"Encapsulation dot1q Virtual LAN, The number of VLAN is 1, VLAN ID {rs[0][0]}"
    if k == "dot1q-term":
        vids = ", ".join(_fmt_range(r) for r in rs)
        return f"Encapsulation dot1q termination, The number of VLAN is {sum(h - l + 1 for l, h in rs)}, VLAN ID {vids}"
    if k == "qinq-term":
        pairs = "; ".join(f"PE VLAN ID {_fmt_range(p)}, CE VLAN ID {_fmt_range(ce)}" for p, ce in rs)
        return f"Encapsulation qinq termination, {pairs}"
    if k == "user-vlan":
        return "Encapsulation user-vlan, VLAN ID " + ", ".join(_fmt_range(r) for r in rs)
    return None


def _rate(c, name, st):
    """bits/s e pacotes/s desde a última consulta (ou média desde o boot), como nos 'Last 300 seconds'."""
    import time as _t
    now = _t.time()
    hist = c.dev.__dict__.setdefault("_if_rate_samples", {})
    prev = hist.get(name)
    hist[name] = (now, st)
    if prev and 0 < now - prev[0] <= 300:
        dt, base = now - prev[0], prev[1]
    else:
        dt, base = max(1.0, now - c.dev.started), {k: 0 for k in st}
    return {k: max(0, st[k] - base.get(k, 0)) / dt for k in st}


def _detail(c, name):
    import time as _t
    lines = c.dev.running.interfaces.get(name, [])
    phy, proto = _state(c, name, lines)
    phys_txt = {"up": "UP", "down": "DOWN", "*down": "Administratively DOWN"}.get(phy, phy.upper())
    out = [f"{name} current state : {phys_txt} (ifindex: {c.dev.if_index(name)})",
           f"Line protocol current state : {'UP' if proto.startswith('up') else 'DOWN'}"]
    if proto.startswith("up"):
        out.append("Last line protocol up time : " + _t.strftime("%Y-%m-%d %H:%M:%S", _t.localtime(c.dev.started)))
    desc = next((ln[len("description "):] for ln in lines if ln.startswith("description ")), "")
    out.append(f"Description: {desc}")
    mtu = next((ln.split()[1] for ln in lines if ln.startswith("mtu ")), "1500")
    if name.startswith("LoopBack"):
        out.append(f"Route Port,The Maximum Transmit Unit is {mtu}")
    else:
        out.append(f"Route Port,The Maximum Transmit Unit is {mtu}")
    addrs = if_addresses(lines)
    if is_dhcp(lines):
        for cidr in c.dev.host_addrs.get(name, []):
            ip, plen = cidr.split("/")
            addrs.append((ip, str(ipaddress.IPv4Network(f"0.0.0.0/{plen}").netmask), False))
    if not addrs:
        out.append("Internet protocol processing : disabled")
    for ip, mask, sub in addrs:
        out.append(f"Internet Address is {ip}/{_plen(mask)}" + (" Sub" if sub else ""))
    if not name.startswith(("LoopBack", "NULL", "Virtual-Template")):
        mac = (c.dev.hostnet.mac_of(name) if c.dev.hostnet else None) or \
            "00e0-fc%02x-%04x" % (c.dev.if_index(name.split(".")[0]) & 0xff, 0x1000 + c.dev.if_index(name))
        out.append(f"IP Sending Frames' Format is PKTFMT_ETHNT_2, Hardware address is {_mac_h(mac)}")
    enc = _encap_line(lines) if "." in name else None
    if enc:
        out.append(enc)
        if ifcfg.needs_arp_broadcast(lines):
            out.append("ARP broadcast is disabled (arp broadcast enable is required to learn ARP entries)")
    if ifcfg.is_physical(name):
        out += ["Port BW: 1G, Transceiver max BW: 1G, Transceiver Mode: Copper",
                "Speed: 1000, Loopback: NONE", "Duplex: FULL, Negotiation: ENABLE", "Mdi: AUTO"]
    st = c.dev.if_stats(name)
    rt = _rate(c, name, st)
    out += [f"Current system time: {_t.strftime('%Y-%m-%d %H:%M:%S')}",
            "    Statistics last cleared:never",
            f"    Last 300 seconds input rate: {int(rt['in_octets'] * 8)} bits/sec, {int(rt['in_pkts'])} packets/sec",
            f"    Last 300 seconds output rate: {int(rt['out_octets'] * 8)} bits/sec, {int(rt['out_pkts'])} packets/sec",
            f"    Input: {st['in_octets']} bytes, {st['in_pkts']} packets",
            f"    Output: {st['out_octets']} bytes, {st['out_pkts']} packets",
            "    Input bandwidth utilization  :    "
            f"{min(100.0, rt['in_octets'] * 8 / 1e9 * 100):.2f}%",
            "    Output bandwidth utilization :    "
            f"{min(100.0, rt['out_octets'] * 8 / 1e9 * 100):.2f}%"]
    return "\n".join(out)


def d_interface(c, a):
    names = _all_interfaces(c)
    if a.get("ifname"):
        name = expand_if(a["ifname"])
        if name not in names:
            return c.caret(c.line, 2, ERR_WRONG_PARAM)
        return _detail(c, name)
    return "\n\n".join(_detail(c, n) for n in names)


def qos(c, a):
    c.cfg().qos_profiles.setdefault(a["name"], QosProfile(a["name"]))
    c.enter("qos", a["name"])


def undo_qos(c, a):
    if c.dev.running.qos_profiles.get(a["name"]) and any(s.qos_profile == a["name"] for s in c.dev.sessions.values()):
        raise CliError("Error: The QoS profile is being used by online users.")
    if c.cfg().qos_profiles.pop(a["name"], None) is None:
        raise CliError("Error: The QoS profile does not exist.")


def car(c, a):
    q = c.cfg().qos_profiles[c.arg]
    if "pir" in a and a["pir"] < a["cir"]:
        raise CliError("Error: The PIR must be greater than or equal to the CIR.")
    if a["dir"] == "inbound":
        q.up_cir_kbps, q.up_pir_kbps = a["cir"], a.get("pir")
    else:
        q.down_cir_kbps, q.down_pir_kbps = a["cir"], a.get("pir")


def d_qos(c, a):
    profiles = c.dev.running.qos_profiles
    if "name" in a:
        q = profiles.get(a["name"])
        if not q:
            return "Error: The QoS profile does not exist."
        users = sum(1 for s in c.dev.sessions.values() if s.qos_profile == q.name)
        return "\n".join([
            f"  qos-profile: {q.name}",
            f"    inbound : car cir {q.up_cir_kbps or '-'} pir {q.up_pir_kbps or '-'} (kbps)",
            f"    outbound: car cir {q.down_cir_kbps or '-'} pir {q.down_pir_kbps or '-'} (kbps)",
            f"    Reference relationship: {users} online user(s)",
        ])
    out = ["  ---------------------------------------------------------------------",
           f"  {'Name':<24} {'In CIR(kbps)':>13} {'Out CIR(kbps)':>14} {'Users':>8}",
           "  ---------------------------------------------------------------------"]
    for q in profiles.values():
        users = sum(1 for s in c.dev.sessions.values() if s.qos_profile == q.name)
        out.append(f"  {q.name:<24} {q.up_cir_kbps or '-':>13} {q.down_cir_kbps or '-':>14} {users:>8}")
    out += ["  ---------------------------------------------------------------------", f"  Total : {len(profiles)}"]
    return "\n".join(out)


def register(r):
    L3 = ["interface", "subif", "mgmtif", "loopif"]        # interfaces que aceitam endereço IP
    ACCESS = ["interface", "subif"]                         # interfaces de acesso (BAS / PPPoE)
    ALLIF = ["interface", "subif", "mgmtif", "loopif", "vtif", "nullif"]
    for word, ptype in IF_TYPES:
        r.cmd("system", f"interface ({word})=type {{num:{ptype}}}", interface, level=2, cfg=True)
        r.cmd("system", f"undo interface ({word})=type {{num:{ptype}}}", undo_interface, level=2, cfg=True)
    r.cmd(ACCESS, "bas", bas, level=2, cfg=True)
    r.cmd(ACCESS, "undo bas", undo_bas, level=2, cfg=True)
    r.cmd("bas", "access-type layer2-subscriber [default-domain [pre-authentication {pre:NAME}] "
                 "[authentication {dom:NAME}]]", access_type, level=2, cfg=True)
    r.cmd("bas", "undo access-type", undo_access_type, level=2, cfg=True)
    r.cmd("bas", "authentication-method (ppp|web|fast|bind|dot1x)=m1 [(ppp|web|fast|bind|dot1x)=m2 "
                 "[(ppp|web|fast|bind|dot1x)=m3]]", auth_method, level=2, cfg=True)
    r.cmd("bas", "undo authentication-method", undo_auth_method, level=2, cfg=True)
    r.cmd("subif", "vlan-type dot1q {vid:VLAN}", vlan_type_dot1q, level=2, cfg=True)
    r.cmd("subif", "undo vlan-type dot1q [{vid:VLAN}]", undo_vlan_type_dot1q, level=2, cfg=True)
    r.cmd("subif", "control-vid {cvid:VLAN} (dot1q-termination|qinq-termination)=enc", control_vid, level=2, cfg=True)
    r.cmd("subif", "undo control-vid [{cvid:VLAN} [(dot1q-termination|qinq-termination)=enc]]", undo_control_vid,
          level=2, cfg=True)
    r.cmd("subif", "dot1q termination vid {vid:VLAN} [to {vid2:VLAN}]", dot1q_termination, level=2, cfg=True)
    r.cmd("subif", "undo dot1q termination vid {vid:VLAN} [to {vid2:VLAN}]", undo_dot1q_termination, level=2,
          cfg=True)
    r.cmd("subif", "qinq termination pe-vid {pe:VLAN} [to {pe2:VLAN}] ce-vid {ce:VLAN} [to {ce2:VLAN}]",
          qinq_termination, level=2, cfg=True)
    r.cmd("subif", "undo qinq termination pe-vid {pe:VLAN} [to {pe2:VLAN}] ce-vid {ce:VLAN} [to {ce2:VLAN}]",
          undo_qinq_termination, level=2, cfg=True)
    r.cmd("subif", "arp broadcast enable", arp_broadcast, level=2, cfg=True)
    r.cmd("subif", "undo arp broadcast enable", undo_arp_broadcast, level=2, cfg=True)
    r.cmd("subif", "user-vlan {vlan:VLAN} [{vlan2:VLAN}]", user_vlan, level=2, cfg=True)
    r.cmd("subif", "undo user-vlan {vlan:VLAN} [{vlan2:VLAN}]", undo_user_vlan, level=2, cfg=True)
    r.cmd(ACCESS, "pppoe-server bind virtual-template {vt:VTNUM}", pppoe_bind, level=2, cfg=True)
    r.cmd(ACCESS, "undo pppoe-server bind [virtual-template {vt:VTNUM}]", undo_pppoe_bind, level=2, cfg=True)
    r.cmd("vtif", "ppp authentication-mode (auto|chap|pap)=m1 [(chap|pap)=m2]", ppp_auth_mode, level=2, cfg=True)
    r.cmd("vtif", "undo ppp authentication-mode", undo_ppp_auth_mode, level=2, cfg=True)
    r.cmd(L3, "ip address {ip:IPV4} {mask:MASK} [(sub)=sub]", ip_address, level=2, cfg=True)
    r.cmd(L3, "undo ip address [{ip:IPV4} {mask:MASK} [sub]]", undo_ip_address, level=2, cfg=True)
    r.cmd(["interface", "subif", "mgmtif"], "ip address dhcp-alloc", dhcp_alloc, level=2, cfg=True)
    r.cmd(["interface", "subif", "mgmtif"], "undo ip address dhcp-alloc", undo_dhcp_alloc, level=2, cfg=True)
    r.cmd(L3, "ipv6 enable", ipv6_enable, level=2, cfg=True)
    r.cmd(L3, "undo ipv6 enable", undo_ipv6_enable, level=2, cfg=True)
    r.cmd(L3, "ipv6 address {prefix6:IPV6IF}", ipv6_address, level=2, cfg=True)
    r.cmd(L3, "ipv6 address auto (link-local)=ll", ipv6_address, level=2, cfg=True)
    r.cmd(L3, "undo ipv6 address [{prefix6:IPV6IF}]", undo_ipv6_address, level=2, cfg=True)
    r.cmd(L3, "undo ipv6 address auto (link-local)=ll", undo_ipv6_address, level=2, cfg=True)
    r.cmd(["interface", "subif", "mgmtif"], "mtu {mtu:MTUV}", mtu, level=2, cfg=True)
    r.cmd(["interface", "subif", "mgmtif"], "undo mtu", undo_mtu, level=2, cfg=True)
    r.cmd(["interface", "subif", "mgmtif"], "shutdown", shutdown, level=2, cfg=True)
    r.cmd(["interface", "subif", "mgmtif"], "undo shutdown", undo_shutdown, level=2, cfg=True)
    r.cmd(ALLIF, "description {text:REST}", description, level=2, cfg=True)
    r.cmd(ALLIF, "undo description", undo_description, level=2, cfg=True)
    r.cmd(ALL_VIEWS, "display interface brief", d_if_brief)
    r.cmd(ALL_VIEWS, "display interface [{ifname:IFNAME}]", d_interface)
    r.cmd(ALL_VIEWS, "display ip interface brief", d_ip_if_brief)
    r.cmd("system", "qos-profile {name:NAME}", qos, level=2, cfg=True)
    r.cmd("system", "undo qos-profile {name:NAME}", undo_qos, level=2, cfg=True)
    r.cmd("qos", "car cir {cir:KBPS} [pir {pir:KBPS}] (inbound|outbound)=dir", car, level=2, cfg=True)
    r.cmd(ALL_VIEWS, "display qos-profile configuration [{name:NAME}]", d_qos)
