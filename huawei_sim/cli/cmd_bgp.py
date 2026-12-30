"""BGP: configuração (bgp <as>, peer, ipv4-family/ipv6-family, network, import-route) e displays."""
from __future__ import annotations

import ipaddress
import time

from ..state import default_bgp
from .engine import ALL_VIEWS, TYPES, CliError, ParamType, _int_range


def _peerip(t):
    a = ipaddress.ip_address(t)
    return str(a)


def _hold(t):
    v = _int_range(0, 65535)(t)
    if v in (1, 2):
        raise ValueError(t)
    return v


TYPES.update({
    "ASN": ParamType("INTEGER<1-4294967295>", _int_range(1, 2 ** 32 - 1)),
    "PEERIP": ParamType("IP_ADDR<X.X.X.X>|IPV6_ADDR<X:X::X:X>", _peerip),
    "HOPS": ParamType("INTEGER<1-255>", _int_range(1, 255)),
    "KA": ParamType("INTEGER<0-21845>", _int_range(0, 21845)),
    "HOLD": ParamType("INTEGER<0,3-65535>", _hold),
})

NOT_CONFIGURED = "Info: BGP is not configured."


def _b(c):
    return c.cfg().bgp


def _peer(c, a) -> dict:
    p = _b(c)["peers"].get(a["peer"])
    if p is None:
        raise CliError("Error: The specified peer does not exist.")
    return p


# ------------------------------------------------------------------ views
def bgp(c, a):
    b = _b(c)
    if b["asn"] is not None and b["asn"] != a["asn"]:
        raise CliError(f"Error: The BGP instance already exists. The AS number is {b['asn']}.")
    b["asn"] = a["asn"]
    c.enter("bgp", a["asn"])


def undo_bgp(c, a):
    cfg = c.cfg()
    if cfg.bgp["asn"] is None:
        raise CliError("Error: BGP is not configured.")
    if "asn" in a and a["asn"] != cfg.bgp["asn"]:
        raise CliError("Error: The AS number is different from the configured one.")
    cfg.bgp = default_bgp()


def af4(c, a):
    c.enter("bgp-af4", c.arg)


def af6(c, a):
    c.enter("bgp-af6", c.arg)


# ------------------------------------------------------------------ bgp view
def router_id(c, a):
    _b(c)["router_id"] = a["rid"]


def undo_router_id(c, a):
    _b(c)["router_id"] = ""


def timer(c, a):
    if a["hold"] and a["hold"] < 3 * a["ka"]:
        raise CliError("Error: The hold time must be greater than or equal to three times the keepalive time.")
    b = _b(c)
    b["keepalive"], b["hold"] = a["ka"], a["hold"]


def undo_timer(c, a):
    b = _b(c)
    b["keepalive"], b["hold"] = 60, 180


def peer_as(c, a):
    peers = _b(c)["peers"]
    p = peers.get(a["peer"])
    if p is None:
        peers[a["peer"]] = {"as": a["asn"], "description": "", "ignore": False, "listen_only": False,
                            "password": "", "connect_interface": "", "ebgp_max_hop": None,
                            "afs": ["ipv6"] if ":" in a["peer"] else ["ipv4"]}
    else:
        p["as"] = a["asn"]


def undo_peer(c, a):
    if _b(c)["peers"].pop(a["peer"], None) is None:
        raise CliError("Error: The specified peer does not exist.")


def peer_description(c, a):
    _peer(c, a)["description"] = a["text"][:255]


def peer_flag(key):
    def h(c, a):
        _peer(c, a)[key] = True
    return h


def peer_password(c, a):
    _peer(c, a)["password"] = a["key"]


def peer_connect_if(c, a):
    from .cmd_iface import expand_if
    _peer(c, a)["connect_interface"] = expand_if(a["ifname"])


def peer_max_hop(c, a):
    _peer(c, a)["ebgp_max_hop"] = a.get("hops", 255)


UNDO_PEER = {"description": "", "ignore": False, "listen-only": False, "password": "", "connect-interface": "",
             "ebgp-max-hop": None}


def undo_peer_attr(c, a):
    p = _peer(c, a)
    p[a["what"].replace("-", "_")] = UNDO_PEER[a["what"]]


# ------------------------------------------------------------------ address families
def _af(c):
    return "ipv4" if c.view_name == "bgp-af4" else "ipv6"


def _classful(ip):
    first = int(ip.split(".")[0])
    return 8 if first < 128 else 16 if first < 192 else 24


def _net4(a) -> str:
    plen = ipaddress.IPv4Network(f"0.0.0.0/{a['mask']}").prefixlen if "mask" in a else _classful(a["ip"])
    return str(ipaddress.IPv4Network(f"{a['ip']}/{plen}", strict=False))


def network4(c, a):
    nets = _b(c)["ipv4"]["networks"]
    n = _net4(a)
    if n not in nets:
        nets.append(n)


def undo_network4(c, a):
    nets = _b(c)["ipv4"]["networks"]
    n = _net4(a)
    if n not in nets:
        raise CliError("Error: The network does not exist.")
    nets.remove(n)


def _net6(a) -> str:
    return str(ipaddress.IPv6Network(f"{a['prefix']}/{a['plen']}", strict=False))


def network6(c, a):
    nets = _b(c)["ipv6"]["networks"]
    n = _net6(a)
    if n not in nets:
        nets.append(n)


def undo_network6(c, a):
    nets = _b(c)["ipv6"]["networks"]
    n = _net6(a)
    if n not in nets:
        raise CliError("Error: The network does not exist.")
    nets.remove(n)


def import_route(c, a):
    imp = _b(c)[_af(c)]["import"]
    if a["proto"] not in imp:
        imp.append(a["proto"])


def undo_import_route(c, a):
    imp = _b(c)[_af(c)]["import"]
    if a["proto"] in imp:
        imp.remove(a["proto"])


def peer_enable(c, a):
    afs = _peer(c, a).setdefault("afs", [])
    if _af(c) not in afs:
        afs.append(_af(c))


def undo_peer_enable(c, a):
    afs = _peer(c, a).setdefault("afs", [])
    if _af(c) in afs:
        afs.remove(_af(c))


def noop(c, a):
    return ""


# ------------------------------------------------------------------ reset
def reset_bgp(c, a):
    sp = c.dev.bgp
    if c.dev.running.bgp["asn"] is None or sp is None:
        return NOT_CONFIGURED
    ip = a.get("peer")
    if ip and ip not in sp.peers:
        return "Error: The specified peer does not exist."
    sp.reset(ip)
    c.dev.log("bgp-reset", user=c.login_user, peer=ip or "all")
    return ""


# ------------------------------------------------------------------ displays
def _updown(p) -> str:
    from ..bgp import fmt_duration
    if p is None:
        return "00:00:00"
    return fmt_duration(time.time() - (p.up_since or p.down_since))


def d_peer(c, a, af="ipv4"):
    b = c.dev.running.bgp
    if b["asn"] is None:
        return NOT_CONFIGURED
    sp = c.dev.bgp
    rid = sp.router_id if sp else (b["router_id"] or "0.0.0.0")
    peers = [(ip, pc) for ip, pc in b["peers"].items() if af in pc.get("afs", [])]
    objs = {ip: (sp.peers.get(ip) if sp else None) for ip, _ in peers}
    est = sum(1 for p in objs.values() if p and p.conn)
    w = max([15] + [len(ip) for ip, _ in peers])
    out = ["", f" BGP local router ID : {rid}", f" Local AS number : {b['asn']}",
           f" Total number of peers : {len(peers):<18}Peers in established state : {est}", "",
           f"  {'Peer':<{w}} V          AS  MsgRcvd  MsgSent  OutQ  Up/Down       State  PrefRcv"]
    for ip, pc in peers:
        p = objs[ip]
        state = "Idle(Admin)" if pc.get("ignore") else (p.state if p else "Idle")
        rcv = sum(p.msgs_in.values()) if p else 0
        snt = sum(p.msgs_out.values()) if p else 0
        pref = p.received(af) if p else 0
        out.append(f"  {ip:<{w}} 4 {pc['as']:>11} {rcv:>8} {snt:>8} {0:>5} {_updown(p):>8} {state:>11} {pref:>8}")
    return "\n".join(out)


def d_peer_v6(c, a):
    return d_peer(c, a, "ipv6")


def d_peer_verbose(c, a):
    b = c.dev.running.bgp
    if b["asn"] is None:
        return NOT_CONFIGURED
    ip = a["peer"]
    pc = b["peers"].get(ip)
    if pc is None:
        return "Error: The specified peer does not exist."
    sp = c.dev.bgp
    p = sp.peers.get(ip) if sp else None
    state = p.state if p else "Idle"
    conn = p.conn if p else None
    kind = "IBGP" if pc["as"] == b["asn"] else "EBGP"
    out = ["", f"         BGP Peer is {ip},  remote AS {pc['as']}", f"         Type: {kind} link"]
    if pc.get("description"):
        out.append(f"         Peer's description: \"{pc['description']}\"")
    out += [f"         Peer's BGP version : 4",
            f"         Remote router ID {p.remote_id if p else '0.0.0.0'}",
            f"         BGP current state: {state}, {'Up' if conn else 'Down'} for {_updown(p)}",
            f"         BGP last state: {p.last_state if p else 'Idle'}",
            f"         BGP Peer Up count: {p.up_count if p else 0}",
            f"         Received total routes: {sum(p.received(x) for x in ('ipv4', 'ipv6')) if p else 0}",
            f"         Advertised total routes: {sum(len(p.adj_out[x]) for x in ('ipv4', 'ipv6')) if p else 0}"]
    if conn:
        out += [f"         Port: Local - {conn.local_port}        Remote - {conn.remote_port}",
                f"         Local address: {conn.local_addr}"]
    out += [f"         Configured: Connect-retry Time: {int(sp.retry_s) if sp else 32} sec",
            f"         Configured: Active Hold Time: {b['hold']} sec   Keepalive Time:{b['keepalive']} sec"]
    if conn:
        out += [f"         Received  : Active Hold Time: {conn.recv_hold} sec",
                f"         Negotiated: Active Hold Time: {conn.hold} sec   Keepalive Time:{conn.keepalive} sec",
                "         Peer optional capabilities:"]
        out += [f"         Peer supports bgp {cap} capability" for cap in conn.peer_caps]
        out += [f"         Address family {x.upper().replace('V', 'v')} Unicast: advertised and received"
                for x in sorted(conn.afs)]
    if p:
        for title, d in (("Received", p.msgs_in), ("Sent", p.msgs_out)):
            out.append(f" {title}: Total {sum(d.values())} messages")
            for name in ("Update", "Open", "KeepAlive", "Notification", "Refresh"):
                out.append(f"                 {name + ' messages':<30} {d.get(name, 0)}")
        if p.last_error_text:
            out.append(f" Last error: {p.last_error_text}")
    flags = [k for k in ("listen_only", "ignore") if pc.get(k)]
    if pc.get("password"):
        flags.append("password (TCP-MD5)")
    if pc.get("connect_interface"):
        flags.append(f"connect-interface {pc['connect_interface']}")
    if flags:
        out.append(" Peer configuration: " + ", ".join(f.replace("_", "-") for f in flags))
    return "\n".join(out)


HEADER = [" Status codes: * - valid, > - best, d - damped, x - best external, a - add path,",
          "               h - history,  i - internal, s - suppressed, S - Stale",
          "               Origin : i - IGP, e - EGP, ? - incomplete",
          " RPKI validation codes: V - valid, I - invalid, N - not-found"]


def _rows(c, af, a):
    sp = c.dev.bgp
    if sp is None:
        return None
    peer = a.get("peer")
    if peer and peer not in sp.peers:
        raise CliError("Error: The specified peer does not exist.")
    return sp.table(af, peer, advertised=a.get("kind") == "advertised-routes")


def _status(attrs, best):
    st = "*>" if best else "* "
    return st + ("i" if attrs.get("ibgp") else "")


def d_routing(c, a):
    from ..bgp import ORIGIN_CHAR
    b = c.dev.running.bgp
    if b["asn"] is None:
        return NOT_CONFIGURED
    rows = _rows(c, "ipv4", a) or []
    sp = c.dev.bgp
    out = ["", f" BGP Local router ID is {sp.router_id if sp else b['router_id']}"] + HEADER + ["", "",
           f" Total Number of Routes: {len(rows)}",
           "        Network            NextHop                       MED        LocPrf    PrefVal Path/Ogn", ""]
    for prefix, attrs, best, _local in rows:
        med = "" if attrs.get("med") is None else attrs["med"]
        lp = "" if attrs.get("local_pref") is None else attrs["local_pref"]
        path = attrs.get("path", "")
        ogn = ORIGIN_CHAR.get(attrs.get("origin", 2), "?")
        out.append(f" {_status(attrs, best):<6} {prefix:<18} {attrs.get('next_hop', ''):<29} {med!s:<10} {lp!s:<9} "
                   f"{0:<7} {(path + ' ') if path else ''}{ogn}".rstrip())
    return "\n".join(out)


def d_routing_v6(c, a):
    from ..bgp import ORIGIN_CHAR
    b = c.dev.running.bgp
    if b["asn"] is None:
        return NOT_CONFIGURED
    rows = _rows(c, "ipv6", a) or []
    sp = c.dev.bgp
    out = ["", f" BGP Local router ID is {sp.router_id if sp else b['router_id']}"] + HEADER + ["", "",
           f" Total Number of Routes: {len(rows)}"]
    for prefix, attrs, best, _local in rows:
        net = ipaddress.IPv6Network(prefix)
        med = "" if attrs.get("med") is None else attrs["med"]
        lp = "" if attrs.get("local_pref") is None else attrs["local_pref"]
        path = attrs.get("path", "")
        ogn = ORIGIN_CHAR.get(attrs.get("origin", 2), "?")
        out += [f" {_status(attrs, best):<6} Network  : {str(net.network_address).upper():<40} "
                f"PrefixLen : {net.prefixlen}",
                f"        NextHop  : {str(attrs.get('next_hop', '')).upper():<40} LocPrf    : {lp}",
                f"        MED      : {med!s:<40} PrefVal   : 0",
                "        Label    :",
                f"        Path/Ogn : {(path + ' ') if path else ''}{ogn}", ""]
    return "\n".join(out).rstrip()


def d_statistics(c, a, af="ipv4"):
    b = c.dev.running.bgp
    if b["asn"] is None:
        return NOT_CONFIGURED
    rows = (c.dev.bgp.table(af) if c.dev.bgp else [])
    best = sum(1 for r in rows if r[2])
    return f"\n Total Number of Routes: {len(rows)}\n Total Number of Best Routes: {best}"


def register(r):
    r.cmd("system", "bgp {asn:ASN}", bgp, level=2, cfg=True)
    r.cmd("system", "undo bgp [{asn:ASN}]", undo_bgp, level=2, cfg=True)
    r.cmd("bgp", "router-id {rid:IPV4}", router_id, level=2, cfg=True)
    r.cmd("bgp", "undo router-id", undo_router_id, level=2, cfg=True)
    r.cmd("bgp", "timer keepalive {ka:KA} hold {hold:HOLD}", timer, level=2, cfg=True)
    r.cmd("bgp", "undo timer", undo_timer, level=2, cfg=True)
    r.cmd("bgp", "peer {peer:PEERIP} as-number {asn:ASN}", peer_as, level=2, cfg=True)
    r.cmd("bgp", "peer {peer:PEERIP} description {text:REST}", peer_description, level=2, cfg=True)
    r.cmd("bgp", "peer {peer:PEERIP} ignore", peer_flag("ignore"), level=2, cfg=True)
    r.cmd("bgp", "peer {peer:PEERIP} listen-only", peer_flag("listen_only"), level=2, cfg=True)
    r.cmd("bgp", "peer {peer:PEERIP} password (cipher|simple)=mode {key:PASS}", peer_password, level=2, cfg=True)
    r.cmd("bgp", "peer {peer:PEERIP} connect-interface {ifname:IFNAME}", peer_connect_if, level=2, cfg=True)
    r.cmd("bgp", "peer {peer:PEERIP} ebgp-max-hop [{hops:HOPS}]", peer_max_hop, level=2, cfg=True)
    r.cmd("bgp", "undo peer {peer:PEERIP}", undo_peer, level=2, cfg=True)
    r.cmd("bgp", "undo peer {peer:PEERIP} "
                 "(description|ignore|listen-only|password|connect-interface|ebgp-max-hop)=what",
          undo_peer_attr, level=2, cfg=True)
    r.cmd("bgp", "ipv4-family [unicast]", af4, level=2, cfg=True)
    r.cmd("bgp", "ipv6-family [unicast]", af6, level=2, cfg=True)
    r.cmd("bgp-af4", "network {ip:IPV4} [{mask:MASK}]", network4, level=2, cfg=True)
    r.cmd("bgp-af4", "undo network {ip:IPV4} [{mask:MASK}]", undo_network4, level=2, cfg=True)
    r.cmd("bgp-af4", "undo synchronization", noop, level=2)
    r.cmd("bgp-af6", "network {prefix:IPV6} {plen:PLEN}", network6, level=2, cfg=True)
    r.cmd("bgp-af6", "undo network {prefix:IPV6} {plen:PLEN}", undo_network6, level=2, cfg=True)
    for v in ("bgp-af4", "bgp-af6"):
        r.cmd(v, "import-route (direct|unr|static)=proto", import_route, level=2, cfg=True)
        r.cmd(v, "undo import-route (direct|unr|static)=proto", undo_import_route, level=2, cfg=True)
        r.cmd(v, "peer {peer:PEERIP} enable", peer_enable, level=2, cfg=True)
        r.cmd(v, "undo peer {peer:PEERIP} enable", undo_peer_enable, level=2, cfg=True)
    r.cmd("user", "reset bgp all", reset_bgp, level=3)
    r.cmd("user", "reset bgp {peer:PEERIP}", reset_bgp, level=3)
    r.cmd(ALL_VIEWS, "display bgp peer", d_peer)
    r.cmd(ALL_VIEWS, "display bgp peer {peer:PEERIP} verbose", d_peer_verbose)
    r.cmd(ALL_VIEWS, "display bgp ipv6 peer", d_peer_v6)
    r.cmd(ALL_VIEWS, "display bgp ipv6 peer {peer:PEERIP} verbose", d_peer_verbose)
    r.cmd(ALL_VIEWS, "display bgp routing-table [peer {peer:PEERIP} (received-routes|advertised-routes)=kind]",
          d_routing)
    r.cmd(ALL_VIEWS, "display bgp routing-table statistics", d_statistics)
    r.cmd(ALL_VIEWS, "display bgp ipv6 routing-table [peer {peer:PEERIP} (received-routes|advertised-routes)=kind]",
          d_routing_v6)
    r.cmd(ALL_VIEWS, "display bgp ipv6 routing-table statistics", lambda c, a: d_statistics(c, a, "ipv6"))
