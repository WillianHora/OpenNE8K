"""Grupos de servidores RADIUS e seus displays."""
from __future__ import annotations

from ..state import RadiusGroup, weight
from .cmd_iface import expand_if
from .engine import ALL_VIEWS, CliError


def group(c, a):
    c.cfg().radius_groups.setdefault(a["name"], RadiusGroup(a["name"]))
    c.enter("radius", a["name"])


def undo_group(c, a):
    cfg = c.cfg()
    if any(d.radius_group == a["name"] for d in cfg.domains.values()):
        raise CliError("Error: The RADIUS server group is being used by a domain.")
    if cfg.radius_groups.pop(a["name"], None) is None:
        raise CliError("Error: The RADIUS server group does not exist.")


def _g(c):
    return c.cfg().radius_groups[c.arg]


def server(c, a):
    g = _g(c)
    attr = "auth_servers" if a["kind"] == "authentication" else "acct_servers"
    lst = [s for s in getattr(g, attr) if not (s[0] == a["ip"] and int(s[1]) == a["port"])]
    if len(lst) >= 16:
        raise CliError("Error: A maximum of 16 servers can be configured.")
    setattr(g, attr, lst + [[a["ip"], a["port"], a.get("w", 0)]])


def undo_server(c, a):
    g = _g(c)
    attr = "auth_servers" if a["kind"] == "authentication" else "acct_servers"
    before = getattr(g, attr)
    after = [s for s in before if not (s[0] == a["ip"] and int(s[1]) == a["port"])]
    if len(after) == len(before):
        raise CliError("Error: The server does not exist.")
    setattr(g, attr, after)


def shared_key(c, a):
    _g(c).shared_key = a["key"]


def algorithm(c, a):
    _g(c).algorithm = a["alg"]


def timeout(c, a):
    _g(c).timeout = a["n"]


def undo_timeout(c, a):
    _g(c).timeout = None


def retransmit(c, a):
    _g(c).retransmit = a["n"]


def undo_retransmit(c, a):
    _g(c).retransmit = None


def source_interface(c, a):
    g = _g(c)
    g.source_interface, g.source_ip = expand_if(a["ifname"]), ""
    if not c.cfg().interface_ip(g.source_interface):
        return (f"Warning: The interface {g.source_interface} has no IP address. "
                "The RADIUS packets will use the default source address.")


def source_ip(c, a):
    g = _g(c)
    g.source_ip, g.source_interface = a["ip"], ""


def undo_source(c, a):
    g = _g(c)
    g.source_ip, g.source_interface = "", ""


# ------------------------------------------------------------------ CoA/DM: radius-server authorization
def authorization(c, a):
    cfg = c.cfg()
    if a.get("group") and a["group"] not in cfg.radius_groups:
        raise CliError(f"Error: The RADIUS server group {a['group']} does not exist.")
    if a["ip"] not in cfg.radius_authorizations and len(cfg.radius_authorizations) >= 32:
        raise CliError("Error: A maximum of 32 authorization servers can be configured.")
    cfg.radius_authorizations[a["ip"]] = {"key": a["key"], "group": a.get("group", ""),
                                          "vpn": a.get("vpn", ""), "port": a.get("port", 3799)}


def undo_authorization(c, a):
    if c.cfg().radius_authorizations.pop(a["ip"], None) is None:
        raise CliError("Error: The authorization server does not exist.")


def d_authorization(c, a):
    auths = c.dev.running.radius_authorizations
    out = ["  ------------------------------------------------------------------",
           f"  {'IP address':<18}{'Server-group':<20}{'VPN':<12}Port",
           "  ------------------------------------------------------------------"]
    for ip, x in auths.items():
        out.append(f"  {ip:<18}{x.get('group') or '-':<20}{x.get('vpn') or '-':<12}{x.get('port', 3799)}")
    out += ["  ------------------------------------------------------------------", f"  Total : {len(auths)}"]
    return "\n".join(out)


def _groups(c, a):
    groups = c.dev.running.radius_groups
    if "name" in a:
        if a["name"] not in groups:
            raise CliError("Error: The RADIUS server group does not exist.")
        return {a["name"]: groups[a["name"]]}
    return groups


def d_config(c, a):
    out = []
    for g in _groups(c, a).values():
        out += ["  ------------------------------------------------------------------",
                f"  Server-group-name   : {g.name}",
                "  Shared-key          : ******",
                f"  Timeout-interval(s) : {g.timeout if g.timeout is not None else c.dev.settings.get('radius_timeout', 3)}",
                f"  Retransmission      : {g.retransmit if g.retransmit is not None else c.dev.settings.get('radius_retries', 2)}",
                f"  Dead-time(s)        : {c.dev.settings.get('radius_dead_time', 60)}",
                f"  Algorithm           : {g.algorithm}",
                f"  Source              : {g.source_interface or g.source_ip or '-'}"
                + (f" ({c.dev.running.group_source_ip(g.name)})" if g.source_interface and
                   c.dev.running.group_source_ip(g.name) else ""),
                f"  NAS-IP-Address      : {c.mgr._nas_ip(g)}"]
        for i, srv in enumerate(g.auth_servers):
            out.append(f"  Authentication-server {i}: {srv[0]}:{srv[1]} weight {weight(srv)}"
                       f"  [state: {c.mgr.server_status(srv[0], srv[1])}]")
        for i, srv in enumerate(g.acct_servers):
            out.append(f"  Accounting-server     {i}: {srv[0]}:{srv[1]} weight {weight(srv)}"
                       f"  [state: {c.mgr.server_status(srv[0], srv[1])}]")
    out.append("  ------------------------------------------------------------------")
    return "\n".join(out)


def d_packet(c, a):
    out = []
    keys = [("Access-Request", "access_request"), ("Access-Accept", "access_accept"),
            ("Access-Reject", "access_reject"), ("Access timeout", "access_timeout"),
            ("Bad authenticator", "bad_authenticator"), ("Accounting-Request", "accounting_request"),
            ("Accounting-Response", "accounting_response"), ("Accounting timeout", "accounting_timeout"),
            ("Accounting cached", "accounting_cached"), ("Accounting cache resent", "accounting_cache_sent"),
            ("Accounting cache dropped", "accounting_cache_dropped")]
    for g in _groups(c, a).values():
        st = c.dev.radius_stats.get(g.name, {})
        out += ["  ------------------------------------------------------------------",
                f"  Server-group-name   : {g.name}"]
        out += [f"  {label:<28}: {st.get(k, 0)}" for label, k in keys]
        out.append(f"  {'Accounting cache (queued)':<28}: {c.mgr.cache_size(g.name)}")
    cs = c.dev.coa_stats
    out += ["  ------------------------------------------------------------------",
            f"  Dynamic authorization (CoA/DM, UDP {_coa_ports(c)}):",
            f"  {'CoA-Request received':<28}: {cs.get('coa_recv', 0)}",
            f"  {'CoA-ACK sent':<28}: {cs.get('coa_ack', 0)}",
            f"  {'CoA-NAK sent':<28}: {cs.get('coa_nak', 0)}",
            f"  {'DM-Request received':<28}: {cs.get('dm_recv', 0)}",
            f"  {'DM-ACK sent':<28}: {cs.get('dm_ack', 0)}",
            f"  {'DM-NAK sent':<28}: {cs.get('dm_nak', 0)}",
            f"  {'Discarded (bad secret)':<28}: {cs.get('bad_secret', 0)}",
            f"  {'Discarded (bad Msg-Auth)':<28}: {cs.get('bad_message_authenticator', 0)}",
            f"  {'Discarded (unknown client)':<28}: {cs.get('unknown_client', 0)}",
            f"  {'Discarded (wrong port)':<28}: {cs.get('wrong_port', 0)}",
            "  ------------------------------------------------------------------"]
    return "\n".join(out)


def _coa_ports(c) -> str:
    base = c.dev.settings.get("coa", {}).get("port", 3799)
    ports = {base} | {a.get("port", 3799) for a in c.dev.running.radius_authorizations.values()
                      if a.get("port", 3799) != 3799}
    return ", ".join(str(p) for p in sorted(ports))


def register(r):
    ALL = ALL_VIEWS
    r.cmd("system", "radius-server group {name:NAME}", group, level=2, cfg=True)
    r.cmd("system", "undo radius-server group {name:NAME}", undo_group, level=2, cfg=True)
    r.cmd("radius", "radius-server (authentication|accounting)=kind {ip:IPV4} {port:PORT} [weight {w:WEIGHT}]",
          server, level=2, cfg=True)
    r.cmd("radius", "undo radius-server (authentication|accounting)=kind {ip:IPV4} {port:PORT}",
          undo_server, level=2, cfg=True)
    r.cmd("radius", "radius-server shared-key-cipher {key:STR}", shared_key, level=2, cfg=True)
    r.cmd("radius", "radius-server shared-key {key:STR}", shared_key, level=2, cfg=True)
    r.cmd("radius", "radius-server algorithm (master-backup|loading-share)=alg", algorithm, level=2, cfg=True)
    r.cmd("radius", "radius-server timeout {n:RTIMEOUT}", timeout, level=2, cfg=True)
    r.cmd("radius", "undo radius-server timeout", undo_timeout, level=2, cfg=True)
    r.cmd("radius", "radius-server retransmit {n:RETRANS}", retransmit, level=2, cfg=True)
    r.cmd("radius", "undo radius-server retransmit", undo_retransmit, level=2, cfg=True)
    r.cmd("radius", "radius-server source interface {ifname:IFNAME}", source_interface, level=2, cfg=True)
    r.cmd("radius", "radius-server source ip-address {ip:IPV4}", source_ip, level=2, cfg=True)
    r.cmd("radius", "undo radius-server source", undo_source, level=2, cfg=True)
    # VRP8: radius-server authorization IP [vpn-instance V] [destination-port P] shared-key-cipher K [server-group G]
    for pat in ("radius-server authorization {ip:IPV4} [vpn-instance {vpn:NAME}] [destination-port {port:PORT}] "
                "shared-key-cipher {key:STR} [server-group {group:NAME}]",
                "radius-server authorization {ip:IPV4} [vpn-instance {vpn:NAME}] [destination-port {port:PORT}] "
                "server-group {group:NAME} shared-key-cipher {key:STR}"):
        r.cmd("system", pat, authorization, level=2, cfg=True)
    r.cmd("system", "undo radius-server authorization {ip:IPV4}", undo_authorization, level=2, cfg=True)
    r.cmd(ALL, "display radius-server authorization", d_authorization)
    r.cmd(ALL, "display radius-server configuration [group {name:NAME}]", d_config)
    r.cmd(ALL, "display radius-server packet [group {name:NAME}]", d_packet)
