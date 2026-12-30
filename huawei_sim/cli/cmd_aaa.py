"""AAA: domínios, esquemas, local-user, cut access-user e os displays de assinantes."""
from __future__ import annotations

import time

from ..state import Domain, LocalUser
from .engine import ALL_VIEWS, CliError
from .fmt import hl, hms, hw_mac, kv, link_local, short_if

SERVICE_TYPES = {"ppp", "ssh", "telnet", "terminal", "ftp", "http", "8021x", "web"}


# ------------------------------------------------------------------ views e configuração
def aaa(c, a):
    c.enter("aaa")


def domain(c, a):
    c.cfg().domains.setdefault(a["name"], Domain(a["name"]))
    c.enter("domain", a["name"])


def undo_domain(c, a):
    if a["name"] not in c.cfg().domains:
        raise CliError(f"Error: The domain {a['name']} does not exist.")
    if c.dev.find_sessions(domain=a["name"]):
        raise CliError("Error: There are online users in the domain.")
    del c.cfg().domains[a["name"]]


def authen_scheme(c, a):
    c.cfg().auth_schemes.setdefault(a["name"], ["local"])
    c.enter("authen", a["name"])


def acct_scheme(c, a):
    c.cfg().acct_schemes.setdefault(a["name"], "none")
    c.enter("acct", a["name"])


def undo_authen_scheme(c, a):
    cfg = c.cfg()
    if any(d.authentication_scheme == a["name"] for d in cfg.domains.values()):
        raise CliError("Error: The authentication scheme is being used by a domain.")
    if cfg.auth_schemes.pop(a["name"], None) is None:
        raise CliError(f"Error: The authentication scheme {a['name']} does not exist.")


def undo_acct_scheme(c, a):
    cfg = c.cfg()
    if any(d.accounting_scheme == a["name"] for d in cfg.domains.values()):
        raise CliError("Error: The accounting scheme is being used by a domain.")
    if cfg.acct_schemes.pop(a["name"], None) is None:
        raise CliError(f"Error: The accounting scheme {a['name']} does not exist.")
    cfg.acct_interim.pop(a["name"], None)
    cfg.acct_send_update.pop(a["name"], None)


def _user(c, a):
    return c.cfg().local_users.setdefault(a["username"], LocalUser(a["username"]))


def lu_password(c, a):
    _user(c, a).password = a["password"]


def lu_service(c, a):
    types = [t.lower() for t in a["types"].split()]
    bad = [t for t in types if t not in SERVICE_TYPES]
    if bad:
        idx = c.line.split().index(next(t for t in c.line.split() if t.lower() == bad[0]))
        raise CliError(c.caret(c.line, idx, "Error: Wrong parameter found at '^' position."))
    _user(c, a).service_types = types


def lu_level(c, a):
    _user(c, a).level = a["level"]


def undo_local_user(c, a):
    if a["username"] not in c.cfg().local_users:
        raise CliError(f"Error: The user {a['username']} does not exist.")
    del c.cfg().local_users[a["username"]]


def d_authen_mode(c, a):
    modes = [a[k] for k in ("m1", "m2", "m3") if k in a]
    if len(set(modes)) != len(modes):
        raise CliError("Error: The same authentication mode cannot be configured repeatedly.")
    c.cfg().auth_schemes[c.arg] = modes


def acct_mode(c, a):
    c.cfg().acct_schemes[c.arg] = a["mode"]


def acct_interim(c, a):
    """accounting interim interval N [second] [traffic] [hash]: N em minutos, ou em segundos com 'second'; 0 desliga."""
    c.cfg().acct_interim[c.arg] = {"value": a["n"], "second": "second" in a, "traffic": "traffic" in a,
                                   "hash": "hash" in a}


def acct_send_update(c, a):
    c.cfg().acct_send_update[c.arg] = True


def undo_acct_send_update(c, a):
    c.cfg().acct_send_update.pop(c.arg, None)


def undo_acct_interim(c, a):
    c.cfg().acct_interim.pop(c.arg, None)


def _dom(c):
    return c.cfg().domains[c.arg]


def dom_authen(c, a):
    if a["name"] not in c.cfg().auth_schemes:
        raise CliError(f"Error: The authentication scheme {a['name']} does not exist.")
    _dom(c).authentication_scheme = a["name"]


def dom_acct(c, a):
    if a["name"] not in c.cfg().acct_schemes:
        raise CliError(f"Error: The accounting scheme {a['name']} does not exist.")
    _dom(c).accounting_scheme = a["name"]


def dom_pool(c, a):
    if a["name"] not in c.cfg().pools:
        raise CliError(f"Error: The IP pool {a['name']} does not exist.")
    _dom(c).ip_pool = a["name"]


def dom_undo_pool(c, a):
    _dom(c).ip_pool = ""


def dom_v6pool(c, a):
    if a["name"] not in c.cfg().ipv6_pools:
        raise CliError(f"Error: The IPv6 pool {a['name']} does not exist.")
    d = _dom(c)
    if a["name"] not in d.ipv6_pools:
        if len(d.ipv6_pools) >= 8:
            raise CliError("Error: A domain can be bound to a maximum of 8 IPv6 pools.")
        d.ipv6_pools.append(a["name"])


def dom_undo_v6pool(c, a):
    d = _dom(c)
    if a["name"] not in d.ipv6_pools:
        raise CliError(f"Error: The IPv6 pool {a['name']} is not bound to the domain.")
    d.ipv6_pools.remove(a["name"])


def dom_radius(c, a):
    if a["name"] not in c.cfg().radius_groups:
        raise CliError(f"Error: The RADIUS server group {a['name']} does not exist.")
    _dom(c).radius_group = a["name"]


# ------------------------------------------------------------------ cut
def _select(c, a):
    if "uid" in a:
        return c.dev.find_sessions(user_id=a["uid"])
    if "ip" in a:
        return c.dev.find_sessions(ip=a["ip"])
    if "mac" in a:
        return c.dev.find_sessions(mac=a["mac"])
    if "domain" in a:
        return c.dev.find_sessions(domain=a["domain"])
    if "username" in a:
        return c.dev.find_sessions(username=a["username"])
    if "ifname" in a:
        return c.dev.find_sessions(interface=a["ifname"])
    return None


async def cut(c, a):
    targets = list(c.dev.sessions.values()) if a.get("all") else _select(c, a)
    if not targets:
        return "Error: No user is online."
    for s in targets:
        await c.mgr.logout(s, cause="admin-reset", by=f"cli:{c.login_user}")
    return f"Info: {len(targets)} user(s) have been cut."


# ------------------------------------------------------------------ display access-user
def d_access_user(c, a):
    sel = _select(c, a)
    sessions = sorted(c.dev.sessions.values() if sel is None else sel, key=lambda s: s.user_id)
    if sel is not None and not sessions:
        return "Info: No online user."
    if a.get("v"):
        return "\n".join(_verbose(c, s) for s in sessions) or "Info: No online user."
    sep = "  " + "-" * 92
    out = [sep, f"  {'UserID':<8} {'Username':<26} {'Interface':<20} {'IP address':<16} {'MAC':<15}", sep]
    for s in sessions:
        out.append(f"  {s.user_id:<8} {s.username[:26]:<26} {short_if(s.interface)[:20]:<20} {s.ip:<16} "
                   f"{hw_mac(s.mac):<15}")
    out += [sep,
            f"  {'Normal users':<32}: {len(sessions)}",
            f"  {'RUI Local users':<32}: 0",
            f"  {'RUI Remote users':<32}: 0",
            f"  {'Radius users':<32}: {sum(1 for s in sessions if s.auth_mode == 'radius')}",
            f"  {'Total users':<32}: {len(sessions)}"]
    return "\n".join(out)


def _verbose(c, s):
    cfg = c.dev.running
    d = cfg.domains.get(s.domain, Domain(s.domain))
    pool = cfg.pools.get(s.pool or d.ip_pool)
    acct = cfg.acct_schemes.get(d.accounting_scheme, "none")
    started = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(s.start))
    interim = s.interim_interval or c.dev.settings.get("interim_interval", 600)

    def rate(v):
        return f"{v}(kbps)" if v else "-"
    return "\n".join([
        "  ------------------------------------------------------------------------------",
        "  Basic:",
        kv("User access index", s.user_id),
        kv("State", "Used"),
        kv("User name", s.username),
        kv("Domain name", s.domain),
        kv("User backup state", "No"),
        kv("User access interface", s.interface),
        kv("User access PeVlan/CeVlan", f"-/{s.vlan}" if s.vlan else "-/-"),
        kv("User MAC", hw_mac(s.mac)),
        kv("User IP address", s.ip),
        kv("User IP netmask", "255.255.255.255"),
        kv("User gateway address", pool.gateway if pool else "-"),
        kv("User IPv6 address", "-"),
        kv("User IPv6 link local address", link_local(s.mac) if s.ipv6_prefix else "-"),
        kv("User IPv6 prefix", s.ipv6_prefix or "-"),
        kv("User IPv6 PD prefix", s.ipv6_pd or "-"),
        kv("User access type", s.access_type),
        kv("User authentication type", "PPP authentication"),
        kv("Agent-circuit-id", "-"),
        kv("Agent-remote-id", "-"),
        "",
        "  AAA:",
        kv("User authentication type", "PPP authentication"),
        kv("Current authen method", {"local": "Local", "none": "None"}.get(s.auth_mode, "RADIUS")),
        kv("Authen result", "Success"),
        kv("Authen state", "Authed"),
        kv("Current accounting method", "RADIUS" if acct == "radius" else "None"),
        kv("Realtime-accounting-switch", "Open" if acct == "radius" else "Close"),
        kv("Realtime-accounting-interval(sec)", interim),
        kv("Access start time", started),
        kv("Accounting start time", started),
        kv("Online time (h:min:sec)", hms(s.online_seconds())),
        kv("Accounting state", "Accting" if acct == "radius" else "Idle"),
        kv("Acct-session-id", s.acct_session_id),
        kv("Session-timeout(sec)", s.session_timeout or "-"),
        kv("Idle-cut(sec)", s.idle_timeout or "-"),
        kv("MTU", 1492),
        "",
        "  QoS:",
        kv("QoS-profile name", s.qos_profile or "-"),
        kv("Up committed information rate", rate(s.up_cir_kbps)),
        kv("Up peak information rate", rate(s.up_pir_kbps)),
        kv("Down committed information rate", rate(s.down_cir_kbps)),
        kv("Down peak information rate", rate(s.down_pir_kbps)),
        kv("User-group / Filter-Id", s.filter_id or "-"),
        "",
        "  Flow Statistic:",
        kv("Up packets number(high,low)", hl(s.up_packets)),
        kv("Up bytes number(high,low)", hl(s.up_bytes)),
        kv("Down packets number(high,low)", hl(s.down_packets)),
        kv("Down bytes number(high,low)", hl(s.down_bytes)),
        "  ------------------------------------------------------------------------------",
    ])


def d_statistics(c, a):
    sessions = list(c.dev.sessions.values())
    v6 = sum(1 for s in sessions if s.ipv6_prefix or s.ipv6_pd)
    out = ["  -------------------------------------------------------------------",
           f"  {'Access type':<20}{'IPv4':>10}{'IPv6':>10}{'Dual-Stack':>12}{'Total':>10}",
           "  -------------------------------------------------------------------",
           f"  {'PPPoE':<20}{len(sessions) - v6:>10}{0:>10}{v6:>12}{len(sessions):>10}",
           f"  {'IPoE':<20}{0:>10}{0:>10}{0:>12}{0:>10}",
           "  -------------------------------------------------------------------",
           f"  {'Total':<20}{len(sessions) - v6:>10}{0:>10}{v6:>12}{len(sessions):>10}",
           "",
           f"  {'Domain':<30}{'Online':>10}",
           "  -------------------------------------------------------------------"]
    by_dom = {}
    for s in sessions:
        by_dom[s.domain] = by_dom.get(s.domain, 0) + 1
    out += [f"  {d:<30}{n:>10}" for d, n in sorted(by_dom.items())]
    out.append("  -------------------------------------------------------------------")
    return "\n".join(out)


def d_online_total(c, a):
    sessions = list(c.dev.sessions.values())
    v6 = sum(1 for s in sessions if s.ipv6_prefix or s.ipv6_pd)
    return "\n".join([
        "  ------------------------------------------------------",
        f"  {'Total users':<33}: {len(sessions)}",
        f"  {'IPv4 users':<33}: {len(sessions) - v6}",
        f"  {'IPv6 users':<33}: 0",
        f"  {'Dual-Stack users':<33}: {v6}",
        f"  {'Radius users':<33}: {sum(1 for s in sessions if s.auth_mode == 'radius')}",
        f"  {'Local users':<33}: {sum(1 for s in sessions if s.auth_mode == 'local')}",
        "  ------------------------------------------------------",
    ])


def d_domain(c, a):
    doms = c.dev.running.domains
    if "name" in a:
        d = doms.get(a["name"])
        if not d:
            return "Error: The domain does not exist."
        online = len(c.dev.find_sessions(domain=d.name))
        return "\n".join([
            f"  Domain-name                     : {d.name}",
            "  Domain-state                    : Active",
            f"  Authentication-scheme-name      : {d.authentication_scheme}",
            f"  Accounting-scheme-name          : {d.accounting_scheme}",
            f"  RADIUS-server-template          : {d.radius_group or '-'}",
            f"  IP-pool                         : {d.ip_pool or '-'}",
            f"  IPv6-pool                       : {' '.join(d.ipv6_pools) or '-'}",
            f"  Online-number                   : {online}",
        ])
    out = ["  ------------------------------------------------------------",
           f"  {'Domain-name':<30} {'Domain-state':<14} Online-number",
           "  ------------------------------------------------------------"]
    for d in doms.values():
        out.append(f"  {d.name:<30} {'Active':<14} {len(c.dev.find_sessions(domain=d.name))}")
    out += ["  ------------------------------------------------------------", f"  Total : {len(doms)}"]
    return "\n".join(out)


def d_local_user(c, a):
    users = c.dev.running.local_users
    if "username" in a:
        u = users.get(a["username"])
        if not u:
            return "Error: The user does not exist."
        return "\n".join(["  The contents of local user(s):",
                          "  Password            : ****************",
                          f"  State               : {u.state}",
                          f"  Service-type-mask   : {' '.join(u.service_types) or '-'}",
                          f"  Privilege level     : {u.level}",
                          "  Access-limit        : No"])
    out = ["  ----------------------------------------------------------------------",
           f"  {'User-name':<35} {'State':<8} {'Type':<20} Level",
           "  ----------------------------------------------------------------------"]
    for u in users.values():
        out.append(f"  {u.username:<35} {'A' if u.state == 'active' else 'B':<8} "
                   f"{','.join(u.service_types) or '-':<20} {u.level}")
    out += ["  ----------------------------------------------------------------------",
            f"  Total {len(users)} user(s)"]
    return "\n".join(out)


FAIL_TEXT = {"auth-reject": "Authentication reject", "radius-timeout": "RADIUS server no response",
             "radius-bad-secret": "RADIUS shared-key mismatch", "no-ip": "No available IP address",
             "user-limit": "The number of online users reaches the limit",
             "domain-not-exist": "Domain does not exist", "radius-not-configured": "No RADIUS server configured",
             "ip-conflict": "IP address conflict"}


def d_fail_record(c, a):
    recs = [r for r in c.dev.fail_records if "username" not in a or r["username"].lower() == a["username"].lower()]
    if not recs:
        return "Info: No online fail record."
    out = []
    for r in reversed(recs[-50:]):
        out += ["  -------------------------------------------------------------------",
                kv("User name", r["username"], 22),
                kv("Domain name", r["domain"], 22),
                kv("User MAC", hw_mac(r.get("mac", "")), 22),
                kv("User access type", "PPPoE", 22),
                kv("User access interface", short_if(r.get("interface", "-")), 22),
                kv("Qinq Vlan/User Vlan", f"0/{r.get('vlan') or 0}", 22),
                kv("User IP address", "-", 22),
                kv("User ID", "-", 22),
                kv("User authen state", "Authen failed", 22),
                kv("User acct state", "AcctIdle", 22),
                kv("User author state", "AuthorIdle", 22),
                kv("User login time", r["time"], 22),
                kv("Online fail reason", FAIL_TEXT.get(r["code"], r["code"]), 22),
                kv("Detail", r["reason"], 22)]
    out.append("  -------------------------------------------------------------------")
    return "\n".join(out + [f"  Total : {len(recs)}"])


def d_offline_record(c, a):
    recs = [r for r in c.dev.offline_records if "username" not in a or r["username"].lower() == a["username"].lower()]
    if not recs:
        return "Info: No offline record."
    out = []
    for r in reversed(recs[-50:]):
        out += ["  -------------------------------------------------------------------",
                kv("User name", r["username"], 22),
                kv("Domain name", r["domain"], 22),
                kv("User MAC", hw_mac(r["mac"]), 22),
                kv("User access type", "PPPoE", 22),
                kv("User access interface", short_if(r["interface"]), 22),
                kv("Qinq Vlan/User Vlan", f"0/{r.get('vlan') or 0}", 22),
                kv("User IP address", r["ip"], 22),
                kv("User IPv6 PD prefix", r.get("ipv6_pd") or "-", 22),
                kv("User ID", r["user_id"], 22),
                kv("User login time", r["login_time"], 22),
                kv("User offline time", r["logout_time"], 22),
                kv("User offline reason", r["reason"], 22)]
    out.append("  -------------------------------------------------------------------")
    return "\n".join(out + [f"  Total : {len(recs)}"])


def register(r):
    ALL = ALL_VIEWS
    r.cmd("system", "aaa", aaa, level=2)
    r.cmd("aaa", "domain {name:NAME}", domain, level=2, cfg=True)
    r.cmd("aaa", "undo domain {name:NAME}", undo_domain, level=2, cfg=True)
    r.cmd("aaa", "authentication-scheme {name:NAME}", authen_scheme, level=2, cfg=True)
    r.cmd("aaa", "undo authentication-scheme {name:NAME}", undo_authen_scheme, level=2, cfg=True)
    r.cmd("aaa", "accounting-scheme {name:NAME}", acct_scheme, level=2, cfg=True)
    r.cmd("aaa", "undo accounting-scheme {name:NAME}", undo_acct_scheme, level=2, cfg=True)
    r.cmd("aaa", "local-user {username:USER} password (cipher|irreversible-cipher)=enc {password:PASS}",
          lu_password, level=3, cfg=True)
    r.cmd("aaa", "local-user {username:USER} service-type {types:REST}", lu_service, level=3, cfg=True)
    r.cmd("aaa", "local-user {username:USER} level {level:LEVEL}", lu_level, level=3, cfg=True)
    r.cmd("aaa", "undo local-user {username:USER}", undo_local_user, level=3, cfg=True)
    for key, typ in (("username", "USER"), ("user-id", "UID"), ("ip-address", "IPV4"),
                     ("mac-address", "MAC"), ("domain", "NAME"), ("interface", "IFNAME")):
        pname = {"username": "username", "user-id": "uid", "ip-address": "ip", "mac-address": "mac",
                 "domain": "domain", "interface": "ifname"}[key]
        r.cmd("aaa", f"cut access-user {key} {{{pname}:{typ}}}", cut, level=2)
        if key == "interface":
            r.cmd(ALL, f"display access-user {key} {{{pname}:{typ}}}", d_access_user)
        else:
            r.cmd(ALL, f"display access-user {key} {{{pname}:{typ}}} [(verbose)=v]", d_access_user)
    r.cmd("aaa", "cut access-user (all)=all", cut, level=2)
    r.cmd(ALL, "display access-user [(verbose)=v]", d_access_user)
    r.cmd(ALL, "display access-user statistics", d_statistics)
    r.cmd(ALL, "display access-user online-total", d_online_total)

    r.cmd("authen", "authentication-mode (local|radius|none)=m1 [(local|radius|none)=m2 [(local|radius|none)=m3]]",
          d_authen_mode, level=2, cfg=True)
    r.cmd("acct", "accounting-mode (none|radius)=mode", acct_mode, level=2, cfg=True)
    r.cmd("acct", "accounting interim interval {n:INTERIM} [(second)=second] [(traffic)=traffic] [(hash)=hash]",
          acct_interim, level=2, cfg=True)
    r.cmd("acct", "undo accounting interim interval", undo_acct_interim, level=2, cfg=True)
    r.cmd("acct", "accounting send-update", acct_send_update, level=2, cfg=True)
    r.cmd("acct", "undo accounting send-update", undo_acct_send_update, level=2, cfg=True)
    r.cmd("domain", "authentication-scheme {name:NAME}", dom_authen, level=2, cfg=True)
    r.cmd("domain", "accounting-scheme {name:NAME}", dom_acct, level=2, cfg=True)
    r.cmd("domain", "ip-pool {name:NAME}", dom_pool, level=2, cfg=True)
    r.cmd("domain", "undo ip-pool", dom_undo_pool, level=2, cfg=True)
    r.cmd("domain", "ipv6-pool {name:NAME}", dom_v6pool, level=2, cfg=True)
    r.cmd("domain", "undo ipv6-pool {name:NAME}", dom_undo_v6pool, level=2, cfg=True)
    r.cmd("domain", "radius-server group {name:NAME}", dom_radius, level=2, cfg=True)

    r.cmd(ALL, "display domain [name {name:NAME}]", d_domain)
    r.cmd(ALL, "display local-user [username {username:USER}]", d_local_user, level=2)
    r.cmd(ALL, "display aaa online-fail-record [username {username:USER}]", d_fail_record)
    r.cmd(ALL, "display aaa offline-record [username {username:USER}]", d_offline_record)
