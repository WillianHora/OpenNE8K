"""SNMP (snmp-agent): agente, communities, sys-info, target-host (traps), SNMPv3 (mib-view, group, usm-user)
e os displays. A configuração fica em Config.snmp (ver snmpcfg.py) e vale para o agente no commit."""
from __future__ import annotations

import re

from .. import snmpcfg as SC
from .cmd_iface import expand_if
from .engine import ALL_VIEWS, KW_HELP, PARAM_HELP, TYPES, CliError, ParamType, _int_range, _str_range


def _engine_id(t: str):
    if not re.fullmatch(r"[0-9A-Fa-f]{10,64}", t) or len(t) % 2:
        raise ValueError(t)
    return t


def _oid_tree(t: str):
    if SC.resolve_tree(t) is None:
        raise ValueError(t)
    return t


TYPES.update({
    "COMMUNITY": ParamType("STRING<1-32>", _str_range(1, 32)),
    "SNMPACL": ParamType("INTEGER<2000-2999>", _int_range(2000, 2999)),
    "ENGINEID": ParamType("STRING<10-64>", _engine_id),
    "VIEWNAME": ParamType("STRING<1-32>", _str_range(1, 32)),
    "OIDTREE": ParamType("STRING<1-255>", _oid_tree),
    "GROUPNAME": ParamType("STRING<1-32>", _str_range(1, 32)),
    "USMUSER": ParamType("STRING<1-32>", _str_range(1, 32)),
    "USMPASS": ParamType("STRING<8-255>", _str_range(8, 255)),
    "SECNAME": ParamType("STRING<1-32>", _str_range(1, 32)),
    "SYSINFO": ParamType("STRING<1-255>", lambda t: t, rest=True),
})
for _k, _v in {
    "snmp-agent": "Specify SNMP agent", "community": "Set a community name and access permission",
    "read": "Read-only access for this community string", "write": "Read and write access for this community string",
    "complexity-check": "Community complexity check", "disable": "Disable", "mib-view": "Specify MIB view",
    "sys-info": "System information of the agent", "contact": "Identifies the contact person for this managed node",
    "location": "The physical location of this node", "version": "The SNMP version of this agent",
    "v1": "SNMPv1", "v2c": "SNMPv2c", "v3": "SNMPv3", "all": "All",
    "local-engineid": "Set engine ID of the local SNMP entity", "target-host": "Specify the target host",
    "trap": "Specify the trap", "address": "Specify the transport address", "udp-domain": "UDP domain",
    "udp-port": "Specify the UDP port number", "vpn-instance": "Specify a VPN instance",
    "params": "Specify the parameters", "securityname": "Specify the security name",
    "authentication": "Authentication without privacy", "privacy": "Authentication with privacy",
    "noauthentication": "No authentication and no privacy", "private-netmanager": "Private network management",
    "enable": "Enable", "source": "Specify the source interface of trap packets",
    "included": "Include a subtree in the MIB view", "excluded": "Exclude a subtree from the MIB view",
    "group": "Specify an SNMP group", "read-view": "Specify a read view", "write-view": "Specify a write view",
    "notify-view": "Specify a notify view", "usm-user": "Specify the USM user",
    "authentication-mode": "Specify the authentication mode", "privacy-mode": "Specify the privacy mode",
    "md5": "HMAC-MD5-96", "sha": "HMAC-SHA-96", "sha2-224": "HMAC-SHA2-224", "sha2-256": "HMAC-SHA2-256",
    "sha2-384": "HMAC-SHA2-384", "sha2-512": "HMAC-SHA2-512", "des56": "DES56 privacy protocol",
    "3des168": "3DES168 privacy protocol", "aes128": "AES128 privacy protocol", "aes192": "AES192 privacy protocol",
    "aes256": "AES256 privacy protocol", "statistics": "Statistics", "username": "Specify the user name",
    "viewname": "Specify the view name",
}.items():
    KW_HELP.setdefault(_k, _v)          # não troca a ajuda de palavras que já existem
for _k, _v in {
    "cname": "Community name", "eid": "Engine ID (hexadecimal)", "view": "View name", "tree": "MIB subtree (OID)",
    "gname": "Group name", "uname": "User name", "pw": "Password", "sec": "Security name", "acl": "Basic ACL number",
    "text": "Text", "vpn": "VPN instance name", "src": "Interface name",
}.items():
    PARAM_HELP.setdefault(_k, _v)

INSECURE_Q = ("Warning: SNMPv1/SNMPv2c is not secure, and SNMPv3 in either authentication or privacy mode is "
              "recommended. Continue? [Y/N]:")
COMPLEXITY_ERR = ("Error: The community name must contain at least 8 characters and at least two of the following: "
                  "uppercase letters, lowercase letters, digits, and special characters.")
MAX_COMMUNITIES = 32
MAX_TARGETS = 20


def _s(c):
    return c.cfg().snmp


def _on(c):
    """Configurar qualquer coisa do snmp-agent liga o agente, como no VRP."""
    _s(c)["enabled"] = True


def _ask(c, question: str, apply, line: str):
    """Pergunta Y/N; no 'Y' aplica na candidata e grava a linha completa nas operações do commit.
    Na reaplicação do commit (recording=False) não pergunta de novo."""
    if not c.recording:
        apply()
        return ""
    view = list(c.view)

    async def answer(a):
        if a.startswith("y"):
            apply()
            c.ops.append((view, line))
        return "", False
    c.pending = answer
    return question


# ------------------------------------------------------------------ agente / engine / community
def agent(c, a):
    _on(c)


def undo_agent(c, a):
    _s(c)["enabled"] = False


def engine_id(c, a):
    _on(c)
    _s(c)["engine_id"] = a["eid"].upper()


def undo_engine_id(c, a):
    _s(c)["engine_id"] = c.dev.default_engine_id


def complexity(c, a):
    _s(c)["complexity_check"] = False


def undo_complexity(c, a):
    _s(c)["complexity_check"] = True


def _check_acl(c, n):
    if n is not None and str(n) not in c.cfg().acls:
        return f"Info: The ACL {n} does not exist; all requests are permitted until it is configured."
    return ""


def community(c, a):
    s = _s(c)
    name = a["cname"]
    if s["complexity_check"] and not SC.complexity_ok(name):
        raise CliError(COMPLEXITY_ERR)
    if name not in s["communities"] and len(s["communities"]) >= MAX_COMMUNITIES:
        raise CliError(f"Error: A maximum of {MAX_COMMUNITIES} communities can be configured.")
    _on(c)
    s["communities"][name] = {"access": a["access"], "mib_view": a.get("view"), "acl": a.get("acl")}
    return _check_acl(c, a.get("acl"))


def undo_community(c, a):
    if _s(c)["communities"].pop(a["cname"], None) is None:
        raise CliError("Error: The community does not exist.")


# ------------------------------------------------------------------ sys-info
def contact(c, a):
    _on(c)
    _s(c)["contact"] = a["text"].strip()


def undo_contact(c, a):
    _s(c)["contact"] = SC.DEFAULT_CONTACT


def location(c, a):
    _on(c)
    _s(c)["location"] = a["text"].strip()


def undo_location(c, a):
    _s(c)["location"] = SC.DEFAULT_LOCATION


def _vers(a):
    picked = {a[k] for k in ("a1", "a2", "a3") if a.get(k)}
    return list(SC.VERSIONS) if "all" in picked else [v for v in SC.VERSIONS if v in picked]


def version(c, a):
    want = _vers(a)
    s = _s(c)

    def apply():
        _on(c)
        s["versions"] = [v for v in SC.VERSIONS if v in s["versions"] or v in want]
    if any(v in ("v1", "v2c") for v in want) and not all(v in s["versions"] for v in want):
        return _ask(c, INSECURE_Q, apply, c.line.strip())
    apply()
    return ""


def undo_version(c, a):
    s = _s(c)
    if not any(a.get(k) for k in ("a1", "a2", "a3")):
        s["versions"] = ["v3"]
        return
    left = [v for v in s["versions"] if v not in _vers(a)]
    if not left:
        raise CliError("Error: At least one SNMP version must be enabled.")
    s["versions"] = left


# ------------------------------------------------------------------ target-host (traps)
def _same_target(t, a):
    return (t["ip"] == a["ip"] and int(t["port"]) == int(a.get("port", 162)) and t["security_name"] == a["sec"]
            and t.get("vpn", "") == a.get("vpn", ""))


def target(c, a):
    s = _s(c)
    ver = a.get("ver", "v1")
    if ver != "v3" and a.get("lvl"):           # authentication/privacy só existe no v3
        toks = c.line.split()
        pos = max(i for i, t in enumerate(toks) if a["lvl"].startswith(t.lower()))
        raise CliError(c.caret(c.line, pos, "Error: Wrong parameter found at '^' position."))
    keep = [t for t in s["targets"] if not _same_target(t, a)]
    if len(keep) >= MAX_TARGETS:
        raise CliError(f"Error: A maximum of {MAX_TARGETS} target hosts can be configured.")
    _on(c)
    keep.append({"ip": a["ip"], "port": a.get("port", 162), "vpn": a.get("vpn", ""), "source": "",
                 "security_name": a["sec"], "version": ver,
                 "level": a.get("lvl", "noauthentication") if ver == "v3" else "noauthentication",
                 "private": bool(a.get("pn"))})
    s["targets"] = keep


def undo_target(c, a):
    s = _s(c)
    keep = [t for t in s["targets"] if not _same_target(t, a)]
    if len(keep) == len(s["targets"]):
        raise CliError("Error: The target host does not exist.")
    s["targets"] = keep


def trap_enable(c, a):
    _on(c)
    _s(c)["trap_enable"] = True


def undo_trap_enable(c, a):
    _s(c)["trap_enable"] = False


def trap_source(c, a):
    name = expand_if(a["ifname"])
    cfg = c.cfg()
    if name not in cfg.interfaces and name not in c.dev.physical_interfaces():
        raise CliError("Error: The interface does not exist.")
    _on(c)
    _s(c)["trap_source"] = name


def undo_trap_source(c, a):
    _s(c)["trap_source"] = ""


# ------------------------------------------------------------------ SNMPv3: mib-view, group, usm-user
def mib_view(c, a):
    s = _s(c)
    rules = s["mib_views"].setdefault(a["view"], [])
    tree = SC.resolve_tree(a["tree"])
    rules[:] = [r for r in rules if SC.resolve_tree(r[1]) != tree]
    if len(rules) >= 64:
        raise CliError("Error: A maximum of 64 subtrees can be configured in a view.")
    _on(c)
    rules.append([a["kind"], a["tree"]])


def undo_mib_view(c, a):
    if _s(c)["mib_views"].pop(a["view"], None) is None:
        raise CliError("Error: The MIB view does not exist.")


def group(c, a):
    _on(c)
    _s(c)["groups"][a["gname"]] = {"level": a["lvl"], "read_view": a.get("rv"), "write_view": a.get("wv"),
                                   "notify_view": a.get("nv"), "acl": a.get("acl")}
    return _check_acl(c, a.get("acl"))


def undo_group(c, a):
    s = _s(c)
    g = s["groups"].get(a["gname"])
    if g is None or (a.get("lvl") and g["level"] != a["lvl"]):
        raise CliError("Error: The group does not exist.")
    del s["groups"][a["gname"]]


def _user(c, name):
    return _s(c)["usm_users"].setdefault(name, {"group": None, "auth": None, "auth_key": None, "priv": None,
                                                "priv_key": None, "acl": None})


def usm_user(c, a):
    _on(c)
    _user(c, a["uname"])


def undo_usm_user(c, a):
    if _s(c)["usm_users"].pop(a["uname"], None) is None:
        raise CliError("Error: The user does not exist.")


def usm_group(c, a):
    _on(c)
    _user(c, a["uname"])["group"] = a["gname"]


def undo_usm_group(c, a):
    u = _s(c)["usm_users"].get(a["uname"])
    if u is None:
        raise CliError("Error: The user does not exist.")
    u["group"] = None


def usm_acl(c, a):
    _on(c)
    _user(c, a["uname"])["acl"] = a["acl"]
    return _check_acl(c, a["acl"])


def undo_usm_acl(c, a):
    u = _s(c)["usm_users"].get(a["uname"])
    if u is None:
        raise CliError("Error: The user does not exist.")
    u["acl"] = None


def _password_prompt(c, what: str, apply, line_for):
    """Senha interativa do VRP8 (Enter/Confirm Password), sem eco. Grava a linha com 'cipher' para o commit."""
    view = list(c.view)

    def confirm_factory(first):
        async def confirm(pw2):
            if pw2 != first:
                return "Error: The two passwords are different.", False
            apply(first)
            c.ops.append((view, line_for(first)))
            return "", False
        confirm.raw = confirm.secret = True
        return confirm

    async def enter(pw):
        if not 8 <= len(pw) <= 255:
            return "Error: The password length must range from 8 to 255.", False
        c.pending = confirm_factory(pw)
        return "Confirm Password:", False
    enter.raw = enter.secret = True
    c.pending = enter
    return f"Please configure the {what} password (8-255)\nEnter Password:"


def auth_mode(c, a):
    name, mode = a["uname"], a["auth"]
    if name not in _s(c)["usm_users"]:
        raise CliError("Error: The user does not exist.")

    def apply(pw):
        u = _user(c, name)
        u["auth"], u["auth_key"] = mode, pw
    if a.get("pw") is not None:
        apply(a["pw"])
        return ""
    return _password_prompt(c, "authentication", apply,
                            lambda pw: f"snmp-agent usm-user v3 {name} authentication-mode {mode} cipher {pw}")


def undo_auth_mode(c, a):
    u = _s(c)["usm_users"].get(a["uname"])
    if u is None:
        raise CliError("Error: The user does not exist.")
    u.update(auth=None, auth_key=None, priv=None, priv_key=None)


def priv_mode(c, a):
    name, mode = a["uname"], a["priv"]
    u = _s(c)["usm_users"].get(name)
    if u is None:
        raise CliError("Error: The user does not exist.")
    if not u.get("auth"):
        raise CliError("Error: Configure the authentication mode before configuring the privacy mode.")

    def apply(pw):
        u2 = _user(c, name)
        u2["priv"], u2["priv_key"] = mode, pw
    if a.get("pw") is not None:
        apply(a["pw"])
        return ""
    return _password_prompt(c, "privacy", apply,
                            lambda pw: f"snmp-agent usm-user v3 {name} privacy-mode {mode} cipher {pw}")


def undo_priv_mode(c, a):
    u = _s(c)["usm_users"].get(a["uname"])
    if u is None:
        raise CliError("Error: The user does not exist.")
    u.update(priv=None, priv_key=None)


# ------------------------------------------------------------------ displays
def _rs(c):
    return c.dev.running.snmp


def _off(c):
    if not _rs(c)["enabled"]:
        raise CliError("Error: The SNMP agent is disabled.")


def d_community(c, a):
    _off(c)
    out = []
    for name, cm in _rs(c)["communities"].items():
        if a.get("access") and cm["access"] != a["access"]:
            continue
        out += [f"   Community name: {SC.CIPHER_MASK}",
                f"       Group name: {SC.CIPHER_MASK}"]
        if cm.get("acl"):
            out.append(f"       Acl: {cm['acl']}")
        if cm.get("mib_view"):
            out.append(f"       Mib-view: {cm['mib_view']}")
        out += [f"       Access: {cm['access']}", "       Storage-type: nonVolatile", ""]
    return "\n".join(out).rstrip("\n") or "Info: No community is configured."


def d_sysinfo(c, a):
    _off(c)
    s = _rs(c)
    names = {"v1": "SNMPv1", "v2c": "SNMPv2c", "v3": "SNMPv3"}
    parts = {
        "contact": ["   The contact person for this managed node:", f"           {s['contact']}"],
        "location": ["   The physical location of this node:", f"           {s['location']}"],
        "version": ["   SNMP version running in the system:",
                    "           " + (" ".join(names[v] for v in s["versions"]) or "-")],
    }
    keys = [a["what"]] if a.get("what") else ["contact", "location", "version"]
    out = []
    for k in keys:
        out += parts[k] + [""]
    return "\n".join(out).rstrip("\n")


def d_engine(c, a):
    _off(c)
    s = _rs(c)
    return f"   SNMP local EngineID: {SC.engine_id(s, c.dev.running.sysname)}\n   Engine-ID-Format: MAC"


LEVEL_TEXT = {"noauthentication": "No authentication and privacy", "authentication": "Authentication",
              "privacy": "Privacy"}


def d_target(c, a):
    _off(c)
    out = []
    for i, t in enumerate(_rs(c)["targets"], 1):
        sec = t["security_name"] if t["version"] == "v3" else SC.CIPHER_MASK
        out += [f"Target-host NO. {i}", "-" * 59,
                f"  {'Host-name':<18}: -",
                f"  {'IP-address':<18}: {t['ip']}",
                f"  {'Source interface':<18}: {_rs(c)['trap_source'] or '-'}",
                f"  {'VPN instance':<18}: {t.get('vpn') or '-'}",
                f"  {'Security name':<18}: {sec}",
                f"  {'Port':<18}: {t['port']}",
                f"  {'Type':<18}: trap",
                f"  {'Version':<18}: {t['version']}",
                f"  {'Level':<18}: {LEVEL_TEXT[t['level']]}",
                f"  {'NMS type':<18}: {'Private-netmanager' if t.get('private') else 'NMS'}",
                f"  {'With ext-vb':<18}: No",
                "-" * 59, ""]
    return "\n".join(out).rstrip("\n") or "Info: No target host is configured."


def d_usm(c, a):
    _off(c)
    s = _rs(c)
    eid = SC.engine_id(s, c.dev.running.sysname)
    out = []
    for name, u in s["usm_users"].items():
        if a.get("uname") and name != a["uname"]:
            continue
        active = u.get("group") in s["groups"]
        out += [f"   User name: {name}",
                f"       Engine ID: {eid} {'active' if active else 'inactive'}",
                f"       Authentication Protocol: {u.get('auth') or 'none'}",
                f"       Privacy Protocol: {u.get('priv') or 'none'}",
                f"       Group name: {u.get('group') or '-'}"]
        if u.get("acl"):
            out.append(f"       Acl: {u['acl']}")
        out.append("")
    return "\n".join(out).rstrip("\n") or "Info: No USM user is configured."


MODEL_TEXT = {"noauthentication": "v3 noAuthNoPriv", "authentication": "v3 AuthNoPriv", "privacy": "v3 AuthPriv"}


def d_group(c, a):
    _off(c)
    out = []
    for name, g in _rs(c)["groups"].items():
        if a.get("gname") and name != a["gname"]:
            continue
        out += [f"   Group name: {name}",
                f"       Security model: {MODEL_TEXT[g['level']]}",
                f"       Readview: {g.get('read_view') or SC.DEFAULT_VIEW}",
                f"       Writeview: {g.get('write_view') or '<no specified>'}",
                f"       Notifyview: {g.get('notify_view') or '<no specified>'}"]
        if g.get("acl"):
            out.append(f"       Acl: {g['acl']}")
        out += ["       Storage-type: nonVolatile", ""]
    return "\n".join(out).rstrip("\n") or "Info: No group is configured."


def d_view(c, a):
    _off(c)
    views = {SC.DEFAULT_VIEW: SC.DEFAULT_VIEW_RULES, **_rs(c)["mib_views"]}
    out = []
    for name, rules in views.items():
        if a.get("view") and name != a["view"]:
            continue
        for kind, tree in rules:
            out += [f"   View name: {name}", f"       MIB Subtree: {'iso' if tree == '1' else tree}",
                    "       Subtree mask:", "       Storage-type: nonVolatile",
                    f"       View Type: {kind}", "       View status: active", ""]
    return "\n".join(out).rstrip("\n") or "Info: The MIB view does not exist."


def d_stats(c, a):
    ag = getattr(c.dev, "snmp_agent", None)
    st = ag.stats if ag else {}
    rows = [("in_pkts", "Messages delivered to the SNMP entity"),
            ("bad_version", "Messages which were for an unsupported version"),
            ("bad_community", "Messages which used an SNMP community name not known"),
            ("bad_community_use", "Messages which represented an illegal operation for the community supplied"),
            ("asn_errors", "ASN.1 or BER errors in the process of decoding"),
            ("out_pkts", "Messages passed from the SNMP entity"),
            ("too_big", "SNMP PDUs which had a tooBig error-status"),
            ("no_such_name", "SNMP PDUs which had a noSuchName error-status"),
            ("bad_value", "SNMP PDUs which had a badValue error-status"),
            ("gen_err", "SNMP PDUs which had a genErr error-status"),
            ("got", "MIB objects retrieved successfully"),
            ("set", "MIB objects altered successfully"),
            ("get_req", "GetRequest-PDU accepted and processed"),
            ("getnext_req", "GetNextRequest-PDU accepted and processed"),
            ("getbulk_req", "GetBulkRequest-PDU accepted and processed"),
            ("set_req", "SetRequest-PDU accepted and processed"),
            ("traps", "Trap-PDU sent"),
            ("unknown_engine", "Messages with an unknown engine ID (usmStatsUnknownEngineIDs)"),
            ("unknown_user", "Messages with an unknown user name (usmStatsUnknownUserNames)"),
            ("wrong_digest", "Messages with a wrong digest (usmStatsWrongDigests)"),
            ("decrypt_errors", "Messages that could not be decrypted (usmStatsDecryptionErrors)")]
    if ag and getattr(ag, "traps", None):
        st = {**st, "traps": ag.traps.sent}
    return "\n".join(f"  {st.get(k, 0)} {label}" for k, label in rows)


def register(r):
    S = "system"
    lv = dict(level=3, cfg=True)
    r.cmd(S, "snmp-agent", agent, **lv)
    r.cmd(S, "undo snmp-agent", undo_agent, **lv)
    r.cmd(S, "snmp-agent local-engineid {eid:ENGINEID}", engine_id, **lv)
    r.cmd(S, "undo snmp-agent local-engineid", undo_engine_id, **lv)
    r.cmd(S, "snmp-agent community complexity-check disable", complexity, **lv)
    r.cmd(S, "undo snmp-agent community complexity-check disable", undo_complexity, **lv)
    for ci in ("", "cipher "):
        base = f"snmp-agent community (read|write)=access {ci}{{cname:COMMUNITY}}"
        r.cmd(S, base + " [mib-view {view:VIEWNAME}] [acl {acl:SNMPACL}]", community, **lv)
        r.cmd(S, base + " acl {acl:SNMPACL} mib-view {view:VIEWNAME}", community, **lv)
        r.cmd(S, f"undo snmp-agent community {ci}{{cname:COMMUNITY}}", undo_community, **lv)
    r.cmd(S, "snmp-agent sys-info contact {text:SYSINFO}", contact, **lv)
    r.cmd(S, "undo snmp-agent sys-info contact", undo_contact, **lv)
    r.cmd(S, "snmp-agent sys-info location {text:SYSINFO}", location, **lv)
    r.cmd(S, "undo snmp-agent sys-info location", undo_location, **lv)
    vers = "(v1|v2c|v3|all)=a1 [(v1|v2c|v3)=a2 [(v1|v2c|v3)=a3]]"
    r.cmd(S, f"snmp-agent sys-info version {vers}", version, **lv)
    r.cmd(S, f"undo snmp-agent sys-info version [{vers}]", undo_version, **lv)
    addr = "trap address udp-domain {ip:IPV4} [udp-port {port:PORT}] [vpn-instance {vpn:NAME}] params securityname"
    for ci in ("", "cipher "):
        r.cmd(S, f"snmp-agent target-host {addr} {ci}{{sec:SECNAME}} [(v1|v2c|v3)=ver "
                 "[(authentication|privacy)=lvl]] [(private-netmanager)=pn]", target, **lv)
        r.cmd(S, f"undo snmp-agent target-host {addr} {ci}{{sec:SECNAME}}", undo_target, **lv)
    r.cmd(S, "snmp-agent trap enable", trap_enable, **lv)
    r.cmd(S, "undo snmp-agent trap enable", undo_trap_enable, **lv)
    r.cmd(S, "snmp-agent trap source {ifname:IFNAME}", trap_source, **lv)
    r.cmd(S, "undo snmp-agent trap source", undo_trap_source, **lv)
    r.cmd(S, "snmp-agent mib-view (included|excluded)=kind {view:VIEWNAME} {tree:OIDTREE}", mib_view, **lv)
    r.cmd(S, "undo snmp-agent mib-view {view:VIEWNAME}", undo_mib_view, **lv)
    r.cmd(S, "snmp-agent group v3 {gname:GROUPNAME} (noauthentication|authentication|privacy)=lvl "
             "[read-view {rv:VIEWNAME}] [write-view {wv:VIEWNAME}] [notify-view {nv:VIEWNAME}] [acl {acl:SNMPACL}]",
          group, **lv)
    r.cmd(S, "undo snmp-agent group v3 {gname:GROUPNAME} [(noauthentication|authentication|privacy)=lvl]",
          undo_group, **lv)
    u = "snmp-agent usm-user v3 {uname:USMUSER}"
    r.cmd(S, u, usm_user, **lv)
    r.cmd(S, f"undo {u}", undo_usm_user, **lv)
    r.cmd(S, f"{u} group {{gname:GROUPNAME}}", usm_group, **lv)
    r.cmd(S, f"undo {u} group", undo_usm_group, **lv)
    r.cmd(S, f"{u} acl {{acl:SNMPACL}}", usm_acl, **lv)
    r.cmd(S, f"undo {u} acl", undo_usm_acl, **lv)
    r.cmd(S, f"{u} authentication-mode ({'|'.join(SC.AUTH_MODES)})=auth [cipher {{pw:USMPASS}}]", auth_mode, **lv)
    r.cmd(S, f"undo {u} authentication-mode", undo_auth_mode, **lv)
    r.cmd(S, f"{u} privacy-mode ({'|'.join(SC.PRIV_MODES)})=priv [cipher {{pw:USMPASS}}]", priv_mode, **lv)
    r.cmd(S, f"undo {u} privacy-mode", undo_priv_mode, **lv)

    r.cmd(ALL_VIEWS, "display snmp-agent community [(read|write)=access]", d_community)
    r.cmd(ALL_VIEWS, "display snmp-agent sys-info [(contact|location|version)=what]", d_sysinfo)
    r.cmd(ALL_VIEWS, "display snmp-agent local-engineid", d_engine)
    r.cmd(ALL_VIEWS, "display snmp-agent target-host", d_target)
    r.cmd(ALL_VIEWS, "display snmp-agent usm-user [username {uname:USMUSER}]", d_usm)
    r.cmd(ALL_VIEWS, "display snmp-agent group [{gname:GROUPNAME}]", d_group)
    r.cmd(ALL_VIEWS, "display snmp-agent mib-view [viewname {view:VIEWNAME}]", d_view)
    r.cmd(ALL_VIEWS, "display snmp-agent statistics", d_stats)
