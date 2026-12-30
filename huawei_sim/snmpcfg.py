"""Configuração do agente SNMP (comandos snmp-agent do VRP8): modelo, padrões, render e regras de acesso.

Fica na running config (Config.snmp) e é lida pelo agente (snmp.py) a cada pedido, então o que se configura
na CLI vale na hora do commit:

    snmp-agent
    snmp-agent local-engineid 800007DB0300E0FC123456
    snmp-agent community read cipher %^%#...%^%# mib-view iso-view acl 2000
    snmp-agent sys-info contact noc@isp
    snmp-agent sys-info location POP-Centro
    snmp-agent sys-info version v2c v3
    snmp-agent target-host trap address udp-domain 10.0.0.5 params securityname cipher %^%#...%^%# v2c
    snmp-agent mib-view included iso-view iso
    snmp-agent group v3 nms privacy read-view iso-view write-view iso-view notify-view iso-view
    snmp-agent usm-user v3 nms group nms
    snmp-agent usm-user v3 nms authentication-mode sha cipher %^%#...%^%#
    snmp-agent usm-user v3 nms privacy-mode aes128 cipher %^%#...%^%#
    snmp-agent trap source LoopBack0
    snmp-agent trap enable
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress

CIPHER_MASK = "%^%#" + "*" * 24 + "%^%#"
DEFAULT_CONTACT = "R&D Beijing, Huawei Technologies co.,Ltd."
DEFAULT_LOCATION = "Beijing China"
VERSIONS = ("v1", "v2c", "v3")
LEVELS = ("noauthentication", "authentication", "privacy")          # ordem crescente de segurança
AUTH_MODES = ("md5", "sha", "sha2-224", "sha2-256", "sha2-384", "sha2-512")
PRIV_MODES = ("des56", "3des168", "aes128", "aes192", "aes256")
DEFAULT_VIEW = "ViewDefault"
# ViewDefault do VRP: tudo, menos as tabelas de usuários/acesso do próprio SNMP (USM, VACM e snmpModules.18)
DEFAULT_VIEW_RULES = [["included", "1"], ["excluded", "1.3.6.1.6.3.15"], ["excluded", "1.3.6.1.6.3.16"],
                      ["excluded", "1.3.6.1.6.3.18"]]

DEFAULT_SNMP = {
    "enabled": False,            # snmp-agent
    "engine_id": "",             # snmp-agent local-engineid (vazio = automático, a partir do MAC)
    "complexity_check": True,    # undo = snmp-agent community complexity-check disable
    "communities": {},           # nome -> {"access": "read"|"write", "mib_view": str|None, "acl": int|None}
    "contact": DEFAULT_CONTACT,
    "location": DEFAULT_LOCATION,
    "versions": ["v3"],          # padrão do VRP8: só SNMPv3
    "targets": [],               # {"ip", "port", "vpn", "security_name", "version", "level", "source"}
    "trap_enable": False,
    "trap_source": "",
    "mib_views": {},             # nome -> [["included"|"excluded", "1.3.6.1"], ...]
    "groups": {},                # nome -> {"level", "read_view", "write_view", "notify_view", "acl"}
    "usm_users": {},             # nome -> {"group", "auth", "auth_key", "priv", "priv_key", "acl"}
}


def default_snmp() -> dict:
    return copy.deepcopy(DEFAULT_SNMP)


def merge(d: dict | None) -> dict:
    out = default_snmp()
    for k, v in copy.deepcopy(d or {}).items():
        if k in out:
            out[k] = v
    out["versions"] = [v for v in VERSIONS if v in out["versions"]]
    for t in out["targets"]:
        t.setdefault("port", 162)
        t.setdefault("vpn", "")
        t.setdefault("version", "v1")
        t.setdefault("level", "noauthentication")
        t.setdefault("source", "")
    for c in out["communities"].values():
        c.setdefault("access", "read")
        c.setdefault("mib_view", None)
        c.setdefault("acl", None)
    for g in out["groups"].values():
        for k in ("read_view", "write_view", "notify_view", "acl"):
            g.setdefault(k, None)
        g.setdefault("level", "noauthentication")
    for u in out["usm_users"].values():
        for k in ("group", "auth", "auth_key", "priv", "priv_key", "acl"):
            u.setdefault(k, None)
    return out


def from_settings(st: dict) -> dict:
    """Config do agente a partir do bloco "snmp" antigo do config.json (community/contact/location/trap_targets)."""
    out = default_snmp()
    if not st.get("enabled") and "community" not in st:
        return out
    community = st.get("community", "public")
    out.update(enabled=True, complexity_check=complexity_ok(community) or False,
               communities={community: {"access": "read", "mib_view": None, "acl": None}},
               versions=["v1", "v2c", "v3"], contact=st.get("contact", DEFAULT_CONTACT),
               location=st.get("location", DEFAULT_LOCATION))
    targets = st.get("trap_targets") or []
    for t in targets:
        host, port = (t[0], int(t[1])) if isinstance(t, (list, tuple)) else (t, 162)
        out["targets"].append({"ip": host, "port": port, "vpn": "", "version": "v2c", "level": "noauthentication",
                               "security_name": st.get("trap_community", community), "source": ""})
    out["trap_enable"] = bool(targets)
    return out


# ------------------------------------------------------------------ regras
def complexity_ok(name: str) -> bool:
    """Community do VRP8 com complexity-check: 8+ caracteres e pelo menos dois tipos (minúscula, maiúscula,
    número, especial)."""
    kinds = sum([any(c.islower() for c in name), any(c.isupper() for c in name), any(c.isdigit() for c in name),
                 any(not c.isalnum() for c in name)])
    return len(name) >= 8 and kinds >= 2


def default_engine_id(seed: str) -> str:
    """800007DB (enterprise Huawei 2011) + 03 (formato MAC) + MAC estável do equipamento."""
    return "800007DB03" + ("00E0FC" + hashlib.md5(seed.encode()).hexdigest()[:6]).upper()


def engine_id(snmp: dict, seed: str) -> str:
    return (snmp.get("engine_id") or default_engine_id(seed)).upper()


# nomes de sub-árvore aceitos no lugar do OID numérico (snmp-agent mib-view included iso-view iso)
MIB_NAMES = {
    "iso": "1", "org": "1.3", "dod": "1.3.6", "internet": "1.3.6.1", "mgmt": "1.3.6.1.2", "mib-2": "1.3.6.1.2.1",
    "system": "1.3.6.1.2.1.1", "interfaces": "1.3.6.1.2.1.2", "ip": "1.3.6.1.2.1.4", "snmp": "1.3.6.1.2.1.11",
    "bgp": "1.3.6.1.2.1.15", "ifMIB": "1.3.6.1.2.1.31", "private": "1.3.6.1.4", "enterprises": "1.3.6.1.4.1",
    "huawei": "1.3.6.1.4.1.2011", "snmpV2": "1.3.6.1.6", "snmpModules": "1.3.6.1.6.3",
    "snmpUsmMIB": "1.3.6.1.6.3.15", "snmpVacmMIB": "1.3.6.1.6.3.16",
}
_MIB_LOWER = {k.lower(): v for k, v in MIB_NAMES.items()}


def resolve_tree(tree: str) -> str | None:
    """OID numérico ou nome de MIB -> OID numérico (None se inválido)."""
    t = tree.strip(".")
    if t.lower() in _MIB_LOWER:
        return _MIB_LOWER[t.lower()]
    parts = t.split(".")
    if parts and all(p.isdigit() for p in parts) and int(parts[0]) <= 2:
        return ".".join(str(int(p)) for p in parts)
    return None


def oid_tuple(oid: str) -> tuple:
    oid = resolve_tree(oid) or oid
    return tuple(int(x) for x in oid.strip(".").split(".") if x)


def view_rules(snmp: dict, name: str | None):
    if not name:
        return None
    if name in snmp["mib_views"]:
        return snmp["mib_views"][name]
    if name == DEFAULT_VIEW:
        return DEFAULT_VIEW_RULES
    return []                         # view inexistente: nada é acessível


def in_view(rules, oid: str) -> bool:
    """VACM: vale a sub-árvore mais específica que contém o OID. rules None = sem restrição."""
    if rules is None:
        return True
    o = oid_tuple(oid)
    best, ok = -1, False
    for kind, tree in rules:
        t = oid_tuple(tree)
        if o[:len(t)] == t and len(t) > best:
            best, ok = len(t), kind == "included"
    return ok


def acl_permits(acls: dict, number, ip: str) -> bool:
    """ACL básica (2000-2999) aplicada à origem. ACL inexistente ou sem regras deixa passar, como no VRP;
    com regras, o que não casar com nenhuma é negado."""
    if not number:
        return True
    acl = acls.get(str(number))
    if not acl or not acl.get("rules"):
        return True
    addr = ipaddress.IPv4Address(ip) if ":" not in ip else None
    for _rid, rule in sorted(acl["rules"].items(), key=lambda kv: int(kv[0])):
        t = rule.split()
        if not t:
            continue
        action, rest = t[0], t[1:]
        match = True
        if "source" in rest:
            i = rest.index("source")
            src = rest[i + 1:i + 3]
            if src and src[0] != "any":
                if addr is None:
                    match = False
                else:
                    base = int(ipaddress.IPv4Address(src[0]))
                    wc = int(ipaddress.IPv4Address(src[1])) if len(src) > 1 and src[1] != "0" else 0
                    match = (int(addr) & ~wc) == (base & ~wc)
        if match:
            return action == "permit"
    return False


def level_of(auth: str | None, priv: str | None) -> str:
    return "privacy" if priv else ("authentication" if auth else "noauthentication")


# ------------------------------------------------------------------ render
def versions_text(vs: list) -> str:
    return "all" if list(vs) == list(VERSIONS) else " ".join(vs)


def target_line(t: dict) -> str:
    ln = f"snmp-agent target-host trap address udp-domain {t['ip']}"
    if int(t.get("port", 162)) != 162:
        ln += f" udp-port {t['port']}"
    if t.get("vpn"):
        ln += f" vpn-instance {t['vpn']}"
    if t.get("source"):
        ln += f" source {t['source']}"
    if t["version"] == "v3":
        ln += f" params securityname {t['security_name']} v3"
        if t["level"] != "noauthentication":
            ln += f" {t['level']}"
    else:
        ln += f" params securityname cipher {CIPHER_MASK} {t['version']}"
    return ln


def render(snmp: dict, seed: str) -> list[str]:
    s = snmp
    if not s["enabled"]:
        return []
    out = ["snmp-agent", f"snmp-agent local-engineid {engine_id(s, seed)}"]
    if not s["complexity_check"]:
        out.append("snmp-agent community complexity-check disable")
    for _name, c in s["communities"].items():
        ln = f"snmp-agent community {c['access']} cipher {CIPHER_MASK}"
        if c.get("mib_view"):
            ln += f" mib-view {c['mib_view']}"
        if c.get("acl"):
            ln += f" acl {c['acl']}"
        out.append(ln)
    out.append("#")
    if s["contact"] != DEFAULT_CONTACT:
        out.append(f"snmp-agent sys-info contact {s['contact']}")
    if s["location"] != DEFAULT_LOCATION:
        out.append(f"snmp-agent sys-info location {s['location']}")
    if s["versions"] != ["v3"]:
        out.append(f"snmp-agent sys-info version {versions_text(s['versions'])}")
    out += [target_line(t) for t in s["targets"]]
    if out[-1] != "#":
        out.append("#")
    for name, rules in s["mib_views"].items():
        out += [f"snmp-agent mib-view {kind} {name} {tree}" for kind, tree in rules]
    for name, g in s["groups"].items():
        ln = f"snmp-agent group v3 {name} {g['level']}"
        for k in ("read_view", "write_view", "notify_view"):
            if g.get(k):
                ln += f" {k.replace('_', '-')} {g[k]}"
        if g.get("acl"):
            ln += f" acl {g['acl']}"
        out.append(ln)
    for name, u in s["usm_users"].items():
        out.append(f"snmp-agent usm-user v3 {name}")
        if u.get("group"):
            out.append(f"snmp-agent usm-user v3 {name} group {u['group']}")
        if u.get("auth"):
            out.append(f"snmp-agent usm-user v3 {name} authentication-mode {u['auth']} cipher {CIPHER_MASK}")
        if u.get("priv"):
            out.append(f"snmp-agent usm-user v3 {name} privacy-mode {u['priv']} cipher {CIPHER_MASK}")
        if u.get("acl"):
            out.append(f"snmp-agent usm-user v3 {name} acl {u['acl']}")
    if out[-1] != "#":
        out.append("#")
    if s["trap_source"]:
        out.append(f"snmp-agent trap source {s['trap_source']}")
    if s["trap_enable"]:
        out.append("snmp-agent trap enable")
    if out[-1] != "#":
        out.append("#")
    return out
