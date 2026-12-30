"""Estado do equipamento simulado: configuração (running), sessões, índices de endereços, registros e commits."""
from __future__ import annotations

import copy
import ipaddress
import json
import os
import time
from collections import deque
from dataclasses import asdict, dataclass, field, fields

from . import ifcfg, snmpcfg


# --------------------------------------------------------------------------- config
@dataclass
class IpPool:
    name: str
    gateway: str = ""
    mask: str = ""
    sections: dict = field(default_factory=dict)   # id -> [start, end]
    dns: list = field(default_factory=list)

    def ranges(self):
        out = []
        for sid in sorted(self.sections, key=int):
            start, end = self.sections[sid]
            out.append((int(ipaddress.IPv4Address(start)), int(ipaddress.IPv4Address(end))))
        return out

    def contains(self, ip: str) -> bool:
        try:
            i = int(ipaddress.IPv4Address(ip))
        except ValueError:
            return False
        return any(a <= i <= b for a, b in self.ranges())

    def addresses(self):
        for a, b in self.ranges():
            for i in range(a, b + 1):
                yield str(ipaddress.IPv4Address(i))

    def size(self):
        return sum(b - a + 1 for a, b in self.ranges())

    def nth(self, n: int) -> str | None:
        for a, b in self.ranges():
            span = b - a + 1
            if n < span:
                return str(ipaddress.IPv4Address(a + n))
            n -= span
        return None


@dataclass
class QosProfile:
    name: str
    up_cir_kbps: int | None = None
    down_cir_kbps: int | None = None
    up_pir_kbps: int | None = None
    down_pir_kbps: int | None = None


def interim_entry(v) -> dict:
    """Estado salvo por versões anteriores guardava só os minutos (int)."""
    if isinstance(v, dict):
        return {"value": int(v.get("value", 0)), "second": bool(v.get("second")),
                "traffic": bool(v.get("traffic")), "hash": bool(v.get("hash"))}
    return {"value": int(v), "second": False, "traffic": False, "hash": False}


def interim_seconds(v) -> int | None:
    """Intervalo de accounting interim em segundos (None = desligado)."""
    e = interim_entry(v)
    secs = e["value"] if e["second"] else e["value"] * 60
    return secs or None


@dataclass
class Ipv6Prefix:
    """Prefixo de onde saem os endereços IPv6: 'local' (ND/SLAAC, /64 por usuário) ou 'delegation' (PD)."""
    name: str
    kind: str = "delegation"
    prefix: str = ""
    assign_len: int = 56

    def size(self) -> int:
        if not self.prefix:
            return 0
        net = ipaddress.IPv6Network(self.prefix, strict=False)
        return 2 ** max(0, self.assign_len - net.prefixlen)

    def nth(self, n: int) -> str | None:
        if not self.prefix or n >= self.size():
            return None
        net = ipaddress.IPv6Network(self.prefix, strict=False)
        addr = int(net.network_address) + n * 2 ** (128 - self.assign_len)
        return f"{ipaddress.IPv6Address(addr)}/{self.assign_len}"


@dataclass
class Ipv6Pool:
    name: str
    kind: str = "delegation"       # local | delegation
    prefix: str = ""               # nome do Ipv6Prefix
    dns: list = field(default_factory=list)


@dataclass
class Domain:
    name: str
    authentication_scheme: str = "default0"
    accounting_scheme: str = "default0"
    ip_pool: str = ""
    radius_group: str = ""
    ipv6_pools: list = field(default_factory=list)


@dataclass
class LocalUser:
    username: str
    password: str = ""
    service_types: list = field(default_factory=list)
    level: int = 0
    state: str = "active"      # active | block


@dataclass
class RadiusGroup:
    name: str
    auth_servers: list = field(default_factory=list)   # [ip, port, weight]
    acct_servers: list = field(default_factory=list)
    shared_key: str = ""
    algorithm: str = "master-backup"                   # master-backup | loading-share
    timeout: int | None = None                          # segundos (None = radius_timeout do config.json)
    retransmit: int | None = None                       # retransmissões (None = radius_retries)
    source_interface: str = ""                          # radius-server source interface X
    source_ip: str = ""                                 # radius-server source ip-address X


def weight(server) -> int:
    return int(server[2]) if len(server) > 2 else 0


DEFAULT_VTY = {"auth_mode": "aaa", "protocol": "all", "level": None, "idle_timeout": None}

# NetStream (NetFlow da Huawei). Padrões do VRP: versão 9, active 30 min, inactive 30 s, sem amostragem.
DEFAULT_NETSTREAM = {"version": "9", "hosts": [], "source": "", "active_min": 30, "inactive_s": 30,
                     "sampler": 1}

# BGP: asn None = "bgp" não configurado. peers: ip -> {"as", "description", "ignore", "listen_only",
# "password", "connect_interface", "ebgp_max_hop", "afs": ["ipv4"|"ipv6"]}
DEFAULT_BGP = {"asn": None, "router_id": "", "keepalive": 60, "hold": 180, "peers": {},
               "ipv4": {"networks": [], "import": []}, "ipv6": {"networks": [], "import": []}}


def default_bgp():
    return copy.deepcopy(DEFAULT_BGP)


def _merge_bgp(d: dict) -> dict:
    out = default_bgp()
    for k, v in copy.deepcopy(d or {}).items():
        if k in ("ipv4", "ipv6"):
            out[k] = {**out[k], **v}
        else:
            out[k] = v
    for ip, p in out["peers"].items():
        p.setdefault("afs", ["ipv6"] if ":" in ip else ["ipv4"])
    return out


def _load(cls, d: dict):
    names = {f.name for f in fields(cls)}
    return cls(**{k: v for k, v in d.items() if k in names})


@dataclass
class Config:
    sysname: str = "HUAWEI"
    pools: dict = field(default_factory=dict)
    domains: dict = field(default_factory=dict)
    local_users: dict = field(default_factory=dict)
    radius_groups: dict = field(default_factory=dict)
    auth_schemes: dict = field(default_factory=lambda: {"default0": ["local"], "default1": ["radius"]})
    acct_schemes: dict = field(default_factory=lambda: {"default0": "none", "default1": "radius"})
    interfaces: dict = field(default_factory=dict)      # nome -> lista de linhas de config
    qos_profiles: dict = field(default_factory=dict)
    ipv6_prefixes: dict = field(default_factory=dict)
    ipv6_pools: dict = field(default_factory=dict)
    acls: dict = field(default_factory=dict)                  # "3000" -> {"description", "step", "rules": {"5": "permit ..."}}
    radius_authorizations: dict = field(default_factory=dict)  # ip -> {"key", "group"} (clientes de CoA/DM)
    acct_interim: dict = field(default_factory=dict)          # accounting-scheme -> {value, second, traffic, hash}
    acct_send_update: dict = field(default_factory=dict)      # accounting-scheme -> True
    ssh_users: dict = field(default_factory=dict)             # nome -> {"auth": "password", "service": "stelnet"}
    vty: dict = field(default_factory=lambda: dict(DEFAULT_VTY))
    servers: dict = field(default_factory=lambda: {"stelnet": True, "telnet": True})
    bgp: dict = field(default_factory=default_bgp)
    netstream: dict = field(default_factory=lambda: copy.deepcopy(DEFAULT_NETSTREAM))
    static_routes: list = field(default_factory=list)   # {"prefix": "0.0.0.0/0", "nh": "x", "description": ""}
    snmp: dict = field(default_factory=snmpcfg.default_snmp)   # snmp-agent (ver snmpcfg.py)

    # ---- serialização
    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        c = cls()
        c.sysname = d.get("sysname", c.sysname)
        c.pools = {k: _load(IpPool, v) for k, v in d.get("pools", {}).items()}
        c.domains = {k: _load(Domain, v) for k, v in d.get("domains", {}).items()}
        c.local_users = {k: _load(LocalUser, v) for k, v in d.get("local_users", {}).items()}
        c.radius_groups = {k: _load(RadiusGroup, v) for k, v in d.get("radius_groups", {}).items()}
        c.auth_schemes = d.get("auth_schemes", c.auth_schemes)
        c.acct_schemes = d.get("acct_schemes", c.acct_schemes)
        c.interfaces = {k: ifcfg.normalize(v) for k, v in d.get("interfaces", {}).items()}
        c.qos_profiles = {k: _load(QosProfile, v) for k, v in d.get("qos_profiles", {}).items()}
        c.ipv6_prefixes = {k: _load(Ipv6Prefix, v) for k, v in d.get("ipv6_prefixes", {}).items()}
        c.ipv6_pools = {k: _load(Ipv6Pool, v) for k, v in d.get("ipv6_pools", {}).items()}
        c.acls = d.get("acls", {})
        c.radius_authorizations = d.get("radius_authorizations", {})
        c.acct_interim = {k: interim_entry(v) for k, v in d.get("acct_interim", {}).items()}
        c.acct_send_update = d.get("acct_send_update", {})
        c.ssh_users = d.get("ssh_users", {})
        c.vty = {**DEFAULT_VTY, **d.get("vty", {})}
        c.servers = {"stelnet": True, "telnet": True, **d.get("servers", {})}
        c.bgp = _merge_bgp(d.get("bgp"))
        c.netstream = {**copy.deepcopy(DEFAULT_NETSTREAM), **d.get("netstream", {})}
        c.static_routes = copy.deepcopy(d.get("static_routes", []))
        c.snmp = snmpcfg.merge(d.get("snmp"))
        return c

    # ---- consultas
    def interface_ip(self, name: str) -> str | None:
        """IP principal configurado na interface (linha 'ip address A M')."""
        for ln in self.interfaces.get(name, []):
            t = ln.split()
            if len(t) == 4 and t[0] == "ip" and t[1] == "address":
                return t[2]
        return None

    def default_domain_of(self, interface: str) -> str | None:
        """Domínio de 'access-type ... default-domain [pre-authentication P] authentication X' na interface."""
        for ln in self.interfaces.get(interface, []):
            t = ln.split()
            if "default-domain" in t:
                rest = t[t.index("default-domain") + 1:]
                if "authentication" in rest:
                    i = rest.index("authentication")
                    if i + 1 < len(rest):
                        return rest[i + 1]
        return None

    def group_source_ip(self, name: str) -> str | None:
        g = self.radius_groups.get(name)
        if not g:
            return None
        if g.source_ip:
            return g.source_ip
        if g.source_interface:
            return self.interface_ip(g.source_interface)
        return None

    # ---- render (display current-configuration / display this)
    def r_radius(self, name):
        rg = self.radius_groups[name]
        out = [f"radius-server group {name}"]
        out += [f" radius-server authentication {s[0]} {s[1]} weight {weight(s)}" for s in rg.auth_servers]
        out += [f" radius-server accounting {s[0]} {s[1]} weight {weight(s)}" for s in rg.acct_servers]
        if rg.shared_key:
            out.append(" radius-server shared-key-cipher %^%#" + "*" * 24 + "%^%#")
        if rg.algorithm != "master-backup":
            out.append(f" radius-server algorithm {rg.algorithm}")
        if rg.timeout is not None:
            out.append(f" radius-server timeout {rg.timeout}")
        if rg.retransmit is not None:
            out.append(f" radius-server retransmit {rg.retransmit}")
        if rg.source_interface:
            out.append(f" radius-server source interface {rg.source_interface}")
        if rg.source_ip:
            out.append(f" radius-server source ip-address {rg.source_ip}")
        return out + ["#"]

    def r_authorizations(self):
        out = []
        for ip, a in self.radius_authorizations.items():
            ln = (f"radius-server authorization {ip}" + (f" vpn-instance {a['vpn']}" if a.get("vpn") else "")
                  + f" destination-port {a.get('port', 3799)} shared-key-cipher %^%#" + "*" * 24 + "%^%#")
            if a.get("group"):
                ln += f" server-group {a['group']}"
            out.append(ln)
        return out + (["#"] if out else [])

    def r_acl(self, number):
        a = self.acls[number]
        out = [f"acl number {number}"]
        if a.get("description"):
            out.append(f" description {a['description']}")
        if a.get("step", 5) != 5:
            out.append(f" step {a['step']}")
        for rid in sorted(a.get("rules", {}), key=int):
            out.append(f" rule {rid} {a['rules'][rid]}")
        return out + ["#"]

    def r_pool(self, name):
        p = self.pools[name]
        out = [f"ip pool {name} bas local"]
        if p.gateway:
            out.append(f" gateway {p.gateway} {p.mask}")
        for sid in sorted(p.sections, key=int):
            s, e = p.sections[sid]
            out.append(f" section {sid} {s} {e}")
        if p.dns:
            out.append(" dns-server " + " ".join(p.dns))
        return out + ["#"]

    def r_v6prefix(self, name):
        p = self.ipv6_prefixes[name]
        out = [f"ipv6 prefix {name} {p.kind}"]
        if p.prefix:
            out.append(f" prefix {p.prefix}" + (f" delegating-prefix-length {p.assign_len}"
                                                if p.kind == "delegation" else ""))
        return out + ["#"]

    def r_v6pool(self, name):
        p = self.ipv6_pools[name]
        out = [f"ipv6 pool {name} bas {p.kind}"]
        if p.prefix:
            out.append(f" prefix {p.prefix}")
        if p.dns:
            out.append(" dns-server " + " ".join(p.dns))
        return out + ["#"]

    def r_qos(self, name):
        q = self.qos_profiles[name]
        out = [f"qos-profile {name}"]
        if q.up_cir_kbps:
            out.append(f" car cir {q.up_cir_kbps}" + (f" pir {q.up_pir_kbps}" if q.up_pir_kbps else "") + " inbound")
        if q.down_cir_kbps:
            out.append(f" car cir {q.down_cir_kbps}" + (f" pir {q.down_pir_kbps}" if q.down_pir_kbps else "")
                       + " outbound")
        return out + ["#"]

    def r_authen(self, name):
        return [f" authentication-scheme {name}", f"  authentication-mode {' '.join(self.auth_schemes[name])}", " #"]

    def r_acct(self, name):
        out = [f" accounting-scheme {name}", f"  accounting-mode {self.acct_schemes[name]}"]
        if name in self.acct_interim:
            it = self.acct_interim[name]
            out.append(f"  accounting interim interval {it['value']}" + (" second" if it.get("second") else "")
                       + (" traffic" if it.get("traffic") else "") + (" hash" if it.get("hash") else ""))
        if self.acct_send_update.get(name):
            out.append("  accounting send-update")
        return out + [" #"]

    def r_domain(self, name):
        d = self.domains[name]
        out = [f" domain {name}", f"  authentication-scheme {d.authentication_scheme}",
               f"  accounting-scheme {d.accounting_scheme}"]
        if d.radius_group:
            out.append(f"  radius-server group {d.radius_group}")
        if d.ip_pool:
            out.append(f"  ip-pool {d.ip_pool}")
        out += [f"  ipv6-pool {p}" for p in d.ipv6_pools]
        return out + [" #"]

    def r_aaa(self):
        out = ["aaa"]
        for name in self.auth_schemes:
            out += self.r_authen(name)
        for name in self.acct_schemes:
            out += self.r_acct(name)
        for name, u in self.local_users.items():
            out.append(f" local-user {name} password irreversible-cipher $1c$" + "*" * 20 + "$")
            if u.service_types:
                out.append(f" local-user {name} service-type {' '.join(u.service_types)}")
            if u.level:
                out.append(f" local-user {name} level {u.level}")
            if u.state == "block":
                out.append(f" local-user {name} state block")
        for name in self.domains:
            out += self.r_domain(name)
        return out + ["#"]

    def r_access(self):
        """stelnet/telnet server, ssh user e user-interface vty."""
        out = []
        if self.servers.get("stelnet", True):
            out.append("stelnet server enable")
        if self.servers.get("telnet", True):
            out.append("telnet server enable")
        for name, su in self.ssh_users.items():
            out.append(f"ssh user {name}")
            out.append(f"ssh user {name} authentication-type {su.get('auth', 'password')}")
            out.append(f"ssh user {name} service-type {su.get('service', 'stelnet')}")
        out += ["#"] + self.r_vty()
        return out

    def r_vty(self):
        v = self.vty
        out = ["user-interface vty 0 4", f" authentication-mode {v['auth_mode']}"]
        if v.get("level") is not None:
            out.append(f" user privilege level {v['level']}")
        if v.get("idle_timeout") is not None:
            out.append(f" idle-timeout {v['idle_timeout']} 0")
        out.append(f" protocol inbound {v['protocol']}")
        return out + ["#"]

    def r_netstream(self):
        n = self.netstream
        out = []
        if n["version"] != "9" or n["hosts"]:
            out.append(f"ip netstream export version {n['version']}")
        if n["source"]:
            out.append(f"ip netstream export source {n['source']}")
        out += [f"ip netstream export host {h} {p}" for h, p in n["hosts"]]
        if n["active_min"] != DEFAULT_NETSTREAM["active_min"]:
            out.append(f"ip netstream timeout active {n['active_min']}")
        if n["inactive_s"] != DEFAULT_NETSTREAM["inactive_s"]:
            out.append(f"ip netstream timeout inactive {n['inactive_s']}")
        if n["sampler"] > 1:
            out.append(f"ip netstream sampler fix-packets {n['sampler']} inbound")
        return out + (["#"] if out else [])

    def r_bgp_peer(self, ip, p):
        out = [f" peer {ip} as-number {p['as']}"]
        if p.get("description"):
            out.append(f" peer {ip} description {p['description']}")
        if p.get("connect_interface"):
            out.append(f" peer {ip} connect-interface {p['connect_interface']}")
        if p.get("ebgp_max_hop"):
            out.append(f" peer {ip} ebgp-max-hop {p['ebgp_max_hop']}")
        if p.get("password"):
            out.append(f" peer {ip} password cipher %^%#" + "*" * 24 + "%^%#")
        if p.get("listen_only"):
            out.append(f" peer {ip} listen-only")
        if p.get("ignore"):
            out.append(f" peer {ip} ignore")
        return out

    def r_bgp_af(self, af):
        b = self.bgp
        a = b[af]
        out = [f" {af}-family unicast"]
        if af == "ipv4":
            out.append("  undo synchronization")
        out += [f"  import-route {proto}" for proto in a["import"]]
        for net in a["networks"]:
            n = ipaddress.ip_network(net, strict=False)
            if af == "ipv4":
                out.append(f"  network {n.network_address} {n.netmask}")
            else:
                out.append(f"  network {str(n.network_address).upper()} {n.prefixlen}")
        out += [f"  peer {ip} enable" for ip, p in b["peers"].items() if af in p.get("afs", [])]
        return out + [" #"]

    def r_bgp(self):
        b = self.bgp
        if b["asn"] is None:
            return []
        out = [f"bgp {b['asn']}"]
        if b["router_id"]:
            out.append(f" router-id {b['router_id']}")
        if (b["keepalive"], b["hold"]) != (60, 180):
            out.append(f" timer keepalive {b['keepalive']} hold {b['hold']}")
        for ip, p in b["peers"].items():
            out += self.r_bgp_peer(ip, p)
        out.append(" #")
        out += self.r_bgp_af("ipv4")
        if b["ipv6"]["networks"] or b["ipv6"]["import"] or any("ipv6" in p.get("afs", []) for p in b["peers"].values()):
            out += self.r_bgp_af("ipv6")
        return out + ["#"]

    def r_static(self):
        out = []
        for r in self.static_routes:
            n = ipaddress.ip_network(r["prefix"])
            if n.version == 4:
                ln = f"ip route-static {n.network_address} {n.netmask} {r['nh']}"
            else:
                ln = f"ipv6 route-static {str(n.network_address).upper()} {n.prefixlen} {r['nh'].upper()}"
            if r.get("description"):
                ln += f" description {r['description']}"
            out.append(ln)
        return out + (["#"] if out else [])

    def r_interface(self, name):
        return ifcfg.render(name, self.interfaces.get(name, []))

    def render(self, section: str | None = None, phys: list | None = None) -> str:
        """Gera algo parecido com display current-configuration [configuration <seção>]."""
        parts = {
            "radius-server": ([ln for n in self.radius_groups for ln in self.r_radius(n)]
                              + self.r_authorizations()),
            "acl": [ln for n in sorted(self.acls, key=int) for ln in self.r_acl(n)],
            "qos-profile": [ln for n in self.qos_profiles for ln in self.r_qos(n)],
            "ip-pool": [ln for n in self.pools for ln in self.r_pool(n)],
            "ipv6": ([ln for n in self.ipv6_prefixes for ln in self.r_v6prefix(n)]
                     + [ln for n in self.ipv6_pools for ln in self.r_v6pool(n)]),
            "aaa": self.r_aaa(),
            "interface": [ln for n in ifcfg.sort_names(dict.fromkeys([*(phys or []), *self.interfaces]))
                          for ln in self.r_interface(n)],
            "user-interface": self.r_access(),
            "bgp": self.r_bgp(),
            "netstream": self.r_netstream(),
            "static": self.r_static(),
            "snmp": snmpcfg.render(self.snmp, "HUAWEI"),
        }
        if section:
            return "\n".join(["#"] + parts[section] + ["return"])
        out = ["!Software Version V800R021C10SPC600", "#", f"sysname {self.sysname}", "#"]
        for k in ("netstream", "radius-server", "acl", "qos-profile", "ip-pool", "ipv6", "aaa", "interface", "bgp",
                  "static", "snmp", "user-interface"):
            out += parts[k]
        out.append("return")
        return "\n".join(out)


# --------------------------------------------------------------------------- sessões
@dataclass
class Session:
    user_id: int
    username: str
    domain: str
    ip: str
    mac: str
    interface: str
    vlan: int | None
    acct_session_id: str
    access_type: str = "PPPoE"
    auth_method: str = "PPP"
    auth_mode: str = "local"
    pool: str | None = None
    ipv6_prefix: str | None = None       # prefixo ND/SLAAC (/64)
    ipv6_pd: str | None = None           # prefixo delegado (PD)
    up_cir_kbps: int | None = None
    down_cir_kbps: int | None = None
    up_pir_kbps: int | None = None
    down_pir_kbps: int | None = None
    qos_profile: str | None = None
    radius_class: list = field(default_factory=list)   # valores hex do atributo Class (ecoados no accounting)
    filter_id: str | None = None
    session_timeout: int | None = None
    idle_timeout: int | None = None
    interim_interval: int | None = None
    traffic_profile: str = "light"
    real: bool = False                   # cliente PPPoE de verdade: o tráfego vem da placa, não é simulado
    start: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)
    last_interim: float = field(default_factory=time.time)
    up_bytes: int = 0
    down_bytes: int = 0
    up_packets: int = 0
    down_packets: int = 0

    def online_seconds(self) -> int:
        return int(time.time() - self.start)

    def to_dict(self):
        d = asdict(self)
        d["online_seconds"] = self.online_seconds()
        return d

    @classmethod
    def from_dict(cls, d):
        return _load(cls, d)


OFFLINE_REASON = {
    "user-request": "User request to offline",
    "admin-reset": "Cut command",
    "radius-dm": "Radius DM request",
    "session-timeout": "Session time out",
    "idle-timeout": "Idle-cut",
    "lost-carrier": "PPP LCP echo timeout",
    "lost-service": "Lost service",
    "port-error": "Port down",
    "nas-request": "NAS request",
    "nas-reboot": "NAS reboot",
}


class Device:
    """Equipamento simulado. Tudo roda num único loop asyncio, então não há locks."""

    def __init__(self, settings: dict, state_file: str | None = None):
        self.settings = settings
        self.state_file = state_file
        self.sessions: dict[int, Session] = {}
        self._next_uid = 1
        self._acct_seq = 0
        self.faults = {
            "cli_latency_ms": 0,          # atraso em cada comando da CLI
            "force_auth_reject": False,    # rejeita todo login PPPoE
            "cli_error_commands": [],      # comandos (prefixo) que retornam erro
            "coa_nak": False,              # responde NAK para todo CoA/DM
            "radius_down": False,          # nenhum servidor RADIUS responde (simula queda)
        }
        self.events: list[dict] = []
        self.listeners = []                # callbacks(evento) para syslog/SNMP
        self.started = time.time()
        self.vty = 0                       # sessões CLI abertas
        self.cli_sessions: list[dict] = [] # {"vty", "user", "peer", "via", "level", "since", "cli", "close"}
        self.used_v4: dict[str, int] = {}
        self.used_v6: dict[str, int] = {}
        self._cursor: dict[str, int] = {}
        self.fail_records = deque(maxlen=200)
        self.offline_records = deque(maxlen=200)
        self.radius_stats: dict[str, dict] = {}
        self.coa_stats: dict = {}
        self.commits: list[dict] = []
        self.trial: dict | None = None     # commit trial em andamento
        self.if_counters: dict[str, dict] = {}   # interface -> octetos/pacotes (SNMP ifTable/ifXTable)
        self._ifindex: dict[str, int] = {}
        self.traffic_hooks = []            # callbacks(sessão, down_bytes, up_bytes, down_pkts, up_pkts) (NetFlow)
        self.bgp = None                    # BgpSpeaker (bgp.py), quando ativo
        self.netflow = None                # NetFlowExporter (netflow.py), quando ativo
        self.hostnet = None                # HostNet (hostnet.py): aplica a config nas placas de rede da VM
        self.pppoe = None                  # PppoeServer (pppoe.py): clientes PPPoE reais nas placas da VM
        self.host_addrs: dict[str, list] = {}   # interface -> ["ip/len"] aprendidos por DHCP (dhcp-alloc)

        initial = Config.from_dict(settings.get("initial_config", {}))
        if "snmp" not in settings.get("initial_config", {}):   # config.json antigo: SNMP só no bloco "snmp"
            initial.snmp = snmpcfg.from_settings(settings.get("snmp", {}))
        self.default_engine_id = snmpcfg.default_engine_id(initial.sysname)
        if not initial.snmp["engine_id"]:
            initial.snmp["engine_id"] = self.default_engine_id
        if state_file and os.path.exists(state_file):
            with open(state_file, encoding="utf-8") as f:
                raw = json.load(f)
            base = initial.to_dict()
            for k, v in base.items():      # seções novas que não existiam no estado salvo
                raw.setdefault(k, v)
            # Só as placas físicas (que não têm undo) voltam da config inicial. Subinterface, LoopBack e
            # Virtual-Template apagados com 'undo interface' continuam apagados depois de reiniciar.
            phys = set(self.physical_interfaces())
            for name, lines in base["interfaces"].items():
                if name in phys:
                    raw["interfaces"].setdefault(name, lines)
            self.running = Config.from_dict(raw)
        else:
            self.running = initial
        # configuração salva por versões antigas: a interface de gerência não aceita BAS/PPPoE/NetStream
        mg = self.running.interfaces.get(self.mgmt_interface())
        if mg:
            mg[:] = [ln for ln in mg if ln != "bas" and not ln.startswith((" ", "pppoe-server", "user-vlan"))
                     and "netstream" not in ln]
        self.baseline = self.running.to_dict()

    # ---- persistência
    def save(self):
        if not self.state_file:
            return
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump(self.running.to_dict(), f, indent=2, ensure_ascii=False)

    def candidate(self) -> Config:
        return copy.deepcopy(self.running)

    def commit_config(self, new: Config, user: str, label: str | None = None) -> str:
        before = {n: self.if_oper_up(n) for n in self.interface_names()}
        self.running = new
        cid = str(1000000001 + len(self.commits))
        self.commits.append({"id": cid, "label": label or "-", "user": user,
                             "time": time.strftime("%Y-%m-%d %H:%M:%S"), "config": new.to_dict()})
        del self.commits[:-100]
        self.save()
        self.log("commit", user=user, commit_id=cid, label=label or "-")
        for n in self.interface_names():
            up = self.if_oper_up(n)
            if n in before and before[n] != up:
                self.log("link-up" if up else "link-down", interface=n)
        return cid

    def log(self, kind: str, **data):
        ev = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "event": kind, **data}
        self.events.append(ev)
        del self.events[:-1000]
        for fn in self.listeners:
            try:
                fn(ev)
            except Exception:  # noqa: BLE001 - um listener com defeito não pode derrubar o simulador
                pass

    # ---- interfaces (SNMP, NetFlow e display interface)
    # GE0/0/0 é a gerência; as portas de serviço seguem na mesma placa (GE0/0/1 a GE0/0/8)
    DEFAULT_PHYS = [f"GigabitEthernet0/0/{i}" for i in range(9)]

    def physical_interfaces(self) -> list[str]:
        return list(self.settings.get("interfaces", self.DEFAULT_PHYS))

    def mgmt_interface(self) -> str:
        return self.settings.get("mgmt_interface", ifcfg.MGMT_DEFAULT)

    def interface_names(self) -> list[str]:
        return list(dict.fromkeys(self.physical_interfaces() + list(self.running.interfaces)))

    def if_index(self, name: str) -> int:
        """ifIndex estável enquanto o processo roda (interfaces novas recebem o próximo número)."""
        if name not in self._ifindex:
            for n in self.interface_names():
                self._ifindex.setdefault(n, len(self._ifindex) + 1)
            self._ifindex.setdefault(name, len(self._ifindex) + 1)
        return self._ifindex[name]

    def uplink_interface(self) -> str:
        return self.settings.get("uplink_interface", "GigabitEthernet0/0/1")

    def if_admin_up(self, name: str) -> bool:
        return not any(ln.strip() == "shutdown" for ln in self.running.interfaces.get(name, []))

    def if_phy_up(self, name: str) -> bool:
        """Porta física com "cabo": na VM, só as portas ligadas a uma placa do EVE; fora da VM, todas."""
        parent = name.split(".")[0]
        hn = self.hostnet
        if hn is None or not ifcfg.is_physical(parent):
            return True
        nic = hn.map.get(parent)
        return bool(nic) and hn.exists(nic)

    def if_oper_up(self, name: str) -> bool:
        parent = name.split(".")[0]
        if not (self.if_admin_up(name) and self.if_admin_up(parent) and self.if_phy_up(name)):
            return False
        if "." in name:            # subinterface sem VLAN configurada não sobe o protocolo
            return ifcfg.encapsulation(self.running.interfaces.get(name, []))["kind"] is not None
        return True

    def if_stats(self, name: str) -> dict:
        """Contadores da interface: os da placa real na VM (quando existe), senão os do tráfego simulado."""
        real = self.hostnet.stats(name) if self.hostnet else None
        return real or dict(self.if_counter(name))

    def if_counter(self, name: str) -> dict:
        c = self.if_counters.get(name)
        if c is None:
            c = self.if_counters[name] = {"in_octets": 0, "out_octets": 0, "in_pkts": 0, "out_pkts": 0}
        return c

    def add_traffic(self, s, down_bytes: int, up_bytes: int, down_pkts: int, up_pkts: int):
        """Contabiliza o tráfego de um assinante nas interfaces: entra pela de acesso (upload) e sai pelo
        uplink; o download faz o caminho inverso."""
        for name in dict.fromkeys((s.interface, s.interface.split(".")[0])):
            c = self.if_counter(name)
            c["in_octets"] += up_bytes
            c["in_pkts"] += up_pkts
            c["out_octets"] += down_bytes
            c["out_pkts"] += down_pkts
        c = self.if_counter(self.uplink_interface())
        c["in_octets"] += down_bytes
        c["in_pkts"] += down_pkts
        c["out_octets"] += up_bytes
        c["out_pkts"] += up_pkts
        for fn in self.traffic_hooks:
            try:
                fn(s, down_bytes, up_bytes, down_pkts, up_pkts)
            except Exception:  # noqa: BLE001
                pass

    def rstat(self, group: str, key: str, n: int = 1):
        st = self.radius_stats.setdefault(group, {})
        st[key] = st.get(key, 0) + n

    # ---- sessões
    def new_uid(self) -> int:
        uid = self._next_uid
        self._next_uid += 1
        return uid

    def new_acct_session_id(self) -> str:
        self._acct_seq += 1
        return f"{self.running.sysname[:8]}{int(time.time()) % 100000000:08d}{self._acct_seq:06d}"

    def add_session(self, s: Session):
        self.sessions[s.user_id] = s
        self._next_uid = max(self._next_uid, s.user_id + 1)
        self.used_v4[s.ip] = s.user_id
        for p in (s.ipv6_prefix, s.ipv6_pd):
            if p:
                self.used_v6[p] = s.user_id

    def remove_session(self, s: Session):
        self.sessions.pop(s.user_id, None)
        if self.used_v4.get(s.ip) == s.user_id:
            del self.used_v4[s.ip]
        for p in (s.ipv6_prefix, s.ipv6_pd):
            if p and self.used_v6.get(p) == s.user_id:
                del self.used_v6[p]

    def allocate_ip(self, pool_name: str) -> str | None:
        pool = self.running.pools.get(pool_name)
        if not pool:
            return None
        total = pool.size()
        start = self._cursor.get("v4:" + pool_name, 0)
        for k in range(total):
            n = (start + k) % total
            ip = pool.nth(n)
            if ip not in self.used_v4 and ip != pool.gateway:
                self._cursor["v4:" + pool_name] = n + 1
                return ip
        return None

    def allocate_v6(self, prefix_name: str) -> str | None:
        pfx = self.running.ipv6_prefixes.get(prefix_name)
        if not pfx or not pfx.prefix:
            return None
        total = pfx.size()
        start = self._cursor.get("v6:" + prefix_name, 0)
        for k in range(min(total, 1_000_000)):
            n = (start + k) % total
            p = pfx.nth(n)
            if p not in self.used_v6:
                self._cursor["v6:" + prefix_name] = n + 1
                return p
        return None

    def pool_of(self, ip: str) -> str | None:
        for name, p in self.running.pools.items():
            if p.contains(ip):
                return name
        return None

    def pool_used(self, name: str) -> int:
        return sum(1 for s in self.sessions.values() if s.pool == name)

    def v6_used(self, prefix_name: str) -> int:
        pfx = self.running.ipv6_prefixes.get(prefix_name)
        if not pfx or not pfx.prefix:
            return 0
        net = ipaddress.IPv6Network(pfx.prefix, strict=False)
        n = 0
        for p in self.used_v6:
            try:
                if ipaddress.IPv6Network(p, strict=False).subnet_of(net):
                    n += 1
            except (ValueError, TypeError):
                pass
        return n

    def find_sessions(self, username=None, user_id=None, ip=None, mac=None, domain=None, acct_session_id=None,
                      interface=None):
        def norm(m):
            return "".join(c for c in m.lower() if c in "0123456789abcdef")
        res = []
        for s in self.sessions.values():
            if username is not None and s.username.lower() != username.lower():
                continue
            if user_id is not None and s.user_id != int(user_id):
                continue
            if ip is not None and s.ip != ip:
                continue
            if mac is not None and norm(s.mac) != norm(mac):
                continue
            if domain is not None and s.domain.lower() != domain.lower():
                continue
            if acct_session_id is not None and s.acct_session_id != acct_session_id:
                continue
            if interface is not None and not s.interface.lower().startswith(interface.lower()):
                continue
            res.append(s)
        return res

    # ---- persistência de sessões (restart_behavior = persist)
    def save_sessions(self, path: str, credentials: dict):
        data = {"next_uid": self._next_uid, "sessions": [asdict(s) for s in self.sessions.values()],
                "credentials": credentials}
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)
        os.replace(tmp, path)

    def load_sessions(self, path: str) -> dict:
        if not os.path.exists(path):
            return {}
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        for d in data.get("sessions", []):
            if d.get("real"):
                continue            # cliente PPPoE real: ele mesmo redisca depois do reinício
            self.add_session(Session.from_dict(d))
        self._next_uid = max(self._next_uid, data.get("next_uid", 1))
        return data.get("credentials", {})
