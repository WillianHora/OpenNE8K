"""Agente SNMP v1/v2c/v3 (GET, GETNEXT, GETBULK, SET) e traps v1/v2c/v3.

O agente segue a configuração snmp-agent da running config (snmpcfg.py): liga/desliga, versões aceitas,
communities (read/write, mib-view, ACL), SNMPv3 com USM (autenticação MD5/SHA/SHA-2 e privacidade
DES/3DES/AES, ver snmpv3.py) e VACM (grupos e mib-views), target-host e trap source.
SET só altera sysContact, sysName e sysLocation (vão para a running config, como no equipamento).

MIBs atendidas:
  - SNMPv2-MIB system (sysDescr, sysObjectID, sysUpTime, sysContact, sysName, sysLocation, sysServices)
  - IF-MIB ifTable e ifXTable: status, velocidade, MAC e contadores de octetos/pacotes (32 e 64 bits)
    alimentados pelo tráfego simulado dos assinantes (acesso e uplink) — dá para gerar gráfico de link
  - IP-MIB ipAddrTable (endereços das interfaces)
  - BGP4-MIB (RFC 4273): bgpVersion, bgpLocalAs, bgpIdentifier e bgpPeerTable
  - HUAWEI-ENTITY-EXTENT-MIB hwEntityCpuUsage/hwEntityMemUsage/hwEntityTemperature
  - OIDs de laboratório configuráveis em snmp.custom_oids (padrão: total de assinantes online,
    online por domínio e uso de pool). Troque pelos OIDs Huawei reais que o seu monitoramento consulta.
Traps: coldStart, linkDown/linkUp (shutdown/undo shutdown), bgpEstablished/bgpBackwardTransition,
servidor RADIUS fora/de volta (OIDs configuráveis).
"""
from __future__ import annotations

import asyncio
import bisect
import copy
import hashlib
import ipaddress
import random
import socket
import time
from types import SimpleNamespace

from . import snmpcfg as SC
from . import snmpv3 as usm

# ------------------------------------------------------------------ BER
INTEGER, OCTET_STRING, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER32, GAUGE32, TIMETICKS, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x46
GET, GETNEXT, RESPONSE, SET, TRAPV1, GETBULK, TRAPV2, REPORT = 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA7, 0xA8
NO_SUCH_OBJECT, END_OF_MIB = 0x80, 0x82
V1, V2C, V3 = 0, 1, 3
ERR_TOO_BIG, ERR_NO_SUCH_NAME, ERR_BAD_VALUE, ERR_NO_ACCESS, ERR_WRONG_TYPE = 1, 2, 3, 6, 7
ERR_AUTHORIZATION, ERR_NOT_WRITABLE = 16, 17
FLAG_AUTH, FLAG_PRIV, FLAG_REPORTABLE = 1, 2, 4
USM_STATS = "1.3.6.1.6.3.15.1.1"     # .1 unsupportedSecLevels .2 notInTimeWindows .3 unknownUserNames
#                                      .4 unknownEngineIDs .5 wrongDigests .6 decryptionErrors
SYS_WRITABLE = {"1.3.6.1.2.1.1.4.0": "contact", "1.3.6.1.2.1.1.5.0": "sysname", "1.3.6.1.2.1.1.6.0": "location"}


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def enc_int(v, tag=INTEGER):
    if tag == INTEGER:
        n = max(1, (v.bit_length() + 8) // 8)
        return tlv(tag, v.to_bytes(n, "big", signed=True))
    n = max(1, (v.bit_length() + 7) // 8)
    b = v.to_bytes(n, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(tag, b)


def enc_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    body = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return tlv(OID, body)


def dec(data: bytes, i=0):
    """Decodifica um TLV. Retorna (tag, valor_bruto, próxima_posição)."""
    tag = data[i]
    ln = data[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, data[i:i + ln], i + ln


def dec_seq(data: bytes):
    out, i = [], 0
    while i < len(data):
        tag, val, i = dec(data, i)
        out.append((tag, val))
    return out


def dec_oid(b: bytes) -> str:
    parts = [b[0] // 40, b[0] % 40]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def oid_key(oid: str):
    return tuple(int(x) for x in oid.strip(".").split("."))


def enc_value(v):
    kind, val = v
    if kind == "int":
        return enc_int(val)
    if kind == "str":
        return tlv(OCTET_STRING, val.encode())
    if kind == "oid":
        return enc_oid(val)
    if kind == "gauge":
        return enc_int(val, GAUGE32)
    if kind == "counter":
        return enc_int(val & 0xFFFFFFFF, COUNTER32)
    if kind == "counter64":
        return enc_int(val, COUNTER64)
    if kind == "ticks":
        return enc_int(val & 0xFFFFFFFF, TIMETICKS)
    if kind == "ip":
        return tlv(IPADDRESS, ipaddress.IPv4Address(val).packed)
    if kind == "bytes":
        return tlv(OCTET_STRING, bytes(val))
    return tlv(NULL, b"")


def varbind(oid, value_bytes):
    return tlv(SEQUENCE, enc_oid(oid) + value_bytes)


def message(community, pdu_tag, req_id, err, err_idx, varbinds: bytes, version=V2C):
    pdu = tlv(pdu_tag, enc_int(req_id) + enc_int(err) + enc_int(err_idx) + tlv(SEQUENCE, varbinds))
    return tlv(SEQUENCE, enc_int(version) + tlv(OCTET_STRING, community.encode()) + pdu)


# ------------------------------------------------------------------ dados das MIBs
BGP_PEER = "1.3.6.1.2.1.15.3.1"
HW_ENTITY = "1.3.6.1.4.1.2011.5.25.31.1.1.1.1"


def if_type(name: str) -> int:
    if name.startswith("LoopBack"):
        return 24                     # softwareLoopback
    if "." in name:
        return 135                    # l2vlan (subinterface)
    if name.startswith(("Virtual-Template", "NULL", "Eth-Trunk")):
        return 53 if not name.startswith("Eth-Trunk") else 161   # propVirtual / ieee8023adLag
    return 6                          # ethernetCsmacd


def if_speed_bps(name: str) -> int:
    base = name.split(".")[0]
    for prefix, bps in (("100GE", 100_000_000_000), ("50GE", 50_000_000_000), ("40GE", 40_000_000_000),
                        ("25GE", 25_000_000_000), ("XGigabitEthernet", 10_000_000_000),
                        ("GigabitEthernet", 1_000_000_000), ("Eth-Trunk", 2_000_000_000)):
        if base.startswith(prefix):
            return bps
    return 0


def base_mac(sysname: str) -> bytes:
    """MAC estável por equipamento (OUI 00:e0:fc da Huawei)."""
    return bytes.fromhex("00e0fc") + hashlib.md5(sysname.encode()).digest()[:3]


def device_load(dev) -> tuple[int, int]:
    from .cli.cmd_basic import _load
    return _load(SimpleNamespace(dev=dev))


# ------------------------------------------------------------------ agente
class SnmpAgent(asyncio.DatagramProtocol):
    def __init__(self, dev, cfg: dict):
        """cfg: bloco "snmp" do config.json (porta, sys_object_id, OIDs extras). O resto vem da running config."""
        self.dev, self.cfg = dev, cfg
        self.custom = cfg.get("custom_oids", {})
        self.entity_index = int(cfg.get("entity_index", 16842753))
        self.max_response = int(cfg.get("max_response_bytes", 60000))
        self.transport = None
        self._cache = None
        self._cache_at = 0.0
        self.stats: dict[str, int] = {}
        self.boots = self._load_boots()
        self.boot_time = time.time()
        self._salt = random.getrandbits(63)
        self.traps = None
        dev.snmp_agent = self

    # ---- engine (SNMPv3)
    def _load_boots(self) -> int:
        """snmpEngineBoots: cresce a cada partida (fica ao lado do estado salvo)."""
        path = f"{self.dev.state_file}.engineboots" if getattr(self.dev, "state_file", None) else None
        n = 1
        if path:
            try:
                with open(path, encoding="utf-8") as f:
                    n = int(f.read().strip() or 0) + 1
            except (OSError, ValueError):
                n = 1
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(str(n))
            except OSError:
                pass
        return n

    def engine_id(self) -> bytes:
        conf = self.dev.running.snmp
        return bytes.fromhex(conf.get("engine_id") or getattr(self.dev, "default_engine_id", "")
                             or SC.default_engine_id("HUAWEI"))

    def engine_time(self) -> int:
        return int(time.time() - self.boot_time)

    def next_salt(self) -> int:
        self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
        return self._salt

    def count(self, key: str, n: int = 1):
        self.stats[key] = self.stats.get(key, 0) + n

    def connection_made(self, transport):
        self.transport = transport

    def ticks(self):
        return int((time.time() - self.dev.started) * 100)

    def mib(self) -> dict:
        d = self.dev
        model = d.settings.get("model", "NetEngine 8000 M8")
        m = {
            "1.3.6.1.2.1.1.1.0": ("str", f"Huawei Versatile Routing Platform Software VRP (R) software, "
                                         f"Version 8.211 ({model} {d.settings.get('software_version', 'V800R021C10SPC600')})"),
            "1.3.6.1.2.1.1.2.0": ("oid", self.cfg.get("sys_object_id", "1.3.6.1.4.1.2011")),
            "1.3.6.1.2.1.1.3.0": ("ticks", self.ticks()),
            "1.3.6.1.2.1.1.4.0": ("str", d.running.snmp["contact"]),
            "1.3.6.1.2.1.1.5.0": ("str", d.running.sysname),
            "1.3.6.1.2.1.1.6.0": ("str", d.running.snmp["location"]),
            "1.3.6.1.2.1.1.7.0": ("int", 78),
            # SNMPv2-MIB snmp group e SNMP-FRAMEWORK-MIB snmpEngine
            "1.3.6.1.2.1.11.1.0": ("counter", self.stats.get("in_pkts", 0)),
            "1.3.6.1.2.1.11.2.0": ("counter", self.stats.get("out_pkts", 0)),
            "1.3.6.1.2.1.11.3.0": ("counter", self.stats.get("bad_version", 0)),
            "1.3.6.1.2.1.11.4.0": ("counter", self.stats.get("bad_community", 0)),
            "1.3.6.1.2.1.11.5.0": ("counter", self.stats.get("bad_community_use", 0)),
            "1.3.6.1.2.1.11.30.0": ("int", 1 if d.running.snmp["trap_enable"] else 2),
            "1.3.6.1.6.3.10.2.1.1.0": ("bytes", self.engine_id()),
            "1.3.6.1.6.3.10.2.1.2.0": ("int", self.boots),
            "1.3.6.1.6.3.10.2.1.3.0": ("int", self.engine_time()),
            "1.3.6.1.6.3.10.2.1.4.0": ("int", 65507),
            **{f"{USM_STATS}.{i}.0": ("counter", self.stats.get(k, 0)) for i, k in
               enumerate(("unsupported_level", "not_in_time", "unknown_user", "unknown_engine", "wrong_digest",
                          "decrypt_errors"), 1)},
        }
        self._interfaces(m)
        self._ip_addresses(m)
        self._bgp(m)
        cpu, mem = device_load(d)
        e = self.entity_index
        m[f"{HW_ENTITY}.5.{e}"] = ("int", cpu)
        m[f"{HW_ENTITY}.7.{e}"] = ("int", mem)
        m[f"{HW_ENTITY}.11.{e}"] = ("int", 42)
        self._custom(m)
        return m

    def _interfaces(self, m):
        d = self.dev
        names = d.interface_names()
        mac = base_mac(d.running.sysname)
        m["1.3.6.1.2.1.2.1.0"] = ("int", len(names))
        for name in names:
            i = d.if_index(name)
            c = d.if_stats(name)
            lines = d.running.interfaces.get(name, [])
            descr = next((ln[len("description "):] for ln in lines if ln.startswith("description ")), "")
            speed = if_speed_bps(name)
            admin = 1 if d.if_admin_up(name) else 2
            oper = 1 if d.if_oper_up(name) else 2
            t = "1.3.6.1.2.1.2.2.1"
            m[f"{t}.1.{i}"] = ("int", i)
            m[f"{t}.2.{i}"] = ("str", name)
            m[f"{t}.3.{i}"] = ("int", if_type(name))
            m[f"{t}.4.{i}"] = ("int", 1500)
            m[f"{t}.5.{i}"] = ("gauge", min(speed, 0xFFFFFFFF))
            m[f"{t}.6.{i}"] = ("bytes", b"" if name.startswith("LoopBack") else mac)
            m[f"{t}.7.{i}"] = ("int", admin)
            m[f"{t}.8.{i}"] = ("int", oper)
            m[f"{t}.9.{i}"] = ("ticks", 0)
            m[f"{t}.10.{i}"] = ("counter", c["in_octets"])
            m[f"{t}.11.{i}"] = ("counter", c["in_pkts"])
            m[f"{t}.13.{i}"] = ("counter", 0)
            m[f"{t}.14.{i}"] = ("counter", 0)
            m[f"{t}.16.{i}"] = ("counter", c["out_octets"])
            m[f"{t}.17.{i}"] = ("counter", c["out_pkts"])
            m[f"{t}.19.{i}"] = ("counter", 0)
            m[f"{t}.20.{i}"] = ("counter", 0)
            x = "1.3.6.1.2.1.31.1.1.1"
            m[f"{x}.1.{i}"] = ("str", name)
            m[f"{x}.6.{i}"] = ("counter64", c["in_octets"])
            m[f"{x}.7.{i}"] = ("counter64", c["in_pkts"])
            m[f"{x}.10.{i}"] = ("counter64", c["out_octets"])
            m[f"{x}.11.{i}"] = ("counter64", c["out_pkts"])
            m[f"{x}.15.{i}"] = ("gauge", speed // 1_000_000)
            m[f"{x}.18.{i}"] = ("str", descr)

    def _ip_addresses(self, m):
        d = self.dev
        for name, lines in d.running.interfaces.items():
            for ln in lines:
                t = ln.split()
                if len(t) >= 4 and t[0] == "ip" and t[1] == "address":
                    try:
                        mask = str(ipaddress.IPv4Network(f"0.0.0.0/{t[3]}").netmask)
                    except ValueError:
                        continue
                    b = "1.3.6.1.2.1.4.20.1"
                    m[f"{b}.1.{t[2]}"] = ("ip", t[2])
                    m[f"{b}.2.{t[2]}"] = ("int", d.if_index(name))
                    m[f"{b}.3.{t[2]}"] = ("ip", mask)

    def _bgp(self, m):
        d = self.dev
        conf = d.running.bgp
        if conf.get("asn") is None:
            return
        sp = d.bgp
        m["1.3.6.1.2.1.15.1.0"] = ("bytes", b"\x10")          # versão 4
        m["1.3.6.1.2.1.15.2.0"] = ("int", conf["asn"] if conf["asn"] <= 65535 else 23456)
        m["1.3.6.1.2.1.15.4.0"] = ("ip", sp.router_id if sp else (conf.get("router_id") or "0.0.0.0"))
        from .bgp import STATES
        now = time.time()
        for ip, pc in conf["peers"].items():
            if ":" in ip:
                continue                                     # BGP4-MIB só tem peers IPv4
            p = sp.peers.get(ip) if sp else None
            state = p.state if p else "Idle"
            v = {
                1: ("ip", p.remote_id if p else "0.0.0.0"),
                2: ("int", STATES.index(state) + 1),
                3: ("int", 1 if pc.get("ignore") else 2),
                4: ("int", 4 if p and p.conn else 0),
                5: ("ip", p.local_addr if p and p.conn and ":" not in p.local_addr else "0.0.0.0"),
                6: ("int", p.local_port if p and p.conn else 0),
                7: ("ip", ip),
                8: ("int", p.remote_port if p and p.conn else 0),
                9: ("int", int(pc.get("as", 0)) if int(pc.get("as", 0)) <= 65535 else 23456),
                10: ("counter", p.upd_in if p else 0),
                11: ("counter", p.upd_out if p else 0),
                12: ("counter", sum(p.msgs_in.values()) if p else 0),
                13: ("counter", sum(p.msgs_out.values()) if p else 0),
                14: ("bytes", bytes(p.last_error) if p else b"\x00\x00"),
                15: ("counter", p.up_count if p else 0),
                16: ("gauge", int(now - (p.up_since or p.down_since)) if p else 0),
                17: ("int", int(sp.retry_s) if sp else 32),
                18: ("int", p.conn.hold if p and p.conn else 0),
                19: ("int", p.conn.keepalive if p and p.conn else 0),
                20: ("int", conf.get("hold", 180)),
                21: ("int", conf.get("keepalive", 60)),
                22: ("int", 15),
                23: ("int", 30),
                24: ("gauge", int(now - p.last_update_in) if p and p.last_update_in else 0),
            }
            for col, val in v.items():
                m[f"{BGP_PEER}.{col}.{ip}"] = val

    def _custom(self, m):
        d = self.dev
        online = self.custom.get("online_users")
        if online:
            m[online] = ("gauge", len(d.sessions))
        by_dom = self.custom.get("online_by_domain")
        if by_dom:
            for i, name in enumerate(d.running.domains, 1):
                m[f"{by_dom}.1.{i}"] = ("str", name)
                m[f"{by_dom}.2.{i}"] = ("gauge", len(d.find_sessions(domain=name)))
        pools = self.custom.get("pool_usage")
        if pools:
            for i, (name, p) in enumerate(d.running.pools.items(), 1):
                m[f"{pools}.1.{i}"] = ("str", name)
                m[f"{pools}.2.{i}"] = ("gauge", p.size())
                m[f"{pools}.3.{i}"] = ("gauge", d.pool_used(name))

    def snapshot(self):
        """MIB + chaves ordenadas, reaproveitadas por 1 s (um walk faz centenas de GETNEXT seguidos)."""
        now = time.time()
        if self._cache is None or now - self._cache_at >= 1.0:
            mib = self.mib()
            keys = sorted(mib, key=oid_key)
            self._cache = (mib, keys, [oid_key(k) for k in keys])
            self._cache_at = now
        return self._cache

    def datagram_received(self, data, addr):
        try:
            resp = self.process(data, addr[0])
        except Exception:  # noqa: BLE001 - pacote malformado: ignora
            self.count("asn_errors")
            return
        if resp:
            self.count("out_pkts")
            self.transport.sendto(resp, addr)

    @staticmethod
    def _next(keys, tkeys, oid, v1, mib, rules=None):
        """Próximo OID depois de 'oid' dentro da view (no v1 pula Counter64, que não existe no SNMPv1)."""
        i = bisect.bisect_right(tkeys, oid_key(oid))
        while i < len(keys):
            k = keys[i]
            if (v1 and mib[k][0] == "counter64") or not SC.in_view(rules, k):
                i += 1
                continue
            return k
        return None

    # ---- v1/v2c
    def process(self, data: bytes, src: str = "127.0.0.1"):
        _t, msg, _ = dec(data)
        items = dec_seq(msg)
        version = int.from_bytes(items[0][1], "big")
        self.count("in_pkts")
        conf = self.dev.running.snmp
        if not conf["enabled"]:                       # sem 'snmp-agent' o equipamento não responde
            return None
        if version == V3:
            return self._process_v3(data, items, conf, src)
        if version not in (V1, V2C) or ("v1" if version == V1 else "v2c") not in conf["versions"]:
            self.count("bad_version")
            return None
        community = items[1][1].decode(errors="replace")
        cm = conf["communities"].get(community)
        if cm is None:
            self.count("bad_community")
            self.dev.log("snmp-bad-community", community=community, peer=src)
            return None
        if not SC.acl_permits(self.dev.running.acls, cm.get("acl"), src):
            self.count("bad_community_use")
            self.dev.log("snmp-acl-deny", peer=src, acl=cm.get("acl"))
            return None
        rules = SC.view_rules(conf, cm.get("mib_view") or SC.DEFAULT_VIEW)
        write = rules if cm["access"] == "write" else []
        pdu_tag, pdu = items[2]
        out = self.handle_pdu(pdu_tag, pdu, version == V1, rules, write)
        if out is None:
            return None
        return tlv(SEQUENCE, enc_int(version) + tlv(OCTET_STRING, community.encode()) + out)

    # ---- PDU (comum às três versões)
    def handle_pdu(self, pdu_tag, pdu: bytes, v1: bool, rules, write_rules):
        f = dec_seq(pdu)
        req_id = int.from_bytes(f[0][1], "big", signed=True)
        vbl = [dec_seq(vb) for _tag, vb in dec_seq(f[3][1])]
        oids = [dec_oid(v[0][1]) for v in vbl]
        mib, keys, tkeys = self.snapshot()

        def reply(vbs: bytes, err=0, idx=0):
            if err == ERR_TOO_BIG:
                self.count("too_big")
            elif err == ERR_NO_SUCH_NAME:
                self.count("no_such_name")
            elif err in (ERR_BAD_VALUE, ERR_WRONG_TYPE):
                self.count("bad_value")
            return tlv(RESPONSE, enc_int(req_id) + enc_int(err) + enc_int(idx) + tlv(SEQUENCE, vbs))

        def echo():
            return b"".join(varbind(o, tlv(NULL, b"")) for o in oids)

        if pdu_tag == SET:
            self.count("set_req")
            orig = b"".join(varbind(dec_oid(v[0][1]), tlv(v[1][0], v[1][1])) for v in vbl)
            changes = {}
            for n, v in enumerate(vbl, 1):
                o = dec_oid(v[0][1])
                if not SC.in_view(write_rules, o):
                    return reply(orig, ERR_NO_SUCH_NAME if v1 else ERR_NO_ACCESS, n)
                if o not in SYS_WRITABLE:
                    return reply(orig, ERR_NO_SUCH_NAME if v1 else ERR_NOT_WRITABLE, n)
                val = v[1][1].decode(errors="replace")
                if v[1][0] != OCTET_STRING:
                    return reply(orig, ERR_BAD_VALUE if v1 else ERR_WRONG_TYPE, n)
                if not 1 <= len(val) <= 255 or (SYS_WRITABLE[o] == "sysname" and " " in val):
                    return reply(orig, ERR_BAD_VALUE, n)
                changes[SYS_WRITABLE[o]] = val
            self._apply_set(changes)
            self.count("set", len(changes))
            return reply(orig)
        out = b""
        if pdu_tag == GET:
            self.count("get_req")
            for n, o in enumerate(oids, 1):
                if o in mib and SC.in_view(rules, o) and not (v1 and mib[o][0] == "counter64"):
                    out += varbind(o, enc_value(mib[o]))
                    self.count("got")
                elif v1:
                    return reply(echo(), ERR_NO_SUCH_NAME, n)
                else:
                    out += varbind(o, tlv(NO_SUCH_OBJECT, b""))
        elif pdu_tag == GETNEXT:
            self.count("getnext_req")
            for n, o in enumerate(oids, 1):
                nxt = self._next(keys, tkeys, o, v1, mib, rules)
                if nxt is None:
                    if v1:
                        return reply(echo(), ERR_NO_SUCH_NAME, n)
                    out += varbind(o, tlv(END_OF_MIB, b""))
                else:
                    out += varbind(nxt, enc_value(mib[nxt]))
                    self.count("got")
        elif pdu_tag == GETBULK and not v1:
            self.count("getbulk_req")
            non_rep = max(0, int.from_bytes(f[1][1], "big", signed=True))
            reps = max(0, int.from_bytes(f[2][1], "big", signed=True))
            for o in oids[:non_rep]:
                nxt = self._next(keys, tkeys, o, False, mib, rules)
                out += varbind(nxt, enc_value(mib[nxt])) if nxt else varbind(o, tlv(END_OF_MIB, b""))
            cur = list(oids[non_rep:])
            for _ in range(reps):
                if not cur:
                    break
                row, done = b"", True
                for k, o in enumerate(cur):
                    nxt = self._next(keys, tkeys, o, False, mib, rules)
                    if nxt is None:
                        row += varbind(o, tlv(END_OF_MIB, b""))
                    else:
                        row += varbind(nxt, enc_value(mib[nxt]))
                        self.count("got")
                        cur[k] = nxt
                        done = False
                if len(out) + len(row) > self.max_response and out:
                    break                                    # resposta parcial (permitido no GETBULK)
                out += row
                if done:
                    break
        else:
            return None
        if len(out) > self.max_response:
            return reply(echo(), ERR_TOO_BIG, 0)
        return reply(out)

    def _apply_set(self, changes: dict):
        """SET em sysContact/sysName/sysLocation vira configuração (commit), como no equipamento."""
        if not changes:
            return
        new = copy.deepcopy(self.dev.running)
        for k, v in changes.items():
            if k == "sysname":
                new.sysname = v
            else:
                new.snmp[k] = v
        self.dev.commit_config(new, "snmp", "snmp-set")
        self._cache = None

    # ---- v3 (USM + VACM)
    @staticmethod
    def _auth_offset(data: bytes, sp_raw: bytes) -> int:
        """Posição de msgAuthenticationParameters dentro da mensagem (para zerar antes do HMAC)."""
        base = data.find(sp_raw)
        _t, seq, _ = dec(sp_raw)
        i, pos = 0, base + (len(sp_raw) - len(seq))
        for n in range(5):
            _tag, val, nxt = dec(seq, i)
            if n == 4:
                return pos + nxt - len(val)
            i = nxt
        raise ValueError("auth params")

    def _process_v3(self, data, items, conf, src):
        if "v3" not in conf["versions"]:
            self.count("bad_version")
            return None
        glob = dec_seq(items[1][1])
        msg_id = int.from_bytes(glob[0][1], "big", signed=True)
        flags = glob[2][1][0] if glob[2][1] else 0
        if int.from_bytes(glob[3][1], "big") != 3:          # só o modelo de segurança USM
            return None
        sp_raw = items[2][1]
        sp = dec_seq(dec(sp_raw)[1])
        eng, user = sp[0][1], sp[3][1]
        boots = int.from_bytes(sp[1][1], "big")
        etime = int.from_bytes(sp[2][1], "big")
        auth_p, priv_p = sp[4][1], sp[5][1]
        local = self.engine_id()
        want_auth, want_priv = bool(flags & FLAG_AUTH), bool(flags & FLAG_PRIV)
        name = user.decode(errors="replace")

        def plain_req_id():
            tag, val = items[3]
            if tag != SEQUENCE:
                return 0
            try:
                return int.from_bytes(dec_seq(dec_seq(val)[2][1])[0][1], "big", signed=True)
            except (IndexError, ValueError):
                return 0

        def report(key, idx, auth=None):
            self.count(key)
            if not flags & FLAG_REPORTABLE:
                return None
            vb = varbind(f"{USM_STATS}.{idx}.0", enc_int(self.stats[key], COUNTER32))
            pdu = tlv(REPORT, enc_int(0 if auth else plain_req_id()) + enc_int(0) + enc_int(0) + tlv(SEQUENCE, vb))
            scoped = tlv(SEQUENCE, tlv(OCTET_STRING, local) + tlv(OCTET_STRING, b"") + pdu)
            return build_v3(msg_id, local, self.boots, self.engine_time(), user if idx != 4 else b"", scoped,
                            *(auth or (None, None)))

        if eng != local:
            return report("unknown_engine", 4)              # descoberta: o gerente aprende engineID/boots/time
        u = conf["usm_users"].get(name)
        if u is None:
            self.dev.log("snmp-v3-unknown-user", user=name, peer=src)
            return report("unknown_user", 3)
        if ((want_priv and not want_auth) or (want_auth and not u.get("auth"))
                or (want_priv and (not u.get("priv") or not usm.HAVE_CRYPTO))):
            return report("unsupported_level", 1)
        akey = None
        if want_auth:
            akey = usm.local_key(u["auth"], u["auth_key"], local)
            off = self._auth_offset(data, sp_raw)
            zeroed = data[:off] + b"\x00" * len(auth_p) + data[off + len(auth_p):]
            if len(auth_p) != usm.AUTH[u["auth"]][1] or usm.digest(u["auth"], akey, zeroed) != auth_p:
                self.dev.log("snmp-v3-wrong-digest", user=name, peer=src)
                return report("wrong_digest", 5)
            if boots != self.boots or abs(etime - self.engine_time()) > 150:
                return report("not_in_time", 2, (u, akey))  # report autenticado (o gerente ressincroniza)
        tag, val = items[3]
        if want_priv:
            try:
                pkey = usm.priv_key(u["auth"], u["priv"], u["priv_key"], local)
                tag2, sc_val, _ = dec(usm.decrypt(u["priv"], pkey, boots, etime, val, priv_p))
                sc = dec_seq(sc_val)
                if tag2 != SEQUENCE or len(sc) != 3 or sc[2][0] not in (GET, GETNEXT, SET, GETBULK):
                    raise ValueError("scopedPDU")
            except Exception:  # noqa: BLE001 - chave errada ou pacote corrompido
                self.dev.log("snmp-v3-decryption-error", user=name, peer=src)
                return report("decrypt_errors", 6)
        else:
            if tag != SEQUENCE:
                return None
            sc = dec_seq(val)
        ctx_name = sc[1][1]
        pdu_tag, pdu = sc[2]
        acls = self.dev.running.acls
        g = conf["groups"].get(u.get("group") or "")
        if not SC.acl_permits(acls, u.get("acl"), src) or (g and not SC.acl_permits(acls, g.get("acl"), src)):
            self.count("bad_community_use")
            self.dev.log("snmp-acl-deny", peer=src, user=name)
            return None
        level = "privacy" if want_priv else "authentication" if want_auth else "noauthentication"
        if g is None or SC.LEVELS.index(level) < SC.LEVELS.index(g["level"]):
            f = dec_seq(pdu)                                # sem grupo ou nível abaixo do grupo: authorizationError
            out = tlv(RESPONSE, enc_int(int.from_bytes(f[0][1], "big", signed=True)) + enc_int(ERR_AUTHORIZATION)
                      + enc_int(0) + tlv(SEQUENCE, f[3][1]))
        else:
            rules = SC.view_rules(conf, g.get("read_view") or SC.DEFAULT_VIEW)
            write = SC.view_rules(conf, g["write_view"]) if g.get("write_view") else []
            out = self.handle_pdu(pdu_tag, pdu, False, rules, write)
        if out is None:
            return None
        scoped = tlv(SEQUENCE, tlv(OCTET_STRING, local) + tlv(OCTET_STRING, ctx_name) + out)
        return build_v3(msg_id, local, self.boots, self.engine_time(), user, scoped,
                        u if want_auth else None, akey, want_priv, self.next_salt())


def build_v3(msg_id, engine: bytes, boots: int, etime: int, user: bytes, scoped: bytes, u=None, akey=None,
             priv=False, salt=0) -> bytes:
    """Mensagem SNMPv3 (USM). Com u/akey autentica; com priv também cifra o scopedPDU."""
    flags, priv_params, msg_data = 0, b"", scoped
    if u is not None:
        flags |= FLAG_AUTH
        if priv:
            flags |= FLAG_PRIV
            pkey = usm.priv_key(u["auth"], u["priv"], u["priv_key"], engine)
            enc, priv_params = usm.encrypt(u["priv"], pkey, boots, etime, scoped, salt)
            msg_data = tlv(OCTET_STRING, enc)
    glob = tlv(SEQUENCE, enc_int(msg_id) + enc_int(65507) + tlv(OCTET_STRING, bytes([flags])) + enc_int(3))

    def build(ap: bytes) -> bytes:
        sp = tlv(SEQUENCE, tlv(OCTET_STRING, engine) + enc_int(boots) + enc_int(etime) + tlv(OCTET_STRING, user)
                 + tlv(OCTET_STRING, ap) + tlv(OCTET_STRING, priv_params))
        return tlv(SEQUENCE, enc_int(3) + glob + tlv(OCTET_STRING, sp) + msg_data)
    whole = build(b"\x00" * (usm.AUTH[u["auth"]][1] if u is not None else 0))
    if u is not None:
        whole = build(usm.digest(u["auth"], akey, whole))
    return whole


class TrapSender(asyncio.DatagramProtocol):
    """Traps para os snmp-agent target-host (v1, v2c ou v3), com snmp-agent trap enable e trap source."""
    TRAPS = {
        "cold-start": "1.3.6.1.6.3.1.1.5.1",
        "link-down": "1.3.6.1.6.3.1.1.5.3",
        "link-up": "1.3.6.1.6.3.1.1.5.4",
        "bgp-established": "1.3.6.1.2.1.15.0.1",          # bgpEstablishedNotification (RFC 4273)
        "bgp-backward-transition": "1.3.6.1.2.1.15.0.2",  # bgpBackwardTransNotification
    }
    GENERIC = {"1.3.6.1.6.3.1.1.5.1": 0, "1.3.6.1.6.3.1.1.5.2": 1, "1.3.6.1.6.3.1.1.5.3": 2,
               "1.3.6.1.6.3.1.1.5.4": 3, "1.3.6.1.6.3.1.1.5.5": 4}

    def __init__(self, dev, cfg: dict):
        self.dev, self.cfg = dev, cfg
        self.oids = {**self.TRAPS, **cfg.get("trap_oids", {})}
        self.transport = None
        self._socks: dict[str, socket.socket | None] = {}
        self._req = random.getrandbits(20)
        self.sent = 0

    async def start(self):
        loop = asyncio.get_running_loop()
        self.transport, _ = await loop.create_datagram_endpoint(lambda: self, local_addr=("0.0.0.0", 0))
        self.dev.listeners.append(self.on_event)
        ag = getattr(self.dev, "snmp_agent", None)
        if ag is not None:
            ag.traps = self
        return self

    def close(self):
        if self.transport:
            self.transport.close()
        for s in self._socks.values():
            if s:
                s.close()

    def _sendto(self, pkt: bytes, dest, src_ip: str | None):
        """Com snmp-agent trap source, sai pelo IP da interface (se ele existir na máquina)."""
        if src_ip:
            if src_ip not in self._socks:
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    s.setblocking(False)
                    s.bind((src_ip, 0))
                except OSError:
                    s = None
                self._socks[src_ip] = s
            s = self._socks[src_ip]
            if s is not None:
                try:
                    s.sendto(pkt, dest)
                    return
                except OSError:
                    pass
        self.transport.sendto(pkt, dest)

    def _engine(self):
        ag = getattr(self.dev, "snmp_agent", None)
        if ag is not None:
            return ag.engine_id(), ag.boots, ag.engine_time()
        conf = self.dev.running.snmp
        eid = conf.get("engine_id") or SC.default_engine_id("HUAWEI")
        return bytes.fromhex(eid), 1, int(time.time() - self.dev.started)

    def send(self, trap_oid: str, extra: list | None = None):
        conf = self.dev.running.snmp
        if not (conf["enabled"] and conf["trap_enable"] and conf["targets"]):
            return
        self._req = (self._req + 1) & 0x7FFFFFFF
        ticks = int((time.time() - self.dev.started) * 100)
        extra_vbs = b"".join(varbind(oid, enc_value(val)) for oid, val in extra or [])
        vbs = (varbind("1.3.6.1.2.1.1.3.0", enc_int(ticks, TIMETICKS))
               + varbind("1.3.6.1.6.3.1.1.4.1.0", enc_oid(trap_oid)) + extra_vbs)
        pdu2 = tlv(TRAPV2, enc_int(self._req) + enc_int(0) + enc_int(0) + tlv(SEQUENCE, vbs))
        src_ip = self.dev.running.interface_ip(conf["trap_source"]) if conf["trap_source"] else None
        for t in conf["targets"]:
            if t["version"] == "v1":
                generic = self.GENERIC.get(trap_oid)
                if generic is None:
                    ent, spec = trap_oid.rsplit(".", 1)
                    ent = ent[:-2] if ent.endswith(".0") else ent
                    generic, spec = 6, int(spec)
                else:
                    ent, spec = self.cfg.get("sys_object_id", "1.3.6.1.4.1.2011"), 0
                pdu1 = tlv(TRAPV1, enc_oid(ent) + tlv(IPADDRESS, ipaddress.IPv4Address(src_ip or "0.0.0.0").packed)
                           + enc_int(generic) + enc_int(spec) + enc_int(ticks & 0xFFFFFFFF, TIMETICKS)
                           + tlv(SEQUENCE, extra_vbs))
                pkt = tlv(SEQUENCE, enc_int(V1) + tlv(OCTET_STRING, t["security_name"].encode()) + pdu1)
            elif t["version"] == "v2c":
                pkt = tlv(SEQUENCE, enc_int(V2C) + tlv(OCTET_STRING, t["security_name"].encode()) + pdu2)
            else:
                pkt = self._v3(conf, t, pdu2)
                if pkt is None:
                    continue
            self._sendto(pkt, (t["ip"], int(t["port"])), src_ip)
        self.sent += 1

    def _v3(self, conf, t, pdu2):
        u = conf["usm_users"].get(t["security_name"])
        level = t.get("level", "noauthentication")
        if u is None or (level != "noauthentication" and not u.get("auth")) or \
                (level == "privacy" and (not u.get("priv") or not usm.HAVE_CRYPTO)):
            self.dev.log("snmp-trap-skipped", target=t["ip"], user=t["security_name"], reason="usm-user/level")
            return None
        engine, boots, etime = self._engine()
        scoped = tlv(SEQUENCE, tlv(OCTET_STRING, engine) + tlv(OCTET_STRING, b"") + pdu2)
        if level == "noauthentication":
            return build_v3(self._req, engine, boots, etime, t["security_name"].encode(), scoped)
        akey = usm.local_key(u["auth"], u["auth_key"], engine)
        return build_v3(self._req, engine, boots, etime, t["security_name"].encode(), scoped, u, akey,
                        level == "privacy", random.getrandbits(63))

    def on_event(self, ev):
        kind = ev["event"]
        oid = self.oids.get(kind)
        if not oid:
            return
        if kind in ("link-down", "link-up"):
            i = self.dev.if_index(ev["interface"])
            admin = 1 if self.dev.if_admin_up(ev["interface"]) else 2
            oper = 1 if kind == "link-up" else 2
            self.send(oid, [(f"1.3.6.1.2.1.2.2.1.1.{i}", ("int", i)), (f"1.3.6.1.2.1.2.2.1.7.{i}", ("int", admin)),
                            (f"1.3.6.1.2.1.2.2.1.8.{i}", ("int", oper)),
                            (f"1.3.6.1.2.1.31.1.1.1.1.{i}", ("str", ev["interface"]))])
            return
        if kind in ("bgp-established", "bgp-backward-transition") and ":" not in ev.get("peer", ":"):
            from .bgp import STATES
            ip = ev["peer"]
            p = self.dev.bgp.peers.get(ip) if self.dev.bgp else None
            err = bytes(p.last_error) if p else b"\x00\x00"
            state = STATES.index(p.state) + 1 if p else 1
            self.send(oid, [(f"{BGP_PEER}.7.{ip}", ("ip", ip)), (f"{BGP_PEER}.14.{ip}", ("bytes", err)),
                            (f"{BGP_PEER}.2.{ip}", ("int", state))])
            return
        text = "; ".join(f"{k}={v}" for k, v in ev.items() if k not in ("ts", "event"))
        self.send(oid, [("1.3.6.1.2.1.1.5.0", ("str", self.dev.running.sysname)),
                        (oid + ".1", ("str", text))])
