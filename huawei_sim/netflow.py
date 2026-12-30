"""Exportador NetStream (NetFlow da Huawei): versões 5, 9 e IPFIX (10), só com a biblioteca padrão.

De onde vêm os fluxos: o tráfego simulado de cada assinante (traffic_loop) é repartido entre algumas
"conversas" (5-tupla assinante <-> serviço na internet). Cada conversa vira dois fluxos unidirecionais:
  upload   : entra pela interface de acesso do assinante e sai pelo uplink
  download : entra pelo uplink e sai pela interface de acesso
Um fluxo é exportado quando a interface de entrada tem "ip netstream inbound" ou a de saída tem
"ip netstream outbound" ("ipv6 netstream ..." para fluxos IPv6), como no equipamento.

Os fluxos saem do cache por active timeout ("ip netstream timeout active <min>"), inactive timeout
("... inactive <s>") ou fim da conversa/sessão. ifIndex de entrada/saída batem com o ifTable do SNMP.
O AS de origem/destino vem da tabela BGP recebida (longest match) quando há peers; senão, da lista de
destinos do config.json (netflow.destinations).
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import struct
import time

DEFAULT_DESTINATIONS = [
    {"name": "google", "prefix": "142.250.0.0/15", "prefix6": "2800:3f0::/32", "as": 15169, "weight": 30,
     "ports": [443], "udp_share": 0.3},
    {"name": "meta", "prefix": "157.240.0.0/16", "prefix6": "2a03:2880::/32", "as": 32934, "weight": 20,
     "ports": [443], "udp_share": 0.1},
    {"name": "netflix", "prefix": "45.57.0.0/17", "prefix6": "2a00:86c0::/32", "as": 2906, "weight": 15,
     "ports": [443]},
    {"name": "cloudflare", "prefix": "104.16.0.0/13", "prefix6": "2606:4700::/32", "as": 13335, "weight": 15,
     "ports": [443, 80], "udp_share": 0.2},
    {"name": "microsoft", "prefix": "20.0.0.0/11", "prefix6": "2603:1000::/25", "as": 8075, "weight": 10,
     "ports": [443]},
    {"name": "dns", "prefix": "8.8.8.0/24", "prefix6": "2001:4860:4860::/48", "as": 15169, "weight": 10,
     "ports": [53], "udp_share": 1.0},
]

TCP, UDP = 6, 17
FIN, SYN, PSH_ACK = 0x01, 0x02, 0x18

# (campo, tamanho) na ordem dos structs abaixo. 22/21 = FIRST/LAST_SWITCHED (uptime em ms) no v9;
# no IPFIX vão 152/153 (flowStart/EndMilliseconds, epoch em ms).
_COMMON = [(10, 4), (14, 4), (1, 8), (2, 8)]
_TAIL = [(7, 2), (11, 2), (6, 1), (4, 1), (5, 1), (16, 4), (17, 4)]
TPL = {
    (9, 4): [(8, 4), (12, 4), (15, 4)] + _COMMON + [(22, 4), (21, 4)] + _TAIL + [(9, 1), (13, 1), (61, 1)],
    (9, 6): [(27, 16), (28, 16), (62, 16)] + _COMMON + [(22, 4), (21, 4)] + _TAIL + [(29, 1), (30, 1), (61, 1)],
    (10, 4): [(8, 4), (12, 4), (15, 4)] + _COMMON + [(152, 8), (153, 8)] + _TAIL + [(9, 1), (13, 1), (61, 1)],
    (10, 6): [(27, 16), (28, 16), (62, 16)] + _COMMON + [(152, 8), (153, 8)] + _TAIL + [(29, 1), (30, 1), (61, 1)],
}
FMT = {
    (9, 4): struct.Struct("!4s4s4sIIQQIIHHBBBIIBBB"),
    (9, 6): struct.Struct("!16s16s16sIIQQIIHHBBBIIBBB"),
    (10, 4): struct.Struct("!4s4s4sIIQQQQHHBBBIIBBB"),
    (10, 6): struct.Struct("!16s16s16sIIQQQQHHBBBIIBBB"),
}
TPL_ID = {4: 256, 6: 257}
OPT_TPL_ID = 258
V5_HDR = struct.Struct("!HHIIIIBBH")
V5_REC = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
MTU = 1400


def _split(total: int, convs) -> list[int]:
    """Reparte 'total' pelos pesos das conversas sem perder o resto (a soma dos fluxos = tráfego da sessão)."""
    w = sum(c.weight for c in convs) or 1
    parts = [int(total * c.weight / w) for c in convs]
    if parts:
        parts[max(range(len(convs)), key=lambda i: convs[i].weight)] += total - sum(parts)
    return parts


def _as16(asn: int) -> int:
    return asn if asn <= 65535 else 23456      # AS_TRANS no NetFlow v5 (campos de 2 bytes)


class Conv:
    """Conversa assinante <-> serviço; gera um fluxo de upload e um de download."""
    __slots__ = ("session", "v6", "proto", "sub_ip", "srv_ip", "sub_port", "srv_port", "srv_as", "srv_peer_as",
                 "srv_mask", "sub_mask", "nh_up", "weight", "ends", "first", "last", "up_b", "up_p", "dn_b", "dn_p",
                 "exported")

    def __init__(self, **kw):
        for k in self.__slots__:
            setattr(self, k, kw.get(k))
        self.reset()
        self.exported = False

    def reset(self):
        self.first = self.last = None
        self.up_b = self.up_p = self.dn_b = self.dn_p = 0

    def has_data(self):
        return self.first is not None


class NetFlowExporter(asyncio.DatagramProtocol):
    def __init__(self, dev, cfg: dict | None = None):
        cfg = cfg or {}
        self.dev = dev
        self.cfg = cfg
        self.dests = cfg.get("destinations") or DEFAULT_DESTINATIONS
        self.flows_per_session = list(cfg.get("flows_per_session", [2, 6]))
        self.lifetime_s = list(cfg.get("conversation_lifetime_s", [15, 300]))
        self.ipv6_share = float(cfg.get("ipv6_share", 0.4))
        self.bgp_share = float(cfg.get("bgp_destination_share", 0.5))
        self.template_refresh_s = float(cfg.get("template_refresh_s", 60))
        self.template_refresh_pkts = int(cfg.get("template_refresh_packets", 20))
        self.domain = int(cfg.get("observation_domain", 0))
        self.convs: dict[int, list[Conv]] = {}
        self.stats = {"packets": 0, "records": 0, "bytes": 0, "templates": 0, "skipped_v6_in_v5": 0,
                      "by_host": {}, "last_export": None}
        self.seq_v9 = 0
        self.seq_ipfix = 0
        self.seq_v5 = 0
        self._tpl_last = 0.0
        self._tpl_pkts = 0
        self._tpl_version = None
        self.transport = None
        self._bound = None
        self.task = None
        dev.netflow = self
        dev.traffic_hooks.append(self.on_traffic)

    # ---- ciclo de vida
    def connection_made(self, transport):
        self.transport = transport

    def error_received(self, exc):
        self.stats["last_error"] = str(exc)

    async def start(self):
        await self._ensure_transport()
        self.task = asyncio.get_running_loop().create_task(self._loop())
        return self

    async def _ensure_transport(self):
        src = self.dev.running.netstream.get("source") or self.cfg.get("bind", "0.0.0.0")
        if self.transport and self._bound == src:
            return
        if self.transport:
            self.transport.close()
            self.transport = None
        loop = asyncio.get_running_loop()
        for addr in (src, "0.0.0.0"):
            try:
                await loop.create_datagram_endpoint(lambda: self, local_addr=(addr, 0))
                break
            except OSError:
                continue
        self._bound = src

    async def _loop(self):
        while True:
            await asyncio.sleep(1)
            try:
                await self._ensure_transport()
                self.flush()
            except Exception as e:  # noqa: BLE001 - o exportador não pode derrubar o simulador
                self.stats["last_error"] = repr(e)

    async def stop(self):
        if self.task:
            self.task.cancel()
        self.flush(force=True)
        if self.transport:
            self.transport.close()

    # ---- tráfego -> conversas
    def on_traffic(self, s, down_bytes, up_bytes, down_pkts, up_pkts):
        convs = self.convs.get(s.user_id)
        if convs is None or (convs and convs[0].session is not s):
            convs = self.convs[s.user_id] = []
        if not convs or len(convs) < self.flows_per_session[0]:
            for _ in range(random.randint(*self.flows_per_session) - len(convs)):
                convs.append(self._new_conv(s))
        now = time.time()
        ups, downs = _split(up_bytes, convs), _split(down_bytes, convs)
        upp, dnp = _split(up_pkts, convs), _split(down_pkts, convs)
        for c, ub, db, up, dp in zip(convs, ups, downs, upp, dnp):
            if not (ub or db):
                continue
            if c.first is None:
                c.first = now
            c.last = now
            c.up_b += ub
            c.dn_b += db
            c.up_p += max(1, up) if ub else 0
            c.dn_p += max(1, dp) if db else 0

    def _pick_dest(self):
        total = sum(d.get("weight", 1) for d in self.dests)
        r = random.uniform(0, total)
        for d in self.dests:
            r -= d.get("weight", 1)
            if r <= 0:
                return d
        return self.dests[-1]

    @staticmethod
    def _host_in(prefix: str) -> str:
        net = ipaddress.ip_network(prefix, strict=False)
        span = min(net.num_addresses - 1, 2 ** 64)
        return str(net.network_address + (random.randint(1, span - 1) if span > 2 else 0))

    def _new_conv(self, s) -> Conv:
        v6 = bool(s.ipv6_prefix) and random.random() < self.ipv6_share
        ver = 6 if v6 else 4
        bgp = self.dev.bgp
        dest = self._pick_dest()
        proto = UDP if random.random() < dest.get("udp_share", 0) else TCP
        srv_port = random.choice(dest.get("ports", [443]))
        srv_as, peer_as, nh, mask = int(dest.get("as", 0)), int(dest.get("as", 0)), None, None
        route = bgp.random_route(ver) if bgp and random.random() < self.bgp_share else None
        if route and ipaddress.ip_network(route[0]).prefixlen < (8 if ver == 4 else 16):
            route = None                     # rota default/curta demais: usa a lista de destinos
        if route:
            prefix, attrs = route
            srv = self._host_in(prefix)
        else:
            prefix = dest.get("prefix6" if v6 else "prefix") or ("2001:db8:ffff::/48" if v6 else "198.51.100.0/24")
            srv = self._host_in(prefix)
            hit = bgp.lookup(srv) if bgp else None
            if hit:
                prefix, attrs = hit
            else:
                attrs = None
        if attrs:
            srv_as, peer_as, nh = attrs.get("origin_as", srv_as), attrs.get("peer_as", peer_as), attrs.get("next_hop")
        mask = ipaddress.ip_network(prefix, strict=False).prefixlen
        if v6:
            net = ipaddress.IPv6Network(s.ipv6_prefix, strict=False)
            sub_ip = str(net.network_address + random.randint(1, 2 ** 64 - 1)) if net.prefixlen <= 64 else \
                str(net.network_address + 1)
            sub_mask = net.prefixlen
        else:
            sub_ip, sub_mask = s.ip, self._pool_mask(s)
        return Conv(session=s, v6=v6, proto=proto, sub_ip=sub_ip, srv_ip=srv, sub_port=random.randint(49152, 65535),
                    srv_port=srv_port, srv_as=srv_as, srv_peer_as=peer_as, srv_mask=mask, sub_mask=sub_mask,
                    nh_up=nh or self.cfg.get("uplink_next_hop" + ("6" if v6 else "")) or ("::" if v6 else "0.0.0.0"),
                    weight=random.paretovariate(1.2), ends=time.time() + random.uniform(*self.lifetime_s))

    def _pool_mask(self, s) -> int:
        p = self.dev.running.pools.get(s.pool or "")
        if p and p.gateway and p.mask:
            try:
                return ipaddress.IPv4Network(f"0.0.0.0/{p.mask}").prefixlen
            except ValueError:
                pass
        return 32

    # ---- cache -> registros
    def _gates(self) -> dict:
        """(interface, 4|6) -> {"inbound", "outbound"} conforme "ip/ipv6 netstream ..." nas interfaces."""
        out = {}
        for name, lines in self.dev.running.interfaces.items():
            for ln in lines:
                t = ln.split()
                if len(t) == 3 and t[1] == "netstream" and t[0] in ("ip", "ipv6") and t[2] in ("inbound", "outbound"):
                    out.setdefault((name, 4 if t[0] == "ip" else 6), set()).add(t[2])
        return out

    @staticmethod
    def _gate(gates, ifname, ver, kind):
        for n in (ifname, ifname.split(".")[0]):
            if kind in gates.get((n, ver), ()):
                return True
        return False

    def flush(self, force=False):
        ns = self.dev.running.netstream
        now = time.time()
        active, inactive = ns["active_min"] * 60, ns["inactive_s"]
        gates = self._gates()
        sessions = self.dev.sessions
        out = {4: [], 6: []}
        for uid, convs in list(self.convs.items()):
            alive = bool(convs) and sessions.get(uid) is convs[0].session
            keep = []
            for c in convs:
                ended = force or not alive or now >= c.ends
                if c.has_data() and (ended or now - c.last >= inactive or now - c.first >= active):
                    if ns["hosts"]:
                        out[6 if c.v6 else 4] += self._records(c, ended, gates)
                    c.reset()
                    c.exported = True
                if not ended:
                    keep.append(c)
            if keep:
                self.convs[uid] = keep
            else:
                del self.convs[uid]
        if ns["hosts"] and (out[4] or out[6]):
            self._send(ns, out)

    def _records(self, c: Conv, ended: bool, gates) -> list[tuple]:
        uplink = self.dev.uplink_interface()
        access = c.session.interface
        idx = self.dev.if_index
        ver = 6 if c.v6 else 4
        flags = (0 if c.exported else SYN) | PSH_ACK | (FIN if ended else 0)
        flags = flags if c.proto == TCP else 0
        zero = "::" if c.v6 else "0.0.0.0"
        as_mode = self.dev.running.netstream.get("as_mode", "origin-as")
        srv_as = c.srv_peer_as if as_mode == "peer-as" else c.srv_as
        recs = []
        for direction in ("up", "down"):
            if direction == "up":
                ing, egr, b, p = access, uplink, c.up_b, c.up_p
                src, dst, sport, dport, nh = c.sub_ip, c.srv_ip, c.sub_port, c.srv_port, c.nh_up
                src_as, dst_as, smask, dmask = 0, srv_as, c.sub_mask, c.srv_mask
            else:
                ing, egr, b, p = uplink, access, c.dn_b, c.dn_p
                src, dst, sport, dport, nh = c.srv_ip, c.sub_ip, c.srv_port, c.sub_port, zero
                src_as, dst_as, smask, dmask = srv_as, 0, c.srv_mask, c.sub_mask
            if not b:
                continue
            if self._gate(gates, ing, ver, "inbound"):
                dirn = 0
            elif self._gate(gates, egr, ver, "outbound"):
                dirn = 1
            else:
                continue
            n = self.dev.running.netstream.get("sampler", 1)
            if n > 1:
                sp = int(p / n + random.random())
                if not sp:
                    continue
                b, p = max(1, b * sp // p), sp
            recs.append((ver, src, dst, nh, idx(ing), idx(egr), b, p, c.first, c.last, sport, dport, flags,
                         c.proto, 0, src_as, dst_as, smask, dmask, dirn))
        return recs

    # ---- codificação e envio
    def _uptime_ms(self, t):
        return int((t - self.dev.started) * 1000) & 0xFFFFFFFF

    def _pack(self, version, r) -> bytes:
        ver, src, dst, nh, i_if, o_if, b, p, first, last, sport, dport, flags, proto, tos, sas, das, sm, dm, dirn = r
        a = ipaddress.ip_address
        if version == 9:
            t1, t2 = self._uptime_ms(first), self._uptime_ms(last)
        else:
            t1, t2 = int(first * 1000), int(last * 1000)
        return FMT[(version, ver)].pack(a(src).packed, a(dst).packed, a(nh).packed, i_if, o_if, b, p, t1, t2,
                                        sport, dport, flags, proto, tos, sas, das, sm, dm, dirn)

    def _templates(self, version, sampler) -> tuple[bytes, int]:
        recs = b""
        for ver in (4, 6):
            fields = TPL[(version, ver)]
            recs += struct.pack("!HH", TPL_ID[ver], len(fields)) + b"".join(struct.pack("!HH", *f) for f in fields)
        sets = struct.pack("!HH", 0 if version == 9 else 2, 4 + len(recs)) + recs
        n = 2
        if sampler > 1:
            if version == 9:
                body = struct.pack("!HHH", OPT_TPL_ID, 4, 8) + struct.pack("!HHHHHH", 1, 4, 34, 4, 35, 1)
                body += b"\0" * (-len(body) % 4)
                sets += struct.pack("!HH", 1, 4 + len(body)) + body
            else:
                body = struct.pack("!HHH", OPT_TPL_ID, 3, 1) + struct.pack("!HHHHHH", 149, 4, 34, 4, 35, 1)
                sets += struct.pack("!HH", 3, 4 + len(body)) + body
            data = struct.pack("!IIB", self.domain, sampler, 1)
            data += b"\0" * (-(len(data) + 4) % 4)
            sets += struct.pack("!HH", OPT_TPL_ID, 4 + len(data)) + data
            n += 2
        return sets, n

    def _send(self, ns, recs: dict):
        version = {"5": 5, "9": 9, "ipfix": 10}.get(str(ns["version"]), 9)
        if version != self._tpl_version:
            self._tpl_version, self._tpl_last, self._tpl_pkts = version, 0.0, 0
        now = time.time()
        packets = []
        if version == 5:
            self.stats["skipped_v6_in_v5"] += len(recs[6])
            rs = recs[4]
            for i in range(0, len(rs), 30):
                chunk = rs[i:i + 30]
                n = ns.get("sampler", 1)
                hdr = V5_HDR.pack(5, len(chunk), self._uptime_ms(now), int(now), int(now % 1 * 1e9), self.seq_v5,
                                  0, 0, (0x4000 | min(n, 0x3FFF)) if n > 1 else 0)
                body = b"".join(V5_REC.pack(ipaddress.IPv4Address(r[1]).packed, ipaddress.IPv4Address(r[2]).packed,
                                            ipaddress.IPv4Address(r[3]).packed, r[4] & 0xFFFF, r[5] & 0xFFFF,
                                            min(r[7], 0xFFFFFFFF), min(r[6], 0xFFFFFFFF), self._uptime_ms(r[8]),
                                            self._uptime_ms(r[9]), r[10], r[11], 0, r[12], r[13], r[14],
                                            _as16(r[15]), _as16(r[16]), r[17], r[18], 0)
                                for r in chunk)
                self.seq_v5 += len(chunk)
                packets.append((hdr + body, len(chunk), False))
        else:
            for ver in (4, 6):
                size = FMT[(version, ver)].size
                rs = recs[ver]
                i = 0
                while i < len(rs):
                    tpl_due = (now - self._tpl_last >= self.template_refresh_s
                               or self._tpl_pkts >= self.template_refresh_pkts)
                    tpl, ntpl = self._templates(version, ns.get("sampler", 1)) if tpl_due else (b"", 0)
                    room = (MTU - 20 - len(tpl) - 4) // size
                    chunk = rs[i:i + max(1, room)]
                    i += len(chunk)
                    data = b"".join(self._pack(version, r) for r in chunk)
                    data += b"\0" * (-len(data) % 4)
                    body = tpl + struct.pack("!HH", TPL_ID[ver], 4 + len(data)) + data
                    if version == 9:
                        hdr = struct.pack("!HHIIII", 9, ntpl + len(chunk), self._uptime_ms(now), int(now),
                                          self.seq_v9, self.domain)
                        self.seq_v9 += 1
                    else:
                        hdr = struct.pack("!HHIII", 10, 16 + len(body), int(now), self.seq_ipfix, self.domain)
                        self.seq_ipfix += len(chunk)
                    if tpl_due:
                        self._tpl_last, self._tpl_pkts = now, 0
                    self._tpl_pkts += 1
                    packets.append((hdr + body, len(chunk), tpl_due))
        for pkt, nrec, had_tpl in packets:
            for host, port in ns["hosts"]:
                try:
                    self.transport.sendto(pkt, (host, int(port)))
                except Exception as e:  # noqa: BLE001
                    self.stats["last_error"] = str(e)
                    continue
                st = self.stats["by_host"].setdefault(f"{host}:{port}", {"packets": 0, "records": 0, "bytes": 0})
                st["packets"] += 1
                st["records"] += nrec
                st["bytes"] += len(pkt)
            self.stats["packets"] += 1
            self.stats["records"] += nrec
            self.stats["bytes"] += len(pkt)
            self.stats["templates"] += 1 if had_tpl else 0
        self.stats["last_export"] = time.strftime("%Y-%m-%d %H:%M:%S")

    # ---- consultas (CLI)
    def cache(self) -> list[Conv]:
        return [c for convs in self.convs.values() for c in convs]

    def status(self) -> dict:
        ns = self.dev.running.netstream
        return {"config": ns, "active_conversations": len(self.cache()), "stats": self.stats}
