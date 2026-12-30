"""Servidor PPPoE de verdade nas placas da VM (EVE-NG/PNETLab): clientes reais discam no simulador.

Lê a configuração da CLI, como o NE8000:
    interface Virtual-Template1
     ppp authentication-mode chap            (auto | chap | pap; padrão auto = CHAP, aceita PAP)
    interface GigabitEthernet0/0/2.100
     user-vlan 100                           (sem user-vlan: quadros sem tag na interface)
     pppoe-server bind Virtual-Template 1
     bas
      access-type layer2-subscriber default-domain authentication isp1

Protocolos: PPPoE discovery (RFC 2516), LCP com echo (RFC 1661), PAP e CHAP-MD5 (RFC 1334/1994), IPCP com
DNS (RFC 1332/1877). A autenticação, o IP, a banda, o accounting e o CoA/DM são os do SubscriberManager
(local ou RADIUS do ERP). IPv6CP é recusado (Protocol-Reject): o cliente fica só com IPv4.

Plano de dados: os pacotes IPv4 do cliente vão para uma interface TUN ("pppoe0") e o Linux os roteia
(uplink, rotas estáticas); a volta chega pela rota /32 de cada assinante na TUN. Os bytes contados aqui
alimentam display access-user, accounting, contadores SNMP e NetFlow.

Ativado quando o simulador roda com "host_interfaces" (VM) e "pppoe.enabled" (padrão true). Precisa de root.
"""
from __future__ import annotations

import asyncio
import fcntl
import hashlib
import hmac
import os
import socket
import struct
import time

ETH_DISC, ETH_SESS = 0x8863, 0x8864
PADI, PADO, PADR, PADS, PADT = 0x09, 0x07, 0x19, 0x65, 0xA7
TAG_SERVICE_NAME, TAG_AC_NAME, TAG_HOST_UNIQ, TAG_AC_COOKIE, TAG_RELAY_ID = 0x0101, 0x0102, 0x0103, 0x0104, 0x0110
PPP_LCP, PPP_PAP, PPP_CHAP, PPP_IPCP, PPP_IP = 0xC021, 0xC023, 0xC223, 0x8021, 0x0021
CONF_REQ, CONF_ACK, CONF_NAK, CONF_REJ, TERM_REQ, TERM_ACK, CODE_REJ, PROTO_REJ, ECHO_REQ, ECHO_REP, DISCARD = \
    range(1, 12)
LCP_MRU, LCP_AUTH, LCP_MAGIC = 1, 3, 5
IPCP_ADDR, IPCP_DNS1, IPCP_DNS2 = 3, 129, 131
CHAP_MD5 = 5
BROADCAST = b"\xff" * 6


# ---------------------------------------------------------------------------- codificação
def mac_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", "").replace(".", ""))


def huawei_mac(b: bytes) -> str:
    h = b.hex()
    return f"{h[0:4]}-{h[4:8]}-{h[8:12]}"


def tags_parse(data: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 4 <= len(data):
        t, ln = struct.unpack("!HH", data[i:i + 4])
        out.append((t, data[i + 4:i + 4 + ln]))
        i += 4 + ln
        if t == 0:
            break
    return out


def tags_build(tags) -> bytes:
    return b"".join(struct.pack("!HH", t, len(v)) + v for t, v in tags)


def pppoe_frame(dst: bytes, src: bytes, ethertype: int, code: int, sid: int, payload: bytes) -> bytes:
    return dst + src + struct.pack("!HBBHH", ethertype, 0x11, code, sid, len(payload)) + payload


def cp_packet(code: int, ident: int, data: bytes) -> bytes:
    """Pacote de protocolo de controle (LCP/IPCP/PAP/CHAP): código, id, tamanho, dados."""
    return struct.pack("!BBH", code, ident, 4 + len(data)) + data


def opts_parse(data: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i + 2 <= len(data):
        t, ln = data[i], data[i + 1]
        if ln < 2:
            break
        out.append((t, data[i + 2:i + ln]))
        i += ln
    return out


def opts_build(opts) -> bytes:
    return b"".join(bytes([t, len(v) + 2]) + v for t, v in opts)


# ---------------------------------------------------------------------------- sessão PPP
class Car:
    """CAR (policer) de um sentido da sessão, como o 'car cir/pir' do NE8000: o que passa da taxa é descartado.

    Com PIR o limite efetivo é o PIR (verde até o CIR, amarelo até o PIR passa, vermelho descarta);
    sem PIR, o CIR. O balde (CBS) é de 200 ms na taxa, no mínimo 16 KB.
    """
    BURST_S = 0.2
    MIN_BURST = 16000

    def __init__(self):
        self.key = None
        self.tokens = 0.0
        self.t = 0.0

    def allow(self, size: int, cir_kbps, pir_kbps, now: float) -> bool:
        kbps = pir_kbps or cir_kbps
        if not kbps:
            return True                               # sem taxa do RADIUS nem qos-profile: não limita
        rate = kbps * 1000 / 8.0                      # bytes/s
        burst = max(rate * self.BURST_S, self.MIN_BURST)
        if self.key != (kbps, burst):                 # taxa nova (login ou CoA): balde cheio na taxa nova
            self.key, self.tokens, self.t = (kbps, burst), burst, now
        self.tokens = min(burst, self.tokens + (now - self.t) * rate)
        self.t = now
        if self.tokens >= size:
            self.tokens -= size
            return True
        return False


class PSess:
    def __init__(self, srv, link: str, peer: bytes, sid: int, ifname: str, vlan, vt: str):
        self.srv, self.link, self.peer, self.sid, self.ifname, self.vlan, self.vt = srv, link, peer, sid, ifname, vlan, vt
        self.state = "lcp"                          # lcp -> auth -> network -> up -> closed
        self.magic = os.urandom(4)
        self.peer_mru = 1492
        self.our_mru = srv.mru
        self.last_echo = 0.0
        self.ours_acked = self.theirs_acked = False
        self.ipcp_ours_acked = self.ipcp_theirs_acked = False
        self.auth = srv.auth_order(vt)[0]
        self.req_id = 0
        self.req_sent_at = 0.0
        self.req_tries = 0
        self.ipcp_id = 0
        self.ipcp_sent_at = 0.0
        self.chap_id = 0
        self.challenge = b""
        self.authenticating = False
        self.sess = None                            # Session do SubscriberManager depois da autenticação
        self.username = ""
        self.created = self.last_rx = time.time()
        self.pending = [0, 0, 0, 0]                 # up_bytes, up_pkts, down_bytes, down_pkts ainda não contados
        self.car_up, self.car_down = Car(), Car()
        self.policed = [0, 0, 0, 0]                 # up_pkts, up_bytes, down_pkts, down_bytes descartados pelo CAR

    def key(self):
        return (self.link, self.sid)


class PppoeServer:
    def __init__(self, dev, mgr, mapping: dict, io=None, runner=None, settings: dict | None = None):
        self.dev, self.mgr = dev, mgr
        self.map = dict(mapping)                    # interface simulada -> placa Linux
        cfg = settings or {}
        self.mru = int(cfg.get("mru", 1492))
        self.echo_interval = float(cfg.get("echo_interval_s", 20))
        self.echo_timeout = float(cfg.get("echo_timeout_s", 60))
        self.tun_name = cfg.get("tun_name", "pppoe0")
        self.io = io or RealIO(self)
        self.run = runner
        self.secret = os.urandom(16)
        self.links: dict[str, tuple] = {}           # placa/VLAN Linux -> (interface simulada, vlan, VT)
        self.sessions: dict[tuple, PSess] = {}      # (link, sid) -> sessão
        self.by_ip: dict[str, PSess] = {}
        self.by_uid: dict[int, PSess] = {}
        self.local_addrs: set[str] = set()
        self.stats = {"padi": 0, "pado": 0, "padr": 0, "pads": 0, "padt_rx": 0, "padt_tx": 0,
                      "auth_ok": 0, "auth_fail": 0, "rx_ip": 0, "tx_ip": 0}
        self.clock = time.monotonic                 # relógio do CAR (os testes trocam)
        self.task = None
        dev.pppoe = self

    # ------------------------------------------------------------------ ciclo de vida
    async def start(self):
        self.io.open_tun(self.tun_name, self.mru)
        self._sysctl()
        self.reindex()
        self.dev.listeners.append(self._on_event)
        self.mgr.logout_hooks.append(self._on_logout)
        self.task = asyncio.get_running_loop().create_task(self._timer())
        return self

    def stop(self):
        if self.task:
            self.task.cancel()
        for ps in list(self.sessions.values()):
            self._send_term(ps)
        self.io.close()

    def _on_event(self, ev):
        if ev.get("event") == "commit":
            self.reindex()

    def ip(self, *args):
        if self.run:
            return self.run(["ip", *args])
        if self.dev.hostnet:
            return self.dev.hostnet.ip(*args)
        return None

    def _sysctl(self):
        for path, val in (("net/ipv4/ip_forward", "1"), ("net/ipv4/conf/all/rp_filter", "0"),
                          (f"net/ipv4/conf/{self.tun_name}/rp_filter", "0")):
            self.io.sysctl(path, val)

    # ------------------------------------------------------------------ configuração (CLI)
    def vt_lines(self, vt: str) -> list[str]:
        return self.dev.running.interfaces.get(f"Virtual-Template{vt}", [])

    def auth_order(self, vt: str) -> list[str]:
        """ppp authentication-mode da Virtual-Template: chap, pap ou auto (CHAP primeiro, aceita PAP)."""
        for ln in self.vt_lines(vt):
            t = ln.split()
            if t[:2] == ["ppp", "authentication-mode"] and len(t) >= 3:
                modes = [m for m in t[2:] if m in ("chap", "pap")]
                if t[2] == "auto" or not modes:
                    return ["chap", "pap"]
                return modes
        return ["chap", "pap"]

    def reindex(self):
        """Mapeia placa (e VLAN) -> interface de acesso, criando as subinterfaces de VLAN no Linux."""
        links = {}
        for name, lines in self.dev.running.interfaces.items():
            vt = None
            for ln in lines:
                t = ln.lower().split()
                if t[:3] == ["pppoe-server", "bind", "virtual-template"]:
                    vt = t[3] if len(t) >= 4 else "1"
            if vt is None or any(ln.strip() == "shutdown" for ln in lines) or name == self.dev.mgmt_interface():
                continue
            nic = self.map.get(name) or self.map.get(name.split(".")[0])
            if not nic or nic == "lo":
                continue
            vlans = []
            for ln in lines:
                t = ln.split()
                if t[:1] == ["user-vlan"] and len(t) >= 2 and t[1].isdigit():
                    lo = int(t[1])
                    hi = int(t[2]) if len(t) >= 3 and t[2].isdigit() else lo
                    vlans += list(range(lo, min(hi, lo + 63) + 1))
            if not vlans:
                links[nic] = (name, None, vt)
            for v in vlans:
                links[f"{nic}.{v}"] = (name, v, vt)
        for link, (name, vlan, vt) in links.items():
            if link not in self.links:
                if vlan is not None:
                    parent = link.rsplit(".", 1)[0]
                    if not self.io.exists(link):
                        self.ip("link", "add", "link", parent, "name", link, "type", "vlan", "id", str(vlan))
                    self.ip("link", "set", "dev", parent, "up")
                self.ip("link", "set", "dev", link, "up")
                self.io.open_link(link)
                self.dev.log("pppoe-bind", interface=name, link=link, vlan=vlan if vlan is not None else "-")
        for link in set(self.links) - set(links):
            for ps in [p for p in self.sessions.values() if p.link == link]:
                self._close(ps, "port-error")
            self.io.close_link(link)
            self.dev.log("pppoe-unbind", link=link)
        self.links = links

    # ------------------------------------------------------------------ recepção
    def on_frame(self, link: str, frame: bytes):
        if len(frame) < 20 or link not in self.links:
            return
        dst, src = frame[:6], frame[6:12]
        etype, vt, code, sid, ln = struct.unpack("!HBBHH", frame[12:20])
        if vt != 0x11 or src == BROADCAST or src[0] & 1:
            return
        payload = frame[20:20 + ln]
        if etype == ETH_DISC:
            self._discovery(link, src, code, sid, payload)
        elif etype == ETH_SESS and code == 0:
            ps = self.sessions.get((link, sid))
            if ps and ps.peer == src and len(payload) >= 2:
                ps.last_rx = time.time()
                self._ppp(ps, struct.unpack("!H", payload[:2])[0], payload[2:])

    def _discovery(self, link, peer, code, sid, payload):
        name, vlan, vt = self.links[link]
        tags = tags_parse(payload)
        echo = [(t, v) for t, v in tags if t in (TAG_HOST_UNIQ, TAG_RELAY_ID)]
        service = next((v for t, v in tags if t == TAG_SERVICE_NAME), b"")
        if code == PADI:
            self.stats["padi"] += 1
            cookie = hmac.new(self.secret, peer + link.encode(), hashlib.sha1).digest()[:16]
            out = [(TAG_SERVICE_NAME, service), (TAG_AC_NAME, self.dev.running.sysname.encode()),
                   (TAG_AC_COOKIE, cookie)] + echo
            self._send_disc(link, peer, PADO, 0, out)
            self.stats["pado"] += 1
        elif code == PADR:
            self.stats["padr"] += 1
            cookie = next((v for t, v in tags if t == TAG_AC_COOKIE), b"")
            if not hmac.compare_digest(cookie, hmac.new(self.secret, peer + link.encode(), hashlib.sha1).digest()[:16]):
                return
            ps = next((p for p in self.sessions.values() if p.link == link and p.peer == peer
                       and p.state != "up"), None)
            if ps:                                   # PADR repetido: descarta a negociação anterior
                self._close(ps, "user-request", send=False)
            sid = self._new_sid(link)
            ps = PSess(self, link, peer, sid, name, vlan, vt)
            self.sessions[ps.key()] = ps
            self._send_disc(link, peer, PADS, sid, [(TAG_SERVICE_NAME, service)] + echo)
            self.stats["pads"] += 1
            self.dev.log("pppoe-session", mac=huawei_mac(peer), interface=name, sid=sid)
            self._lcp_request(ps)
        elif code == PADT:
            self.stats["padt_rx"] += 1
            ps = self.sessions.get((link, sid))
            if ps and ps.peer == peer:
                self._close(ps, "user-request", send=False)

    def _new_sid(self, link):
        used = {sid for (lk, sid) in self.sessions if lk == link}
        for _ in range(1000):
            sid = int.from_bytes(os.urandom(2), "big") % 65534 + 1
            if sid not in used:
                return sid
        raise RuntimeError("sem session-id livre")

    # ------------------------------------------------------------------ PPP
    def _ppp(self, ps: PSess, proto: int, data: bytes):
        if proto == PPP_LCP:
            self._lcp(ps, data)
        elif proto == PPP_PAP and ps.state == "auth":
            self._pap(ps, data)
        elif proto == PPP_CHAP and ps.state == "auth":
            self._chap(ps, data)
        elif proto == PPP_IPCP and ps.state in ("network", "up"):
            self._ipcp(ps, data)
        elif proto == PPP_IP and ps.state == "up":
            self._ip_from_client(ps, data)
        elif ps.state != "lcp":
            # IPv6CP, CCP, IPv6 etc.: Protocol-Reject (o cliente desiste do protocolo e segue com o resto)
            ps.req_id = (ps.req_id + 1) & 0xFF
            self._send_ppp(ps, PPP_LCP, cp_packet(PROTO_REJ, ps.req_id, struct.pack("!H", proto) + data[:1400]))

    # ---- LCP
    def _lcp_request(self, ps: PSess):
        ps.req_id = (ps.req_id + 1) & 0xFF
        opts = [(LCP_MRU, struct.pack("!H", ps.our_mru)), (LCP_MAGIC, ps.magic)]
        opts.insert(1, (LCP_AUTH, struct.pack("!H", PPP_CHAP) + bytes([CHAP_MD5]) if ps.auth == "chap"
                        else struct.pack("!H", PPP_PAP)))
        ps.req_sent_at, ps.req_tries = time.time(), ps.req_tries + 1
        self._send_ppp(ps, PPP_LCP, cp_packet(CONF_REQ, ps.req_id, opts_build(opts)))

    def _lcp(self, ps: PSess, data: bytes):
        if len(data) < 4:
            return
        code, ident, ln = struct.unpack("!BBH", data[:4])
        body = data[4:ln]
        if code == CONF_REQ:
            rej, nak, acc = [], [], []
            for t, v in opts_parse(body):
                if t == LCP_MRU and len(v) == 2:
                    mru = struct.unpack("!H", v)[0]
                    if mru > self.mru or mru < 576:
                        nak.append((t, struct.pack("!H", self.mru)))
                    else:
                        ps.peer_mru = mru
                        acc.append((t, v))
                elif t == LCP_MAGIC and len(v) == 4:
                    acc.append((t, v))
                else:
                    rej.append((t, v))           # inclusive pedido de autenticação do cliente
            if rej:
                self._send_ppp(ps, PPP_LCP, cp_packet(CONF_REJ, ident, opts_build(rej)))
            elif nak:
                self._send_ppp(ps, PPP_LCP, cp_packet(CONF_NAK, ident, opts_build(nak)))
            else:
                self._send_ppp(ps, PPP_LCP, cp_packet(CONF_ACK, ident, body))
                ps.theirs_acked = True
                if ps.state == "up":              # renegociação: começa de novo
                    self._close(ps, "user-request")
                    return
        elif code == CONF_ACK and ident == ps.req_id:
            ps.ours_acked = True
        elif code == CONF_NAK and ident == ps.req_id:
            for t, v in opts_parse(body):
                if t == LCP_AUTH:
                    proto = struct.unpack("!H", v[:2])[0] if len(v) >= 2 else 0
                    want = "pap" if proto == PPP_PAP else "chap" if proto == PPP_CHAP and v[2:3] == b"\x05" else ""
                    if want and want in self.auth_order(ps.vt) and want != ps.auth:
                        ps.auth = want
                    else:
                        self.dev.log("pppoe-auth-mismatch", mac=huawei_mac(ps.peer), offered=ps.auth)
                        self._close(ps, "auth-reject")
                        return
                elif t == LCP_MRU and len(v) == 2:
                    ps.our_mru = min(self.mru, max(576, struct.unpack("!H", v)[0]))
            self._lcp_request(ps)
        elif code == CONF_REJ and ident == ps.req_id:
            if any(t == LCP_AUTH for t, _ in opts_parse(body)):
                self._close(ps, "auth-reject")       # sem autenticação não entra
                return
            self._lcp_request(ps)
        elif code == TERM_REQ:
            self._send_ppp(ps, PPP_LCP, cp_packet(TERM_ACK, ident, b""))
            self._close(ps, "user-request", send=False)
            return
        elif code == ECHO_REQ:
            self._send_ppp(ps, PPP_LCP, cp_packet(ECHO_REP, ident, ps.magic + body[4:]))
        elif code in (ECHO_REP, DISCARD, TERM_ACK, CODE_REJ, PROTO_REJ):
            pass
        else:
            ps.req_id = (ps.req_id + 1) & 0xFF
            self._send_ppp(ps, PPP_LCP, cp_packet(CODE_REJ, ps.req_id, data[:1400]))
        if ps.state == "lcp" and ps.ours_acked and ps.theirs_acked:
            ps.state = "auth"
            if ps.auth == "chap":
                self._chap_challenge(ps)

    # ---- autenticação
    def _chap_challenge(self, ps: PSess):
        ps.chap_id = (ps.chap_id + 1) & 0xFF
        ps.challenge = os.urandom(16)
        name = self.dev.running.sysname.encode()
        self._send_ppp(ps, PPP_CHAP, cp_packet(1, ps.chap_id, bytes([16]) + ps.challenge + name))

    def _chap(self, ps: PSess, data: bytes):
        if len(data) < 5 or ps.authenticating:
            return
        code, ident, ln = struct.unpack("!BBH", data[:4])
        if code != 2 or ident != ps.chap_id:
            return
        vs = data[4]
        value, name = data[5:5 + vs], data[5 + vs:ln].decode(errors="replace")
        self._authenticate(ps, name, None, (ident, ps.challenge, value), PPP_CHAP, ident)

    def _pap(self, ps: PSess, data: bytes):
        if len(data) < 6 or ps.authenticating:
            return
        code, ident, ln = struct.unpack("!BBH", data[:4])
        if code != 1:
            return
        ul = data[4]
        user = data[5:5 + ul].decode(errors="replace")
        pl = data[5 + ul] if len(data) > 5 + ul else 0
        pw = data[6 + ul:6 + ul + pl].decode(errors="replace")
        self._authenticate(ps, user, pw, None, PPP_PAP, ident)

    def _authenticate(self, ps, user, password, chap, proto, ident):
        ps.authenticating, ps.username = True, user
        self.mgr.spawn(self._do_auth(ps, user, password, chap, proto, ident))

    async def _do_auth(self, ps, user, password, chap, proto, ident):
        res = await self.mgr.login(user, password, huawei_mac(ps.peer), ps.ifname, ps.vlan, chap=chap, real=True)
        if ps.key() not in self.sessions:          # cliente desistiu durante a autenticação
            if res.get("ok"):
                s = self.dev.sessions.get(res["session"]["user_id"])
                if s:
                    await self.mgr.logout(s, cause="user-request", by="pppoe")
            return
        ps.authenticating = False
        ok, fail = (3, 4) if proto == PPP_CHAP else (2, 3)   # CHAP Success/Failure, PAP Ack/Nak
        if not res.get("ok"):
            self.stats["auth_fail"] += 1
            msg = res.get("reason", "Authentication failed").encode()[:200]
            body = msg if proto == PPP_CHAP else bytes([len(msg)]) + msg
            self._send_ppp(ps, proto, cp_packet(fail, ident, body))
            self.mgr.spawn(self._close_later(ps, "auth-reject", 1.0))
            return
        self.stats["auth_ok"] += 1
        ps.sess = self.dev.sessions.get(res["session"]["user_id"])
        msg = b"Login ok"
        self._send_ppp(ps, proto, cp_packet(ok, ident, msg if proto == PPP_CHAP else bytes([len(msg)]) + msg))
        if not ps.sess:
            self._close(ps, "port-error")
            return
        self.by_uid[ps.sess.user_id] = ps
        ps.state = "network"
        self._ipcp_request(ps)

    async def _close_later(self, ps, cause, delay):
        await asyncio.sleep(delay)
        if ps.key() in self.sessions:
            self._close(ps, cause)

    # ---- IPCP
    def gateway_of(self, ps: PSess) -> str:
        pool = self.dev.running.pools.get(ps.sess.pool) if ps.sess and ps.sess.pool else None
        if pool and pool.gateway:
            return pool.gateway
        return self.dev.running.interface_ip("LoopBack0") or "10.255.255.1"

    def dns_of(self, ps: PSess) -> list[str]:
        pool = self.dev.running.pools.get(ps.sess.pool) if ps.sess and ps.sess.pool else None
        return list(pool.dns) if pool and pool.dns else []

    def _ipcp_request(self, ps: PSess):
        ps.ipcp_id = (ps.ipcp_id + 1) & 0xFF
        ps.ipcp_sent_at = time.time()
        opts = [(IPCP_ADDR, socket.inet_aton(self.gateway_of(ps)))]
        self._send_ppp(ps, PPP_IPCP, cp_packet(CONF_REQ, ps.ipcp_id, opts_build(opts)))

    def _ipcp(self, ps: PSess, data: bytes):
        if len(data) < 4:
            return
        code, ident, ln = struct.unpack("!BBH", data[:4])
        body = data[4:ln]
        if code == CONF_REQ:
            dns = self.dns_of(ps)
            rej, nak = [], []
            for t, v in opts_parse(body):
                if t == IPCP_ADDR and len(v) == 4:
                    if v != socket.inet_aton(ps.sess.ip):
                        nak.append((t, socket.inet_aton(ps.sess.ip)))
                elif t in (IPCP_DNS1, IPCP_DNS2) and len(v) == 4:
                    i = 0 if t == IPCP_DNS1 else 1
                    if i >= len(dns):
                        rej.append((t, v))
                    elif v != socket.inet_aton(dns[i]):
                        nak.append((t, socket.inet_aton(dns[i])))
                else:
                    rej.append((t, v))
            if rej:
                self._send_ppp(ps, PPP_IPCP, cp_packet(CONF_REJ, ident, opts_build(rej)))
            elif nak:
                self._send_ppp(ps, PPP_IPCP, cp_packet(CONF_NAK, ident, opts_build(nak)))
            else:
                self._send_ppp(ps, PPP_IPCP, cp_packet(CONF_ACK, ident, body))
                ps.ipcp_theirs_acked = True
        elif code == CONF_ACK and ident == ps.ipcp_id:
            ps.ipcp_ours_acked = True
        elif code in (CONF_NAK, CONF_REJ) and ident == ps.ipcp_id:
            self._ipcp_request(ps)
        elif code == TERM_REQ:
            self._send_ppp(ps, PPP_IPCP, cp_packet(TERM_ACK, ident, b""))
        if ps.state == "network" and ps.ipcp_ours_acked and ps.ipcp_theirs_acked:
            self._up(ps)

    def _up(self, ps: PSess):
        ps.state = "up"
        self.by_ip[ps.sess.ip] = ps
        gw = self.gateway_of(ps)
        if gw not in self.local_addrs:
            self.ip("addr", "replace", f"{gw}/32", "dev", self.tun_name)
            self.local_addrs.add(gw)
        self.ip("route", "replace", f"{ps.sess.ip}/32", "dev", self.tun_name)
        self.dev.log("pppoe-up", username=ps.username, ip=ps.sess.ip, mac=huawei_mac(ps.peer), sid=ps.sid)

    # ------------------------------------------------------------------ plano de dados
    def _ip_from_client(self, ps: PSess, pkt: bytes):
        if len(pkt) < 20 or pkt[12:16] != socket.inet_aton(ps.sess.ip):
            return                                   # anti-spoofing: só o IP entregue ao assinante
        s = ps.sess
        if not ps.car_up.allow(len(pkt), s.up_cir_kbps, s.up_pir_kbps, self.clock()):
            ps.policed[0] += 1
            ps.policed[1] += len(pkt)
            return
        ps.pending[0] += len(pkt)
        ps.pending[1] += 1
        self.stats["rx_ip"] += 1
        self.io.tun_write(pkt)

    def on_tun(self, pkt: bytes):
        if len(pkt) < 20 or pkt[0] >> 4 != 4:
            return
        ps = self.by_ip.get(socket.inet_ntoa(pkt[16:20]))
        if not ps or ps.state != "up":
            return
        s = ps.sess
        if not ps.car_down.allow(len(pkt), s.down_cir_kbps, s.down_pir_kbps, self.clock()):
            ps.policed[2] += 1
            ps.policed[3] += len(pkt)
            return
        ps.pending[2] += len(pkt)
        ps.pending[3] += 1
        self.stats["tx_ip"] += 1
        self._send_ppp(ps, PPP_IP, pkt)

    def _flush_counters(self):
        now = time.time()
        for ps in self.sessions.values():
            ub, up, db, dp = ps.pending
            if not (ub or db) or not ps.sess:
                continue
            ps.pending = [0, 0, 0, 0]
            s = ps.sess
            s.up_bytes += ub
            s.up_packets += up
            s.down_bytes += db
            s.down_packets += dp
            s.last_activity = now
            self.dev.add_traffic(s, db, ub, dp, up)

    # ------------------------------------------------------------------ envio
    def _send_disc(self, link, peer, code, sid, tags):
        self.io.send(link, pppoe_frame(peer, self.io.mac(link), ETH_DISC, code, sid, tags_build(tags)))

    def _send_ppp(self, ps: PSess, proto: int, data: bytes):
        self.io.send(ps.link, pppoe_frame(ps.peer, self.io.mac(ps.link), ETH_SESS, 0, ps.sid,
                                          struct.pack("!H", proto) + data))

    def _send_term(self, ps: PSess):
        ps.req_id = (ps.req_id + 1) & 0xFF
        self._send_ppp(ps, PPP_LCP, cp_packet(TERM_REQ, ps.req_id, b"Session terminated"))
        self._send_disc(ps.link, ps.peer, PADT, ps.sid, [(TAG_AC_NAME, self.dev.running.sysname.encode())])
        self.stats["padt_tx"] += 1

    # ------------------------------------------------------------------ encerramento
    def _drop(self, ps: PSess):
        """Tira a sessão PPPoE das tabelas e do kernel (sem avisar o SubscriberManager)."""
        if self.sessions.pop(ps.key(), None) is None:
            return False
        self._flush_counters()
        if ps.sess:
            self.by_uid.pop(ps.sess.user_id, None)
            if self.by_ip.get(ps.sess.ip) is ps:
                del self.by_ip[ps.sess.ip]
                self.ip("route", "del", f"{ps.sess.ip}/32", "dev", self.tun_name)
        ps.state = "closed"
        return True

    def _close(self, ps: PSess, cause: str, send: bool = True):
        """Encerra pelo lado do PPPoE (cliente saiu, LCP morreu...) e avisa o SubscriberManager."""
        if send:
            self._send_term(ps)
        sess = ps.sess
        if not self._drop(ps):
            return
        self.dev.log("pppoe-down", username=ps.username or "-", mac=huawei_mac(ps.peer), cause=cause, sid=ps.sid)
        if sess and sess.user_id in self.dev.sessions:
            self.mgr.spawn(self.mgr.logout(sess, cause=cause, by="pppoe"))

    def _on_logout(self, s, cause):
        """cut access-user, DM do ERP, timeout: derruba o cliente real (Terminate-Request + PADT)."""
        ps = self.by_uid.get(s.user_id)
        if ps and ps.key() in self.sessions:
            self._send_term(ps)
            self._drop(ps)
            self.dev.log("pppoe-down", username=ps.username, mac=huawei_mac(ps.peer), cause=cause, sid=ps.sid)

    # ------------------------------------------------------------------ timers
    async def _timer(self):
        while True:
            await asyncio.sleep(1)
            self.tick()

    def tick(self, now: float | None = None):
        now = now or time.time()
        self._flush_counters()
        for ps in list(self.sessions.values()):
            if ps.state == "lcp" and not ps.ours_acked and now - ps.req_sent_at >= 3:
                if ps.req_tries >= 10:
                    self._close(ps, "lcp-negotiate-fail")
                else:
                    self._lcp_request(ps)
            elif ps.state == "network" and not ps.ipcp_ours_acked and now - ps.ipcp_sent_at >= 3:
                self._ipcp_request(ps)
            if ps.state in ("lcp", "auth", "network") and now - ps.created > 60:
                self._close(ps, "lcp-negotiate-fail" if ps.state == "lcp" else "port-error")
            elif ps.state == "up":
                if now - ps.last_rx > self.echo_timeout:
                    self._close(ps, "lost-carrier", send=False)
                elif now - ps.last_rx >= self.echo_interval and now - ps.last_echo >= 5:
                    ps.last_echo = now
                    ps.req_id = (ps.req_id + 1) & 0xFF
                    self._send_ppp(ps, PPP_LCP, cp_packet(ECHO_REQ, ps.req_id, ps.magic))

    # ------------------------------------------------------------------ consulta
    def status(self) -> dict:
        return {"links": {k: {"interface": v[0], "vlan": v[1], "virtual_template": v[2]} for k, v in self.links.items()},
                "sessions": [{"sid": p.sid, "link": p.link, "mac": huawei_mac(p.peer), "state": p.state,
                              "username": p.username, "ip": p.sess.ip if p.sess else None}
                             for p in self.sessions.values()],
                "stats": dict(self.stats)}


# ---------------------------------------------------------------------------- E/S real (Linux, root)
SOL_PACKET = 263
TUNSETIFF, IFF_TUN, IFF_NO_PI = 0x400454CA, 0x0001, 0x1000


class RealIO:
    """Sockets AF_PACKET (descoberta e sessão) por placa/VLAN e a interface TUN do plano de dados."""

    def __init__(self, srv: PppoeServer):
        self.srv = srv
        self.socks: dict[str, list[socket.socket]] = {}
        self.macs: dict[str, bytes] = {}
        self.tun = None

    def exists(self, link):
        return os.path.exists(f"/sys/class/net/{link}")

    def sysctl(self, path, val):
        try:
            with open(f"/proc/sys/{path}", "w") as f:
                f.write(val)
        except OSError as e:
            self.srv.dev.log("pppoe-error", command=f"sysctl {path}", error=str(e))

    def open_tun(self, name, mtu):
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), IFF_TUN | IFF_NO_PI))
        self.tun = fd
        self.srv.ip("link", "set", "dev", name, "mtu", str(mtu), "up")
        asyncio.get_running_loop().add_reader(fd, self._tun_readable)

    def _tun_readable(self):
        while True:
            try:
                pkt = os.read(self.tun, 65535)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            self.srv.on_tun(pkt)

    def tun_write(self, pkt):
        try:
            os.write(self.tun, pkt)
        except OSError:
            pass

    def open_link(self, link):
        if link in self.socks:
            return
        loop = asyncio.get_running_loop()
        socks = []
        for proto in (ETH_DISC, ETH_SESS):
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
            s.bind((link, proto))
            s.setblocking(False)
            loop.add_reader(s.fileno(), self._readable, s, link)
            socks.append(s)
        self.socks[link] = socks
        self.macs.pop(link, None)

    def close_link(self, link):
        loop = asyncio.get_running_loop()
        for s in self.socks.pop(link, []):
            loop.remove_reader(s.fileno())
            s.close()

    def _readable(self, s, link):
        while True:
            try:
                frame, addr = s.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            if addr[2] == socket.PACKET_OUTGOING:
                continue
            self.srv.on_frame(link, frame)

    def mac(self, link) -> bytes:
        m = self.macs.get(link)
        if m is None:
            try:
                with open(f"/sys/class/net/{link}/address") as f:
                    m = mac_bytes(f.read().strip())
            except OSError:
                m = b"\x00" * 6
            self.macs[link] = m
        return m

    def send(self, link, frame):
        socks = self.socks.get(link)
        if socks:
            try:
                socks[0].send(frame)
            except OSError as e:
                self.srv.dev.log("pppoe-error", command=f"send {link}", error=str(e))

    def close(self):
        for link in list(self.socks):
            self.close_link(link)
        if self.tun is not None:
            try:
                asyncio.get_running_loop().remove_reader(self.tun)
            except RuntimeError:
                pass
            os.close(self.tun)
            self.tun = None

