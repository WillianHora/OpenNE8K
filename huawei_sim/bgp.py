"""Speaker BGP-4 (RFC 4271) só com a biblioteca padrão.

O que faz:
  - Sessões reais (TCP 179) com roteadores, route servers ou coletores: inicia a conexão (ativo) e aceita
    conexões (passivo), com resolução de colisão (RFC 4271 6.8), hold timer e keepalive.
  - Capabilities: multiprotocolo IPv4/IPv6 unicast (RFC 4760), route refresh (RFC 2918) e AS de 4 bytes
    (RFC 6793). TCP-MD5 (RFC 2385) no Linux, com "peer X password".
  - Anuncia as rotas locais: "network" e "import-route direct|unr" (pools IPv4 e prefixos IPv6 do BRAS).
    Não repassa rotas aprendidas de um peer para outro.
  - Guarda as rotas recebidas (Adj-RIB-In) para os comandos display, o BGP4-MIB do SNMP e o AS de
    origem/destino do NetFlow.

A configuração fica em Device.running.bgp (CLI "bgp <as>"). A cada commit as sessões são ajustadas:
peers novos sobem, removidos/"ignore" caem com NOTIFICATION Cease, e as rotas anunciadas são atualizadas
por diferença (UPDATE com anúncios e retiradas).
"""
from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import struct
import time

MARKER = b"\xff" * 16
OPEN, UPDATE, NOTIFICATION, KEEPALIVE, ROUTE_REFRESH = 1, 2, 3, 4, 5
MSG_NAMES = {OPEN: "Open", UPDATE: "Update", NOTIFICATION: "Notification", KEEPALIVE: "KeepAlive",
             ROUTE_REFRESH: "Refresh"}
AS_TRANS = 23456
A_ORIGIN, A_AS_PATH, A_NEXT_HOP, A_MED, A_LOCAL_PREF, A_COMMUNITIES = 1, 2, 3, 4, 5, 8
A_MP_REACH, A_MP_UNREACH, A_AS4_PATH = 14, 15, 17
AS_SET, AS_SEQUENCE = 1, 2
CAP_MP, CAP_RR, CAP_AS4 = 1, 2, 65
AFI = {"ipv4": 1, "ipv6": 2}
AFI_NAME = {1: "ipv4", 2: "ipv6"}
STATES = ["Idle", "Connect", "Active", "OpenSent", "OpenConfirm", "Established"]   # índice+1 = bgpPeerState
ORIGIN_CHAR = {0: "i", 1: "e", 2: "?"}
ERRORS = {1: "Message Header Error", 2: "OPEN Message Error", 3: "UPDATE Message Error",
          4: "Hold Timer Expired", 5: "Finite State Machine Error", 6: "Cease"}
CEASE_ADMIN_SHUTDOWN, CEASE_DECONFIGURED, CEASE_ADMIN_RESET, CEASE_CONFIG_CHANGE, CEASE_COLLISION = 2, 3, 4, 6, 7
TCP_MD5SIG = getattr(socket, "TCP_MD5SIG", 14)
MAX_MSG = 4096


class BgpError(Exception):
    def __init__(self, code, sub=0, data=b""):
        super().__init__(f"{ERRORS.get(code, code)} ({code}/{sub})")
        self.code, self.sub, self.data = code, sub, data


# ------------------------------------------------------------------ codificação
def message(mtype: int, body: bytes) -> bytes:
    return MARKER + struct.pack("!HB", 19 + len(body), mtype) + body


def attribute(flags: int, code: int, value: bytes) -> bytes:
    if len(value) > 255:
        return bytes([flags | 0x10, code]) + struct.pack("!H", len(value)) + value
    return bytes([flags, code, len(value)]) + value


def enc_prefix(prefix: str) -> bytes:
    net = ipaddress.ip_network(prefix, strict=False)
    return bytes([net.prefixlen]) + net.network_address.packed[:(net.prefixlen + 7) // 8]


def dec_prefixes(data: bytes, afi: int) -> list[str]:
    size = 4 if afi == 1 else 16
    cls = ipaddress.IPv4Network if afi == 1 else ipaddress.IPv6Network
    out, i = [], 0
    while i < len(data):
        plen = data[i]
        n = (plen + 7) // 8
        if plen > size * 8 or i + 1 + n > len(data):
            raise BgpError(3, 10)          # Invalid Network Field
        raw = data[i + 1:i + 1 + n] + bytes(size - n)
        out.append(str(cls((raw, plen), strict=False)))
        i += 1 + n
    return out


def enc_as_path(asns: list[int], four: bool) -> bytes:
    if not asns:
        return b""
    if four:
        return bytes([AS_SEQUENCE, len(asns)]) + b"".join(struct.pack("!I", a) for a in asns)
    return bytes([AS_SEQUENCE, len(asns)]) + b"".join(struct.pack("!H", a if a <= 65535 else AS_TRANS)
                                                      for a in asns)


def dec_as_path(data: bytes, four: bool) -> list[tuple[int, list[int]]]:
    size, fmt = (4, "!I") if four else (2, "!H")
    segs, i = [], 0
    while i < len(data):
        stype, count = data[i], data[i + 1]
        i += 2
        asns = [struct.unpack(fmt, data[i + k * size:i + (k + 1) * size])[0] for k in range(count)]
        i += count * size
        segs.append((stype, asns))
    return segs


def path_text(segs) -> str:
    parts = []
    for stype, asns in segs:
        if stype == AS_SET:
            parts.append("{" + ",".join(map(str, asns)) + "}")
        else:
            parts += [str(a) for a in asns]
    return " ".join(parts)


def path_len(segs) -> int:
    return sum(len(a) if t == AS_SEQUENCE else 1 for t, a in segs)


def _md5sig(ip: str, key: str, v6sock: bool) -> bytes:
    """struct tcp_md5sig do Linux (sockaddr_storage de 128 bytes + flags, prefixlen, keylen, ifindex, chave)."""
    addr = ipaddress.ip_address(ip)
    if v6sock:
        a6 = addr if addr.version == 6 else ipaddress.IPv6Address("::ffff:" + str(addr))
        sa = struct.pack("=H", socket.AF_INET6) + struct.pack("!HI", 0, 0) + a6.packed + struct.pack("=I", 0)
    else:
        sa = struct.pack("=H", socket.AF_INET) + struct.pack("!H", 0) + addr.packed
    k = key.encode()[:80]
    return sa.ljust(128, b"\0") + struct.pack("=BBHi", 0, 0, len(k), 0) + k.ljust(80, b"\0")


def norm_ip(ip: str) -> str:
    a = ipaddress.ip_address(ip.split("%")[0])
    if a.version == 6 and a.ipv4_mapped:
        return str(a.ipv4_mapped)
    return str(a)


def fmt_duration(sec: float) -> str:
    sec = int(sec)
    if sec < 86400:
        return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"
    return f"{sec // 3600:04d}h{sec % 3600 // 60:02d}m"


# ------------------------------------------------------------------ conexão e peer
class Conn:
    """Uma conexão TCP com o peer (pode haver duas durante uma colisão)."""

    def __init__(self, reader, writer, outbound: bool):
        self.reader, self.writer, self.outbound = reader, writer, outbound
        self.state = "OpenSent"
        self.remote_id = "0.0.0.0"
        self.as4 = False
        self.rr = False
        self.hold = 0
        self.keepalive = 0
        self.recv_hold = 0
        self.afs: set[str] = set()
        self.peer_caps: list[str] = []
        sock = writer.get_extra_info("sockname") or ("0.0.0.0", 0)
        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        self.local_addr, self.local_port = norm_ip(sock[0]), sock[1]
        self.remote_port = peer[1]
        self.ka_task = None

    def close(self):
        if self.ka_task:
            self.ka_task.cancel()
        try:
            self.writer.close()
        except Exception:  # noqa: BLE001
            pass


class Peer:
    def __init__(self, speaker, ip: str):
        self.sp, self.ip = speaker, ip
        self.conns: set[Conn] = set()
        self.conn: Conn | None = None          # sessão estabelecida
        self.adj_in = {"ipv4": {}, "ipv6": {}}  # prefixo -> atributos (dict compartilhado por UPDATE)
        self.adj_out = {"ipv4": {}, "ipv6": {}}
        self.msgs_in: dict[str, int] = {}
        self.msgs_out: dict[str, int] = {}
        self.upd_in = self.upd_out = 0
        self.up_count = 0
        self.up_since: float | None = None
        self.down_since = time.time()
        self.last_update_in: float | None = None
        self.last_error = (0, 0)
        self.last_error_text = ""
        self.last_state = "Idle"
        self.dial_state = "Idle"               # Connect/Active enquanto não há conexão
        self.remote_id = "0.0.0.0"
        self.local_addr, self.local_port, self.remote_port = "0.0.0.0", 0, 0
        self.limit_warned = False
        self.loop_dropped = 0                   # rotas descartadas por loop de AS
        self.wake = asyncio.Event()
        self.lock = asyncio.Lock()
        self.applied: dict = dict(self.conf or {})
        self.task = asyncio.get_running_loop().create_task(self.run())

    # ---- consultas
    @property
    def conf(self) -> dict | None:
        return self.sp.conf()["peers"].get(self.ip)

    @property
    def remote_as(self) -> int:
        return int((self.conf or self.applied).get("as", 0))

    @property
    def ebgp(self) -> bool:
        return self.remote_as != self.sp.asn

    @property
    def state(self) -> str:
        if self.conn:
            return "Established"
        best = max((STATES.index(c.state) for c in self.conns), default=-1)
        return STATES[best] if best >= 0 else self.dial_state

    def received(self, af="ipv4") -> int:
        return len(self.adj_in[af])

    def count(self, which: dict, name: str):
        which[name] = which.get(name, 0) + 1

    # ---- laço de conexão ativa
    async def _wait(self, timeout):
        try:
            await asyncio.wait_for(self.wake.wait(), timeout)
        except asyncio.TimeoutError:
            pass

    async def run(self):
        while True:
            self.wake.clear()
            c = self.conf
            if c is None:
                return
            busy = bool(self.conns)
            if c.get("ignore") or self.sp.asn is None:
                self.dial_state = "Idle"
                await self._wait(None)
                continue
            if busy:
                await self._wait(None)
                continue
            if c.get("listen_only") or not self.sp.connect_port:
                self.dial_state = "Active"
                await self._wait(None)
                continue
            await self._connect_once()
            self.wake.clear()
            if not self.conns:
                await self._wait(self.sp.retry_s * random.uniform(0.75, 1.0))

    async def _connect_once(self):
        self.dial_state = "Connect"
        loop = asyncio.get_running_loop()
        fam = socket.AF_INET6 if ":" in self.ip else socket.AF_INET
        sock = socket.socket(fam, socket.SOCK_STREAM)
        sock.setblocking(False)
        try:
            pw = (self.conf or {}).get("password")
            if pw:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, TCP_MD5SIG, _md5sig(self.ip, pw, fam == socket.AF_INET6))
                except OSError as e:
                    self.sp.dev.log("bgp-md5-unsupported", peer=self.ip, error=str(e))
            if self.sp.source_ip:
                try:
                    sock.bind((self.sp.source_ip, 0))
                except OSError:
                    pass
            await asyncio.wait_for(loop.sock_connect(sock, (self.ip, self.sp.connect_port)), 5)
            reader, writer = await asyncio.open_connection(sock=sock)
        except (OSError, asyncio.TimeoutError):
            sock.close()
            self.dial_state = "Active"
            return
        await self.run_conn(reader, writer, outbound=True)

    # ---- sessão
    async def run_conn(self, reader, writer, outbound: bool):
        conn = Conn(reader, writer, outbound)
        self.conns.add(conn)
        reason = "connection closed"
        try:
            await self._session(conn)
        except BgpError as e:
            reason = str(e)
            self.last_error, self.last_error_text = (e.code, e.sub), f"sent: {e}"
            await self._notify(conn, e.code, e.sub, e.data)
        except asyncio.TimeoutError:
            reason = "Hold Timer Expired"
            self.last_error, self.last_error_text = (4, 0), "sent: Hold Timer Expired"
            await self._notify(conn, 4, 0)
        except (ConnectionError, asyncio.IncompleteReadError, OSError):
            reason = "TCP connection closed"
        except asyncio.CancelledError:
            reason = "cancelled"
            raise
        finally:
            self.conns.discard(conn)
            conn.close()
            if self.conn is conn:
                self._down(reason)
            self.wake.set()

    async def _notify(self, conn, code, sub, data=b""):
        try:
            conn.writer.write(message(NOTIFICATION, bytes([code, sub]) + data))
            self.count(self.msgs_out, "Notification")
            await asyncio.wait_for(conn.writer.drain(), 2)
        except Exception:  # noqa: BLE001
            pass

    def abort(self, code=6, sub=CEASE_ADMIN_RESET):
        """Derruba todas as conexões com NOTIFICATION (reset bgp, undo peer, ignore...)."""
        for conn in list(self.conns):
            try:
                conn.writer.write(message(NOTIFICATION, bytes([code, sub])))
                self.count(self.msgs_out, "Notification")
            except Exception:  # noqa: BLE001
                pass
            self.last_error, self.last_error_text = (code, sub), f"sent: {ERRORS.get(code)} ({code}/{sub})"
            conn.close()

    async def send(self, conn, mtype, body=b""):
        conn.writer.write(message(mtype, body))
        self.count(self.msgs_out, MSG_NAMES.get(mtype, str(mtype)))
        if mtype == UPDATE:
            self.upd_out += 1
        await conn.writer.drain()

    async def _read(self, conn):
        hdr = await conn.reader.readexactly(19)
        if hdr[:16] != MARKER:
            raise BgpError(1, 1)
        length, mtype = struct.unpack("!HB", hdr[16:])
        if not 19 <= length <= MAX_MSG:
            raise BgpError(1, 2, struct.pack("!H", length))
        body = await conn.reader.readexactly(length - 19)
        return mtype, body

    def open_body(self) -> bytes:
        sp = self.sp
        caps = b""
        for af in sorted(self.local_afs()):
            caps += bytes([CAP_MP, 4]) + struct.pack("!HBB", AFI[af], 0, 1)
        caps += bytes([CAP_RR, 0]) + bytes([CAP_AS4, 4]) + struct.pack("!I", sp.asn)
        params = bytes([2, len(caps)]) + caps
        my_as = sp.asn if sp.asn <= 65535 else AS_TRANS
        return struct.pack("!BHH4sB", 4, my_as, sp.hold, socket.inet_aton(sp.router_id), len(params)) + params

    def local_afs(self) -> set[str]:
        return set((self.conf or self.applied).get("afs") or ["ipv4"])

    async def _session(self, conn: Conn):
        await self.send(conn, OPEN, self.open_body())
        wait = 240.0                                  # hold timer "grande" enquanto espera o OPEN
        while True:
            mtype, body = await asyncio.wait_for(self._read(conn), wait)
            self.count(self.msgs_in, MSG_NAMES.get(mtype, str(mtype)))
            if mtype == OPEN:
                if conn.state != "OpenSent":
                    raise BgpError(5, 0)
                self._process_open(conn, body)
                self._collision(conn)
                conn.state = "OpenConfirm"
                self.last_state = "OpenSent"
                await self.send(conn, KEEPALIVE)
                wait = conn.hold or None
                if conn.keepalive:
                    conn.ka_task = asyncio.get_running_loop().create_task(self._keepalive(conn))
            elif mtype == KEEPALIVE:
                if conn.state == "OpenConfirm":
                    await self._established(conn)
                elif conn.state != "Established":
                    raise BgpError(5, 0)
            elif mtype == UPDATE:
                if conn.state != "Established":
                    raise BgpError(5, 0)
                self.upd_in += 1
                self.last_update_in = time.time()
                self._process_update(conn, body)
            elif mtype == NOTIFICATION:
                code, sub = (body[0], body[1]) if len(body) >= 2 else (0, 0)
                self.last_error = (code, sub)
                self.last_error_text = f"received: {ERRORS.get(code, code)} ({code}/{sub})"
                self.sp.dev.log("bgp-notification-received", peer=self.ip, code=code, subcode=sub)
                return
            elif mtype == ROUTE_REFRESH:
                if conn.state == "Established" and len(body) >= 4:
                    af = AFI_NAME.get(struct.unpack("!H", body[:2])[0])
                    if af in conn.afs:
                        self.adj_out[af] = {}
                        await self.sync_out(only=af)
            else:
                raise BgpError(1, 3, bytes([mtype]))

    def _process_open(self, conn: Conn, body: bytes):
        if len(body) < 10:
            raise BgpError(1, 2)
        ver, as2, hold, bid, plen = struct.unpack("!BHH4sB", body[:10])
        if ver != 4:
            raise BgpError(2, 1, struct.pack("!H", 4))
        params, i = body[10:10 + plen], 0
        mp, as4 = set(), None
        caps = []
        while i + 2 <= len(params):
            ptype, pl = params[i], params[i + 1]
            val = params[i + 2:i + 2 + pl]
            i += 2 + pl
            if ptype != 2:
                continue
            j = 0
            while j + 2 <= len(val):
                code, cl = val[j], val[j + 1]
                cv = val[j + 2:j + 2 + cl]
                j += 2 + cl
                if code == CAP_MP and cl == 4:
                    afi, _r, safi = struct.unpack("!HBB", cv)
                    if safi == 1 and afi in AFI_NAME:
                        mp.add(AFI_NAME[afi])
                        caps.append(f"multi-protocol {AFI_NAME[afi]} unicast")
                elif code == CAP_RR:
                    conn.rr = True
                    caps.append("route refresh")
                elif code == CAP_AS4 and cl == 4:
                    as4 = struct.unpack("!I", cv)[0]
                    caps.append("4-byte-as")
        remote_as = as4 if as4 is not None else as2
        if remote_as != self.remote_as:
            raise BgpError(2, 2)                      # Bad Peer AS
        if hold in (1, 2):
            raise BgpError(2, 6)                      # Unacceptable Hold Time
        rid = socket.inet_ntoa(bid)
        if rid == "0.0.0.0" or (rid == self.sp.router_id and not self.ebgp):
            raise BgpError(2, 3)                      # Bad BGP Identifier
        conn.remote_id = rid
        conn.as4 = as4 is not None
        conn.recv_hold = hold
        conn.hold = min(hold, self.sp.hold)
        conn.keepalive = min(self.sp.keepalive, conn.hold // 3) if conn.hold else 0
        conn.afs = (mp or {"ipv4"}) & self.local_afs()
        conn.peer_caps = caps

    def _collision(self, conn: Conn):
        """RFC 4271 6.8: fica a conexão aberta pelo lado de BGP Identifier maior."""
        for other in list(self.conns):
            if other is conn:
                continue
            if other.state == "Established":
                raise BgpError(6, CEASE_COLLISION)
            if other.state == "OpenConfirm":
                local = int(ipaddress.IPv4Address(self.sp.router_id))
                remote = int(ipaddress.IPv4Address(conn.remote_id))
                keep_outbound = local > remote
                if conn.outbound != keep_outbound:
                    raise BgpError(6, CEASE_COLLISION)
                try:
                    other.writer.write(message(NOTIFICATION, bytes([6, CEASE_COLLISION])))
                except Exception:  # noqa: BLE001
                    pass
                other.close()

    async def _keepalive(self, conn: Conn):
        try:
            while True:
                await asyncio.sleep(conn.keepalive)
                await self.send(conn, KEEPALIVE)
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass

    async def _established(self, conn: Conn):
        conn.state = "Established"
        self.conn = conn
        self.last_state = "OpenConfirm"
        self.up_count += 1
        self.up_since = time.time()
        self.remote_id = conn.remote_id
        self.local_addr, self.local_port, self.remote_port = conn.local_addr, conn.local_port, conn.remote_port
        self.adj_out = {"ipv4": {}, "ipv6": {}}
        self.limit_warned = False
        self.sp.dev.log("bgp-established", peer=self.ip, remote_as=self.remote_as, router_id=conn.remote_id)
        await self.sync_out()

    def _down(self, reason: str):
        self.conn = None
        self.last_state = "Established"
        self.up_since = None
        self.down_since = time.time()
        self.adj_in = {"ipv4": {}, "ipv6": {}}
        self.adj_out = {"ipv4": {}, "ipv6": {}}
        self.sp.rib_changed()
        self.sp.dev.log("bgp-backward-transition", peer=self.ip, remote_as=self.remote_as, reason=reason,
                        last_error=f"{self.last_error[0]}/{self.last_error[1]}")

    # ---- UPDATE recebido
    def _process_update(self, conn: Conn, body: bytes):
        try:
            wl = struct.unpack("!H", body[:2])[0]
            withdrawn = dec_prefixes(body[2:2 + wl], 1)
            i = 2 + wl
            al = struct.unpack("!H", body[i:i + 2])[0]
            raw, nlri = body[i + 2:i + 2 + al], dec_prefixes(body[i + 2 + al:], 1)
            attrs = {"origin": 0, "segs": [], "next_hop": "", "med": None, "local_pref": None,
                     "communities": [], "since": time.time(), "peer": self.ip}
            as4_segs = None
            mp_reach, mp_unreach = [], []
            j = 0
            while j < len(raw):
                flags, code = raw[j], raw[j + 1]
                if flags & 0x10:
                    ln = struct.unpack("!H", raw[j + 2:j + 4])[0]
                    j += 4
                else:
                    ln = raw[j + 2]
                    j += 3
                v = raw[j:j + ln]
                j += ln
                if code == A_ORIGIN:
                    attrs["origin"] = v[0]
                elif code == A_AS_PATH:
                    attrs["segs"] = dec_as_path(v, conn.as4)
                elif code == A_AS4_PATH:
                    as4_segs = dec_as_path(v, True)
                elif code == A_NEXT_HOP:
                    attrs["next_hop"] = socket.inet_ntoa(v)
                elif code == A_MED:
                    attrs["med"] = struct.unpack("!I", v)[0]
                elif code == A_LOCAL_PREF:
                    attrs["local_pref"] = struct.unpack("!I", v)[0]
                elif code == A_COMMUNITIES:
                    attrs["communities"] = [f"{x >> 16}:{x & 0xFFFF}"
                                            for x in struct.unpack(f"!{len(v) // 4}I", v[:len(v) // 4 * 4])]
                elif code == A_MP_REACH:
                    afi, safi, nhl = struct.unpack("!HBB", v[:4])
                    nh = v[4:4 + nhl]
                    if safi == 1 and afi in AFI_NAME:
                        nh_txt = str(ipaddress.ip_address(nh[:16] if afi == 2 else nh[:4]))
                        mp_reach.append((AFI_NAME[afi], nh_txt, dec_prefixes(v[5 + nhl:], afi)))
                elif code == A_MP_UNREACH:
                    afi, safi = struct.unpack("!HB", v[:3])
                    if safi == 1 and afi in AFI_NAME:
                        mp_unreach.append((AFI_NAME[afi], dec_prefixes(v[3:], afi)))
            if as4_segs and not conn.as4:
                attrs["segs"] = as4_segs
        except BgpError:
            raise
        except (struct.error, IndexError, ValueError):
            raise BgpError(3, 1) from None            # Malformed Attribute List
        segs = attrs["segs"]
        seq = [a for t, a in segs if t == AS_SEQUENCE]
        attrs["path"] = path_text(segs)
        attrs["path_len"] = path_len(segs)
        attrs["origin_as"] = (seq[-1][-1] if seq and seq[-1] else 0) or (self.remote_as if self.ebgp else self.sp.asn)
        attrs["peer_as"] = (seq[0][0] if seq and seq[0] else 0) or self.remote_as
        attrs["ibgp"] = not self.ebgp
        if any(self.sp.asn in asns for _, asns in segs):
            # Loop de AS (RFC 4271 9.1.2): o próprio AS no caminho; o VRP descarta (sem allow-as-loop).
            # Vale como retirada implícita do que esse vizinho tinha anunciado antes.
            dropped = list(nlri) + [p for _, _, ps in mp_reach for p in ps]
            self.loop_dropped += len(dropped)
            withdrawn = list(withdrawn) + list(nlri)
            mp_unreach = mp_unreach + [(af, ps) for af, _, ps in mp_reach]
            nlri, mp_reach = [], []
        for p in withdrawn:
            self.adj_in["ipv4"].pop(p, None)
        for af, ps in mp_unreach:
            for p in ps:
                self.adj_in[af].pop(p, None)
        self._learn("ipv4", nlri, attrs)
        for af, nh, ps in mp_reach:
            self._learn(af, ps, {**attrs, "next_hop": nh})
        self.sp.rib_changed()

    def _learn(self, af, prefixes, attrs):
        rib = self.adj_in[af]
        limit = self.sp.max_prefixes
        for p in prefixes:
            if p not in rib and limit and sum(len(r) for r in self.adj_in.values()) >= limit:
                if not self.limit_warned:
                    self.limit_warned = True
                    self.sp.dev.log("bgp-prefix-limit", peer=self.ip, limit=limit)
                return
            rib[p] = attrs

    # ---- anúncio das rotas locais
    def _attrs_out(self, conn: Conn, origin: int, af: str, nlri: bytes = b"") -> bytes:
        sp = self.sp
        out = attribute(0x40, A_ORIGIN, bytes([origin]))
        path = [sp.asn] if self.ebgp else []
        out += attribute(0x40, A_AS_PATH, enc_as_path(path, conn.as4))
        if not conn.as4 and any(a > 65535 for a in path):
            out += attribute(0xC0, A_AS4_PATH, enc_as_path(path, True))
        if af == "ipv4":
            out += attribute(0x40, A_NEXT_HOP, socket.inet_aton(self._nh4(conn)))
        out += attribute(0x80, A_MED, struct.pack("!I", 0))
        if not self.ebgp:
            out += attribute(0x40, A_LOCAL_PREF, struct.pack("!I", 100))
        if af == "ipv6":
            nh = self._nh6(conn)
            out += attribute(0x80, A_MP_REACH, struct.pack("!HBB", 2, 1, 16) + nh + b"\x00" + nlri)
        return out

    def _nh4(self, conn) -> str:
        a = ipaddress.ip_address(conn.local_addr)
        return str(a) if a.version == 4 else (self.sp.router_id or "0.0.0.0")

    def _nh6(self, conn) -> bytes:
        a = ipaddress.ip_address(conn.local_addr)
        if a.version == 6:
            return a.packed
        return ipaddress.IPv6Address("::ffff:" + str(a)).packed

    async def sync_out(self, only: str | None = None):
        """Envia a diferença entre as rotas locais e o que já foi anunciado ao peer."""
        async with self.lock:
            conn = self.conn
            if not conn or conn.state != "Established":
                return
            for af in sorted(conn.afs):
                if only and af != only:
                    continue
                want = self.sp.local_routes(af)
                have = self.adj_out[af]
                gone = [p for p in have if p not in want]
                new = {p: o for p, o in want.items() if have.get(p) != o}
                if gone:
                    await self._send_withdraw(conn, af, gone)
                by_origin: dict[int, list[str]] = {}
                for p, o in new.items():
                    by_origin.setdefault(o, []).append(p)
                for origin, prefixes in by_origin.items():
                    await self._send_announce(conn, af, origin, prefixes)
                self.adj_out[af] = dict(want)

    def _chunks(self, prefixes, room):
        chunk, size = [], 0
        for p in prefixes:
            e = enc_prefix(p)
            if size + len(e) > room and chunk:
                yield b"".join(chunk)
                chunk, size = [], 0
            chunk.append(e)
            size += len(e)
        if chunk:
            yield b"".join(chunk)

    async def _send_announce(self, conn, af, origin, prefixes):
        room = MAX_MSG - 19 - 4 - len(self._attrs_out(conn, origin, af)) - 16
        for nlri in self._chunks(prefixes, room):
            if af == "ipv4":
                attrs = self._attrs_out(conn, origin, af)
                body = struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs + nlri
            else:
                attrs = self._attrs_out(conn, origin, af, nlri)
                body = struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs
            await self.send(conn, UPDATE, body)

    async def _send_withdraw(self, conn, af, prefixes):
        for chunk in self._chunks(prefixes, MAX_MSG - 19 - 4 - 16):
            if af == "ipv4":
                body = struct.pack("!H", len(chunk)) + chunk + struct.pack("!H", 0)
            else:
                attrs = attribute(0x80, A_MP_UNREACH, struct.pack("!HB", 2, 1) + chunk)
                body = struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs
            await self.send(conn, UPDATE, body)

    def stop(self):
        self.abort(6, CEASE_DECONFIGURED)
        self.task.cancel()


# ------------------------------------------------------------------ speaker
class BgpSpeaker:
    def __init__(self, dev, cfg: dict | None = None):
        cfg = cfg or {}
        self.dev = dev
        self.listen_port = int(cfg.get("listen_port", 179))
        self.connect_port = int(cfg.get("connect_port", 179))
        self.retry_s = float(cfg.get("connect_retry_s", 10))
        self.max_prefixes = int(cfg.get("max_prefixes", 200000))
        self.source_ip = cfg.get("source_ip") or ""
        self.peers: dict[str, Peer] = {}
        self.server = None
        self.listen_error = ""
        self.sock = None
        self._md5_keys: dict[str, str] = {}
        self._asn = None
        self._lpm = None
        self._lpm_dirty = True
        self._lpm_built = 0.0
        self.rib_version = 0               # muda a cada UPDATE recebido/sessão caída (hostnet reinstala no kernel)
        self._tasks: set = set()
        dev.bgp = self

    # ---- configuração
    def conf(self) -> dict:
        return self.dev.running.bgp

    @property
    def asn(self):
        return self.conf().get("asn")

    @property
    def router_id(self) -> str:
        rid = self.conf().get("router_id")
        if rid:
            return rid
        cfg = self.dev.running
        ips = [cfg.interface_ip(n) for n in cfg.interfaces if n.startswith("LoopBack")]
        ips = [i for i in ips if i] or [i for i in (cfg.interface_ip(n) for n in cfg.interfaces) if i]
        ips = ips or [a.split("/")[0] for addrs in self.dev.host_addrs.values() for a in addrs]
        return max(ips, key=lambda x: int(ipaddress.IPv4Address(x))) if ips else "0.0.0.0"

    @property
    def hold(self) -> int:
        return int(self.conf().get("hold", 180))

    @property
    def keepalive(self) -> int:
        return int(self.conf().get("keepalive", 60))

    # ---- ciclo de vida
    async def start(self, host="0.0.0.0"):
        if self.listen_port:
            try:
                self.sock = self._listen_socket(host, self.listen_port)
                self.server = await asyncio.start_server(self._accept, sock=self.sock)
            except OSError as e:
                self.listen_error = str(e)
                self.dev.log("bgp-listen-failed", port=self.listen_port, error=str(e))
        self.dev.listeners.append(self._on_event)
        self.reconcile()
        return self

    def _listen_socket(self, host, port):
        if host in ("0.0.0.0", "::", ""):
            try:
                s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("::", port))
            except OSError:
                s.close()
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", port))
        else:
            s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
        s.listen(32)
        s.setblocking(False)
        return s

    def _apply_md5(self):
        if not self.sock:
            return
        v6 = self.sock.family == socket.AF_INET6
        want = {ip: p.get("password", "") for ip, p in self.conf()["peers"].items() if p.get("password")}
        for ip in set(self._md5_keys) | set(want):
            key = want.get(ip, "")
            if self._md5_keys.get(ip, "") == key:
                continue
            if not v6 and ":" in ip:
                continue
            try:
                self.sock.setsockopt(socket.IPPROTO_TCP, TCP_MD5SIG, _md5sig(ip, key, v6))
            except OSError as e:
                if key:
                    self.dev.log("bgp-md5-unsupported", peer=ip, error=str(e))
        self._md5_keys = want

    async def _accept(self, reader, writer):
        peer_ip = norm_ip(writer.get_extra_info("peername")[0])
        peer = self.peers.get(peer_ip)
        conf = peer.conf if peer else None
        if not peer or not conf or conf.get("ignore") or self.asn is None:
            self.dev.log("bgp-connection-refused", peer=peer_ip)
            writer.close()
            return
        if peer.conn:
            writer.write(message(NOTIFICATION, bytes([6, CEASE_COLLISION])))
            writer.close()
            return
        await peer.run_conn(reader, writer, outbound=False)

    async def stop(self):
        for p in list(self.peers.values()):
            p.abort(6, CEASE_ADMIN_SHUTDOWN)
            p.task.cancel()
        if self.server:
            self.server.close()
        await asyncio.sleep(0)

    def _on_event(self, ev):
        if ev.get("event") == "commit":
            self.reconcile()

    def reconcile(self):
        """Ajusta as sessões e os anúncios à configuração em vigor (chamado a cada commit)."""
        conf = self.conf()
        if self.asn != self._asn:
            for p in list(self.peers.values()):
                p.stop()
            self.peers.clear()
            self._asn = self.asn
        self._apply_md5()
        want = conf["peers"] if self.asn is not None else {}
        for ip in list(self.peers):
            if ip not in want:
                self.peers.pop(ip).stop()
        for ip, pc in want.items():
            p = self.peers.get(ip)
            if p is None:
                self.peers[ip] = Peer(self, ip)
                continue
            old = p.applied
            if pc.get("ignore") and not old.get("ignore"):
                p.abort(6, CEASE_ADMIN_SHUTDOWN)
            elif any(old.get(k) != pc.get(k) for k in ("as", "password", "afs")):
                p.abort(6, CEASE_CONFIG_CHANGE)
            p.applied = dict(pc)
            p.wake.set()
        for p in self.peers.values():
            if p.conn:
                t = asyncio.get_running_loop().create_task(p.sync_out())
                self._tasks.add(t)
                t.add_done_callback(self._tasks.discard)

    def reset(self, ip: str | None = None) -> int:
        n = 0
        for pip, p in self.peers.items():
            if ip is None or pip == ip:
                p.abort(6, CEASE_ADMIN_RESET)
                n += 1
        return n

    # ---- rotas locais
    def local_routes(self, af: str) -> dict[str, int]:
        """prefixo -> ORIGIN (0 = IGP para network, 2 = incompleto para import-route)."""
        cfg = self.dev.running
        a = self.conf()[af]
        out: dict[str, int] = {}
        imports = set(a.get("import", []))
        if "direct" in imports:
            for name, lines in cfg.interfaces.items():
                if not self.dev.if_oper_up(name):
                    continue
                for ln in lines:
                    t = ln.split()
                    try:
                        if af == "ipv4" and len(t) >= 4 and t[:2] == ["ip", "address"]:
                            out[str(ipaddress.IPv4Interface(f"{t[2]}/{t[3]}").network)] = 2
                        elif af == "ipv6" and len(t) >= 3 and t[:2] == ["ipv6", "address"] and "/" in t[2]:
                            out[str(ipaddress.IPv6Interface(t[2]).network)] = 2
                    except ValueError:
                        pass
        if "unr" in imports:
            if af == "ipv4":
                for pool in cfg.pools.values():
                    for net in pool_networks(pool):
                        out[net] = 2
            else:
                for pfx in cfg.ipv6_prefixes.values():
                    if pfx.prefix:
                        out[str(ipaddress.IPv6Network(pfx.prefix, strict=False))] = 2
        if "static" in imports:
            ver = 4 if af == "ipv4" else 6
            for r in cfg.static_routes:
                n = ipaddress.ip_network(r["prefix"], strict=False)
                if n.version == ver:
                    out[str(n)] = 2
        rib = self._local_rib(af)
        for net in a.get("networks", []):
            n = str(ipaddress.ip_network(net, strict=False))
            if n in rib:                  # como no VRP: só anuncia se a rota existe na tabela com a mesma máscara
                out[n] = 0
        return out

    def _local_rib(self, af: str) -> set[str]:
        """Prefixos da tabela de roteamento local que não vêm do BGP: redes conectadas (inclusive os /32 das
        LoopBacks e endereços aprendidos por DHCP), rotas estáticas (inclusive NULL0) e redes dos pools (UNR)."""
        cfg, ver, out = self.dev.running, 4 if af == "ipv4" else 6, set()
        for name in self.dev.interface_names():
            if not self.dev.if_oper_up(name):
                continue
            addrs = list(self.dev.host_addrs.get(name, [])) if ver == 4 else []
            for ln in cfg.interfaces.get(name, []):
                t = ln.split()
                if ver == 4 and len(t) >= 4 and t[:2] == ["ip", "address"] and t[2] != "dhcp-alloc":
                    addrs.append(f"{t[2]}/{t[3]}")
                elif ver == 6 and len(t) >= 3 and t[:2] == ["ipv6", "address"] and "/" in t[2]:
                    addrs.append(t[2])
            for a in addrs:
                try:
                    itf = ipaddress.ip_interface(a)
                except ValueError:
                    continue
                out.add(str(itf.network))
                out.add(str(ipaddress.ip_network(f"{itf.ip}/{itf.max_prefixlen}")))
        for r in cfg.static_routes:
            n = ipaddress.ip_network(r["prefix"], strict=False)
            if n.version == ver:
                out.add(str(n))
        if ver == 4:
            for pool in cfg.pools.values():
                out.update(pool_networks(pool))
        else:
            out.update(str(ipaddress.IPv6Network(p.prefix, strict=False)) for p in cfg.ipv6_prefixes.values()
                       if p.prefix)
        return out

    # ---- RIB recebida
    def rib_changed(self):
        self._lpm_dirty = True
        self.rib_version += 1

    def fib_routes(self, af: str) -> dict[str, str]:
        """Melhores rotas aprendidas dos vizinhos (prefixo -> next-hop), para instalar no kernel da VM."""
        return {prefix: attrs.get("next_hop", "") for prefix, attrs, best, local in self.table(af)
                if best and not local and attrs.get("next_hop")}

    def _index(self):
        """Índice de longest-prefix-match (reconstruído no máximo a cada 5 s quando a RIB muda)."""
        now = time.time()
        if self._lpm is None or (self._lpm_dirty and now - self._lpm_built >= 5):
            idx = {4: {}, 6: {}}
            flat = {4: [], 6: []}
            for p in self.peers.values():
                for af, ver in (("ipv4", 4), ("ipv6", 6)):
                    for prefix, attrs in p.adj_in[af].items():
                        net = ipaddress.ip_network(prefix)
                        cur = idx[ver].setdefault(net.prefixlen, {})
                        key = int(net.network_address)
                        if key not in cur or _better(attrs, cur[key][1]):
                            cur[key] = (prefix, attrs)
                        flat[ver].append((prefix, attrs))
            self._lpm = (idx, {v: sorted(idx[v], reverse=True) for v in idx}, flat)
            self._lpm_dirty = False
            self._lpm_built = now
        return self._lpm

    def lookup(self, ip: str):
        """Melhor rota recebida para o IP: (prefixo, atributos) ou None."""
        addr = ipaddress.ip_address(ip)
        idx, lens, _flat = self._index()
        ver, bits = (4, 32) if addr.version == 4 else (6, 128)
        n = int(addr)
        for plen in lens[ver]:
            key = n >> (bits - plen) << (bits - plen) if plen else 0
            hit = idx[ver][plen].get(key)
            if hit:
                return hit
        return None

    def random_route(self, version: int):
        flat = self._index()[2][version]
        return random.choice(flat) if flat else None

    def table(self, af: str, peer_ip: str | None = None, advertised=False):
        """Linhas da tabela BGP: [(prefixo, atributos, melhor?, local?)] ordenadas."""
        rows = []
        if advertised:
            p = self.peers.get(peer_ip)
            if p and p.conn:
                for prefix, origin in p.adj_out[af].items():
                    nh = p._nh4(p.conn) if af == "ipv4" else str(ipaddress.IPv6Address(p._nh6(p.conn)))
                    path = str(self.asn) if p.ebgp else ""
                    rows.append((prefix, {"origin": origin, "next_hop": nh, "path": path, "med": 0,
                                          "local_pref": None if p.ebgp else 100, "ibgp": False}, True, False))
            return sorted(rows, key=lambda r: _sort_key(r[0]))
        cands: dict[str, list] = {}
        if peer_ip is None:
            for prefix, origin in self.local_routes(af).items():
                cands.setdefault(prefix, []).append(({"origin": origin, "next_hop": "0.0.0.0" if af == "ipv4" else "::",
                                                      "path": "", "med": 0, "local_pref": None, "ibgp": False,
                                                      "path_len": 0}, True))
        for pip, p in self.peers.items():
            if peer_ip is not None and pip != peer_ip:
                continue
            for prefix, attrs in p.adj_in[af].items():
                cands.setdefault(prefix, []).append((attrs, False))
        for prefix, lst in cands.items():
            lst.sort(key=lambda x: _rank(x[0], x[1]))
            for i, (attrs, local) in enumerate(lst):
                rows.append((prefix, attrs, i == 0, local))
        return sorted(rows, key=lambda r: _sort_key(r[0]))

    def status(self) -> dict:
        return {"asn": self.asn, "router_id": self.router_id, "listen_port": self.listen_port,
                "listen_error": self.listen_error,
                "peers": [{"peer": ip, "remote_as": p.remote_as, "state": p.state, "uptime_s":
                           int(time.time() - p.up_since) if p.up_since else 0,
                           "received_ipv4": p.received("ipv4"), "received_ipv6": p.received("ipv6"),
                           "advertised_ipv4": len(p.adj_out["ipv4"]), "advertised_ipv6": len(p.adj_out["ipv6"]),
                           "msgs_in": sum(p.msgs_in.values()), "msgs_out": sum(p.msgs_out.values()),
                           "last_error": p.last_error_text, "as_loop_dropped": p.loop_dropped, "remote_router_id": p.remote_id}
                          for ip, p in self.peers.items()],
                "local_routes": {af: sorted(self.local_routes(af)) for af in ("ipv4", "ipv6")}}


def pool_networks(pool) -> list[str]:
    """Rede(s) de um ip pool: pelo gateway/máscara; sem gateway, resume as seções."""
    if pool.gateway and pool.mask:
        try:
            return [str(ipaddress.IPv4Interface(f"{pool.gateway}/{pool.mask}").network)]
        except ValueError:
            pass
    out = []
    for a, b in pool.ranges():
        out += [str(n) for n in ipaddress.summarize_address_range(ipaddress.IPv4Address(a), ipaddress.IPv4Address(b))]
    return out


def _rank(attrs, local):
    return (0 if local else 1, -(attrs.get("local_pref") or 100), attrs.get("path_len", 0), attrs.get("origin", 0),
            attrs.get("med") or 0, 1 if attrs.get("ibgp") else 0, attrs.get("peer", ""))


def _better(a, b) -> bool:
    return _rank(a, False) < _rank(b, False)


def _sort_key(prefix):
    n = ipaddress.ip_network(prefix)
    return (n.version, int(n.network_address), n.prefixlen)
