"""Servidor PPPoE real: um cliente PPPoE escrito aqui disca contra o servidor sem rede (E/S falsa).

Cobre descoberta (PADI/PADO/PADR/PADS/PADT), LCP, CHAP e PAP (local e RADIUS), IPCP com DNS, o plano de
dados (TUN) com contadores, cut access-user e queda pelo cliente.

Rodar:  python -m unittest -v tests.test_pppoe
"""
import asyncio
import copy
import hashlib
import json
import os
import socket
import struct
import unittest

from huawei_sim import pppoe as P
from huawei_sim import radius as R
from huawei_sim.cli import CliSession
from huawei_sim.state import Device
from huawei_sim.subscribers import SubscriberManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP = {"GigabitEthernet0/0/1": "eth1", "GigabitEthernet0/0/2": "eth2"}
SRV_MAC = bytes.fromhex("02aabbcc0001")


def load_settings():
    with open(os.path.join(ROOT, "config.json"), encoding="utf-8") as f:
        return json.load(f)


class FakeIO:
    def __init__(self):
        self.sent, self.tun, self.links = [], [], set()

    def exists(self, link): return link in self.links
    def sysctl(self, path, val): pass
    def open_tun(self, name, mtu): pass
    def open_link(self, link): self.links.add(link)
    def close_link(self, link): self.links.discard(link)
    def mac(self, link): return SRV_MAC
    def send(self, link, frame): self.sent.append((link, frame))
    def tun_write(self, pkt): self.tun.append(pkt)
    def close(self): pass


class Recorder:
    def __init__(self):
        self.cmds = []

    def __call__(self, cmd):
        self.cmds.append(" ".join(cmd))
        return 0, ""


def ipv4_packet(src, dst, payload=b"x" * 100):
    total = 20 + len(payload)
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, 0, 64, 17, 0,
                       socket.inet_aton(src), socket.inet_aton(dst)) + payload


class Client:
    """Cliente PPPoE mínimo (como um MikroTik/roteador do assinante)."""

    def __init__(self, srv, io, user, password, link="eth2.100", mac="02:00:00:00:00:01", auth="chap"):
        self.srv, self.io, self.user, self.password, self.link = srv, io, user, password, link
        self.mac, self.want_auth = bytes.fromhex(mac.replace(":", "")), auth
        self.sid, self.cookie, self.magic = 0, b"", os.urandom(4)
        self.lcp_acked = self.lcp_peer_acked = self.authed = self.ip_up = self.closed = False
        self.auth_failed, self.term_received, self.ip, self.dns, self.data = False, False, "0.0.0.0", ["0.0.0.0", "0.0.0.0"], []
        self.pap_sent = False
        self.ipcp_opts = [P.IPCP_ADDR, P.IPCP_DNS1, P.IPCP_DNS2]     # o que o cliente ainda pede no IPCP

    # envio
    def _disc(self, code, sid, tags):
        self.srv.on_frame(self.link, P.pppoe_frame(SRV_MAC, self.mac, P.ETH_DISC, code, sid, P.tags_build(tags)))

    def ppp(self, proto, data):
        self.srv.on_frame(self.link, P.pppoe_frame(SRV_MAC, self.mac, P.ETH_SESS, 0, self.sid,
                                                   struct.pack("!H", proto) + data))

    def _ipcp_req(self):
        val = {P.IPCP_ADDR: self.ip, P.IPCP_DNS1: self.dns[0], P.IPCP_DNS2: self.dns[1]}
        opts = [(t, socket.inet_aton(val[t])) for t in self.ipcp_opts]
        self.ppp(P.PPP_IPCP, P.cp_packet(P.CONF_REQ, 7, P.opts_build(opts)))

    # recepção
    def frames(self):
        out = [f for lk, f in self.io.sent if lk == self.link and f[:6] == self.mac]
        self.io.sent = [(lk, f) for lk, f in self.io.sent if not (lk == self.link and f[:6] == self.mac)]
        return out

    def discover(self):
        self._disc(P.PADI, 0, [(P.TAG_SERVICE_NAME, b""), (P.TAG_HOST_UNIQ, b"hu1")])
        pado = self.frames()[0]
        assert pado[15] == P.PADO, pado[15]
        tags = dict(P.tags_parse(pado[20:]))
        self.ac_name, self.cookie = tags[P.TAG_AC_NAME], tags[P.TAG_AC_COOKIE]
        self._disc(P.PADR, 0, [(P.TAG_SERVICE_NAME, b""), (P.TAG_HOST_UNIQ, b"hu1"), (P.TAG_AC_COOKIE, self.cookie)])
        pads = [f for f in self.frames_peek() if f[12:14] == b"\x88\x63"][0]
        assert pads[15] == P.PADS
        self.sid = struct.unpack("!H", pads[16:18])[0]
        self.io.sent = [(lk, f) for lk, f in self.io.sent if f is not pads]
        self.ppp(P.PPP_LCP, P.cp_packet(P.CONF_REQ, 1, P.opts_build([(P.LCP_MRU, b"\x05\xd4"),
                                                                     (P.LCP_MAGIC, self.magic)])))

    def frames_peek(self):
        return [f for lk, f in self.io.sent if lk == self.link and f[:6] == self.mac]

    def handle(self):
        """Processa o que o servidor mandou; devolve quantos quadros tratou."""
        fs = self.frames()
        for f in fs:
            etype, code = struct.unpack("!H", f[12:14])[0], f[15]
            if etype == P.ETH_DISC:
                if code == P.PADT:
                    self.closed = True
                continue
            proto = struct.unpack("!H", f[20:22])[0]
            data = f[22:]
            c, ident, ln = struct.unpack("!BBH", data[:4])
            body = data[4:ln]
            if proto == P.PPP_LCP:
                if c == P.CONF_REQ:
                    opts = dict(P.opts_parse(body))
                    auth = opts.get(P.LCP_AUTH, b"")
                    want = (struct.pack("!H", P.PPP_CHAP) + b"\x05") if self.want_auth == "chap" \
                        else struct.pack("!H", P.PPP_PAP)
                    if auth != want:
                        self.ppp(P.PPP_LCP, P.cp_packet(P.CONF_NAK, ident, P.opts_build([(P.LCP_AUTH, want)])))
                    else:
                        self.ppp(P.PPP_LCP, P.cp_packet(P.CONF_ACK, ident, body))
                        self.lcp_peer_acked = True
                elif c == P.CONF_ACK:
                    self.lcp_acked = True
                elif c == P.TERM_REQ:
                    self.term_received = True
                    self.ppp(P.PPP_LCP, P.cp_packet(P.TERM_ACK, ident, b""))
                elif c == P.ECHO_REQ:
                    self.ppp(P.PPP_LCP, P.cp_packet(P.ECHO_REP, ident, self.magic))
            elif proto == P.PPP_CHAP and c == 1:
                vs = body[0]
                challenge = body[1:1 + vs]
                resp = hashlib.md5(bytes([ident]) + self.password.encode() + challenge).digest()
                self.ppp(P.PPP_CHAP, P.cp_packet(2, ident, bytes([16]) + resp + self.user.encode()))
            elif proto == P.PPP_CHAP:
                self.authed, self.auth_failed = c == 3, c == 4
            elif proto == P.PPP_PAP:
                self.authed, self.auth_failed = c == 2, c == 3
            elif proto == P.PPP_IPCP:
                if c == P.CONF_REQ:
                    self.ppp(P.PPP_IPCP, P.cp_packet(P.CONF_ACK, ident, body))
                elif c == P.CONF_NAK:
                    for t, v in P.opts_parse(body):
                        if t == P.IPCP_ADDR:
                            self.ip = socket.inet_ntoa(v)
                        elif t in (P.IPCP_DNS1, P.IPCP_DNS2):
                            self.dns[0 if t == P.IPCP_DNS1 else 1] = socket.inet_ntoa(v)
                    self._ipcp_req()
                elif c == P.CONF_REJ:              # opção recusada: para de pedir (RFC 1661)
                    rej = {t for t, _ in P.opts_parse(body)}
                    self.ipcp_opts = [t for t in self.ipcp_opts if t not in rej]
                    self._ipcp_req()
                elif c == P.CONF_ACK:
                    self.ip_up = True
            elif proto == P.PPP_IP:
                self.data.append(data)
        if self.lcp_acked and self.lcp_peer_acked and self.want_auth == "pap" and not self.pap_sent:
            self.pap_sent = True
            u, pw = self.user.encode(), self.password.encode()
            self.ppp(P.PPP_PAP, P.cp_packet(1, 1, bytes([len(u)]) + u + bytes([len(pw)]) + pw))
        return len(fs)

    async def run(self, mgr, until):
        for _ in range(60):
            self.handle()
            await mgr.drain()
            if until():
                return True
            if self.authed and self.ip == "0.0.0.0" and not getattr(self, "_ipcp_started", False):
                self._ipcp_started = True
                self._ipcp_req()
        return until()

    async def dial(self, mgr):
        self.discover()
        return await self.run(mgr, lambda: self.ip_up or self.auth_failed or self.closed)


class FakeRadiusChap(asyncio.DatagramProtocol):
    """RADIUS que confere CHAP-Password (MD5(id + senha + CHAP-Challenge))."""
    users = {"cliente1@erp": ("senha1", "100.64.9.9")}
    secret = b"Huawei@123"

    def connection_made(self, t):
        self.t, self.seen = t, []

    def datagram_received(self, data, addr):
        code, ident = data[0], data[1]
        auth, attrs = data[4:20], R.decode_attrs(data[20:])
        if code == R.ACCOUNTING_REQUEST:
            body = b""
            hdr = bytes([R.ACCOUNTING_RESPONSE, ident]) + struct.pack("!H", 20)
            self.t.sendto(hdr + hashlib.md5(hdr + auth + body + self.secret).digest(), addr)
            return
        user = R.get(attrs, R.USER_NAME)
        raw = {t: v for t, v in _raw_attrs(data[20:])}
        chap_pw, challenge = raw.get(R.CHAP_PASSWORD), raw.get(R.CHAP_CHALLENGE)
        self.seen.append((user, chap_pw is not None, R.USER_PASSWORD in raw))
        ok = False
        if user in self.users and chap_pw and challenge:
            pw, _ = self.users[user]
            ok = hashlib.md5(chap_pw[:1] + pw.encode() + challenge).digest() == chap_pw[1:]
        out = R.encode_attrs([(R.FRAMED_IP_ADDRESS, self.users[user][1])] if ok else
                             [(R.REPLY_MESSAGE, "CHAP invalido")])
        rc = R.ACCESS_ACCEPT if ok else R.ACCESS_REJECT
        hdr = bytes([rc, ident]) + struct.pack("!H", 20 + len(out))
        self.t.sendto(hdr + hashlib.md5(hdr + auth + out + self.secret).digest() + out, addr)


def _raw_attrs(data):
    i = 0
    while i + 2 <= len(data):
        t, ln = data[i], data[i + 1]
        yield t, data[i + 2:i + ln]
        i += max(ln, 2)


class PppoeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.st = load_settings()
        loop = asyncio.get_running_loop()
        self.rad_t, self.rad = await loop.create_datagram_endpoint(FakeRadiusChap, local_addr=("127.0.0.1", 0))
        rport = self.rad_t.get_extra_info("sockname")[1]
        g = self.st["initial_config"]["radius_groups"]["erp"]
        g["auth_servers"], g["acct_servers"] = [["127.0.0.1", rport]], [["127.0.0.1", rport]]
        self.st["radius_timeout"], self.st["radius_retries"] = 1, 0
        self.dev = Device(copy.deepcopy(self.st), state_file=None)
        self.mgr = SubscriberManager(self.dev)
        self.io, self.rec = FakeIO(), Recorder()
        self.srv = await P.PppoeServer(self.dev, self.mgr, MAP, io=self.io, runner=self.rec).start()
        self.cli = CliSession(self.dev, self.mgr)

    async def asyncTearDown(self):
        self.srv.stop()
        await self.mgr.drain()
        self.rad_t.close()

    async def cmd(self, *cmds):
        out = ""
        for c in cmds:
            out, _ = await self.cli.handle(c)
        return out

    async def test_binds_vlan_subinterface_from_config(self):
        self.assertIn("eth2.100", self.srv.links)
        self.assertEqual(self.srv.links["eth2.100"], ("GigabitEthernet0/0/2.100", 100, "1"))
        self.assertIn("ip link add link eth2 name eth2.100 type vlan id 100", self.rec.cmds)

    async def test_chap_local_login_data_and_cut(self):
        c = Client(self.srv, self.io, "teste@isp1", "Huawei@123")
        self.assertTrue(await c.dial(self.mgr))
        self.assertTrue(c.authed and c.ip_up)
        self.assertEqual(c.ac_name, b"BRAS-LAB-01")
        self.assertEqual(c.ip, "100.64.0.2")
        self.assertEqual(c.dns, ["8.8.8.8", "1.1.1.1"])
        s = self.dev.find_sessions(username="teste@isp1")[0]
        self.assertTrue(s.real)
        self.assertEqual((s.mac, s.interface, s.vlan), ("0200-0000-0001", "GigabitEthernet0/0/2.100", 100))
        self.assertIn("route replace 100.64.0.2/32 dev pppoe0", " ".join(self.rec.cmds))
        self.assertIn("addr replace 100.64.0.1/32 dev pppoe0", " ".join(self.rec.cmds))
        # dados: cliente -> TUN (anti-spoofing descarta origem errada) e TUN -> cliente
        c.ppp(P.PPP_IP, ipv4_packet("100.64.0.2", "8.8.8.8"))
        c.ppp(P.PPP_IP, ipv4_packet("10.9.9.9", "8.8.8.8"))
        self.assertEqual(len(self.io.tun), 1)
        self.srv.on_tun(ipv4_packet("8.8.8.8", "100.64.0.2", b"y" * 1000))
        c.handle()
        self.assertEqual(len(c.data), 1)
        self.srv.tick()
        self.assertEqual((s.up_bytes, s.down_bytes, s.up_packets, s.down_packets), (120, 1020, 1, 1))
        out = await self.cmd("display access-user username teste@isp1 verbose")
        self.assertIn("100.64.0.2", out)
        # tráfego simulado não mexe em sessão real
        await self.mgr.tick(5)
        self.assertEqual(s.down_bytes, 1020)
        # cut access-user derruba o cliente real
        out = await self.cmd("system-view", "aaa", "cut access-user username teste@isp1")
        self.assertIn("1 user(s) have been cut", out)
        c.handle()
        self.assertTrue(c.term_received and c.closed)
        self.assertEqual(self.srv.sessions, {})
        self.assertIn("route del 100.64.0.2/32 dev pppoe0", " ".join(self.rec.cmds))

    async def test_pap_by_client_nak_and_wrong_password(self):
        c = Client(self.srv, self.io, "teste@isp1", "Huawei@123", mac="02:00:00:00:00:02", auth="pap")
        self.assertTrue(await c.dial(self.mgr))
        self.assertTrue(c.ip_up)
        self.assertEqual(self.dev.find_sessions(username="teste@isp1")[0].mac, "0200-0000-0002")
        bad = Client(self.srv, self.io, "cliente2@isp1", "errada", mac="02:00:00:00:00:03")
        await bad.dial(self.mgr)
        self.assertTrue(bad.auth_failed)
        self.assertEqual(self.dev.find_sessions(username="cliente2@isp1"), [])
        self.assertEqual(self.dev.fail_records[-1]["code"], "auth-reject")
        await asyncio.sleep(1.1)                       # o servidor encerra depois de recusar
        bad.handle()
        self.assertTrue(bad.closed)

    async def test_vt_pap_only_rejects_chap_client(self):
        await self.cmd("system-view", "interface Virtual-Template1", "ppp authentication-mode pap", "commit")
        self.assertEqual(self.srv.auth_order("1"), ["pap"])
        c = Client(self.srv, self.io, "teste@isp1", "Huawei@123", auth="chap")
        await c.dial(self.mgr)
        self.assertFalse(c.ip_up)
        self.assertTrue(c.closed)

    async def test_radius_chap_and_client_padt(self):
        c = Client(self.srv, self.io, "cliente1@erp", "senha1", mac="02:00:00:00:00:09")
        self.assertTrue(await c.dial(self.mgr))
        self.assertEqual(c.ip, "100.64.9.9")
        self.assertEqual(self.rad.seen[0], ("cliente1@erp", True, False))   # CHAP-Password, sem User-Password
        c._disc(P.PADT, c.sid, [])
        await self.mgr.drain()
        self.assertEqual(self.dev.find_sessions(username="cliente1@erp"), [])
        self.assertEqual(self.dev.offline_records[-1]["cause"], "user-request")


if __name__ == "__main__":
    unittest.main()
